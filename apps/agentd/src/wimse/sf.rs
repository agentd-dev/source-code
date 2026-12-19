// SPDX-License-Identifier: AGPL-3.0-only
//! **Structured Field Values** (RFC 8941), as far as `Signature-Input`,
//! `Signature` and `Content-Digest` need: Dictionaries whose members are
//! Items or Inner Lists, each with Parameters; bare Integers, Decimals,
//! Strings, Tokens, Byte Sequences and Booleans.
//!
//! Parsing follows RFC 8941 §4.2 (strict: a field that does not parse is
//! refused whole, never partly read); serialisation follows §4.1, so a
//! value parsed and serialised again is its canonical form — which is
//! exactly what an RFC 9421 `@signature-params` line is (RFC 9421 §2.3).

use crate::b64;

/// The longest field value parsed: a `Signature-Input`, `Signature` or
/// `Content-Digest` agentd reads is refused whole past it, before a byte
/// of it is parsed. One WIMSE signature's input is a few hundred bytes.
pub const MAX_FIELD_BYTES: usize = 8 * 1024;

/// The most members a Dictionary, parameters an item and items an Inner
/// List may have; past any of them the field is refused whole.
pub const MAX_MEMBERS: usize = 64;

/// A bare item.
#[derive(Debug, Clone, PartialEq)]
pub enum Bare {
    Integer(i64),
    /// A Decimal, kept as its text (never used for a decision here).
    Decimal(String),
    String(String),
    Token(String),
    Bytes(Vec<u8>),
    Boolean(bool),
}

/// Parameters, in order; keys are unique (a later one replaces an earlier,
/// RFC 8941 §4.2.3.2).
pub type Params = Vec<(String, Bare)>;

/// An item or an inner list, with its parameters.
#[derive(Debug, Clone, PartialEq)]
pub enum Member {
    Item(Bare, Params),
    InnerList(Vec<(Bare, Params)>, Params),
}

/// A Dictionary, in order; keys unique (a later one replaces an earlier).
pub type Dictionary = Vec<(String, Member)>;

/// The value of parameter `key`, if present.
pub fn param<'a>(params: &'a Params, key: &str) -> Option<&'a Bare> {
    params.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
}

type R<T> = Result<T, String>;

impl P<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn sp(&mut self) {
        while self.peek() == Some(b' ') {
            self.i += 1;
        }
    }
    fn ows(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.i += 1;
        }
    }
    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn key(&mut self) -> R<String> {
        let start = self.i;
        match self.peek() {
            Some(c) if c.is_ascii_lowercase() || c == b'*' => self.i += 1,
            _ => return Err("a key starts with a lowercase letter or *".into()),
        }
        while let Some(c) = self.peek() {
            if c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || matches!(c, b'_' | b'-' | b'.' | b'*')
            {
                self.i += 1;
            } else {
                break;
            }
        }
        Ok(String::from_utf8_lossy(&self.s[start..self.i]).into_owned())
    }

    fn params(&mut self) -> R<Params> {
        let mut out: Params = Vec::new();
        let mut parsed = 0;
        while self.eat(b';') {
            parsed += 1;
            if parsed > MAX_MEMBERS {
                return Err(format!("more than {MAX_MEMBERS} parameters"));
            }
            self.sp();
            let k = self.key()?;
            let v = if self.eat(b'=') {
                self.bare()?
            } else {
                Bare::Boolean(true)
            };
            if let Some(slot) = out.iter_mut().find(|(kk, _)| *kk == k) {
                slot.1 = v;
            } else {
                out.push((k, v));
            }
        }
        Ok(out)
    }

    fn bare(&mut self) -> R<Bare> {
        match self.peek() {
            Some(b'-') | Some(b'0'..=b'9') => self.number(),
            Some(b'"') => self.string(),
            Some(b':') => self.bytes(),
            Some(b'?') => self.boolean(),
            Some(c) if c.is_ascii_alphabetic() || c == b'*' => self.token(),
            _ => Err("not a bare item".into()),
        }
    }

    fn number(&mut self) -> R<Bare> {
        let start = self.i;
        self.eat(b'-');
        let int_start = self.i;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.i += 1;
        }
        let int_len = self.i - int_start;
        if int_len == 0 {
            return Err("a number has no digits".into());
        }
        if self.eat(b'.') {
            if int_len > 12 {
                return Err("a decimal's integer part is too long".into());
            }
            let f = self.i;
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.i += 1;
            }
            let fl = self.i - f;
            if fl == 0 || fl > 3 {
                return Err("a decimal has 1 to 3 fractional digits".into());
            }
            return Ok(Bare::Decimal(
                String::from_utf8_lossy(&self.s[start..self.i]).into_owned(),
            ));
        }
        if int_len > 15 {
            return Err("an integer has at most 15 digits".into());
        }
        let text = std::str::from_utf8(&self.s[start..self.i]).map_err(|e| e.to_string())?;
        text.parse::<i64>()
            .map(Bare::Integer)
            .map_err(|e| e.to_string())
    }

    fn string(&mut self) -> R<Bare> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let Some(c) = self.peek() else {
                return Err("an unterminated string".into());
            };
            self.i += 1;
            match c {
                b'\\' => match self.peek() {
                    Some(e @ (b'"' | b'\\')) => {
                        self.i += 1;
                        out.push(e as char);
                    }
                    _ => return Err("a string escapes only \" and \\".into()),
                },
                b'"' => return Ok(Bare::String(out)),
                0x20..=0x7e => out.push(c as char),
                _ => return Err("a string holds printable ASCII only".into()),
            }
        }
    }

    fn token(&mut self) -> R<Bare> {
        let start = self.i;
        self.i += 1;
        while let Some(c) = self.peek() {
            if tchar(c) || matches!(c, b':' | b'/') {
                self.i += 1;
            } else {
                break;
            }
        }
        Ok(Bare::Token(
            String::from_utf8_lossy(&self.s[start..self.i]).into_owned(),
        ))
    }

    fn bytes(&mut self) -> R<Bare> {
        self.i += 1;
        let start = self.i;
        while let Some(c) = self.peek() {
            if c == b':' {
                break;
            }
            if !(c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')) {
                return Err("a byte sequence is base64".into());
            }
            self.i += 1;
        }
        if !self.eat(b':') {
            return Err("an unterminated byte sequence".into());
        }
        let text = std::str::from_utf8(&self.s[start..self.i - 1]).map_err(|e| e.to_string())?;
        b64::std_decode(text)
            .map(Bare::Bytes)
            .map_err(|e| format!("a byte sequence is not base64: {e}"))
    }

    fn boolean(&mut self) -> R<Bare> {
        self.i += 1;
        match self.peek() {
            Some(b'1') => {
                self.i += 1;
                Ok(Bare::Boolean(true))
            }
            Some(b'0') => {
                self.i += 1;
                Ok(Bare::Boolean(false))
            }
            _ => Err("a boolean is ?0 or ?1".into()),
        }
    }

    fn item_or_inner(&mut self) -> R<Member> {
        if self.eat(b'(') {
            let mut items = Vec::new();
            loop {
                self.sp();
                if self.eat(b')') {
                    let p = self.params()?;
                    return Ok(Member::InnerList(items, p));
                }
                if items.len() >= MAX_MEMBERS {
                    return Err(format!("an inner list of more than {MAX_MEMBERS} items"));
                }
                let b = self.bare()?;
                let p = self.params()?;
                items.push((b, p));
                match self.peek() {
                    Some(b' ') | Some(b')') => {}
                    _ => return Err("an inner list's items are separated by spaces".into()),
                }
            }
        }
        let b = self.bare()?;
        let p = self.params()?;
        Ok(Member::Item(b, p))
    }
}

fn tchar(c: u8) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Parse a Dictionary field value (field lines already combined with
/// `, `).
pub fn parse_dictionary(s: &str) -> R<Dictionary> {
    if s.len() > MAX_FIELD_BYTES {
        return Err(format!(
            "a field value of more than {MAX_FIELD_BYTES} bytes"
        ));
    }
    let mut p = P {
        s: s.as_bytes(),
        i: 0,
    };
    p.sp();
    let mut out: Dictionary = Vec::new();
    if p.peek().is_none() {
        return Ok(out);
    }
    let mut parsed = 0;
    loop {
        parsed += 1;
        if parsed > MAX_MEMBERS {
            return Err(format!("a dictionary of more than {MAX_MEMBERS} members"));
        }
        let k = p.key()?;
        let m = if p.eat(b'=') {
            p.item_or_inner()?
        } else {
            Member::Item(Bare::Boolean(true), p.params()?)
        };
        if let Some(slot) = out.iter_mut().find(|(kk, _)| *kk == k) {
            slot.1 = m;
        } else {
            out.push((k, m));
        }
        p.ows();
        if p.peek().is_none() {
            return Ok(out);
        }
        if !p.eat(b',') {
            return Err("dictionary members are separated by commas".into());
        }
        p.ows();
        if p.peek().is_none() {
            return Err("a trailing comma".into());
        }
    }
}

/// A Decimal as RFC 8941 §4.1.5 serialises it: no leading zeros in the
/// integer part, the fraction's trailing zeros dropped but one digit kept,
/// and no sign on zero.
fn ser_decimal(d: &str) -> String {
    let (neg, rest) = match d.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, d),
    };
    let (int, frac) = rest.split_once('.').unwrap_or((rest, "0"));
    let int = int.trim_start_matches('0');
    let int = if int.is_empty() { "0" } else { int };
    let frac = frac.trim_end_matches('0');
    let frac = if frac.is_empty() { "0" } else { frac };
    let zero = int == "0" && frac == "0";
    format!("{}{int}.{frac}", if neg && !zero { "-" } else { "" })
}

/// Serialise a bare item (RFC 8941 §4.1.3).
pub fn ser_bare(b: &Bare) -> String {
    match b {
        Bare::Integer(i) => i.to_string(),
        Bare::Decimal(d) => ser_decimal(d),
        Bare::String(s) => {
            let mut out = String::with_capacity(s.len() + 2);
            out.push('"');
            for c in s.chars() {
                if c == '"' || c == '\\' {
                    out.push('\\');
                }
                out.push(c);
            }
            out.push('"');
            out
        }
        Bare::Token(t) => t.clone(),
        Bare::Bytes(b) => format!(":{}:", b64::std_pad(b)),
        Bare::Boolean(true) => "?1".into(),
        Bare::Boolean(false) => "?0".into(),
    }
}

/// Serialise parameters (RFC 8941 §4.1.1.2): a true Boolean is the bare
/// key.
pub fn ser_params(p: &Params) -> String {
    let mut out = String::new();
    for (k, v) in p {
        out.push(';');
        out.push_str(k);
        if *v != Bare::Boolean(true) {
            out.push('=');
            out.push_str(&ser_bare(v));
        }
    }
    out
}

/// Serialise an inner list with its parameters.
pub fn ser_inner_list(items: &[(Bare, Params)], p: &Params) -> String {
    let inner: Vec<String> = items
        .iter()
        .map(|(b, pp)| format!("{}{}", ser_bare(b), ser_params(pp)))
        .collect();
    format!("({}){}", inner.join(" "), ser_params(p))
}

/// Whether `s` is a valid sf-string's content (printable ASCII).
pub fn is_sf_string(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A field past the size bound, or a dictionary past the member bound,
    /// is refused whole — and fast: deduplicating members was quadratic,
    /// and 400 KB of them took the reviewer's bench 24 s.
    #[test]
    fn a_huge_or_crowded_field_is_refused_before_it_is_parsed() {
        let many: Vec<String> = (0..40_000).map(|i| format!("k{i}=1")).collect();
        let big = many.join(", ");
        let t = std::time::Instant::now();
        assert!(parse_dictionary(&big).is_err());
        assert!(t.elapsed() < std::time::Duration::from_millis(50));
        // Within the byte bound, members are counted too.
        let crowded: Vec<String> = (0..MAX_MEMBERS + 1).map(|i| format!("k{i}=1")).collect();
        assert!(
            parse_dictionary(&crowded.join(","))
                .unwrap_err()
                .contains("members")
        );
        let ok: Vec<String> = (0..MAX_MEMBERS).map(|i| format!("k{i}=1")).collect();
        assert_eq!(parse_dictionary(&ok.join(",")).unwrap().len(), MAX_MEMBERS);
        // So are parameters and inner-list items.
        let params: String = (0..MAX_MEMBERS + 1).map(|i| format!(";p{i}")).collect();
        assert!(parse_dictionary(&format!("a=1{params}")).is_err());
        let items: Vec<String> = (0..MAX_MEMBERS + 1).map(|i| format!("\"{i}\"")).collect();
        assert!(parse_dictionary(&format!("a=({})", items.join(" "))).is_err());
        // A repeated key, however often, is within the same bounds.
        let dup = vec!["a=1"; MAX_MEMBERS + 1].join(",");
        assert!(parse_dictionary(&dup).is_err());
    }

    #[test]
    fn a_decimal_serialises_canonically() {
        for (text, want) in [
            ("1.500", "1.5"),
            ("007.25", "7.25"),
            ("0.0", "0.0"),
            ("-0.000", "0.0"),
            ("-12.010", "-12.01"),
            ("3.1", "3.1"),
        ] {
            let d = parse_dictionary(&format!("a={text}")).unwrap();
            let Member::Item(b, _) = &d[0].1 else {
                panic!()
            };
            assert_eq!(ser_bare(b), want, "{text}");
        }
    }

    #[test]
    fn signature_input_parses_and_serialises_canonically() {
        let v = r#"sig1=("@method" "@path";req "x");created=1795000000;expires=1795000300;nonce="n";tag="wimse-workload-to-workload";wimse-aud="https://a";wimse-sign-response, sig2=("@method");keyid="k""#;
        let d = parse_dictionary(v).unwrap();
        assert_eq!(d.len(), 2);
        let Member::InnerList(items, p) = &d[0].1 else {
            panic!()
        };
        assert_eq!(items[1].0, Bare::String("@path".into()));
        assert_eq!(param(&items[1].1, "req"), Some(&Bare::Boolean(true)));
        assert_eq!(param(p, "created"), Some(&Bare::Integer(1_795_000_000)));
        assert_eq!(param(p, "wimse-sign-response"), Some(&Bare::Boolean(true)));
        assert_eq!(
            ser_inner_list(items, p),
            r#"("@method" "@path";req "x");created=1795000000;expires=1795000300;nonce="n";tag="wimse-workload-to-workload";wimse-aud="https://a";wimse-sign-response"#
        );
    }

    #[test]
    fn byte_sequences_booleans_and_escapes() {
        let d = parse_dictionary(
            r#"sha-256=:uJC3qmCc7n6/6w4N2I0vAfj1cd/hTOAhxLEYXmPbNno=:, b=?0, s="a\"b\\c""#,
        )
        .unwrap();
        assert!(matches!(&d[0].1, Member::Item(Bare::Bytes(b), _) if b.len() == 32));
        assert_eq!(d[1].1, Member::Item(Bare::Boolean(false), vec![]));
        assert_eq!(d[2].1, Member::Item(Bare::String("a\"b\\c".into()), vec![]));
        assert_eq!(ser_bare(&Bare::String("a\"b\\c".into())), r#""a\"b\\c""#);
        assert_eq!(
            ser_params(&vec![("f".into(), Bare::Boolean(false))]),
            ";f=?0"
        );
    }

    #[test]
    fn malformed_fields_are_refused_whole() {
        for bad in [
            "A=1",
            "a=(\"x\"\"y\")",
            "a=\"unterminated",
            "a=:not base64!:",
            "a=1,",
            "a=1 b=2",
            "a=?2",
            "a=\"\u{1}\"",
            "a=1234567890123456",
            "a=\"\\x\"",
        ] {
            assert!(parse_dictionary(bad).is_err(), "{bad}");
        }
        assert!(parse_dictionary("").unwrap().is_empty());
    }

    #[test]
    fn a_repeated_key_keeps_the_last() {
        let d = parse_dictionary("a=1, b=2, a=3").unwrap();
        assert_eq!(d.len(), 2);
        assert_eq!(d[0], ("a".into(), Member::Item(Bare::Integer(3), vec![])));
    }
}
