// SPDX-License-Identifier: AGPL-3.0-only
//! **Workload Identifiers** (draft-ietf-wimse-identifier-04 §4, §7.1): an
//! absolute URI `scheme://trust-domain/path` naming one workload.
//!
//! Parsing validates the identifier as it was received — before any
//! normalisation could remove evidence of prohibited syntax (§7.1):
//!
//! - an absolute URI with a scheme and an authority (`//`), the authority
//!   (the **trust domain**) non-empty and the path non-empty;
//! - no user information, no port (an empty one included), no query, no
//!   fragment;
//! - no path segment that is `.` or `..`, literally or after decoding the
//!   percent-encoded unreserved characters in it — refused before
//!   dot-segment removal would hide it;
//! - the trust domain in ASCII: an internationalised name only as A-labels
//!   (`xn--…`), never U-labels nor their percent-encoded UTF-8 (§4.3), so
//!   any byte outside ASCII, anywhere, and any `%HH` at or above `%80` in
//!   the authority is refused;
//! - at most [`MAX_LEN`] bytes: identifiers of at least 2048 bytes are
//!   accepted (§4.1, §7.1), longer ones up to this documented limit too,
//!   and beyond it refused before any other work.
//!
//! **Comparison** (§4.3, §7.1) is of whole URIs, byte for byte, after the
//! RFC 3986 §6.2.2 syntax-based normalisation: percent-encoded unreserved
//! characters are decoded (once, never repeatedly), then the scheme and the
//! host are lowercased, then every remaining percent-encoding gets
//! uppercase hex. `%2F` and every other reserved character stay encoded.
//! Dot segments have already been refused, so their removal is a no-op.
//!
//! **Policy patterns** ([`Pattern`], identifier §7.6: wildcard matching only
//! when "explicitly specified by policy"): `scheme://trust-domain/path`
//! where the scheme and the trust domain are matched whole and literally
//! (after the same normalisation) and the path is a glob with at most one
//! `*` — the same `*` the principal table's `san` and `sub` rules use
//! (`a2a::principals::glob`): any run of characters, `/` included. So
//! `spiffe://prod.example.com/billing/*` admits
//! `spiffe://prod.example.com/billing/api` and
//! `spiffe://prod.example.com/billing/eu/api`, and never a workload of
//! another trust domain.

use std::fmt;

/// The longest identifier accepted, in bytes. The draft requires at least
/// 2048 and allows refusing longer ones by an implementation-defined limit
/// (§7.1); four times the floor leaves room for deep paths and still bounds
/// the work one identifier can cause.
pub const MAX_LEN: usize = 8192;

/// Why a string is not a Workload Identifier. Each names the rule it broke.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdError {
    /// Longer than [`MAX_LEN`].
    TooLong,
    /// Empty.
    Empty,
    /// A byte outside printable ASCII (a U-label, a space, a control).
    NotAscii,
    /// No `scheme:` at the start, or a scheme with a character RFC 3986
    /// does not allow.
    Scheme,
    /// No `//authority` after the scheme.
    NoAuthority,
    /// The authority is empty.
    EmptyTrustDomain,
    /// `user@` in the authority.
    UserInfo,
    /// `:port` (or a bare `:`) in the authority.
    Port,
    /// A character not allowed in a host, or a malformed IP literal.
    TrustDomain,
    /// A percent-encoded byte at or above 0x80 in the trust domain: UTF-8,
    /// a U-label spelled another way.
    EncodedUtf8,
    /// The path is empty.
    EmptyPath,
    /// A `?query`.
    Query,
    /// A `#fragment`.
    Fragment,
    /// A `.` or `..` segment, literal or percent-encoded.
    DotSegment,
    /// A character not allowed in a path, or a `%` not followed by two hex
    /// digits.
    Path,
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            IdError::TooLong => "longer than the 8192 bytes agentd accepts",
            IdError::Empty => "empty",
            IdError::NotAscii => {
                "carries a byte outside printable ASCII (a trust domain is written in A-labels)"
            }
            IdError::Scheme => "is not an absolute URI with a scheme",
            IdError::NoAuthority => "has no authority (`scheme://trust-domain/…`)",
            IdError::EmptyTrustDomain => "has an empty trust domain",
            IdError::UserInfo => "carries user information",
            IdError::Port => "carries a port",
            IdError::TrustDomain => "has a trust domain that is not a URI host",
            IdError::EncodedUtf8 => {
                "has a trust domain with percent-encoded UTF-8 (a trust domain is written in A-labels)"
            }
            IdError::EmptyPath => "has an empty path",
            IdError::Query => "carries a query",
            IdError::Fragment => "carries a fragment",
            IdError::DotSegment => "has a `.` or `..` path segment",
            IdError::Path => "has a path with a character a URI path does not allow",
        };
        write!(f, "not a Workload Identifier: it {s}")
    }
}

impl std::error::Error for IdError {}

/// A validated Workload Identifier.
///
/// Equality, ordering and hashing are of the normalised form (§4.3), so two
/// spellings of one identifier are one value. [`as_received`] keeps the
/// spelling that arrived, for logs; everything that decides uses
/// [`normalized`].
///
/// [`as_received`]: WorkloadId::as_received
/// [`normalized`]: WorkloadId::normalized
#[derive(Clone)]
pub struct WorkloadId {
    raw: String,
    normalized: String,
    /// `normalized[..scheme_len]` is the scheme.
    scheme_len: usize,
    /// `normalized[scheme_len + 3..path_at]` is the trust domain.
    path_at: usize,
}

impl WorkloadId {
    /// Validate `s` as a Workload Identifier (§4.1–§4.3, §7.1).
    pub fn parse(s: &str) -> Result<WorkloadId, IdError> {
        let parts = split(s)?;
        let scheme = parts.scheme.to_ascii_lowercase();
        let host = normalize_component(parts.host, true);
        let path = normalize_component(parts.path, false);
        let normalized = format!("{scheme}://{host}{path}");
        Ok(WorkloadId {
            raw: s.to_string(),
            scheme_len: scheme.len(),
            path_at: scheme.len() + 3 + host.len(),
            normalized,
        })
    }

    /// The identifier as it was received.
    pub fn as_received(&self) -> &str {
        &self.raw
    }

    /// The RFC 3986 §6.2.2 normal form: what comparison and policy use.
    pub fn normalized(&self) -> &str {
        &self.normalized
    }

    /// The scheme, lowercase (`spiffe`, `wimse`, …).
    pub fn scheme(&self) -> &str {
        &self.normalized[..self.scheme_len]
    }

    /// The trust domain: the authority, normalised (lowercase, unreserved
    /// characters decoded).
    pub fn trust_domain(&self) -> &str {
        &self.normalized[self.scheme_len + 3..self.path_at]
    }

    /// The path, normalised; never empty, always starting with `/`.
    pub fn path(&self) -> &str {
        &self.normalized[self.path_at..]
    }

    /// The Workload Identifier Origin (§4.6): `scheme://trust-domain`.
    pub fn origin(&self) -> &str {
        &self.normalized[..self.path_at]
    }
}

impl PartialEq for WorkloadId {
    fn eq(&self, other: &Self) -> bool {
        self.normalized == other.normalized
    }
}
impl Eq for WorkloadId {}
impl std::hash::Hash for WorkloadId {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        self.normalized.hash(h)
    }
}
impl PartialOrd for WorkloadId {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for WorkloadId {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.normalized.cmp(&other.normalized)
    }
}
impl fmt::Debug for WorkloadId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WorkloadId({})", self.normalized)
    }
}
impl fmt::Display for WorkloadId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.normalized)
    }
}

/// Whether `a` and `b` are the same Workload Identifier (§4.3). Either one
/// invalid compares unequal: normalisation never makes an invalid
/// identifier acceptable.
pub fn same(a: &str, b: &str) -> bool {
    match (WorkloadId::parse(a), WorkloadId::parse(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Normalise a trust-domain name the way an identifier's authority is, for
/// comparison with [`WorkloadId::trust_domain`]: a configured name may be
/// written `Prod.Example.COM`. Refused when it is not a host an identifier
/// could carry.
pub fn normalize_trust_domain(name: &str) -> Result<String, IdError> {
    let probe = format!("wimse://{name}/x");
    WorkloadId::parse(&probe).map(|id| id.trust_domain().to_string())
}

/// An operator's pattern over Workload Identifiers (identifier §7.6): the
/// scheme and trust domain literally, the path a glob with at most one `*`.
#[derive(Clone, PartialEq, Eq)]
pub struct Pattern {
    /// `scheme://trust-domain`, normalised.
    origin: String,
    /// The normalised path, `*` kept.
    path: String,
}

impl Pattern {
    /// Parse a pattern. Every part must be what an identifier could carry,
    /// with one `*` allowed in the path and nowhere else.
    pub fn parse(s: &str) -> Result<Pattern, String> {
        let stars = s.matches('*').count();
        if stars > 1 {
            return Err(format!(
                "workload pattern {s:?}: at most one `*`, in the path (it matches any run of characters there)"
            ));
        }
        let parts = split(s).map_err(|e| format!("workload pattern {s:?}: {e}"))?;
        if parts.host.contains('*') || parts.scheme.contains('*') {
            return Err(format!(
                "workload pattern {s:?}: the trust domain is matched whole and literally — a `*` goes in the path"
            ));
        }
        let scheme = parts.scheme.to_ascii_lowercase();
        let host = normalize_component(parts.host, true);
        Ok(Pattern {
            origin: format!("{scheme}://{host}"),
            path: normalize_component(parts.path, false),
        })
    }

    /// Whether `id` matches: the same scheme and trust domain, and a path
    /// the glob admits.
    pub fn matches(&self, id: &WorkloadId) -> bool {
        id.origin() == self.origin && crate::wimse::glob(&self.path, id.path())
    }

    /// The trust domain the pattern names, normalised.
    pub fn trust_domain(&self) -> &str {
        self.origin
            .split_once("://")
            .map(|(_, td)| td)
            .unwrap_or("")
    }
}

impl fmt::Debug for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Pattern({}{})", self.origin, self.path)
    }
}

/// The three parts of an identifier, as written.
struct Parts<'a> {
    scheme: &'a str,
    host: &'a str,
    path: &'a str,
}

/// Validate and split `s`. A `*` is a sub-delimiter, so allowed wherever
/// one is; [`Pattern::parse`] keeps it out of everything but the path.
fn split(s: &str) -> Result<Parts<'_>, IdError> {
    if s.len() > MAX_LEN {
        return Err(IdError::TooLong);
    }
    if s.is_empty() {
        return Err(IdError::Empty);
    }
    if !s.bytes().all(|b| (0x21..0x7f).contains(&b)) {
        return Err(IdError::NotAscii);
    }
    // scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
    let colon = s.find(':').ok_or(IdError::Scheme)?;
    let scheme = &s[..colon];
    let mut sb = scheme.bytes();
    if !sb.next().is_some_and(|b| b.is_ascii_alphabetic())
        || !sb.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return Err(IdError::Scheme);
    }
    let rest = &s[colon + 1..];
    // A fragment or a query anywhere after the scheme is refused, whichever
    // comes first; neither can be part of a valid identifier.
    if rest.contains('#') {
        return Err(IdError::Fragment);
    }
    if rest.contains('?') {
        return Err(IdError::Query);
    }
    let rest = rest.strip_prefix("//").ok_or(IdError::NoAuthority)?;
    let slash = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(slash);
    if authority.contains('@') {
        return Err(IdError::UserInfo);
    }
    if authority.is_empty() {
        return Err(IdError::EmptyTrustDomain);
    }
    check_host(authority)?;
    if path.is_empty() {
        return Err(IdError::EmptyPath);
    }
    check_path(path)?;
    Ok(Parts {
        scheme,
        host: authority,
        path,
    })
}

/// RFC 3986 unreserved.
fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// RFC 3986 sub-delims.
fn sub_delim(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// The byte a `%HH` at `i` encodes, if it is well-formed.
fn pct_at(s: &[u8], i: usize) -> Option<u8> {
    let (h, l) = (hex(*s.get(i + 1)?)?, hex(*s.get(i + 2)?)?);
    Some(h << 4 | l)
}

/// The authority is a host alone: an IP literal in brackets, or a reg-name
/// (an IPv4 address is one syntactically). A `:` outside brackets is a
/// port, empty or not.
fn check_host(h: &str) -> Result<(), IdError> {
    let b = h.as_bytes();
    if let Some(inner) = h.strip_prefix('[') {
        let Some(close) = inner.find(']') else {
            return Err(IdError::TrustDomain);
        };
        if close + 2 != h.len() {
            // Something after the `]`: a port, or junk.
            return Err(if inner[close + 1..].starts_with(':') {
                IdError::Port
            } else {
                IdError::TrustDomain
            });
        }
        let lit = &inner[..close];
        let ok = !lit.is_empty()
            && lit.bytes().all(|c| {
                c.is_ascii_hexdigit() || matches!(c, b':' | b'.') || unreserved(c) || sub_delim(c)
            });
        return if ok {
            Ok(())
        } else {
            Err(IdError::TrustDomain)
        };
    }
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b':' {
            return Err(IdError::Port);
        }
        if c == b'%' {
            let v = pct_at(b, i).ok_or(IdError::TrustDomain)?;
            if v >= 0x80 {
                return Err(IdError::EncodedUtf8);
            }
            i += 3;
            continue;
        }
        if !(unreserved(c) || sub_delim(c)) {
            return Err(IdError::TrustDomain);
        }
        i += 1;
    }
    Ok(())
}

/// A path-abempty that is not empty: `/`-separated segments of pchar, none
/// of them `.` or `..` before or after decoding unreserved characters.
fn check_path(p: &str) -> Result<(), IdError> {
    debug_assert!(p.starts_with('/'));
    for seg in p[1..].split('/') {
        let b = seg.as_bytes();
        let mut decoded = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            let c = b[i];
            if c == b'%' {
                let v = pct_at(b, i).ok_or(IdError::Path)?;
                // Only unreserved characters are decoded for this check, as
                // for comparison: `%2F` is not a separator.
                decoded.push(if unreserved(v) { v } else { 0 });
                i += 3;
                continue;
            }
            if !(unreserved(c) || sub_delim(c) || matches!(c, b':' | b'@')) {
                return Err(IdError::Path);
            }
            decoded.push(c);
            i += 1;
        }
        if decoded == b"." || decoded == b".." {
            return Err(IdError::DotSegment);
        }
    }
    Ok(())
}

/// RFC 3986 §6.2.2 on one already-validated component: decode the
/// percent-encoded unreserved characters (once), lowercase the host, and
/// uppercase the hex of every percent-encoding left.
fn normalize_component(s: &str, host: bool) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'%'
            && let Some(v) = pct_at(b, i)
        {
            if unreserved(v) {
                let v = if host { v.to_ascii_lowercase() } else { v };
                out.push(v as char);
            } else {
                out.push('%');
                out.push(b[i + 1].to_ascii_uppercase() as char);
                out.push(b[i + 2].to_ascii_uppercase() as char);
            }
            i += 3;
            continue;
        }
        let c = if host { c.to_ascii_lowercase() } else { c };
        out.push(c as char);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> WorkloadId {
        WorkloadId::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }
    fn bad(s: &str) -> IdError {
        WorkloadId::parse(s).expect_err(s)
    }

    #[test]
    fn the_drafts_examples_parse() {
        for s in [
            "spiffe://incubation.example.org/ns/experimental/analytics/ingest",
            "wimse://trust.corp.example.com/workload/af3e86cb-7013-4e33-b717-11c4edd25679",
            "spiffe://prod.trust.domain/ns/prod-01/sa/foo-service",
            "wimse://trust.example.com/service/payment/instance/1234",
            "wimse://example.com/svcA",
        ] {
            let id = ok(s);
            assert_eq!(id.normalized(), s);
        }
        let id = ok("spiffe://prod.example.com/agents/triage");
        assert_eq!(id.scheme(), "spiffe");
        assert_eq!(id.trust_domain(), "prod.example.com");
        assert_eq!(id.path(), "/agents/triage");
        assert_eq!(id.origin(), "spiffe://prod.example.com");
    }

    // §4.1: an absolute URI with a non-empty authority and path.
    #[test]
    fn an_identifier_is_an_absolute_uri_with_authority_and_path() {
        assert_eq!(bad(""), IdError::Empty);
        assert_eq!(bad("/relative/path"), IdError::Scheme);
        assert_eq!(bad("1abc://td/x"), IdError::Scheme);
        assert_eq!(bad("sp ffe://td/x"), IdError::NotAscii);
        assert_eq!(bad("urn:example:x"), IdError::NoAuthority);
        assert_eq!(bad("wimse:/td/x"), IdError::NoAuthority);
        assert_eq!(bad("wimse:///x"), IdError::EmptyTrustDomain);
        assert_eq!(bad("wimse://td"), IdError::EmptyPath);
        // A path of `/` alone is a non-empty path (the draft's letter).
        ok("wimse://td/");
    }

    // §4.1, §7.1: no userinfo, port, query or fragment.
    #[test]
    fn userinfo_port_query_and_fragment_are_refused() {
        assert_eq!(bad("wimse://user@td/x"), IdError::UserInfo);
        assert_eq!(bad("wimse://@td/x"), IdError::UserInfo);
        assert_eq!(bad("wimse://td:443/x"), IdError::Port);
        assert_eq!(bad("wimse://td:/x"), IdError::Port);
        assert_eq!(bad("wimse://[::1]:8443/x"), IdError::Port);
        assert_eq!(bad("wimse://td/x?y=1"), IdError::Query);
        assert_eq!(bad("wimse://td/x?"), IdError::Query);
        assert_eq!(bad("wimse://td/x#f"), IdError::Fragment);
        assert_eq!(bad("wimse://td/x#"), IdError::Fragment);
        ok("wimse://[2001:db8::1]/x");
        ok("wimse://192.0.2.1/x");
    }

    // §4.1: no `.`/`..` segment, literal or percent-encoded, refused before
    // dot-segment removal.
    #[test]
    fn dot_segments_are_refused_literal_or_encoded() {
        for s in [
            "wimse://td/./x",
            "wimse://td/../x",
            "wimse://td/a/..",
            "wimse://td/a/.",
            "wimse://td/%2E/x",
            "wimse://td/%2e%2E/x",
            "wimse://td/.%2e/x",
        ] {
            assert_eq!(bad(s), IdError::DotSegment, "{s}");
        }
        // Not dot segments: dots inside a name, three dots, an encoded
        // slash next to a dot.
        ok("wimse://td/a.b/.../x");
        ok("wimse://td/.hidden");
        ok("wimse://td/%2E%2F");
    }

    // §4.3: A-labels only; no U-labels, no percent-encoded UTF-8.
    #[test]
    fn the_trust_domain_is_ascii() {
        ok("wimse://xn--bcher-kva.example/x");
        assert_eq!(bad("wimse://bücher.example/x"), IdError::NotAscii);
        assert_eq!(bad("wimse://b%C3%BCcher.example/x"), IdError::EncodedUtf8);
        assert_eq!(bad("wimse://td%zz/x"), IdError::TrustDomain);
        assert_eq!(bad("wimse://t<d/x"), IdError::TrustDomain);
        // Non-ASCII anywhere is not a URI.
        assert_eq!(bad("wimse://td/ü"), IdError::NotAscii);
        assert_eq!(bad("wimse://td/a%G1"), IdError::Path);
        assert_eq!(bad("wimse://td/a b"), IdError::NotAscii);
        assert_eq!(bad("wimse://td/a\"b"), IdError::Path);
    }

    // §4.1, §7.1: at least 2048 bytes accepted; a documented limit beyond.
    #[test]
    fn long_identifiers_are_accepted_to_the_limit() {
        let prefix = "wimse://example.com/";
        let at = |n: usize| format!("{prefix}{}", "a".repeat(n - prefix.len()));
        ok(&at(2048));
        ok(&at(MAX_LEN));
        assert_eq!(bad(&at(MAX_LEN + 1)), IdError::TooLong);
    }

    // §4.3, §7.1: RFC 3986 §6.2.2 normalisation, then a byte comparison.
    #[test]
    fn comparison_normalises_syntax_and_nothing_else() {
        assert!(same("WIMSE://Example.COM/svcA", "wimse://example.com/svcA"));
        // Percent-encoded unreserved characters are decoded before case
        // normalisation: %41 is `A`, which in the host lowercases to `a`.
        assert!(same("wimse://ex%41mple.com/x", "wimse://example.com/x"));
        assert!(same("wimse://td/%7Euser", "wimse://td/~user"));
        // In the path, case is significant.
        assert!(!same("wimse://td/svcA", "wimse://td/svca"));
        // Hex case of a kept encoding does not matter.
        assert!(same("wimse://td/a%2fb", "wimse://td/a%2Fb"));
        // %2F stays encoded: it is not a separator.
        assert!(!same("wimse://td/a%2Fb", "wimse://td/a/b"));
        // Decoding happens once: %2541 is `%41` literally, not `A`.
        assert!(!same("wimse://td/%2541", "wimse://td/A"));
        assert_eq!(ok("wimse://td/%2541").path(), "/%2541");
        // Different schemes are different identifiers.
        assert!(!same("spiffe://td/x", "wimse://td/x"));
        // A trailing slash is a different path.
        assert!(!same("wimse://td/x", "wimse://td/x/"));
        // Invalid never compares equal, even to itself.
        assert!(!same("wimse://td:1/x", "wimse://td:1/x"));
        let a = ok("wimse://TD/x");
        assert_eq!(a.as_received(), "wimse://TD/x");
        assert_eq!(a, ok("wimse://td/x"));
    }

    #[test]
    fn trust_domain_names_normalise_like_identifiers() {
        assert_eq!(
            normalize_trust_domain("Prod.Example.COM").unwrap(),
            "prod.example.com"
        );
        assert!(normalize_trust_domain("td:443").is_err());
        assert!(normalize_trust_domain("").is_err());
    }

    #[test]
    fn patterns_match_the_trust_domain_whole_and_the_path_by_glob() {
        let p = Pattern::parse("spiffe://prod.example.com/billing/*").unwrap();
        assert_eq!(p.trust_domain(), "prod.example.com");
        assert!(p.matches(&ok("spiffe://prod.example.com/billing/api")));
        assert!(p.matches(&ok("spiffe://PROD.example.com/billing/eu/api")));
        assert!(!p.matches(&ok("spiffe://prod.example.com/billing")));
        assert!(!p.matches(&ok("spiffe://prod.example.com/other/billing/x")));
        assert!(!p.matches(&ok("spiffe://prod.example.com.evil/billing/x")));
        assert!(!p.matches(&ok("wimse://prod.example.com/billing/x")));
        // An exact pattern is an exact match, after normalisation.
        let exact = Pattern::parse("wimse://td/a%7eb").unwrap();
        assert!(exact.matches(&ok("wimse://td/a~b")));
        assert!(!exact.matches(&ok("wimse://td/a~bc")));
        // A star in the middle.
        let mid = Pattern::parse("wimse://td/ns/*/sa/api").unwrap();
        assert!(mid.matches(&ok("wimse://td/ns/prod/sa/api")));
        assert!(!mid.matches(&ok("wimse://td/ns/prod/sa/web")));
        // Refused patterns.
        assert!(Pattern::parse("spiffe://*.example.com/x").is_err());
        assert!(Pattern::parse("spiffe://td/*/*").is_err());
        assert!(Pattern::parse("spiffe://td:1/*").is_err());
        assert!(Pattern::parse("spiffe://td/../*").is_err());
        assert!(Pattern::parse("*://td/x").is_err());
    }
}
