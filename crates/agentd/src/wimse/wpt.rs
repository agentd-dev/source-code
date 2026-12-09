// SPDX-License-Identifier: AGPL-3.0-only
//! **Workload Proof Tokens** (draft-ietf-wimse-wpt-02): a JWT signed with
//! a WIT's `cnf` key, sent as `Authorization: WPT <jwt>`.
//!
//! A WPT agentd mints carries `typ: wpt+jwt`, `alg` = the `cnf.jwk.alg`,
//! and the claims `aud` (the target URI without query or fragment, or the
//! endpoint's configured audience), `exp` (a minute), `jti` (128 random
//! bits, base64url), `wth` = base64url(SHA-256(the WIT's ASCII)), `tth`
//! for a `Txn-Token` it sends, and `oth` naming each other context token
//! it binds (header name lowercased → base64url(SHA-256(the trimmed
//! value))).
//!
//! Verifying one, after the WIT ([`super::wit::verify`]): exactly one
//! `Authorization` field, scheme `WPT` (case-insensitive); one compact
//! JWS; `typ` `wpt+jwt`; `alg` string-equal to `cnf.jwk.alg`; the
//! signature valid under `cnf.jwk`; `aud` one of the configured audiences
//! (simple string comparison, never derived from `Host`); `exp` present,
//! not passed, and no further ahead than five minutes; `jti` present;
//! `wth` the WIT's hash; `tth` present exactly when a `Txn-Token` is and
//! matching it; every `oth` entry one the recipient understands, matching,
//! and every token the recipient will use covered by one (wpt §2). A
//! refusal is a [`WptReason`] for the log; the caller answers every one
//! with `401` and `WWW-Authenticate: WPT` (wpt §2.1). Raw WPTs are never
//! logged (wpt §3.1.5).

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::jose::{self, SigningKey};
use super::wit::Wit;

/// Why a WPT was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WptReason {
    /// No `Authorization`, or more than one field line.
    Authorization,
    /// Its scheme is not `WPT`, or the credentials are not one token68.
    Scheme,
    /// Not one compact JWS of JSON objects.
    Malformed(String),
    /// `typ` is not `wpt+jwt`.
    Typ,
    /// `alg` is not the WIT's `cnf.jwk.alg`.
    Alg,
    /// A `crit` header.
    Crit,
    /// The signature does not verify under `cnf.jwk`.
    Signature,
    /// `aud` names none of the configured audiences.
    Audience,
    /// No `exp`.
    NoExp,
    /// `exp` has passed.
    Expired,
    /// `exp` is further ahead than allowed.
    TooLong,
    /// No `jti`.
    NoJti,
    /// No `wth`, or not the WIT's hash.
    Wth,
    /// `tth` absent with a `Txn-Token`, present without one, or not its
    /// hash.
    Tth,
    /// An `oth` entry not understood, not matching, or a token used and not
    /// covered.
    Oth(String),
}

impl std::fmt::Display for WptReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WptReason::Authorization => write!(f, "not exactly one Authorization field"),
            WptReason::Scheme => write!(f, "the Authorization scheme is not WPT"),
            WptReason::Malformed(e) => write!(f, "the WPT is malformed: {e}"),
            WptReason::Typ => write!(f, "the WPT's typ is not wpt+jwt"),
            WptReason::Alg => write!(f, "the WPT's alg is not the WIT's cnf.jwk.alg"),
            WptReason::Crit => write!(f, "the WPT has a crit header"),
            WptReason::Signature => write!(f, "the WPT's signature does not verify"),
            WptReason::Audience => {
                write!(f, "the WPT's aud is not one of this workload's audiences")
            }
            WptReason::NoExp => write!(f, "the WPT has no exp"),
            WptReason::Expired => write!(f, "the WPT has expired"),
            WptReason::TooLong => write!(f, "the WPT expires too far ahead"),
            WptReason::NoJti => write!(f, "the WPT has no jti"),
            WptReason::Wth => write!(f, "the WPT's wth is not the WIT's hash"),
            WptReason::Tth => write!(f, "the WPT's tth does not bind the Txn-Token"),
            WptReason::Oth(e) => write!(f, "the WPT's oth: {e}"),
        }
    }
}

impl std::error::Error for WptReason {}

/// The WPT of an `Authorization` field: exactly one field line, scheme
/// `WPT` (case-insensitive), then one token68 (wpt §2, Figure 1).
pub fn from_authorization(headers: &[(String, String)]) -> Result<&str, WptReason> {
    let mut it = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"));
    let (Some((_, v)), None) = (it.next(), it.next()) else {
        return Err(WptReason::Authorization);
    };
    let v = v.trim();
    let (scheme, rest) = v.split_once(' ').ok_or(WptReason::Scheme)?;
    if !scheme.eq_ignore_ascii_case("WPT") {
        return Err(WptReason::Scheme);
    }
    let token = rest.trim_start_matches(' ');
    let body = token.trim_end_matches('=');
    if body.is_empty()
        || !body.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
    {
        return Err(WptReason::Scheme);
    }
    Ok(token)
}

/// Whether the message's `Authorization` is a WPT (any scheme spelling),
/// for choosing the proof.
pub fn is_wpt(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("authorization")
            && v.trim()
                .split_once(' ')
                .is_some_and(|(s, _)| s.eq_ignore_ascii_case("WPT"))
    })
}

/// What a WPT binds beyond the WIT.
#[derive(Debug, Clone, Default)]
pub struct Bound<'a> {
    /// The `Txn-Token` value sent with it.
    pub txn_token: Option<&'a str>,
    /// Other context tokens, by header name: each bound in `oth`.
    pub other: &'a [(&'a str, &'a str)],
}

/// Mint a WPT for WIT `wit` with its key `key`, for audience `aud`, valid
/// `ttl` seconds from `now`.
pub fn mint(
    wit: &str,
    key: &SigningKey,
    aud: &str,
    now: u64,
    ttl: u64,
    bound: &Bound<'_>,
) -> Result<String, String> {
    let jti = crate::b64::url_nopad(&super::random_bytes::<16>()?);
    let mut claims = json!({
        "aud": aud,
        "exp": now.saturating_add(ttl),
        "jti": jti,
        "wth": super::hash_b64(wit.as_bytes()),
    });
    if let Some(t) = bound.txn_token {
        claims["tth"] = json!(super::hash_b64(t.trim().as_bytes()));
    }
    if !bound.other.is_empty() {
        let mut oth = serde_json::Map::new();
        for (name, value) in bound.other {
            oth.insert(
                name.to_ascii_lowercase(),
                json!(super::hash_b64(value.trim().as_bytes())),
            );
        }
        claims["oth"] = Value::Object(oth);
    }
    jose::sign_compact(&json!({"typ": "wpt+jwt"}), &claims, key)
}

/// What the verifier holds a WPT to.
#[derive(Debug, Clone, Copy)]
pub struct WptPolicy<'a> {
    pub now: u64,
    pub skew: u64,
    /// The furthest ahead `exp` may be (five minutes, RFC 0060 §5).
    pub max_ahead: u64,
    pub audiences: &'a [String],
}

/// A verified WPT.
#[derive(Debug, Clone)]
pub struct VerifiedWpt {
    /// The replay key.
    pub jti: String,
    pub exp: u64,
    /// The `aud` that matched.
    pub audience: String,
}

/// Verify `wpt`, presented with the verified `wit`, binding exactly
/// `bound` (the `Txn-Token` the request carries, and the other context
/// tokens the recipient will use, by header name).
pub fn verify(
    wpt: &str,
    wit: &Wit,
    policy: &WptPolicy<'_>,
    bound: &Bound<'_>,
) -> Result<VerifiedWpt, WptReason> {
    let c = jose::split_compact(wpt).map_err(WptReason::Malformed)?;
    if !jose::typ_is(&c.header, "wpt+jwt") {
        return Err(WptReason::Typ);
    }
    if c.header["alg"].as_str() != Some(wit.cnf.alg().as_str()) {
        return Err(WptReason::Alg);
    }
    if c.header.get("crit").is_some() {
        return Err(WptReason::Crit);
    }
    if !wit.cnf.verify(c.signing_input.as_bytes(), &c.signature) {
        return Err(WptReason::Signature);
    }
    let claims = &c.claims;
    let auds: Vec<&str> = match &claims["aud"] {
        Value::String(s) => vec![s.as_str()],
        Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    let audience = auds
        .iter()
        .find(|a| policy.audiences.iter().any(|x| x == *a))
        .ok_or(WptReason::Audience)?
        .to_string();
    let exp = claims["exp"]
        .as_u64()
        .or_else(|| {
            claims["exp"]
                .as_f64()
                .filter(|f| *f >= 0.0)
                .map(|f| f as u64)
        })
        .ok_or(WptReason::NoExp)?;
    if exp.saturating_add(policy.skew) < policy.now {
        return Err(WptReason::Expired);
    }
    if exp
        > policy
            .now
            .saturating_add(policy.max_ahead)
            .saturating_add(policy.skew)
    {
        return Err(WptReason::TooLong);
    }
    let jti = claims["jti"]
        .as_str()
        .filter(|j| !j.is_empty())
        .ok_or(WptReason::NoJti)?
        .to_string();
    let hash_eq = |claim: &Value, value: &str| {
        claim.as_str().is_some_and(|h| {
            crate::sha::ct_eq(h.as_bytes(), super::hash_b64(value.as_bytes()).as_bytes())
        })
    };
    if !hash_eq(&claims["wth"], &wit.raw) {
        return Err(WptReason::Wth);
    }
    match (bound.txn_token, claims.get("tth")) {
        (None, None) => {}
        (Some(t), Some(h)) if hash_eq(h, t.trim()) => {}
        _ => return Err(WptReason::Tth),
    }
    let used: BTreeMap<String, &str> = bound
        .other
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim()))
        .collect();
    let oth = match claims.get("oth") {
        None => serde_json::Map::new(),
        Some(Value::Object(o)) => o.clone(),
        Some(_) => return Err(WptReason::Oth("not an object".into())),
    };
    for (name, h) in &oth {
        let Some(value) = used.get(name) else {
            return Err(WptReason::Oth(format!("{name:?} is not understood here")));
        };
        if !hash_eq(h, value) {
            return Err(WptReason::Oth(format!(
                "{name:?} does not match its header"
            )));
        }
    }
    if let Some(missing) = used.keys().find(|k| !oth.contains_key(*k)) {
        return Err(WptReason::Oth(format!("{missing:?} is used and not bound")));
    }
    Ok(VerifiedWpt { jti, exp, audience })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wimse::jose::{Alg, tests::key};
    use crate::wimse::wit::tests::{NOW, issuer, mint as mint_wit};

    fn aud() -> Vec<String> {
        vec!["https://svc.example.com/api".to_string()]
    }

    fn policy(a: &[String]) -> WptPolicy<'_> {
        WptPolicy {
            now: NOW,
            skew: 60,
            max_ahead: 300,
            audiences: a,
        }
    }

    fn setup(alg: Alg) -> (Wit, SigningKey) {
        let (iss, anchors) = issuer("td.example", Alg::Es256);
        let k = key(alg);
        let t = mint_wit(&iss, "wimse://td.example/caller", &k);
        (crate::wimse::wit::verify(&t, &anchors, NOW, 60).unwrap(), k)
    }

    #[test]
    fn wpts_round_trip_for_every_algorithm() {
        for alg in Alg::ALL {
            let (wit, k) = setup(alg);
            let t = mint(
                &wit.raw,
                &k,
                "https://svc.example.com/api",
                NOW,
                60,
                &Bound::default(),
            )
            .unwrap();
            let a = aud();
            let v = verify(&t, &wit, &policy(&a), &Bound::default())
                .unwrap_or_else(|e| panic!("{alg}: {e}"));
            assert_eq!(v.exp, NOW + 60);
            assert_eq!(v.audience, "https://svc.example.com/api");
            assert_eq!(crate::b64::url_decode(&v.jti).unwrap().len(), 16);
            let c = jose::split_compact(&t).unwrap();
            assert_eq!(c.header["typ"], "wpt+jwt");
            assert_eq!(c.header["alg"], alg.as_str());
            assert_eq!(c.claims["wth"], crate::wimse::hash_b64(wit.raw.as_bytes()));
        }
    }

    #[test]
    fn the_wpt_drafts_example_verifies_with_its_wits_cnf_key() {
        // draft-ietf-wimse-wpt-02 Figures 2-5: an EdDSA cnf key, aud
        // https://workload.example.com/path, exp 1745510016.
        let wpt = "eyJhbGciOiJFZERTQSIsInR5cCI6IndwdCtqd3QifQ.eyJhdWQiOiJodHRwczovL3dvcmtsb2FkLmV4YW1wbGUuY29tL3BhdGgiLCJleHAiOjE3NDU1MTAwMTYsImp0aSI6Il9fYndjNEVTQzNhY2MyTFRDMS1feCIsInd0aCI6Ilg5d2lQZ3EzamxTR3pBZWdIQ0doTk8xbEpnVWJEb0kxTWprYXQ1UUhKQjAifQ.sa5ZYHTeCx4AsurafaBJ2rrMnE7TBHBB47ZUT7yoiyz2lcGY5XAnpGPjPnzeRroJJiR7Nr_C5J7mexxrsHM3CQ";
        let wit_raw = "eyJhbGciOiJFUzI1NiIsImtpZCI6Ikp1bmUgNSIsInR5cCI6IndpdCtqd3QifQ.eyJjbmYiOnsiandrIjp7ImFsZyI6IkVkRFNBIiwiY3J2IjoiRWQyNTUxOSIsImt0eSI6Ik9LUCIsIngiOiIxQ1hYdmZsTl9MVlZzSXNZWHNVdkIwM0ptbEdXZUNIcVFWdW91Q0Y5MmJnIn19LCJleHAiOjE3NDU1MTI1MTAsImlhdCI6MTc0NTUwODkxMCwianRpIjoieC1fMUNUTDJjY2EzQ1NFNGN3Yl9sIiwic3ViIjoid2ltc2U6Ly9leGFtcGxlLmNvbS9zcGVjaWZpYy13b3JrbG9hZCJ9.ohKJ50QaW8ydALJwaA0Sz4ys3hcN_1S-aTZBytMGc3u8QWUmn5uxUDSonoZFAfZk1Ro1kR4vE_xa7mvoE37R-Q";
        let wit = crate::wimse::wit::read_unverified(wit_raw).unwrap();
        assert_eq!(wit.cnf.alg(), Alg::EdDsa);
        let a = vec!["https://workload.example.com/path".to_string()];
        let p = WptPolicy {
            now: 1_745_509_990,
            skew: 60,
            max_ahead: 300,
            audiences: &a,
        };
        let v = verify(wpt, &wit, &p, &Bound::default()).unwrap();
        assert_eq!(v.jti, "__bwc4ESC3acc2LTC1-_x");
        // The example request's Authorization field parses to it.
        let hs = vec![("Authorization".to_string(), format!("WPT {wpt}"))];
        assert_eq!(from_authorization(&hs).unwrap(), wpt);
        // And the WIT of that example verifies under the creds draft's
        // issuer key (Figure 6).
        let mut anchors = crate::wimse::wit::Anchors::new();
        anchors
            .set(
                "example.com",
                &json!({"keys": [{"kty": "EC", "kid": "June 5", "crv": "P-256",
                    "x": "kXqnA2Op7hgd4zRMbw0iFcc_hDxUxhojxOFVGjE2gks",
                    "y": "n__VndPMR021-59UAs0b9qDTFT-EZtT6xSNs_xFskLo"}]}),
            )
            .unwrap();
        crate::wimse::wit::verify(wit_raw, &anchors, 1_745_509_990, 60).unwrap();
    }

    #[test]
    fn each_rule_refuses_alone() {
        let (wit, k) = setup(Alg::Es256);
        let a = aud();
        let p = policy(&a);
        let sign = |h: Value, c: Value| jose::sign_compact(&h, &c, &k).unwrap();
        let good = || {
            json!({"aud": "https://svc.example.com/api", "exp": NOW + 60, "jti": "j1",
                   "wth": crate::wimse::hash_b64(wit.raw.as_bytes())})
        };
        let typ = || json!({"typ": "wpt+jwt"});
        let refuse = |t: &str| verify(t, &wit, &p, &Bound::default()).unwrap_err();
        verify(&sign(typ(), good()), &wit, &p, &Bound::default()).unwrap();

        assert!(matches!(refuse("x.y"), WptReason::Malformed(_)));
        assert_eq!(refuse(&sign(json!({"typ": "jwt"}), good())), WptReason::Typ);
        assert_eq!(
            refuse(&sign(json!({"typ": "wpt+jwt", "crit": ["x"]}), good())),
            WptReason::Crit
        );
        // alg string-equal to cnf.jwk.alg: a token by another key under
        // another algorithm.
        let other = key(Alg::Ed25519);
        let t = jose::sign_compact(&typ(), &good(), &other).unwrap();
        assert_eq!(refuse(&t), WptReason::Alg);
        // Same algorithm, another key.
        let t = jose::sign_compact(&typ(), &good(), &key(Alg::Es256)).unwrap();
        assert_eq!(refuse(&t), WptReason::Signature);
        let mut c = good();
        c["aud"] = json!("https://svc.example.com/api/");
        assert_eq!(refuse(&sign(typ(), c)), WptReason::Audience);
        let mut c = good();
        c["aud"] = json!(["https://other", "https://svc.example.com/api"]);
        verify(&sign(typ(), c), &wit, &p, &Bound::default()).unwrap();
        let mut c = good();
        c.as_object_mut().unwrap().remove("exp");
        assert_eq!(refuse(&sign(typ(), c)), WptReason::NoExp);
        let mut c = good();
        c["exp"] = json!(NOW - 61);
        assert_eq!(refuse(&sign(typ(), c)), WptReason::Expired);
        let mut c = good();
        c["exp"] = json!(NOW + 361);
        assert_eq!(refuse(&sign(typ(), c)), WptReason::TooLong);
        let mut c = good();
        c.as_object_mut().unwrap().remove("jti");
        assert_eq!(refuse(&sign(typ(), c)), WptReason::NoJti);
        let mut c = good();
        c["wth"] = json!(crate::wimse::hash_b64(b"another WIT"));
        assert_eq!(refuse(&sign(typ(), c)), WptReason::Wth);
        let mut c = good();
        c.as_object_mut().unwrap().remove("wth");
        assert_eq!(refuse(&sign(typ(), c)), WptReason::Wth);
    }

    #[test]
    fn tth_and_oth_bind_exactly_the_context_tokens() {
        let (wit, k) = setup(Alg::Ed25519);
        let a = aud();
        let p = policy(&a);
        let other = [("X-User-Token", " user-token ")];
        let bound = Bound {
            txn_token: Some("txn.token.value"),
            other: &other,
        };
        let t = mint(&wit.raw, &k, "https://svc.example.com/api", NOW, 60, &bound).unwrap();
        let c = jose::split_compact(&t).unwrap();
        assert_eq!(c.claims["tth"], crate::wimse::hash_b64(b"txn.token.value"));
        assert_eq!(
            c.claims["oth"]["x-user-token"],
            crate::wimse::hash_b64(b"user-token")
        );
        verify(&t, &wit, &p, &bound).unwrap();
        // A Txn-Token the WPT does not bind, or another one.
        assert_eq!(
            verify(
                &t,
                &wit,
                &p,
                &Bound {
                    txn_token: Some("other"),
                    other: &other
                }
            )
            .unwrap_err(),
            WptReason::Tth
        );
        assert_eq!(
            verify(
                &t,
                &wit,
                &p,
                &Bound {
                    txn_token: None,
                    other: &other
                }
            )
            .unwrap_err(),
            WptReason::Tth
        );
        // An oth entry the recipient does not understand.
        assert!(matches!(
            verify(
                &t,
                &wit,
                &p,
                &Bound {
                    txn_token: Some("txn.token.value"),
                    other: &[]
                }
            )
            .unwrap_err(),
            WptReason::Oth(_)
        ));
        // A token the recipient uses that the WPT does not bind.
        let plain = mint(
            &wit.raw,
            &k,
            "https://svc.example.com/api",
            NOW,
            60,
            &Bound::default(),
        )
        .unwrap();
        assert!(matches!(
            verify(
                &plain,
                &wit,
                &p,
                &Bound {
                    txn_token: None,
                    other: &other
                }
            )
            .unwrap_err(),
            WptReason::Oth(_)
        ));
        // A token that does not match its hash.
        let changed = [("x-user-token", "someone else")];
        assert!(matches!(
            verify(
                &t,
                &wit,
                &p,
                &Bound {
                    txn_token: Some("txn.token.value"),
                    other: &changed
                }
            )
            .unwrap_err(),
            WptReason::Oth(_)
        ));
    }

    #[test]
    fn the_authorization_field_is_one_wpt() {
        let one = |v: &str| vec![("authorization".to_string(), v.to_string())];
        assert_eq!(from_authorization(&one("WPT a.b.c")).unwrap(), "a.b.c");
        assert_eq!(from_authorization(&one("wpt   a.b.c")).unwrap(), "a.b.c");
        assert_eq!(
            from_authorization(&one("Bearer a.b.c")).unwrap_err(),
            WptReason::Scheme
        );
        assert_eq!(
            from_authorization(&one("WPT")).unwrap_err(),
            WptReason::Scheme
        );
        assert_eq!(
            from_authorization(&one("WPT a b")).unwrap_err(),
            WptReason::Scheme
        );
        assert_eq!(
            from_authorization(&[]).unwrap_err(),
            WptReason::Authorization
        );
        let mut two = one("WPT a.b.c");
        two.push(("Authorization".into(), "Bearer x".into()));
        assert_eq!(
            from_authorization(&two).unwrap_err(),
            WptReason::Authorization
        );
        assert!(is_wpt(&one("Wpt x")));
        assert!(!is_wpt(&one("Bearer x")));
    }
}
