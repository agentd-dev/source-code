// SPDX-License-Identifier: AGPL-3.0-only
//! **Workload Identity Tokens** (draft-ietf-wimse-workload-creds-03 §3,
//! §5.1, §5.1.3): verification against per-trust-domain anchors.
//!
//! A WIT is checked rule by rule, each refusing rather than warning:
//!
//! 1. one well-formed compact JWS whose parts are JSON objects;
//! 2. `typ` conveys `wit+jwt` (case-insensitive, `application/` optional,
//!    RFC 7515 §4.1.9);
//! 3. `alg` is an asymmetric algorithm agentd accepts ([`Alg`]); `none`
//!    and HMAC never;
//! 4. a `crit` header is refused: no extension is understood. `jku`,
//!    `jwk`, `x5u` and `x5c` are never read — nothing is fetched, and no
//!    key is taken, because a token says so (creds §9.1);
//! 5. `sub` is one valid Workload Identifier whose trust domain is
//!    configured — the trust domain picks the anchors, and only that
//!    domain's: a token signed by another domain's issuer verifies under
//!    nothing here (creds §3);
//! 6. the signature is valid under one of those keys, with a key whose
//!    algorithm is the header's; `kid` only selects among them, and with
//!    no `kid` every key whose algorithm fits is tried;
//! 7. `exp` is present and not passed (with the skew); `nbf`, when
//!    present, has arrived, and `iat`, when present, is not in the future;
//! 8. `cnf.jwk` is present, a public key, with an `alg` that is an
//!    accepted asymmetric algorithm, and fits the key.
//!
//! Claims not understood are ignored (creds §5.1.2). `iss` is kept for
//! audit only.

use std::collections::BTreeMap;

use serde_json::Value;

use super::identifier::{IdError, WorkloadId, normalize_trust_domain};
use super::jose::{self, Alg, PublicKey};

/// Why a WIT was refused. Logged; never told to the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitError {
    /// Not one compact JWS of JSON objects.
    Malformed(String),
    /// `typ` is not `wit+jwt`.
    Typ,
    /// `alg` is absent, or not one agentd accepts.
    Alg(String),
    /// A `crit` header.
    Crit,
    /// No `sub`, or not a string.
    NoSub,
    /// `sub` is not a Workload Identifier.
    Sub(IdError),
    /// `sub`'s trust domain is not one agentd trusts.
    UntrustedDomain(String),
    /// The trust domain has no key that fits the header (`kid`, `alg`).
    NoKey,
    /// No key of the trust domain verifies the signature.
    Signature,
    /// No `exp`, or not a number.
    NoExp,
    /// `exp` has passed.
    Expired,
    /// `nbf` has not arrived.
    NotYetValid,
    /// `iat` is in the future.
    IssuedInFuture,
    /// No `cnf.jwk`, or not an object.
    NoCnf,
    /// `cnf.jwk` has no `alg`, or one that is not acceptable.
    CnfAlg(String),
    /// `cnf.jwk` is not a public key for its `alg`.
    CnfKey(String),
}

impl std::fmt::Display for WitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WitError::Malformed(e) => write!(f, "the WIT is malformed: {e}"),
            WitError::Typ => write!(f, "the WIT's typ is not wit+jwt"),
            WitError::Alg(e) => write!(f, "the WIT's alg: {e}"),
            WitError::Crit => write!(f, "the WIT has a crit header"),
            WitError::NoSub => write!(f, "the WIT has no sub"),
            WitError::Sub(e) => write!(f, "the WIT's sub is {e}"),
            WitError::UntrustedDomain(td) => {
                write!(f, "the WIT's trust domain {td:?} is not a trusted one")
            }
            WitError::NoKey => write!(f, "the trust domain has no key for the WIT's kid and alg"),
            WitError::Signature => write!(f, "the WIT's signature does not verify"),
            WitError::NoExp => write!(f, "the WIT has no exp"),
            WitError::Expired => write!(f, "the WIT has expired"),
            WitError::NotYetValid => write!(f, "the WIT is not valid yet (nbf)"),
            WitError::IssuedInFuture => write!(f, "the WIT was issued in the future (iat)"),
            WitError::NoCnf => write!(f, "the WIT has no cnf.jwk"),
            WitError::CnfAlg(e) => write!(f, "the WIT's cnf.jwk alg: {e}"),
            WitError::CnfKey(e) => write!(f, "the WIT's cnf.jwk: {e}"),
        }
    }
}

impl std::error::Error for WitError {}

/// The trust anchors: each trust domain's WIT issuer keys, from a JWKS
/// file or the Workload API's bundles. A token is verified only with the
/// keys of the trust domain its `sub` names.
#[derive(Debug, Clone, Default)]
pub struct Anchors {
    domains: BTreeMap<String, Vec<PublicKey>>,
}

impl Anchors {
    pub fn new() -> Anchors {
        Anchors::default()
    }

    /// Trust `domain` with the signature keys of key set `jwks`. Replaces
    /// whatever the domain had.
    pub fn set(&mut self, domain: &str, jwks: &Value) -> Result<usize, String> {
        let td =
            normalize_trust_domain(domain).map_err(|e| format!("trust domain {domain:?}: {e}"))?;
        let keys = jose::keys_of_set(jwks);
        let n = keys.len();
        self.domains.insert(td, keys);
        Ok(n)
    }

    /// Trust `domain` with these keys.
    pub fn set_keys(&mut self, domain: &str, keys: Vec<PublicKey>) -> Result<(), String> {
        let td =
            normalize_trust_domain(domain).map_err(|e| format!("trust domain {domain:?}: {e}"))?;
        self.domains.insert(td, keys);
        Ok(())
    }

    /// The keys of `domain` (normalised), if it is trusted.
    pub fn keys(&self, domain: &str) -> Option<&[PublicKey]> {
        self.domains.get(domain).map(Vec::as_slice)
    }

    /// Whether `domain` (normalised) is trusted.
    pub fn trusts(&self, domain: &str) -> bool {
        self.domains.contains_key(domain)
    }

    /// The trusted domains.
    pub fn domains(&self) -> impl Iterator<Item = &str> {
        self.domains.keys().map(String::as_str)
    }
}

/// A verified Workload Identity Token.
#[derive(Clone)]
pub struct Wit {
    /// The token as received: the `Workload-Identity-Token` value, and
    /// what `wth` hashes. Never logged.
    pub raw: String,
    /// The workload: `sub`.
    pub id: WorkloadId,
    /// `sub`'s trust domain, normalised.
    pub trust_domain: String,
    /// The key the proof must be made with, under `cnf.jwk.alg`.
    pub cnf: PublicKey,
    pub exp: u64,
    pub iat: Option<u64>,
    pub nbf: Option<u64>,
    pub jti: Option<String>,
    pub iss: Option<String>,
}

impl std::fmt::Debug for Wit {
    /// Everything but the token itself, which is a credential's half and
    /// never formatted.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wit")
            .field("raw", &"<redacted>")
            .field("id", &self.id)
            .field("trust_domain", &self.trust_domain)
            .field("cnf", &self.cnf)
            .field("exp", &self.exp)
            .field("iat", &self.iat)
            .field("nbf", &self.nbf)
            .field("jti", &self.jti)
            .field("iss", &self.iss)
            .finish()
    }
}

/// The parts of a WIT read without checking its signature: agentd's own,
/// which it presents rather than trusts.
pub fn read_unverified(token: &str) -> Result<Wit, WitError> {
    let c = jose::split_compact(token).map_err(WitError::Malformed)?;
    header_rules(&c.header)?;
    let id = subject(&c.claims)?;
    claims_of(token, id, &c.claims)
}

/// Verify `token` against `anchors` at `now` with `skew` seconds of
/// tolerance on every time check.
pub fn verify(token: &str, anchors: &Anchors, now: u64, skew: u64) -> Result<Wit, WitError> {
    let c = jose::split_compact(token).map_err(WitError::Malformed)?;
    let alg = header_rules(&c.header)?;
    let id = subject(&c.claims)?;
    let td = id.trust_domain().to_string();
    let keys = anchors
        .keys(&td)
        .ok_or_else(|| WitError::UntrustedDomain(td.clone()))?;
    let kid = c.header["kid"].as_str();
    let candidates: Vec<&PublicKey> = keys
        .iter()
        .filter(|k| k.alg() == alg && kid.is_none_or(|kid| k.kid() == Some(kid)))
        .collect();
    if candidates.is_empty() {
        return Err(WitError::NoKey);
    }
    if !candidates
        .iter()
        .any(|k| k.verify(c.signing_input.as_bytes(), &c.signature))
    {
        return Err(WitError::Signature);
    }
    let wit = claims_of(token, id, &c.claims)?;
    if wit.exp.saturating_add(skew) < now {
        return Err(WitError::Expired);
    }
    if wit.nbf.is_some_and(|nbf| nbf > now.saturating_add(skew)) {
        return Err(WitError::NotYetValid);
    }
    if wit.iat.is_some_and(|iat| iat > now.saturating_add(skew)) {
        return Err(WitError::IssuedInFuture);
    }
    Ok(wit)
}

/// `typ`, `alg`, `crit`; the algorithm the signature is to be checked
/// under.
fn header_rules(h: &Value) -> Result<Alg, WitError> {
    if !jose::typ_is(h, "wit+jwt") {
        return Err(WitError::Typ);
    }
    let alg = h["alg"]
        .as_str()
        .ok_or_else(|| WitError::Alg("absent".into()))?;
    let alg = Alg::parse(alg).map_err(WitError::Alg)?;
    if h.get("crit").is_some() {
        return Err(WitError::Crit);
    }
    Ok(alg)
}

fn subject(claims: &Value) -> Result<WorkloadId, WitError> {
    let sub = claims["sub"].as_str().ok_or(WitError::NoSub)?;
    WorkloadId::parse(sub).map_err(WitError::Sub)
}

/// A NumericDate claim, when present: an integer, or a number whose whole
/// part is taken.
fn date(claims: &Value, name: &str) -> Result<Option<u64>, WitError> {
    match claims.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .or_else(|| v.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64))
            .map(Some)
            .ok_or_else(|| WitError::Malformed(format!("{name} is not a NumericDate"))),
    }
}

fn claims_of(token: &str, id: WorkloadId, c: &Value) -> Result<Wit, WitError> {
    let exp = date(c, "exp")?.ok_or(WitError::NoExp)?;
    let jwk = c["cnf"]["jwk"]
        .as_object()
        .map(|o| Value::Object(o.clone()))
        .ok_or(WitError::NoCnf)?;
    let alg = jwk["alg"]
        .as_str()
        .ok_or_else(|| WitError::CnfAlg("absent".into()))?;
    let alg = Alg::parse(alg).map_err(WitError::CnfAlg)?;
    let cnf = PublicKey::from_jwk(&jwk, alg).map_err(WitError::CnfKey)?;
    Ok(Wit {
        raw: token.to_string(),
        trust_domain: id.trust_domain().to_string(),
        id,
        cnf,
        exp,
        iat: date(c, "iat")?,
        nbf: date(c, "nbf")?,
        jti: c["jti"].as_str().map(str::to_string),
        iss: c["iss"].as_str().map(str::to_string),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::wimse::jose::tests::key;
    use crate::wimse::jose::{SigningKey, sign_compact};
    use serde_json::json;

    pub(crate) const NOW: u64 = 1_795_000_000;

    /// An issuer for trust domain `td` and the anchors that trust it.
    pub(crate) fn issuer(td: &str, alg: Alg) -> (SigningKey, Anchors) {
        let k = key(alg);
        let mut jwk = k.public().jwk().clone();
        jwk["kid"] = json!("issuer-1");
        let mut a = Anchors::new();
        a.set(td, &json!({ "keys": [jwk] })).unwrap();
        (k, a)
    }

    /// A WIT for `sub` with the cnf key `cnf`, signed by `iss`.
    pub(crate) fn mint(iss: &SigningKey, sub: &str, cnf: &SigningKey) -> String {
        mint_with(
            iss,
            &json!({"typ": "wit+jwt", "kid": "issuer-1"}),
            &claims(sub, cnf),
        )
    }

    pub(crate) fn claims(sub: &str, cnf: &SigningKey) -> Value {
        json!({
            "iss": "https://issuer.example",
            "sub": sub,
            "exp": NOW + 3600,
            "iat": NOW - 60,
            "jti": "wit-1",
            "cnf": { "jwk": cnf.public().jwk() },
        })
    }

    pub(crate) fn mint_with(iss: &SigningKey, header: &Value, claims: &Value) -> String {
        sign_compact(header, claims, iss).unwrap()
    }

    #[test]
    fn a_wit_verifies_under_its_own_domains_keys_for_every_algorithm() {
        for issuer_alg in Alg::ALL {
            let (iss, anchors) = issuer("prod.example.com", issuer_alg);
            for cnf_alg in [Alg::Es256, Alg::Ed25519, Alg::Ps256] {
                let cnf = key(cnf_alg);
                let t = mint(&iss, "spiffe://prod.example.com/agents/triage", &cnf);
                let w = verify(&t, &anchors, NOW, 60)
                    .unwrap_or_else(|e| panic!("{issuer_alg}/{cnf_alg}: {e}"));
                assert_eq!(w.id.normalized(), "spiffe://prod.example.com/agents/triage");
                assert_eq!(w.trust_domain, "prod.example.com");
                assert_eq!(w.cnf.alg(), cnf_alg);
                assert!(w.cnf.same_key(cnf.public()));
                assert_eq!(w.exp, NOW + 3600);
                assert_eq!(w.jti.as_deref(), Some("wit-1"));
                assert_eq!(w.iss.as_deref(), Some("https://issuer.example"));
                assert_eq!(w.raw, t);
            }
        }
    }

    fn refuse(t: &str, a: &Anchors) -> WitError {
        verify(t, a, NOW, 60).expect_err("refused")
    }

    #[test]
    fn each_rule_refuses_alone() {
        let (iss, a) = issuer("td.example", Alg::Es256);
        let cnf = key(Alg::Ed25519);
        let sub = "wimse://td.example/svc";
        let h = json!({"typ": "wit+jwt", "kid": "issuer-1"});
        let base = claims(sub, &cnf);
        let with = |f: &dyn Fn(&mut Value)| {
            let mut c = base.clone();
            f(&mut c);
            mint_with(&iss, &h, &c)
        };
        let head = |f: &dyn Fn(&mut Value)| {
            let mut hh = h.clone();
            f(&mut hh);
            mint_with(&iss, &hh, &base)
        };

        // Rule 1: well-formed.
        assert!(matches!(refuse("a.b.c", &a), WitError::Malformed(_)));
        // Rule 2: typ.
        assert_eq!(
            refuse(&head(&|h| h["typ"] = json!("JWT")), &a),
            WitError::Typ
        );
        assert_eq!(
            refuse(
                &head(&|h| {
                    h.as_object_mut().unwrap().remove("typ");
                }),
                &a
            ),
            WitError::Typ
        );
        // The media-type spelling is accepted.
        let t = head(&|h| h["typ"] = json!("application/WIT+JWT"));
        assert!(verify(&t, &a, NOW, 60).is_ok());
        // Rule 4: crit.
        assert_eq!(
            refuse(&head(&|h| h["crit"] = json!(["exp"])), &a),
            WitError::Crit
        );
        // jku/jwk/x5u/x5c are never read: an embedded key of the attacker's
        // does not help a token signed by that key.
        let attacker = key(Alg::Es256);
        let mut hh = h.clone();
        hh["jwk"] = attacker.public().jwk().clone();
        hh["jku"] = json!("https://attacker.example/jwks");
        let t = mint_with(&attacker, &hh, &base);
        assert_eq!(refuse(&t, &a), WitError::Signature);
        // Rule 5: sub.
        assert_eq!(
            refuse(
                &with(&|c| {
                    c.as_object_mut().unwrap().remove("sub");
                }),
                &a
            ),
            WitError::NoSub
        );
        assert_eq!(
            refuse(&with(&|c| c["sub"] = json!("wimse://td.example/x?q")), &a),
            WitError::Sub(IdError::Query)
        );
        assert_eq!(
            refuse(
                &with(&|c| c["sub"] = json!("wimse://other.example/svc")),
                &a
            ),
            WitError::UntrustedDomain("other.example".into())
        );
        // Rule 6: kid selects among the domain's keys only.
        assert_eq!(
            refuse(&head(&|h| h["kid"] = json!("nope")), &a),
            WitError::NoKey
        );
        let t = head(&|h| {
            h.as_object_mut().unwrap().remove("kid");
        });
        assert!(
            verify(&t, &a, NOW, 60).is_ok(),
            "no kid: every fitting key is tried"
        );
        // A token signed by another issuer's key, same kid.
        let other = key(Alg::Es256);
        assert_eq!(
            refuse(&mint_with(&other, &h, &base), &a),
            WitError::Signature
        );
        // Rule 7: exp, nbf, iat.
        assert_eq!(
            refuse(
                &with(&|c| {
                    c.as_object_mut().unwrap().remove("exp");
                }),
                &a
            ),
            WitError::NoExp
        );
        assert_eq!(
            refuse(&with(&|c| c["exp"] = json!(NOW - 61)), &a),
            WitError::Expired
        );
        assert!(verify(&with(&|c| c["exp"] = json!(NOW - 59)), &a, NOW, 60).is_ok());
        assert_eq!(
            refuse(&with(&|c| c["nbf"] = json!(NOW + 61)), &a),
            WitError::NotYetValid
        );
        assert_eq!(
            refuse(&with(&|c| c["iat"] = json!(NOW + 61)), &a),
            WitError::IssuedInFuture
        );
        // Rule 8: cnf.jwk with an acceptable alg, a public key.
        assert_eq!(
            refuse(
                &with(&|c| {
                    c.as_object_mut().unwrap().remove("cnf");
                }),
                &a
            ),
            WitError::NoCnf
        );
        let no_alg = with(&|c| {
            c["cnf"]["jwk"].as_object_mut().unwrap().remove("alg");
        });
        assert!(matches!(refuse(&no_alg, &a), WitError::CnfAlg(_)));
        assert!(matches!(
            refuse(&with(&|c| c["cnf"]["jwk"]["alg"] = json!("HS256")), &a),
            WitError::CnfAlg(_)
        ));
        assert!(matches!(
            refuse(&with(&|c| c["cnf"]["jwk"]["alg"] = json!("ES256")), &a),
            WitError::CnfKey(_)
        ));
        // Claims not understood are ignored.
        assert!(verify(&with(&|c| c["example.com/x"] = json!(1)), &a, NOW, 60).is_ok());
    }

    #[test]
    fn the_header_alg_must_be_acceptable_and_match_the_key() {
        let (iss, a) = issuer("td.example", Alg::Es256);
        let cnf = key(Alg::Es256);
        let base = claims("wimse://td.example/svc", &cnf);
        // `none`, refused before any key is looked at.
        let unsigned = format!(
            "{}.{}.AA",
            crate::b64::url_nopad(br#"{"alg":"none","typ":"wit+jwt"}"#),
            crate::b64::url_nopad(base.to_string().as_bytes())
        );
        assert!(matches!(refuse(&unsigned, &a), WitError::Alg(_)));
        // An HMAC token keyed with the issuer's public key bytes.
        let hs = format!(
            "{}.{}.AA",
            crate::b64::url_nopad(br#"{"alg":"HS256","typ":"wit+jwt"}"#),
            crate::b64::url_nopad(base.to_string().as_bytes())
        );
        assert!(matches!(refuse(&hs, &a), WitError::Alg(_)));
        // A header claiming ES384 finds no ES256 key.
        let t = mint_with(&key(Alg::Es384), &json!({"typ": "wit+jwt"}), &base);
        assert_eq!(refuse(&t, &a), WitError::NoKey);
        let _ = iss;
    }

    #[test]
    fn a_domains_keys_never_verify_another_domains_tokens() {
        // One issuer key trusted for td-a only; a token for td-b signed by it.
        let (iss, mut a) = issuer("td-a.example", Alg::Ed25519);
        a.set_keys("td-b.example", vec![key(Alg::Ed25519).public().clone()])
            .unwrap();
        let cnf = key(Alg::Ed25519);
        let t = mint(&iss, "wimse://td-b.example/svc", &cnf);
        assert_eq!(refuse(&t, &a), WitError::NoKey);
        // Even when td-b holds a key under the same kid, td-a's key is never
        // tried: the signature fails against td-b's own.
        let mut other = key(Alg::Ed25519).public().jwk().clone();
        other["kid"] = json!("issuer-1");
        a.set("td-b.example", &json!({ "keys": [other] })).unwrap();
        assert_eq!(refuse(&t, &a), WitError::Signature);
        let t = mint(&iss, "wimse://TD-A.example/svc", &cnf);
        assert!(
            verify(&t, &a, NOW, 60).is_ok(),
            "the domain is compared normalised"
        );
    }

    #[test]
    fn the_creds_drafts_example_wit_verifies_under_its_issuer_key() {
        // draft-ietf-wimse-workload-creds-03 Figures 2 and 6: an ES256
        // issuer key "June 5", cnf Ed25519, exp 1745512510.
        let wit = "eyJhbGciOiJFUzI1NiIsImtpZCI6Ikp1bmUgNSIsInR5cCI6IndpdCtqd3QifQ.eyJjbmYiOnsiandrIjp7ImFsZyI6IkVkMjU1MTkiLCJjcnYiOiJFZDI1NTE5Iiwia3R5IjoiT0tQIiwieCI6IjFDWFh2ZmxOX0xWVnNJc1lYc1V2QjAzSm1sR1dlQ0hxUVZ1b3VDRjkyYmcifX0sImV4cCI6MTc0NTUxMjUxMCwiaWF0IjoxNzQ1NTA4OTEwLCJqdGkiOiJ4LV8xQ1RMMmNjYTNDU0U0Y3diX2wiLCJzdWIiOiJ3aW1zZTovL2V4YW1wbGUuY29tL3NwZWNpZmljLXdvcmtsb2FkIn0.4kNF4FP1dshxHrFub2kRusiV9qK_xrGi0pbLG5hpOS3fR0izYZu5lPHei94TTvOvORJPT9jSVT-C6IIBattDbg";
        let mut a = Anchors::new();
        a.set(
            "example.com",
            &json!({"keys": [{"kty": "EC", "kid": "June 5", "crv": "P-256",
                "x": "kXqnA2Op7hgd4zRMbw0iFcc_hDxUxhojxOFVGjE2gks",
                "y": "n__VndPMR021-59UAs0b9qDTFT-EZtT6xSNs_xFskLo"}]}),
        )
        .unwrap();
        let w = verify(wit, &a, 1_745_510_000, 60).unwrap();
        assert_eq!(w.id.normalized(), "wimse://example.com/specific-workload");
        assert_eq!(w.cnf.alg(), Alg::Ed25519);
        assert_eq!(w.iss, None);
        assert_eq!(
            verify(wit, &a, 1_745_512_510 + 61, 60).unwrap_err(),
            WitError::Expired
        );
    }

    #[test]
    fn our_own_wit_reads_without_anchors() {
        let (iss, _) = issuer("td.example", Alg::Es256);
        let cnf = key(Alg::Es256);
        let t = mint(&iss, "wimse://td.example/me", &cnf);
        let w = read_unverified(&t).unwrap();
        assert_eq!(w.id.normalized(), "wimse://td.example/me");
        assert!(w.cnf.same_key(cnf.public()));
    }

    /// Finding 6j: a verified WIT's `Debug` printed the token.
    #[test]
    fn the_debug_form_of_a_wit_holds_no_token() {
        let (iss, a) = issuer("td.example", Alg::Es256);
        let cnf = crate::wimse::jose::tests::key(Alg::Es256);
        let t = mint(&iss, "wimse://td.example/me", &cnf);
        let w = verify(&t, &a, 1_795_000_000, 60).unwrap();
        let d = format!("{w:?}");
        assert!(
            !d.contains(&t) && !d.contains(t.split('.').nth(1).unwrap()),
            "{d}"
        );
        assert!(d.contains("wimse://td.example/me"), "{d}");
    }
}
