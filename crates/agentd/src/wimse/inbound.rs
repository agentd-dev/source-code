// SPDX-License-Identifier: AGPL-3.0-only
//! **Inbound** (RFC 0060 §5): agentd as the callee. The A2A listener (and
//! so the AG-UI door and the operator surface) and the webhook listener
//! hand every request to one [`Verifier`] before anything else reads it.
//!
//! 1. **The proof**: a WIMSE-tagged signature, or `Authorization: WPT`.
//!    Both, or two tagged signatures, are refused; neither is
//!    [`Checked::Absent`], and the listener's other caller rules decide.
//! 2. **The WIT** against `wimse.trust_domains` — each domain's own keys,
//!    from its JWK set file or the Workload API's bundles.
//! 3. **The proof** per `wimse.proofs`, its audience one of
//!    `wimse.audiences` (never derived from `Host`), `max_skew`, and for a
//!    signature `Content-Digest` over the body as received.
//! 4. **Replay**: the nonce or `jti`, keyed by the Workload Identifier, for
//!    the proof's lifetime.
//! 5. **A failure** is answered without saying which check failed: 400 and
//!    the `wimse-signature-invalid` problem (a signature), or 401 and
//!    `WWW-Authenticate: WPT` (a WPT). The reason goes to the log alone.
//!
//! A caller that asked for a signed answer gets one made with agentd's own
//! identity ([`Verifier::sign_answer`]); a stream cannot carry one, and
//! with no identity none can be made — either is refused, never answered
//! unsigned.
//!
//! **mTLS** (mutual-tls -03): a client certificate that chains to a trust
//! domain's `ca_file` is held to the stricter rules — one URI SAN, a valid
//! identifier, of that same domain — and names its workload
//! ([`Verifier::workload_of_cert`]).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::httpsig::{self, Policy, Target};
use super::identity::IdentitySource;
use super::replay::{self, ReplayCache};
use super::wit::Anchors;
use crate::config::settings::wimse::{Proof, Wimse};

/// The RFC 9457 problem types (http-signature §3.3, RFC 0060 §5).
pub const PROBLEM_BASE: &str = "https://iana.org/assignments/http-problem-types#";
pub const SIGNATURE_INVALID: &str = "wimse-signature-invalid";
pub const RESPONSE_UNAVAILABLE: &str = "wimse-signed-response-unavailable";
pub const RESPONSE_UNSUPPORTED: &str = "wimse-signed-response-unsupported";

/// How long the trust anchors are used before the key files are read again.
const ANCHORS_TTL: Duration = Duration::from_secs(5);

/// A verified caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The Workload Identifier, normalised.
    pub workload: String,
    /// Its trust domain.
    pub trust_domain: String,
    /// `http-signature`, `wpt` or `mtls`.
    pub proof: &'static str,
    /// The request's nonce, when it asked for a signed answer
    /// (`wimse-sign-response`): what the answer echoes.
    pub sign_response: Option<String>,
    /// The proof's nonce or `jti`, not yet taken into the replay cache:
    /// [`Verifier::claim`] takes it. `None` for a certificate.
    pub replay: Option<Claim>,
}

/// A verified proof's replay entry, until it is taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    kind: replay::Proof,
    value: String,
    /// When it may be forgotten: the proof's expiry, never later than its
    /// longest lifetime allows, plus the skew.
    until: u64,
}

/// What a request's WIMSE proof came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checked {
    /// No WIMSE proof: the listener's other rules decide.
    Absent,
    Verified(Caller),
    /// Refused, by the proof it presented, and why — for the log only.
    Refused {
        proof: Proof,
        why: String,
    },
}

/// A request as received.
pub struct Received<'a> {
    pub method: &'a str,
    /// `http` or `https`: the listener's.
    pub scheme: &'a str,
    /// The `Host` the request named.
    pub authority: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    /// Every field line, names lowercase.
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
}

impl Caller {
    /// The proof a refusal of this caller is answered as.
    pub fn proof_kind(&self) -> Proof {
        if self.proof == "wpt" {
            Proof::Wpt
        } else {
            Proof::HttpSignature
        }
    }
}

impl Received<'_> {
    fn target(&self) -> Target<'_> {
        Target {
            method: self.method,
            scheme: self.scheme,
            authority: self.authority,
            path: self.path,
            query: self.query,
        }
    }
}

/// Why an answer could not be signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unsigned {
    /// A stream: it carries no `Content-Digest`.
    Streamed,
    /// agentd has no identity to sign with — none configured, or none now.
    NoIdentity(String),
}

/// One listener's (or the webhook listener's) WIMSE verifier. Shared:
/// the replay cache is the process's, so a proof replayed on the other
/// listener is refused there too.
pub struct Verifier {
    cfg: Wimse,
    replay: Arc<ReplayCache>,
    /// agentd's own identity: what a signed answer is made with, and — under
    /// `keys: workload_api` — where the bundles come from.
    own: Option<Arc<IdentitySource>>,
    /// Why `own` is absent while `wimse.identity` is set.
    own_error: Option<String>,
    anchors: Mutex<Option<(Instant, u64, Arc<Anchors>)>>,
    /// Each trust domain's WIC verifier, from its `ca_file`, and the PEM
    /// it was built from — the same bytes the TLS acceptors take
    /// ([`Verifier::ca_pems`]), read once: a bundle that rotated under one
    /// and not the other would let a certificate through the handshake
    /// that this check no longer recognises.
    #[cfg(feature = "a2a")]
    wics: Vec<(String, WicVerifier)>,
    ca_pems: Vec<Vec<u8>>,
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verifier")
            .field("trust_domains", &self.cfg.trust_domains.len())
            .finish_non_exhaustive()
    }
}

static REPLAY: std::sync::OnceLock<Arc<ReplayCache>> = std::sync::OnceLock::new();

impl Verifier {
    /// The verifier `wimse:` configures. `None` when the section names no
    /// trust domain: no caller can be verified, and none is looked for.
    pub fn new(cfg: &Wimse) -> Result<Option<Arc<Verifier>>, String> {
        if cfg.trust_domains.is_empty() && cfg.identity.is_none() {
            return Ok(None);
        }
        let (own, own_error) = match &cfg.identity {
            Some(id) => match super::outbound::source(id, cfg.wants_bundles()) {
                Ok(s) => (Some(s), None),
                Err(e) => (None, Some(e)),
            },
            None => (None, None),
        };
        let ca_pems = read_cas(cfg)?;
        #[cfg(feature = "a2a")]
        let wics = wic_verifiers(cfg, &ca_pems)?;
        let v = Verifier {
            cfg: cfg.clone(),
            replay: Arc::clone(REPLAY.get_or_init(Arc::default)),
            own,
            own_error,
            anchors: Mutex::new(None),
            #[cfg(feature = "a2a")]
            wics,
            ca_pems,
        };
        // A JWK set that does not read is the operator's to hear at start.
        v.anchors()?;
        // The identity files are read now, so the status document (and the
        // `_runtime` stream) says which identity this is from the start; one
        // that does not read is reported there and retried on use.
        if let Some(own @ IdentitySource::Files(_)) = v.own.as_deref() {
            let _ = own.current(super::now_s());
        }
        Ok(Some(Arc::new(v)))
    }

    /// The trust anchors: read again at most every few seconds, and as soon
    /// as the Workload API delivers new bundles.
    fn anchors(&self) -> Result<Arc<Anchors>, String> {
        let bundles = match self.own.as_deref() {
            Some(IdentitySource::WorkloadApi(api)) if self.cfg.wants_bundles() => {
                Some(api.bundles())
            }
            _ => None,
        };
        let generation = bundles.as_ref().map_or(0, |(_, g)| *g);
        let mut held = self.anchors.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, g, a)) = held.as_ref()
            && at.elapsed() < ANCHORS_TTL
            && *g == generation
        {
            return Ok(Arc::clone(a));
        }
        let a = Arc::new(super::identity::anchors(
            &self.cfg,
            bundles.as_ref().map(|(b, _)| b),
        )?);
        *held = Some((Instant::now(), generation, Arc::clone(&a)));
        Ok(a)
    }

    /// Whether `proof` is accepted here.
    fn accepts(&self, proof: Proof) -> bool {
        self.cfg.proofs.contains(&proof)
    }

    /// Whether WPTs are accepted (the card's `HTTPAuthSecurityScheme`).
    pub fn accepts_wpt(&self) -> bool {
        !self.cfg.trust_domains.is_empty() && self.accepts(Proof::Wpt)
    }

    /// Whether signatures are accepted (the card's extension).
    pub fn accepts_signatures(&self) -> bool {
        !self.cfg.trust_domains.is_empty() && self.accepts(Proof::HttpSignature)
    }

    /// The trust domains whose workloads may call, by name.
    pub fn trust_domains(&self) -> Vec<String> {
        self.cfg
            .trust_domains
            .iter()
            .map(|t| t.name.clone())
            .collect()
    }

    /// The trust domains' `ca_file` bundles (PEM) as read at start, for
    /// the TLS acceptors: the bytes [`Verifier::workload_of_cert`] judges
    /// by. Restart-only, like the rest of `wimse:`.
    pub fn ca_pems(&self) -> &[Vec<u8>] {
        &self.ca_pems
    }

    /// Verify `r`'s WIMSE proof, and take its nonce or `jti` into the
    /// replay cache.
    pub fn check(&self, r: &Received<'_>) -> Checked {
        match self.check_unclaimed(r) {
            Checked::Verified(c) => match self.claim(&c) {
                Ok(()) => Checked::Verified(c),
                Err(why) => Checked::Refused {
                    proof: c.proof_kind(),
                    why,
                },
            },
            other => other,
        }
    }

    /// Take a verified caller's proof into the replay cache: refused when
    /// it was presented before, or when its workload holds as many
    /// unexpired proofs as it may. Separate from the check so a listener
    /// can name the caller first, and a workload no rule names spends no
    /// room in the cache.
    pub fn claim(&self, c: &Caller) -> Result<(), String> {
        let Some(r) = &c.replay else { return Ok(()) };
        self.replay
            .take(r.kind, &c.workload, &r.value, r.until, super::now_s())
            .map_err(|e| e.to_string())
    }

    /// Verify `r`'s WIMSE proof, leaving its replay entry to
    /// [`Verifier::claim`]: a caller of this must claim it before acting.
    pub fn check_unclaimed(&self, r: &Received<'_>) -> Checked {
        let authorizations: Vec<&str> = r
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str())
            .collect();
        let wpt = authorizations.iter().any(|a| {
            a.trim()
                .split_once(char::is_whitespace)
                .is_some_and(|(s, _)| s.eq_ignore_ascii_case("WPT"))
        });
        // Parsed once, here, and bounded (`sf::MAX_FIELD_BYTES`): this runs
        // for anyone who sends a `Signature-Input`, before any WIT check.
        let signature = match httpsig::select(r.headers) {
            Ok(s) => s,
            // Two tagged signatures, or fields that do not parse while a
            // WIMSE signature may be among them.
            Err(e) => {
                return Checked::Refused {
                    proof: Proof::HttpSignature,
                    why: e.to_string(),
                };
            }
        };
        let refused = |proof, why: String| Checked::Refused { proof, why };
        match (signature, wpt) {
            (None, false) => Checked::Absent,
            (Some(_), true) => refused(
                Proof::HttpSignature,
                "both a WIMSE signature and a WPT".into(),
            ),
            (Some(sel), false) => match self.signature(r, sel) {
                Ok(c) => Checked::Verified(c),
                Err(why) => refused(Proof::HttpSignature, why),
            },
            (None, true) => {
                if authorizations.len() != 1 {
                    return refused(Proof::Wpt, "more than one Authorization".into());
                }
                let token = authorizations[0].trim()[3..].trim();
                match self.wpt(r, token) {
                    Ok(c) => Checked::Verified(c),
                    Err(why) => refused(Proof::Wpt, why),
                }
            }
        }
    }

    fn policy(&self, now: u64) -> Policy<'static> {
        Policy {
            now,
            skew: self.cfg.max_skew.0.as_secs(),
            max_lifetime: super::MAX_PROOF_LIFETIME_S,
            audiences: &[],
            algs: None,
        }
    }

    fn signature(&self, r: &Received<'_>, sel: httpsig::Selected) -> Result<Caller, String> {
        if !self.accepts(Proof::HttpSignature) {
            return Err("http-signature is not among wimse.proofs".into());
        }
        if self.cfg.audiences.is_empty() {
            return Err("wimse.audiences names no audience a caller could name".into());
        }
        let anchors = self.anchors()?;
        let now = super::now_s();
        let policy = Policy {
            audiences: &self.cfg.audiences,
            ..self.policy(now)
        };
        let req = httpsig::Request {
            target: r.target(),
            headers: r.headers,
            body: r.body,
        };
        let (wit, v) = httpsig::authenticate_selected(&req, sel, &anchors, &policy)
            .map_err(|e| e.to_string())?;
        let id = wit.id.normalized().to_string();
        let until = v
            .expires
            .min(v.created.saturating_add(policy.max_lifetime))
            .saturating_add(policy.skew);
        Ok(Caller {
            workload: id,
            trust_domain: wit.trust_domain.clone(),
            proof: "http-signature",
            sign_response: v.sign_response.then(|| v.nonce.clone()),
            replay: Some(Claim {
                kind: replay::Proof::Signature,
                value: v.nonce,
                until,
            }),
        })
    }

    fn wpt(&self, r: &Received<'_>, token: &str) -> Result<Caller, String> {
        if !self.accepts(Proof::Wpt) {
            return Err("wpt is not among wimse.proofs".into());
        }
        if self.cfg.audiences.is_empty() {
            return Err("wimse.audiences names no audience a caller could name".into());
        }
        let anchors = self.anchors()?;
        let now = super::now_s();
        let skew = self.cfg.max_skew.0.as_secs();
        let raw = httpsig::wit_header(r.headers)
            .map_err(|e| e.to_string())?
            .ok_or("no Workload-Identity-Token")?;
        let wit = super::wit::verify(&raw, &anchors, now, skew).map_err(|e| e.to_string())?;
        let txn = r
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("txn-token"))
            .map(|(_, v)| v.as_str());
        let v = super::wpt::verify(
            token,
            &wit,
            &super::wpt::WptPolicy {
                now,
                skew,
                max_ahead: super::MAX_PROOF_LIFETIME_S,
                audiences: &self.cfg.audiences,
            },
            &super::wpt::Bound {
                txn_token: txn,
                other: &[],
            },
        )
        .map_err(|e| e.to_string())?;
        let id = wit.id.normalized().to_string();
        let until = v
            .exp
            .min(now.saturating_add(super::MAX_PROOF_LIFETIME_S))
            .saturating_add(skew);
        Ok(Caller {
            workload: id,
            trust_domain: wit.trust_domain.clone(),
            proof: "wpt",
            sign_response: None,
            replay: Some(Claim {
                kind: replay::Proof::Wpt,
                value: v.jti,
                until,
            }),
        })
    }

    /// The headers that sign an answer to `r` for `caller`, who asked for
    /// one; `body` is `None` for a stream.
    pub fn sign_answer(
        &self,
        caller: &Caller,
        r: &Received<'_>,
        status: u16,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<Vec<(String, String)>, Unsigned> {
        let Some(nonce) = &caller.sign_response else {
            return Ok(Vec::new());
        };
        let Some(body) = body else {
            return Err(Unsigned::Streamed);
        };
        let Some(own) = &self.own else {
            return Err(Unsigned::NoIdentity(
                self.own_error
                    .clone()
                    .unwrap_or_else(|| "wimse.identity is not set".into()),
            ));
        };
        let id = own
            .current(super::now_s())
            .map_err(|e| Unsigned::NoIdentity(e.to_string()))?;
        let resp = httpsig::Response {
            status,
            headers,
            body,
        };
        httpsig::sign_response(
            &resp,
            &r.target(),
            nonce,
            &id.wit,
            &id.key,
            super::now_s(),
            super::PROOF_TTL_S,
        )
        .map(|s| s.headers)
        .map_err(Unsigned::NoIdentity)
    }

    /// A client certificate chain's workload (mutual-tls -03), judged
    /// against the trust domains' `ca_file`s now:
    /// - `None` when no trust domain's CA is its issuer: it is no Workload
    ///   Identity Certificate, and the listener's other rules apply (the
    ///   handshake admitted it, so it chains to `a2a.tls.client_ca`);
    /// - `Err` when one is but it does not verify now (expired since the
    ///   handshake on a kept-alive connection, say), or breaks the
    ///   profile's rules: refused, and never judged by the ordinary
    ///   certificate rules;
    /// - the workload otherwise. The trust domain is the one its single
    ///   URI SAN names, and only that domain's CA is asked.
    #[cfg(feature = "a2a")]
    pub fn workload_of_cert(&self, chain: &[Vec<u8>]) -> Option<Result<Caller, String>> {
        self.workload_of_cert_at(chain, tokio_rustls::rustls::pki_types::UnixTime::now())
    }

    /// [`Verifier::workload_of_cert`] at `now`.
    #[cfg(feature = "a2a")]
    pub(crate) fn workload_of_cert_at(
        &self,
        chain: &[Vec<u8>],
        now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> Option<Result<Caller, String>> {
        use tokio_rustls::rustls::pki_types::CertificateDer;
        use tokio_rustls::rustls::{CertificateError, Error};
        let (leaf, rest) = chain.split_first()?;
        let end = CertificateDer::from(leaf.as_slice());
        let inter: Vec<CertificateDer<'_>> = rest
            .iter()
            .map(|c| CertificateDer::from(c.as_slice()))
            .collect();
        let verdicts: Vec<(&str, Result<(), Error>)> = self
            .wics
            .iter()
            .map(|(d, v)| {
                (
                    d.as_str(),
                    v.verify_client_cert(&end, &inter, now).map(|_| ()),
                )
            })
            .collect();
        let unknown = |e: &Error| {
            matches!(
                e,
                Error::InvalidCertificate(CertificateError::UnknownIssuer)
            )
        };
        if verdicts.iter().all(|(_, r)| r.as_ref().is_err_and(unknown)) {
            return None;
        }
        let id = crate::net::x509::parse(leaf);
        Some((|| {
            if id.uri_count != 1 {
                return Err(format!(
                    "a Workload Identity Certificate has exactly one URI SAN, this one {}",
                    id.uri_count
                ));
            }
            let uri = &id.uris[0];
            let wid = super::identifier::WorkloadId::parse(uri).map_err(|e| e.to_string())?;
            let td = wid.trust_domain();
            let mine = verdicts
                .iter()
                .find(|(d, _)| super::identifier::normalize_trust_domain(d).is_ok_and(|n| n == td));
            match mine {
                Some((_, Ok(()))) => Ok(Caller {
                    workload: wid.normalized().to_string(),
                    trust_domain: td.to_string(),
                    proof: "mtls",
                    sign_response: None,
                    replay: None,
                }),
                Some((_, Err(e))) => Err(format!(
                    "the certificate names {td} and does not verify to its CA: {e}"
                )),
                None => Err(format!(
                    "the certificate names {td}, which has no ca_file here"
                )),
            }
        })())
    }

    /// The identity's state, for `status` and health.
    pub fn status(&self) -> Value {
        let own = self.own.as_ref().map(|s| {
            let st = s.status();
            let now = super::now_s();
            json!({
                "workload": st.id,
                "expires": st.exp,
                "expired": st.exp.is_some_and(|e| e <= now),
                "generation": st.generation,
                "error": st.last_error,
            })
        });
        json!({
            "identity": own.or_else(|| self.own_error.as_ref().map(|e| json!({"error": e}))),
            "trust_domains": self.trust_domains(),
            "proofs": self.cfg.proofs.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
            "replay_cache": self.replay.len(),
        })
    }
}

/// A trust domain's check that a client certificate chains to its CA.
#[cfg(feature = "a2a")]
type WicVerifier = Arc<dyn tokio_rustls::rustls::server::danger::ClientCertVerifier>;

/// Each trust domain's `ca_file`, read once, in `trust_domains` order
/// (those with one).
fn read_cas(cfg: &Wimse) -> Result<Vec<Vec<u8>>, String> {
    cfg.trust_domains
        .iter()
        .filter_map(|td| td.ca_file.as_ref().map(|ca| (td, ca)))
        .map(|(td, ca)| {
            std::fs::read(ca)
                .map_err(|e| format!("wimse.trust_domains {}: ca_file {ca}: {e}", td.name))
        })
        .collect()
}

/// Each trust domain's verifier of its Workload Identity Certificates,
/// from `pems` ([`read_cas`]'s, in the same order).
#[cfg(feature = "a2a")]
fn wic_verifiers(cfg: &Wimse, pems: &[Vec<u8>]) -> Result<Vec<(String, WicVerifier)>, String> {
    use tokio_rustls::rustls;
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    let mut out = Vec::new();
    let with_ca = cfg.trust_domains.iter().filter(|t| t.ca_file.is_some());
    for (td, pem) in with_ca.zip(pems) {
        let bad = |e: &dyn std::fmt::Display| {
            format!(
                "wimse.trust_domains {}: ca_file {}: {e}",
                td.name,
                td.ca_file.as_deref().unwrap_or_default()
            )
        };
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls::pki_types::CertificateDer::pem_slice_iter(pem) {
            let c = c.map_err(|e| bad(&e))?;
            roots.add(c).map_err(|e| bad(&e))?;
        }
        let v = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .map_err(|e| bad(&e))?;
        out.push((td.name.clone(), v));
    }
    Ok(out)
}

/// A refusal's status, headers and body: 400 and the problem for a
/// signature, 401 and the challenge for a WPT — never the reason.
pub fn refusal(proof: Proof) -> (u16, Vec<(&'static str, String)>, Vec<u8>) {
    match proof {
        Proof::HttpSignature => problem(400, SIGNATURE_INVALID, "the WIMSE signature is invalid"),
        Proof::Wpt => (
            401,
            vec![
                ("www-authenticate", "WPT".to_string()),
                ("content-type", "application/problem+json".to_string()),
            ],
            serde_json::to_vec(&json!({
                "type": format!("{PROBLEM_BASE}{SIGNATURE_INVALID}"),
                "title": "the workload proof token is invalid",
                "status": 401,
            }))
            .unwrap_or_default(),
        ),
    }
}

/// The answer when a required signed answer cannot be made.
pub fn unsigned(why: &Unsigned) -> (u16, Vec<(&'static str, String)>, Vec<u8>) {
    match why {
        Unsigned::Streamed => problem(
            400,
            RESPONSE_UNAVAILABLE,
            "a streamed response cannot be signed",
        ),
        Unsigned::NoIdentity(_) => problem(
            501,
            RESPONSE_UNSUPPORTED,
            "this server cannot sign its responses",
        ),
    }
}

fn problem(status: u16, kind: &str, title: &str) -> (u16, Vec<(&'static str, String)>, Vec<u8>) {
    (
        status,
        vec![("content-type", "application/problem+json".to_string())],
        serde_json::to_vec(&json!({
            "type": format!("{PROBLEM_BASE}{kind}"),
            "title": title,
            "status": status,
        }))
        .unwrap_or_default(),
    )
}

/// The `wimse.refused` log line's fields: the proof, the reason, and the
/// workload the WIT claims when it can be read — never a token.
pub fn refused_line(proof: Proof, why: &str, headers: &[(String, String)]) -> Value {
    let claimed = httpsig::wit_header(headers)
        .ok()
        .flatten()
        .and_then(|w| super::wit::read_unverified(&w).ok())
        .map(|w| w.id.normalized().to_string());
    json!({"proof": proof.as_str(), "reason": why, "claimed": claimed})
}

#[cfg(test)]
mod tests;
