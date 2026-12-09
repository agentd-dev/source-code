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
    /// Each trust domain's WIC verifier, from its `ca_file`.
    #[cfg(feature = "a2a")]
    wics: Vec<(String, WicVerifier)>,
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
        #[cfg(feature = "a2a")]
        let wics = wic_verifiers(cfg)?;
        let v = Verifier {
            cfg: cfg.clone(),
            replay: Arc::clone(REPLAY.get_or_init(Arc::default)),
            own,
            own_error,
            anchors: Mutex::new(None),
            #[cfg(feature = "a2a")]
            wics,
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

    /// The trust domains' `ca_file`s, for the TLS acceptor.
    pub fn ca_files(&self) -> Vec<String> {
        self.cfg
            .trust_domains
            .iter()
            .filter_map(|t| t.ca_file.clone())
            .collect()
    }

    /// Verify `r`'s WIMSE proof.
    pub fn check(&self, r: &Received<'_>) -> Checked {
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
        self.replay
            .take(
                replay::Proof::Signature,
                &id,
                &v.nonce,
                v.expires + policy.skew,
                now,
            )
            .map_err(|e| e.to_string())?;
        Ok(Caller {
            workload: id,
            trust_domain: wit.trust_domain.clone(),
            proof: "http-signature",
            sign_response: v.sign_response.then_some(v.nonce),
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
        self.replay
            .take(replay::Proof::Wpt, &id, &v.jti, v.exp + skew, now)
            .map_err(|e| e.to_string())?;
        Ok(Caller {
            workload: id,
            trust_domain: wit.trust_domain.clone(),
            proof: "wpt",
            sign_response: None,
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

    /// A client certificate chain's workload, when its leaf chains to a
    /// trust domain's `ca_file` (mutual-tls -03): `None` when it chains to
    /// none (the listener's other certificate rules apply); `Err` when it
    /// does but breaks the profile's rules.
    #[cfg(feature = "a2a")]
    pub fn workload_of_cert(&self, chain: &[Vec<u8>]) -> Option<Result<Caller, String>> {
        use tokio_rustls::rustls::pki_types::{CertificateDer, UnixTime};
        let (leaf, rest) = chain.split_first()?;
        let end = CertificateDer::from(leaf.as_slice());
        let inter: Vec<CertificateDer<'_>> = rest
            .iter()
            .map(|c| CertificateDer::from(c.as_slice()))
            .collect();
        let (domain, _) = self
            .wics
            .iter()
            .find(|(_, v)| v.verify_client_cert(&end, &inter, UnixTime::now()).is_ok())?;
        let uris = crate::net::x509::parse(leaf).uris;
        Some((|| {
            let [uri] = uris.as_slice() else {
                return Err(format!(
                    "a Workload Identity Certificate has exactly one URI SAN, this one {}",
                    uris.len()
                ));
            };
            let id = super::identifier::WorkloadId::parse(uri).map_err(|e| e.to_string())?;
            let td =
                super::identifier::normalize_trust_domain(domain).map_err(|e| e.to_string())?;
            if id.trust_domain() != td {
                return Err(format!(
                    "the certificate chains to {td}'s CA and names {}",
                    id.trust_domain()
                ));
            }
            Ok(Caller {
                workload: id.normalized().to_string(),
                trust_domain: td,
                proof: "mtls",
                sign_response: None,
            })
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

/// Each trust domain's verifier of its Workload Identity Certificates.
#[cfg(feature = "a2a")]
fn wic_verifiers(cfg: &Wimse) -> Result<Vec<(String, WicVerifier)>, String> {
    use tokio_rustls::rustls;
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    let mut out = Vec::new();
    for td in &cfg.trust_domains {
        let Some(ca) = &td.ca_file else { continue };
        let pem = std::fs::read(ca)
            .map_err(|e| format!("wimse.trust_domains {}: ca_file {ca}: {e}", td.name))?;
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls::pki_types::CertificateDer::pem_slice_iter(&pem) {
            let c = c.map_err(|e| format!("wimse.trust_domains {}: ca_file {ca}: {e}", td.name))?;
            roots
                .add(c)
                .map_err(|e| format!("wimse.trust_domains {}: ca_file {ca}: {e}", td.name))?;
        }
        let v = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .map_err(|e| format!("wimse.trust_domains {}: ca_file {ca}: {e}", td.name))?;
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
