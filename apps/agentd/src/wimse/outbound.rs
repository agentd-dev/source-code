// SPDX-License-Identifier: AGPL-3.0-only
//! **Outbound** (RFC 0060 §4): agentd as the caller. An endpoint whose
//! `auth.kind` is `wimse` gets a [`WimseSigner`], the
//! [`RequestSigner`](crate::mcp::http::RequestSigner) every transport already
//! calls per request — the MCP transport, the model dial, an `http` step and
//! the MCP registry client — and an A2A peer gets its WPT per request
//! through [`per_request`].
//!
//! Per request: the current identity (refused, unsent, when there is none
//! or it has expired — creds §9.5: a key is not used past its WIT's `exp`),
//! then
//! - **http-signature**: `Workload-Identity-Token`, `Content-Digest` for a
//!   body, and a signature over the method, the path and query and every
//!   profile header the request carries — an `Authorization` another layer
//!   set among them — created now, expiring in a minute, a fresh 128-bit
//!   nonce, `wimse-aud`, and `wimse-sign-response` when configured;
//! - **wpt**: `Workload-Identity-Token` and `Authorization: WPT <jwt>`, the
//!   WPT bound to a `Txn-Token` the request carries (`tth`).
//!
//! The answer: with `sign_response`, a missing or bad signature fails the
//! call; without it, an absent signature is fine and a present one is still
//! verified (http-signature §3.3). A streamed answer cannot carry a
//! `Content-Digest`, so a peer asked to sign one refuses
//! (`wimse-signed-response-unavailable`), and that is said plainly:
//! `sign_response` is for calls answered whole.
//!
//! Nothing here logs, returns or traces the WIT, the key, a WPT or a
//! signature: an error names the workload and the reason only.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use crate::mcp::http::{Incoming, Outgoing, RequestSigner};

use super::httpsig::{self, Policy, RequestSigning, Response, Target};
use super::identity::{Identity, IdentitySource};
use crate::config::WimseSpec;
use crate::config::settings::wimse::{Proof, Wimse, WimseIdentity};

/// The problem type a peer answers when it cannot sign a streamed answer.
pub const SIGNED_RESPONSE_UNAVAILABLE: &str = "wimse-signed-response-unavailable";

/// How long a new Workload API source is waited for before its first use.
const FIRST_IDENTITY_WAIT: Duration = Duration::from_secs(10);

/// The identity sources of this process, one per configured identity, so
/// every endpoint signing with `wimse.identity` shares one file watch or one
/// Workload API stream.
static SOURCES: OnceLock<Mutex<HashMap<String, Arc<IdentitySource>>>> = OnceLock::new();

/// The source for `id`, opened on first use. With `bundles`, a Workload API
/// source streams the trust bundles too.
pub(crate) fn source(id: &WimseIdentity, bundles: bool) -> Result<Arc<IdentitySource>, String> {
    let key = format!(
        "{}{}",
        serde_json::to_string(id).map_err(|e| e.to_string())?,
        if bundles { "+bundles" } else { "" }
    );
    let map = SOURCES.get_or_init(Mutex::default);
    let mut held = map.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(s) = held.get(&key) {
        return Ok(Arc::clone(s));
    }
    let s = Arc::new(IdentitySource::from_config(
        id,
        bundles,
        Some(super::forwarding_observer()),
    )?);
    if let IdentitySource::WorkloadApi(api) = &*s {
        // The first request after start would otherwise find nothing yet;
        // a source that does not answer is refused below, per request.
        let _ = api.wait_ready(FIRST_IDENTITY_WAIT);
    }
    held.insert(key, Arc::clone(&s));
    Ok(s)
}

/// The signer of one endpoint's `auth.kind: wimse` block.
pub struct WimseSigner {
    /// The credential target (`mcp:<name>`, `http:<name>`, …), what a
    /// refusal is reported under.
    target: String,
    spec: WimseSpec,
    source: Arc<IdentitySource>,
}

impl std::fmt::Debug for WimseSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WimseSigner")
            .field("target", &self.target)
            .field("proof", &self.spec.proof)
            .finish_non_exhaustive()
    }
}

/// Build the signer for a `kind: wimse` spec.
pub fn signer(spec: &WimseSpec, target: &str) -> Result<Arc<WimseSigner>, String> {
    let bundles = spec
        .trust_domains
        .iter()
        .any(|t| t.keys == crate::config::settings::wimse::WORKLOAD_API);
    let source = source(&spec.identity, bundles).map_err(|e| format!("{target}: {e}"))?;
    Ok(Arc::new(WimseSigner {
        target: target.to_string(),
        spec: spec.clone(),
        source,
    }))
}

/// `path` without its query, and the query.
fn split_target(target: &str) -> (&str, Option<&str>) {
    let target = target.split('#').next().unwrap_or(target);
    match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    }
}

/// A header's value among `headers` (case-insensitive).
fn header<'a>(headers: &[(&'a str, &'a str)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| *v)
}

impl WimseSigner {
    /// The identity to sign with now, or why there is none.
    fn identity(&self) -> Result<Arc<Identity>, String> {
        crate::auth::report::outcome(
            &self.target,
            self.source
                .current(super::now_s())
                .map_err(|e| format!("not sent: {e}")),
        )
    }

    /// The audience a request names: the configured one, else the target
    /// URI without query or fragment (http-signature §3.2, wpt §2).
    fn audience(&self, req: &Outgoing<'_>) -> String {
        match &self.spec.audience {
            Some(a) => a.clone(),
            None => {
                let (path, _) = split_target(req.target);
                let path = if path.is_empty() { "/" } else { path };
                format!("{}://{}{path}", req.scheme, req.authority)
            }
        }
    }

    /// The headers that prove agentd's identity on `req`.
    pub fn prove(&self, req: &Outgoing<'_>) -> Result<Vec<(String, String)>, String> {
        let id = self.identity()?;
        let now = super::now_s();
        let aud = self.audience(req);
        match self.spec.proof {
            Proof::Wpt => {
                let bound = super::wpt::Bound {
                    txn_token: header(req.headers, "txn-token"),
                    other: &[],
                };
                let wpt = super::wpt::mint(&id.wit, &id.key, &aud, now, super::PROOF_TTL_S, &bound)
                    .map_err(|e| format!("{}: WPT: {e}", self.target))?;
                Ok(vec![
                    ("Workload-Identity-Token".into(), id.wit.clone()),
                    ("Authorization".into(), format!("WPT {wpt}")),
                ])
            }
            Proof::HttpSignature => {
                let (path, query) = split_target(req.target);
                let headers: Vec<(String, String)> = req
                    .headers
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect();
                let message = httpsig::Request {
                    target: Target {
                        method: req.method,
                        scheme: req.scheme,
                        authority: req.authority,
                        path,
                        query,
                    },
                    headers: &headers,
                    body: req.body,
                };
                let signed = httpsig::sign_request(
                    &message,
                    &id.wit,
                    &id.key,
                    &RequestSigning {
                        audience: &aud,
                        sign_response: self.spec.sign_response,
                        created: now,
                        ttl: super::PROOF_TTL_S,
                    },
                )
                .map_err(|e| format!("{}: signature: {e}", self.target))?;
                Ok(signed.headers)
            }
        }
    }

    /// Check an answer to `sent` (http-signature §3.3).
    pub fn check(&self, sent: &Outgoing<'_>, answer: &Incoming<'_>) -> Result<(), String> {
        let asked = self.spec.proof == Proof::HttpSignature && self.spec.sign_response;
        let success = (200..300).contains(&answer.status);
        if !success
            && answer
                .body
                .is_some_and(|b| String::from_utf8_lossy(b).contains(SIGNED_RESPONSE_UNAVAILABLE))
        {
            return Err(format!(
                "{}: the peer cannot sign this answer ({SIGNED_RESPONSE_UNAVAILABLE}): a streamed answer carries no Content-Digest — sign_response is for calls answered whole",
                self.target
            ));
        }
        // A present signature is verified whatever the status: an error
        // answer signed wrongly is as forged as a success. Only a success
        // must be signed when one was asked for.
        let selected = httpsig::select(answer.headers)
            .map_err(|e| format!("{}: the answer's signature: {e}", self.target))?;
        if selected.is_none() {
            return if asked && success {
                Err(format!(
                    "{}: the answer is not signed, and sign_response asks that it is",
                    self.target
                ))
            } else {
                Ok(())
            };
        }
        // A WPT has no nonce an answer could echo: a signed answer to one
        // cannot be bound to it.
        if self.spec.proof != Proof::HttpSignature {
            return Ok(());
        }
        let Some(body) = answer.body else {
            return Err(format!(
                "{}: a streamed answer carries no Content-Digest, so its signature cannot be checked — sign_response is for calls answered whole",
                self.target
            ));
        };
        let sent_headers: Vec<(String, String)> = sent
            .headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let ours = httpsig::select(&sent_headers)
            .ok()
            .flatten()
            .ok_or_else(|| format!("{}: the request carried no signature", self.target))?;
        let nonce = match super::sf::param(&ours.params, "nonce") {
            Some(super::sf::Bare::String(n)) => n.clone(),
            _ => return Err(format!("{}: the request's nonce is missing", self.target)),
        };
        let (path, query) = split_target(sent.target);
        let target = Target {
            method: sent.method,
            scheme: sent.scheme,
            authority: sent.authority,
            path,
            query,
        };
        let anchors = self.anchors()?;
        let policy = Policy {
            now: super::now_s(),
            skew: self.spec.max_skew_s,
            max_lifetime: super::MAX_PROOF_LIFETIME_S,
            audiences: &[],
            algs: None,
        };
        let resp = Response {
            status: answer.status,
            headers: answer.headers,
            body,
        };
        httpsig::authenticate_response(&resp, &target, &nonce, &anchors, &policy)
            .map(|_| ())
            .map_err(|e| format!("{}: the answer's signature: {e}", self.target))
    }

    /// The trust anchors a signed answer is verified against.
    fn anchors(&self) -> Result<super::wit::Anchors, String> {
        let section = Wimse {
            trust_domains: self.spec.trust_domains.clone(),
            ..Wimse::default()
        };
        let bundles = match &*self.source {
            IdentitySource::WorkloadApi(api) => Some(api.bundles().0),
            IdentitySource::Files(_) => None,
        };
        super::identity::anchors(&section, bundles.as_ref())
            .map_err(|e| format!("{}: {e}", self.target))
    }
}

impl RequestSigner for WimseSigner {
    /// Only [`Self::sign_outgoing`] sees enough to sign: this is a request
    /// with no headers and no scheme, signed as `https`.
    fn sign(
        &self,
        method: &str,
        authority: &str,
        path: &str,
        body: &[u8],
    ) -> Result<Vec<(String, String)>, String> {
        self.prove(&Outgoing {
            scheme: "https",
            method,
            authority,
            target: path,
            headers: &[],
            body,
        })
    }

    fn sign_outgoing(&self, req: &Outgoing<'_>) -> Result<Vec<(String, String)>, String> {
        self.prove(req)
    }

    fn check_answer(&self, sent: &Outgoing<'_>, answer: &Incoming<'_>) -> Result<(), String> {
        self.check(sent, answer)
    }
}

/// Headers made afresh for each request.
pub type PerRequest = Arc<dyn Fn() -> Result<Vec<(String, String)>, String> + Send + Sync>;

/// The headers an A2A peer's every request carries (RFC 0060 §4, D2): a
/// WPT made afresh for each. The official A2A client hands agentd neither
/// the request's URL as sent nor its body — its interceptor sees the
/// method and the headers — so an A2A peer takes `proof: wpt`, which
/// covers no body, and never a signature or a signed answer.
pub fn per_request(spec: &WimseSpec, target: &str, endpoint: &str) -> Result<PerRequest, String> {
    if spec.proof != Proof::Wpt || spec.sign_response {
        return Err(format!(
            "{target}: an A2A peer takes auth.kind wimse with proof wpt only — the official A2A client does not let agentd sign the request it sends"
        ));
    }
    let signer = signer(spec, target)?;
    let url = crate::net::http::Url::parse(endpoint).map_err(|e| format!("{target}: {e}"))?;
    let scheme = if url.is_tls() { "https" } else { "http" };
    let authority = url.host_header();
    let path = url.path.clone();
    Ok(Arc::new(move || {
        signer.prove(&Outgoing {
            scheme,
            method: "POST",
            authority: &authority,
            target: &path,
            headers: &[],
            body: &[],
        })
    }))
}

#[cfg(test)]
mod tests;
