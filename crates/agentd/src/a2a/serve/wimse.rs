// SPDX-License-Identifier: AGPL-3.0-only
//! The listener's WIMSE layer (RFC 0060 §5): in front of every route, so
//! nothing — not the origin gate, not a JSON parse — reads a request before
//! a proof it presents is verified.
//!
//! A request with no WIMSE proof (and no Workload Identity Certificate)
//! passes untouched, and the listener's other caller rules decide. One
//! with a proof has its body read whole (within the listener's body limit)
//! so `Content-Digest` is checked over the bytes received; a verified
//! caller rides the request's [`PeerId`], which the caller check reads, and a refused one is answered here without a word of why. A
//! caller that asked for a signed answer gets one, or the problem that
//! says why it cannot — never an unsigned success.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use super::App;
use super::identity::PeerId;
use crate::wimse::inbound::{self, Caller, Checked, Received};

/// What `axum`'s `Bytes` extractor takes by default: the same ceiling.
const BODY_LIMIT: usize = 2 * 1024 * 1024;

/// The largest answer signed: a bigger one is refused rather than sent
/// unsigned.
const ANSWER_LIMIT: usize = 64 * 1024 * 1024;

fn parts_response(parts: (u16, Vec<(&'static str, String)>, Vec<u8>)) -> Response {
    let (status, headers, body) = parts;
    let mut r = (
        StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
        body,
    )
        .into_response();
    for (k, v) in headers {
        if let Ok(v) = HeaderValue::from_str(&v) {
            r.headers_mut().insert(k, v);
        }
    }
    r
}

/// Hand the caller check the verified caller, on the request's peer.
fn named(req: &mut Request, c: Caller) {
    match req.extensions_mut().get_mut::<PeerId>() {
        Some(p) => p.wimse = Some(c),
        None => {
            req.extensions_mut().insert(PeerId {
                wimse: Some(c),
                ..PeerId::default()
            });
        }
    }
}

fn presents_proof(req: &Request) -> bool {
    let h = req.headers();
    h.contains_key("signature-input")
        || h.get_all(header::AUTHORIZATION).iter().any(|v| {
            v.to_str().ok().is_some_and(|a| {
                a.trim()
                    .split_once(char::is_whitespace)
                    .is_some_and(|(s, _)| s.eq_ignore_ascii_case("WPT"))
            })
        })
}

fn field_lines(h: &axum::http::HeaderMap) -> Vec<(String, String)> {
    h.iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect()
}

pub(super) async fn layer(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    let Some(v) = app.wimse.clone() else {
        return next.run(req).await;
    };
    // A Workload Identity Certificate (mutual-tls -03).
    #[cfg(feature = "a2a")]
    let wic = match req
        .extensions()
        .get::<PeerId>()
        .filter(|p| !p.chain.is_empty())
        .and_then(|p| v.workload_of_cert(&p.chain))
    {
        None => None,
        Some(Ok(c)) => Some(c),
        Some(Err(why)) => {
            app.log.warn(
                "wimse.refused",
                serde_json::json!({"proof": "mtls", "reason": why, "claimed": null}),
            );
            return (
                StatusCode::UNAUTHORIZED,
                "the client certificate is refused",
            )
                .into_response();
        }
    };
    #[cfg(not(feature = "a2a"))]
    let wic: Option<Caller> = None;
    if !presents_proof(&req) {
        let mut req = req;
        if let Some(c) = wic {
            named(&mut req, c);
        }
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, BODY_LIMIT).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let headers = field_lines(&parts.headers);
    let authority = parts
        .headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .or_else(|| parts.uri.authority().map(|a| a.as_str()))
        .unwrap_or_default()
        .to_string();
    let method = parts.method.as_str().to_string();
    let path = parts.uri.path().to_string();
    let query = parts.uri.query().map(str::to_string);
    let received = Received {
        method: &method,
        scheme: app.scheme,
        authority: &authority,
        path: &path,
        query: query.as_deref(),
        headers: &headers,
        body: &bytes,
    };
    let caller = match v.check_unclaimed(&received) {
        Checked::Absent => None,
        Checked::Verified(c) => Some(c),
        Checked::Refused { proof, why } => {
            app.log.warn(
                "wimse.refused",
                inbound::refused_line(proof, &why, &headers),
            );
            return parts_response(inbound::refusal(proof));
        }
    };
    let caller = caller.or(wic);
    // The proof's nonce or `jti` is taken only for a workload a rule names
    // here: one with no role is refused by the caller check anyway, and
    // must spend no room in the replay cache doing so.
    if let Some(c) = &caller
        && names(&app, c, &parts.headers, parts.extensions.get::<PeerId>())
        && let Err(why) = v.claim(c)
    {
        app.log.warn(
            "wimse.refused",
            inbound::refused_line(c.proof_kind(), &why, &headers),
        );
        return parts_response(inbound::refusal(c.proof_kind()));
    }
    // A stream cannot carry Content-Digest: a caller that requires a signed
    // answer to one is refused before the request does anything.
    if caller.as_ref().is_some_and(|c| c.sign_response.is_some())
        && !answered_whole(&app, &method, &path, &bytes)
    {
        return parts_response(inbound::unsigned(&inbound::Unsigned::Streamed));
    }
    let mut req = Request::from_parts(parts, Body::from(bytes.clone()));
    if let Some(c) = &caller {
        named(&mut req, c.clone());
    }
    let resp = next.run(req).await;
    let Some(c) = caller.filter(|c| c.sign_response.is_some()) else {
        return resp;
    };
    sign(&app, &v, &c, &received, resp).await
}

/// Whether a `workload` rule names `c`, with the certificate and bearer the
/// request also brings — the evidence the caller check will see.
fn names(app: &App, c: &Caller, headers: &axum::http::HeaderMap, peer: Option<&PeerId>) -> bool {
    use crate::a2a::principals::{CertId, Evidence, Resolution, Workload};
    let ev = Evidence {
        bearer: super::identity::bearer_of(headers),
        cert: peer.filter(|p| p.presented).map(|p| CertId {
            subject: p.subject.clone(),
            sans: p.sans.clone(),
            spki_sha256: p.spki_sha256.clone(),
        }),
        ..Evidence::default()
    };
    let w = Workload {
        id: c.workload.clone(),
        trust_domain: c.trust_domain.clone(),
        proof: c.proof.to_string(),
    };
    matches!(
        app.bridge.resolver().workload_principal(&w, &ev),
        Resolution::Named(..)
    )
}

/// Whether the request is answered with one body a signature can cover:
/// a JSON-RPC request (one, never a batch) whose method is answered whole
/// ([`crate::runtime::surface::methods::answered_whole`]), or a request on any other route but a run
/// at the AG-UI door. Anything else is refused before it runs when the
/// caller asked for a signed answer — never run, then refused.
fn answered_whole(app: &App, method: &str, path: &str, body: &[u8]) -> bool {
    use crate::runtime::surface::methods;
    if app.agui.as_deref() == Some(path) {
        return method != "POST";
    }
    if path != "/" {
        return true;
    }
    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(serde_json::Value::Object(req)) => req
            .get("method")
            .and_then(serde_json::Value::as_str)
            .is_some_and(methods::answered_whole),
        _ => false,
    }
}

/// The answer to a caller who asked for a signed one: signed, or the
/// problem saying why it cannot be.
async fn sign(
    app: &App,
    v: &inbound::Verifier,
    c: &Caller,
    received: &Received<'_>,
    resp: Response,
) -> Response {
    let streamed = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|t| t.to_str().ok())
        .is_some_and(|t| t.starts_with("text/event-stream"));
    let (mut parts, body) = resp.into_parts();
    let status = parts.status.as_u16();
    let bytes = if streamed {
        None
    } else {
        match axum::body::to_bytes(body, ANSWER_LIMIT).await {
            Ok(b) => Some(b),
            Err(_) => {
                return parts_response(inbound::unsigned(&inbound::Unsigned::NoIdentity(
                    "the answer is too large to sign".into(),
                )));
            }
        }
    };
    let lines = field_lines(&parts.headers);
    match v.sign_answer(c, received, status, &lines, bytes.as_deref()) {
        Ok(added) => {
            for (k, val) in added {
                if let (Ok(k), Ok(val)) = (
                    HeaderName::from_bytes(k.to_ascii_lowercase().as_bytes()),
                    HeaderValue::from_str(&val),
                ) {
                    parts.headers.insert(k, val);
                }
            }
            Response::from_parts(parts, Body::from(bytes.unwrap_or_default()))
        }
        Err(why) => {
            app.log.warn(
                "wimse.response.unsigned",
                serde_json::json!({"workload": c.workload, "reason": format!("{why:?}")}),
            );
            parts_response(inbound::unsigned(&why))
        }
    }
}
