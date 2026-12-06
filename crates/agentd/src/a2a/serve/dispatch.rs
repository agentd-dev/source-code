// SPDX-License-Identifier: AGPL-3.0-only
//! The JSON-RPC endpoint: the host's gates in front of the SDK's router.
//!
//! The protocol is the SDK's: `a2a-server-lf`'s router parses every request,
//! checks its envelope and its `A2A-Version`, decodes its params, dispatches
//! it to agentd's handler ([`ports::RuntimePorts`]) and writes the answer,
//! errors included. What runs here is the host's: who the caller is, how
//! fast it may ask, what it may ask for — and agentd's own extension
//! methods (the feed, the operator methods), which the SDK does not know.

use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::cors::{self, allow_origin};
use super::feed::feed_stream;
#[cfg(feature = "oauth")]
use super::identity::insufficient_scope;
use super::identity::{
    Peer, PeerId, challenge, challenge_at, evidence_of, forbidden, is_session_token, json_with,
    too_many,
};
use super::{App, LivenessCheck};
use crate::a2a::Principal;
use crate::a2a::errors;
use crate::a2a::ports;
use crate::a2a::principals::{Resolution, Via};
use crate::a2a::sdk_gaps;
use crate::obs::trace::TraceContext;
use crate::runtime::surface::{
    self, Active, Ext, Route, SpecMethod, accepts_version, negotiate, owner_of,
    parse_extension_header, route_of,
};

pub(super) async fn rpc(
    State(app): State<Arc<App>>,
    axum::Extension(peer_id): axum::Extension<PeerId>,
    axum::Extension(peer): axum::Extension<Peer>,
    uri: axum::http::Uri,
    mut headers: HeaderMap,
    body: Bytes,
) -> Response {
    let allowed = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let version = version_param(uri.query(), &mut headers);
    allow_origin(
        dispatch(app, peer_id, peer, headers, body, version).await,
        allowed.as_deref(),
    )
}

/// The `A2A-Version` request parameter (A2A 1.0 §3.6.1: a client MAY send
/// the version as a request parameter instead of a header), read from the
/// POST URL's query: with no header it becomes the header the SDK and the
/// extension methods read. `Err` names the two values when the request
/// carries both and they disagree — a `VersionNotSupportedError`, answered
/// once the caller is known, as every protocol answer is.
fn version_param(query: Option<&str>, headers: &mut HeaderMap) -> Result<(), String> {
    let Some(param) = query.and_then(|q| {
        q.split('&')
            .map(|kv| kv.split_once('=').unwrap_or((kv, "")))
            .find(|(k, _)| k.eq_ignore_ascii_case("A2A-Version"))
            .map(|(_, v)| query_decoded(v).trim().to_string())
    }) else {
        return Ok(());
    };
    match headers
        .get("a2a-version")
        .map(|h| h.to_str().map(str::trim))
    {
        None => match HeaderValue::from_str(&param) {
            Ok(v) => {
                headers.insert("a2a-version", v);
                Ok(())
            }
            Err(_) => Err(format!("{param:?} (request parameter)")),
        },
        Some(Ok(h)) if h == param => Ok(()),
        Some(h) => Err(format!(
            "the A2A-Version header ({}) and request parameter ({param}) disagree",
            h.unwrap_or("?")
        )),
    }
}

/// A query component, percent-decoded (`+` is a space).
fn query_decoded(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: Option<&u8>| c.and_then(|c| (*c as char).to_digit(16));
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if hex(b.get(i + 1)).is_some() && hex(b.get(i + 2)).is_some() => {
                let (h, l) = (hex(b.get(i + 1)), hex(b.get(i + 2)));
                out.push((h.unwrap_or(0) * 16 + l.unwrap_or(0)) as u8);
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The extension handshake's answer: `resp` with the `A2A-Extensions` echo
/// naming what the request activated — set on the response head, so an SSE
/// answer carries it before its body streams.
///
/// Only an answer the handler produced is echoed — a JSON-RPC error the SDK
/// answered with included, which is an answer the handler gave — and only
/// one sent `200`: the spec's echo lists what was "successfully activated
/// for that request", and a gate's refusal activated nothing. An empty set
/// is no header rather than an empty one.
fn echoed(mut resp: Response, active: Active) -> Response {
    if resp.status() == StatusCode::OK
        && let Some(v) = active
            .echo()
            .and_then(|e| axum::http::HeaderValue::from_str(&e).ok())
    {
        resp.headers_mut().insert("a2a-extensions", v);
    }
    resp
}

/// Who is calling — the listener's one answer, for `POST /` and the AG-UI
/// door alike (RFC 0059 §4.1), so a caller is exactly as able through one as
/// through the other.
///
/// In order, each refusal final and plain JSON: the browser origin; the
/// source's failure limit (for a bearer); with `json`, the content type —
/// before a byte of the body means anything; an inbound access token's
/// check; the resolver's naming of the caller from the headers and the
/// connection alone. A caller an inbound token named is kept as an inbound
/// session, and every header an issuer forwards is captured here and dropped
/// from `headers` before anything else reads them.
pub(super) async fn authenticate(
    app: &Arc<App>,
    peer_id: &PeerId,
    peer: &Peer,
    headers: &mut HeaderMap,
    json: bool,
) -> Result<Caller, Box<Response>> {
    // A browser page on an unexpected origin must not be able to drive this
    // endpoint through a victim's browser (DNS rebinding). Checked before the
    // body is even parsed, so an unauthorised origin reaches no dispatch logic
    // — and never counted as a failure: it guesses nothing, and counting it
    // would let any web page lock the operator's own console out.
    if let Err(refused) = cors::gate(headers, &app.origins()) {
        return Err(Box::new(refused.into_response()));
    }

    // Authentication, from the headers and the connection alone: a caller
    // who is nobody gets no byte of its body parsed. ONE resolver snapshot
    // answers both who this is and what the listener's posture is, so a
    // reload landing mid-request can never pair new rules with an old
    // posture.
    let resolver = app.bridge.resolver();
    let posture = resolver.posture();
    #[cfg_attr(not(feature = "oauth"), allow(unused_mut))]
    let mut ev = evidence_of(headers, peer_id, peer);
    let rm = app.resource_metadata.as_ref().map(|r| r.url.as_str());
    let source = peer.source();
    let sessions = app
        .auth
        .sessions
        .as_deref()
        .map(|s| s as &dyn crate::a2a::principals::SessionVerifier);
    // A source past its failure limit presents no more bearers: they are
    // refused before they are checked. Checking them — throttling only the
    // ones that turned out wrong — would leave a guesser's rate untouched
    // and hand it an oracle besides: a right guess answered 200 at full
    // speed, a wrong one 429. A bearer is the only thing that can be
    // guessed; a certificate is proven in the handshake, and a request that
    // presents nothing guesses nothing, so neither is refused here — the
    // implicit operator and an `any` rule are never locked out by a flood.
    //
    // A live session token is the exception. The launched console and every
    // signed-in device send one from this host, so refusing it unchecked
    // would let any local process, or a page on an admitted origin, keep
    // the operator's console at 429 with a trickle of junk bearers. It is
    // 256 bits agentd minted, not a guessable secret, so answering "valid,
    // or 429" tells a guesser nothing it could use.
    if let Some(ip) = source
        && let Some(token) = ev.bearer.as_deref()
        && let Some(retry) = app.failures.over(ip)
        && !live_session(token, sessions)
    {
        denied(
            app,
            source,
            None,
            None,
            None,
            None,
            "auth_failures_limited",
            429,
        );
        return Err(Box::new(too_many(
            Value::Null,
            &format!("too many failed authentications from this source: retry in about {retry}s"),
            retry,
        )));
    }

    // The binding is JSON-RPC over `application/json`. Refused with an empty
    // 415 before anything is read as JSON: a `text/plain` POST is what a
    // browser may send cross-origin without a preflight, so a body that only
    // happens to parse is not a request this endpoint accepts.
    if json && !is_json(headers) {
        return Err(Box::new(StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response()));
    }

    // An inbound access token (RFC 0044 §5.9): a bearer that is no session
    // token and reads as a JWT is checked by the verifier — reading the
    // issuer's keys again, off this thread, when they are not loaded or lack
    // the token's — and the resolver reads what it found after every static
    // secret. Nothing of the token is kept but what it names.
    #[cfg(feature = "oauth")]
    let verified = match (&app.auth.inbound, ev.bearer.as_deref()) {
        (Some(inbound), Some(token))
            if posture.tokens && !is_session_token(&ev) && token.matches('.').count() == 2 =>
        {
            let checked = match inbound.verify(token, crate::a2a::inbound::For::Listener) {
                Err(crate::a2a::inbound::Refused::Keys { .. }) => {
                    let (i, t) = (Arc::clone(inbound), token.to_string());
                    tokio::task::spawn_blocking(move || {
                        i.verify_fetching(&t, crate::a2a::inbound::For::Listener)
                    })
                    .await
                    .unwrap_or_else(|e| {
                        Err(crate::a2a::inbound::Refused::NotOurs(format!(
                            "the check did not finish: {e}"
                        )))
                    })
                }
                r => r,
            };
            match checked {
                Ok(v) => {
                    ev.token = Some(Ok(crate::a2a::principals::TokenId {
                        issuer: v.issuer.clone(),
                        subject: v.subject.clone(),
                        client: v.client.clone(),
                        user: v.user,
                        principal: v.principal_id(),
                        typed: v.typed(),
                        sid: v.sid(),
                    }));
                    Some(v)
                }
                // Not a token of any issuer here: the bearer is just a bearer.
                Err(crate::a2a::inbound::Refused::NotOurs(_)) => None,
                Err(e) => {
                    denied_token(app, source, e.issuer(), e.why());
                    ev.token = Some(Err(e.why().to_string()));
                    None
                }
            }
        }
        _ => None,
    };

    let (principal, via) = match resolver.resolve(&ev, peer.is_unix(), sessions) {
        Resolution::Named(p, via) => (p, via),
        // Nothing presented: a challenge, never counted. An uncredentialed
        // browser lands here, and so does every sign-in's first request.
        Resolution::Unauthenticated { presented: false } => {
            // Refused only for being a browser: the same request without
            // `Origin` would have been the implicit operator.
            let browser = ev.origin && ev.local && posture.implicit_operator;
            denied(app, source, None, None, None, None, "unauthenticated", 401);
            return Err(Box::new(challenge_at(false, false, browser, rm)));
        }
        // A credential that failed: counted against its source, whose next
        // bearer, once it is over the limit, is refused unchecked (above).
        refused @ (Resolution::Unauthenticated { presented: true } | Resolution::NoRole) => {
            if let Some(ip) = source {
                app.failures.failed(ip);
            }
            return Err(Box::new(if refused == Resolution::NoRole {
                denied(app, source, None, None, None, None, "no_role", 403);
                forbidden(Value::Null, "no role for this identity", false)
            } else {
                denied(
                    app,
                    source,
                    None,
                    None,
                    None,
                    None,
                    "invalid_credential",
                    401,
                );
                challenge_at(true, is_session_token(&ev), false, rm)
            }));
        }
    };
    // The caller an inbound token named is kept as an inbound session for as
    // long as the token is good: the handle the work it starts acts through.
    #[cfg(feature = "oauth")]
    if via == Via::Token
        && let (Some(v), Some(sessions), Some(inbound)) =
            (&verified, &app.auth.sessions, &app.auth.inbound)
    {
        sessions.inbound_upsert(crate::a2a::oauth::InboundSession {
            sid: v.sid(),
            principal: principal.id.clone(),
            typed: v.typed(),
            role: principal.role,
            issuer: v.issuer.clone(),
            client: v.client.clone(),
            scopes: v.scopes.clone(),
            act: v.act.clone(),
            labels: principal.labels.clone(),
            expires_ms: v.exp_ms,
            token: inbound
                .keeps(&v.issuer)
                .then(|| ev.bearer.clone())
                .flatten(),
            forwarded: inbound
                .issuer(&v.issuer)
                .map(|cfg| forwarded_of(app, cfg, headers))
                .unwrap_or_default(),
            claims: v.claims.clone(),
        });
    }
    // A forwarded credential is the listener's to capture, above, and no
    // further reader's: every header an issuer forwards is dropped before
    // the request goes on, whoever sent it.
    #[cfg(feature = "oauth")]
    if let Some(inbound) = &app.auth.inbound {
        for h in inbound.forward_headers() {
            headers.remove(h.as_str());
        }
    }
    // The response carries this when the credential was a bearer, so a
    // refused caller learns its token lacks the scope rather than that it is
    // bad.
    let bearer_used = matches!(via, Via::Bearer | Via::Session | Via::Token);
    // Whose refusals are free: a principal no credential named — an `any`
    // rule's — can be anyone, so its refusals are logged like a stranger's.
    let unvouched =
        source.filter(|_| !matches!(via, Via::Bearer | Via::Session | Via::Cert | Via::Token));
    Ok(Caller {
        principal,
        via,
        ev,
        resolver,
        posture,
        #[cfg(feature = "oauth")]
        verified,
        bearer_used,
        unvouched,
        source,
        rm: rm.map(str::to_string),
    })
}

/// A caller the listener named ([`authenticate`]), with what the gates after
/// it read.
pub(super) struct Caller {
    pub principal: Principal,
    pub via: Via,
    /// What the request presented: a principal rule's `blocking_wait` reads it.
    pub ev: crate::a2a::principals::Evidence,
    /// The rules — and the posture — the caller was named under: one
    /// snapshot for the whole request.
    pub resolver: Arc<crate::a2a::Resolver>,
    pub posture: crate::runtime::surface::auth::ListenerAuth,
    /// The inbound access token the caller presented, as the verifier read it.
    #[cfg(feature = "oauth")]
    pub verified: Option<crate::a2a::inbound::Verified>,
    /// The credential was a bearer: a refusal says the token lacks reach
    /// rather than that it is bad.
    pub bearer_used: bool,
    /// The source, when the caller is one no credential named: its refusals
    /// are logged bounded, like a stranger's.
    pub unvouched: Option<std::net::IpAddr>,
    pub source: Option<std::net::IpAddr>,
    /// The protected-resource metadata URL a challenge names.
    pub rm: Option<String>,
}

/// Admission: one token per request from a principal whose rule declares a
/// rate. A refusal here is not a result — nothing reaches the runtime, so no
/// task is created and nothing is charged.
pub(super) fn admit(
    app: &App,
    caller: &Caller,
    method: Option<&str>,
    id: Value,
) -> Result<(), Box<Response>> {
    if let Err(retry) = app.rates.admit(&caller.principal) {
        let rule = caller.resolver.rule_of(&caller.principal);
        denied(
            app,
            caller.source,
            Some(&caller.principal),
            rule,
            method,
            None,
            "rate_limited",
            429,
        );
        return Err(Box::new(too_many(
            id,
            &format!(
                "rate limit for {}: retry in about {retry}s",
                caller.principal.id
            ),
            retry,
        )));
    }
    Ok(())
}

/// One POST, through the listener's gates and then the SDK.
///
/// The gates run in a fixed order, and each refusal is final and plain JSON
/// (no SSE response is ever written for a refusal):
///
/// 1. the browser origin; the source's failure limit (for a bearer);
/// 2. the content type — before a byte of the body means anything;
/// 3. who is calling, from the headers and the connection alone;
/// 4. the caller's rate;
/// 5. the extensions: what the `A2A-Extensions` header activates for the
///    method, and the refusal of an extension method whose extension it does
///    not;
/// 6. the method's authorization, the extended card's credential, and — of a
///    send or an operator method — the reach of the caller (an instance
///    child's channel, an inbound token's scopes, the op's floor and grants)
///    to the op its command DataPart or its method names;
/// 7. the answer: the SDK's router over agentd's handler — or, for agentd's
///    own extension methods, the feed or the operator method's op —
///    echoing the extensions it was given under.
///
/// The order is the point. Nothing that costs the runtime anything runs before
/// the caller is known, and a method that is no route is the SDK's `-32601`
/// for an operator and a stranger alike, before any authorization could make
/// the two answers differ. The gates read the request's `id`, `method` and a
/// send's command DataPart ([`Peek`]) and nothing else of it: a malformed
/// envelope, a wrong `A2A-Version` or bad params are the SDK's to refuse.
async fn dispatch(
    app: Arc<App>,
    peer_id: PeerId,
    peer: Peer,
    mut headers: HeaderMap,
    body: Bytes,
    version: Result<(), String>,
) -> Response {
    let caller = match authenticate(&app, &peer_id, &peer, &mut headers, true).await {
        Ok(caller) => caller,
        Err(refused) => return *refused,
    };

    // What the host reads of the request before the SDK does — its `id`,
    // its `method` and, of a send, the command it carries — and nothing else.
    // The SDK parses the request: a body that is not JSON-RPC, or a method
    // that is no route, is its to answer, for every caller alike.
    let peeked = Peek::of(&body);
    let id = peeked.id.clone();

    // Admission, from the caller's declared rate.
    if let Err(refused) = admit(&app, &caller, peeked.method.as_deref(), id.clone()) {
        return *refused;
    }
    let Caller {
        principal,
        via,
        ev,
        resolver,
        posture,
        #[cfg(feature = "oauth")]
        verified,
        bearer_used,
        unvouched,
        rm,
        ..
    } = caller;
    let rm = rm.as_deref();

    // The route table, matched exactly. A name that is no route is the SDK's
    // to refuse (`-32601`), before any gate below could make an operator's
    // answer differ from a stranger's.
    let route = peeked.method.as_deref().and_then(route_of);

    // The extensions, negotiated against what this listener serves: the
    // header is the only way one is activated, and an extension method is
    // part of its extension — calling it without declaring and activating
    // the extension is refused like any unknown method, before authorization.
    let requested = parse_extension_header(
        headers
            .get_all("a2a-extensions")
            .iter()
            .map(|v| v.as_bytes()),
    );
    let active = match route.map(|r| negotiate(&requested, &app.bridge.declared(), r)) {
        Some(Ok(active)) => active,
        Some(Err(e)) => return json_response(errors::response(id, &e)),
        None => Active::NONE,
    };

    let send = matches!(
        route,
        Some(Route::Spec(
            SpecMethod::SendMessage | SpecMethod::SendStreamingMessage
        ))
    );
    // The operator op an operator method calls: the method IS the op, so
    // the gates below hold it to everything a command naming the op was
    // held to — the op's floor and the caller's grants, an inbound token's
    // scopes.
    let operator = match route {
        Some(Route::Extension { ext_method }) => surface::operator_op_of(ext_method),
        _ => None,
    };
    // The op a send's command DataPart names, or an operator method's —
    // what the command gates below authorize. A command's envelope itself
    // (its extension, its marking, its arguments) is the runtime's to hold
    // to the command extension; an operator method's params, to the op's
    // argument schema.
    let op = match operator {
        Some(spec) => Some(spec.name.to_string()),
        None => send.then(|| peeked.op()).flatten(),
    };
    // An op the table names but nothing serves as a command — held in
    // reserve, or an operator op sent as a DataPart — is unknown to every
    // caller alike, which the runtime says (`UNKNOWN_OP`): no grant could
    // reach it, so the op gate does not answer "not permitted" for it
    // first. An operator method's op is served, by its method, and the op
    // gate holds it to the op's floor and the caller's grants.
    let unserved = operator.is_none()
        && op.as_deref().is_some_and(|op| {
            surface::is_builtin_op(op) && surface::command_envelope(op).is_none()
        });

    if let Some(route) = route {
        let name = route.name();
        // The method gate. A refusal here is NOT counted against the source:
        // the caller already proved who it is, so it guessed nothing, and a
        // source over the failure limit has every bearer refused unchecked —
        // counting an authenticated principal's refusals would let any
        // narrowed caller lock out every bearer sharing its address
        // (loopback, a NAT, a proxy), the operator's included.
        if !principal.may(name, None) {
            let rule = resolver.rule_of(&principal);
            denied(
                &app,
                unvouched,
                Some(&principal),
                rule,
                Some(name),
                op.as_deref(),
                "not_permitted",
                403,
            );
            return forbidden(
                id,
                &format!("{name} is not permitted for {}", principal.id),
                bearer_used,
            );
        }

        // The spec makes the extended card an authenticated read (§13.3): on
        // a listener that declares a scheme, a caller the scheme did not name
        // — an `any` rule, the implicit operator — is asked for a credential
        // rather than handed it. The card itself is the handler's to serve.
        if route == Route::Spec(SpecMethod::GetExtendedAgentCard)
            && posture.declares_any()
            && !matches!(via, Via::Bearer | Via::Session | Via::Cert | Via::Token)
        {
            let rule = resolver.rule_of(&principal);
            denied(
                &app,
                unvouched,
                Some(&principal),
                rule,
                Some(name),
                None,
                "unauthenticated",
                401,
            );
            return challenge_at(false, false, false, rm);
        }

        // An instance child's channel carries its reports and nothing else:
        // a request that is not one is refused, whatever it says — an op
        // that is no report included, whether a command serves it or not.
        let report = op
            .as_deref()
            .is_some_and(|o| surface::INSTANCE_OPS.iter().any(|m| m.name == o));
        if principal.instance_handle().is_some() && !report {
            denied(
                &app,
                unvouched,
                Some(&principal),
                None,
                Some(name),
                op.as_deref(),
                "not_permitted",
                403,
            );
            return forbidden(
                id,
                &format!(
                    "{} sends its reports (_instance.result, _instance.emit) and nothing else",
                    principal.id
                ),
                bearer_used,
            );
        }

        // What an inbound token's scopes let its holder use (RFC 0044 §5.9):
        // a conversation, a workflow, a command — each a skill a scope maps
        // to. A send no scope of the token reaches is a 403 naming the scopes
        // that would. A plain message is the runtime's to judge: an answer
        // to a gate of its task goes to work its scope already admitted, a
        // message an `a2a` start's `match` routes needs that workflow, and
        // one that becomes a turn needs `conversation` (RFC 0058 §6).
        #[cfg(feature = "oauth")]
        if (operator.is_some() || (send && op.is_some()))
            && let (Some(v), Some(inbound)) = (&verified, &app.auth.inbound)
        {
            let skill = skill_of(op.as_deref(), &peeked.message);
            if !inbound.covers(v, &skill) {
                let scopes = inbound.scopes_for(&v.issuer, &skill);
                denied(
                    &app,
                    None,
                    Some(&principal),
                    None,
                    Some(name),
                    op.as_deref(),
                    "insufficient_scope",
                    403,
                );
                return insufficient_scope(
                    id,
                    &format!(
                        "the token's scopes do not reach {skill}: {}",
                        if scopes.is_empty() {
                            "no scope of its issuer does".to_string()
                        } else {
                            format!("one of {} does", scopes.join(", "))
                        }
                    ),
                    &scopes,
                    rm,
                );
            }
        }

        // The command-op gate: the op's floor and the caller's grants,
        // checked before anything is created on the caller's behalf. Which
        // workflow a `workflow.run` may start is the runtime's to judge — it
        // alone holds the workflows and their start roles.
        if let Some(op) = op.as_deref()
            && !unserved
            && !principal.may_command(op)
        {
            let rule = resolver.rule_of(&principal);
            denied(
                &app,
                unvouched,
                Some(&principal),
                rule,
                Some(name),
                Some(op),
                "not_permitted",
                403,
            );
            return forbidden(
                id,
                &format!("{op} is not permitted for {}", principal.id),
                bearer_used,
            );
        }
    }

    // The version the request parameter and the header both state, when
    // they disagree: the SDK's refusal, for the request the gates passed.
    if let Err(conflict) = version {
        let id = serde_json::from_value(id).unwrap_or(a2a_types::JsonRpcId::Null);
        return refusal(id, &a2a_types::A2AError::version_not_supported(&conflict));
    }

    // The span the caller's W3C headers name: the work this request starts
    // continues it. Read here, once, for TCP and unix alike, and only ever
    // carried as correlation — every decision above was made without it.
    let trace = upstream_of(&headers);

    // Every check has passed: the answer runs, and its answer — only its
    // answer — echoes what the request activated.
    let resp = match route {
        Some(Route::Extension { ext_method }) => {
            extension_method(&app, ext_method, &headers, &body, principal, active, trace).await
        }
        _ => {
            // The caller's own principal rule may cap a blocking send's
            // wait (RFC 0058 §4.2).
            let wait = resolver.blocking_wait_of(&ev, &principal, via);
            let scope = ports::RequestScope::new(principal, via, active)
                .in_trace(trace)
                .with_blocking_wait(wait);
            #[cfg(feature = "oauth")]
            let assertion = verified.as_ref().is_some_and(|v| v.assertion);
            #[cfg(not(feature = "oauth"))]
            let assertion = false;
            let identity = Identity {
                token: via == Via::Token,
                assertion,
                resource_metadata: rm.map(str::to_string),
            };
            sdk(&app, headers, body, peeked.method, scope, identity).await
        }
    };
    echoed(resp, active)
}

/// What the host reads of a request before handing it to the SDK.
///
/// a2a-server-lf 0.5.3 has no hook that runs between parsing a request and
/// dispatching it: its `InterceptedHandler`/`CallInterceptor` is not wired
/// into the JSON-RPC router (`InterceptedHandler` does not implement
/// `RequestHandler`). So the gates that must refuse a request before any of
/// it is acted on — the method's authorization, the extended card's
/// credential, the extensions it activates and the op a command names —
/// run here, ahead of the router, and read only what they decide on. When
/// the SDK runs interceptors before dispatch, these move into one.
struct Peek {
    /// The request's `id`, for a refusal to echo: a string or an integer,
    /// else `null`.
    id: Value,
    /// The JSON-RPC `method`.
    method: Option<String>,
    /// A send's `params.message`, read only for its command DataPart (and
    /// whether it names a task); `null` otherwise.
    message: Value,
}

impl Peek {
    fn of(body: &[u8]) -> Peek {
        let v = serde_json::from_slice::<Value>(body).unwrap_or_default();
        let id = match v.get("id") {
            Some(id @ Value::String(_)) => id.clone(),
            Some(id @ Value::Number(n)) if n.is_i64() => id.clone(),
            _ => Value::Null,
        };
        Peek {
            id,
            method: v.get("method").and_then(Value::as_str).map(str::to_string),
            message: v.pointer("/params/message").cloned().unwrap_or_default(),
        }
    }

    /// The op the message's command DataPart names, if it carries one.
    fn op(&self) -> Option<String> {
        crate::runtime::a2a_server::command_op(&self.message)
    }
}

/// agentd's own extension methods, which the SDK correctly does not know:
/// the feed, and the operator methods. Negotiation has already refused each
/// wherever its extension is not declared or not activated, and the gates
/// have held an operator method to its op's floor and the caller's grants.
///
/// The request is read with the SDK's own `JsonRpcRequest`, and the
/// `A2A-Version` it states held to the rule the SDK's router holds every
/// other method to: the major version this listener speaks, a missing
/// header read as 0.3.
async fn extension_method(
    app: &Arc<App>,
    ext_method: &'static str,
    headers: &HeaderMap,
    body: &[u8],
    principal: Principal,
    active: Active,
    trace: Option<TraceContext>,
) -> Response {
    let req = match serde_json::from_slice::<a2a_types::JsonRpcRequest>(body) {
        Ok(req) if req.jsonrpc == "2.0" => req,
        Ok(req) => {
            return refusal(
                req.id,
                &a2a_types::A2AError::invalid_request("invalid jsonrpc version"),
            );
        }
        Err(e) => {
            return refusal(
                a2a_types::JsonRpcId::Null,
                &a2a_types::A2AError::invalid_request(format!("invalid request: {e}")),
            );
        }
    };
    let version = headers
        .get("a2a-version")
        .and_then(|v| v.to_str().ok())
        .map_or("0.3", str::trim);
    if !accepts_version(version) {
        return refusal(req.id, &a2a_types::A2AError::version_not_supported(version));
    }
    if owner_of(ext_method) == Some(Ext::Operator) {
        let id = serde_json::to_value(&req.id).unwrap_or_default();
        let params = req.params.unwrap_or(Value::Null);
        return operator_method(app, ext_method, id, params, principal, active, trace).await;
    }
    let feed = app
        .bridge
        .feed()
        .filter(|_| owner_of(ext_method) == Some(Ext::Events));
    let Some(feed) = feed else {
        return refusal(req.id, &a2a_types::A2AError::method_not_found(ext_method));
    };
    let id = serde_json::to_value(&req.id).unwrap_or_default();
    let alive = app.liveness.as_ref().and_then(|l| l(&principal));
    feed_stream(
        feed,
        id,
        req.params.unwrap_or_else(|| json!({})),
        principal,
        app.stream_deadline,
        alive,
        active,
    )
}

/// An operator method, answered by the runtime on its loop: the op's
/// params held to its schema, the caller to the op's reach, then the op's
/// handler. A read's result is its document; work's is the Task it created,
/// as `GetTask` would answer — never waited on: the caller follows it with
/// `GetTask` or `SubscribeToTask`. A refusal is the runtime's error object,
/// a `-31401`/`-31403` at its HTTP status, as every other refusal is.
async fn operator_method(
    app: &Arc<App>,
    method: &'static str,
    id: Value,
    params: Value,
    principal: Principal,
    active: Active,
    trace: Option<TraceContext>,
) -> Response {
    let bridge = Arc::clone(&app.bridge);
    let out =
        tokio::task::spawn_blocking(move || bridge.call(method, params, principal, active, trace))
            .await
            .unwrap_or_else(|e| {
                json!({"_error": {"code": errors::INTERNAL_ERROR,
                                  "message": format!("the runtime call did not complete: {e}")}})
            });
    if let Some(e) = out.get("_error") {
        let status = e["code"].as_i64().map_or(200, errors::http_status_of);
        return json_with(
            StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
            &errors::response(id, e),
        );
    }
    json_response(json!({"jsonrpc": "2.0", "id": id, "result": out}))
}

/// The SDK's answer to a request every gate has passed: its router parses
/// it, dispatches it to agentd's handler with the caller in scope, and
/// frames the answer, error or not. The host adds only what is its own —
/// the end of an answer whose caller's session died, and the `traceparent`
/// of the span the work was done in — and [`sdk_gaps`] bridges what the
/// released SDK gets wrong.
/// Who the caller proved to be, for the HTTP status an identity refusal of
/// the runtime's answers with.
struct Identity {
    /// Authenticated by an access token: a `-31403` is its scopes' refusal.
    token: bool,
    /// Authenticated by a platform's invocation assertion (RFC 0058 §3),
    /// which proves this request alone: its `exp` bounds when it may be
    /// presented, not how long the work it was presented for may take, so
    /// the answer is not cut when it expires.
    assertion: bool,
    resource_metadata: Option<String>,
}

async fn sdk(
    app: &Arc<App>,
    headers: HeaderMap,
    body: Bytes,
    method: Option<String>,
    scope: ports::RequestScope,
    identity: Identity,
) -> Response {
    let body = sdk_gaps::request(&body).map_or(body, Bytes::from);
    let mut request = axum::http::Request::builder()
        .method("POST")
        .uri("/")
        .body(Body::from(body))
        .expect("build request");
    *request.headers_mut() = headers;
    let alive = app
        .liveness
        .as_ref()
        .filter(|_| !identity.assertion)
        .and_then(|l| l(&scope.caller));
    let span = Arc::clone(&scope.span);
    let protocol = app.protocol.clone();
    let answered = ports::with_request(scope, async move {
        match protocol.oneshot(request).await {
            Ok(resp) => resp,
            Err(never) => match never {},
        }
    });
    let resp = match &alive {
        Some(check) => match while_alive(answered, check).await {
            Some(resp) => resp,
            None => return revoked(),
        },
        None => answered.await,
    };
    let resp = match alive {
        _ if !is_stream(&resp) => completed(resp, method.as_deref(), &identity).await,
        Some(check) => until_revoked(streamed(resp), check),
        None => streamed(resp),
    };
    let span = span.lock().ok().and_then(|s| s.clone());
    traced(resp, span)
}

/// `resp`, a unary answer to `method`, with [`sdk_gaps::answer`] applied,
/// and agentd's two identity codes at their HTTP status: they are an
/// authentication answer, not a protocol one, so a `-31401` is a 401 and a
/// `-31403` a 403 — with RFC 6750's `insufficient_scope` challenge when the
/// caller presented an access token (§3.1). The body stays the SDK's.
async fn completed(resp: Response, method: Option<&str>, identity: &Identity) -> Response {
    let (mut parts, body) = resp.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, usize::MAX).await else {
        return Response::from_parts(parts, Body::empty());
    };
    let parsed = serde_json::from_slice::<Value>(&bytes).ok();
    if let Some(code) = parsed
        .as_ref()
        .and_then(|e| e.pointer("/error/code"))
        .and_then(Value::as_i64)
    {
        let status = errors::http_status_of(code);
        if status != 200 {
            parts.status = StatusCode::from_u16(status).unwrap_or(parts.status);
        }
        if code == errors::PERMISSION_DENIED && identity.token {
            let mut www = String::from("Bearer realm=\"agentd\", error=\"insufficient_scope\"");
            if let Some(url) = &identity.resource_metadata {
                www.push_str(&format!(", resource_metadata=\"{url}\""));
            }
            if let Ok(v) = HeaderValue::from_str(&www) {
                parts.headers.insert(header::WWW_AUTHENTICATE, v);
            }
        }
    }
    if let Some(mut envelope) = parsed
        && sdk_gaps::answer(method, &mut envelope)
    {
        return json_with(parts.status, &envelope);
    }
    Response::from_parts(parts, Body::from(bytes))
}

/// `resp`, an SSE answer, with [`sdk_gaps::Frames`] applied.
fn streamed(resp: Response) -> Response {
    let (parts, body) = resp.into_parts();
    Response::from_parts(
        parts,
        Body::from_stream(sdk_gaps::Frames::new(body.into_data_stream())),
    )
}

/// Whether `resp` is an SSE stream.
fn is_stream(resp: &Response) -> bool {
    resp.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| t.starts_with("text/event-stream"))
}

/// The JSON-RPC response refusing request `id` with `e`, as the SDK writes it.
fn refusal(id: a2a_types::JsonRpcId, e: &a2a_types::A2AError) -> Response {
    json_response(
        serde_json::to_value(a2a_types::JsonRpcResponse::error(id, e.to_jsonrpc_error()))
            .unwrap_or_default(),
    )
}

/// The skill a send asks for, as `a2a.inbound_tokens[].scopes_to_skills`
/// names it: a conversation, the workflow `workflow.run` starts (named in
/// the command DataPart of `message`), or the command.
#[cfg(feature = "oauth")]
fn skill_of(op: Option<&str>, message: &Value) -> String {
    match op {
        None => "conversation".to_string(),
        Some("workflow.run") => format!(
            "workflow:{}",
            crate::runtime::a2a_server::command_data(message)
                .and_then(|c| c["workflow"].as_str().map(str::to_string))
                .unwrap_or_default()
        ),
        Some(op) => format!("command:{op}"),
    }
}

/// The credentials a verified caller of issuer `cfg` forwarded in
/// `headers`, each held until the sooner of its `ttl` and — a JWT — its own
/// `exp` (RFC 0058 §5). A header sent more than once, a value over 16 KiB,
/// and one that is no visible ASCII are dropped, said with the credential's
/// name and the value's length alone — never the value.
#[cfg(feature = "oauth")]
fn forwarded_of(
    app: &App,
    cfg: &crate::config::settings::inbound::InboundIssuer,
    headers: &HeaderMap,
) -> std::collections::BTreeMap<String, crate::a2a::oauth::Forwarded> {
    let (held, dropped) = forwarded_in(cfg, headers, crate::state::now_ms());
    for (name, bytes, why) in dropped {
        app.log.warn(
            "a2a.forward.dropped",
            json!({"issuer": cfg.issuer, "credential": name, "bytes": bytes, "why": why}),
        );
    }
    held
}

/// [`forwarded_of`] at `now`, saying nothing: what is held, and what was
/// dropped — each by the credential's name, the value's length and why.
#[cfg(feature = "oauth")]
#[allow(clippy::type_complexity)]
fn forwarded_in(
    cfg: &crate::config::settings::inbound::InboundIssuer,
    headers: &HeaderMap,
    now: u64,
) -> (
    std::collections::BTreeMap<String, crate::a2a::oauth::Forwarded>,
    Vec<(String, usize, &'static str)>,
) {
    use crate::config::settings::inbound::FORWARD_VALUE_CAP;
    let mut out = std::collections::BTreeMap::new();
    let mut dropped = Vec::new();
    for (name, f) in &cfg.forward {
        let mut values = headers.get_all(f.header.as_str()).iter();
        let Some(v) = values.next() else { continue };
        let why = if values.next().is_some() {
            Some("the header was sent more than once")
        } else if v.len() > FORWARD_VALUE_CAP {
            Some("the value is over 16 KiB")
        } else if v.to_str().is_err() {
            Some("the value is not visible ASCII")
        } else {
            None
        };
        if let Some(why) = why {
            dropped.push((name.clone(), v.len(), why));
            continue;
        }
        let value = v.to_str().unwrap_or_default().trim();
        if value.is_empty() {
            continue;
        }
        out.insert(
            name.clone(),
            crate::a2a::oauth::Forwarded {
                value: value.to_string(),
                expires_ms: crate::a2a::oauth::forwarded_expiry(value, f.ttl.0, now),
            },
        );
    }
    (out, dropped)
}

/// An inbound token the verifier refused: logged as every refusal is,
/// bounded per source, with the issuer and why — never the token.
#[cfg(feature = "oauth")]
fn denied_token(app: &App, source: Option<std::net::IpAddr>, issuer: Option<&str>, why: &str) {
    let mut line = json!({"reason": "invalid_token", "status": 401, "issuer": issuer, "why": why});
    if let Some(ip) = source {
        match app.denials.admit(ip, "invalid_token") {
            None => return,
            Some(0) => {}
            Some(n) => line["suppressed"] = json!(n),
        }
    }
    app.log.warn("a2a.denied", line);
}

/// The span a request's `traceparent` and `tracestate` headers name, if they
/// name one ([`crate::obs::trace::inbound`]).
pub(super) fn upstream_of(headers: &HeaderMap) -> Option<TraceContext> {
    let all = |name: &'static str| {
        headers
            .get_all(name)
            .iter()
            .map(|v| v.to_str().unwrap_or_default())
    };
    crate::obs::trace::inbound(all("traceparent"), all("tracestate"))
}

/// `resp` with a `traceparent` response header naming the span agentd did
/// the request's work in — the task's, when the answer is a task — so a
/// caller can find its work in agentd's lines and traces.
fn traced(mut resp: Response, span: Option<String>) -> Response {
    if let Some(v) = span.and_then(|s| axum::http::HeaderValue::from_str(&s).ok()) {
        resp.headers_mut().insert("traceparent", v);
    }
    resp
}

/// Whether the request says its body is JSON: `application/json`, with any
/// parameters (`; charset=utf-8`), in any case.
fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
}

/// Whether `token` is a session the listener issued and still holds. Anything
/// else — a configured bearer, junk, an expired or revoked session — is not.
fn live_session(
    token: &str,
    sessions: Option<&dyn crate::a2a::principals::SessionVerifier>,
) -> bool {
    token.starts_with(crate::a2a::principals::SESSION_TOKEN_PREFIX)
        && sessions.is_some_and(|s| {
            matches!(
                s.verify(token),
                crate::a2a::principals::SessionCheck::Valid(_)
            )
        })
}

/// The audit line for a refusal the listener made: who (when anybody), the
/// rule that named them, the session they signed in with (when they did),
/// what they asked for, why, and the status sent.
///
/// `source` is given for the refusals any caller can provoke for free — no
/// credential, a bad one, a source over its limit, a rate already spent, a
/// gate refusing a principal only an `any` rule named — and those go through
/// the [`super::limits::DenialLog`]: one line per source and reason per window, which
/// says how many it stands for. A refusal of a principal a credential named
/// is written every time (`source` is `None`): it is attributable, and its
/// requests are that principal's to account for.
#[allow(clippy::too_many_arguments)]
pub(super) fn denied(
    app: &App,
    source: Option<std::net::IpAddr>,
    principal: Option<&Principal>,
    rule: Option<&str>,
    method: Option<&str>,
    op: Option<&str>,
    reason: &'static str,
    status: u16,
) {
    let mut line = json!({"principal": principal.map(|p| &p.id), "rule": rule, "method": method, "op": op, "reason": reason, "status": status});
    // Several sessions share a principal id by design; the sid says which
    // of them was refused.
    if let Some(sid) = principal.and_then(|p| p.session.as_deref()) {
        line["sid"] = json!(sid);
    }
    if let Some(ip) = source {
        match app.denials.admit(ip, reason) {
            None => return,
            Some(0) => {}
            Some(n) => line["suppressed"] = json!(n),
        }
    }
    app.log.warn("a2a.denied", line);
}

/// How long a revoked session's in-flight request may outlive it.
const LIVENESS_TICK: std::time::Duration = std::time::Duration::from_millis(100);

/// `resp`, an SSE stream, ended within a tick of the caller's session dying.
/// Every byte the SDK writes goes out as it is.
fn until_revoked(resp: Response, check: LivenessCheck) -> Response {
    let (parts, body) = resp.into_parts();
    let frames = UntilRevoked {
        inner: Box::pin(body.into_data_stream()),
        check,
        tick: tokio::time::interval(LIVENESS_TICK),
        done: false,
    };
    Response::from_parts(parts, Body::from_stream(frames))
}

/// The SDK's stream, until the caller's session dies.
struct UntilRevoked {
    inner: std::pin::Pin<Box<dyn futures_util::Stream<Item = Result<Bytes, axum::Error>> + Send>>,
    check: LivenessCheck,
    tick: tokio::time::Interval,
    done: bool,
}

impl futures_util::Stream for UntilRevoked {
    type Item = Result<Bytes, axum::Error>;

    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        use std::task::Poll;
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        // The tick is polled first and on every wake, so a quiet stream —
        // the common case for a revoked watcher — still ends on time.
        while this.tick.poll_tick(cx).is_ready() {
            if !(this.check)() {
                this.done = true;
                return Poll::Ready(None);
            }
        }
        match this.inner.as_mut().poll_next(cx) {
            Poll::Ready(None) => {
                this.done = true;
                Poll::Ready(None)
            }
            other => other,
        }
    }
}

/// `answer`, unless the caller's session dies first — then `None`.
async fn while_alive<F>(answer: F, check: &LivenessCheck) -> Option<Response>
where
    F: std::future::Future<Output = Response>,
{
    tokio::pin!(answer);
    let mut tick = tokio::time::interval(LIVENESS_TICK);
    loop {
        tokio::select! {
            biased;
            resp = &mut answer => return Some(resp),
            _ = tick.tick() => {
                if !check() {
                    return None;
                }
            }
        }
    }
}

/// The answer to a request whose session was revoked while it waited: the
/// same 401 the revoked token now gets on any new request.
fn revoked() -> Response {
    challenge(true, true, false)
}

fn json_response(v: Value) -> Response {
    json_with(StatusCode::OK, &v)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A2A 1.0 §3.6.1: the version as a request parameter becomes the header
    /// when there is none; beside a header that agrees it changes nothing,
    /// and beside one that disagrees the request is refused.
    #[test]
    fn the_version_parameter_stands_in_for_the_header() {
        let mut h = HeaderMap::new();
        assert_eq!(version_param(Some("A2A-Version=1.0"), &mut h), Ok(()));
        assert_eq!(h["a2a-version"], "1.0");
        let mut h = HeaderMap::new();
        assert_eq!(version_param(Some("x=1&a2a-version=%31.0"), &mut h), Ok(()));
        assert_eq!(h["a2a-version"], "1.0");
        let mut h = HeaderMap::new();
        h.insert("a2a-version", HeaderValue::from_static("1.0"));
        assert_eq!(version_param(Some("A2A-Version=1.0"), &mut h), Ok(()));
        let e = version_param(Some("A2A-Version=0.3"), &mut h).unwrap_err();
        assert!(e.contains("disagree"), "{e}");
        let mut h = HeaderMap::new();
        assert_eq!(version_param(None, &mut h), Ok(()));
        assert_eq!(version_param(Some("other=1"), &mut h), Ok(()));
        assert!(h.get("a2a-version").is_none(), "absent stays absent: 0.3");
    }

    /// RFC 0058 §5: each configured header is captured, held for its `ttl`
    /// — a JWT for no longer than its own `exp` — and a value over 16 KiB,
    /// a header sent twice and one that is no visible ASCII are dropped,
    /// said by length alone.
    #[test]
    #[cfg(feature = "oauth")]
    fn forwarded_headers_are_captured_capped_and_said_without_their_value() {
        let cfg: crate::config::settings::inbound::InboundIssuer =
            serde_json::from_value(json!({"issuer": "p/i", "name": "p", "profile": "assertion",
            "forward": {
                "user": {"header": "x-user", "ttl": "4h", "to": ["https://api.example/*"]},
                "jwt": {"header": "x-jwt", "ttl": "4h", "to": ["https://api.example/*"]},
                "big": {"header": "x-big", "ttl": "1h", "to": ["https://api.example/*"]},
                "twice": {"header": "x-twice", "ttl": "1h", "to": ["https://api.example/*"]},
                "absent": {"header": "x-absent", "ttl": "1h", "to": ["https://api.example/*"]}
            }}))
            .unwrap();
        let now = 1_000_000_000_000u64;
        let exp_s = now / 1000 + 60;
        let body = crate::b64::url_nopad(json!({"exp": exp_s}).to_string().as_bytes());
        let jwt = format!("eyJhbGciOiJSUzI1NiJ9.{body}.c2ln");
        let mut h = HeaderMap::new();
        h.insert("x-user", HeaderValue::from_static("opaque-user-token"));
        h.insert("x-jwt", HeaderValue::from_str(&jwt).unwrap());
        h.insert(
            "x-big",
            HeaderValue::from_str(&"a".repeat(16 * 1024 + 1)).unwrap(),
        );
        h.append("x-twice", HeaderValue::from_static("one"));
        h.append("x-twice", HeaderValue::from_static("two"));
        let (held, dropped) = forwarded_in(&cfg, &h, now);
        assert_eq!(held["user"].value, "opaque-user-token");
        assert_eq!(held["user"].expires_ms, now + 4 * 3600 * 1000);
        assert_eq!(
            held["jwt"].expires_ms,
            exp_s * 1000,
            "a JWT's own exp is sooner"
        );
        assert!(!held.contains_key("big") && !held.contains_key("twice"));
        assert!(!held.contains_key("absent"));
        assert_eq!(
            dropped,
            vec![
                ("big".to_string(), 16 * 1024 + 1, "the value is over 16 KiB"),
                ("twice".to_string(), 3, "the header was sent more than once"),
            ]
        );
        // The Debug form names what is held, never its value.
        let shown = format!("{:?}", held);
        assert!(!shown.contains("opaque-user-token") && shown.contains("[held]"));
    }
}
