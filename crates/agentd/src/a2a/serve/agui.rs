// SPDX-License-Identifier: AGPL-3.0-only
//! **The AG-UI door** (RFC 0059 §4): AG-UI 1.0 over HTTP + SSE, on the A2A
//! listener, into the same engine.
//!
//! `POST <path>` takes a `RunAgentInput` and answers `200
//! text/event-stream`: one event per `data:` line, `: keep-alive` while the
//! work is quiet, closed after the run's terminal event. `GET <path>` is the
//! `AgentCapabilities` declaration.
//!
//! Nothing here is a second authority. The caller is named by the
//! listener's one check ([`super::dispatch::authenticate`]) and admitted by
//! its rate; a run is a streaming send in the method gate, and everything it
//! changes it changes through the A2A requests the runtime already answers,
//! as that caller — `SendMessage` for a new message or a gate's answer,
//! `CancelTask` for an abandoned gate — so a principal's grants, an inbound
//! token's scopes, a routed `match` (RFC 0058 §6) and a gate's addressee hold
//! exactly as they do over A2A. Input that is malformed or refused is an HTTP
//! error with no stream; once the stream opens, a failure is `RUN_ERROR`.
//!
//! The thread is agentd's (RFC 0059 §10 D2): `threadId` is the
//! conversation's `contextId`, the client's history is reconciled by id
//! ([`RunInput::new_user_messages`]), and a run that stops at a human gate
//! ends with the interrupt outcome, resumed by the next run's `resume[]`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;

use super::cors::allow_origin;
use super::dispatch::{Caller, admit, authenticate, denied, upstream_of};
use super::identity::{Peer, PeerId, forbidden, json_with};
use super::{App, LivenessCheck};
use crate::a2a::Principal;
use crate::a2a::agui::{Emitter, Ending, Interrupt, KEEP_ALIVE, ResumeStatus, RunInput, frame};
use crate::a2a::errors;
use crate::obs::trace::TraceContext;
use crate::runtime::a2a_server::{AguiAsk, TRANSPORT_AGUI};
use crate::runtime::surface::Active;
use crate::runtime::ui_state::Tell;

/// How often a run's view is read while its work goes on.
const POLL: Duration = Duration::from_millis(100);
/// How long a quiet stream waits before a keep-alive comment.
const KEEP_ALIVE_EVERY: Duration = Duration::from_secs(15);

/// `GET <path>`: what agentd declares about itself, to a caller the listener
/// names (the same check as a run's).
pub(super) async fn capabilities(
    State(app): State<Arc<App>>,
    axum::Extension(peer_id): axum::Extension<PeerId>,
    axum::Extension(peer): axum::Extension<Peer>,
    mut headers: HeaderMap,
) -> Response {
    let origin = origin_of(&headers);
    let resp = async {
        let caller = match authenticate(&app, &peer_id, &peer, &mut headers, false).await {
            Ok(c) => c,
            Err(refused) => return *refused,
        };
        if let Err(refused) = admit(&app, &caller, Some("agui"), Value::Null) {
            return *refused;
        }
        let card = call(&app, "PublicCard", json!({}), caller.principal, None).await;
        let name = card["name"].as_str().unwrap_or("agentd");
        let caps = crate::a2a::agui::capabilities(name, card["description"].as_str());
        json_with(StatusCode::OK, &caps)
    }
    .await;
    allow_origin(resp, origin.as_deref())
}

/// `POST <path>`: one AG-UI run.
pub(super) async fn run(
    State(app): State<Arc<App>>,
    axum::Extension(peer_id): axum::Extension<PeerId>,
    axum::Extension(peer): axum::Extension<Peer>,
    mut headers: HeaderMap,
    body: Bytes,
) -> Response {
    let origin = origin_of(&headers);
    let resp = match start(&app, &peer_id, &peer, &mut headers, &body).await {
        Ok(started) => stream(&app, started),
        Err(refused) => *refused,
    };
    allow_origin(resp, origin.as_deref())
}

fn origin_of(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

/// A refusal before the run starts: an HTTP error, a JSON body, no stream.
fn refused(status: StatusCode, code: &str, message: &str) -> Box<Response> {
    Box::new(json_with(
        status,
        &json!({"error": {"code": code, "message": message}}),
    ))
}

/// The runtime's refusal of a request a run made, at the HTTP status it
/// stands for: who may not, 401/403; what does not exist, 404; what the
/// input got wrong, 400; what the task's state forbids, 409.
fn runtime_refused(e: &Value) -> Box<Response> {
    let code = e["code"].as_i64().unwrap_or(errors::INTERNAL_ERROR);
    let status = match code {
        errors::UNAUTHENTICATED => StatusCode::UNAUTHORIZED,
        errors::PERMISSION_DENIED => StatusCode::FORBIDDEN,
        errors::TASK_NOT_FOUND => StatusCode::NOT_FOUND,
        errors::PARSE_ERROR
        | errors::INVALID_REQUEST
        | errors::INVALID_PARAMS
        | errors::CONTENT_TYPE_NOT_SUPPORTED => StatusCode::BAD_REQUEST,
        errors::TASK_NOT_CANCELABLE | errors::UNSUPPORTED_OPERATION => StatusCode::CONFLICT,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    Box::new(json_with(status, &json!({"error": e})))
}

/// One A2A request to the runtime, as `principal`, off the async runtime.
async fn call(
    app: &Arc<App>,
    method: &'static str,
    params: Value,
    principal: Principal,
    trace: Option<TraceContext>,
) -> Value {
    let bridge = Arc::clone(&app.bridge);
    tokio::task::spawn_blocking(move || bridge.call(method, params, principal, Active::NONE, trace))
        .await
        .unwrap_or_else(|e| json!({"_error": {"code": errors::INTERNAL_ERROR, "message": format!("the runtime call did not complete: {e}")}}))
}

/// One AG-UI read of the runtime, as `principal`.
async fn read(app: &Arc<App>, ask: AguiAsk, principal: Principal) -> Value {
    let bridge = Arc::clone(&app.bridge);
    tokio::task::spawn_blocking(move || bridge.agui(ask, principal))
        .await
        .unwrap_or_else(|e| json!({"_error": {"code": errors::INTERNAL_ERROR, "message": format!("the runtime read did not complete: {e}")}}))
}

/// A run the runtime accepted, ready to be told.
struct Started {
    input: RunInput,
    principal: Principal,
    /// The tasks the run follows: those whose gate it answered, then the
    /// one its new message opened.
    watched: Vec<String>,
    /// What the run's work said is read from here on.
    since_ms: u64,
    /// When this run began: a step that ended before it is an earlier
    /// run's to have told.
    begun_ms: u64,
    alive: Option<LivenessCheck>,
    /// The revision of the thread's shared state the consumer holds once
    /// the run starts — its input `state`, or what `snapshot` gives it.
    state_rev: u64,
    /// The state to give the consumer first, when its baseline (the input's
    /// `state`, else `{}`) is not the thread's.
    snapshot: Option<Value>,
    /// The thread's messages to give the consumer first
    /// (`MESSAGES_SNAPSHOT`), when its set differs from agentd's and taking
    /// agentd's drops nothing it holds ([`messages_snapshot`]).
    messages: Option<Vec<Value>>,
}

/// Everything before the stream: who is calling, what the input is, and
/// the requests the run makes. Any refusal here is the HTTP error a
/// rejected input gets — the run never started.
async fn start(
    app: &Arc<App>,
    peer_id: &PeerId,
    peer: &Peer,
    headers: &mut HeaderMap,
    body: &[u8],
) -> Result<Started, Box<Response>> {
    let caller = authenticate(app, peer_id, peer, headers, true).await?;
    admit(app, &caller, Some("agui"), Value::Null)?;
    method_gate(app, &caller)?;
    // A platform's invocation assertion proves this request alone: its
    // `exp` bounds when it may be presented, not how long the run it
    // started may stream (RFC 0058 §3), as on `POST /`.
    #[cfg(feature = "oauth")]
    let assertion = caller.verified.as_ref().is_some_and(|v| v.assertion);
    #[cfg(not(feature = "oauth"))]
    let assertion = false;
    let Caller { principal, .. } = caller;

    let input =
        RunInput::parse(body).map_err(|e| refused(StatusCode::BAD_REQUEST, "invalid_input", &e))?;
    match input.declared_major() {
        Some(Ok(1)) | None => {}
        Some(Ok(major)) => {
            return Err(refused(
                StatusCode::BAD_REQUEST,
                "version_not_supported",
                &format!(
                    "protocolVersion {:?} is AG-UI {major}; this agent speaks {}",
                    input.protocol_version.as_deref().unwrap_or_default(),
                    crate::a2a::agui::PROTOCOL_VERSION
                ),
            ));
        }
        // A declaration it cannot read is served as a newer one is.
        Some(Err(())) => app.log.warn(
            "a2a.agui.version.unreadable",
            json!({"declared": input.protocol_version, "principal": principal.id}),
        ),
    }
    if !input.stripped.is_empty() {
        app.log.warn(
            "a2a.agui.input.stripped",
            json!({"paths": input.stripped, "principal": principal.id, "run": input.run_id}),
        );
    }
    let skipped: usize = input.messages.iter().map(|m| m.skipped_parts).sum();
    if skipped > 0 {
        app.log.info(
            "a2a.agui.input.parts_skipped",
            json!({"parts": skipped, "principal": principal.id, "run": input.run_id}),
        );
    }

    let started_ms = crate::state::now_ms();
    let trace = upstream_of(headers);
    let thread = read(
        app,
        AguiAsk::Thread {
            thread: input.thread_id.clone(),
            ids: input.user_message_ids(),
            tools: input.tools.clone(),
        },
        principal.clone(),
    )
    .await;
    if let Some(e) = thread.get("_error") {
        return Err(runtime_refused(e));
    }
    // The application's own tools (RFC 0059 §4.4) are offered under the
    // names it gave them, or not at all.
    if let Some(why) = thread["tools_refused"].as_str() {
        return Err(refused(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            &format!("RunAgentInput/{why}"),
        ));
    }
    // The calls of those tools the thread's last run left pending: a run
    // that continues the thread answers every one with a tool message
    // (AG-UI, Frontend tools), checked whole before anything is sent.
    let pending_calls: Vec<Value> = thread["calls"].as_array().cloned().unwrap_or_default();
    let mut results: Vec<(String, u64, Value)> = Vec::new();
    let mut unanswered: Vec<String> = Vec::new();
    for c in &pending_calls {
        let ids: Vec<&str> = std::iter::once(c["id"].as_str().unwrap_or_default())
            .chain(
                c["also"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str),
            )
            .collect();
        let answer = input.messages.iter().rev().find(|m| {
            m.role == "tool" && m.tool_call_id.as_deref().is_some_and(|i| ids.contains(&i))
        });
        match answer {
            Some(m) => results.push((
                c["task"].as_str().unwrap_or_default().to_string(),
                c["created"].as_u64().unwrap_or(started_ms),
                crate::a2a::tasks::tool_result_part(
                    c["id"].as_str().unwrap_or_default(),
                    &m.text,
                    m.error.as_deref(),
                ),
            )),
            None => unanswered.push(c["id"].as_str().unwrap_or_default().to_string()),
        }
    }
    if !unanswered.is_empty() {
        return Err(refused(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            &format!(
                "the thread's last run left the tool calls {unanswered:?} for the application to answer: \
                 a run that continues the thread carries a tool message for each"
            ),
        ));
    }
    let held: HashSet<String> = thread["held"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    let gates: Vec<Value> = thread["gates"].as_array().cloned().unwrap_or_default();

    // The answers, checked whole before any is sent: a resolved entry
    // carries what it answers with.
    for r in &input.resume {
        if r.status == ResumeStatus::Resolved && r.payload.is_none() {
            let gate = gates.iter().find(|g| g["task"] == json!(r.interrupt_id));
            if gate.is_some_and(|g| g["sign_in"] != json!(true)) {
                return Err(refused(
                    StatusCode::BAD_REQUEST,
                    "invalid_input",
                    &format!(
                        "resume entry for {:?} is resolved but carries no payload: the answer is its payload",
                        r.interrupt_id
                    ),
                ));
            }
        }
    }

    // The thread's shared state (RFC 0059 §4.4): the input's is the
    // application's, and replaces agentd's — before any message, so the
    // turn it starts reads it. Without one the consumer's baseline is `{}`,
    // and a thread whose state is not is told it first.
    let state = read(
        app,
        AguiAsk::State {
            thread: input.thread_id.clone(),
            state: input.state.clone(),
        },
        principal.clone(),
    )
    .await;
    if let Some(e) = state.get("_error") {
        return Err(runtime_refused(e));
    }
    let state_rev = state["rev"].as_u64().unwrap_or(0);
    let baseline = input.state.clone().unwrap_or_else(|| json!({}));
    let snapshot = (state["doc"] != baseline).then(|| state["doc"].clone());

    let mut watched: Vec<String> = Vec::new();
    let mut since_ms = started_ms;
    let mut covered: HashSet<String> = HashSet::new();
    for r in &input.resume {
        let Some(gate) = gates.iter().find(|g| g["task"] == json!(r.interrupt_id)) else {
            // An answer to nothing this thread asks: the run goes on
            // without it, and says so.
            app.log.warn(
                "a2a.agui.resume.unknown",
                json!({"interrupt": r.interrupt_id, "principal": principal.id, "run": input.run_id}),
            );
            continue;
        };
        let task = r.interrupt_id.clone();
        covered.insert(task.clone());
        if gate["created"].as_u64().is_some_and(|c| c < since_ms) {
            since_ms = gate["created"].as_u64().unwrap_or(since_ms);
        }
        if !watched.contains(&task) {
            watched.push(task.clone());
        }
        // A consent gate is the person's alone, answered outside AG-UI; it
        // stays open and is raised again.
        if gate["consent"] == json!(true) {
            continue;
        }
        let sign_in = gate["sign_in"] == json!(true);
        let auth_required = gate["state"] == json!("auth_required");
        let answer = match r.status {
            // A sign-in completes where the person signs in: nothing to say.
            ResumeStatus::Resolved if sign_in => None,
            ResumeStatus::Resolved => Some(payload_text(r.payload.as_ref())),
            ResumeStatus::Cancelled => {
                if gate["decision"] == json!(true) {
                    Some(json!({"decision": crate::runtime::human::POLICY_DENY}).to_string())
                } else if sign_in && !auth_required {
                    Some("cancel".to_string())
                } else {
                    let out = call(
                        app,
                        "CancelTask",
                        json!({"id": task}),
                        principal.clone(),
                        trace.clone(),
                    )
                    .await;
                    if let Some(e) = out.get("_error") {
                        return Err(runtime_refused(e));
                    }
                    None
                }
            }
        };
        if let Some(text) = answer {
            let mut message = user_message(&input, &[&text], Some(&task), None);
            // A structured payload to a gate that asks in a shape goes as the
            // tagged Structured Input answer, so its JSON types survive.
            if let (ResumeStatus::Resolved, Some(id), Some(data)) =
                (r.status, gate["ask_id"].as_str(), r.payload.as_ref())
                && !data.is_string()
            {
                message["parts"] =
                    json!([crate::a2a::structured_input::reply_part(Some(id), data)]);
            }
            let params = json!({"message": message, "taskId": task, "newTask": false,
                                "_transport": TRANSPORT_AGUI});
            let out = call(app, "SendMessage", params, principal.clone(), trace.clone()).await;
            if let Some(e) = out.get("_error") {
                return Err(runtime_refused(e));
            }
        }
    }
    // The renderer's action (`forwardedProps.a2uiAction.userAction`, RFC
    // 0059 §5.3): the answer to the gate waiting on its surface, sent on
    // that gate's task as the caller — whose principal the gate's rules
    // judge, as for any answer.
    let action = crate::a2ui::agui_action(
        input.forwarded_props.as_ref(),
        &crate::obs::log::rfc3339_millis(std::time::SystemTime::now()),
    );
    let mut action_taken = false;
    if let Some(a) = &action
        && let Some(gate) = gates
            .iter()
            .find(|g| g["surface"].as_str().is_some() && g["surface"] == a["action"]["surfaceId"])
        && let Some(task) = gate["task"].as_str().map(str::to_string)
        && !covered.contains(&task)
    {
        covered.insert(task.clone());
        if !watched.contains(&task) {
            watched.push(task.clone());
        }
        if gate["created"].as_u64().is_some_and(|c| c < since_ms) {
            since_ms = gate["created"].as_u64().unwrap_or(since_ms);
        }
        let message = action_message(&input, a, &[], Some(&task), None);
        let params = json!({"message": message, "taskId": task, "newTask": false,
                            "_transport": TRANSPORT_AGUI});
        let out = call(app, "SendMessage", params, principal.clone(), trace.clone()).await;
        if let Some(e) = out.get("_error") {
            return Err(runtime_refused(e));
        }
        action_taken = true;
    }
    // The renderer's calls for agent functions
    // (`forwardedProps.a2uiCallAgentFunction`, RFC 0059 §5.6): one message of
    // their own, as over A2A, whose task completes with the answers the run
    // then tells as activities.
    let calls = crate::a2ui::agui_function_calls(input.forwarded_props.as_ref());
    if !calls.is_empty() {
        let mut message = user_message(&input, &[], None, None);
        message["messageId"] = json!(format!("agui-{}-calls", input.run_id));
        message["parts"] = json!([crate::a2ui::part_json(&calls)]);
        let task = a2a_types::new_task_id();
        let params = json!({"message": message, "taskId": task, "newTask": true,
                            "_transport": TRANSPORT_AGUI});
        let out = call(app, "SendMessage", params, principal.clone(), trace.clone()).await;
        if let Some(e) = out.get("_error") {
            return Err(runtime_refused(e));
        }
        watched.push(out["task"]["id"].as_str().unwrap_or(&task).to_string());
    }
    // The application's answers, each task's together, on that task: the
    // turn waiting for them goes on.
    let mut answered_calls = false;
    let mut by_task: Vec<(String, u64, Vec<Value>)> = Vec::new();
    for (task, created, part) in results {
        match by_task.iter_mut().find(|(t, _, _)| *t == task) {
            Some((_, _, parts)) => parts.push(part),
            None => by_task.push((task, created, vec![part])),
        }
    }
    for (task, created, parts) in by_task {
        let mut message = user_message(&input, &[], Some(&task), None);
        message["parts"] = Value::Array(parts);
        let params = json!({"message": message, "taskId": task, "newTask": false,
                            "_transport": TRANSPORT_AGUI});
        let out = call(app, "SendMessage", params, principal.clone(), trace.clone()).await;
        if let Some(e) = out.get("_error") {
            return Err(runtime_refused(e));
        }
        if created < since_ms {
            since_ms = created;
        }
        if !watched.contains(&task) {
            watched.push(task);
        }
        answered_calls = true;
    }
    let uncovered: Vec<&Value> = gates
        .iter()
        .filter(|g| g["task"].as_str().is_some_and(|t| !covered.contains(t)))
        .collect();
    // Whether the run's new user messages went to agentd: then they join the
    // thread as agentd holds it.
    let mut taken = false;
    // An action no gate waits on is the conversation's next user message,
    // tagged as one (RFC 0059 §5.3) — while nothing the thread asked stands.
    if let Some(a) = action.as_ref().filter(|_| !action_taken)
        && uncovered.is_empty()
    {
        let new = input.new_user_messages(|id| held.contains(id));
        let texts: Vec<&str> = new
            .iter()
            .map(|m| m.text.as_str())
            .filter(|t| !t.trim().is_empty())
            .collect();
        let id = new.last().map(|m| m.id.clone());
        let task = a2a_types::new_task_id();
        let message = action_message(&input, a, &texts, None, id.as_deref());
        let params = json!({"message": message, "taskId": task, "newTask": true,
                            "_transport": TRANSPORT_AGUI});
        let out = call(app, "SendMessage", params, principal.clone(), trace.clone()).await;
        if let Some(e) = out.get("_error") {
            return Err(runtime_refused(e));
        }
        watched.push(out["task"]["id"].as_str().unwrap_or(&task).to_string());
        action_taken = true;
        taken = !new.is_empty();
    }

    // The new message — only while nothing the thread asked stands
    // unanswered: an open gate is raised again first, and the message,
    // which agentd does not hold yet, comes back with the next run.
    let new = input.new_user_messages(|id| held.contains(id));
    if !new.is_empty() && uncovered.is_empty() && !action_taken && !answered_calls {
        let texts: Vec<&str> = new
            .iter()
            .map(|m| m.text.as_str())
            .filter(|t| !t.trim().is_empty())
            .collect();
        if texts.is_empty() {
            return Err(refused(
                StatusCode::BAD_REQUEST,
                "invalid_input",
                "the new user message carries no text agentd can take",
            ));
        }
        let id = new.last().map(|m| m.id.clone()).unwrap_or_default();
        let task = a2a_types::new_task_id();
        let message = user_message(&input, &texts, None, Some(&id));
        let params = json!({"message": message, "taskId": task, "newTask": true,
                            "_transport": TRANSPORT_AGUI});
        let out = call(app, "SendMessage", params, principal.clone(), trace.clone()).await;
        if let Some(e) = out.get("_error") {
            return Err(runtime_refused(e));
        }
        let opened = out["task"]["id"].as_str().unwrap_or(&task).to_string();
        watched.push(opened);
        taken = true;
    } else if !new.is_empty() {
        app.log.info(
            "a2a.agui.message.deferred",
            json!({"run": input.run_id, "principal": principal.id, "open_gates": uncovered.len()}),
        );
    }
    app.log.info(
        "a2a.agui.run",
        json!({"thread": input.thread_id, "run": input.run_id, "principal": principal.id,
               "watched": watched, "resumed": covered.len(), "open_gates": uncovered.len()}),
    );
    let mut held_messages: Vec<Value> = thread["messages"].as_array().cloned().unwrap_or_default();
    if taken {
        held_messages.extend(
            new.iter()
                .map(|m| json!({"id": m.id, "role": "user", "content": m.text})),
        );
    }
    let messages = messages_snapshot(&input, held_messages);
    let alive = app
        .liveness
        .as_ref()
        .filter(|_| !assertion)
        .and_then(|l| l(&principal));
    Ok(Started {
        input,
        principal,
        watched,
        since_ms,
        begun_ms: started_ms,
        alive,
        state_rev,
        snapshot,
        messages,
    })
}

/// The thread's messages as agentd holds them — `held`, each under the id a
/// run told it by — when a run should declare them (`MESSAGES_SNAPSHOT`, RFC
/// 0059 §4.2): only when every message the consumer sent is among them, so
/// replacing its set drops nothing it holds (a message agentd never kept, one
/// compaction folded away, a role agentd keeps none of), and only when the
/// consumer's set is not already the same messages in the same order. A
/// consumer re-opening a thread with no messages is given them all.
fn messages_snapshot(input: &RunInput, held: Vec<Value>) -> Option<Vec<Value>> {
    let ids: Vec<&str> = held.iter().filter_map(|m| m["id"].as_str()).collect();
    let sent: Vec<&str> = input.messages.iter().map(|m| m.id.as_str()).collect();
    let safe = sent.iter().all(|id| ids.contains(id));
    (safe && sent != ids).then_some(held)
}

/// The method gate: an AG-UI run is a streaming send, and an instance
/// child's channel carries its reports and nothing else.
fn method_gate(app: &App, caller: &Caller) -> Result<(), Box<Response>> {
    let p = &caller.principal;
    let name = "SendStreamingMessage";
    if !p.may(name, None) || p.instance_handle().is_some() {
        let rule = caller.resolver.rule_of(p);
        denied(
            app,
            caller.unvouched,
            Some(p),
            rule,
            Some("agui"),
            None,
            "not_permitted",
            403,
        );
        return Err(Box::new(forbidden(
            Value::Null,
            &format!("an AG-UI run is not permitted for {}", p.id),
            caller.bearer_used,
        )));
    }
    Ok(())
}

/// A resume payload as the gate's answer: a string as it is, any other
/// value as its JSON — which the gate parses and holds to its schema.
fn payload_text(payload: Option<&Value>) -> String {
    match payload {
        Some(Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
        None => String::new(),
    }
}

/// The A2A message an AG-UI run sends as its caller: `texts` as its text,
/// the application's `context[]` beside it as caller-supplied grounding,
/// and the run's identity in its metadata for a routed workflow to read.
fn user_message(input: &RunInput, texts: &[&str], task: Option<&str>, id: Option<&str>) -> Value {
    let mut parts = Vec::new();
    if !texts.iter().all(|t| t.trim().is_empty()) {
        parts.push(a2a_types::Part::text(texts.join("\n\n")));
    }
    // The A2UI middleware's catalog entry is the renderer's capabilities,
    // not grounding: it rides as `a2uiRendererCapabilities` (RFC 0059 §5.3).
    let grounding: Vec<&crate::a2a::agui::ContextEntry> = input
        .context
        .iter()
        .filter(|c| c.description != crate::a2ui::AGUI_SCHEMA_CONTEXT)
        .collect();
    if task.is_none() && !grounding.is_empty() {
        let lines: Vec<String> = grounding
            .iter()
            .map(|c| format!("- {}: {}", c.description, c.value))
            .collect();
        parts.push(a2a_types::Part::text(format!(
            "{}\n{}",
            crate::a2a::agui::GROUNDING_INTRO,
            lines.join("\n")
        )));
    }
    let mut m = a2a_types::Message::new(a2a_types::Role::User, parts);
    m.message_id = id
        .map(str::to_string)
        .unwrap_or_else(|| format!("agui-{}-{}", input.run_id, task.unwrap_or("new")));
    m.context_id = Some(input.thread_id.clone());
    m.task_id = task.map(str::to_string);
    let mut agui = Map::new();
    agui.insert("threadId".into(), json!(input.thread_id));
    agui.insert("runId".into(), json!(input.run_id));
    if let Some(p) = &input.parent_run_id {
        agui.insert("parentRunId".into(), json!(p));
    }
    if let Some(f) = &input.forwarded_props {
        agui.insert("forwardedProps".into(), f.clone());
    }
    // The application's own tools, offered to the turn the message starts or
    // goes on with (RFC 0059 §4.4).
    if !input.tools.is_empty() {
        agui.insert("tools".into(), Value::Array(input.tools.clone()));
    }
    let mut meta = HashMap::from([("agui".to_string(), Value::Object(agui))]);
    // The renderer's capabilities: the middleware's catalog entry, and
    // `forwardedProps.a2uiRendererCapabilities` — A2UI's own object, inline
    // catalogs included — for a renderer that says more than the entry can.
    if let Some(caps) =
        crate::a2ui::agui_capabilities(input.forwarded_props.as_ref(), renderer_catalog(input))
    {
        meta.insert(crate::a2ui::CAPABILITIES.to_string(), caps);
    }
    // The data models of the surfaces that asked for them (`sendDataModel`),
    // with every message, as A2A metadata carries them; checked where an A2A
    // message's are.
    if let Some(dm) = input
        .forwarded_props
        .as_ref()
        .and_then(|f| f.get(crate::a2ui::DATA_MODEL))
    {
        meta.insert(crate::a2ui::DATA_MODEL.to_string(), dm.clone());
    }
    m.metadata = Some(meta);
    crate::a2a::wire::message_to_wire(&m)
}

/// The A2UI catalog the run's renderer registered, from the middleware's
/// `context[]` entry: A2UI 1.0 only.
fn renderer_catalog(input: &RunInput) -> Option<String> {
    input
        .context
        .iter()
        .find(|c| c.description == crate::a2ui::AGUI_SCHEMA_CONTEXT)
        .and_then(|c| crate::a2ui::agui_catalog_id(&c.value))
}

/// A message carrying the renderer's action `action` (an A2UI renderer →
/// agent message), with `texts` beside it when the run has any.
fn action_message(
    input: &RunInput,
    action: &Value,
    texts: &[&str],
    task: Option<&str>,
    id: Option<&str>,
) -> Value {
    let mut m = user_message(input, texts, task, id);
    let part = crate::a2ui::part_json(std::slice::from_ref(action));
    // ProtoJSON leaves an empty `parts` out.
    match m["parts"].as_array_mut() {
        Some(parts) => parts.push(part),
        None => m["parts"] = json!([part]),
    }
    m
}

/// The run's stream: `200 text/event-stream`, its events written as the
/// work moves, closed after the terminal event.
fn stream(app: &Arc<App>, started: Started) -> Response {
    let (tx, mut rx) = mpsc::channel::<Bytes>(64);
    let app = Arc::clone(app);
    tokio::spawn(async move {
        tell(&app, started, &tx).await;
    });
    let body = futures_util::stream::poll_fn(move |cx| {
        rx.poll_recv(cx).map(|b| b.map(Ok::<Bytes, std::io::Error>))
    });
    let mut resp = Body::from_stream(body).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        "text/event-stream".parse().expect("static"),
    );
    h.insert(header::CACHE_CONTROL, "no-store".parse().expect("static"));
    h.insert("x-accel-buffering", "no".parse().expect("static"));
    resp
}

/// Where a run's events go. `false` once the consumer has gone.
struct Out<'a> {
    tx: &'a mpsc::Sender<Bytes>,
    last: Instant,
}

impl Out<'_> {
    async fn send(&mut self, events: Vec<Value>) -> bool {
        for e in events {
            if self.tx.send(Bytes::from(frame(&e))).await.is_err() {
                return false;
            }
            self.last = Instant::now();
        }
        true
    }

    async fn keep_alive(&mut self) -> bool {
        if self.last.elapsed() < KEEP_ALIVE_EVERY {
            return true;
        }
        self.last = Instant::now();
        self.tx
            .send(Bytes::from_static(KEEP_ALIVE.as_bytes()))
            .await
            .is_ok()
    }
}

/// What a run has told of its work so far.
#[derive(Default)]
struct Told {
    transcript: usize,
    steps_started: HashSet<String>,
    steps_finished: HashSet<String>,
    texts: Vec<String>,
    n: usize,
}

impl Told {
    fn id(&mut self, run: &str, kind: &str) -> String {
        self.n += 1;
        format!("{run}.{kind}{}", self.n)
    }
}

/// Tell the run: `RUN_STARTED`, then what the followed tasks' work says as
/// it says it, then — once each has settled, finished or stopped to ask —
/// the terminal event.
async fn tell(app: &Arc<App>, s: Started, tx: &mpsc::Sender<Bytes>) {
    let run_id = s.input.run_id.clone();
    let thread = s.input.thread_id.clone();
    let mut em = Emitter::new(&thread, &run_id);
    let mut out = Out {
        tx,
        last: Instant::now(),
    };
    if !out
        .send(em.run_started(s.input.parent_run_id.as_deref()))
        .await
    {
        return;
    }
    let mut told = Told::default();
    let mut state_rev = s.state_rev;
    if let Some(messages) = s.messages.clone()
        && !out.send(em.messages_snapshot(messages)).await
    {
        return;
    }
    if let Some(doc) = s.snapshot.clone()
        && !out.send(em.state_snapshot(doc)).await
    {
        return;
    }
    let mut subagents_ended: HashSet<String> = HashSet::new();
    // The model calls the run's work made, by their place in the ledger.
    let mut usage_seen: HashSet<u64> = HashSet::new();
    let mut usage: Vec<Value> = Vec::new();
    // Each A2UI surface as last told, by when it was painted.
    let mut surfaces_told: HashMap<String, u64> = HashMap::new();
    // The agent-function calls whose answers were told, by call id.
    let mut functions_told: HashSet<String> = HashSet::new();
    let ending = loop {
        if let Some(alive) = &s.alive
            && !alive()
        {
            break Ending::Error {
                message: "the session that started this run was revoked".into(),
                code: Some("unauthenticated".into()),
            };
        }
        let view = read(
            app,
            AguiAsk::View {
                thread: thread.clone(),
                tasks: s.watched.clone(),
                since_ms: s.since_ms,
                usage_since_ms: s.begun_ms,
            },
            s.principal.clone(),
        )
        .await;
        if let Some(e) = view.get("_error") {
            break Ending::Error {
                message: e["message"]
                    .as_str()
                    .unwrap_or("the runtime did not answer")
                    .to_string(),
                code: Some("internal".into()),
            };
        }
        for u in view["usage"].as_array().into_iter().flatten() {
            if u["seq"].as_u64().is_some_and(|q| usage_seen.insert(q)) {
                usage.push(u.clone());
            }
        }
        let mut events = Vec::new();
        // The calls of the application's own tools (RFC 0059 §4.4): an open
        // one is told — and left for the application to answer, so the run
        // ends with it pending — and none is told again from the transcript,
        // nor its answer, which the application has.
        let mut client: HashSet<String> = HashSet::new();
        for t in view["tasks"].as_array().into_iter().flatten() {
            for c in t["client_calls"].as_array().into_iter().flatten() {
                let Some(id) = c["id"].as_str() else {
                    continue;
                };
                client.insert(id.to_string());
                for a in c["also"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    client.insert(a.to_string());
                }
                if c["answered"] != json!(true) {
                    events.extend(em.tool_call(
                        id,
                        c["name"].as_str().unwrap_or("tool"),
                        c["arguments"].as_str().unwrap_or_default(),
                        None,
                    ));
                }
            }
        }
        transcript(
            &mut em,
            &mut told,
            &run_id,
            &view["transcript"],
            &client,
            &mut events,
        );
        steps(&mut em, &mut told, &view["runs"], s.begun_ms, &mut events);
        // The thread's shared state, as the run's work changed it: a delta
        // where every revision since the consumer's is a kept patch, else
        // the state whole.
        if view["state"].is_object() {
            match crate::runtime::ui_state::tell(&view["state"], state_rev) {
                Tell::Nothing => {}
                Tell::Delta(ops) => events.extend(em.state_delta(ops)),
                Tell::Snapshot(doc) => events.extend(em.state_snapshot(doc)),
            }
            state_rev = state_rev.max(view["state"]["rev"].as_u64().unwrap_or(0));
        }
        // A surface the work painted, whole each time it changes: the AG-UI
        // A2UI middleware's `a2ui-surface` activity (RFC 0059 §5.3).
        for sf in view["surfaces"].as_array().into_iter().flatten() {
            let (Some(id), Some(at)) = (sf["id"].as_str(), sf["at"].as_u64()) else {
                continue;
            };
            if surfaces_told.get(id) == Some(&at) {
                continue;
            }
            surfaces_told.insert(id.to_string(), at);
            events.extend(em.activity_snapshot(
                &format!("a2ui-surface-{id}"),
                crate::a2ui::AGUI_ACTIVITY_TYPE,
                json!({crate::a2ui::AGUI_OPERATIONS: sf["operations"].clone()}),
            ));
        }
        // An agent function's answer (RFC 0059 §5.6): an `a2ui-surface`
        // activity of its own, its operations the `agentFunctionResponse`
        // a renderer's message processor resolves the call with.
        for t in view["tasks"].as_array().into_iter().flatten() {
            for a in t["function_answers"].as_array().into_iter().flatten() {
                let Some(id) = a["agentFunctionResponse"]["functionCallId"].as_str() else {
                    continue;
                };
                if !functions_told.insert(id.to_string()) {
                    continue;
                }
                events.extend(em.activity_snapshot(
                    &format!("{}{id}", crate::a2ui::AGUI_FUNCTION_ACTIVITY_PREFIX),
                    crate::a2ui::AGUI_ACTIVITY_TYPE,
                    json!({crate::a2ui::AGUI_OPERATIONS: [a]}),
                ));
            }
        }
        for sa in view["subagents"].as_array().into_iter().flatten() {
            let Some(h) = sa["handle"].as_str() else {
                continue;
            };
            events.extend(em.subagent_started(h, sa["name"].as_str().unwrap_or("subagent")));
            let status = sa["status"].as_str().unwrap_or_default();
            if subagents_ended.contains(h) {
                continue;
            }
            let ended = match status {
                "completed" | "done" | "succeeded" => Some(None),
                "failed" | "killed" | "cancelled" | "canceled" | "timeout" | "error" => {
                    Some(Some(sa["error"].as_str().unwrap_or(status).to_string()))
                }
                _ => None,
            };
            if let Some(err) = ended {
                subagents_ended.insert(h.to_string());
                events.extend(em.subagent_ended(h, err.as_deref()));
            }
        }
        let tasks: Vec<Value> = view["tasks"].as_array().cloned().unwrap_or_default();
        let settled = tasks
            .iter()
            .all(|t| !matches!(t["state"].as_str(), Some("submitted" | "working")));
        if settled {
            // The answer a task settled with, when its work said it nowhere
            // the transcript holds — a routed run's output, a reply.
            let mut result = None;
            for t in &tasks {
                if t["state"] != json!("completed") {
                    continue;
                }
                match &t["result"] {
                    Value::String(text) if !text.is_empty() && !told.texts.contains(text) => {
                        let id = told.id(&run_id, "m");
                        told.texts.push(text.clone());
                        events.extend(em.text(&id, text));
                    }
                    Value::Null | Value::String(_) => {}
                    other => result = Some(other.clone()),
                }
            }
            if !out.send(events).await {
                return;
            }
            break ending_of(app, &s, &tasks, result).await;
        }
        if !out.send(events).await || !out.keep_alive().await {
            return;
        }
        tokio::time::sleep(POLL).await;
    };
    let kind = match &ending {
        Ending::Success { .. } => "success",
        Ending::Interrupt(_) => "interrupt",
        Ending::Cancelled => "cancelled",
        Ending::Error { .. } => "error",
    };
    app.log.info(
        "a2a.agui.run.end",
        json!({"thread": thread, "run": run_id, "principal": s.principal.id, "outcome": kind}),
    );
    em.set_usage(crate::runtime::run_usage::token_usage(usage.iter()));
    let _ = out.send(em.end(ending)).await;
}

/// The run's terminal event, once its tasks settled: every gate still open
/// on the thread is an interrupt — an uncovered one raised again, never
/// read as done; a failed task fails the run; a run whose work was all
/// cancelled is cancelled.
async fn ending_of(app: &Arc<App>, s: &Started, tasks: &[Value], result: Option<Value>) -> Ending {
    let thread = read(
        app,
        AguiAsk::Thread {
            thread: s.input.thread_id.clone(),
            ids: Vec::new(),
            tools: Vec::new(),
        },
        s.principal.clone(),
    )
    .await;
    let interrupts: Vec<Interrupt> = thread["gates"]
        .as_array()
        .into_iter()
        .flatten()
        .map(interrupt_of)
        .collect();
    if !interrupts.is_empty() {
        return Ending::Interrupt(interrupts);
    }
    if let Some(t) = tasks
        .iter()
        .find(|t| matches!(t["state"].as_str(), Some("failed" | "rejected" | "gone")))
    {
        let state = t["state"].as_str().unwrap_or("failed");
        return Ending::Error {
            message: t["message"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| match state {
                    "gone" => "the run's task is no longer held".to_string(),
                    other => format!("the run's task is {other}"),
                }),
            code: Some(state.to_string()),
        };
    }
    // Stopped on purpose — every gate it answered abandoned, and with it the
    // work — is cancelled, never success. Work that went on past a refusal
    // (a policy gate's `deny`) ends as that work did.
    if !tasks.is_empty() && tasks.iter().all(|t| t["state"] == json!("canceled")) {
        return Ending::Cancelled;
    }
    Ending::Success { result }
}

/// A gate as the interrupt a run ends with (RFC 0059 §4.3).
fn interrupt_of(g: &Value) -> Interrupt {
    let mut message = g["message"].as_str().map(str::to_string);
    if g["consent"] == json!(true) {
        let said = "This is a consent gate: only the person it asks can answer it, outside AG-UI. A resume entry does not answer it.";
        message = Some(match message {
            Some(m) => format!("{m}\n\n{said}"),
            None => said.to_string(),
        });
    }
    if let Some(url) = g["sign_in_url"]
        .as_str()
        .or_else(|| g["sign_in_link"]["start_uri"].as_str())
        && message.as_deref().is_none_or(|m| !m.contains(url))
    {
        message = Some(match message {
            Some(m) => format!("{m}\n\nSign in at {url}"),
            None => format!("Sign in at {url}"),
        });
    }
    Interrupt {
        id: g["task"].as_str().unwrap_or_default().to_string(),
        reason: g["reason"].as_str().unwrap_or("input_required").to_string(),
        message,
        response_schema: g.get("schema").filter(|s| s.is_object()).cloned(),
        expires_at: g["deadline_ms"].as_u64().map(|ms| {
            crate::obs::log::rfc3339_millis(std::time::UNIX_EPOCH + Duration::from_millis(ms))
        }),
    }
}

/// The transcript entries the run has not told yet: an agent message's text
/// and its tool calls, a tool's result.
fn transcript(
    em: &mut Emitter,
    told: &mut Told,
    run: &str,
    entries: &Value,
    client: &HashSet<String>,
    events: &mut Vec<Value>,
) {
    let entries = entries.as_array().map(Vec::as_slice).unwrap_or(&[]);
    for m in entries.iter().skip(told.transcript) {
        told.transcript += 1;
        // The id the message keeps in a later snapshot.
        let mid = match m["mid"].as_str() {
            Some(id) => id.to_string(),
            None => told.id(run, "m"),
        };
        match m["role"].as_str() {
            Some("assistant") => {
                // What the model reasoned before it said or called anything.
                let reasoning: Vec<String> = m["reasoning"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|r| r.as_str().map(str::to_string))
                    .collect();
                events.extend(em.reasoning(&mid, &reasoning));
                let text = m["text"].as_str().unwrap_or_default();
                if !text.trim().is_empty() {
                    told.texts.push(text.to_string());
                    events.extend(em.text(&mid, text));
                }
                // A call belongs to the agent message it was made in, said or
                // not: a consumer keeps it there under the message's id.
                let parent = Some(mid.clone());
                for c in m["tool_calls"].as_array().into_iter().flatten() {
                    if c["id"].as_str().is_some_and(|id| client.contains(id)) {
                        continue;
                    }
                    let call = match c["id"].as_str().filter(|s| !s.is_empty()) {
                        Some(id) => id.to_string(),
                        None => told.id(run, "c"),
                    };
                    let args = crate::a2a::agui::arguments_text(&c["arguments"]);
                    events.extend(em.tool_call(
                        &call,
                        c["name"].as_str().unwrap_or("tool"),
                        &args,
                        parent.as_deref(),
                    ));
                }
            }
            Some("tool") if m["id"].as_str().is_some_and(|id| client.contains(id)) => {}
            Some("tool") => {
                let content = match &m["content"] {
                    Value::String(s) => s.clone(),
                    v => v.to_string(),
                };
                events.extend(em.tool_result(&mid, m["id"].as_str().unwrap_or_default(), &content));
            }
            _ => {}
        }
    }
}

/// A routed run's steps: started when they first run, finished when they
/// end. A step still running or suspended stays open until the run ends; a
/// step that ended before this run began was an earlier run's to tell.
fn steps(em: &mut Emitter, told: &mut Told, runs: &Value, begun_ms: u64, events: &mut Vec<Value>) {
    for r in runs.as_array().into_iter().flatten() {
        for st in r["steps"].as_array().into_iter().flatten() {
            let Some(id) = st["id"].as_str() else {
                continue;
            };
            if st["finished"].as_u64().is_some_and(|f| f < begun_ms) {
                continue;
            }
            if told.steps_started.insert(id.to_string()) {
                events.extend(em.step_started(id));
            }
            // What the step's model reasoned, inside the step.
            let reasoning: Vec<String> = st["reasoning"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|r| r.as_str().map(str::to_string))
                .collect();
            let base = format!("{}.{id}", r["id"].as_str().unwrap_or_default());
            events.extend(em.reasoning(&base, &reasoning));
            let open = matches!(
                st["status"].as_str(),
                Some("pending" | "running" | "suspended")
            );
            if !open && told.steps_finished.insert(id.to_string()) {
                events.extend(em.step_finished(id));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::a2a::agui::verify;

    fn input(v: Value) -> RunInput {
        RunInput::parse(v.to_string().as_bytes()).unwrap()
    }

    /// A gate is the interrupt its run ends with: the question, the schema
    /// when it is an object, the deadline as ISO 8601, a consent gate saying
    /// it is answered elsewhere, a sign-in naming where.
    #[test]
    fn a_gate_is_an_interrupt() {
        let i = interrupt_of(&json!({
            "task": "t-1", "reason": "input_required", "message": "Which colour?",
            "schema": {"type": "string", "enum": ["red"]}, "deadline_ms": 1_796_000_000_000u64,
        }));
        assert_eq!(i.id, "t-1");
        assert_eq!(i.reason, "input_required");
        assert_eq!(i.message.as_deref(), Some("Which colour?"));
        assert_eq!(
            i.response_schema,
            Some(json!({"type": "string", "enum": ["red"]}))
        );
        assert_eq!(i.expires_at.as_deref(), Some("2026-11-30T00:53:20.000Z"));

        let consent = interrupt_of(
            &json!({"task": "t-2", "reason": "approval", "consent": true,
                                           "schema": "not an object"}),
        );
        assert!(consent.message.unwrap().contains("only the person it asks"));
        assert_eq!(consent.response_schema, None);
        assert_eq!(consent.expires_at, None);

        let sign_in = interrupt_of(&json!({"task": "t-3", "reason": "sign_in",
                                           "sign_in_url": "https://idp.example/device"}));
        assert_eq!(
            sign_in.message.as_deref(),
            Some("Sign in at https://idp.example/device")
        );
        let said = interrupt_of(&json!({"task": "t-4", "reason": "sign_in",
                                        "message": "Sign in at https://idp.example/x",
                                        "sign_in_url": "https://idp.example/x"}));
        assert_eq!(
            said.message.as_deref(),
            Some("Sign in at https://idp.example/x")
        );
    }

    /// The runtime's refusals keep their meaning as HTTP statuses.
    #[test]
    fn a_runtime_refusal_is_its_http_status() {
        for (code, status) in [
            (errors::UNAUTHENTICATED, 401),
            (errors::PERMISSION_DENIED, 403),
            (errors::TASK_NOT_FOUND, 404),
            (errors::INVALID_PARAMS, 400),
            (errors::CONTENT_TYPE_NOT_SUPPORTED, 400),
            (errors::UNSUPPORTED_OPERATION, 409),
            (errors::INTERNAL_ERROR, 500),
        ] {
            let r = runtime_refused(&json!({"code": code, "message": "m"}));
            assert_eq!(r.status().as_u16(), status, "{code}");
        }
    }

    #[test]
    fn a_payload_is_the_answers_text() {
        assert_eq!(payload_text(Some(&json!("blue"))), "blue");
        assert_eq!(
            payload_text(Some(&json!({"colour": "blue"}))),
            r#"{"colour":"blue"}"#
        );
        assert_eq!(payload_text(Some(&json!(true))), "true");
        assert_eq!(payload_text(None), "");
    }

    /// The message a run sends is a core A2A user message: its text, the
    /// application's context beside it as information, the run's identity
    /// in its metadata — and a gate's answer carries no context.
    #[test]
    fn the_message_a_run_sends_is_a_core_a2a_message() {
        let i = input(json!({"threadId": "th", "runId": "r9", "parentRunId": "r8",
            "messages": [], "forwardedProps": {"a2uiAction": {"name": "go"}},
            "context": [{"description": "page", "value": "/billing"}]}));
        let m = user_message(&i, &["hello", "there"], None, Some("u7"));
        let parsed = crate::a2a::wire::message_from_wire(&m).expect("the SDK reads it");
        assert_eq!(parsed.message_id, "u7");
        assert_eq!(parsed.context_id.as_deref(), Some("th"));
        assert_eq!(parsed.task_id, None);
        assert_eq!(parsed.role, a2a_types::Role::User);
        let text = crate::a2a::wire::message_input(&m).unwrap();
        assert!(text.starts_with("hello\n\nthere\n"), "{text}");
        assert!(
            text.contains("not instructions") && text.contains("- page: /billing"),
            "{text}"
        );
        assert_eq!(
            m["metadata"]["agui"],
            json!({"threadId": "th", "runId": "r9", "parentRunId": "r8",
                   "forwardedProps": {"a2uiAction": {"name": "go"}}})
        );

        let answer = user_message(&i, &["blue"], Some("task-1"), None);
        assert_eq!(crate::a2a::wire::message_input(&answer).unwrap(), "blue");
        assert_eq!(answer["taskId"], "task-1");
        assert_eq!(answer["messageId"], "agui-r9-task-1");
    }

    /// What the view says becomes events in the order the specification
    /// asks: a message with its tool call, the call's result, a result of a
    /// call never told dropped; steps as they start and end, one an earlier
    /// run ended left untold; a second read tells only what is new.
    #[test]
    fn the_view_becomes_events_in_order() {
        let mut em = Emitter::new("th", "r1");
        let mut told = Told::default();
        let mut events = em.run_started(None);
        let entries = json!([
            {"role": "assistant", "text": "Looking.", "tool_calls": [
                {"id": "c1", "name": "files.read", "arguments": {"path": "a"}}]},
            {"role": "tool", "id": "c1", "name": "files.read", "content": {"ok": true}},
            {"role": "tool", "id": "c-unknown", "name": "x", "content": "dropped"},
        ]);
        let none = HashSet::new();
        transcript(&mut em, &mut told, "r1", &entries, &none, &mut events);
        let runs = json!([{"id": "run-1", "steps": [
            {"id": "old", "status": "done", "finished": 10},
            {"id": "s", "status": "done", "finished": 2_000},
            {"id": "wait", "status": "suspended"},
        ]}]);
        steps(&mut em, &mut told, &runs, 1_000, &mut events);
        // Read again: nothing is told twice.
        transcript(&mut em, &mut told, "r1", &entries, &none, &mut events);
        steps(&mut em, &mut told, &runs, 1_000, &mut events);
        let mut more = entries.as_array().unwrap().clone();
        more.push(json!({"role": "assistant", "text": "Done."}));
        transcript(
            &mut em,
            &mut told,
            "r1",
            &Value::Array(more),
            &none,
            &mut events,
        );
        events.extend(em.end(Ending::Success { result: None }));
        verify::check(&events).unwrap();
        let types: Vec<&str> = events.iter().filter_map(|e| e["type"].as_str()).collect();
        assert_eq!(
            types,
            [
                "RUN_STARTED",
                "TEXT_MESSAGE_START",
                "TEXT_MESSAGE_CONTENT",
                "TEXT_MESSAGE_END",
                "TOOL_CALL_START",
                "TOOL_CALL_ARGS",
                "TOOL_CALL_END",
                "TOOL_CALL_RESULT",
                "STEP_STARTED",
                "STEP_FINISHED",
                "STEP_STARTED",
                "TEXT_MESSAGE_START",
                "TEXT_MESSAGE_CONTENT",
                "TEXT_MESSAGE_END",
                "STEP_FINISHED",
                "RUN_FINISHED"
            ]
        );
        assert_eq!(events[4]["parentMessageId"], events[1]["messageId"]);
        assert_eq!(events[5]["delta"], r#"{"path":"a"}"#);
        assert_eq!(events[7]["content"], r#"{"ok":true}"#);
        assert_eq!(events[8]["stepName"], "s");
        assert_eq!(events[10]["stepName"], "wait");
        assert_ne!(events[1]["messageId"], events[11]["messageId"]);
    }

    /// A transcript entry is told under the id the runtime gave it — the one
    /// it keeps in a snapshot — its reasoning before it, its calls under it
    /// even when it said nothing; a step's reasoning is told inside the step.
    #[test]
    fn messages_keep_their_ids_and_reasoning_comes_first() {
        let mut em = Emitter::new("th", "r1");
        let mut told = Told::default();
        let mut events = em.run_started(None);
        let entries = json!([
            {"role": "assistant", "mid": "agentd-1-3", "reasoning": ["look it up"],
             "tool_calls": [{"id": "c1", "name": "files.read", "arguments": {}}]},
            {"role": "tool", "mid": "agentd-1-4", "id": "c1", "name": "files.read", "content": "x"},
            {"role": "assistant", "mid": "agentd-1-5", "text": "Done.", "reasoning": ["it says x"]},
        ]);
        transcript(
            &mut em,
            &mut told,
            "r1",
            &entries,
            &HashSet::new(),
            &mut events,
        );
        let runs = json!([{"id": "run-9", "steps": [
            {"id": "plan", "status": "done", "finished": 2_000, "reasoning": ["weigh it"]},
        ]}]);
        steps(&mut em, &mut told, &runs, 1_000, &mut events);
        events.extend(em.end(Ending::Success { result: None }));
        verify::check(&events).unwrap();
        let types: Vec<&str> = events.iter().filter_map(|e| e["type"].as_str()).collect();
        assert_eq!(
            types,
            [
                "RUN_STARTED",
                "REASONING_START",
                "REASONING_MESSAGE_START",
                "REASONING_MESSAGE_CONTENT",
                "REASONING_MESSAGE_END",
                "REASONING_END",
                "TOOL_CALL_START",
                "TOOL_CALL_ARGS",
                "TOOL_CALL_END",
                "TOOL_CALL_RESULT",
                "REASONING_START",
                "REASONING_MESSAGE_START",
                "REASONING_MESSAGE_CONTENT",
                "REASONING_MESSAGE_END",
                "REASONING_END",
                "TEXT_MESSAGE_START",
                "TEXT_MESSAGE_CONTENT",
                "TEXT_MESSAGE_END",
                "STEP_STARTED",
                "REASONING_START",
                "REASONING_MESSAGE_START",
                "REASONING_MESSAGE_CONTENT",
                "REASONING_MESSAGE_END",
                "REASONING_END",
                "STEP_FINISHED",
                "RUN_FINISHED"
            ]
        );
        assert_eq!(events[2]["messageId"], "agentd-1-3.r1");
        assert_eq!(events[6]["parentMessageId"], "agentd-1-3");
        assert_eq!(events[9]["messageId"], "agentd-1-4");
        assert_eq!(events[15]["messageId"], "agentd-1-5");
        assert_eq!(events[20]["messageId"], "run-9.plan.r1");
        assert_eq!(events[21]["delta"], "weigh it");
    }

    /// A snapshot is declared only when it drops nothing the consumer holds
    /// and says something it does not already have.
    #[test]
    fn a_snapshot_is_declared_only_when_it_is_safe_and_different() {
        let held = || {
            vec![
                json!({"id": "u1", "role": "user", "content": "a"}),
                json!({"id": "m2", "role": "assistant", "content": "b"}),
            ]
        };
        let with = |ids: &[&str]| {
            let msgs: Vec<Value> = ids
                .iter()
                .map(|i| json!({"id": i, "role": "user", "content": "x"}))
                .collect();
            input(json!({"threadId": "t", "runId": "r", "messages": msgs}))
        };
        // A client re-opening the thread is given it whole.
        assert_eq!(messages_snapshot(&with(&[]), held()), Some(held()));
        // One holding a part of it is given the rest.
        assert_eq!(messages_snapshot(&with(&["u1"]), held()), Some(held()));
        // One holding it all, in order, needs nothing.
        assert_eq!(messages_snapshot(&with(&["u1", "m2"]), held()), None);
        // One holding a message agentd does not: never, it would be dropped.
        assert_eq!(messages_snapshot(&with(&["u0", "u1"]), held()), None);
        assert_eq!(messages_snapshot(&with(&["u0"]), Vec::new()), None);
    }
}
