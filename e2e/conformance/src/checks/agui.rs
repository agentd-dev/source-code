// SPDX-License-Identifier: AGPL-3.0-only
//! The AG-UI 1.0 door (RFC 0059 §4), held from outside: a client that speaks
//! AG-UI over HTTP + SSE and nothing else drives the real daemon, and every
//! stream it reads is held to the protocol — `200 text/event-stream`, one
//! `data:` line per event, LF only, every event valid against AG-UI 1.0's
//! own schema (vendored under `apps/agentd/tests/ag-ui/vendor/`), the
//! stream in the specification's order and ending with its terminal event.
//!
//! The order and the schema are checked by the same checker agentd's own
//! tests use (`apps/agentd/src/a2a/agui/verify.rs`, with the dependency-free
//! JSON Schema validator and JSON Patch it reads), compiled into this crate
//! from its source — never linked from the agentd library — and itself held
//! to the specification's own conformance streams in agentd's unit tests.

use serde_json::{Value, json};

use crate::checks::util::{exchange, free_port, mock_llm, wait_ready, write_file};
use crate::harness::{Daemon, MockLlm, TempDir};
use crate::{Category, Check, Harness, Outcome};

#[path = "../../../../apps/agentd/src/a2a/agui/verify.rs"]
#[allow(dead_code)]
mod verify;

pub fn checks() -> Vec<Check> {
    vec![
        Check {
            id: "ag-ui/lifecycle-and-text",
            category: Category::AgUi,
            desc: "GET on the door is AgentCapabilities; a run answers 200 text/event-stream, one data line per event, LF only, every event AG-UI 1.0's and in its order: RUN_STARTED declaring protocolVersion 1.0, the answer as a text message, RUN_FINISHED; the same input again starts nothing; a malformed input is a 400 with no stream",
            run: lifecycle_and_text,
        },
        Check {
            id: "ag-ui/messages-snapshot",
            category: Category::AgUi,
            desc: "a client re-opening a thread with no messages is given MESSAGES_SNAPSHOT first — each message under the id it was streamed by — one holding the whole thread is given none, and one holding a message agentd never kept is given none, since it would drop that message",
            run: messages_snapshot,
        },
        Check {
            id: "ag-ui/interrupt-and-resume",
            category: Category::AgUi,
            desc: "a turn's human gate ends the run RUN_FINISHED with the interrupt outcome (its id, reason input_required, the gate's question and responseSchema); a resume entry whose payload the schema refuses raises the same interrupt again, and a valid one resumes the turn to a success",
            run: interrupt_and_resume,
        },
        Check {
            id: "ag-ui/frontend-tool-round-trip",
            category: Category::AgUi,
            desc: "a call of a tool the run's input declares streams with its arguments and no result, and the run ends a success whose pendingToolCallIds are exactly those calls; a run continuing the thread without a tool message for each is a 400, and one carrying them resumes the turn with the results",
            run: frontend_tool_round_trip,
        },
        Check {
            id: "ag-ui/shared-state",
            category: Category::AgUi,
            desc: "a workflow's ui.state patches are told as STATE_DELTA against the input's state and a set as STATE_SNAPSHOT, the replayed state equalling the thread's; a run that brings no state is given STATE_SNAPSHOT first, and one bringing the thread's own is told nothing",
            run: shared_state,
        },
        Check {
            id: "ag-ui/a2ui-activity-and-action",
            category: Category::AgUi,
            desc: "a run whose context carries the A2UI middleware's catalog entry is told a gate's form as ACTIVITY_SNAPSHOT (activityType a2ui-surface, replace, the A2UI operations) before its interrupt, and forwardedProps.a2uiAction on that surface answers the gate; a forwardedProps.a2uiCallAgentFunction for a function the agent does not define is answered as an a2ui-surface activity a2ui-function-<functionCallId> whose operations are an agentFunctionResponse with error UNKNOWN_FUNCTION",
            run: a2ui_activity_and_action,
        },
        Check {
            id: "ag-ui/reasoning",
            category: Category::AgUi,
            desc: "the capabilities declare reasoning; a reasoning model's readable summary is told as REASONING_START, a reasoning message, REASONING_END before the call or the text it led to, and its encrypted reasoning is never sent — no REASONING_ENCRYPTED_VALUE, no encrypted bytes in the stream or a later snapshot",
            run: reasoning,
        },
        Check {
            id: "ag-ui/usage",
            category: Category::AgUi,
            desc: "RUN_FINISHED.usage is one TokenUsage per model with the calls' input and output tokens and their total, and cachedInputTokens and reasoningTokens where the provider reported them — absent, never zero, where it did not; a run that resumes an interrupted one reports only the calls it made itself, and a run that made no call carries no usage",
            run: usage,
        },
    ]
}

/// What the mock model's Responses answers carry beside a turn's reasoning:
/// the artefact a client must never be shown.
const ENCRYPTED: &str = "mock-encrypted-reasoning-never-shown";

/// A model asked on the Responses API, where the mock returns reasoning.
const REASONING_MODEL: &str = "gpt-6.1-sol";

/// The AG-UI A2UI middleware's `context[]` entry description, matched exactly.
const A2UI_SCHEMA_CONTEXT: &str = "A2UI Component Schema — available components for generating UI surfaces. Use these component names and properties when creating A2UI operations.";
const A2UI_BASIC: &str = "https://a2ui.org/specification/v1_0/catalogs/basic/catalog.json";

/// The vendored AG-UI 1.0 schema, made checkable.
fn schema() -> Value {
    let raw = include_str!("../../../../apps/agentd/tests/ag-ui/vendor/schema.json");
    verify::closed_schema(&serde_json::from_str(raw).expect("the vendored AG-UI schema"))
}

/// A daemon with the AG-UI door, a mock model answering from `playbook` as
/// `model`, and `extra` configuration.
struct Door {
    addr: String,
    _daemon: Daemon,
    _llm: MockLlm,
    _tmp: TempDir,
}

fn door(h: &Harness, playbook: &Value, model: &str, extra: &str) -> Door {
    let tmp = h.tempdir();
    let llm = mock_llm(h, &tmp, playbook);
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let cfg = write_file(
        &tmp,
        "agentd.yaml",
        &format!(
            "agent:\n  name: agui-conf\n  instruction: test\n  preflight: never\n\
             intelligence:\n  endpoints: {}\n  model: {model}\n\
             store:\n  kind: memory\n\
             a2a:\n  listen: http://127.0.0.1:{port}\n  agui: {{enabled: true}}\n\
             lifecycle:\n  run_until: drained\n{extra}",
            llm.uri
        ),
    );
    let daemon = h.spawn(&["--config", &cfg]);
    wait_ready(&addr);
    Door {
        addr,
        _daemon: daemon,
        _llm: llm,
        _tmp: tmp,
    }
}

fn input(thread: &str, run: &str, messages: Value) -> Value {
    json!({"threadId": thread, "runId": run, "protocolVersion": "1.0", "messages": messages})
}

fn user(id: &str, text: &str) -> Value {
    json!({"id": id, "role": "user", "content": text})
}

/// POST `input` to the door: the status, the content type and the body.
fn post(addr: &str, input: &Value) -> (u16, Option<String>, String) {
    let (status, headers, body) = exchange(
        addr,
        "POST",
        "/agui",
        &[
            ("Content-Type", "application/json"),
            ("Accept", "text/event-stream"),
        ],
        &input.to_string(),
    );
    let ct = crate::checks::util::header(&headers, "content-type").map(str::to_string);
    (status, ct, body)
}

/// One run's events, the stream held to the protocol whole: the response,
/// the framing, every event against the schema, the order, the terminal
/// event, and `RUN_STARTED` naming the run.
fn run(addr: &str, input: &Value) -> Result<Vec<Value>, String> {
    let (status, ct, body) = post(addr, input);
    if status != 200 {
        return Err(format!("the run did not start: {status} {body}"));
    }
    if ct.as_deref() != Some("text/event-stream") {
        return Err(format!("content type {ct:?}, not text/event-stream"));
    }
    if body.contains('\r') {
        return Err(format!("a frame is not LF-only: {body:?}"));
    }
    let mut events = Vec::new();
    for frame in body.split("\n\n").filter(|f| !f.is_empty()) {
        if frame.contains('\n') {
            return Err(format!("a frame of more than one line: {frame:?}"));
        }
        if frame.starts_with(':') {
            continue;
        }
        let Some(data) = frame.strip_prefix("data: ") else {
            return Err(format!("a frame that is no data line: {frame:?}"));
        };
        events.push(
            serde_json::from_str::<Value>(data)
                .map_err(|e| format!("a data line that is no JSON event ({e}): {data}"))?,
        );
    }
    let s = schema();
    for (i, e) in events.iter().enumerate() {
        if let Err(errs) = verify::check_schema(&s, e) {
            return Err(format!("event {i} is not AG-UI 1.0: {e}\n{errs:?}"));
        }
    }
    verify::check(&events).map_err(|e| format!("{e}\n{events:#?}"))?;
    if !verify::terminated(&events) {
        return Err(format!(
            "the stream ends short of its terminal event: {events:#?}"
        ));
    }
    let first = &events[0];
    if first["type"] != "RUN_STARTED"
        || first["protocolVersion"] != "1.0"
        || first["threadId"] != input["threadId"]
        || first["runId"] != input["runId"]
    {
        return Err(format!(
            "RUN_STARTED names the run and declares protocolVersion 1.0: {first}"
        ));
    }
    Ok(events)
}

fn types(events: &[Value]) -> Vec<&str> {
    events.iter().filter_map(|e| e["type"].as_str()).collect()
}

fn said(events: &[Value]) -> String {
    events
        .iter()
        .filter(|e| e["type"] == "TEXT_MESSAGE_CONTENT")
        .filter_map(|e| e["delta"].as_str())
        .collect()
}

fn last(events: &[Value]) -> &Value {
    events.last().expect("a terminal event")
}

fn first_of<'e>(events: &'e [Value], t: &str) -> Result<&'e Value, String> {
    events
        .iter()
        .find(|e| e["type"] == t)
        .ok_or_else(|| format!("no {t}: {events:#?}"))
}

fn ensure(cond: bool, why: impl FnOnce() -> String) -> Result<(), String> {
    if cond { Ok(()) } else { Err(why()) }
}

fn outcome(r: Result<(), String>) -> Outcome {
    match r {
        Ok(()) => Outcome::pass(),
        Err(e) => Outcome::fail(e),
    }
}

// ---- the checks ------------------------------------------------------------------

fn lifecycle_and_text(h: &Harness) -> Outcome {
    outcome((|| {
        let d = door(
            h,
            &json!({"turns": [{"content": "Hello from the door."}]}),
            "mock",
            "",
        );
        let (status, _, caps) = exchange(&d.addr, "GET", "/agui", &[], "");
        ensure(status == 200, || {
            format!("GET is the capabilities: {status} {caps}")
        })?;
        let caps: Value = serde_json::from_str(&caps).map_err(|e| format!("{e}: {caps}"))?;
        verify::check_def(&schema(), "AgentCapabilities", &caps)
            .map_err(|e| format!("not AgentCapabilities: {e:?} {caps}"))?;

        let one = input("t-life", "r-1", json!([user("u1", "hi")]));
        let ev = run(&d.addr, &one)?;
        ensure(
            types(&ev)
                == [
                    "RUN_STARTED",
                    "TEXT_MESSAGE_START",
                    "TEXT_MESSAGE_CONTENT",
                    "TEXT_MESSAGE_END",
                    "RUN_FINISHED",
                ],
            || format!("{ev:#?}"),
        )?;
        ensure(ev[1]["role"] == "assistant", || format!("{}", ev[1]))?;
        ensure(said(&ev) == "Hello from the door.", || format!("{ev:#?}"))?;
        ensure(last(&ev).get("outcome").is_none(), || {
            format!("success is no outcome: {}", last(&ev))
        })?;

        // Sent again whole, the input brings nothing new.
        let mut whole = one["messages"].as_array().cloned().unwrap_or_default();
        whole.push(json!({"id": ev[1]["messageId"], "role": "assistant", "content": "Hello from the door."}));
        let again = run(&d.addr, &input("t-life", "r-2", Value::Array(whole)))?;
        ensure(types(&again) == ["RUN_STARTED", "RUN_FINISHED"], || {
            format!("nothing new, nothing told: {again:#?}")
        })?;

        let (status, ct, body) = post(&d.addr, &json!({"threadId": "t", "runId": "r"}));
        ensure(
            status == 400 && ct.as_deref() != Some("text/event-stream") && !body.contains("data:"),
            || format!("a malformed input is an HTTP error with no stream: {status} {body}"),
        )
    })())
}

fn messages_snapshot(h: &Harness) -> Outcome {
    outcome((|| {
        let d = door(h, &json!({"turns": [{"content": "Noted."}]}), "mock", "");
        let ev = run(
            &d.addr,
            &input("t-snap", "r-1", json!([user("u1", "note this")])),
        )?;
        let answer = first_of(&ev, "TEXT_MESSAGE_START")?["messageId"].clone();
        let back = run(&d.addr, &input("t-snap", "r-2", json!([])))?;
        ensure(
            types(&back) == ["RUN_STARTED", "MESSAGES_SNAPSHOT", "RUN_FINISHED"],
            || format!("a re-opened thread is given whole, first: {back:#?}"),
        )?;
        let want = json!([user("u1", "note this"),
                          {"id": answer, "role": "assistant", "content": "Noted."}]);
        ensure(back[1]["messages"] == want, || {
            format!("each message under the id it was streamed by: {}", back[1])
        })?;
        let same = run(&d.addr, &input("t-snap", "r-3", want.clone()))?;
        ensure(types(&same) == ["RUN_STARTED", "RUN_FINISHED"], || {
            format!("a client holding the thread is given nothing: {same:#?}")
        })?;
        let mut theirs = want.as_array().cloned().unwrap_or_default();
        theirs.insert(
            0,
            json!({"id": "app-1", "role": "assistant", "content": "the app's own"}),
        );
        let kept = run(&d.addr, &input("t-snap", "r-4", Value::Array(theirs)))?;
        ensure(types(&kept) == ["RUN_STARTED", "RUN_FINISHED"], || {
            format!("a snapshot that would drop the client's message is not sent: {kept:#?}")
        })
    })())
}

fn interrupt_and_resume(h: &Harness) -> Outcome {
    outcome((|| {
        let schema = json!({"type": "object", "properties": {"colour": {"type": "string", "enum": ["red", "blue"]}},
                            "required": ["colour"]});
        let d = door(
            h,
            &json!({"turns": [
                {"tool_calls": [{"name": "ask_human", "arguments": {"question": "Which colour?", "schema": schema}}]},
                {"content": "Painted it."}
            ]}),
            "mock",
            "",
        );
        let history = json!([user("u1", "paint the badge")]);
        let one = run(&d.addr, &input("t-gate", "r-1", history.clone()))?;
        let out = &last(&one)["outcome"];
        ensure(out["type"] == "interrupt", || format!("{one:#?}"))?;
        let int = &out["interrupts"][0];
        ensure(
            int["reason"] == "input_required"
                && int["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("Which colour?"))
                && int["responseSchema"] == schema,
            || format!("the gate as its interrupt: {int}"),
        )?;
        let id = int["id"].clone();
        let mut bad = input("t-gate", "r-2", history.clone());
        bad["resume"] =
            json!([{"interruptId": id, "status": "resolved", "payload": {"colour": "green"}}]);
        let two = run(&d.addr, &bad)?;
        ensure(last(&two)["outcome"]["interrupts"][0]["id"] == id, || {
            format!("a refused answer raises the interrupt again: {two:#?}")
        })?;
        let mut good = input("t-gate", "r-3", history);
        good["resume"] =
            json!([{"interruptId": id, "status": "resolved", "payload": {"colour": "blue"}}]);
        let three = run(&d.addr, &good)?;
        ensure(
            last(&three).get("outcome").is_none() && said(&three) == "Painted it.",
            || format!("a valid answer resumes the turn: {three:#?}"),
        )
    })())
}

fn frontend_tool_round_trip(h: &Harness) -> Outcome {
    outcome((|| {
        let d = door(
            h,
            &json!({"turns": [
                {"tool_calls": [{"name": "confirm_order", "arguments": {"qty": 2}}]},
                {"echo_tool_result": true}
            ]}),
            "mock",
            "",
        );
        let tools = json!([{"name": "confirm_order", "description": "Ask the user to confirm.",
            "parameters": {"type": "object", "properties": {"qty": {"type": "integer"}}}}]);
        let mut first = input("t-front", "r-1", json!([user("u1", "order two")]));
        first["tools"] = tools.clone();
        let ev = run(&d.addr, &first)?;
        let start = first_of(&ev, "TOOL_CALL_START")?;
        ensure(start["toolCallName"] == "confirm_order", || {
            format!("{start}")
        })?;
        let call = start["toolCallId"].as_str().unwrap_or_default().to_string();
        let args: String = ev
            .iter()
            .filter(|e| e["type"] == "TOOL_CALL_ARGS" && e["toolCallId"] == call.as_str())
            .filter_map(|e| e["delta"].as_str())
            .collect();
        ensure(
            serde_json::from_str::<Value>(&args).ok() == Some(json!({"qty": 2})),
            || format!("the call's arguments, whole: {args}"),
        )?;
        ensure(ev.iter().all(|e| e["type"] != "TOOL_CALL_RESULT"), || {
            format!("the application answers its own tool: {ev:#?}")
        })?;
        ensure(
            last(&ev)["outcome"] == json!({"type": "success", "pendingToolCallIds": [call]}),
            || format!("a success naming the pending call: {}", last(&ev)),
        )?;

        let mut skipped = input(
            "t-front",
            "r-x",
            json!([user("u1", "order two"), user("u2", "skip")]),
        );
        skipped["tools"] = tools.clone();
        let (status, _, body) = post(&d.addr, &skipped);
        ensure(status == 400 && !body.contains("data:"), || {
            format!("a run that leaves the call unanswered is refused: {status} {body}")
        })?;

        let mut next = input(
            "t-front",
            "r-2",
            json!([
                user("u1", "order two"),
                {"id": "a1", "role": "assistant", "toolCalls": [{"id": call, "type": "function",
                    "function": {"name": "confirm_order", "arguments": "{\"qty\":2}"}}]},
                {"id": "t1", "role": "tool", "toolCallId": call, "content": "CONFIRMED-7"}
            ]),
        );
        next["tools"] = tools;
        let two = run(&d.addr, &next)?;
        ensure(
            said(&two).contains("CONFIRMED-7") && last(&two).get("outcome").is_none(),
            || format!("the turn goes on with the result: {two:#?}"),
        )
    })())
}

fn shared_state(h: &Harness) -> Outcome {
    outcome((|| {
        let d = door(
            h,
            &json!({"turns": [{"content": "no state here"}]}),
            "mock",
            "workflows:\n\
             \x20 - name: plan\n\
             \x20   steps:\n\
             \x20     start: {kind: a2a, match: 'transport == \"agui\" && text == \"plan it\"'}\n\
             \x20     add: {kind: ui.state, depends_on: [start], patch: [{op: add, path: /items/-, value: flour}]}\n\
             \x20     pause: {kind: sleep, depends_on: [add], duration: 400ms}\n\
             \x20     reset: {kind: ui.state, depends_on: [pause], set: {items: [], status: reset}}\n\
             \x20     wait: {kind: sleep, depends_on: [reset], duration: 400ms}\n\
             \x20     tail: {kind: ui.state, depends_on: [wait], patch: [{op: add, path: /items/-, value: eggs}]}\n\
             \x20     f: {kind: finish, depends_on: [tail], output: planned}\n",
        );
        let baseline = json!({"items": [], "status": "new"});
        let mut flow = input("t-state", "r-1", json!([user("u1", "plan it")]));
        flow["state"] = baseline.clone();
        let ev = run(&d.addr, &flow)?;
        ensure(said(&ev) == "planned", || format!("{ev:#?}"))?;
        ensure(ev.iter().any(|e| e["type"] == "STATE_DELTA"), || {
            format!("a patch is a delta: {ev:#?}")
        })?;
        ensure(ev.iter().any(|e| e["type"] == "STATE_SNAPSHOT"), || {
            format!("a set is a snapshot: {ev:#?}")
        })?;
        let held = json!({"items": ["eggs"], "status": "reset"});
        let replayed = verify::replay_state(&baseline, &ev)?;
        ensure(replayed == held, || {
            format!("the replayed state is the thread's: {replayed} {ev:#?}")
        })?;
        let again = run(
            &d.addr,
            &input("t-state", "r-2", json!([user("u1", "plan it")])),
        )?;
        let at = again
            .iter()
            .position(|e| e["type"] == "STATE_SNAPSHOT")
            .ok_or_else(|| format!("a run without state is given it whole: {again:#?}"))?;
        ensure(
            again[at]["snapshot"] == held
                && again[1..at]
                    .iter()
                    .all(|e| e["type"] == "MESSAGES_SNAPSHOT"),
            || format!("the state comes first: {again:#?}"),
        )?;
        let mut same = input("t-state", "r-3", json!([user("u1", "plan it")]));
        same["state"] = held;
        let same = run(&d.addr, &same)?;
        ensure(
            same.iter()
                .all(|e| !e["type"].as_str().unwrap_or_default().starts_with("STATE_")),
            || format!("a consumer holding the state is told nothing of it: {same:#?}"),
        )
    })())
}

fn a2ui_activity_and_action(h: &Harness) -> Outcome {
    outcome((|| {
        let schema = json!({"type": "object", "properties": {"qty": {"type": "integer", "minimum": 1}},
                            "required": ["qty"]});
        let components = json!([
            {"id": "root", "component": "Column", "children": ["qty", "send"]},
            {"id": "qty", "component": "TextField", "label": "Quantity", "value": {"@path": "/qty"}},
            {"id": "send", "component": "Button", "child": "send_t",
             "action": {"event": {"name": "submit", "context": {"qty": {"@path": "/qty"}}}}},
            {"id": "send_t", "component": "Text", "text": "Order"}
        ]);
        let ui = json!({"surface": "qty-form", "components": components, "data": {"qty": 1}});
        let d = door(
            h,
            &json!({"turns": [
                {"tool_calls": [{"name": "ask_human", "arguments": {"question": "How many?", "schema": schema, "ui": ui}}]},
                {"echo_tool_result": true}
            ]}),
            "mock",
            "",
        );
        let catalog = json!({"description": A2UI_SCHEMA_CONTEXT,
                             "value": json!({"catalogId": A2UI_BASIC, "components": {}}).to_string()});
        let with_catalog = |run: &str| {
            let mut i = input("t-form", run, json!([user("u1", "order some")]));
            i["context"] = json!([catalog]);
            i
        };
        let one = run(&d.addr, &with_catalog("r-1"))?;
        let act = first_of(&one, "ACTIVITY_SNAPSHOT")?;
        ensure(
            act["activityType"] == "a2ui-surface"
                && act["replace"] == true
                && act["content"]["a2ui_operations"][0]["createSurface"]["surfaceId"] == "qty-form",
            || format!("the form as an a2ui-surface activity: {act}"),
        )?;
        let pos = |t: &str| one.iter().position(|e| e["type"] == t);
        ensure(
            pos("ACTIVITY_SNAPSHOT") < pos("RUN_FINISHED")
                && last(&one)["outcome"]["type"] == "interrupt",
            || format!("the surface, then the interrupt: {one:#?}"),
        )?;
        let mut answer = with_catalog("r-2");
        answer["forwardedProps"] = json!({"a2uiAction": {"userAction": {"name": "submit",
            "surfaceId": "qty-form", "sourceComponentId": "send", "context": {"qty": 4}}}});
        let two = run(&d.addr, &answer)?;
        ensure(
            last(&two).get("outcome").is_none() && said(&two).contains("qty"),
            || format!("the action answers the gate: {two:#?}"),
        )?;
        // A renderer's call for a function the agent does not define is
        // answered UNKNOWN_FUNCTION, as an a2ui-surface activity of its own
        // whose operations are the agentFunctionResponse.
        let mut call = with_catalog("r-3");
        call["messages"] = json!([user("u1", "order some")]);
        call["forwardedProps"] = json!({"a2uiCallAgentFunction": {"surfaceId": "qty-form",
            "functionCallId": "conf-1", "callFunction": {"@call": "notDefinedHere", "args": {}}}});
        let three = run(&d.addr, &call)?;
        let answered = three
            .iter()
            .find(|e| e["type"] == "ACTIVITY_SNAPSHOT" && e["messageId"] == "a2ui-function-conf-1");
        ensure(
            answered.is_some_and(|a| {
                a["activityType"] == "a2ui-surface"
                    && a["content"]["a2ui_operations"][0]["agentFunctionResponse"]["functionCallId"]
                        == "conf-1"
                    && a["content"]["a2ui_operations"][0]["agentFunctionResponse"]["error"]["code"]
                        == "UNKNOWN_FUNCTION"
            }),
            || format!("the call answered UNKNOWN_FUNCTION as an activity: {three:#?}"),
        )
    })())
}

fn reasoning(h: &Harness) -> Outcome {
    outcome((|| {
        let d = door(
            h,
            &json!({"turns": [
                {"tool_calls": [{"name": "memory.set", "arguments": {"key": "k", "value": 1}}],
                 "reasoning": "store it first"},
                {"content": "Stored.", "reasoning": "now say so"}
            ]}),
            REASONING_MODEL,
            "",
        );
        let (_, _, caps) = exchange(&d.addr, "GET", "/agui", &[], "");
        let caps: Value = serde_json::from_str(&caps).unwrap_or(Value::Null);
        ensure(caps["reasoning"]["supported"] == true, || {
            format!("the capabilities declare reasoning: {caps}")
        })?;
        let ev = run(
            &d.addr,
            &input("t-think", "r-1", json!([user("u1", "store k")])),
        )?;
        let raw = serde_json::to_string(&ev).unwrap_or_default();
        ensure(
            !raw.contains(ENCRYPTED) && !types(&ev).contains(&"REASONING_ENCRYPTED_VALUE"),
            || format!("encrypted reasoning is never sent: {raw}"),
        )?;
        let order = types(&ev);
        let thoughts: Vec<&str> = ev
            .iter()
            .filter(|e| e["type"] == "REASONING_MESSAGE_CONTENT")
            .filter_map(|e| e["delta"].as_str())
            .collect();
        ensure(thoughts == ["store it first", "now say so"], || {
            format!("both summaries, in order: {ev:#?}")
        })?;
        let pos = |t: &str| order.iter().position(|x| *x == t).unwrap_or(usize::MAX);
        let last_pos = |t: &str| order.iter().rposition(|x| *x == t).unwrap_or(0);
        ensure(
            pos("REASONING_START") < pos("TOOL_CALL_START")
                && pos("REASONING_END") < pos("TOOL_CALL_START")
                && last_pos("REASONING_END") < pos("TEXT_MESSAGE_START"),
            || format!("reasoning comes before what it led to: {order:?}"),
        )?;
        let start = first_of(&ev, "REASONING_MESSAGE_START")?;
        ensure(start["role"] == "reasoning", || format!("{start}"))?;
        let back = run(&d.addr, &input("t-think", "r-2", json!([])))?;
        let snap = first_of(&back, "MESSAGES_SNAPSHOT")?;
        ensure(!snap.to_string().contains(ENCRYPTED), || format!("{snap}"))?;
        let ids: Vec<&Value> = snap["messages"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|m| m["role"] == "reasoning")
            .map(|m| &m["id"])
            .collect();
        let streamed: Vec<&Value> = ev
            .iter()
            .filter(|e| e["type"] == "REASONING_MESSAGE_START")
            .map(|e| &e["messageId"])
            .collect();
        ensure(ids == streamed, || {
            format!("a snapshot keeps the reasoning under the ids it was streamed by: {snap}")
        })
    })())
}

fn usage(h: &Harness) -> Outcome {
    outcome((|| {
        let d = door(
            h,
            &json!({"turns": [
                {"tool_calls": [{"name": "ask_human", "arguments": {"question": "Go?"}}],
                 "usage": {"prompt_tokens": 100, "completion_tokens": 10,
                           "prompt_tokens_details": {"cached_tokens": 40},
                           "completion_tokens_details": {"reasoning_tokens": 3}}},
                {"content": "Went.", "usage": {"prompt_tokens": 50, "completion_tokens": 5}}
            ]}),
            "mock",
            "",
        );
        let history = json!([user("u1", "go")]);
        let one = run(&d.addr, &input("t-use", "r-1", history.clone()))?;
        ensure(
            last(&one)["usage"]
                == json!([{"model": "mock", "inputTokens": 100, "outputTokens": 10, "totalTokens": 110,
                           "cachedInputTokens": 40, "reasoningTokens": 3}]),
            || {
                format!(
                    "the interrupted run's own call, with the parts the provider named: {}",
                    last(&one)
                )
            },
        )?;
        let id = last(&one)["outcome"]["interrupts"][0]["id"].clone();
        let mut resume = input("t-use", "r-2", history.clone());
        resume["resume"] = json!([{"interruptId": id, "status": "resolved", "payload": "yes"}]);
        let two = run(&d.addr, &resume)?;
        ensure(
            last(&two)["usage"]
                == json!([{"model": "mock", "inputTokens": 50, "outputTokens": 5, "totalTokens": 55}]),
            || {
                format!(
                    "the resuming run reports only its own call, and no part its provider did not name: {two:#?}"
                )
            },
        )?;
        // Nothing new: no call, no usage — never zeros.
        let three = run(&d.addr, &input("t-use", "r-3", history))?;
        ensure(last(&three).get("usage").is_none(), || {
            format!("a run that made no call carries no usage: {}", last(&three))
        })
    })())
}
