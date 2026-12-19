// SPDX-License-Identifier: AGPL-3.0-only
//! The wire half of the AG-UI door: the input read as the processing model
//! says, the reconciliation by id, the events, and the order check — the
//! last proven against AG-UI 1.0's own conformance streams.

use super::verify::{check, check_def, check_schema, closed_schema};
use super::*;
use serde_json::{Value, json};

fn vendor(rel: &str) -> String {
    format!("{}/tests/ag-ui/vendor/{rel}", env!("CARGO_MANIFEST_DIR"))
}

fn schema() -> Value {
    let raw = std::fs::read_to_string(vendor("schema.json")).expect("vendored AG-UI schema");
    closed_schema(&serde_json::from_str(&raw).unwrap())
}

fn parse(v: Value) -> Result<RunInput, String> {
    RunInput::parse(v.to_string().as_bytes())
}

/// Every event `events` holds is the schema's, and the stream keeps the
/// specification's order.
fn conforms(events: &[Value]) {
    let s = schema();
    for (i, e) in events.iter().enumerate() {
        if let Err(errs) = check_schema(&s, e) {
            panic!("event {i} is not a valid AG-UI 1.0 event: {e}\n{errs:#?}");
        }
    }
    check(events).unwrap_or_else(|e| panic!("{e}\n{events:#?}"));
    assert!(
        verify::terminated(events),
        "the stream ends with its terminal event"
    );
}

#[test]
fn a_minimal_input_reads_and_an_absent_list_is_an_empty_one() {
    let i = parse(json!({"threadId": "t", "runId": "r", "messages": []})).unwrap();
    assert_eq!((i.thread_id.as_str(), i.run_id.as_str()), ("t", "r"));
    assert!(i.messages.is_empty() && i.tools.is_empty() && i.context.is_empty());
    assert!(i.resume.is_empty() && i.stripped.is_empty());
    assert_eq!(i.protocol_version, None);
    assert_eq!(i.declared_major(), None);
}

#[test]
fn every_member_reads_and_the_input_validates_against_the_schema() {
    let body = json!({
        "threadId": "t-1", "runId": "r-2", "parentRunId": "r-1", "protocolVersion": "1.0",
        "state": {"draft": {"title": null}},
        "messages": [
            {"id": "u1", "role": "user", "content": "hello"},
            {"id": "a1", "role": "assistant", "content": "hi",
             "toolCalls": [{"id": "c1", "type": "function", "function": {"name": "x", "arguments": "{}"}}]},
            {"id": "tm", "role": "tool", "content": "ok", "toolCallId": "c1"},
            {"id": "u2", "role": "user", "content": [
                {"type": "text", "text": "look"},
                {"type": "image", "source": {"type": "url", "value": "https://x.example/a.png"}},
                {"type": "text", "text": "here"}]}
        ],
        "tools": [{"name": "pick", "description": "pick a file", "parameters": {"type": "object"}}],
        "context": [{"description": "page", "value": "/billing"}],
        "forwardedProps": {"a2uiAction": {"name": "x"}},
        "resume": [{"interruptId": "i1", "status": "resolved", "payload": {"ok": true}},
                   {"interruptId": "i2", "status": "cancelled"}]
    });
    check_def(&schema(), "RunAgentInput", &body).unwrap();
    let i = parse(body).unwrap();
    assert_eq!(i.parent_run_id.as_deref(), Some("r-1"));
    assert_eq!(i.declared_major(), Some(Ok(1)));
    assert_eq!(
        i.state,
        Some(json!({"draft": {"title": null}})),
        "a null inside state is data"
    );
    assert_eq!(i.messages.len(), 4);
    assert_eq!(i.messages[3].text, "look\n\nhere");
    assert_eq!(
        i.messages[3].skipped_parts, 1,
        "a media part is skipped, not refused"
    );
    assert_eq!(i.messages[2].tool_call_id.as_deref(), Some("c1"));
    assert_eq!(i.tools.len(), 1);
    assert_eq!(
        i.context,
        vec![ContextEntry {
            description: "page".into(),
            value: "/billing".into()
        }]
    );
    assert_eq!(
        i.forwarded_props,
        Some(json!({"a2uiAction": {"name": "x"}}))
    );
    assert_eq!(i.resume[0].status, ResumeStatus::Resolved);
    assert_eq!(i.resume[0].payload, Some(json!({"ok": true})));
    assert_eq!(i.resume[1].status, ResumeStatus::Cancelled);
    assert_eq!(i.resume[1].payload, None);
    assert_eq!(i.user_message_ids(), vec!["u1", "u2"]);
}

/// The processing model: unrecognised material is stripped and said, a
/// known member holding a value the schema rejects refuses the input.
#[test]
fn unknown_members_are_stripped_and_malformed_known_ones_refused() {
    let i = parse(json!({"threadId": "t", "runId": "r", "messages": [
        {"id": "m", "role": "user", "content": [{"type": "hologram", "x": 1}, {"type": "text", "text": "a"}]},
        {"id": "f", "role": "future-role", "content": "?"}
    ], "fromTheFuture": 1, "context": [{"description": "d", "value": "v", "extra": true}]}))
    .unwrap();
    assert_eq!(
        i.stripped,
        vec![
            "/fromTheFuture",
            "/messages/0/content/0",
            "/messages/1",
            "/context/0/extra"
        ]
    );
    assert_eq!(i.messages.len(), 1);
    assert_eq!(i.messages[0].text, "a");

    for (body, want) in [
        (json!({"runId": "r", "messages": []}), "/threadId"),
        (
            json!({"threadId": "", "runId": "r", "messages": []}),
            "/threadId",
        ),
        (json!({"threadId": "t", "messages": []}), "/runId"),
        (
            json!({"threadId": "t", "runId": 7, "messages": []}),
            "/runId",
        ),
        (json!({"threadId": "t", "runId": "r"}), "/messages"),
        (
            json!({"threadId": "t", "runId": "r", "messages": {}}),
            "/messages",
        ),
        (
            json!({"threadId": "t", "runId": "r", "messages": [], "forwardedProps": null}),
            "/forwardedProps",
        ),
        (
            json!({"threadId": "t", "runId": "r", "messages": [], "state": null}),
            "/state",
        ),
        (
            json!({"threadId": "t", "runId": "r", "messages": [], "parentRunId": null}),
            "/parentRunId",
        ),
        (
            json!({"threadId": "t", "runId": "r", "messages": [{"role": "user", "content": "x"}]}),
            "/messages/0/id",
        ),
        (
            json!({"threadId": "t", "runId": "r", "messages": [{"id": "m", "role": "user", "content": 3}]}),
            "/messages/0/content",
        ),
        (
            json!({"threadId": "t", "runId": "r", "messages": [{"id": "m", "role": "user"}]}),
            "/messages/0/content",
        ),
        (
            json!({"threadId": "t", "runId": "r", "messages": [{"id": "m", "role": "tool", "content": "x"}]}),
            "/messages/0/toolCallId",
        ),
        (
            json!({"threadId": "t", "runId": "r", "messages": [], "tools": [{"name": "x"}]}),
            "/tools/0/description",
        ),
        (
            json!({"threadId": "t", "runId": "r", "messages": [], "context": [{"description": "d"}]}),
            "/context/0/value",
        ),
        (
            json!({"threadId": "t", "runId": "r", "messages": [], "resume": [{"interruptId": "i", "status": "maybe"}]}),
            "/resume/0/status",
        ),
        (
            json!({"threadId": "t", "runId": "r", "messages": [], "resume": [{"interruptId": "i", "status": "resolved", "payload": null}]}),
            "/resume/0/payload",
        ),
        (
            json!({"threadId": "t", "runId": "r", "messages": [], "resume": [{"status": "resolved"}]}),
            "/resume/0/interruptId",
        ),
    ] {
        let e = parse(body.clone()).expect_err(&body.to_string());
        assert!(e.contains(want), "{body} -> {e}");
    }
    assert!(RunInput::parse(b"not json").is_err());
    assert!(RunInput::parse(b"[]").is_err());
}

/// agentd owns the thread (RFC 0059 D2): the user messages after the last
/// one it holds — or after the last message that is not a user's — are the
/// run's input, and nothing before them is said again.
#[test]
fn new_user_messages_are_the_ones_after_the_last_held() {
    let input = |ms: Value| parse(json!({"threadId": "t", "runId": "r", "messages": ms})).unwrap();
    let ids = |v: Vec<&InMessage>| v.into_iter().map(|m| m.id.clone()).collect::<Vec<_>>();
    let none = |_: &str| false;

    let fresh = input(
        json!([{"id": "u1", "role": "user", "content": "a"}, {"id": "u2", "role": "user", "content": "b"}]),
    );
    assert_eq!(ids(fresh.new_user_messages(none)), vec!["u1", "u2"]);

    let second = input(json!([
        {"id": "u1", "role": "user", "content": "a"},
        {"id": "a1", "role": "assistant", "content": "A"},
        {"id": "u2", "role": "user", "content": "b"}
    ]));
    assert_eq!(ids(second.new_user_messages(|id| id == "u1")), vec!["u2"]);
    // Even when agentd no longer holds u1, the assistant's reply ends what
    // came before: only u2 is new.
    assert_eq!(ids(second.new_user_messages(none)), vec!["u2"]);

    let retried = input(json!([{"id": "u1", "role": "user", "content": "a"}]));
    assert!(
        retried.new_user_messages(|id| id == "u1").is_empty(),
        "a re-sent run brings nothing new"
    );

    let after_tool = input(json!([
        {"id": "u1", "role": "user", "content": "a"},
        {"id": "t1", "role": "tool", "content": "r", "toolCallId": "c"}
    ]));
    assert!(after_tool.new_user_messages(none).is_empty());
}

#[test]
fn a_run_is_told_in_order_and_every_event_is_the_schemas() {
    let mut e = Emitter::new("t", "r");
    let mut out = e.run_started(Some("r0"));
    assert!(e.run_started(None).is_empty(), "one RUN_STARTED");
    out.extend(e.text("m1", "Let me look."));
    out.extend(e.tool_call("c1", "files.read", "{\"path\":\"a\"}", Some("m1")));
    out.extend(e.tool_call("c1", "files.read", "{}", None));
    out.extend(e.tool_result("r1", "c1", "contents"));
    out.extend(e.tool_result("r2", "never-started", "dropped"));
    out.extend(e.step_started("plan"));
    out.extend(e.step_started("plan"));
    out.extend(e.subagent_started("sa-1", "researcher"));
    out.extend(e.subagent_started("sa-1", "researcher"));
    out.extend(e.subagent_started("sa-2", "writer"));
    out.extend(e.subagent_ended("sa-2", Some("it failed")));
    out.extend(e.step_finished("plan"));
    out.extend(e.step_started("act"));
    out.extend(e.text("m2", ""));
    out.extend(e.end(Ending::Success {
        result: Some(json!({"done": true})),
    }));
    assert!(e.end(Ending::Cancelled).is_empty(), "one terminal event");
    assert!(e.text("late", "x").is_empty(), "nothing after it");
    conforms(&out);
    let types: Vec<&str> = out.iter().filter_map(|v| v["type"].as_str()).collect();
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
            "SUBAGENT_STARTED",
            "SUBAGENT_STARTED",
            "SUBAGENT_ERROR",
            "STEP_FINISHED",
            "STEP_STARTED",
            "TEXT_MESSAGE_START",
            "TEXT_MESSAGE_END",
            "STEP_FINISHED",
            "SUBAGENT_FINISHED",
            "RUN_FINISHED"
        ]
    );
    assert_eq!(out[0]["protocolVersion"], "1.0");
    assert_eq!(out[0]["parentRunId"], "r0");
    assert_eq!(out[17]["outcome"], json!({"type": "suspended"}));
    assert_eq!(out[18]["result"], json!({"done": true}));
    assert!(
        out[18].get("outcome").is_none(),
        "success is an absent outcome"
    );
}

#[test]
fn every_ending_is_the_schemas_and_absent_means_absent() {
    let ends = [
        Ending::Success { result: None },
        Ending::Success {
            result: Some(Value::Null),
        },
        Ending::Cancelled,
        Ending::Interrupt(vec![
            Interrupt {
                id: "task-1".into(),
                reason: "input_required".into(),
                message: Some("Which colour?".into()),
                response_schema: Some(json!({"type": "string", "enum": ["red", "blue"]})),
                expires_at: Some("2026-12-07T10:00:00.000Z".into()),
            },
            Interrupt {
                id: "task-2".into(),
                reason: "approval".into(),
                message: None,
                response_schema: Some(json!("not an object")),
                expires_at: None,
            },
        ]),
        Ending::Interrupt(Vec::new()),
        Ending::Error {
            message: "the turn failed".into(),
            code: Some("failed".into()),
        },
        Ending::Error {
            message: "x".into(),
            code: None,
        },
    ];
    for ending in ends {
        let mut e = Emitter::new("t", "r");
        let mut out = e.run_started(None);
        out.extend(e.step_started("s"));
        out.extend(e.end(ending.clone()));
        conforms(&out);
        let text = serde_json::to_string(&out).unwrap();
        assert!(
            !text.contains("null"),
            "no null stands for an absent field: {text}"
        );
        let last = out.last().unwrap();
        match ending {
            Ending::Interrupt(i) if !i.is_empty() => {
                assert_eq!(last["outcome"]["type"], "interrupt");
                assert_eq!(
                    last["outcome"]["interrupts"][0]["responseSchema"]["enum"][1],
                    "blue"
                );
                assert!(
                    last["outcome"]["interrupts"][1]
                        .get("responseSchema")
                        .is_none()
                );
            }
            Ending::Cancelled => assert_eq!(last["outcome"], json!({"type": "cancelled"})),
            Ending::Error { .. } => {
                assert_eq!(last["type"], "RUN_ERROR");
                assert_eq!(out.len(), 3, "RUN_ERROR ends everything as it stands");
            }
            _ => assert!(last.get("outcome").is_none() && last.get("result").is_none()),
        }
    }
}

#[test]
fn a_frame_is_one_data_line_and_lf_only() {
    let f = frame(&json!({"type": "TEXT_MESSAGE_CONTENT", "messageId": "m", "delta": "a\nb\r\nc"}));
    assert!(f.starts_with("data: {") && f.ends_with("}\n\n"));
    assert_eq!(f.matches('\n').count(), 2, "{f:?}");
    assert!(!f.contains('\r'));
    assert_eq!(KEEP_ALIVE, ": keep-alive\n\n");
}

/// A run that leaves frontend calls for the application ends a success that
/// names them, in call order, and only them: a call it told the result of
/// is not pending. The order check holds the list to the stream.
#[test]
fn frontend_calls_left_unanswered_are_the_success_outcomes_pending_ids() {
    let mut e = Emitter::new("th", "r1");
    let mut out = e.run_started(None);
    out.extend(e.tool_call("srv-1", "memory.set", "{}", None));
    out.extend(e.tool_result("m1", "srv-1", "ok"));
    out.extend(e.tool_call("call_2", "confirm_order", r#"{"qty":2}"#, None));
    out.extend(e.tool_call("call_1", "show_toast", "{}", None));
    out.extend(e.tool_result("m2", "srv-1", "twice is once"));
    out.extend(e.end(Ending::Success { result: None }));
    conforms(&out);
    let end = out.last().unwrap();
    assert_eq!(
        end["outcome"],
        json!({"type": "success", "pendingToolCallIds": ["call_2", "call_1"]})
    );
    assert_eq!(
        out.iter()
            .filter(|e| e["type"] == "TOOL_CALL_RESULT")
            .count(),
        1,
        "a result is told once"
    );
    // A list that disagrees with the stream is refused.
    let mut wrong = out.clone();
    wrong.last_mut().unwrap()["outcome"]["pendingToolCallIds"] = json!(["call_1", "call_2"]);
    assert!(check(&wrong).unwrap_err().contains("pendingToolCallIds"));
    wrong.last_mut().unwrap()["outcome"]["pendingToolCallIds"] = json!(["srv-1"]);
    assert!(check(&wrong).is_err());
    // An interrupt carries none: the consumer derives them.
    let mut e = Emitter::new("th", "r2");
    let mut out = e.run_started(None);
    out.extend(e.tool_call("c", "x", "", None));
    out.extend(e.end(Ending::Interrupt(vec![Interrupt {
        id: "t".into(),
        reason: "input_required".into(),
        message: None,
        response_schema: None,
        expires_at: None,
    }])));
    conforms(&out);
    assert!(
        out.last().unwrap()["outcome"]
            .get("pendingToolCallIds")
            .is_none()
    );
}

/// State events are the schema's; a consumer replaying them from its
/// baseline ends where the producer is, and a delta against a value it does
/// not hold is caught.
#[test]
fn state_events_replay_from_the_baseline() {
    let mut e = Emitter::new("th", "r1");
    let mut out = e.run_started(None);
    out.extend(e.state_delta(vec![
        json!({"op": "add", "path": "/items/-", "value": "a"}),
        json!({"op": "replace", "path": "/status", "value": "busy"}),
    ]));
    assert!(
        e.state_delta(Vec::new()).is_empty(),
        "an empty patch says nothing"
    );
    out.extend(e.state_snapshot(json!({"items": ["z"], "status": "done"})));
    out.extend(e.state_delta(vec![json!({"op": "remove", "path": "/items/0"})]));
    out.extend(e.end(Ending::Success { result: None }));
    conforms(&out);
    let baseline = json!({"items": [], "status": "new"});
    assert_eq!(
        verify::replay_state(&baseline, &out[..2]).unwrap(),
        json!({"items": ["a"], "status": "busy"})
    );
    assert_eq!(
        verify::replay_state(&baseline, &out).unwrap(),
        json!({"items": [], "status": "done"})
    );
    let e = verify::replay_state(&json!({}), &out[..2]).unwrap_err();
    assert!(e.contains("event 1"), "{e}");
}

/// A tool message carries its call and, when the tool failed, why.
#[test]
fn a_tool_message_reads_with_its_call_and_its_error() {
    let i = parse(json!({"threadId": "t", "runId": "r", "messages": [
        {"id": "m1", "role": "tool", "toolCallId": "call_1", "content": "done"},
        {"id": "m2", "role": "tool", "toolCallId": "call_2", "content": [{"type": "text", "text": "partial"}], "error": "it broke"},
    ], "tools": [{"name": "show_toast", "description": "Show a toast", "parameters": {"type": "object"}}]}))
    .unwrap();
    assert_eq!(i.messages[0].tool_call_id.as_deref(), Some("call_1"));
    assert_eq!(i.messages[0].error, None);
    assert_eq!(i.messages[1].text, "partial");
    assert_eq!(i.messages[1].error.as_deref(), Some("it broke"));
    assert_eq!(i.tools[0]["name"], "show_toast");
    assert!(
        parse(json!({"threadId": "t", "runId": "r", "messages": [
        {"id": "m", "role": "tool", "toolCallId": "c", "content": "x", "error": 3}]}))
        .is_err()
    );
}

#[test]
fn the_capabilities_are_the_schemas() {
    let c = capabilities("agentd-test", Some("helps"));
    check_def(&schema(), "AgentCapabilities", &c).unwrap();
    assert_eq!(c["humanInTheLoop"]["interrupts"], true);
    assert_eq!(c["tools"]["clientProvided"], true);
    assert_eq!(c["state"]["deltas"], true);
    assert_eq!(
        c["reasoning"],
        json!({"supported": true, "streaming": false})
    );
    assert_eq!(c["identity"]["metadata"]["description"], "helps");
    check_def(&schema(), "AgentCapabilities", &capabilities("a", None)).unwrap();
}

/// Reasoning is one span before the message it led to, a reasoning message
/// per text, told once; a snapshot leads the run; usage rides every
/// terminal event, `RUN_ERROR` too, and no usage is no field.
#[test]
fn reasoning_a_snapshot_and_usage_are_the_schemas_and_in_order() {
    let usage = vec![
        json!({"provider": "anthropic", "model": "claude-x", "inputTokens": 12, "outputTokens": 5, "totalTokens": 17}),
        json!({"model": "mock", "inputTokens": 3, "outputTokens": 1, "totalTokens": 4}),
    ];
    let mut em = Emitter::new("th", "r1");
    let mut events = em.run_started(None);
    events.extend(em.messages_snapshot(vec![
        json!({"id": "u1", "role": "user", "content": "hi"}),
        json!({"id": "a1.r1", "role": "reasoning", "content": "think"}),
        json!({"id": "a1", "role": "assistant", "content": "hello",
               "toolCalls": [{"id": "c1", "type": "function", "function": {"name": "x", "arguments": "{}"}}]}),
        json!({"id": "t1", "role": "tool", "content": "ok", "toolCallId": "c1", "error": "ok"}),
    ]));
    let thoughts = ["first".to_string(), "then".to_string()];
    events.extend(em.reasoning("a2", &thoughts));
    assert!(em.reasoning("a2", &thoughts).is_empty(), "told once");
    assert!(em.reasoning("a3", &[]).is_empty(), "nothing to tell");
    events.extend(em.text("a2", "the answer"));
    em.set_usage(usage.clone());
    events.extend(em.end(Ending::Success { result: None }));
    conforms(&events);
    let types: Vec<&str> = events.iter().filter_map(|e| e["type"].as_str()).collect();
    assert_eq!(
        types,
        [
            "RUN_STARTED",
            "MESSAGES_SNAPSHOT",
            "REASONING_START",
            "REASONING_MESSAGE_START",
            "REASONING_MESSAGE_CONTENT",
            "REASONING_MESSAGE_END",
            "REASONING_MESSAGE_START",
            "REASONING_MESSAGE_CONTENT",
            "REASONING_MESSAGE_END",
            "REASONING_END",
            "TEXT_MESSAGE_START",
            "TEXT_MESSAGE_CONTENT",
            "TEXT_MESSAGE_END",
            "RUN_FINISHED"
        ]
    );
    assert_eq!(events[2]["messageId"], reasoning_span_id("a2"));
    assert_eq!(events[3]["messageId"], reasoning_id("a2", 0));
    assert_eq!(events[3]["role"], "reasoning");
    assert_eq!(events[7]["delta"], "then");
    assert_eq!(events.last().unwrap()["usage"], json!(usage));

    // Every terminal event carries it; none carries an empty one.
    for ending in [
        Ending::Interrupt(vec![Interrupt {
            id: "g".into(),
            reason: "input_required".into(),
            message: None,
            response_schema: None,
            expires_at: None,
        }]),
        Ending::Cancelled,
        Ending::Error {
            message: "m".into(),
            code: None,
        },
    ] {
        let mut em = Emitter::new("th", "r2");
        let mut ev = em.run_started(None);
        em.set_usage(usage.clone());
        ev.extend(em.end(ending));
        conforms(&ev);
        assert_eq!(ev.last().unwrap()["usage"], json!(usage));
    }
    let mut em = Emitter::new("th", "r3");
    let mut ev = em.run_started(None);
    em.set_usage(Vec::new());
    ev.extend(em.end(Ending::Success { result: None }));
    assert!(ev.last().unwrap().get("usage").is_none());
}

/// What a person wrote is shown without the context the application sent
/// beside it.
#[test]
fn a_user_messages_text_is_shown_without_the_applications_context() {
    let grounded = format!("look at this\n{GROUNDING_INTRO}\n- page: /billing");
    assert_eq!(shown_user_text(&grounded), "look at this");
    assert_eq!(shown_user_text("plain"), "plain");
    assert_eq!(shown_user_text(&format!("{GROUNDING_INTRO}\n- a: b")), "");
    // Nor the data models of the surfaces that asked for them, told after
    // the words — and the context — or alone.
    let mut models = serde_json::Map::new();
    models.insert("order".into(), serde_json::json!({"qty": 3}));
    let dm = crate::a2ui::data_model_words(&models);
    assert_eq!(shown_user_text(&format!("send it\n\n{dm}")), "send it");
    assert_eq!(
        shown_user_text(&format!("{grounded}\n\n{dm}")),
        "look at this"
    );
    assert_eq!(shown_user_text(&dm), "");
    assert_eq!(arguments_text(&json!({"a": 1})), r#"{"a":1}"#);
    assert_eq!(arguments_text(&json!("raw")), "raw");
    assert_eq!(arguments_text(&Value::Null), "");
}

// ---- the order check, held to the specification's own streams ---------------

/// The fixtures the specification marks fatal for an ORDER its rules
/// forbid: the order check must refuse each.
const ORDER_FATAL: &[&str] = &[
    "chunk-conflicting-role-fatal",
    "chunk-conflicting-tool-name-fatal",
    "content-without-start-fatal",
    "custom-closes-chunk-stream-fatal",
    "event-after-run-finished-fatal",
    "first-chunk-missing-id-fatal",
    "first-event-not-run-started-fatal",
    "first-tool-chunk-missing-name-fatal",
    "nested-run-started-fatal",
    "open-message-at-run-finished-fatal",
    "reasoning-discipline-verified",
    "run-finished-with-active-subagent-fatal",
    "step-finished-without-start-fatal",
    "subagent-attribution-mismatch-fatal",
    "subagent-finished-unstarted-fatal",
];

/// The fixtures fatal for a malformed VALUE — the schema's half, not the
/// order's.
const SCHEMA_FATAL: &[&str] = &[
    "malformed-known-field-fatal",
    "reasoning-message-wrong-role-fatal",
    "subagent-started-missing-name-fatal",
    "unknown-enum-value-role-fatal",
    "unknown-outcome-array-fatal",
];

fn fixtures() -> Vec<(String, Value)> {
    let dir = vendor("conformance/streams");
    let manifest = std::fs::read_to_string(format!("{dir}/MANIFEST.txt")).unwrap();
    let names: Vec<&str> = manifest
        .lines()
        .filter(|l| !l.starts_with('#') && l.ends_with(".json"))
        .collect();
    assert!(names.len() > 60, "the corpus is all there: {}", names.len());
    names
        .into_iter()
        .map(|n| {
            let raw = std::fs::read_to_string(format!("{dir}/{n}")).unwrap();
            (
                n.trim_end_matches(".json").to_string(),
                serde_json::from_str(&raw).unwrap(),
            )
        })
        .collect()
}

/// Every stream the specification says a client consumes, the order check
/// accepts; every one it says a client rejects for its order, the check
/// refuses — with the reason the fixture names, where its words are the
/// check's — and every one rejected for a malformed value, the schema does.
#[test]
fn the_order_check_agrees_with_the_conformance_streams() {
    let s = schema();
    let mut seen_fatal = Vec::new();
    for (name, fx) in fixtures() {
        let stream = fx["stream"].as_array().unwrap().clone();
        let outcome = fx["expect"]["outcome"].as_str().unwrap();
        let order = check(&stream);
        if outcome == "completed" {
            assert!(
                order.is_ok(),
                "{name}: a stream a client consumes was refused: {order:?}"
            );
            continue;
        }
        assert_eq!(outcome, "failed", "{name}");
        seen_fatal.push(name.clone());
        if ORDER_FATAL.contains(&name.as_str()) {
            let why = order.expect_err(&format!("{name}: the order check let a fatal stream pass"));
            if let Some(words) = fx["expect"]["errorContains"].as_str()
                && [
                    "First event must be",
                    "already finished",
                    "still active",
                    "No active",
                    "First TEXT_MESSAGE_CHUNK",
                    "First TOOL_CALL_CHUNK",
                    "was not started",
                    "does not match",
                ]
                .iter()
                .any(|w| words.contains(w))
            {
                let w = words.trim_end_matches(".");
                let core = w.split(" with ID").next().unwrap_or(w);
                assert!(
                    why.contains(core),
                    "{name}: refused for {why:?}, the fixture names {words:?}"
                );
            }
        } else {
            assert!(
                SCHEMA_FATAL.contains(&name.as_str()),
                "{name}: a fatal fixture neither list accounts for"
            );
            let invalid = stream.iter().any(|e| check_schema(&s, e).is_err());
            assert!(invalid, "{name}: the schema let a malformed stream pass");
        }
    }
    let mut want: Vec<String> = ORDER_FATAL
        .iter()
        .chain(SCHEMA_FATAL)
        .map(|s| s.to_string())
        .collect();
    want.sort();
    seen_fatal.sort();
    assert_eq!(
        seen_fatal, want,
        "the lists name exactly the corpus's fatal streams"
    );
}

/// The specification's clean streams are clean against the schema too:
/// the validation the door's events are held to accepts what it should.
#[test]
fn the_schema_accepts_the_conformance_streams_written_in_1_0_alone() {
    let s = schema();
    for name in [
        "conformant-run-is-quiet",
        "triad-assembles-message",
        "tool-call-triad-assembles",
        "tool-result-parts-mint-tool-message",
        "run-finished-interrupt-outcome-accepted",
        "run-finished-cancelled-outcome-accepted",
        "two-sequential-runs-accumulate",
        "reasoning-span-and-message",
        "state-delta-applies",
        "messages-snapshot-reconciles-by-id",
    ] {
        let fx = fixtures().into_iter().find(|(n, _)| n == name).unwrap().1;
        for (i, e) in fx["stream"].as_array().unwrap().iter().enumerate() {
            if let Err(errs) = check_schema(&s, e) {
                panic!("{name} event {i}: {errs:#?}");
            }
        }
    }
}

/// The check catches what the fixtures leave out: a mismatched runId, a
/// reused subagent id, a step closed by another owner, an event after
/// RUN_ERROR, an announcement after attributed events.
#[test]
fn the_order_check_refuses_what_the_rules_forbid_beyond_the_corpus() {
    let st = json!({"type": "RUN_STARTED", "threadId": "t", "runId": "r"});
    let fin = json!({"type": "RUN_FINISHED", "threadId": "t", "runId": "r"});
    let bad = [
        vec![
            st.clone(),
            json!({"type": "RUN_FINISHED", "threadId": "t", "runId": "other"}),
        ],
        vec![
            st.clone(),
            json!({"type": "RUN_FINISHED", "threadId": "x", "runId": "r"}),
        ],
        vec![
            st.clone(),
            json!({"type": "SUBAGENT_STARTED", "subagentRunId": "s", "name": "n"}),
            json!({"type": "SUBAGENT_FINISHED", "subagentRunId": "s"}),
            json!({"type": "SUBAGENT_STARTED", "subagentRunId": "s", "name": "n"}),
        ],
        vec![
            st.clone(),
            json!({"type": "STEP_STARTED", "stepName": "a", "subagentRunId": "s"}),
            json!({"type": "STEP_FINISHED", "stepName": "a"}),
        ],
        vec![
            st.clone(),
            json!({"type": "RUN_ERROR", "message": "x"}),
            json!({"type": "CUSTOM", "name": "c", "value": 1}),
        ],
        vec![
            st.clone(),
            json!({"type": "TEXT_MESSAGE_START", "messageId": "m", "subagentRunId": "s"}),
            json!({"type": "SUBAGENT_STARTED", "subagentRunId": "s", "name": "n"}),
        ],
        vec![
            st.clone(),
            json!({"type": "STEP_STARTED", "stepName": "a"}),
            fin.clone(),
        ],
        vec![
            st.clone(),
            json!({"type": "TEXT_MESSAGE_START", "messageId": "m"}),
            json!({"type": "TEXT_MESSAGE_START", "messageId": "m"}),
        ],
    ];
    for stream in bad {
        assert!(check(&stream).is_err(), "{stream:#?}");
    }
    // A late RUN_ERROR after RUN_FINISHED, and a new run after either, are
    // the two arrivals a closed run admits.
    check(&[
        st.clone(),
        fin.clone(),
        json!({"type": "RUN_ERROR", "message": "flush"}),
        st,
        fin,
    ])
    .unwrap();
}
