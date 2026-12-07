// SPDX-License-Identifier: AGPL-3.0-only
//! **A2A Structured Input** end to end (RFC 0059 §3): a gate's answer schema
//! travels as the extension's `input_schema` part of its `input-required`
//! status, and the answer as a `structured_input` part.
//!
//! - As a server: the card declares the extension; a `human` gate publishes
//!   its schema with a request id; a tagged answer with that id resumes the
//!   run with the data as it came; data that does not validate is asked
//!   again with a `validation_error` part in the Basic output format, under
//!   the same id; an answer tagged for another request is asked again
//!   without one; an untagged DataPart that validates is the answer.
//! - As a client: `a2a.delegate` hands back a peer's input request, a
//!   `human` node relays its schema to this instance's own person, and
//!   `a2a.send {reply}` answers the peer with the tagged part.
#![cfg(all(unix, feature = "a2a"))]

mod common;

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use agentd::a2a::structured_input::STRUCTURED_INPUT_EXTENSION as SI;
use common::SendMessage;

struct Daemon {
    child: Child,
    stderr_path: String,
}
impl Daemon {
    fn stderr(&self) -> String {
        std::fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.stderr_path);
    }
}

fn spawn(config: &str) -> Daemon {
    let stderr_path = common::unique_path("structured-input", "log");
    let errf = std::fs::File::create(&stderr_path).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_agentd"))
        .args(["--config", config])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(errf))
        .spawn()
        .expect("spawn agentd");
    Daemon { child, stderr_path }
}

/// A daemon with `extra` config on a bound listener, and its config file.
fn daemon(tag: &str, extra: &str) -> (Daemon, String, String) {
    let cfg = common::unique_path(tag, "yaml");
    let (d, addr) = common::spawn_bound(|port| {
        std::fs::write(
            &cfg,
            format!(
                "\
                 agent:\n  name: {tag}\n  instruction: test\n  preflight: never\n\
                 intelligence:\n  endpoints: http://127.0.0.1:1/v1\n  model: mock\n\
                 store:\n  kind: memory\n\
                 a2a:\n  listen: http://127.0.0.1:{port}\n\
                 lifecycle:\n  run_until: drained\n\
                 observability:\n  log_level: info\n  log_content: true\n{extra}"
            ),
        )
        .unwrap();
        let d = spawn(&cfg);
        let log = d.stderr_path.clone();
        (d, log)
    });
    (d, addr, cfg)
}

/// The approval a gate asks for.
fn approval_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "status": {"enum": ["approved", "rejected"]},
            "approver": {"type": "string"}
        },
        "required": ["status", "approver"]
    })
}

/// A workflow `approve` whose `human` gate asks for [`approval_schema`] and
/// whose result names the answer's fields.
fn gate_workflow() -> String {
    format!(
        "workflows:\n  - name: approve\n    steps:\n      s: {{kind: manual}}\n      \
         gate: {{kind: human, question: \"Approve the deploy?\", depends_on: [s], schema: {}}}\n      \
         f: {{kind: finish, depends_on: [gate], output: \"status={{{{ steps.gate.output.status }}}} by={{{{ steps.gate.output.approver }}}}\"}}\n",
        approval_schema()
    )
}

/// Poll GetTask until `pred` holds.
fn wait_task(addr: &str, id: &str, what: &str, pred: impl Fn(&Value) -> bool) -> Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let t = common::rpc_result(addr, 900, "GetTask", json!({"id": id}));
        if pred(&t) {
            return t;
        }
        assert!(Instant::now() < deadline, "timeout: {what}; last: {t}");
        std::thread::sleep(Duration::from_millis(80));
    }
}

/// The Task a `SendMessage` result carries.
fn task_in(result: &Value) -> Value {
    result
        .get("task")
        .cloned()
        .unwrap_or_else(|| result.clone())
}

fn state(t: &Value) -> &str {
    t["status"]["state"].as_str().unwrap_or_default()
}

/// The status message's parts tagged with the extension as `kind`.
fn tagged<'a>(t: &'a Value, kind: &str) -> Vec<&'a Value> {
    t["status"]["message"]["parts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p["metadata"][SI]["type"] == kind)
        .collect()
}

/// Start `approve` and wait for its gate: the run's task.
fn open_gate(addr: &str) -> (String, Value) {
    let started = SendMessage::command("workflow.run", json!({"workflow": "approve"}))
        .return_immediately()
        .result(addr);
    let id = task_in(&started)["id"]
        .as_str()
        .expect("a task")
        .to_string();
    let t = wait_task(addr, &id, "the gate", |t| {
        state(t) == "TASK_STATE_INPUT_REQUIRED"
    });
    (id, t)
}

fn answer(addr: &str, task: &str, parts: Value) -> Value {
    task_in(
        &SendMessage::parts(parts)
            .task(task)
            .return_immediately()
            .result(addr),
    )
}

fn structured(id: &str, data: Value) -> Value {
    json!({"data": data, "metadata": {SI: {"type": "structured_input", "id": id}}})
}

/// The server half: the card, the published request, the validation loop
/// and a tagged answer that resumes the run with its data.
#[test]
fn a_gate_publishes_its_schema_and_takes_only_a_valid_answer_to_its_request() {
    let (_b, addr, cfg) = daemon("si-server", &gate_workflow());

    // The card declares the extension, with the draft it validates by.
    let card = common::get_card(&addr);
    let ext = card["capabilities"]["extensions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["uri"] == SI)
        .unwrap_or_else(|| panic!("the card does not declare {SI}: {card}"))
        .clone();
    assert_eq!(ext["params"]["jsonschema_draft"], "2020-12", "{ext}");
    assert_ne!(ext["required"], true, "{ext}");

    let (task, t) = open_gate(&addr);
    let schemas = tagged(&t, "input_schema");
    assert_eq!(schemas.len(), 1, "one input_schema part: {t}");
    assert_eq!(schemas[0]["data"], approval_schema(), "{t}");
    assert_eq!(schemas[0]["mediaType"], "application/schema+json");
    let id = schemas[0]["metadata"][SI]["id"]
        .as_str()
        .expect("the request has an id")
        .to_string();
    assert_eq!(
        t["status"]["message"]["parts"][0]["text"], "Approve the deploy?",
        "{t}"
    );
    // The schema is not an annotation any more.
    assert!(
        !t.to_string().contains("askSchema"),
        "askSchema is gone: {t}"
    );

    // An answer tagged for another request: asked again, said why in the
    // text, no validation_error — it was never validated.
    let full = json!({"status": "approved", "approver": "alice"});
    let r = answer(&addr, &task, json!([structured("ask-999", full.clone())]));
    assert_eq!(state(&r), "TASK_STATE_INPUT_REQUIRED", "{r}");
    assert!(tagged(&r, "validation_error").is_empty(), "{r}");
    assert_eq!(
        tagged(&r, "input_schema")[0]["metadata"][SI]["id"],
        id,
        "{r}"
    );
    assert!(
        r["status"]["message"]["parts"][0]["text"]
            .as_str()
            .is_some_and(|s| s.contains("ask-999")),
        "the re-ask says which request the answer was for: {r}"
    );

    // Data that does not validate: asked again under the same id, with the
    // errors in the Basic output format.
    let r = answer(
        &addr,
        &task,
        json!([{"text": "approved"}, structured(&id, json!({"status": "approved"}))]),
    );
    assert_eq!(state(&r), "TASK_STATE_INPUT_REQUIRED", "{r}");
    assert_eq!(
        tagged(&r, "input_schema")[0]["metadata"][SI]["id"],
        id,
        "{r}"
    );
    let errs = tagged(&r, "validation_error");
    assert_eq!(errs.len(), 1, "{r}");
    assert_eq!(errs[0]["data"]["valid"], false, "{r}");
    assert_eq!(
        errs[0]["data"]["errors"][0],
        json!({"keywordLocation": "/required", "instanceLocation": "",
               "error": "missing required property \"approver\""}),
        "{r}"
    );

    // The answer, tagged with the request's id: the run resumes with the
    // data as it came.
    answer(&addr, &task, json!([structured(&id, full)]));
    let done = wait_task(&addr, &task, "the run", |t| {
        state(t) == "TASK_STATE_COMPLETED"
    });
    assert!(
        done.to_string().contains("status=approved by=alice"),
        "{done}"
    );
    std::fs::remove_file(&cfg).ok();
}

/// A client that does not know the extension: one untagged DataPart that
/// validates is the answer.
#[test]
fn an_untagged_data_part_that_validates_answers_the_gate() {
    let (_b, addr, cfg) = daemon("si-untagged", &gate_workflow());
    let (task, _) = open_gate(&addr);
    answer(
        &addr,
        &task,
        json!([{"data": {"status": "rejected", "approver": "bob"}, "mediaType": "application/json"}]),
    );
    let done = wait_task(&addr, &task, "the run", |t| {
        state(t) == "TASK_STATE_COMPLETED"
    });
    assert!(
        done.to_string().contains("status=rejected by=bob"),
        "{done}"
    );
    std::fs::remove_file(&cfg).ok();
}

/// The client half: A delegates to B, whose gate asks for an approval. A's
/// step hands back B's request, A's `human` node relays its schema to A's
/// own person, and `a2a.send {reply}` answers B with what they said —
/// validated at both ends.
#[test]
fn a_workflow_relays_a_peers_input_request_to_its_own_person() {
    let (b, b_addr, cfg_b) = daemon("si-peer", &gate_workflow());
    let relay = format!(
        "\
         a2a:\n  listen: http://127.0.0.1:{{port}}\n  peers:\n    - name: b\n      endpoint: http://{b_addr}\n\
         workflows:\n\
         \x20 - name: relay\n\
         \x20   steps:\n\
         \x20     s: {{kind: manual}}\n\
         \x20     ask: {{kind: a2a.delegate, depends_on: [s], peer: b, command: workflow.run, args: {{workflow: approve}}, timeout: 30s}}\n\
         \x20     gate: {{kind: human, depends_on: [ask], question: \"{{{{ steps.ask.output.input_request.text }}}}\", schema: \"{{{{ steps.ask.output.input_request.schema }}}}\"}}\n\
         \x20     answer: {{kind: a2a.send, depends_on: [gate], to: b, reply: {{task: \"{{{{ steps.ask.output.input_request.task }}}}\", id: \"{{{{ steps.ask.output.input_request.id }}}}\", data: \"{{{{ steps.gate.output }}}}\"}}}}\n\
         \x20     f: {{kind: finish, depends_on: [answer], output: \"answered {{{{ steps.ask.output.input_request.task }}}}\"}}\n"
    );
    // A's own listener is the `{port}` its harness binds; the template
    // above leaves it for `daemon` to fill.
    let cfg_a = common::unique_path("si-relay", "yaml");
    let (a, a_addr) = common::spawn_bound(|port| {
        std::fs::write(
            &cfg_a,
            format!(
                "\
                 agent:\n  name: relay\n  instruction: test\n  preflight: never\n\
                 intelligence:\n  endpoints: http://127.0.0.1:1/v1\n  model: mock\n\
                 store:\n  kind: memory\n\
                 lifecycle:\n  run_until: drained\n\
                 observability:\n  log_level: info\n  log_content: true\n{}",
                relay.replace("{port}", &port.to_string())
            ),
        )
        .unwrap();
        let d = spawn(&cfg_a);
        let log = d.stderr_path.clone();
        (d, log)
    });

    let started = SendMessage::command("workflow.run", json!({"workflow": "relay"}))
        .return_immediately()
        .result(&a_addr);
    let task_a = task_in(&started)["id"]
        .as_str()
        .expect("a task")
        .to_string();
    // A's person is asked B's question, in B's schema, under A's own id.
    let t = wait_task(&a_addr, &task_a, "A's relayed gate", |t| {
        state(t) == "TASK_STATE_INPUT_REQUIRED"
    });
    let schemas = tagged(&t, "input_schema");
    assert_eq!(schemas.len(), 1, "{t}\nA:\n{}", a.stderr());
    assert_eq!(schemas[0]["data"], approval_schema(), "{t}");
    assert_eq!(
        t["status"]["message"]["parts"][0]["text"], "Approve the deploy?",
        "{t}"
    );
    let id = schemas[0]["metadata"][SI]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // A validates first: an answer B would refuse never leaves A.
    let r = answer(
        &a_addr,
        &task_a,
        json!([structured(
            &id,
            json!({"status": "maybe", "approver": "carol"})
        )]),
    );
    assert_eq!(tagged(&r, "validation_error").len(), 1, "{r}");

    answer(
        &a_addr,
        &task_a,
        json!([structured(
            &id,
            json!({"status": "approved", "approver": "carol"})
        )]),
    );
    let done_a = wait_task(&a_addr, &task_a, "A's run", |t| {
        state(t) == "TASK_STATE_COMPLETED"
    });
    let b_task = done_a.to_string();
    // …and B's run resumed with the relayed answer.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let tasks =
            common::rpc_result(&b_addr, 901, "ListTasks", json!({"includeArtifacts": true}));
        if tasks.to_string().contains("status=approved by=carol") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "B never completed with the relayed answer: {tasks}\nA's task: {b_task}\nA:\n{}\nB:\n{}",
            a.stderr(),
            b.stderr()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    std::fs::remove_file(&cfg_a).ok();
    std::fs::remove_file(&cfg_b).ok();
}

/// The model answers a peer's request with data (RFC 0059 §3.2): an instance
/// child asks, in a shape, and the parent's model reads the request from
/// `subagent.status` and answers it with `subagent.send {reply}` — the tagged
/// `structured_input` part, on the child's task, which the child's gate
/// holds to its schema and takes as the data it is.
#[test]
fn the_model_answers_an_instance_childs_request_with_data() {
    let schema = json!({"type": "object", "properties": {"colour": {"enum": ["red", "blue"]}},
                        "required": ["colour"]});
    // One playbook, both agents: the child asks, then says what it got; the
    // parent spawns it, writes to it once it is up, looks until it asks —
    // each look a model call that takes its time, naming the handle the
    // last result did — and answers it.
    let look = |ms: u64| {
        json!({"delay_ms": ms, "tool_calls": [{"name": "subagent.status",
               "arguments_from_tool_result": {"handle": "/handle"}}]})
    };
    let playbook = json!({
        "match": [
            {"when_contains": "timed_out", "echo_tool_result": true},
            {"when_contains": "You are the room", "tool_calls": [
                {"name": "ask_human", "arguments": {"question": "Which colour?", "schema": schema}}]},
            {"when_contains": "\\\"replied_to_request\\\"", "content": "The room has its colour."},
            {"when_contains": "\\\"input_request\\\":{", "tool_calls": [
                {"name": "subagent.send", "arguments": {"reply": {"data": {"colour": "blue"}}},
                 "arguments_from_tool_result": {"handle": "/handle", "reply.task": "/input_request/task",
                                                "reply.id": "/input_request/id"}}]}
        ],
        "turns": [
            {"tool_calls": [{"name": "subagent.run", "arguments": {"template": "room", "mode": "detached"}}]},
            {"delay_ms": 3000, "tool_calls": [{"name": "subagent.send", "arguments": {"message": "pick a colour"},
                             "arguments_from_tool_result": {"handle": "/handle"}}]},
            look(2000), look(4000), look(8000),
            {"content": "The room never asked."}
        ]
    });
    let pb = common::unique_path("si-model-playbook", "json");
    std::fs::write(&pb, playbook.to_string()).unwrap();
    let cfg = common::unique_path("si-model", "yaml");
    let (d, addr) = common::spawn_bound(|port| {
        std::fs::write(
            &cfg,
            format!(
                "\
                 agent:\n  name: si-model\n  instruction: You are the parent.\n  preflight: never\n\
                 intelligence:\n  endpoints: \"mock:file:{pb}\"\n  model: mock\n\
                 store:\n  kind: memory\n\
                 a2a:\n  listen: http://127.0.0.1:{port}\n\
                 lifecycle:\n  run_until: drained\n\
                 observability:\n  log_level: info\n\
                 subagents:\n  templates:\n    room:\n      instruction: |\n        You are the room. Ask what you are told to ask.\n        :::config{{id=cfg1 dialect=agentd/config}}\n        agent: {{ preflight: never }}\n        :::\n"
            ),
        )
        .unwrap();
        let d = spawn(&cfg);
        let log = d.stderr_path.clone();
        (d, log)
    });

    let sent = SendMessage::text("talk to the room")
        .return_immediately()
        .result(&addr);
    let id = task_in(&sent)["id"].as_str().expect("a task").to_string();
    let deadline = Instant::now() + Duration::from_secs(60);
    let done = loop {
        let t = common::rpc_result(&addr, 902, "GetTask", json!({"id": id}));
        if matches!(
            state(&t),
            "TASK_STATE_COMPLETED" | "TASK_STATE_FAILED" | "TASK_STATE_REJECTED"
        ) {
            break t;
        }
        assert!(
            Instant::now() < deadline,
            "the parent's turn never ended: {t}\n{}",
            d.stderr()
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    assert!(
        done.to_string().contains("The room has its colour."),
        "the model answered the request: {done}\n{}",
        d.stderr()
    );
    // The child's gate took the data as it came: its turn says what its
    // `ask_human` returned, and that is the parent's reply from it.
    let log = d.stderr();
    let handle = log
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["event"] == "instance.spawn")
        .and_then(|v| v["handle"].as_str().map(str::to_string))
        .unwrap_or_else(|| panic!("an instance child: {log}"));
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let st =
            common::OperatorCall::new("subagent.status", json!({"handle": handle})).result(&addr);
        // What the child's `ask_human` returned: the data, as the JSON text
        // of the answer, from a person's (`via: human`) answer.
        let reply = st["reply"].to_string();
        if reply.contains(r#"{\"colour\":\"blue\"}"#) && reply.contains("human") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the child never said what it got: {st}\n{}",
            d.stderr()
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    std::fs::remove_file(&cfg).ok();
    std::fs::remove_file(&pb).ok();
}
