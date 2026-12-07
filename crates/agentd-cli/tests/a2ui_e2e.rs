// SPDX-License-Identifier: AGPL-3.0-only
//! **A2UI surfaces** end to end (RFC 0059 §5): a real daemon, a renderer
//! that advertises itself per message, and the actions it sends back.
//!
//! - A2A: the card declares the A2UI extension with the catalogs agentd
//!   holds; a message whose `a2uiRendererCapabilities` names one gets
//!   `ui.render` offered, and the surface the model paints rides the task's
//!   status message as an `application/a2ui+json` DataPart (both spellings
//!   of the media type); a message without them is not offered the tool.
//! - A workflow `ui` step with `await: action` paints its form on the gate,
//!   an action that names no task answers it (the gate owns the surface),
//!   another surface's action is asked again, another principal's is not
//!   taken, and the run routes on the action.
//! - AG-UI: the catalog the middleware's context entry names is the
//!   renderer; a surface is an `ACTIVITY_SNAPSHOT` (`a2ui-surface`) in a
//!   stream that holds to AG-UI 1.0; a gate asked as a form is an interrupt,
//!   and `forwardedProps.a2uiAction.userAction` answers it.
#![cfg(all(unix, feature = "a2a"))]

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use agentd::a2a::agui::verify;
use serde_json::{Value, json};

use common::SendMessage;

const ALICE: &str = "a2ui-e2e-token-for-alice";
const BOB: &str = "a2ui-e2e-token-for-bob";
const BASIC: &str = agentd::a2ui::BASIC_CATALOG_ID;
const MIME: &str = "application/a2ui+json";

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

/// A daemon answering from `playbook`, with the AG-UI door, two callers
/// (alice, bob) and `extra` appended to its configuration.
fn spawn(playbook: &Value, extra: &str) -> (Daemon, String) {
    let pb = common::unique_path("a2ui-playbook", "json");
    std::fs::write(&pb, playbook.to_string()).unwrap();
    let cfg = common::unique_path("a2ui-e2e", "yaml");
    let (d, addr) = common::spawn_bound(|port| {
        std::fs::write(
            &cfg,
            format!(
                "\
agent:\n  name: a2ui-e2e\n  instruction: You are a helpful test agent.\n  preflight: never\n\
intelligence:\n  endpoints: \"mock:file:{pb}\"\n  model: mock\n\
store:\n  kind: memory\n\
a2a:\n  listen: http://127.0.0.1:{port}\n  agui: {{enabled: true}}\n\
\x20 principals:\n\
\x20   - id: alice\n\
\x20     match: {{ bearer_ref: \"{{{{secret:A2UI_TOKEN_ALICE}}}}\" }}\n\
\x20     role: user\n\
\x20     grants: [\"order.start\"]\n\
\x20   - id: bob\n\
\x20     match: {{ bearer_ref: \"{{{{secret:A2UI_TOKEN_BOB}}}}\" }}\n\
\x20     role: user\n\
\x20     grants: [\"order.start\"]\n\
lifecycle:\n  run_until: drained\n\
observability:\n  log_level: info\n{extra}"
            ),
        )
        .unwrap();
        let stderr_path = common::unique_path("a2ui-daemon", "log");
        let errf = std::fs::File::create(&stderr_path).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_agentd"))
            .args(["--config", &cfg])
            .env("A2UI_TOKEN_ALICE", ALICE)
            .env("A2UI_TOKEN_BOB", BOB)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(errf))
            .spawn()
            .expect("spawn agentd");
        let log = stderr_path.clone();
        (Daemon { child, stderr_path }, log)
    });
    let _ = std::fs::remove_file(&cfg);
    (d, addr)
}

/// A renderer's capabilities, as its message metadata carries them.
fn caps() -> Value {
    json!({"a2uiRendererCapabilities": {"1.0": {"supportedCatalogIds": [BASIC, "https://other.example/x.json"]}}})
}

/// The order form a model or a workflow paints.
fn form_components() -> Value {
    json!([
        {"id": "root", "component": "Column", "children": ["qty", "send"]},
        {"id": "qty", "component": "TextField", "label": "Quantity", "value": {"@path": "/qty"}},
        {"id": "send", "component": "Button", "child": "send_t",
         "action": {"event": {"name": "submit", "context": {"qty": {"@path": "/qty"}}}}},
        {"id": "send_t", "component": "Text", "text": "Order"}
    ])
}

fn render_call() -> Value {
    json!({"name": "ui.render", "arguments": {"messages": [
        {"version": "1.0", "createSurface": {"surfaceId": "order", "catalogId": BASIC,
            "components": form_components(), "dataModel": {"qty": 1}}}
    ]}})
}

/// Every A2UI part of the task: its status message's and its history's.
fn a2ui_parts(task: &Value) -> Vec<Value> {
    let mut msgs: Vec<&Value> = task["history"].as_array().into_iter().flatten().collect();
    msgs.push(&task["status"]["message"]);
    msgs.iter()
        .flat_map(|m| m["parts"].as_array().cloned().unwrap_or_default())
        .filter(|p| p["mediaType"] == MIME || p["metadata"]["mimeType"] == MIME)
        .collect()
}

fn task_in(result: &Value) -> Value {
    result
        .get("task")
        .cloned()
        .unwrap_or_else(|| result.clone())
}

fn state(t: &Value) -> &str {
    t["status"]["state"].as_str().unwrap_or_default()
}

fn wait_task(
    addr: &str,
    bearer: &str,
    id: &str,
    what: &str,
    pred: impl Fn(&Value) -> bool,
) -> Value {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let t = common::rpc_as(addr, bearer, 900, "GetTask", json!({"id": id}))["result"].clone();
        if pred(&t) {
            return t;
        }
        assert!(Instant::now() < deadline, "timeout: {what}; last: {t}");
        std::thread::sleep(Duration::from_millis(80));
    }
}

/// The action a renderer sends when `name` is pressed on `surface`.
fn action(surface: &str, name: &str, context: Value) -> Value {
    json!({"data": [{"version": "1.0", "action": {"name": name, "surfaceId": surface,
        "sourceComponentId": "send", "timestamp": "2026-12-06T10:00:00Z", "context": context}}],
        "metadata": {"mimeType": MIME}})
}

#[test]
fn a_renderer_is_offered_ui_render_and_the_surface_rides_the_status_message() {
    let (_d, addr) = spawn(
        &json!({"turns": [{"tool_calls": [render_call()]}, {"content": "Here is the form."}]}),
        "",
    );

    // The card declares the extension, with the catalogs agentd holds.
    let card = common::get_card(&addr);
    let ext = card["capabilities"]["extensions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["uri"] == agentd::a2ui::EXTENSION)
        .unwrap_or_else(|| panic!("no A2UI extension on the card: {card}"))
        .clone();
    assert_eq!(
        ext["params"]["supportedCatalogIds"],
        json!([BASIC]),
        "{ext}"
    );
    assert_eq!(ext["params"]["acceptsInlineCatalogs"], false, "{ext}");
    assert_ne!(ext["required"], true);

    let r = SendMessage::text("show me the order form")
        .bearer(ALICE)
        .metadata(caps())
        .result(&addr);
    let t = task_in(&r);
    assert_eq!(state(&t), "TASK_STATE_COMPLETED", "{t}");
    let parts = a2ui_parts(&t);
    assert_eq!(parts.len(), 1, "one painted surface: {t}");
    let p = &parts[0];
    assert_eq!(p["mediaType"], MIME, "{p}");
    assert_eq!(p["metadata"]["mimeType"], MIME, "{p}");
    let msgs = p["data"]
        .as_array()
        .expect("the part's data is the message list");
    assert_eq!(msgs[0]["version"], "1.0");
    assert_eq!(msgs[0]["createSurface"]["surfaceId"], "order", "{p}");
    assert_eq!(msgs[0]["createSurface"]["dataModel"]["qty"], 1, "{p}");
    assert!(t.to_string().contains("Here is the form."), "{t}");
}

#[test]
fn ui_render_is_offered_only_to_a_turn_whose_caller_renders() {
    let (_d, addr) = spawn(
        &json!({"match": [{"when_contains": "Show the user an A2UI 1.0 surface", "content": "OFFERED"}],
                "turns": [{"content": "NOT OFFERED"}]}),
        "",
    );
    let plain = task_in(&SendMessage::text("hello").bearer(ALICE).result(&addr));
    assert!(plain.to_string().contains("NOT OFFERED"), "{plain}");
    let rendered = task_in(
        &SendMessage::text("hello")
            .bearer(ALICE)
            .metadata(caps())
            .result(&addr),
    );
    assert!(rendered.to_string().contains("\"OFFERED"), "{rendered}");
    // A renderer that takes only a catalog agentd does not hold is no renderer.
    let other = task_in(
        &SendMessage::text("hello")
            .bearer(ALICE)
            .metadata(json!({"a2uiRendererCapabilities": {"1.0": {"supportedCatalogIds": ["https://other.example/x.json"]}}}))
            .result(&addr),
    );
    assert!(other.to_string().contains("NOT OFFERED"), "{other}");
    // Nor is one that speaks another version.
    let old = task_in(
        &SendMessage::text("hello")
            .bearer(ALICE)
            .metadata(
                json!({"a2uiRendererCapabilities": {"0.9": {"supportedCatalogIds": [BASIC]}}}),
            )
            .result(&addr),
    );
    assert!(old.to_string().contains("NOT OFFERED"), "{old}");
}

/// The worked example in docs/workflow-language.md: an order form, then a
/// route on the action the person took.
fn order_workflow() -> String {
    format!(
        "workflows:\n\
\x20 - name: order\n\
\x20   steps:\n\
\x20     start: {{kind: a2a, command: order.start}}\n\
\x20     form:\n\
\x20       kind: ui\n\
\x20       depends_on: [start]\n\
\x20       surface: order-form\n\
\x20       text: Place your order\n\
\x20       await: action\n\
\x20       components: {}\n\
\x20       data: {{qty: 1}}\n\
\x20     route:\n\
\x20       kind: switch\n\
\x20       depends_on: [form]\n\
\x20       on: \"{{{{ steps.form.output.name }}}}\"\n\
\x20       cases: {{submit: placed, cancel: dropped}}\n\
\x20     placed: {{kind: finish, depends_on: [route], output: \"placed {{{{ steps.form.output.context.qty }}}}\"}}\n\
\x20     dropped: {{kind: finish, depends_on: [route], output: dropped}}\n",
        form_components()
    )
}

#[test]
fn a_ui_step_waits_for_an_action_on_its_surface_and_the_run_routes_on_it() {
    let (_d, addr) = spawn(&json!({"turns": [{"content": "x"}]}), &order_workflow());
    let started = SendMessage::command("order.start", json!({}))
        .bearer(ALICE)
        .metadata(caps())
        .return_immediately()
        .result(&addr);
    let task = task_in(&started)["id"]
        .as_str()
        .expect("a task")
        .to_string();
    let t = wait_task(&addr, ALICE, &task, "the form", |t| {
        state(t) == "TASK_STATE_INPUT_REQUIRED"
    });
    let parts = t["status"]["message"]["parts"].as_array().unwrap().clone();
    assert_eq!(parts[0]["text"], "Place your order", "{t}");
    let surface = parts
        .iter()
        .find(|p| p["mediaType"] == MIME)
        .unwrap_or_else(|| panic!("the form rides the question: {t}"));
    assert_eq!(surface["metadata"]["mimeType"], MIME);
    assert_eq!(
        surface["data"][0]["createSurface"]["surfaceId"], "order-form",
        "{surface}"
    );
    // The action's shape is the Structured Input request every client gets.
    assert!(
        parts
            .iter()
            .any(|p| p["mediaType"] == "application/schema+json"
                && p["data"]["properties"]["surfaceId"]["const"] == "order-form"),
        "{t}"
    );
    let ctx = t["contextId"].as_str().unwrap().to_string();

    // Another principal cannot answer: the task is not theirs to see.
    let stranger = SendMessage::parts(json!([action("order-form", "submit", json!({"qty": 9}))]))
        .bearer(BOB)
        .task(&task)
        .return_immediately()
        .post(&addr);
    assert!(stranger.get("error").is_some(), "{stranger}");
    // An action on another surface is asked again.
    let wrong = task_in(
        &SendMessage::parts(json!([action("other", "submit", json!({"qty": 2}))]))
            .bearer(ALICE)
            .task(&task)
            .return_immediately()
            .result(&addr),
    );
    assert_eq!(state(&wrong), "TASK_STATE_INPUT_REQUIRED", "{wrong}");
    assert!(
        wrong.to_string().contains("this request is answered on"),
        "{wrong}"
    );

    // The renderer reports the action in the conversation, naming no task:
    // the gate that waits on the surface takes it.
    // The send is a task of its own, saying what the action did.
    let said = task_in(
        &SendMessage::parts(json!([action("order-form", "submit", json!({"qty": 3}))]))
            .bearer(ALICE)
            .context(&ctx)
            .metadata(caps())
            .return_immediately()
            .result(&addr),
    );
    assert_ne!(said["id"], json!(task), "{said}");
    assert_eq!(state(&said), "TASK_STATE_COMPLETED", "{said}");
    assert!(
        said.to_string().contains("answered the request on task"),
        "{said}"
    );
    let done = wait_task(&addr, ALICE, &task, "the run", |t| {
        state(t) == "TASK_STATE_COMPLETED"
    });
    assert!(done.to_string().contains("placed 3"), "{done}");
}

#[test]
fn without_a_renderer_the_ui_step_asks_in_structured_input_alone() {
    let (_d, addr) = spawn(&json!({"turns": [{"content": "x"}]}), &order_workflow());
    let started = SendMessage::command("order.start", json!({}))
        .bearer(ALICE)
        .return_immediately()
        .result(&addr);
    let task = task_in(&started)["id"].as_str().unwrap().to_string();
    let t = wait_task(&addr, ALICE, &task, "the gate", |t| {
        state(t) == "TASK_STATE_INPUT_REQUIRED"
    });
    assert!(a2ui_parts(&t).is_empty(), "no renderer, no surface: {t}");
    // A client answers the action's shape with Structured Input.
    let id = t["status"]["message"]["parts"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|p| {
            p["metadata"][agentd::a2a::structured_input::STRUCTURED_INPUT_EXTENSION]["id"].as_str()
        })
        .unwrap()
        .to_string();
    let answer = json!({"name": "cancel", "surfaceId": "order-form", "sourceComponentId": "x", "context": {}});
    SendMessage::parts(json!([agentd::a2a::structured_input::reply_part(
        Some(&id),
        &answer
    )]))
    .bearer(ALICE)
    .task(&task)
    .return_immediately()
    .result(&addr);
    let done = wait_task(&addr, ALICE, &task, "the run", |t| {
        state(t) == "TASK_STATE_COMPLETED"
    });
    assert!(done.to_string().contains("dropped"), "{done}");
}

// ---- AG-UI -----------------------------------------------------------------------

/// The AG-UI A2UI middleware's catalog entry for the basic catalog.
fn catalog_context() -> Value {
    json!({"description": agentd::a2ui::AGUI_SCHEMA_CONTEXT,
           "value": json!({"catalogId": BASIC, "components": {}}).to_string()})
}

fn post(addr: &str, input: &Value, bearer: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(200))).ok();
    let body = input.to_string();
    let head = format!(
        "POST /agui HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: text/event-stream\r\nAuthorization: Bearer {bearer}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(body.as_bytes()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    while Instant::now() < deadline {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => panic!("read: {e}"),
        }
    }
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let mut rest = &raw[split + 4..];
    let mut body = Vec::new();
    if chunked {
        while let Some(eol) = rest.windows(2).position(|w| w == b"\r\n") {
            let size =
                usize::from_str_radix(std::str::from_utf8(&rest[..eol]).unwrap_or("0").trim(), 16)
                    .unwrap_or(0);
            rest = &rest[eol + 2..];
            if size == 0 || rest.len() < size {
                break;
            }
            body.extend_from_slice(&rest[..size]);
            rest = &rest[(size + 2).min(rest.len())..];
        }
    } else {
        body = rest.to_vec();
    }
    (status, String::from_utf8(body).unwrap())
}

/// A run's events, each held to AG-UI 1.0's schema and the stream to its
/// order.
fn run(addr: &str, input: &Value, bearer: &str) -> Vec<Value> {
    let (status, body) = post(addr, input, bearer);
    assert_eq!(status, 200, "{body}");
    let events: Vec<Value> = body
        .split("\n\n")
        .filter(|f| f.starts_with("data: "))
        .map(|f| serde_json::from_str(&f["data: ".len()..]).unwrap())
        .collect();
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../agentd/tests/ag-ui/vendor/schema.json"
    ))
    .unwrap();
    let schema = verify::closed_schema(&serde_json::from_str(&raw).unwrap());
    for (i, e) in events.iter().enumerate() {
        if let Err(errs) = verify::check_schema(&schema, e) {
            panic!("event {i} is not AG-UI 1.0: {e}\n{errs:#?}");
        }
    }
    verify::check(&events).unwrap_or_else(|e| panic!("{e}\n{events:#?}"));
    assert!(verify::terminated(&events), "{events:#?}");
    events
}

fn agui_input(thread: &str, run: &str, messages: Value) -> Value {
    json!({"threadId": thread, "runId": run, "protocolVersion": "1.0", "messages": messages,
           "context": [catalog_context()]})
}

fn user(id: &str, text: &str) -> Value {
    json!({"id": id, "role": "user", "content": text})
}

fn activities(events: &[Value]) -> Vec<&Value> {
    events
        .iter()
        .filter(|e| e["type"] == "ACTIVITY_SNAPSHOT")
        .collect()
}

#[test]
fn over_ag_ui_a_surface_is_an_activity_and_an_action_resumes_its_gate() {
    let schema = json!({"type": "object", "properties": {"qty": {"type": "integer", "minimum": 1}},
                        "required": ["qty"]});
    let ui = json!({"surface": "qty-form", "components": form_components(), "data": {"qty": 1}});
    let (d, addr) = spawn(
        &json!({
        "turns": [
            {"tool_calls": [{"name": "ask_human", "arguments": {"question": "How many?", "schema": schema, "ui": ui}}]},
            {"echo_tool_result": true}
        ]}),
        "",
    );

    // The turn asks as a form: the surface is an activity, then the run ends
    // as an interrupt.
    let history = json!([user("u1", "order some")]);
    let one = run(&addr, &agui_input("t-form", "r-1", history.clone()), ALICE);
    let acts = activities(&one);
    assert_eq!(acts.len(), 1, "{one:#?}");
    assert_eq!(acts[0]["messageId"], "a2ui-surface-qty-form");
    assert_eq!(acts[0]["activityType"], "a2ui-surface");
    assert_eq!(acts[0]["replace"], true);
    let ops = &acts[0]["content"]["a2ui_operations"];
    assert_eq!(ops[0]["createSurface"]["surfaceId"], "qty-form", "{ops}");
    let last = one.last().unwrap();
    assert_eq!(last["outcome"]["type"], "interrupt", "{one:#?}");
    assert_eq!(last["outcome"]["interrupts"][0]["responseSchema"], schema);

    // Another principal's action is not an answer to alice's gate: on bob's
    // thread there is no gate, and alice's stays open.
    let mut stranger = agui_input("t-form", "r-x", json!([]));
    stranger["forwardedProps"] = json!({"a2uiAction": {"userAction": {"name": "submit", "surfaceId": "qty-form", "context": {"qty": 7}}}});
    run(&addr, &stranger, BOB);
    let open = run(&addr, &agui_input("t-form", "r-2", history.clone()), ALICE);
    assert_eq!(
        open.last().unwrap()["outcome"]["type"],
        "interrupt",
        "{open:#?}"
    );

    // The action on the form answers it: its context, held to the schema.
    let mut act = agui_input("t-form", "r-3", history.clone());
    act["forwardedProps"] = json!({"a2uiAction": {"userAction": {"name": "submit", "surfaceId": "qty-form",
        "sourceComponentId": "send", "context": {"qty": 4}}}});
    let three = run(&addr, &act, ALICE);
    assert!(
        three.last().unwrap().get("outcome").is_none(),
        "success: {three:#?}"
    );
    let said: String = three
        .iter()
        .filter(|e| e["type"] == "TEXT_MESSAGE_CONTENT")
        .filter_map(|e| e["delta"].as_str())
        .collect();
    assert!(
        said.contains("\"qty\":4") || said.contains("qty"),
        "{three:#?}"
    );

    let log = d.stderr();
    assert!(
        log.contains("\"event\":\"ask_human\"") || log.contains("human.ask"),
        "{log}"
    );
}

#[test]
fn over_ag_ui_ui_render_paints_an_activity_only_for_a_renderer() {
    let (d, addr) = spawn(
        &json!({"turns": [{"tool_calls": [render_call()]}, {"content": "Painted."}]}),
        "",
    );
    let four = run(
        &addr,
        &agui_input("t-paint", "r-1", json!([user("u1", "paint please")])),
        ALICE,
    );
    let acts = activities(&four);
    assert_eq!(acts.len(), 1, "{four:#?}");
    assert_eq!(acts[0]["messageId"], "a2ui-surface-order");
    assert_eq!(
        acts[0]["content"]["a2ui_operations"][0]["createSurface"]["catalogId"],
        BASIC
    );
    // Without the catalog entry the run has no renderer: no tool, no surface.
    let plain = json!({"threadId": "t-plain", "runId": "r-2", "protocolVersion": "1.0",
                       "messages": [user("u1", "paint please")],
                       "context": [{"description": "page", "value": "/orders"}]});
    let five = run(&addr, &plain, ALICE);
    assert!(activities(&five).is_empty(), "{five:#?}");
    let log = d.stderr();
    assert!(log.contains("\"event\":\"a2ui.painted\""), "{log}");
}
