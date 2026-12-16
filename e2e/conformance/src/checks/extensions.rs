// SPDX-License-Identifier: AGPL-3.0-only
//! The extension contract (A2A 1.0 §4.6), held from outside.
//!
//! An extension is something a client opts into: the `A2A-Extensions` request
//! header is the only way to activate one, and what an extension adds — a
//! method, a command envelope, facts on a task — is there only when it was
//! activated. Whatever an extension adds, a result is still one of the spec's
//! shapes, so a client that knows no extension can read every answer. And
//! agentd's own facts travel only under the URI of an extension the card
//! declares — never under a bare `agentd` key a client would have to guess the
//! meaning of.

use serde_json::{Value, json};

use crate::checks::events;
use crate::checks::util::{
    ANNOTATIONS, Frame, command_uri, declared_extensions, first_frame, free_port, get_card, header,
    mock_llm, post, rpc_body, send_command, send_command_activating, send_command_dressed, stream,
    stream_command, text_params, wait_ready, write_file,
};
use crate::harness::{Daemon, MockLlm, TempDir};
use crate::{Category, Check, Harness, Outcome};

pub fn checks() -> Vec<Check> {
    vec![
        Check {
            id: "extensions/command-requires-activation",
            category: Category::Extensions,
            desc: "a command whose extension the header does not activate is -32602 EXTENSION_NOT_ACTIVATED, one the message does not list is -32602 EXTENSION_NOT_MARKED, and neither runs nor creates a task",
            run: command_requires_activation,
        },
        Check {
            id: "extensions/method-requires-activation",
            category: Category::Extensions,
            desc: "a method an extension declares is -32601 EXTENSION_NOT_ACTIVATED unless the header names that extension's URI exactly — naming the others or a look-alike does not — and is served once it does",
            run: method_requires_activation,
        },
        Check {
            id: "extensions/send-results-are-task-or-message",
            category: Category::Extensions,
            desc: "every SendMessage result is exactly a task or a message, and every SendStreamingMessage frame exactly one of task, message, statusUpdate, artifactUpdate — for a conversation turn, a read command and a task command; a read streams as one message frame",
            run: results_are_spec_shaped,
        },
        Check {
            id: "extensions/no-bare-agentd-metadata",
            category: Category::Extensions,
            desc: "every metadata key in every reply is the URI of an extension the card declares; task annotations appear under theirs exactly when that extension is activated",
            run: no_bare_metadata,
        },
        Check {
            id: "extensions/structured-input-validation-loop",
            category: Category::Extensions,
            desc: "the card declares A2A Structured Input (jsonschema_draft 2020-12, not required); a human gate's input-required status carries one input_schema part with an id; a structured_input answer tagged with another id is asked again without a validation_error, data that does not validate is asked again under the same id with a validation_error in the Basic output format, and a valid answer resumes the run with its data",
            run: structured_input_validation_loop,
        },
        Check {
            id: "extensions/a2ui-surface-and-action",
            category: Category::Extensions,
            desc: "the card declares A2UI 1.0 (its A2A extension: the basic catalog among supportedCatalogIds, acceptsInlineCatalogs false, not required); a ui gate started by a message whose a2uiRendererCapabilities name the basic catalog carries its surface on the input-required status as one DataPart with data a list of A2UI messages and both mediaType and metadata.mimeType application/a2ui+json; an action on another surface is asked again, and an action on its surface resumes the run with the action",
            run: a2ui_surface_and_action,
        },
    ]
}

/// A2A Structured Input's URI: the A2A project's, the one name its spec
/// accepts.
const STRUCTURED_INPUT: &str =
    "https://github.com/a2aproject/experimental-ext-structured-input/tree/main/v1";

fn structured_input_validation_loop(h: &Harness) -> Outcome {
    let tmp = h.tempdir();
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let cfg = write_file(
        &tmp,
        "agentd.yaml",
        &format!(
            "\
             agent:\n  name: si-conf\n  instruction: test\n  preflight: never\n\
             intelligence:\n  endpoints: http://127.0.0.1:1/v1\n  model: mock\n\
             store:\n  kind: memory\n\
             a2a:\n  listen: http://127.0.0.1:{port}\n\
             lifecycle:\n  run_until: drained\n\
             workflows:\n  - name: approve\n    steps:\n      s: {{kind: manual}}\n      \
             gate: {{kind: human, question: \"Approve?\", depends_on: [s], schema: {{type: object, properties: {{ok: {{type: boolean}}, by: {{type: string}}}}, required: [ok, by]}}}}\n      \
             f: {{kind: finish, depends_on: [gate], output: \"ok={{{{ steps.gate.output.ok }}}} by={{{{ steps.gate.output.by }}}}\"}}\n"
        ),
    );
    let _daemon = h.spawn(&["--config", &cfg]);
    wait_ready(&addr);
    let addr = addr.as_str();

    let card = get_card(addr);
    let Some(ext) = card["capabilities"]["extensions"]
        .as_array()
        .and_then(|a| a.iter().find(|e| e["uri"] == STRUCTURED_INPUT))
    else {
        return Outcome::fail(format!(
            "the card does not declare {STRUCTURED_INPUT}: {card}"
        ));
    };
    if ext["params"]["jsonschema_draft"] != "2020-12" || ext["required"] == true {
        return Outcome::fail(format!(
            "the declaration names jsonschema_draft 2020-12 and is not required: {ext}"
        ));
    }

    let started = send_command(addr, 1, "workflow.run", &json!({"workflow": "approve"}));
    let Some(task) = crate::checks::util::task_of(&started)["id"]
        .as_str()
        .map(str::to_string)
    else {
        return Outcome::fail(format!("workflow.run answered with no task: {started}"));
    };
    let get = |id: i64| crate::checks::util::rpc(addr, id, "GetTask", json!({"id": task}));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let gate = loop {
        let t = get(2);
        if t["status"]["state"] == "TASK_STATE_INPUT_REQUIRED" {
            break t;
        }
        if std::time::Instant::now() > deadline {
            return Outcome::fail(format!("the gate never opened: {t}"));
        }
        std::thread::sleep(std::time::Duration::from_millis(80));
    };
    let tagged = |t: &Value, kind: &str| -> Vec<Value> {
        t["status"]["message"]["parts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p["metadata"][STRUCTURED_INPUT]["type"] == kind)
            .cloned()
            .collect()
    };
    let schemas = tagged(&gate, "input_schema");
    if schemas.len() != 1 || schemas[0]["data"]["required"] != json!(["ok", "by"]) {
        return Outcome::fail(format!(
            "one input_schema part carrying the gate's schema: {gate}"
        ));
    }
    let Some(id) = schemas[0]["metadata"][STRUCTURED_INPUT]["id"]
        .as_str()
        .map(str::to_string)
    else {
        return Outcome::fail(format!("the input request carries an id: {gate}"));
    };
    let answer = |rid: i64, req: &str, data: Value| -> Value {
        let params = json!({
            "message": {
                "role": "ROLE_USER",
                "messageId": crate::checks::util::message_id(),
                "taskId": task,
                "extensions": [STRUCTURED_INPUT],
                "parts": [{"data": data, "metadata": {STRUCTURED_INPUT: {"type": "structured_input", "id": req}}}],
            },
            "configuration": {"returnImmediately": true},
        });
        let r = crate::checks::util::rpc(addr, rid, "SendMessage", params);
        r.get("task").cloned().unwrap_or(r)
    };

    let wrong = answer(3, "not-this-one", json!({"ok": true, "by": "conformance"}));
    if wrong["status"]["state"] != "TASK_STATE_INPUT_REQUIRED"
        || !tagged(&wrong, "validation_error").is_empty()
        || tagged(&wrong, "input_schema")
            .first()
            .map(|p| &p["metadata"][STRUCTURED_INPUT]["id"])
            != Some(&json!(id))
    {
        return Outcome::fail(format!(
            "an answer for another request is asked again, same id, no validation_error: {wrong}"
        ));
    }
    let invalid = answer(4, &id, json!({"ok": true}));
    let errors = tagged(&invalid, "validation_error");
    if invalid["status"]["state"] != "TASK_STATE_INPUT_REQUIRED"
        || tagged(&invalid, "input_schema")
            .first()
            .map(|p| &p["metadata"][STRUCTURED_INPUT]["id"])
            != Some(&json!(id))
        || errors.len() != 1
        || errors[0]["data"]["valid"] != false
        || errors[0]["data"]["errors"][0]["keywordLocation"] != "/required"
        || errors[0]["data"]["errors"][0]["instanceLocation"] != ""
    {
        return Outcome::fail(format!(
            "invalid data is asked again under the same id with a Basic-output validation_error: {invalid}"
        ));
    }
    answer(5, &id, json!({"ok": true, "by": "conformance"}));
    loop {
        let t = get(6);
        if t["status"]["state"] == "TASK_STATE_COMPLETED" {
            return Outcome::require(
                t.to_string().contains("ok=true by=conformance"),
                format!("the run resumes with the answer's data: {t}"),
            );
        }
        if std::time::Instant::now() > deadline {
            return Outcome::fail(format!("the run never completed after a valid answer: {t}"));
        }
        std::thread::sleep(std::time::Duration::from_millis(80));
    }
}

/// A2UI's A2A extension URI, and what its parts and catalogs are named.
const A2UI: &str = "https://a2ui.org/a2a-extension/a2ui/v1.0";
const A2UI_MIME: &str = "application/a2ui+json";
const A2UI_BASIC: &str = "https://a2ui.org/specification/v1_0/catalogs/basic/catalog.json";

fn a2ui_surface_and_action(h: &Harness) -> Outcome {
    let tmp = h.tempdir();
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let cfg = write_file(
        &tmp,
        "agentd.yaml",
        &format!(
            "\
             agent:\n  name: a2ui-conf\n  instruction: test\n  preflight: never\n\
             intelligence:\n  endpoints: http://127.0.0.1:1/v1\n  model: mock\n\
             store:\n  kind: memory\n\
             a2a:\n  listen: http://127.0.0.1:{port}\n\
             lifecycle:\n  run_until: drained\n\
             workflows:\n  - name: form\n    steps:\n      s: {{kind: manual}}\n      \
             f: {{kind: ui, depends_on: [s], surface: f, text: \"Pick\", await: action, components: [{{id: root, component: Button, child: t, action: {{event: {{name: go}}}}}}, {{id: t, component: Text, text: Go}}]}}\n      \
             e: {{kind: finish, depends_on: [f], output: \"action={{{{ steps.f.output.name }}}}\"}}\n"
        ),
    );
    let _daemon = h.spawn(&["--config", &cfg]);
    wait_ready(&addr);
    let addr = addr.as_str();

    let card = get_card(addr);
    let Some(ext) = card["capabilities"]["extensions"]
        .as_array()
        .and_then(|a| a.iter().find(|e| e["uri"] == A2UI))
    else {
        return Outcome::fail(format!("the card does not declare {A2UI}: {card}"));
    };
    if !ext["params"]["supportedCatalogIds"]
        .as_array()
        .is_some_and(|c| c.contains(&json!(A2UI_BASIC)))
        || ext["params"]["acceptsInlineCatalogs"] != false
        || ext["required"] == true
    {
        return Outcome::fail(format!(
            "the declaration lists the basic catalog, accepts no inline catalogs and is not required: {ext}"
        ));
    }

    let uri = command_uri(&card);
    let mut params =
        crate::checks::util::command_send_params("workflow.run", &json!({"workflow": "form"}));
    params["message"]["metadata"] =
        json!({"a2uiRendererCapabilities": {"1.0": {"supportedCatalogIds": [A2UI_BASIC]}}});
    let started: Value = serde_json::from_str(&post(
        addr,
        &rpc_body(1, "SendMessage", params),
        &[("A2A-Extensions", &uri)],
    ))
    .unwrap_or(Value::Null);
    let Some(task) = crate::checks::util::task_of(&started)["id"]
        .as_str()
        .map(str::to_string)
    else {
        return Outcome::fail(format!("workflow.run answered with no task: {started}"));
    };
    let get = |id: i64| crate::checks::util::rpc(addr, id, "GetTask", json!({"id": task}));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let gate = loop {
        let t = get(2);
        if t["status"]["state"] == "TASK_STATE_INPUT_REQUIRED" {
            break t;
        }
        if std::time::Instant::now() > deadline {
            return Outcome::fail(format!("the gate never opened: {t}"));
        }
        std::thread::sleep(std::time::Duration::from_millis(80));
    };
    let surfaces: Vec<&Value> = gate["status"]["message"]["parts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p["mediaType"] == A2UI_MIME)
        .collect();
    if surfaces.len() != 1
        || surfaces[0]["metadata"]["mimeType"] != A2UI_MIME
        || surfaces[0]["data"][0]["version"] != "1.0"
        || surfaces[0]["data"][0]["createSurface"]["surfaceId"] != "f"
    {
        return Outcome::fail(format!(
            "one application/a2ui+json DataPart, both spellings, data a list painting surface f: {gate}"
        ));
    }
    let act = |rid: i64, surface: &str| -> Value {
        let params = json!({
            "message": {
                "role": "ROLE_USER",
                "messageId": crate::checks::util::message_id(),
                "taskId": task,
                "parts": [{"data": [{"version": "1.0", "action": {"name": "go", "surfaceId": surface,
                    "sourceComponentId": "root", "timestamp": "2026-12-06T10:00:00Z", "context": {}}}],
                    "metadata": {"mimeType": A2UI_MIME}}],
            },
            "configuration": {"returnImmediately": true},
        });
        let r = crate::checks::util::rpc(addr, rid, "SendMessage", params);
        r.get("task").cloned().unwrap_or(r)
    };
    let wrong = act(3, "not-f");
    if wrong["status"]["state"] != "TASK_STATE_INPUT_REQUIRED" {
        return Outcome::fail(format!(
            "an action on another surface is asked again: {wrong}"
        ));
    }
    act(4, "f");
    loop {
        let t = get(5);
        if t["status"]["state"] == "TASK_STATE_COMPLETED" {
            return Outcome::require(
                t.to_string().contains("action=go"),
                format!("the run resumes with the action: {t}"),
            );
        }
        if std::time::Instant::now() > deadline {
            return Outcome::fail(format!("the run never completed after the action: {t}"));
        }
        std::thread::sleep(std::time::Duration::from_millis(80));
    }
}

/// A booted daemon and what it runs on; everything stops on drop.
struct Booted {
    _daemon: Daemon,
    _llm: MockLlm,
    _tmp: TempDir,
    addr: String,
}

/// Boot a no-auth loopback daemon (so the caller is the operator and every
/// command is its to send), with the events feed on or off.
fn boot(h: &Harness, feed: bool) -> Booted {
    let tmp = h.tempdir();
    let llm = mock_llm(h, &tmp, &json!({"turns": [{"content": "ok"}]}));
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let cfg = write_file(&tmp, "agentd.yaml", &events::config(&llm.uri, port, feed));
    let daemon = h.spawn(&["--config", &cfg]);
    wait_ready(&addr);
    Booted {
        _daemon: daemon,
        _llm: llm,
        _tmp: tmp,
        addr,
    }
}

/// The reason agentd coined for the refusal, if it names one: the
/// `agentdReason` in the metadata of the protocol's `ErrorInfo` the SDK
/// writes.
fn reason(env: &Value) -> Option<&str> {
    env["error"]["data"].as_array()?.iter().find_map(|d| {
        (d["@type"] == "type.googleapis.com/google.rpc.ErrorInfo")
            .then(|| d["metadata"]["agentdReason"].as_str())
            .flatten()
    })
}

/// The number of tasks the listener holds.
fn task_count(addr: &str) -> usize {
    let listed: Value =
        serde_json::from_str(&post(addr, &rpc_body(99, "ListTasks", json!({})), &[]))
            .unwrap_or(Value::Null);
    listed["result"]["tasks"].as_array().map_or(0, Vec::len)
}

fn command_requires_activation(h: &Harness) -> Outcome {
    let booted = boot(h, false);
    let addr = booted.addr.as_str();

    // `workflow.signal` is the probe because it would CHANGE something
    // observable: a refusal that still ran it would leave a task behind.
    for (activate, mark, want) in [
        (false, true, "EXTENSION_NOT_ACTIVATED"),
        (true, false, "EXTENSION_NOT_MARKED"),
    ] {
        let env = send_command_dressed(
            addr,
            1,
            "workflow.signal",
            &json!({"name": "conformance-probe"}),
            activate,
            mark,
        );
        if env["error"]["code"] != -32602 || reason(&env) != Some(want) {
            return Outcome::fail(format!(
                "a command (activated: {activate}, marked: {mark}) should be -32602 {want}: {env}"
            ));
        }
    }
    let bare = send_command_dressed(
        addr,
        2,
        "workflow.signal",
        &json!({"name": "conformance-probe"}),
        false,
        false,
    );
    if bare["error"]["code"] != -32602 {
        return Outcome::fail(format!(
            "a command neither activated nor marked should be -32602: {bare}"
        ));
    }

    // An operator method is answered only when its extension is activated —
    // the command extension alone does not reach it — and is refused as no
    // method, before anything runs.
    for activation in ["", crate::checks::util::COMMAND] {
        let headers: &[(&str, &str)] = if activation.is_empty() {
            &[]
        } else {
            &[("A2A-Extensions", activation)]
        };
        let env: Value = serde_json::from_str(&post(
            addr,
            &rpc_body(
                4,
                &crate::checks::util::operator_method("admin.pause"),
                json!({}),
            ),
            headers,
        ))
        .unwrap_or(Value::Null);
        if env["error"]["code"] != -32601
            || env["error"]["data"][0]["metadata"]["agentdReason"] != "EXTENSION_NOT_ACTIVATED"
        {
            return Outcome::fail(format!(
                "an operator method activated with {activation:?} should be -32601 EXTENSION_NOT_ACTIVATED: {env}"
            ));
        }
    }

    // Nothing ran: the instance is not paused, and no task was made.
    let status = crate::checks::util::call_operator(addr, 3, "status", &json!({}));
    Outcome::require(
        status["result"]["paused"] == false,
        format!("a refused call must not run — the instance is paused: {status}"),
    )
    .and(|| {
        Outcome::require(
            task_count(addr) == 0,
            "a refused command must not create a task".to_string(),
        )
    })
}

fn method_requires_activation(h: &Harness) -> Outcome {
    let booted = boot(h, true);
    let addr = booted.addr.as_str();
    let card = get_card(addr);
    let declared = declared_extensions(&card);
    let methods: Vec<(String, String)> = card["capabilities"]["extensions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| {
            Some((
                e["uri"].as_str()?.to_string(),
                e["params"]["method"].as_str()?.to_string(),
            ))
        })
        .collect();
    if methods.is_empty() {
        return Outcome::fail(format!(
            "the feed is on, so the card should declare an extension with a method: {card}"
        ));
    }

    for (uri, method) in &methods {
        let body = rpc_body(1, method, json!({}));
        let others = declared
            .iter()
            .filter(|u| *u != uri)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let look_alike = format!("{uri}/");
        for (what, activation) in [
            ("no A2A-Extensions header", None),
            (
                "the header naming only the other extensions",
                Some(others.as_str()),
            ),
            (
                "the header naming a look-alike URI",
                Some(look_alike.as_str()),
            ),
        ] {
            let headers: Vec<(&str, &str)> = activation
                .filter(|a| !a.is_empty())
                .map(|a| ("A2A-Extensions", a))
                .into_iter()
                .collect();
            let (_, _, env) = first_frame(addr, &body, &headers);
            if env["error"]["code"] != -32601
                || reason(&env) != Some("EXTENSION_NOT_ACTIVATED")
                || !env["error"]["data"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|d| d["metadata"]["extension"] == uri.as_str())
            {
                return Outcome::fail(format!(
                    "{method} with {what} should be -32601 EXTENSION_NOT_ACTIVATED naming {uri}: {env}"
                ));
            }
        }
        let (status, headers, first) = first_frame(addr, &body, &[("A2A-Extensions", uri)]);
        let streamed =
            header(&headers, "content-type").is_some_and(|c| c.starts_with("text/event-stream"));
        if status != 200 || !streamed || first.get("error").is_some() || first["result"].is_null() {
            return Outcome::fail(format!(
                "{method} with {uri} activated should be served: {status} {headers:?} {first}"
            ));
        }
    }
    Outcome::pass()
}

/// The keys of a result object — for a spec result, exactly one.
fn keys(result: &Value) -> Vec<&str> {
    result
        .as_object()
        .map(|o| o.keys().map(String::as_str).collect())
        .unwrap_or_default()
}

/// Every frame's result is exactly one of the `StreamResponse` members.
fn frames_are_stream_responses(what: &str, frames: &[Frame]) -> Result<(), String> {
    if frames.is_empty() {
        return Err(format!("{what}: the stream carried no frames"));
    }
    for f in frames {
        let k = keys(&f.data["result"]);
        if !(k.len() == 1 && ["task", "message", "statusUpdate", "artifactUpdate"].contains(&k[0]))
        {
            return Err(format!(
                "{what}: a frame should be exactly one StreamResponse member: {}",
                f.data
            ));
        }
    }
    Ok(())
}

fn results_are_spec_shaped(h: &Harness) -> Outcome {
    let booted = boot(h, false);
    let addr = booted.addr.as_str();

    // Unary: a conversation turn and a task command are a task.
    let turn = post(
        addr,
        &rpc_body(1, "SendMessage", text_params("hi", None, false)),
        &[],
    );
    let turn: Value = serde_json::from_str(&turn).unwrap_or(Value::Null);
    let task_op = send_command(
        addr,
        3,
        "workflow.signal",
        &json!({"name": "conformance-probe"}),
    );
    for (what, env, want) in [
        ("a conversation turn", &turn, "task"),
        ("a task command", &task_op, "task"),
    ] {
        if keys(&env["result"]) != [want] {
            return Outcome::fail(format!(
                "{what}'s SendMessage result should be exactly a {want}: {env}"
            ));
        }
    }
    // An operator read's result is its document; operator work's, the Task
    // it created.
    let read = crate::checks::util::call_operator(addr, 2, "status", &json!({}));
    let work = crate::checks::util::call_operator(addr, 7, "admin.resume", &json!({}));
    if !(read["result"]["runs"].is_array() && !crate::checks::util::is_task(&read["result"])) {
        return Outcome::fail(format!(
            "an operator read should answer with its document: {read}"
        ));
    }
    if !crate::checks::util::is_task(&work["result"]) {
        return Outcome::fail(format!("operator work should answer with its Task: {work}"));
    }

    // Streaming: every frame is one StreamResponse member. A turn and a task
    // command open with their task.
    let (_, _, turn_frames) = stream(
        addr,
        &rpc_body(4, "SendStreamingMessage", text_params("hi", None, false)),
        &[],
    );
    let (_, _, op_frames) = stream_command(
        addr,
        5,
        "workflow.signal",
        &json!({"name": "conformance-probe"}),
    );
    for (what, frames) in [
        ("a streamed turn", &turn_frames),
        ("a streamed task command", &op_frames),
    ] {
        if let Err(e) = frames_are_stream_responses(what, frames) {
            return Outcome::fail(e);
        }
    }
    for (what, frames) in [
        ("a streamed turn", &turn_frames),
        ("a streamed task command", &op_frames),
    ] {
        if frames[0].data["result"].get("task").is_none() {
            return Outcome::fail(format!(
                "{what} should open with its task: {}",
                frames[0].data
            ));
        }
    }
    Outcome::pass()
}

/// Every key of every `metadata` object anywhere in `v`.
fn metadata_keys(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(o) => {
            for (k, child) in o {
                if k == "metadata"
                    && let Some(m) = child.as_object()
                {
                    out.extend(m.keys().cloned());
                }
                metadata_keys(child, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| metadata_keys(x, out)),
        _ => {}
    }
}

/// Every A2A `Task` in a reply: an object with an `id`, a `contextId` and a
/// `status`. A status-update event names its task by `taskId`, so it is not
/// one.
fn tasks_in<'a>(v: &'a Value, out: &mut Vec<&'a Value>) {
    match v {
        Value::Object(o) => {
            if o.contains_key("id") && o.contains_key("contextId") && o.contains_key("status") {
                out.push(v);
            }
            o.values().for_each(|child| tasks_in(child, out));
        }
        Value::Array(a) => a.iter().for_each(|x| tasks_in(x, out)),
        _ => {}
    }
}

fn no_bare_metadata(h: &Harness) -> Outcome {
    let booted = boot(h, false);
    let addr = booted.addr.as_str();
    let card = get_card(addr);
    let declared = declared_extensions(&card);
    if !declared.iter().any(|u| u == ANNOTATIONS) {
        return Outcome::fail(format!(
            "the card should declare the task-annotations extension: {card}"
        ));
    }
    let uri = command_uri(&card);

    // The same replies twice: once activating task-annotations, once not.
    // A task exists before the reads, so GetTask and ListTasks have one to
    // annotate.
    let replies = |activate: bool| -> Vec<(String, Value)> {
        let with_command = format!("{uri}, {ANNOTATIONS}");
        let turn_h: &[(&str, &str)] = if activate {
            &[("A2A-Extensions", ANNOTATIONS)]
        } else {
            &[]
        };
        let json_of = |s: String| serde_json::from_str(&s).unwrap_or(Value::Null);
        let sent = json_of(post(
            addr,
            &rpc_body(1, "SendMessage", text_params("hi", None, false)),
            turn_h,
        ));
        let id = sent["result"]["task"]["id"].clone();
        let got = json_of(post(
            addr,
            &rpc_body(2, "GetTask", json!({"id": id})),
            turn_h,
        ));
        let listed = json_of(post(addr, &rpc_body(3, "ListTasks", json!({})), turn_h));
        let (_, _, frames) = stream(
            addr,
            &rpc_body(4, "SendStreamingMessage", text_params("hi", None, false)),
            turn_h,
        );
        let activation = if activate {
            with_command.as_str()
        } else {
            uri.as_str()
        };
        let op = send_command_activating(
            addr,
            5,
            "workflow.signal",
            &json!({"name": "conformance-probe"}),
            activation,
        );
        let mut out = vec![
            ("SendMessage".to_string(), sent),
            ("GetTask".to_string(), got),
            ("ListTasks".to_string(), listed),
            ("a task command".to_string(), op),
        ];
        out.extend(
            frames
                .into_iter()
                .map(|f| ("a SendStreamingMessage frame".to_string(), f.data)),
        );
        out
    };

    // Activated, EVERY task each reply carries has its annotations — one
    // reply that has them cannot cover another that dropped them — and each
    // reply but the later stream frames carries a task to hold to that. Not
    // activated, none has them.
    for activate in [true, false] {
        let mut first_frame = true;
        for (what, reply) in replies(activate) {
            if reply.get("error").is_some() || reply.is_null() {
                return Outcome::fail(format!("{what} should be answered: {reply}"));
            }
            let mut found = Vec::new();
            metadata_keys(&reply, &mut found);
            if let Some(stray) = found.iter().find(|k| !declared.contains(k)) {
                return Outcome::fail(format!(
                    "{what}: metadata key {stray:?} is not the URI of a declared extension: {reply}"
                ));
            }
            if !activate {
                if found.iter().any(|k| k == ANNOTATIONS) {
                    return Outcome::fail(format!(
                        "{what}: without task-annotations activated, no task may carry its annotations: {reply}"
                    ));
                }
                continue;
            }
            let mut tasks = Vec::new();
            tasks_in(&reply, &mut tasks);
            let is_frame = what == "a SendStreamingMessage frame";
            if tasks.is_empty() && (!is_frame || first_frame) {
                return Outcome::fail(format!("{what} should carry a task: {reply}"));
            }
            first_frame &= !is_frame;
            if let Some(bare) = tasks
                .iter()
                .find(|t| t["metadata"].get(ANNOTATIONS).is_none())
            {
                return Outcome::fail(format!(
                    "{what}: with task-annotations activated, a task carries no annotations under its URI: {bare}"
                ));
            }
        }
    }
    Outcome::pass()
}
