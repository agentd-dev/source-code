// SPDX-License-Identifier: AGPL-3.0-only
//! A minimal built-in mock LLM for the observe-to-validate E2E suite.
//! Hidden mode: `agentd --internal-mock-llm <addr-file> [script]`.
//!
//! Binds a **loopback TCP** listener on `127.0.0.1:0` and writes the bound
//! `host:port` into `<addr-file>` atomically, via tmp-plus-rename, so the
//! launching harness can discover the endpoint by waiting for the file to
//! appear and is never able to read a half-written address. The harness then
//! hands agentd `--intelligence http://<addr>`; loopback plaintext is the
//! dev/test carve-out, since production intelligence is HTTPS-only.
//!
//! Speaks just enough OpenAI-compatible `/chat/completions` — and the same
//! scripts over the Responses API (`POST …/responses`, where a model such as
//! `gpt-6.1-sol` is asked) — over that listener
//! to drive a *real* agentic loop without a live model: it reads the request and
//! returns a scripted assistant turn — a final answer or a tool call — switching
//! to a final answer once a tool result appears in the transcript, so the ReAct
//! cycle closes instead of spinning. Scripts: `final` (answer at once), `read`
//! (call `resource.read` then answer), `schedule` (call the `schedule` self-tool
//! then answer), `subscribe` (call the `subscribe` self-tool then answer),
//! `spawn-churn` (call `subagent.spawn` on *every* turn, never converging, so a
//! run issues a rapid burst of spawns and trips the spawn-rate limiter);
//! `slow`/`hang` hold the response to exercise the stuck/deadline detectors.
//! Small enough to ship, and it makes the loop and the self-* tools observable
//! end to end.
//!
//! **Programmable scripts:** `file:<path>` loads a JSON playbook, so a test can
//! script any conversation without adding a new built-in:
//!
//! ```json
//! { "turns": [ {"tool_calls": [{"name": "memory.set", "arguments": {"key": "k", "value": 1}}]},
//!              {"content": "done", "usage": {"prompt_tokens": 100, "completion_tokens": 20}} ],
//!   "match": [ {"when_contains": "\"preflight\"", "content": "{\"intent\":\"task\"}"} ] }
//! ```
//!
//! A decisions request (`{model, state, questions}`, RFC 0046) is answered from
//! the playbook's `decisions` rules — `[{"when_contains": "…", "answers":
//! {"<id>": {"type": "choice", "choice": "…", "confidence": 0.8}}}]` — or
//! with a sure default per question.
//!
//! `match[]` rules are tried first (the first whose `when_contains` substring
//! appears in the request body answers); otherwise `turns[i]` answers where `i`
//! is the number of `role: tool` messages already in the transcript (clamped to
//! the last turn). A turn carries `content` (final text) or `tool_calls`, an
//! optional `usage`, an optional `reasoning` (a summary the Responses API
//! answer carries as a `reasoning` item, with an encrypted artefact beside
//! it), and an optional `delay_ms`; `"echo_tool_result": true`
//! answers with the content of the last tool result in the transcript. A
//! tool call's `arguments_from_tool_result` maps argument names to JSON
//! pointers into the last tool result, so a call can name what an earlier
//! one returned — a run id, a handle — that no script can know beforehand;
//! a name `a.b` sets `b` inside the argument object `a`.
//!
//! The hidden mode writes one `MOCK_LLM_TRACE {"traceparent": …,
//! "tracestate": …}` line to stderr per request — the W3C headers as they
//! arrived — so an e2e can assert the trace a model call carried. The
//! in-process mock writes nothing: its stderr is agentd's own.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};

/// Start the mock IN-PROCESS and return its loopback address. This backs the
/// `intelligence.endpoints: mock:<script>` convenience, so a config runs fully
/// offline in ONE process: no key, no network, no second terminal. At most one
/// server is started per distinct script string and the address is memoised, so
/// repeated resolves of the same script share a listener instead of leaking a
/// thread per call. Scripts are the same as the hidden mode's
/// (`final` | `read` | `schedule` | `file:<playbook.json>`).
pub fn inprocess(script: &str) -> Result<String, String> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static SERVERS: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    let mut servers = SERVERS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .expect("mock servers");
    if let Some(addr) = servers.get(script) {
        return Ok(addr.clone());
    }
    // Bound here, so the address is known without a file to announce it
    // through: an image built `FROM scratch` has no temporary directory.
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("mock intelligence: bind 127.0.0.1:0: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("mock intelligence: {e}"))?
        .to_string();
    let sc = script.to_string();
    std::thread::Builder::new()
        .name("mock-intel".into())
        .spawn(move || serve(listener, &sc, false))
        .map_err(|e| format!("mock intelligence: spawn: {e}"))?;
    servers.insert(script.to_string(), addr.clone());
    Ok(addr)
}

/// Serve the mock LLM until the process is killed, announcing the bound
/// loopback address through `addr_file`. Returns the exit code.
pub fn run(addr_file: &str, script: &str) -> i32 {
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => {
            eprintln!("mock-llm: bind 127.0.0.1:0: {e}");
            return crate::exit::GENERIC;
        }
    };
    if let Err(e) = crate::announce_addr(addr_file, &listener) {
        eprintln!("mock-llm: write {addr_file}: {e}");
        return crate::exit::GENERIC;
    }
    serve(listener, script, true);
    0
}

/// Answer every connection on `listener`. One request per connection, since
/// the intel client sends `Connection: close`. Each is handled on its OWN
/// thread so that a `slow`/`hang` script sleeps only its own request: a
/// sequential accept loop would serialize every caller behind the slowest
/// in-flight one, coupling concurrent tests' timing and queueing two runs that
/// share one mock behind a 12s hang.
/// `announce`: write each request's trace headers to stderr (the hidden mode).
fn serve(listener: TcpListener, script: &str, announce: bool) {
    for stream in listener.incoming().flatten() {
        let script = script.to_string();
        std::thread::spawn(move || handle(stream, &script, announce));
    }
}

fn handle(mut stream: TcpStream, script: &str, announce: bool) {
    let Some((path, body, trace)) = read_request(&mut stream) else {
        return;
    };
    if announce {
        eprintln!("MOCK_LLM_TRACE {}", serde_json::Value::Object(trace));
    }
    let payload = respond(script, &path, &body);
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

/// The answer to one request on `path`. A decisions request is answered in
/// its own shape wherever it arrives. A Responses API request (`…/responses`)
/// is read as the Chat Completions request it stands for ([`chat_view`]),
/// answered by the one script engine ([`answer`]), and the answer written in
/// the Responses shape ([`responses_answer`]): a script behaves the same on
/// both wire shapes, so a rehearsal under a real model's name takes the path
/// the live run takes. Every other path is Chat Completions.
fn respond(script: &str, path: &str, body: &str) -> String {
    // A decisions request (RFC 0046 §5.5) — `{model, state, questions}` —
    // is answered as a decision model would answer it.
    if let Ok(req) = serde_json::from_str::<serde_json::Value>(body)
        && req
            .get("questions")
            .is_some_and(serde_json::Value::is_object)
    {
        let playbook = script.strip_prefix("file:").and_then(|path| {
            std::fs::read_to_string(path)
                .ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        });
        return decision_response(playbook.as_ref(), &req, body);
    }
    let route = path.split('?').next().unwrap_or(path);
    if route.ends_with("/responses") {
        return responses_answer(&answer(script, &chat_view(body)));
    }
    answer(script, body)
}

/// The scripted answer to a Chat Completions request body, as a chat
/// completion: the one script engine both wire shapes are answered by.
fn answer(script: &str, body: &str) -> String {
    if let Some(path) = script.strip_prefix("file:") {
        return match std::fs::read_to_string(path)
            .map_err(|e| e.to_string())
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).map_err(|e| e.to_string()))
        {
            Ok(playbook) => playbook_response(&playbook, body),
            Err(e) => final_answer(&format!("mock-llm: cannot load playbook {path}: {e}")),
        };
    }
    // `echo-system`: answer with the SYSTEM message verbatim. The system prompt
    // is whatever an operator's `context.template` produced, so echoing it makes
    // that observable end to end — a test asserts on what a model actually
    // receives rather than on an internal function's return value.
    if script == "echo-system" {
        let sys = serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .and_then(|v| {
                v["messages"].as_array().and_then(|ms| {
                    ms.iter()
                        .find(|m| m["role"] == "system")
                        .and_then(|m| m["content"].as_str().map(str::to_string))
                })
            })
            .unwrap_or_else(|| "(no system message)".to_string());
        return final_answer(&sys);
    }
    // A `role:tool` message means the model already called a tool, so the next
    // turn is a final answer. The `gate` script needs the COUNT (define → run →
    // final is a three-phase conversation).
    let tool_results =
        body.matches("\"role\":\"tool\"").count() + body.matches("\"role\": \"tool\"").count();
    let saw_tool_result = tool_results > 0;
    // `slow`/`hang`: hold the response so the calling subagent stays alive in the
    // model call — `slow` (5s) lets the chaos suite catch a live subagent before
    // collapsing the tree; `hang` (long) keeps a run alive so a cancel/drain test
    // proves it was the teardown (not natural completion) that ended it.
    let script = match script {
        "slow" => {
            std::thread::sleep(std::time::Duration::from_secs(5));
            "final"
        }
        "hang" => {
            // Long enough to outlive a cancel/drain (kill ladder ~7s) so a test
            // proves the teardown ended it — but bounded so a *leaked* (uncancelled)
            // hang run can't pin the process-wide supervise lock for long.
            std::thread::sleep(std::time::Duration::from_secs(12));
            "final"
        }
        other => other,
    };
    // `gate`: the model AUTHORS a workflow containing a `human` gate, runs it —
    // the run blocks while the gate awaits the A2A reply — and then answers.
    if script == "gate" {
        match tool_results {
            0 => tool_call(
                "workflow.define",
                r#"{"workflow":{"start":"gate","nodes":{
                    "gate":{"kind":"human","payload":{"question":"approve the deploy?"},
                            "timeout_ms":30000,"writes":"verdict",
                            "edges":{"replied":"done","timeout":"esc"}},
                    "done":{"kind":"halt","status":"completed","result_from":"verdict"},
                    "esc":{"kind":"halt","status":"refused"}}}}"#,
            ),
            1 => tool_call("workflow.run", r#"{"workflow_id":"w1"}"#),
            _ => final_answer("gate flow complete"),
        }
    } else {
        response_json(script, saw_tool_result)
    }
}

/// A Responses API request body read as the Chat Completions request it
/// stands for: `instructions` is the system message and the `input` items
/// are the messages — an assistant's `function_call` items its `tool_calls`,
/// a `function_call_output` a `role: tool` message. Every other field is
/// kept as sent, so a playbook's `when_contains` still sees the request's
/// own text. What the script engine reads (the system message, the tool
/// results and their count) is then the same on either wire shape.
fn chat_view(body: &str) -> String {
    use serde_json::{Value, json};
    let Ok(Value::Object(mut req)) = serde_json::from_str::<Value>(body) else {
        return body.to_string();
    };
    // A content: a string as is, a list of parts as the text of its parts.
    let text = |c: &Value| -> Value {
        match c {
            Value::Array(parts) => Value::String(
                parts
                    .iter()
                    .filter_map(|p| p.get("text").and_then(Value::as_str))
                    .collect::<String>(),
            ),
            other => other.clone(),
        }
    };
    let mut messages: Vec<Value> = Vec::new();
    if let Some(i) = req.remove("instructions").filter(|i| !i.is_null()) {
        messages.push(json!({"role": "system", "content": i}));
    }
    let items = match req.remove("input") {
        Some(Value::Array(items)) => items,
        Some(Value::String(s)) => vec![json!({"role": "user", "content": s})],
        _ => Vec::new(),
    };
    for item in &items {
        match item.get("type").and_then(Value::as_str) {
            Some("function_call") => {
                let call = json!({"id": item["call_id"], "type": "function",
                    "function": {"name": item["name"], "arguments": item["arguments"]}});
                // The calls of one answer ride on one assistant message.
                match messages.last_mut() {
                    Some(m) if m["role"] == "assistant" => {
                        if let Some(calls) = m["tool_calls"].as_array_mut() {
                            calls.push(call);
                        } else {
                            m["tool_calls"] = json!([call]);
                        }
                    }
                    _ => messages
                        .push(json!({"role": "assistant", "content": null, "tool_calls": [call]})),
                }
            }
            Some("function_call_output") => messages.push(json!({"role": "tool",
                "tool_call_id": item["call_id"], "content": text(&item["output"])})),
            Some("reasoning") => {}
            _ => {
                if let Some(role) = item.get("role").and_then(Value::as_str) {
                    let role = if role == "developer" { "system" } else { role };
                    messages.push(json!({"role": role, "content": text(&item["content"])}));
                }
            }
        }
    }
    req.insert("messages".into(), Value::Array(messages));
    Value::Object(req).to_string()
}

/// The encrypted reasoning artefact the mock's Responses answers carry beside
/// a turn's `reasoning`: a test holds a client stream to never showing it.
pub const MOCK_ENCRYPTED_REASONING: &str = "mock-encrypted-reasoning-never-shown";

/// A chat completion written as a Responses API answer: the text a
/// `message` item of `output_text`, each tool call a `function_call` item
/// under its `call_id`, and the usage `input_tokens`/`output_tokens` (a
/// playbook's usage may be written in either shape).
fn responses_answer(chat: &str) -> String {
    use serde_json::{Value, json};
    let v: Value = serde_json::from_str(chat).unwrap_or_default();
    let msg = &v["choices"][0]["message"];
    let mut output = Vec::new();
    if let Some(r) = msg["reasoning_summary"].as_str() {
        output.push(json!({"type": "reasoning", "id": "rs_mock",
            "summary": [{"type": "summary_text", "text": r}],
            "encrypted_content": MOCK_ENCRYPTED_REASONING}));
    }
    if let Some(t) = msg["content"].as_str() {
        output.push(
            json!({"type": "message", "id": "msg_mock", "role": "assistant",
            "status": "completed",
            "content": [{"type": "output_text", "text": t, "annotations": []}]}),
        );
    }
    for (i, tc) in msg["tool_calls"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        output.push(
            json!({"type": "function_call", "id": format!("fc_{}", i + 1),
            "call_id": tc["id"], "name": tc["function"]["name"],
            "arguments": tc["function"]["arguments"], "status": "completed"}),
        );
    }
    let u = &v["usage"];
    let count = |a: &str, b: &str| u[a].as_u64().or_else(|| u[b].as_u64()).unwrap_or(0);
    let (input, out) = (
        count("input_tokens", "prompt_tokens"),
        count("output_tokens", "completion_tokens"),
    );
    let mut usage =
        json!({"input_tokens": input, "output_tokens": out, "total_tokens": input + out});
    // The parts of the totals, in either shape, where the playbook names them.
    let part = |native: &str, chat: &str| u.pointer(native).or_else(|| u.pointer(chat)).cloned();
    if let Some(n) = part(
        "/input_tokens_details/cached_tokens",
        "/prompt_tokens_details/cached_tokens",
    ) {
        usage["input_tokens_details"] = json!({"cached_tokens": n});
    }
    if let Some(n) = part(
        "/output_tokens_details/reasoning_tokens",
        "/completion_tokens_details/reasoning_tokens",
    ) {
        usage["output_tokens_details"] = json!({"reasoning_tokens": n});
    }
    json!({"id": "resp_mock", "object": "response", "status": "completed", "output": output,
        "usage": usage})
    .to_string()
}

/// Read an HTTP/1.1 request: the request line, headers up to the blank line,
/// then `Content-Length` body bytes. Returns the request path, the body (the
/// model request's JSON) and its W3C trace headers (`traceparent`,
/// `tracestate`), by lowercase name.
fn read_request(
    stream: &mut TcpStream,
) -> Option<(String, String, serde_json::Map<String, serde_json::Value>)> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();
    let mut content_length = 0usize;
    let mut trace = serde_json::Map::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            return None; // EOF mid-headers
        }
        let t = line.trim_end();
        if t.is_empty() {
            break; // end of headers
        }
        if let Some(v) = t
            .strip_prefix("Content-Length:")
            .or_else(|| t.strip_prefix("content-length:"))
        {
            content_length = v.trim().parse().unwrap_or(0);
        }
        if let Some((k, v)) = t.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            if k == "traceparent" || k == "tracestate" {
                trace.insert(k, serde_json::Value::String(v.trim().to_string()));
            }
        }
    }
    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body).ok()?;
    Some((path, String::from_utf8_lossy(&body).into_owned(), trace))
}

/// The scripted assistant turn as an OpenAI chat-completion body.
fn response_json(script: &str, saw_tool_result: bool) -> String {
    match (script, saw_tool_result) {
        ("read", false) => tool_call("resource.read", r#"{"uri":"file:///in.json"}"#),
        ("read", true) => final_answer("read complete"),
        // Call an MCP *server* tool by its unprefixed catalogue name. The bench
        // harness points agentd at a stub MCP server serving `bench_echo`, so
        // the eval rig exercises a real tools/call round-trip end to end while
        // staying offline. Turn 2 answers once the tool result is seen.
        ("mcp-call", false) => tool_call("bench_echo", r#"{"query":"ping"}"#),
        ("mcp-call", true) => final_answer("bench tool called"),
        // Call a sandboxed `bash` tool served by the bench shell-bridge — the
        // SWE-bench / Terminal-Bench environment shape — then answer.
        ("shell-call", false) => tool_call("bash", r#"{"command":"echo pong > out.txt"}"#),
        ("shell-call", true) => final_answer("ran the command"),
        ("schedule", false) => tool_call(
            "schedule",
            r#"{"after_seconds":1,"instruction":"follow up"}"#,
        ),
        ("schedule", true) => final_answer("scheduled a follow-up"),
        ("subscribe", false) => tool_call("subscribe", r#"{"uri":"file:///watch.json"}"#),
        ("subscribe", true) => final_answer("now watching the resource"),
        // Delegate an objective to a declared remote A2A peer named "peer" and
        // then answer once the distillate comes back as a tool result. Drives
        // the agentd-as-A2A-client path end to end.
        ("a2a-delegate", false) => tool_call(
            "a2a.delegate",
            r#"{"peer":"peer","objective":"summarize the mesh","output_contract":"one line"}"#,
        ),
        ("a2a-delegate", true) => final_answer("delegated over a2a"),
        // Unlike read/schedule, which answer once a tool result is seen,
        // spawn-churn ignores `saw_tool_result` and emits another
        // `subagent.spawn` on every turn, so an in-loop run fires many rapid
        // detached spawns and exercises the spawn-rate limiter end to end.
        // `detach` keeps each accepted spawn fire-and-forget, which is what
        // keeps the burst fast enough to reach the limiter.
        ("spawn-churn", _) => tool_call(
            "subagent.spawn",
            r#"{"instruction":"do a trivial subtask","detach":true}"#,
        ),
        // Starts one workflow per turn, then answers. Paired with a workflow
        // whose only step messages the agent back, this is the
        // message → turn → run → message cycle in its shortest form — the one
        // the hop cap has to stop. Exactly one run per turn keeps the chain
        // LINEAR: a script that called on every turn would fan out instead,
        // and would be testing the step limiter rather than the hop cap.
        // Call a workflow REGISTERED AS A TOOL by its tool name, proving the
        // registration is callable and not merely advertised.
        ("wf-tool", false) => tool_call("billing.refund", r#"{"order_id":"A1"}"#),
        ("wf-tool", true) => final_answer("refund started"),
        ("wf-once", false) => tool_call("workflow.run", r#"{"name":"loop"}"#),
        ("wf-once", true) => final_answer("started the workflow"),
        // A structured JSON answer for the workflow `infer` node tests: the
        // executor parses and schema-checks this object.
        ("json", _) => final_answer(r#"{"verdict":"approve","score":9}"#),
        _ => final_answer("mock-llm done"),
    }
}

/// Answer a decisions request: a playbook's `decisions` rule — the first whose
/// `when_contains` substring is in the request body, else the first with
/// none — supplies `answers` (and `usage`) in the native shape; anything the
/// rule leaves unanswered, or a request with no playbook, gets a sure
/// default: a choice's first option, a noul of 0.9, a score's top level.
fn decision_response(
    playbook: Option<&serde_json::Value>,
    req: &serde_json::Value,
    body: &str,
) -> String {
    use serde_json::{Value, json};
    let rule = playbook
        .and_then(|p| p.get("decisions"))
        .and_then(Value::as_array)
        .and_then(|rules| {
            rules
                .iter()
                .find(|r| {
                    r.get("when_contains")
                        .and_then(Value::as_str)
                        .is_some_and(|n| body.contains(n))
                })
                .or_else(|| rules.iter().find(|r| r.get("when_contains").is_none()))
        });
    let mut answers = serde_json::Map::new();
    for (id, q) in req["questions"].as_object().into_iter().flatten() {
        if let Some(a) = rule.and_then(|r| r["answers"].get(id)) {
            answers.insert(id.clone(), a.clone());
            continue;
        }
        let a = match q["type"].as_str() {
            Some("choice") => {
                let first = q["criteria"]
                    .as_object()
                    .and_then(|c| c.keys().next().cloned())
                    .unwrap_or_default();
                json!({"type": "choice", "choice": first, "confidence": 0.9})
            }
            Some("score") => {
                let top = q["criteria"]
                    .as_array()
                    .map_or(0, |l| l.len().saturating_sub(1));
                json!({"type": "score", "score": top, "confidence": 0.9})
            }
            _ => json!({"type": "noul", "noul": 0.9}),
        };
        answers.insert(id.clone(), a);
    }
    let usage = rule
        .and_then(|r| r.get("usage").cloned())
        .unwrap_or(json!({"input_tokens": 40, "output_tokens": 8}));
    json!({"answers": answers, "usage": usage}).to_string()
}

/// Answer from a `file:` playbook (see the module doc): a `match` rule by
/// request-body substring first, else the turn indexed by the number of tool
/// results already in the transcript.
fn playbook_response(playbook: &serde_json::Value, body: &str) -> String {
    let tool_results =
        body.matches("\"role\":\"tool\"").count() + body.matches("\"role\": \"tool\"").count();
    let turn = playbook
        .get("match")
        .and_then(serde_json::Value::as_array)
        .and_then(|rules| {
            rules.iter().find(|r| {
                r.get("when_contains")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|needle| body.contains(needle))
            })
        })
        .or_else(|| {
            let turns = playbook.get("turns")?.as_array()?;
            turns.get(tool_results.min(turns.len().saturating_sub(1)))
        });
    let Some(turn) = turn else {
        return final_answer("mock-llm: empty playbook");
    };
    if let Some(ms) = turn.get("delay_ms").and_then(serde_json::Value::as_u64) {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
    let usage = turn.get("usage").cloned();
    let mut resp: serde_json::Value = if let Some(calls) =
        turn.get("tool_calls").and_then(serde_json::Value::as_array)
    {
        let tool_calls: Vec<serde_json::Value> = calls
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let mut args = c.get("arguments").cloned().unwrap_or(serde_json::json!({}));
                if let Some(from) = c
                    .get("arguments_from_tool_result")
                    .and_then(serde_json::Value::as_object)
                {
                    let last: serde_json::Value =
                        serde_json::from_str(&last_tool_result(body)).unwrap_or_default();
                    for (name, pointer) in from {
                        let Some(p) = pointer.as_str() else {
                            continue;
                        };
                        // `a.b` names `b` inside the object `a`, made when
                        // the call's own arguments have none.
                        let path: Vec<&str> = name.split('.').collect();
                        set_path(
                            &mut args,
                            &path,
                            last.pointer(p).cloned().unwrap_or(serde_json::Value::Null),
                        );
                    }
                }
                let args = match args {
                    serde_json::Value::String(s) => s,
                    other => other.to_string(),
                };
                serde_json::json!({"id": format!("call_{}", i + 1), "type": "function",
                    "function": {"name": c.get("name").and_then(serde_json::Value::as_str).unwrap_or(""), "arguments": args}})
            })
            .collect();
        serde_json::json!({
            "choices": [{"message": {"role": "assistant", "content": serde_json::Value::Null, "tool_calls": tool_calls},
                         "finish_reason": "tool_calls"}],
            "usage": {"prompt_tokens": 11, "completion_tokens": 7}
        })
    } else {
        let content = match turn.get("content") {
            _ if turn.get("echo_tool_result") == Some(&serde_json::Value::Bool(true)) => {
                last_tool_result(body)
            }
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(other) => other.to_string(),
            None => "mock-llm done".to_string(),
        };
        serde_json::json!({
            "choices": [{"message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 11, "completion_tokens": 5}
        })
    };
    if let Some(u) = usage {
        resp["usage"] = u;
    }
    // A turn's `reasoning`: the summary a reasoning model returns beside its
    // answer, told on the Responses API only (Chat Completions has no place
    // for it) — with an encrypted artefact beside it, as a real one carries.
    if let Some(r) = turn.get("reasoning").and_then(serde_json::Value::as_str) {
        resp["choices"][0]["message"]["reasoning_summary"] = serde_json::json!(r);
    }
    resp.to_string()
}

/// Set `value` at the object path `path` in `v`, making the objects on the
/// way; nothing when something on the way is no object.
fn set_path(v: &mut serde_json::Value, path: &[&str], value: serde_json::Value) {
    let Some(o) = v.as_object_mut() else {
        return;
    };
    match path {
        [] => {}
        [leaf] => {
            o.insert((*leaf).to_string(), value);
        }
        [head, rest @ ..] => set_path(
            o.entry((*head).to_string())
                .or_insert_with(|| serde_json::json!({})),
            rest,
            value,
        ),
    }
}

/// The content of the last `role: tool` message in a request body — what an
/// `echo_tool_result` turn answers with, so a test can read back what a tool
/// handed a model that is not its own (a subagent's, say) through the answer
/// that model gives.
fn last_tool_result(body: &str) -> String {
    let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    parsed["messages"]
        .as_array()
        .and_then(|m| m.iter().rev().find(|m| m["role"] == "tool"))
        .map(|m| match &m["content"] {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .unwrap_or_else(|| "mock-llm: no tool result to echo".to_string())
}

fn final_answer(text: &str) -> String {
    serde_json::json!({
        "choices": [{"message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 11, "completion_tokens": 5}
    })
    .to_string()
}

fn tool_call(name: &str, args: &str) -> String {
    serde_json::json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "content": serde_json::Value::Null,
                "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": name, "arguments": args}}]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": {"prompt_tokens": 11, "completion_tokens": 7}
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intel::openai;

    #[test]
    fn final_script_parses_to_a_completed_answer() {
        let resp = openai::parse_response(response_json("final", false).as_bytes()).unwrap();
        assert_eq!(resp.text.as_deref(), Some("mock-llm done"));
        assert!(resp.tool_calls.is_empty());
    }

    #[test]
    fn read_script_calls_then_answers() {
        // turn 1: a resource.read tool call
        let turn1 = openai::parse_response(response_json("read", false).as_bytes()).unwrap();
        assert!(turn1.wants_tools());
        assert_eq!(turn1.tool_calls[0].name, "resource.read");
        assert_eq!(turn1.tool_calls[0].arguments["uri"], "file:///in.json");
        // turn 2 (a tool result was seen): the final answer
        let turn2 = openai::parse_response(response_json("read", true).as_bytes()).unwrap();
        assert!(!turn2.wants_tools());
        assert_eq!(turn2.text.as_deref(), Some("read complete"));
    }

    #[test]
    fn schedule_script_calls_the_schedule_tool() {
        let turn1 = openai::parse_response(response_json("schedule", false).as_bytes()).unwrap();
        assert_eq!(turn1.tool_calls[0].name, "schedule");
        assert_eq!(turn1.tool_calls[0].arguments["after_seconds"], 1);
    }

    #[test]
    fn spawn_churn_never_converges() {
        // Every turn — whether or not a tool result was seen — is another
        // subagent.spawn with a valid (non-empty) instruction, so the run keeps
        // hammering the chokepoint instead of answering.
        for saw_tool in [false, true] {
            let turn =
                openai::parse_response(response_json("spawn-churn", saw_tool).as_bytes()).unwrap();
            assert!(turn.wants_tools(), "spawn-churn must keep calling tools");
            assert_eq!(turn.tool_calls[0].name, "subagent.spawn");
            assert_eq!(
                turn.tool_calls[0].arguments["instruction"],
                "do a trivial subtask"
            );
        }
    }

    #[test]
    fn a_playbook_answers_by_match_rule_then_by_turn_index() {
        let pb: serde_json::Value = serde_json::json!({
            "turns": [
                {"tool_calls": [{"name": "memory.set", "arguments": {"key": "k", "value": 1}}]},
                {"content": "all done", "usage": {"prompt_tokens": 500, "completion_tokens": 50}}
            ],
            "match": [{"when_contains": "PREFLIGHT", "content": {"intent": "status"}}]
        });
        // Turn 0: the scripted tool call (arguments serialized as a JSON string).
        let t0 = openai::parse_response(
            playbook_response(&pb, r#"{"messages":[{"role":"user","content":"hi"}]}"#).as_bytes(),
        )
        .unwrap();
        assert!(t0.wants_tools());
        assert_eq!(t0.tool_calls[0].name, "memory.set");
        assert_eq!(t0.tool_calls[0].arguments["value"], 1);
        // Turn 1 (one tool result seen): the final answer with the scripted usage.
        let t1 = openai::parse_response(
            playbook_response(&pb, r#"{"messages":[{"role":"tool","content":"ok"}]}"#).as_bytes(),
        )
        .unwrap();
        assert!(!t1.wants_tools());
        assert_eq!(t1.text.as_deref(), Some("all done"));
        assert_eq!(t1.usage.input_tokens, 500);
        assert_eq!(t1.usage.output_tokens, 50);
        // Beyond the last turn: clamps to the last.
        let t9 = openai::parse_response(
            playbook_response(&pb, r#"[{"role":"tool"},{"role":"tool"},{"role":"tool"}]"#)
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(t9.text.as_deref(), Some("all done"));
        // A match rule wins over the turn index; object content is serialized.
        let m = openai::parse_response(
            playbook_response(
                &pb,
                r#"{"messages":[{"role":"system","content":"PREFLIGHT"}]}"#,
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(m.text.as_deref(), Some(r#"{"intent":"status"}"#));
    }

    #[test]
    fn a_call_names_what_the_last_tool_result_returned() {
        let pb = serde_json::json!({"turns": [{"tool_calls": [{"name": "workflow.wait",
            "arguments": {"timeout": "1s"}, "arguments_from_tool_result": {"run": "/run"}}]}]});
        let body = r#"{"messages":[{"role":"tool","content":"{\"run\":\"w-01\",\"status\":\"running\"}"}]}"#;
        let resp: serde_json::Value = serde_json::from_str(&playbook_response(&pb, body)).unwrap();
        let args: serde_json::Value = serde_json::from_str(
            resp["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(args, serde_json::json!({"run": "w-01", "timeout": "1s"}));
    }

    #[test]
    fn an_echo_turn_answers_with_the_last_tool_result() {
        let pb = serde_json::json!({"turns": [{"echo_tool_result": true}]});
        let body = r#"{"messages":[{"role":"tool","content":"first"},{"role":"assistant","content":null},{"role":"tool","content":"second"}]}"#;
        let t = openai::parse_response(playbook_response(&pb, body).as_bytes()).unwrap();
        assert_eq!(t.text.as_deref(), Some("second"));
    }

    #[test]
    fn subscribe_script_calls_the_subscribe_tool() {
        let turn1 = openai::parse_response(response_json("subscribe", false).as_bytes()).unwrap();
        assert_eq!(turn1.tool_calls[0].name, "subscribe");
        assert_eq!(turn1.tool_calls[0].arguments["uri"], "file:///watch.json");
        let turn2 = openai::parse_response(response_json("subscribe", true).as_bytes()).unwrap();
        assert!(!turn2.wants_tools());
    }

    /// A neutral request for a model the Responses API is for, as agentd
    /// sends it there.
    fn responses_body(messages: Vec<crate::wire::intel::Message>) -> String {
        let req = crate::wire::intel::Request {
            model: "gpt-6.1-sol".into(),
            messages,
            max_tokens: 64,
            ..Default::default()
        };
        String::from_utf8(crate::intel::responses::build_request(&req, None).0).unwrap()
    }

    #[test]
    fn the_scripts_answer_in_the_responses_shape_on_its_path() {
        use crate::intel::responses;
        use crate::wire::intel::Message;
        let body = responses_body(vec![Message::system("SYS-MARK"), Message::user("hi")]);
        let r =
            responses::parse_response(respond("final", "/v1/responses", &body).as_bytes()).unwrap();
        assert_eq!(r.text.as_deref(), Some("mock-llm done"));
        assert!(r.tool_calls.is_empty());
        assert_eq!((r.usage.input_tokens, r.usage.output_tokens), (11, 5));
        // echo-system reads the Responses `instructions` as the system message.
        let r =
            responses::parse_response(respond("echo-system", "/v1/responses", &body).as_bytes())
                .unwrap();
        assert_eq!(r.text.as_deref(), Some("SYS-MARK"));
        // The chat path still answers in the chat shape.
        assert!(
            responses::parse_response(respond("final", "/v1/chat/completions", &body).as_bytes())
                .is_err()
        );
    }

    /// A turn's `reasoning` is a Responses `reasoning` item: its summary
    /// readable, an encrypted artefact beside it; the chat shape has none.
    #[test]
    fn a_playbook_turns_reasoning_is_a_responses_reasoning_item() {
        use crate::intel::responses;
        use crate::wire::intel::Message;
        let play =
            std::env::temp_dir().join(format!("agentd-mock-reasoning-{}.json", std::process::id()));
        std::fs::write(
            &play,
            serde_json::json!({"turns": [{"content": "42", "reasoning": "sum the two",
                "usage": {"prompt_tokens": 10, "completion_tokens": 5,
                          "prompt_tokens_details": {"cached_tokens": 2},
                          "completion_tokens_details": {"reasoning_tokens": 3}}}]})
            .to_string(),
        )
        .unwrap();
        let script = format!("file:{}", play.display());
        let body = responses_body(vec![Message::user("go")]);
        let r =
            responses::parse_response(respond(&script, "/v1/responses", &body).as_bytes()).unwrap();
        assert_eq!(r.text.as_deref(), Some("42"));
        let parts = r.reasoning.expect("the reasoning item is kept");
        assert_eq!(parts.display(), ["sum the two"]);
        assert_eq!(r.usage.reasoning_tokens, Some(3));
        assert_eq!(r.usage.cached_input_tokens, Some(2));
        assert!(
            parts.content[0]["encrypted_content"] == MOCK_ENCRYPTED_REASONING,
            "{:?}",
            parts.content
        );
        let _ = std::fs::remove_file(&play);
    }

    #[test]
    fn a_playbook_reads_responses_tool_outputs_as_tool_results() {
        use crate::intel::responses;
        use crate::wire::intel::{Message, ToolCall};
        let play =
            std::env::temp_dir().join(format!("agentd-mock-responses-{}.json", std::process::id()));
        std::fs::write(
            &play,
            serde_json::json!({"turns": [
                {"tool_calls": [{"name": "erp.read", "arguments": {"id": 7}}],
                 "usage": {"prompt_tokens": 300, "completion_tokens": 30}},
                {"echo_tool_result": true}
            ]})
            .to_string(),
        )
        .unwrap();
        let script = format!("file:{}", play.display());
        let ask = |body: &str| {
            responses::parse_response(respond(&script, "/v1/responses", body).as_bytes()).unwrap()
        };
        let t0 = ask(&responses_body(vec![Message::user("go")]));
        assert_eq!(t0.tool_calls[0].name, "erp.read");
        assert_eq!(t0.tool_calls[0].id, "call_1");
        assert_eq!(t0.tool_calls[0].arguments["id"], 7);
        assert_eq!((t0.usage.input_tokens, t0.usage.output_tokens), (300, 30));
        let call = ToolCall {
            id: t0.tool_calls[0].id.clone(),
            name: "erp.read".into(),
            arguments: serde_json::json!({"id": 7}),
        };
        let body = responses_body(vec![
            Message::user("go"),
            Message::assistant(None, vec![call]),
            Message::tool_result("call_1", "LEDGER-42", false),
        ]);
        let view: serde_json::Value = serde_json::from_str(&chat_view(&body)).unwrap();
        assert_eq!(
            view["messages"][1]["tool_calls"][0]["function"]["name"],
            "erp.read"
        );
        assert_eq!(view["messages"][2]["role"], "tool");
        assert_eq!(view["messages"][2]["tool_call_id"], "call_1");
        assert_eq!(ask(&body).text.as_deref(), Some("LEDGER-42"));
        let _ = std::fs::remove_file(&play);
    }

    /// A model the Responses API is for is routed there on the mock's host
    /// too, and a tool turn closes over it: the call, its result, the answer.
    #[test]
    fn a_tool_turn_round_trips_over_the_responses_api() {
        use crate::intel::client::IntelClient;
        use crate::wire::intel::{Message, Request};
        let client = IntelClient::from_parts("mock:read", None).unwrap();
        let mut req = Request {
            model: "gpt-6.1-sol".into(),
            messages: vec![Message::system("be terse"), Message::user("read it")],
            max_tokens: 64,
            ..Default::default()
        };
        let t0 = client.complete(&req).unwrap();
        assert!(t0.wants_tools(), "{t0:?}");
        assert_eq!(t0.tool_calls[0].name, "resource.read");
        assert_eq!(t0.tool_calls[0].arguments["uri"], "file:///in.json");
        let id = t0.tool_calls[0].id.clone();
        req.messages
            .push(Message::assistant(None, t0.tool_calls.clone()));
        req.messages.push(Message::tool_result(id, "{}", false));
        let t1 = client.complete(&req).unwrap();
        assert!(!t1.wants_tools());
        assert_eq!(t1.text.as_deref(), Some("read complete"));
    }
}
