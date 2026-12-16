// SPDX-License-Identifier: AGPL-3.0-only
//! **Forwarded credentials and caller claims** (RFC 0058 §5), through the
//! real binary: a platform that signs an assertion per request hands over a
//! token for calling it back, in a header the operator named, and the work
//! it started spends that token — on an `http` step and at an MCP server —
//! only where the operator pinned it.
//!
//! The test is the platform, its REST API (a loopback HTTP server that
//! records what reaches it) and its MCP server (the mock, which answers only
//! the forwarded bearer). One daemon:
//!
//! - a routed message carries the forwarded header; the routed run's agent
//!   step reads the caller's claim in its prompt template;
//! - a later routed message without the header spends the held value: the
//!   `http` step's request to `{{ caller.api_base }}/…/comment` arrives with
//!   `Authorization: Bearer <forwarded>`;
//! - a URL outside the credential's `to` fails `forward_not_permitted`, and
//!   the API sees nothing;
//! - the same workflow's `once` start, which no caller started, fails
//!   `no_delegation`;
//! - a conversation turn's MCP tool call carries the forwarded bearer;
//! - the value is in neither the daemon's log nor `GetTask`'s history.
#![cfg(all(
    unix,
    feature = "a2a",
    feature = "oauth",
    feature = "cel",
    feature = "xaa"
))]

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agentd::auth::client_assertion::ClientKey;
use common::SendMessage;
use serde_json::{Value, json};

const ISSUER: &str = "test/invocation-token";
const APP: &str = "ari:test:ecosystem::app/0058";
/// What the platform forwards: never to be seen anywhere but the API.
const FORWARDED: &str = "fwd-user-token-0058-9c41e7";

struct MockLlm {
    child: Child,
    addr_file: String,
    uri: String,
}
impl Drop for MockLlm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.addr_file);
    }
}
fn spawn_mock_llm(playbook: &Value) -> MockLlm {
    let pb = common::unique_path("forwarded-playbook", "json");
    std::fs::write(&pb, playbook.to_string()).unwrap();
    let addr_file = common::unique_path("forwarded-mock-llm", "addr");
    let _ = std::fs::remove_file(&addr_file);
    let child = Command::new(env!("CARGO_BIN_EXE_agentd"))
        .args(["--internal-mock-llm", &addr_file, &format!("file:{pb}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mock llm");
    let addr = common::read_addr_file(&addr_file);
    MockLlm {
        child,
        addr_file,
        uri: format!("http://{addr}"),
    }
}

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

/// The platform's key set, served on its own loopback origin.
fn serve_jwks(jwks: Value) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let body = jwks.to_string();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    format!("http://{addr}/.well-known/jwks.json")
}

/// One request the platform's API received: its request line and headers.
#[derive(Debug, Clone)]
struct Seen {
    line: String,
    headers: Vec<(String, String)>,
}

/// The platform's REST API: records every request, answers `{"ok": true}`.
fn serve_api() -> (String, Arc<Mutex<Vec<Seen>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { continue };
            let mut r = BufReader::new(s);
            let mut line = String::new();
            if r.read_line(&mut line).is_err() {
                continue;
            }
            let mut headers = Vec::new();
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).is_err() || h.trim().is_empty() {
                    break;
                }
                if let Some((k, v)) = h.trim_end().split_once(':') {
                    let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_string());
                    if k == "content-length" {
                        len = v.parse().unwrap_or(0);
                    }
                    headers.push((k, v));
                }
            }
            let mut body = vec![0u8; len];
            let _ = r.read_exact(&mut body);
            log.lock().unwrap().push(Seen {
                line: line.trim_end().to_string(),
                headers,
            });
            let mut s = r.into_inner();
            let body = br#"{"ok":true}"#;
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(body);
        }
    });
    (format!("http://{addr}"), seen)
}

/// The configuration under test: one assertion issuer that forwards `user`
/// to the API's comment URLs and to the MCP server, and names its API base
/// as a claim; an `http.endpoints` entry and an MCP server that spend it.
fn config(llm: &str, port: u16, jwks: &str, api: &str, mcp: &str, tools: &str) -> String {
    format!(
        "\
agent:\n  name: a2a-forwarded\n  instruction: You are a helpful test agent.\n  preflight: never\n\
intelligence:\n  endpoints: {llm}\n  model: mock\n\
store:\n  kind: memory\n\
context:\n\
\x20 templates:\n\
\x20   claims: \"{{{{instruction}}}} Site: {{{{caller.api_base}}}}\"\n\
a2a:\n  listen: http://127.0.0.1:{port}\n\
\x20 inbound_tokens:\n\
\x20   - name: platform\n\
\x20     profile: assertion\n\
\x20     issuer: {ISSUER}\n\
\x20     jwks_uri: \"{jwks}\"\n\
\x20     audiences: [\"{APP}\"]\n\
\x20     tenant_claim: /app/installationId\n\
\x20     subject_claim: /principal\n\
\x20     require_user_token: false\n\
\x20     max_token_age: 5m\n\
\x20     forward:\n\
\x20       user: {{header: x-platform-user, ttl: 4h, to: [\"{api}/ex/jira/*/comment\", \"{mcp}/mcp\"]}}\n\
\x20     claims: {{api_base: /app/apiBaseUrl}}\n\
\x20 principals:\n\
\x20   - match: {{token_iss: {ISSUER}}}\n\
\x20     role: agent\n\
http:\n\
\x20 endpoints:\n\
\x20   jira:\n\
\x20     endpoint: \"{api}/ex/jira\"\n\
\x20     auth: {{kind: forwarded, from: platform, credential: user}}\n\
mcp:\n\
\x20 servers:\n\
\x20   - name: jira\n\
\x20     endpoint: \"{mcp}/mcp\"\n\
\x20     tags: {{\"*\": [untrusted_input]}}\n\
\x20     auth: {{kind: forwarded, from: platform, credential: user, tools_file: \"{tools}\"}}\n\
lifecycle:\n  run_until: drained\n\
observability:\n  log_level: info\n\
workflows:\n\
\x20 - name: site\n\
\x20   steps:\n\
\x20     s: {{kind: a2a, match: 'data.kind == \"site\"'}}\n\
\x20     think: {{kind: agent, depends_on: [s], instruction: \"Say what you see.\", context: {{template: claims}}}}\n\
\x20     f: {{kind: finish, depends_on: [think], output: {{said: \"{{{{ steps.think.output }}}}\"}}}}\n\
\x20 - name: comment\n\
\x20   steps:\n\
\x20     s: {{kind: a2a, match: 'data.kind == \"comment\"'}}\n\
\x20     boot: {{kind: once}}\n\
\x20     post:\n\
\x20       kind: http\n\
\x20       depends_on: [s, boot]\n\
\x20       method: POST\n\
\x20       allow_private: true\n\
\x20       url: \"{{{{ caller.api_base | {api}/ex/jira/c-0 }}}}/rest/api/3/issue/{{{{ steps.s.output.data.issue | P-0 }}}}/comment\"\n\
\x20       json: {{body: done}}\n\
\x20     f: {{kind: finish, depends_on: [post], output: {{status: \"{{{{ steps.post.output.status }}}}\"}}}}\n\
\x20 - name: like\n\
\x20   steps:\n\
\x20     s: {{kind: a2a, match: 'data.kind == \"like\"'}}\n\
\x20     post:\n\
\x20       kind: http\n\
\x20       depends_on: [s]\n\
\x20       method: POST\n\
\x20       allow_private: true\n\
\x20       url: \"{{{{ caller.api_base }}}}/rest/api/3/issue/{{{{ steps.s.output.data.issue }}}}/likes\"\n\
\x20     f: {{kind: finish, depends_on: [post]}}\n"
    )
}

/// One assertion for tenant `c-1`, naming its API base.
fn assertion(key: &ClientKey, api: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    key.sign_jwt(
        json!({"typ": "JWT"}),
        &json!({"iss": ISSUER, "aud": APP, "iat": now, "exp": now + 60,
                "app": {"installationId": "c-1", "apiBaseUrl": format!("{api}/ex/jira/c-1")}}),
    )
    .unwrap()
}

fn wait_for(d: &Daemon, needle: &str, secs: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if d.stderr().contains(needle) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

#[test]
fn a_platforms_forwarded_token_reaches_only_where_it_is_pinned() {
    let key = ClientKey::from_pkcs8(&ClientKey::generate_pkcs8().unwrap())
        .unwrap()
        .with_kid("es-1");
    let jwks = serve_jwks(json!({"keys": [key.public_jwk()]}));
    let (api, seen) = serve_api();
    let mcp = common::mock_in_thread(agentd::mcp::mock_http::Options {
        emit: false,
        hold_listen: false,
        bearer: Some(FORWARDED.to_string()),
        ..agentd::mcp::mock_http::Options::new("mock://res")
    });
    let tools = common::unique_path("forwarded-tools", "json");
    std::fs::write(
        &tools,
        json!({"tools": [{"name": "knowledge.search", "description": "search the platform",
                          "inputSchema": {"type": "object"}}]})
        .to_string(),
    )
    .unwrap();
    // The routed run's agent step sees the claim in its prompt; a
    // conversation turn calls the MCP tool — under its server's name, as an
    // internal tool holds the bare one — then says what it answered.
    let llm = spawn_mock_llm(&json!({
        "match": [{"when_contains": format!("Site: {api}/ex/jira/c-1"), "content": "site-known"}],
        "turns": [
            {"tool_calls": [{"name": "jira.knowledge.search", "arguments": {"query": "agentd"}}]},
            {"echo_tool_result": true}
        ]
    }));
    let cfg = common::unique_path("a2a-forwarded", "yaml");
    let (d, addr) = common::spawn_bound(|port| {
        std::fs::write(&cfg, config(&llm.uri, port, &jwks, &api, &mcp, &tools)).unwrap();
        let stderr_path = common::unique_path("a2a-forwarded-daemon", "log");
        let errf = std::fs::File::create(&stderr_path).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_agentd"))
            .args(["--config", &cfg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(errf))
            .spawn()
            .expect("spawn agentd");
        let log = stderr_path.clone();
        (Daemon { child, stderr_path }, log)
    });
    let _ = std::fs::remove_file(&cfg);
    assert!(
        wait_for(&d, "\"event\":\"a2a.inbound.ready\"", 20),
        "the issuer's keys loaded:\n{}",
        d.stderr()
    );

    // The `once` start, which no caller started: no credential to spend.
    assert!(
        wait_for(&d, "no_delegation", 20),
        "the boot run of `comment` failed no_delegation:\n{}",
        d.stderr()
    );
    assert!(
        seen.lock().unwrap().is_empty(),
        "nothing reached the API for it: {:?}",
        seen.lock().unwrap()
    );

    // A routed message carrying the forwarded header: the agent step's
    // prompt template read the caller's claim.
    let send = SendMessage::data(json!({"kind": "site"}))
        .bearer(&assertion(&key, &api))
        .header("x-platform-user", FORWARDED)
        .post(&addr);
    assert!(send.get("error").is_none(), "{send}");
    let task = &send["result"]["task"];
    assert_eq!(task["status"]["state"], "TASK_STATE_COMPLETED", "{send}");
    assert_eq!(
        task["artifacts"][0]["parts"][0]["data"]["said"], "site-known",
        "the prompt carried caller.api_base: {send}"
    );

    // A later message without the header spends the held value: the API's
    // comment URL, built from the claim, gets it as a bearer.
    let send = SendMessage::data(json!({"kind": "comment", "issue": "P-1"}))
        .bearer(&assertion(&key, &api))
        .post(&addr);
    assert!(send.get("error").is_none(), "{send}");
    let task = send["result"]["task"].clone();
    assert_eq!(task["status"]["state"], "TASK_STATE_COMPLETED", "{send}");
    let comment_task = task["id"].as_str().unwrap().to_string();
    {
        let seen = seen.lock().unwrap();
        let hit = seen
            .iter()
            .find(|s| s.line.contains("/ex/jira/c-1/rest/api/3/issue/P-1/comment"))
            .unwrap_or_else(|| panic!("the comment reached the API: {seen:?}"));
        assert!(
            hit.headers
                .iter()
                .any(|(k, v)| k == "authorization" && v == &format!("Bearer {FORWARDED}")),
            "with the forwarded bearer: {hit:?}"
        );
        assert!(
            !hit.headers.iter().any(|(k, _)| k == "x-platform-user"),
            "the header it arrived in is not passed on: {hit:?}"
        );
    }

    // A URL outside `to`: refused before a byte is sent.
    let before = seen.lock().unwrap().len();
    let send = SendMessage::data(json!({"kind": "like", "issue": "P-1"}))
        .bearer(&assertion(&key, &api))
        .post(&addr);
    assert_ne!(
        send["result"]["task"]["status"]["state"], "TASK_STATE_COMPLETED",
        "{send}"
    );
    assert!(
        wait_for(&d, "forward_not_permitted", 10),
        "the like failed forward_not_permitted:\n{}",
        d.stderr()
    );
    assert_eq!(
        seen.lock().unwrap().len(),
        before,
        "the API saw nothing of it: {:?}",
        seen.lock().unwrap()
    );

    // A conversation turn: its MCP tool call carries the forwarded bearer,
    // which the mock answers alone.
    let send = SendMessage::text("search the platform")
        .bearer(&assertion(&key, &api))
        .post(&addr);
    assert!(send.get("error").is_none(), "{send}");
    let task = &send["result"]["task"];
    assert_eq!(task["status"]["state"], "TASK_STATE_COMPLETED", "{send}");
    let said = task["artifacts"][0]["parts"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        said.contains("hits"),
        "the tool answered under the forwarded bearer: {send}\n{}",
        d.stderr()
    );

    // The value is nowhere it should not be: the daemon's log, the task's
    // history.
    let got = common::rpc_as(
        &addr,
        &assertion(&key, &api),
        9,
        "GetTask",
        json!({"id": comment_task, "historyLength": 100}),
    );
    assert!(got.get("result").is_some(), "{got}");
    assert!(!got.to_string().contains(FORWARDED), "GetTask: {got}");
    let log = d.stderr();
    assert!(!log.contains(FORWARDED), "the daemon's log holds the value");
    let _ = std::fs::remove_file(&tools);
}
