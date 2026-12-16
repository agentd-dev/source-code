// SPDX-License-Identifier: AGPL-3.0-only
//! Routed messages (RFC 0058 §6): a core A2A message — no agentd extension —
//! starts a workflow when an `a2a` start node's `match` condition holds.
//!
//! One daemon, driven over its real listener by a client that speaks only
//! core A2A:
//!
//! - a DataPart that matches starts the workflow, and the blocking send
//!   answers with the task completed and the finish output as its artifact;
//! - two workflows that both match: the one the configuration declares first
//!   wins, though its name sorts last; a condition that fails to evaluate is
//!   logged and passed over;
//! - a message that matches nothing is a conversation turn, answered by the
//!   model;
//! - a principal whose grants do not reach the matching workflow is refused
//!   `PERMISSION_DENIED` (-31403), never handed to the model instead;
//! - a command still fires its own `command` start, untouched by `match`.

// `cel` because `match` is a CEL condition, refused at load without it.
#![cfg(all(unix, feature = "a2a", feature = "cel"))]

mod common;

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use common::SendMessage;

const TOKEN_OP: &str = "routed-token-for-the-operator";
const TOKEN_JIRA: &str = "routed-token-for-the-platform";
const TOKEN_NARROW: &str = "routed-token-for-a-narrowed-user";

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
    let pb = common::unique_path("routed-playbook", "json");
    std::fs::write(&pb, playbook.to_string()).unwrap();
    let addr_file = common::unique_path("routed-mock-llm", "addr");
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

/// The configuration under test. The workflows are listed out of name order
/// on purpose: `zeta-first` is declared before `alpha-second`, so a map keyed
/// by name would pick the wrong one. `broken` is declared first of all, and
/// its condition reads a field no message here carries.
fn config(llm: &str, port: u16) -> String {
    format!(
        "\
agent:\n  name: a2a-routed\n  instruction: You are a helpful test agent.\n  preflight: never\n\
intelligence:\n  endpoints: {llm}\n  model: mock\n\
store:\n  kind: memory\n\
a2a:\n  listen: http://127.0.0.1:{port}\n\
\x20 principals:\n\
\x20   - id: op\n\
\x20     match: {{ bearer_ref: \"{{{{secret:ROUTED_TOKEN_OP}}}}\" }}\n\
\x20     role: operator\n\
\x20   - id: jira\n\
\x20     match: {{ bearer_ref: \"{{{{secret:ROUTED_TOKEN_JIRA}}}}\" }}\n\
\x20     role: agent\n\
\x20     labels: {{ platform: jira }}\n\
\x20   - id: narrow\n\
\x20     match: {{ bearer_ref: \"{{{{secret:ROUTED_TOKEN_NARROW}}}}\" }}\n\
\x20     role: user\n\
\x20     grants: [\"workflow.run:other-*\"]\n\
lifecycle:\n  run_until: drained\n\
observability:\n  log_level: info\n\
workflows:\n\
\x20 - name: broken\n\
\x20   steps:\n\
\x20     s: {{kind: a2a, match: 'data.nested.deep == 1'}}\n\
\x20     f: {{kind: finish, depends_on: [s], output: broken}}\n\
\x20 - name: zeta-first\n\
\x20   steps:\n\
\x20     s:\n\
\x20       kind: a2a\n\
\x20       match: 'data.invocationType == \"ISSUE_ASSIGNMENT\"'\n\
\x20       inputs: {{issue: \"{{{{ payload.data.issue }}}}\"}}\n\
\x20     f:\n\
\x20       kind: finish\n\
\x20       depends_on: [s]\n\
\x20       output: {{route: zeta, issue: \"{{{{ inputs.issue }}}}\", caller: \"{{{{ steps.s.output.caller.principal }}}}\", platform: \"{{{{ steps.s.output.caller.labels.platform }}}}\", tenant: \"{{{{ steps.s.output.metadata.tenant }}}}\"}}\n\
\x20 - name: alpha-second\n\
\x20   steps:\n\
\x20     s: {{kind: a2a, match: 'data.invocationType in [\"ISSUE_ASSIGNMENT\", \"COMMENT\"]'}}\n\
\x20     f: {{kind: finish, depends_on: [s], output: {{route: alpha}}}}\n\
\x20 - name: reviewer\n\
\x20   steps:\n\
\x20     s: {{kind: a2a, command: review.start}}\n\
\x20     f: {{kind: finish, depends_on: [s], output: {{route: command}}}}\n"
    )
}

fn spawn(llm: &str) -> (Daemon, String) {
    let cfg = common::unique_path("a2a-routed", "yaml");
    let (d, addr) = common::spawn_bound(|port| {
        std::fs::write(&cfg, config(llm, port)).unwrap();
        let stderr_path = common::unique_path("a2a-routed-daemon", "log");
        let errf = std::fs::File::create(&stderr_path).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_agentd"))
            .args(["--config", &cfg])
            .env("ROUTED_TOKEN_OP", TOKEN_OP)
            .env("ROUTED_TOKEN_JIRA", TOKEN_JIRA)
            .env("ROUTED_TOKEN_NARROW", TOKEN_NARROW)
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

/// The settled task a blocking send answered with.
fn settled(send: &Value) -> &Value {
    assert!(send.get("error").is_none(), "the send was refused: {send}");
    let task = &send["result"]["task"];
    assert_eq!(
        task["status"]["state"], "TASK_STATE_COMPLETED",
        "the task settled: {send}"
    );
    task
}

/// The data of a settled task's artifact.
fn artifact(task: &Value) -> &Value {
    &task["artifacts"][0]["parts"][0]["data"]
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
fn a_core_a2a_message_routes_to_the_first_matching_workflow() {
    let llm = spawn_mock_llm(&json!({"turns": [{"content": "the model answered"}]}));
    let (d, addr) = spawn(&llm.uri);

    // A matching DataPart: both `zeta-first` and `alpha-second` hold, and the
    // one declared first runs. The run IS the task: the blocking send
    // returns it completed, the finish output its artifact — built from the
    // start node's output (`inputs`, `caller`, `metadata`).
    let send = SendMessage::data(json!({"invocationType": "ISSUE_ASSIGNMENT", "issue": "P-7"}))
        .metadata(json!({"tenant": "acme"}))
        .bearer(TOKEN_JIRA)
        .post(&addr);
    let task = settled(&send);
    assert_eq!(
        artifact(task),
        &json!({"route": "zeta", "issue": "P-7", "caller": "agent:jira", "platform": "jira",
                "tenant": "acme"}),
        "{send}"
    );
    // The condition that could not evaluate was logged and passed over.
    assert!(
        wait_for(&d, "\"event\":\"a2a.match.error\"", 5),
        "{}",
        d.stderr()
    );

    // Only the second matches this one.
    let send = SendMessage::data(json!({"invocationType": "COMMENT"}))
        .bearer(TOKEN_JIRA)
        .post(&addr);
    assert_eq!(
        artifact(settled(&send)),
        &json!({"route": "alpha"}),
        "{send}"
    );

    // Nothing matches plain text: a conversation turn, answered by the model.
    let send = SendMessage::text("hello").bearer(TOKEN_JIRA).post(&addr);
    let task = settled(&send);
    assert_eq!(
        task["artifacts"][0]["parts"][0]["text"], "the model answered",
        "{send}"
    );

    // A command fires its own start, and `match` never sees it.
    let send = SendMessage::command("review.start", json!({}))
        .bearer(TOKEN_OP)
        .post(&addr);
    assert_eq!(
        artifact(settled(&send)),
        &json!({"route": "command"}),
        "{send}"
    );

    // A caller whose grants do not reach the matching workflow is refused,
    // not answered as a turn: no task, no model call.
    // The daemon's own line for each turn it ran (a worker logs its own).
    let turns = |d: &Daemon| {
        d.stderr()
            .lines()
            .filter(|l| l.contains("\"event\":\"turn.done\"") && l.contains("\"node\":"))
            .count()
    };
    let before = turns(&d);
    let refused = SendMessage::data(json!({"invocationType": "ISSUE_ASSIGNMENT"}))
        .bearer(TOKEN_NARROW)
        .post(&addr);
    let (code, message) = common::error_of(&refused);
    assert_eq!(code, -31403, "{refused}");
    assert!(message.contains("zeta-first"), "{refused}");
    assert!(
        wait_for(&d, "\"event\":\"a2a.match.refused\"", 5),
        "{}",
        d.stderr()
    );
    // The same caller's plain conversation is still a turn — the one turn
    // since the refusal.
    let send = SendMessage::text("hello again")
        .bearer(TOKEN_NARROW)
        .post(&addr);
    settled(&send);
    assert_eq!(
        turns(&d),
        before + 1,
        "the refused message became a turn:\n{}",
        d.stderr()
    );

    // Three runs started, each by the node the log names.
    let log = d.stderr();
    for (workflow, matched) in [
        ("zeta-first", true),
        ("alpha-second", true),
        ("reviewer", false),
    ] {
        assert!(
            log.lines()
                .any(|l| l.contains("\"event\":\"start.a2a.fired\"")
                    && l.contains(&format!("\"workflow\":\"{workflow}\""))
                    && l.contains(&format!("\"matched\":{matched}"))),
            "{workflow} fired (matched: {matched}):\n{log}"
        );
    }
    assert!(
        !log.lines()
            .any(|l| l.contains("\"event\":\"start.a2a.fired\"")
                && (l.contains("\"workflow\":\"broken\""))),
        "{log}"
    );
}
