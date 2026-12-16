// SPDX-License-Identifier: AGPL-3.0-only
//! **Malformed `SendMessage` params must not be able to kill the daemon.**
//!
//! `params` is remote input, and the listener rewrites it before handing it to
//! the protocol layer (a task id for a send that names none). That rewrite must
//! not index into the value with serde_json's `IndexMut`, which *panics* — not
//! errors — when what is underneath is an array, a string or a number. The
//! release profile is `panic = "abort"`, so such a panic makes a single `curl`
//! with `"params": []` a remote kill switch for the whole daemon.
//!
//! Two things are asserted for each malformed shape: the caller gets a
//! JSON-RPC error, and — the half that matters — the daemon is still running and
//! still answering afterwards. In a debug build `panic = "unwind"` confines the
//! panic to the hyper task, so a test that only read the response would pass
//! against the very failure it exists to catch.
#![cfg(all(unix, feature = "a2a"))]

mod common;

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

fn sigterm(pid: u32) {
    unsafe {
        libc::kill(pid as i32, libc::SIGTERM);
    }
}

/// A JSON-RPC call whose `params` are handed over verbatim — the point of this
/// suite is the shapes a typed client could never produce. The transport
/// failure comes back as `Err`, because "the listener hung up mid-request" is
/// exactly what the panic looked like from outside and must be reported as a
/// failed assertion rather than an unwrap in the harness.
fn post_rpc(addr: &str, id: i64, method: &str, params: Value) -> Result<Value, String> {
    parse(common::try_a2a_post(
        addr,
        &common::rpc_body(id, method, params),
        &[],
    )?)
}

fn parse(reply: common::HttpReply) -> Result<Value, String> {
    serde_json::from_str(&reply.body)
        .map_err(|e| format!("non-JSON response ({e}): {:?}", reply.body))
}

struct Daemon {
    child: Child,
    stderr_path: String,
}
impl Daemon {
    /// Whether the process is still running. `panic = "abort"` in the release
    /// profile turns the listener's panic into a dead process, so this is the
    /// assertion that really matters here.
    fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
    fn stderr(&self) -> String {
        std::fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        // Graceful drain first; SIGKILL only if it lingers.
        sigterm(self.child.id());
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.stderr_path);
    }
}

fn spawn_daemon(config: &str) -> Daemon {
    let stderr_path = common::unique_path("a2a-malformed-daemon", "log");
    let errf = std::fs::File::create(&stderr_path).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_agentd"))
        .args(["--config", config])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(errf))
        .spawn()
        .expect("spawn agentd a2a daemon");
    Daemon { child, stderr_path }
}

/// Spawn a daemon on [`config`] and return it with the A2A authority it
/// confirmed binding and the config path to clean up — see
/// [`common::spawn_bound`]. "The daemon keeps serving" is only evidence about
/// this daemon if the listener answering is its own.
fn spawn_bound(tag: &str) -> (Daemon, String, String) {
    let cfg = common::unique_path(tag, "yaml");
    let (daemon, addr) = common::spawn_bound(|port| {
        std::fs::write(&cfg, config(port)).unwrap();
        let daemon = spawn_daemon(&cfg);
        let log = daemon.stderr_path.clone();
        (daemon, log)
    });
    (daemon, addr, cfg)
}

/// A daemon serving A2A over plaintext loopback (⇒ operator). The intelligence
/// endpoint is deliberately dead: no turn is ever run here, and `preflight:
/// never` means nothing dials it, which keeps the test to one process. The
/// feed is armed because the observation feed is the other surface a
/// caller-supplied cursor is handed to.
fn config(port: u16) -> String {
    format!(
        "\
         agent:\n  name: a2a-malformed\n  instruction: You are a test agent.\n  preflight: never\n\
         intelligence:\n  endpoints: https://127.0.0.1:9\n  model: mock\n\
         store:\n  kind: memory\n\
         a2a:\n  listen: http://127.0.0.1:{port}\n  events:\n    enabled: true\n\
         lifecycle:\n  run_until: drained\n\
         observability:\n  log_level: info\n"
    )
}

/// Open a `SubscribeToEvents` stream from `from_seq` and return the `hello`
/// frame, then hang up — the frame is the whole contract under test.
fn hello_frame(addr: &str, from_seq: u64) -> Value {
    let mut reader = common::subscribe_feed(addr, from_seq, Duration::from_secs(10));
    let mut hello = None;
    common::read_frames(&mut reader, |v| {
        hello = v["result"].get("hello").cloned();
        hello.is_none()
    });
    hello.expect("the feed never sent a hello frame")
}

#[test]
fn malformed_send_params_are_refused_and_the_daemon_keeps_serving() {
    let (mut daemon, addr, cfg_path) = spawn_bound("a2a-malformed");

    // Every shape a `params` field can take that is not "an object with an
    // object `message`". The first three reach the `IndexMut` rewrite, where an
    // unguarded index panics the listener; `null` and the rest are here because
    // the guard has to hold for the whole space, not just for one reproducer.
    let shapes = [
        json!([]),
        json!({"message": "hi"}),
        json!({"message": 3}),
        json!({"message": []}),
        json!("send"),
        json!(7),
        Value::Null,
    ];
    for (i, params) in shapes.iter().enumerate() {
        let id = 100 + i as i64;
        let v = post_rpc(&addr, id, "SendMessage", params.clone())
            .unwrap_or_else(|e| panic!("params {params} killed the request: {e}"));
        // Invalid params, whichever layer saw it first: the listener's
        // envelope check for params that are not an object, the SDK's typed
        // read for an object whose `message` is not one.
        assert_eq!(
            v["error"]["code"], -32602,
            "params {params} must be refused as invalid params: {v}"
        );
        assert_eq!(v["id"], id, "the refusal answers the request: {v}");
        assert!(
            v.get("result").is_none(),
            "params {params} must not produce a result: {v}"
        );
        // Still up after each one, so a failure names the shape that did it.
        assert!(
            daemon.alive(),
            "the daemon died on params {params}\nstderr:\n{}",
            daemon.stderr()
        );
    }

    // An envelope that is not a request at all — no id, a batch — is refused
    // as one, and the daemon stays up for those too.
    for body in [
        r#"{"jsonrpc":"2.0","method":"SendMessage","params":{"message":[]}}"#,
        r#"[{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":[]}]"#,
    ] {
        let v = common::try_a2a_post(&addr, body, &[])
            .and_then(parse)
            .unwrap_or_else(|e| panic!("{body} killed the request: {e}"));
        assert_eq!(v["error"]["code"], -32600, "{body}: {v}");
        assert!(
            daemon.alive(),
            "the daemon died on {body}\nstderr:\n{}",
            daemon.stderr()
        );
    }

    // The half that actually distinguishes a contained error from a dead
    // listener: a well-formed request over a NEW connection is still answered.
    let v = common::SendMessage::text("hello")
        .return_immediately()
        .try_post_raw(&addr)
        .and_then(parse)
        .unwrap_or_else(|e| panic!("the listener stopped answering after malformed input: {e}"));
    assert!(
        v["result"]["task"]["id"].is_string(),
        "a good request after the bad ones: {v}"
    );
    assert!(daemon.alive(), "the daemon survived the whole sequence");

    std::fs::remove_file(&cfg_path).ok();
}

/// RUSTSEC-2026-0650: serde_json's raw-value token (`axum` turns the
/// `raw_value` feature on) let a body nest past the parser's depth limit, a
/// layer of string at a time, and overflow the stack — a crash, not an error,
/// for one request from anyone who can reach the listener.
#[test]
fn a_body_nested_through_the_raw_value_token_does_not_kill_the_daemon() {
    let (mut daemon, addr, cfg_path) = spawn_bound("a2a-raw-value");
    let mut nested = "1".to_string();
    for _ in 0..400 {
        let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{{"message":{nested}}}}}"#
    );
    // Whatever the answer — an error, or the connection closed on a body
    // over a limit — the daemon must still be there to give the next one.
    let _ = common::try_a2a_post(&addr, &body, &[]);
    assert!(
        daemon.alive(),
        "the daemon died on the nested body\nstderr:\n{}",
        daemon.stderr()
    );
    let v = common::SendMessage::text("hello")
        .return_immediately()
        .try_post_raw(&addr)
        .and_then(parse)
        .unwrap_or_else(|e| panic!("the listener stopped answering after the nested body: {e}"));
    assert!(v["result"]["task"]["id"].is_string(), "{v}");
    std::fs::remove_file(&cfg_path).ok();
}

#[test]
fn a_feed_cursor_ahead_of_the_feed_is_told_to_resync() {
    let (mut daemon, addr, cfg_path) = spawn_bound("a2a-malformed-feed");

    // The control: a client starting from the beginning is caught up by replay,
    // not by re-bootstrapping.
    let fresh = hello_frame(&addr, 0);
    assert_eq!(fresh["resync"], false, "a zero cursor is honoured: {fresh}");

    // The failure this guards against: the feed is in memory, so every attached
    // display client reconnecting across a daemon restart presents a cursor from
    // the *previous* process — one far ahead of this feed's seq. Honouring it
    // silently kills the subscription (`since` only yields `seq > cursor`), so
    // the client waits out a whole restart's worth of events showing nothing.
    // `resync` is how it is told to re-bootstrap instead.
    let stale = hello_frame(&addr, 9_000_000);
    assert_eq!(
        stale["resync"], true,
        "a cursor past the end of the feed must resync: {stale}"
    );
    assert!(
        stale["seq"].as_u64().unwrap_or(u64::MAX) < 9_000_000,
        "the feed really is behind that cursor: {stale}"
    );
    assert!(
        daemon.alive(),
        "the daemon is still up: {}",
        daemon.stderr()
    );

    std::fs::remove_file(&cfg_path).ok();
}
