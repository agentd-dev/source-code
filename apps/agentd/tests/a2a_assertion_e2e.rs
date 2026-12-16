// SPDX-License-Identifier: AGPL-3.0-only
//! **Platform callers** (RFC 0058 P1), through the real binary: a platform
//! that signs a short-lived JWT assertion per request (RFC 7523 §3) calls
//! the A2A listener, as a work platform calls a remote agent.
//!
//! The test is the platform. It serves its key set over loopback HTTP on
//! another origin than the listener's, signs each request's assertion with
//! one of two keys (ES256, RS256), names its tenant and no person in nested
//! claims, and puts the protocol version on the URL instead of a header
//! (A2A 1.0 §3.6.1). The listener has no bearer, no client CA and no
//! `a2a.resource`: the assertion issuer is its only client authentication.
//! The model is the built-in mock's `slow` script, a five-second turn, and
//! the principal rule naming the platform caps a blocking send at one
//! second (RFC 0058 §4.2).
#![cfg(all(feature = "a2a", feature = "oauth"))]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use agentd::auth::client_assertion::{ClientKey, RsaClientKey};
use serde_json::{Value, json};

mod common;

const ISSUER: &str = "test/invocation-token";
const APP: &str = "ari:test:ecosystem::app/0058";

struct Daemon {
    child: Child,
    stderr_path: String,
    cfg_path: String,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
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
        let _ = std::fs::remove_file(&self.cfg_path);
    }
}

/// The platform's key set, served on its own loopback origin to every GET.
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

fn boot(jwks_uri: &str) -> (Daemon, String) {
    for _ in 0..5 {
        let cfg_path = common::unique_path("assertion-e2e", "yaml");
        std::fs::write(
            &cfg_path,
            [
                "agent:",
                "  name: assertion-e2e",
                "  instruction: You are a helpful test agent.",
                "  preflight: never",
                "intelligence:",
                "  endpoints: \"mock:slow\"",
                "  model: mock",
                "store:",
                "  kind: memory",
                "a2a:",
                &*format!("  listen: http://127.0.0.1:{}", common::free_port()),
                "  inbound_tokens:",
                "    - name: platform",
                "      profile: assertion",
                &*format!("      issuer: {ISSUER}"),
                &*format!("      jwks_uri: \"{jwks_uri}\""),
                &*format!("      audiences: [\"{APP}\"]"),
                "      tenant_claim: /app/installationId",
                "      subject_claim: /principal",
                "      require_user_token: false",
                "      max_token_age: 5m",
                "  principals:",
                &*format!("    - match: {{token_iss: {ISSUER}}}"),
                "      role: agent",
                "      blocking_wait: 1s",
                "lifecycle:",
                "  run_until: drained",
                "observability:",
                "  log_level: info",
                "",
            ]
            .join("\n"),
        )
        .unwrap();
        let stderr_path = common::unique_path("assertion-e2e", "log");
        let errf = std::fs::File::create(&stderr_path).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_agentd"))
            .args(["--config", &cfg_path])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(errf))
            .spawn()
            .expect("spawn agentd");
        let daemon = Daemon {
            child,
            stderr_path,
            cfg_path,
        };
        if let Some(addr) = common::try_a2a_bound(&daemon.stderr_path, Duration::from_secs(15)) {
            return (daemon, addr);
        }
    }
    panic!("the daemon never bound an A2A listener (5 attempts)");
}

/// One assertion for `tenant`: no client, no scope, no person, a minute's
/// life, a fresh `jti`.
fn claims(tenant: &str) -> Value {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    json!({"iss": ISSUER, "aud": APP, "iat": now, "exp": now + 60,
           "jti": format!("{tenant}-{}", common::unique_path("j", "")),
           "app": {"installationId": tenant, "apiBaseUrl": "https://api.example/ex/1"},
           "context": {"cloudId": "c-1"}})
}

/// POST `body` to `path` with exactly `headers` (no version header unless
/// named), reading until the listener closes.
fn post(addr: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(60))).ok();
    let mut head = format!(
        "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(body.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

/// A JSON-RPC call under `token`, its version on the URL alone.
fn call(addr: &str, token: &str, method: &str, params: Value) -> (u16, Value) {
    let auth = format!("Bearer {token}");
    let (status, body) = post(
        addr,
        "/?A2A-Version=1.0",
        &[("Authorization", &auth)],
        &common::rpc_body(1, method, params),
    );
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

#[test]
fn a_platform_calls_with_signed_assertions() {
    let es = ClientKey::from_pkcs8(&ClientKey::generate_pkcs8().unwrap())
        .unwrap()
        .with_kid("es-1");
    let rs = RsaClientKey::from_pem(include_str!(
        "../../../libs/core/tests/fixtures/rsa2048-test-key.pem"
    ))
    .unwrap()
    .with_kid("rs-1");
    let mut rjwk = rs.public_jwk();
    rjwk["kid"] = json!("rs-1");
    let jwks_uri = serve_jwks(json!({"keys": [es.public_jwk(), rjwk]}));
    let (daemon, addr) = boot(&jwks_uri);

    // The card declares the issuer once its pinned keys are loaded: an HTTP
    // bearer scheme whose format is JWT, under its name.
    let deadline = Instant::now() + Duration::from_secs(15);
    let card = loop {
        let card = common::get_card(&addr);
        if card["securitySchemes"]["platform"].is_object() || Instant::now() > deadline {
            break card;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let scheme = &card["securitySchemes"]["platform"];
    assert!(
        scheme.to_string().contains("\"bearerFormat\":\"JWT\""),
        "the platform's scheme on the card: {card}"
    );

    // SendMessage, the version on the URL and no header, blocking: the
    // rule's one-second wait answers with the task while the five-second
    // turn is still working.
    let started = Instant::now();
    let sent = es
        .sign_jwt(json!({"typ": "JWT"}), &claims("inst-1"))
        .unwrap();
    let (status, v) = call(
        &addr,
        &sent,
        "SendMessage",
        json!({"message": {"messageId": "m-1", "role": "ROLE_USER",
                           "parts": [{"text": "Work the issue."}]}}),
    );
    let waited = started.elapsed();
    assert_eq!(status, 200, "{v}");
    let task = &v["result"]["task"];
    let id = task["id"]
        .as_str()
        .unwrap_or_else(|| panic!("a task: {v}"))
        .to_string();
    assert_ne!(
        task["status"]["state"], "TASK_STATE_COMPLETED",
        "answered at the rule's wait, before the turn finished: {v}"
    );
    assert!(waited < Duration::from_secs(4), "waited {waited:?}");

    // GetTask with a fresh assertion for the same tenant, by the other key,
    // sees the task, and in time sees it finish.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let fresh = rs.sign_jwt(json!({}), &claims("inst-1")).unwrap();
        let (status, got) = call(&addr, &fresh, "GetTask", json!({"id": id}));
        assert_eq!(status, 200, "{got}");
        assert_eq!(got["result"]["id"], id.as_str(), "the tenant's task: {got}");
        if got["result"]["status"]["state"] == "TASK_STATE_COMPLETED" {
            break;
        }
        assert!(Instant::now() < deadline, "the turn never finished: {got}");
        std::thread::sleep(Duration::from_millis(300));
    }

    // Another tenant's assertion does not see it.
    let other = es.sign_jwt(json!({}), &claims("inst-2")).unwrap();
    let (_, got) = call(&addr, &other, "GetTask", json!({"id": id}));
    assert!(got.get("error").is_some(), "another tenant's: {got}");
    assert!(got.get("result").is_none(), "{got}");

    // A signature no pinned key made is a 401.
    let stranger = ClientKey::from_pkcs8(&ClientKey::generate_pkcs8().unwrap())
        .unwrap()
        .with_kid("es-1");
    let forged = stranger.sign_jwt(json!({}), &claims("inst-1")).unwrap();
    let (status, _) = call(&addr, &forged, "GetTask", json!({"id": id}));
    assert_eq!(status, 401);
    // So is an access token's typ: an assertion is not one.
    let at = es
        .sign_jwt(json!({"typ": "at+jwt"}), &claims("inst-1"))
        .unwrap();
    let (status, _) = call(&addr, &at, "GetTask", json!({"id": id}));
    assert_eq!(status, 401);

    // A header and a request parameter that disagree: VersionNotSupported.
    let fresh = es.sign_jwt(json!({}), &claims("inst-1")).unwrap();
    let auth = format!("Bearer {fresh}");
    let (_, body) = post(
        &addr,
        "/?A2A-Version=0.3",
        &[("Authorization", &auth), ("A2A-Version", "1.0")],
        &common::rpc_body(2, "GetTask", json!({"id": id})),
    );
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(
        v["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("version not supported")),
        "{v}"
    );

    // A stream: the task as the send left it arrives first.
    let fresh = es.sign_jwt(json!({}), &claims("inst-1")).unwrap();
    let auth = format!("Bearer {fresh}");
    let streamed = common::a2a_post_within(
        &addr,
        &common::rpc_body(
            3,
            "SendStreamingMessage",
            json!({"message": {"messageId": "m-2", "role": "ROLE_USER",
                               "parts": [{"text": "And this one."}]}}),
        ),
        &[("Authorization", &auth)],
        Duration::from_secs(20),
    );
    assert_eq!(streamed.status, 200, "{streamed:?}");
    assert!(streamed.body.contains("data:"), "{streamed:?}");

    // The keys came from the pinned set on the platform's own origin, with
    // no metadata asked for.
    let log = std::fs::read_to_string(&daemon.stderr_path).unwrap_or_default();
    assert!(
        log.lines()
            .any(|l| l.contains("a2a.inbound.ready") && l.contains("\"scheme\":\"platform\"")),
        "the issuer was ready: {log}"
    );
}
