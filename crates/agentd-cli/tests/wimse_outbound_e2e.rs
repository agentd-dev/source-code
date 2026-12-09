// SPDX-License-Identifier: AGPL-3.0-only
//! RFC 0060 §4 — **outbound WIMSE**, end to end: `auth.kind: wimse` on an
//! MCP server, an `http.endpoints` entry and `intelligence` proves agentd's
//! workload identity on every request, and a signed answer is checked.
//!
//! One mock peer serves all three (MCP at `/mcp`, the model at
//! `/v1/chat/completions`, an API under `/api`) and verifies every request
//! with agentd's own verifier — `authenticate_request` for a signature,
//! `wpt::verify` for a WPT — then answers plain, signed, or signed and then
//! altered. The daemon runs a workflow that calls a tool, an `http` step and
//! a subagent (whose model dial is made in a child process, from the spawn
//! payload's spec). The intelligence client is also driven directly, for the
//! answer cases and a key rotation by atomic rename.
//! [feature: wimse]
#![cfg(all(feature = "wimse", unix))]

use agentd::config::WimseSpec;
use agentd::config::settings::wimse::{Proof, TrustDomain, WimseIdentity};
use agentd::wimse::httpsig::{self, Policy, Response, Target};
use agentd::wimse::jose::{Alg, SigningKey, sign_compact};
use agentd::wimse::wit::Anchors;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TD: &str = "td.example";

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn b64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// An Ed25519 key and its PKCS #8 PEM.
fn ed_key() -> (SigningKey, String) {
    let rng = ring::rand::SystemRandom::new();
    let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        b64(doc.as_ref())
    );
    (
        SigningKey::from_pkcs8(doc.as_ref(), Alg::Ed25519).unwrap(),
        pem,
    )
}

/// Trust domain `td.example`'s WIT issuer.
struct Issuer {
    key: SigningKey,
    jwks: Value,
}

impl Issuer {
    fn new() -> Issuer {
        let (key, _) = ed_key();
        let mut jwk = key.public().jwk().clone();
        jwk["kid"] = json!("issuer-1");
        Issuer {
            key,
            jwks: json!({"keys": [jwk]}),
        }
    }

    /// A WIT for `sub` bound to `cnf`, expiring `ttl` seconds from now.
    fn wit(&self, sub: &str, cnf: &SigningKey, ttl: i64) -> String {
        sign_compact(
            &json!({"typ": "wit+jwt", "kid": "issuer-1"}),
            &json!({
                "iss": "https://issuer.td.example",
                "sub": sub,
                "iat": now() - 60,
                "exp": now() + ttl,
                "jti": format!("wit-{sub}-{}", now()),
                "cnf": {"jwk": cnf.public().jwk()},
            }),
            &self.key,
        )
        .unwrap()
    }

    fn anchors(&self) -> Anchors {
        let mut a = Anchors::new();
        a.set(TD, &self.jwks).unwrap();
        a
    }
}

// ---------------------------------------------------------------------
// The verifying peer.

/// How the peer answers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Answer {
    Plain,
    Signed,
    /// Signed, then the body changed.
    Altered,
}

/// What the peer made of one request.
#[derive(Debug, Clone)]
struct Seen {
    path: String,
    /// `signature`, `wpt` or `none`.
    proof: &'static str,
    /// The workload it proved, or why it did not.
    verdict: Result<String, String>,
    asked_signed_answer: bool,
}

struct Peer {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
    answer: Arc<Mutex<Answer>>,
}

struct PeerState {
    port: u16,
    anchors: Anchors,
    wit: String,
    key: SigningKey,
    seen: Arc<Mutex<Vec<Seen>>>,
    answer: Arc<Mutex<Answer>>,
}

impl Peer {
    fn start(issuer: &Issuer, answer: Answer) -> Peer {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (key, _) = ed_key();
        let state = Arc::new(PeerState {
            port,
            anchors: issuer.anchors(),
            wit: issuer.wit("spiffe://td.example/peer", &key, 3600),
            key,
            seen: Arc::default(),
            answer: Arc::new(Mutex::new(answer)),
        });
        let peer = Peer {
            port,
            seen: state.seen.clone(),
            answer: state.answer.clone(),
        };
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                let st = state.clone();
                std::thread::spawn(move || serve(c, &st));
            }
        });
        peer
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn seen_at(&self, prefix: &str) -> Vec<Seen> {
        self.seen()
            .into_iter()
            .filter(|s| s.path.starts_with(prefix))
            .collect()
    }

    fn set(&self, a: Answer) {
        *self.answer.lock().unwrap() = a;
    }
}

struct Req {
    method: String,
    path: String,
    query: Option<String>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn read_req(s: &mut TcpStream) -> Option<Req> {
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let mut r = BufReader::new(s.try_clone().ok()?);
    let mut line = String::new();
    if r.read_line(&mut line).ok()? == 0 {
        return None;
    }
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = Vec::new();
    let mut len = 0usize;
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).ok()? == 0 {
            break;
        }
        let t = h.trim_end();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim().to_string();
            if k == "content-length" {
                len = v.parse().unwrap_or(0);
            }
            headers.push((k, v));
        }
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).ok()?;
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (target, None),
    };
    Some(Req {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

/// Verify the request's proof with agentd's verifier, as a recipient does.
fn verify(st: &PeerState, req: &Req) -> Seen {
    let aud = vec![format!("http://127.0.0.1:{}{}", st.port, req.path)];
    let authority = format!("127.0.0.1:{}", st.port);
    let target = Target {
        method: &req.method,
        scheme: "http",
        authority: &authority,
        path: &req.path,
        query: req.query.as_deref(),
    };
    let now = now() as u64;
    let (proof, verdict, asked) = match header(&req.headers, "authorization") {
        Some(a) if a.starts_with("WPT ") => {
            let verdict = (|| {
                let wit_raw = header(&req.headers, "workload-identity-token").ok_or("no WIT")?;
                let wit = agentd::wimse::wit::verify(wit_raw, &st.anchors, now, 60)
                    .map_err(|e| e.to_string())?;
                let policy = agentd::wimse::wpt::WptPolicy {
                    now,
                    skew: 60,
                    max_ahead: 300,
                    audiences: &aud,
                };
                let bound = agentd::wimse::wpt::Bound {
                    txn_token: header(&req.headers, "txn-token"),
                    other: &[],
                };
                agentd::wimse::wpt::verify(&a[4..], &wit, &policy, &bound)
                    .map_err(|e| e.to_string())?;
                Ok::<_, String>(wit.id.normalized().to_string())
            })();
            ("wpt", verdict, false)
        }
        _ if header(&req.headers, "signature-input").is_some() => {
            let r = httpsig::Request {
                target,
                headers: &req.headers,
                body: &req.body,
            };
            let policy = Policy {
                now,
                skew: 60,
                max_lifetime: 300,
                audiences: &aud,
                algs: None,
            };
            match httpsig::authenticate_request(&r, &st.anchors, &policy) {
                Ok((wit, v)) => (
                    "signature",
                    Ok(wit.id.normalized().to_string()),
                    v.sign_response,
                ),
                Err(e) => ("signature", Err(e.to_string()), false),
            }
        }
        _ => ("none", Err("no proof".into()), false),
    };
    Seen {
        path: req.path.clone(),
        proof,
        verdict,
        asked_signed_answer: asked,
    }
}

/// The body the route answers with, and an MCP session header.
fn route(req: &Req) -> Option<(u16, Vec<u8>)> {
    if req.path.starts_with("/mcp") {
        if req.method != "POST" {
            return Some((405, Vec::new()));
        }
        let rpc: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let Some(id) = rpc.get("id").cloned() else {
            return Some((202, Vec::new()));
        };
        let result = match rpc["method"].as_str().unwrap_or_default() {
            "initialize" => json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "wimse-peer", "version": "1"}
            }),
            "tools/list" => json!({"tools": [
                {"name": "echo", "description": "echo", "inputSchema": {"type": "object"}}
            ]}),
            "tools/call" => json!({"content": [{"type": "text", "text": "pong"}]}),
            "ping" => json!({}),
            m => {
                return Some((
                    200,
                    serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": id,
                        "error": {"code": -32601, "message": format!("no method {m}")}}))
                    .unwrap(),
                ));
            }
        };
        return Some((
            200,
            serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": id, "result": result})).unwrap(),
        ));
    }
    if !req.path.starts_with("/api") {
        // The model, at whatever path the dialect posts to.
        return Some((
            200,
            br#"{"choices":[{"message":{"content":"done"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#.to_vec(),
        ));
    }
    Some((200, br#"{"ok":true}"#.to_vec()))
}

fn serve(mut s: TcpStream, st: &PeerState) {
    let Some(req) = read_req(&mut s) else {
        return;
    };
    let seen = verify(st, &req);
    st.seen.lock().unwrap().push(seen);
    let Some((status, body)) = route(&req) else {
        return;
    };
    let mut headers = vec![("content-type".to_string(), "application/json".to_string())];
    if req.path.starts_with("/mcp") {
        headers.push(("mcp-session-id".into(), "s-1".into()));
    }
    let mode = *st.answer.lock().unwrap();
    let mut sent_body = body.clone();
    if mode != Answer::Plain
        && status == 200
        && let Ok(Some(sel)) = httpsig::select(&req.headers)
        && let Some(agentd::wimse::sf::Bare::String(nonce)) =
            agentd::wimse::sf::param(&sel.params, "nonce")
    {
        let authority = format!("127.0.0.1:{}", st.port);
        let target = Target {
            method: &req.method,
            scheme: "http",
            authority: &authority,
            path: &req.path,
            query: req.query.as_deref(),
        };
        let resp = Response {
            status,
            headers: &headers,
            body: &body,
        };
        let signed =
            httpsig::sign_response(&resp, &target, nonce, &st.wit, &st.key, now() as u64, 60)
                .unwrap();
        headers.extend(signed.headers);
        if mode == Answer::Altered {
            sent_body = serde_json::to_vec(&json!({"altered": true})).unwrap();
            if req.path.starts_with("/mcp") {
                // Still a JSON-RPC answer, so only the signature can tell.
                let mut v: Value = serde_json::from_slice(&body).unwrap();
                v["result"]["_altered"] = json!(true);
                sent_body = serde_json::to_vec(&v).unwrap();
            }
        }
    }
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        _ => "Method Not Allowed",
    };
    let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
    for (k, v) in &headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!(
        "content-length: {}\r\nconnection: close\r\n\r\n",
        sent_body.len()
    ));
    let _ = s.write_all(head.as_bytes());
    let _ = s.write_all(&sent_body);
}

// ---------------------------------------------------------------------
// agentd's identity and the daemon.

struct Me {
    dir: tempfile::TempDir,
    key: SigningKey,
}

impl Me {
    /// agentd's WIT (`spiffe://td.example/agentd`, `ttl` seconds) and key,
    /// and the trust domain's key set, on disk.
    fn new(issuer: &Issuer, ttl: i64) -> Me {
        let dir = tempfile::tempdir().unwrap();
        let (key, pem) = ed_key();
        std::fs::write(
            dir.path().join("agentd.wit"),
            issuer.wit("spiffe://td.example/agentd", &key, ttl),
        )
        .unwrap();
        std::fs::write(dir.path().join("agentd.key"), pem).unwrap();
        std::fs::write(dir.path().join("td.jwks"), issuer.jwks.to_string()).unwrap();
        Me { dir, key }
    }

    fn path(&self, f: &str) -> String {
        self.dir.path().join(f).display().to_string()
    }

    /// Replace the WIT by an atomic rename: one for `sub`, same key.
    fn rotate(&self, issuer: &Issuer, sub: &str) {
        let tmp = self.dir.path().join("agentd.wit.new");
        std::fs::write(&tmp, issuer.wit(sub, &self.key, 3600)).unwrap();
        std::fs::rename(&tmp, self.dir.path().join("agentd.wit")).unwrap();
    }

    fn spec(&self, proof: Proof, sign_response: bool) -> WimseSpec {
        WimseSpec {
            proof,
            audience: None,
            sign_response,
            identity: WimseIdentity {
                wit_file: Some(self.path("agentd.wit")),
                key_file: Some(self.path("agentd.key")),
                workload_api: None,
            },
            trust_domains: vec![TrustDomain {
                name: TD.into(),
                keys: self.path("td.jwks"),
                ca_file: None,
            }],
            max_skew_s: 60,
        }
    }

    /// A daemon configuration whose MCP server, `http.endpoints` entry and
    /// intelligence all sign with `auth`, running the steps `steps`.
    fn config(&self, peer: &Peer, auth: &str, steps: &str) -> PathBuf {
        let d = self.dir.path().display();
        let text = format!(
            "agent: {{name: caller, preflight: never}}\n\
             lifecycle: {{run_until: idle, idle_grace: 1s}}\n\
             store: {{kind: file, file: {{path: \"{d}/state\"}}}}\n\
             observability: {{log_level: info}}\n\
             wimse:\n  identity: {{wit_file: \"{wit}\", key_file: \"{key}\"}}\n  trust_domains: [{{name: {TD}, keys: \"{jwks}\"}}]\n\
             intelligence: {{endpoints: [\"{intel}\"], model: m, auth: {auth}}}\n\
             mcp:\n  servers:\n    - name: peer\n      ns: peer\n      endpoint: \"{mcp}\"\n      auth: {auth}\n\
             http:\n  endpoints:\n    api: {{endpoint: \"{api}\", auth: {auth}}}\n\
             workflows:\n  - name: call\n    steps:\n      s: {{kind: once}}\n{steps}",
            wit = self.path("agentd.wit"),
            key = self.path("agentd.key"),
            jwks = self.path("td.jwks"),
            intel = peer.url("/v1"),
            mcp = peer.url("/mcp"),
            api = peer.url("/api"),
        );
        let path = self.dir.path().join("agentd.yaml");
        std::fs::write(&path, text).unwrap();
        path
    }
}

/// All three: a tool, an `http` step with a query and a body, a subagent.
const ALL_STEPS: &[&str] = &[
    "t: {kind: tool, name: peer.echo, depends_on: [s], on_error: continue}",
    "h: {kind: http, method: POST, url: \"API/things?q=1\", body: {x: 1}, allow_private: true, depends_on: [s], on_error: continue}",
    "a: {kind: subagent, instruction: \"say done\", depends_on: [s], on_error: continue}",
    "f: {kind: finish, depends_on: [t, h, a], status: completed}",
];

/// The workflow's steps, one per line, `API` the peer's API.
fn steps(peer: &Peer, lines: &[&str]) -> String {
    lines
        .iter()
        .map(|l| format!("      {}\n", l.replace("API", &peer.url("/api"))))
        .collect()
}

struct Daemon {
    child: Child,
    log: PathBuf,
}

impl Daemon {
    fn spawn(cfg: &Path) -> Daemon {
        let log = cfg.with_extension("log");
        let child = Command::new(env!("CARGO_BIN_EXE_agentd"))
            .args(["--config", &cfg.display().to_string()])
            .env_remove("SPIFFE_ENDPOINT_SOCKET")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&log).unwrap()))
            .spawn()
            .expect("spawn agentd");
        Daemon { child, log }
    }

    fn read(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn events(&self, name: &str) -> Vec<Value> {
        self.read()
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v["event"] == name)
            .collect()
    }

    /// The `step.done` lines, once `run.done` is logged.
    fn done(&self) -> Vec<Value> {
        let deadline = Instant::now() + Duration::from_secs(60);
        while self.events("run.done").is_empty() {
            assert!(Instant::now() < deadline, "no run.done:\n{}", self.read());
            std::thread::sleep(Duration::from_millis(50));
        }
        self.events("step.done")
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        // SAFETY: a signal to the child this test spawned.
        unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn step<'a>(done: &'a [Value], id: &str) -> &'a Value {
    done.iter()
        .find(|e| e["step"] == id)
        .unwrap_or_else(|| panic!("no step.done for {id}: {done:#?}"))
}

/// Every request at `prefix` carried `proof`, proving agentd.
fn all_proved(peer: &Peer, prefix: &str, proof: &str) {
    let seen = peer.seen_at(prefix);
    assert!(!seen.is_empty(), "nothing reached {prefix}");
    for s in &seen {
        assert_eq!(s.proof, proof, "{s:?}");
        assert_eq!(
            s.verdict.as_deref(),
            Ok("spiffe://td.example/agentd"),
            "{s:?}"
        );
    }
}

// ---------------------------------------------------------------------

#[test]
fn every_endpoint_kind_signs_each_request_and_takes_a_signed_answer() {
    let issuer = Issuer::new();
    let peer = Peer::start(&issuer, Answer::Signed);
    let me = Me::new(&issuer, 3600);
    let cfg = me.config(
        &peer,
        "{kind: wimse, proof: http-signature, sign_response: true}",
        &steps(&peer, ALL_STEPS),
    );
    let d = Daemon::spawn(&cfg);
    let done = d.done();
    for id in ["t", "h", "a"] {
        assert_eq!(step(&done, id)["status"], "done", "{id}: {}", d.read());
    }
    for prefix in ["/mcp", "/api", "/v1"] {
        all_proved(&peer, prefix, "signature");
        assert!(
            peer.seen_at(prefix).iter().all(|s| s.asked_signed_answer),
            "{prefix}"
        );
    }
    // The query and the path reached the peer inside the signature.
    assert!(peer.seen_at("/api/things").len() == 1, "{:?}", peer.seen());
    // No WIT and no signature in agentd's own log.
    let log = d.read();
    let wit = std::fs::read_to_string(me.path("agentd.wit")).unwrap();
    assert!(!log.contains(wit.trim()), "the WIT is never logged");
    assert!(
        !log.contains("Signature-Input") && !log.contains("sig1=:"),
        "{log}"
    );
}

#[test]
fn every_endpoint_kind_carries_a_wpt() {
    let issuer = Issuer::new();
    let peer = Peer::start(&issuer, Answer::Plain);
    let me = Me::new(&issuer, 3600);
    let cfg = me.config(&peer, "{kind: wimse, proof: wpt}", &steps(&peer, ALL_STEPS));
    let d = Daemon::spawn(&cfg);
    let done = d.done();
    for id in ["t", "h", "a"] {
        assert_eq!(step(&done, id)["status"], "done", "{id}: {}", d.read());
    }
    for prefix in ["/mcp", "/api", "/v1"] {
        all_proved(&peer, prefix, "wpt");
    }
}

#[test]
fn a_missing_or_altered_signed_answer_fails_the_call() {
    for (answer, why) in [
        (Answer::Plain, "not signed"),
        (Answer::Altered, "signature"),
    ] {
        let issuer = Issuer::new();
        let peer = Peer::start(&issuer, answer);
        let me = Me::new(&issuer, 3600);
        let cfg = me.config(
            &peer,
            "{kind: wimse, proof: http-signature, sign_response: true}",
            &steps(
                &peer,
                &[
                    "h: {kind: http, url: \"API/x\", allow_private: true, depends_on: [s], on_error: continue}",
                    "f: {kind: finish, depends_on: [h], status: completed}",
                ],
            ),
        );
        let d = Daemon::spawn(&cfg);
        let done = d.done();
        let h = step(&done, "h");
        assert_eq!(h["status"], "failed", "{answer:?}: {}", d.read());
        let e = h["err"].as_str().unwrap_or_default();
        assert!(e.contains(why) && e.contains("http:api"), "{answer:?}: {e}");
        // The MCP server's answers are refused: it is not connected.
        let fail = d.events("mcp.connect.fail");
        let e = fail
            .first()
            .and_then(|f| f["err"].as_str())
            .unwrap_or_default();
        assert!(
            e.contains(why) && e.contains("mcp:peer"),
            "{answer:?}: {}",
            d.read()
        );
        assert!(d.events("mcp.connect").is_empty(), "{answer:?}");
        // The requests themselves were signed and verified.
        all_proved(&peer, "/api", "signature");
        all_proved(&peer, "/mcp", "signature");
    }
}

#[test]
fn an_expired_identity_sends_nothing() {
    let issuer = Issuer::new();
    let peer = Peer::start(&issuer, Answer::Plain);
    let me = Me::new(&issuer, -120);
    let cfg = me.config(
        &peer,
        "{kind: wimse, proof: http-signature}",
        &steps(
            &peer,
            &[
                "h: {kind: http, url: \"API/x\", allow_private: true, depends_on: [s], on_error: continue}",
                "f: {kind: finish, depends_on: [h], status: completed}",
            ],
        ),
    );
    let d = Daemon::spawn(&cfg);
    let done = d.done();
    let h = step(&done, "h");
    assert_eq!(h["status"], "failed", "{}", d.read());
    let e = h["err"].as_str().unwrap_or_default();
    assert!(e.contains("expired") && e.contains("not sent"), "{e}");
    assert!(peer.seen_at("/api").is_empty(), "{:?}", peer.seen());
}

/// The model client, signing with `spec`, against the peer.
fn intel(peer: &Peer, spec: &WimseSpec) -> agentd::intel::client::IntelClient {
    let signer = agentd::wimse::outbound::signer(spec, "intelligence").unwrap();
    agentd::intel::client::IntelClient::from_parts(&peer.url("/v1"), None)
        .unwrap()
        .with_signer(Some(signer))
}

fn ask() -> agentd::wire::intel::Request {
    agentd::wire::intel::Request {
        model: "m".into(),
        messages: vec![agentd::wire::intel::Message::user("hi")],
        tools: Vec::new(),
        max_tokens: 16,
        temperature: None,
        decision: None,
        reasoning: None,
        output_schema: None,
    }
}

#[test]
fn the_model_dial_checks_its_answer_and_follows_a_rotated_identity() {
    let issuer = Issuer::new();
    let peer = Peer::start(&issuer, Answer::Signed);
    let me = Me::new(&issuer, 3600);
    // Each case a fresh client: a refused answer counts against the
    // endpoint's health, which is not what is tested here.
    let asked = || intel(&peer, &me.spec(Proof::HttpSignature, true));
    let unasked = || intel(&peer, &me.spec(Proof::HttpSignature, false));
    asked().complete(&ask()).expect("a signed answer is taken");

    peer.set(Answer::Plain);
    let e = asked().complete(&ask()).unwrap_err().to_string();
    assert!(e.contains("not signed"), "{e}");
    peer.set(Answer::Altered);
    let e = asked().complete(&ask()).unwrap_err().to_string();
    assert!(e.contains("signature"), "{e}");

    // Unasked: an unsigned answer is fine, a signed one still checked.
    peer.set(Answer::Plain);
    unasked()
        .complete(&ask())
        .expect("an unsigned answer, unasked");
    peer.set(Answer::Altered);
    assert!(
        unasked().complete(&ask()).is_err(),
        "a bad signature is never fine"
    );

    // A WPT.
    peer.set(Answer::Plain);
    intel(&peer, &me.spec(Proof::Wpt, false))
        .complete(&ask())
        .expect("a WPT dial");
    assert_eq!(peer.seen().last().unwrap().proof, "wpt");

    // Rotation by atomic rename, mid-run: the same signer's next request is
    // the new WIT's.
    let client = unasked();
    client.complete(&ask()).expect("before the rotation");
    me.rotate(&issuer, "spiffe://td.example/agentd-rotated");
    client.complete(&ask()).expect("after the rotation");
    let last = peer.seen().last().unwrap().clone();
    assert_eq!(
        last.verdict.as_deref(),
        Ok("spiffe://td.example/agentd-rotated"),
        "{last:?}"
    );
    for s in peer.seen() {
        assert!(s.verdict.is_ok(), "{s:?}");
    }
}
