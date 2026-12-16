// SPDX-License-Identifier: AGPL-3.0-only
//! RFC 0060 §5, §6: **inbound WIMSE**, end to end. A workload calls the
//! real daemon's A2A listener and its webhooks with a WIT and a proof that
//! this test makes with agentd's own WIMSE library (the same code a peer
//! agentd signs with). It checks:
//!
//! - each proof (the http-signature profile and a WPT) is accepted and is
//!   the principal its `workload` rule names, in the audit record too;
//! - every broken proof is refused with the right status, and no refusal
//!   says why: a wrong trust domain, an expired WIT, a replayed nonce or
//!   `jti`, a wrong audience, a tampered covered header, two tagged
//!   signatures, a body that does not match its digest;
//! - a signed answer verifies at the caller, a stream that asked for one is
//!   refused `wimse-signed-response-unavailable`, and an agent with no
//!   identity refuses `wimse-signed-response-unsupported`;
//! - a webhook fired by a WIMSE caller runs a workflow that reads
//!   `caller.workload`;
//! - a Workload Identity Certificate over mutual TLS is a workload, and one
//!   with two URI SANs is refused;
//! - trust anchors and the agent's own identity can come from a (mock)
//!   SPIFFE Workload API.
//!
//! [feature: wimse]
#![cfg(all(feature = "wimse", feature = "a2a", unix))]

use agentd::wimse::httpsig::{self, Policy, RequestSigning, Response, Target};
use agentd::wimse::jose::{Alg, SigningKey, sign_compact};
use agentd::wimse::wit::Anchors;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TD: &str = "td.example";
const AUD: &str = "https://agent.td.example";
const AUD2: &str = "https://agent.alias.td.example";
const CALLER: &str = "spiffe://td.example/agents/a";
const OPERATOR_EXT: &str = "https://agentd.dev/a2a/ext/operator";
const PROBLEM: &str = "https://iana.org/assignments/http-problem-types#";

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

/// A trust domain's WIT issuer.
struct Issuer {
    td: String,
    key: SigningKey,
    jwks: Value,
}

impl Issuer {
    fn new(td: &str) -> Issuer {
        let (key, _) = ed_key();
        let mut jwk = key.public().jwk().clone();
        jwk["kid"] = json!("issuer-1");
        Issuer {
            td: td.into(),
            key,
            jwks: json!({"keys": [jwk]}),
        }
    }

    /// A WIT for `sub` bound to `cnf`, expiring `ttl` seconds from now.
    fn wit(&self, sub: &str, cnf: &SigningKey, ttl: i64) -> String {
        sign_compact(
            &json!({"typ": "wit+jwt", "kid": "issuer-1"}),
            &json!({
                "iss": format!("https://issuer.{}", self.td),
                "sub": sub,
                "iat": now() + ttl.min(0) - 60,
                "exp": now() + ttl,
                "jti": format!("wit-{sub}-{ttl}-{}", now()),
                "cnf": {"jwk": cnf.public().jwk()},
            }),
            &self.key,
        )
        .unwrap()
    }

    fn anchors(&self) -> Anchors {
        let mut a = Anchors::new();
        a.set(&self.td, &self.jwks).unwrap();
        a
    }
}

/// A calling workload: its WIT and key.
struct Workload {
    wit: String,
    key: SigningKey,
}

impl Workload {
    fn new(issuer: &Issuer, sub: &str, ttl: i64) -> Workload {
        let (key, _) = ed_key();
        Workload {
            wit: issuer.wit(sub, &key, ttl),
            key,
        }
    }

    /// The headers of a request signed under the http-signature profile:
    /// `base`, then what the signature adds. And the nonce.
    fn signed(
        &self,
        to: &Target<'_>,
        base: &[(&str, &str)],
        body: &[u8],
        aud: &str,
        sign_response: bool,
    ) -> (Vec<(String, String)>, String) {
        // A body's type is covered whenever it is sent (§3.1).
        let mut base: Vec<(String, String)> = base
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        base.push(("Content-Type".into(), "application/json".into()));
        let s = httpsig::sign_request(
            &httpsig::Request {
                target: *to,
                headers: &base,
                body,
            },
            &self.wit,
            &self.key,
            &RequestSigning {
                audience: aud,
                sign_response,
                created: now() as u64,
                ttl: 60,
            },
        )
        .unwrap();
        let mut h = base;
        h.extend(s.headers);
        (h, s.nonce)
    }

    /// The headers of a request carrying a WPT for `aud`.
    fn wpt(&self, base: &[(&str, &str)], aud: &str) -> Vec<(String, String)> {
        let wpt = agentd::wimse::wpt::mint(
            &self.wit,
            &self.key,
            aud,
            now() as u64,
            60,
            &agentd::wimse::wpt::Bound {
                txn_token: None,
                other: &[],
            },
        )
        .unwrap();
        let mut h: Vec<(String, String)> = base
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        h.push(("Workload-Identity-Token".into(), self.wit.clone()));
        h.push(("Authorization".into(), format!("WPT {wpt}")));
        h
    }
}

// ---------------------------------------------------------------------
// HTTP, by hand.

/// A request's header fields.
type Fields = Vec<(String, String)>;

struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// Whether this is the RFC 9457 problem `kind`, with `status`.
    fn is_problem(&self, status: u16, kind: &str) -> bool {
        self.status == status
            && self
                .header("content-type")
                .is_some_and(|t| t.starts_with("application/problem+json"))
            && self.json()["type"] == format!("{PROBLEM}{kind}")
    }

    fn is_wpt_refusal(&self) -> bool {
        self.status == 401
            && self
                .header("www-authenticate")
                .is_some_and(|c| c.trim().eq_ignore_ascii_case("WPT"))
    }
}

impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {:?} {}", self.status, self.headers, self.text())
    }
}

fn dechunk(mut raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(i) = raw.windows(2).position(|w| w == b"\r\n") else {
            return out;
        };
        let size = std::str::from_utf8(&raw[..i])
            .ok()
            .and_then(|s| usize::from_str_radix(s.split(';').next()?.trim(), 16).ok())
            .unwrap_or(0);
        if size == 0 || raw.len() < i + 2 + size {
            return out;
        }
        out.extend_from_slice(&raw[i + 2..i + 2 + size]);
        raw = &raw[(i + 4 + size).min(raw.len())..];
    }
}

/// One request over `s`, `Connection: close`; the whole answer.
fn exchange(
    mut s: impl Read + Write,
    authority: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Answer {
    let mut req = format!("POST {path} HTTP/1.1\r\nHost: {authority}\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("A2A-Version: 1.0\r\n");
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    s.write_all(req.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    s.flush().unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no answer head: {:?}", String::from_utf8_lossy(&raw)));
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let mut body = raw[split + 4..].to_vec();
    if headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked"))
    {
        body = dechunk(&body);
    }
    Answer {
        status,
        headers,
        body,
    }
}

fn plain(addr: &str) -> TcpStream {
    let s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).ok();
    s
}

fn status_body() -> Vec<u8> {
    json!({"jsonrpc": "2.0", "id": 1, "method": "agentd.operator/status", "params": {}})
        .to_string()
        .into_bytes()
}

fn streaming_body() -> Vec<u8> {
    json!({"jsonrpc": "2.0", "id": 2, "method": "SendStreamingMessage", "params": {
        "message": {"messageId": "m-1", "role": "ROLE_USER", "parts": [{"text": "hello"}]}
    }})
    .to_string()
    .into_bytes()
}

// ---------------------------------------------------------------------
// The daemon.

fn fixture(name: &str) -> String {
    format!(
        "{}/../../libs/net/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Daemon {
    child: Child,
    log: PathBuf,
    _dir: tempfile::TempDir,
}

impl Daemon {
    /// Write `config` (its `PORT` the port) and start agentd on it; wait
    /// until the port answers.
    fn start(dir: tempfile::TempDir, config: &str) -> (Daemon, u16) {
        let port = free_port();
        let cfg = dir.path().join("agentd.yaml");
        std::fs::write(&cfg, config.replace("PORT", &port.to_string())).unwrap();
        let log = dir.path().join("agentd.log");
        let child = Command::new(env!("CARGO_BIN_EXE_agentd"))
            .args(["--config", &cfg.display().to_string()])
            .env_remove("SPIFFE_ENDPOINT_SOCKET")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&log).unwrap()))
            .spawn()
            .expect("spawn agentd");
        let mut d = Daemon {
            child,
            log,
            _dir: dir,
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        while TcpStream::connect(("127.0.0.1", port)).is_err() {
            if let Ok(Some(st)) = d.child.try_wait() {
                panic!("agentd exited {st}: {}", d.read());
            }
            assert!(
                Instant::now() < deadline,
                "agentd never bound: {}",
                d.read()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        (d, port)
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

    /// The `audit` records of `agentd.operator/status`, waiting for `n`.
    fn status_audits(&self, n: usize) -> Vec<Value> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let a: Vec<Value> = self
                .events("audit")
                .into_iter()
                .filter(|v| v["action"] == "a2a.agentd.operator/status")
                .collect();
            if a.len() >= n || Instant::now() > deadline {
                return a;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The directory a daemon runs from: the trust domain's key set, and
/// agentd's own WIT and key when `me` is given.
fn dir_for(issuer: &Issuer, me: Option<&str>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("td.jwks"), issuer.jwks.to_string()).unwrap();
    if let Some(sub) = me {
        let (key, pem) = ed_key();
        std::fs::write(dir.path().join("me.wit"), issuer.wit(sub, &key, 3600)).unwrap();
        std::fs::write(dir.path().join("me.key"), pem).unwrap();
    }
    dir
}

fn p(dir: &Path, f: &str) -> String {
    dir.join(f).display().to_string()
}

const COMMON: &str = "\
agent: {name: wimse-in, instruction: You are a test agent., preflight: never}
intelligence: {endpoints: [\"http://127.0.0.1:9/v1\"], model: mock}
store: {kind: memory}
lifecycle: {run_until: drained}
observability:
  log_level: info
  audit:
    sink: [log]
";

/// The A2A listener, `listen` its URL, with a `workload` rule making every
/// `agents/*` workload of the trust domain the operator `fleet`.
fn listener_config(dir: &Path, listen: &str, tls: &str, wimse: &str) -> String {
    let _ = dir;
    format!(
        "{COMMON}\
a2a:
  listen: {listen}
{tls}  principals:
    - id: fleet
      role: operator
      match: {{workload: \"spiffe://{TD}/agents/*\"}}
wimse:
{wimse}"
    )
}

fn files_wimse(dir: &Path, identity: bool) -> String {
    let id = if identity {
        format!(
            "  identity: {{wit_file: \"{}\", key_file: \"{}\"}}\n",
            p(dir, "me.wit"),
            p(dir, "me.key")
        )
    } else {
        String::new()
    };
    format!(
        "{id}  trust_domains: [{{name: {TD}, keys: \"{}\"}}]\n  audiences: [\"{AUD}\", \"{AUD2}\"]\n",
        p(dir, "td.jwks")
    )
}

// ---------------------------------------------------------------------
// The A2A listener.

#[test]
fn each_proof_names_its_workload_and_every_broken_one_is_refused_alike() {
    let issuer = Issuer::new(TD);
    let dir = dir_for(&issuer, Some("spiffe://td.example/agentd"));
    let cfg = listener_config(
        dir.path(),
        "http://127.0.0.1:PORT",
        "",
        &files_wimse(dir.path(), true),
    );
    let (d, port) = Daemon::start(dir, &cfg);
    let addr = format!("127.0.0.1:{port}");
    let to = Target {
        method: "POST",
        scheme: "http",
        authority: &addr,
        path: "/",
        query: None,
    };
    let body = status_body();
    let ext = [("A2A-Extensions", OPERATOR_EXT)];
    let me = Workload::new(&issuer, CALLER, 600);
    let send = |h: &[(String, String)], b: &[u8]| exchange(plain(&addr), &addr, "/", h, b);

    // The http-signature profile, then a WPT: each the operator `fleet`.
    let (h, _) = me.signed(&to, &ext, &body, AUD, false);
    let a = send(&h, &body);
    assert!(
        a.status == 200 && a.json()["result"].is_object(),
        "{a:?} {:?}",
        d.events("wimse.refused")
    );
    let a = send(&me.wpt(&ext, AUD2), &body);
    assert!(a.status == 200 && a.json()["result"].is_object(), "{a:?}");
    let st = &a.json()["result"]["wimse"];
    assert_eq!(
        st["identity"]["workload"], "spiffe://td.example/agentd",
        "{a:?}"
    );
    let audits = d.status_audits(2);
    assert_eq!(audits.len(), 2, "{}", d.read());
    for a in &audits {
        assert_eq!(a["principal"], "operator:fleet", "{a}");
        assert_eq!(a["workload"], CALLER, "{a}");
        assert_eq!(a["trust_domain"], TD, "{a}");
    }

    // Nothing presented: the workload rule names nobody.
    let a = send(&[("A2A-Extensions".into(), OPERATOR_EXT.into())], &body);
    assert!(!a.json()["result"].is_object(), "{a:?}");

    // Every broken signature: 400, the same problem, the same body.
    let stranger = Workload::new(
        &Issuer::new("other.example"),
        "spiffe://other.example/agents/a",
        600,
    );
    let expired = Workload::new(&issuer, CALLER, -600);
    let mut broken: Vec<(&str, Fields, Vec<u8>)> = Vec::new();
    broken.push((
        "a WIT of a trust domain not listed",
        stranger.signed(&to, &ext, &body, AUD, false).0,
        body.clone(),
    ));
    broken.push((
        "an expired WIT",
        expired.signed(&to, &ext, &body, AUD, false).0,
        body.clone(),
    ));
    broken.push((
        "another audience",
        me.signed(&to, &ext, &body, "https://elsewhere.example", false)
            .0,
        body.clone(),
    ));
    let (mut tampered, _) = me.signed(&to, &ext, &body, AUD, false);
    for (k, v) in &mut tampered {
        if k.eq_ignore_ascii_case("content-type") {
            *v = "application/json; charset=utf-8".into();
        }
    }
    broken.push(("a covered header changed", tampered, body.clone()));
    let (h, _) = me.signed(&to, &ext, &body, AUD, false);
    broken.push((
        "a body its digest does not match",
        h,
        b"{\"other\":1}".to_vec(),
    ));
    let (first, _) = me.signed(&to, &ext, &body, AUD, false);
    let (second, _) = me.signed(&to, &[], &body, AUD, false);
    let mut two = first.clone();
    for (k, v) in &second {
        if k.eq_ignore_ascii_case("signature-input") || k.eq_ignore_ascii_case("signature") {
            two.push((k.clone(), v.replacen("wimse=", "second=", 1)));
        }
    }
    broken.push(("two WIMSE-tagged signatures", two, body.clone()));
    let mut both = me.signed(&to, &ext, &body, AUD, false).0;
    both.extend(
        me.wpt(&[], AUD)
            .into_iter()
            .filter(|(k, _)| k == "Authorization"),
    );
    broken.push(("a signature and a WPT", both, body.clone()));
    let mut bodies = Vec::new();
    for (what, h, b) in &broken {
        let a = send(h, b);
        assert!(
            a.is_problem(400, "wimse-signature-invalid"),
            "{what}: {a:?}"
        );
        bodies.push(a.text());
    }
    bodies.dedup();
    assert_eq!(bodies.len(), 1, "the refusals differ: {bodies:?}");

    // A replayed signature: its nonce, once.
    let (h, _) = me.signed(&to, &ext, &body, AUD, false);
    assert_eq!(send(&h, &body).status, 200);
    let a = send(&h, &body);
    assert!(
        a.is_problem(400, "wimse-signature-invalid"),
        "replayed nonce: {a:?}"
    );

    // Broken WPTs: 401 WWW-Authenticate: WPT.
    let h = me.wpt(&ext, AUD);
    assert_eq!(send(&h, &body).status, 200);
    let a = send(&h, &body);
    assert!(a.is_wpt_refusal(), "replayed jti: {a:?}");
    for (what, h) in [
        (
            "a WPT for another audience",
            me.wpt(&ext, "https://elsewhere.example"),
        ),
        ("a WPT beside an expired WIT", expired.wpt(&ext, AUD)),
        (
            "a WPT of a trust domain not listed",
            stranger.wpt(&ext, AUD),
        ),
    ] {
        let a = send(&h, &body);
        assert!(a.is_wpt_refusal(), "{what}: {a:?}");
    }

    // A workload no rule names spends no room in the replay cache: its
    // proof is not claimed, so sent twice it is answered alike — no role,
    // not a replay (finding 4: a stray workload filled the cache).
    let stray = Workload::new(&issuer, "spiffe://td.example/stray", 600);
    let (h, _) = stray.signed(&to, &ext, &body, AUD, false);
    let first = send(&h, &body);
    let again = send(&h, &body);
    assert!(!first.json()["result"].is_object(), "{first:?}");
    assert_eq!(first.status, again.status, "{first:?} / {again:?}");
    assert!(
        !again.is_problem(400, "wimse-signature-invalid"),
        "a stray workload's proof was claimed: {again:?}"
    );

    // Logged with the internal reason; never a raw token or signature.
    let refused = d.events("wimse.refused");
    assert!(refused.len() >= broken.len() + 5, "{}", d.read());
    assert!(
        refused.iter().all(|r| r["reason"].is_string()),
        "{refused:?}"
    );
    let log = d.read();
    assert!(!log.contains(&me.wit), "a WIT reached the log");
    for (_, h, _) in &broken {
        if let Some((_, sig)) = h.iter().find(|(k, _)| k.eq_ignore_ascii_case("signature")) {
            assert!(!log.contains(sig.as_str()), "a signature reached the log");
        }
    }
}

#[test]
fn a_signed_answer_verifies_and_a_stream_cannot_be_signed() {
    let issuer = Issuer::new(TD);
    let dir = dir_for(&issuer, Some("spiffe://td.example/agentd"));
    let cfg = listener_config(
        dir.path(),
        "http://127.0.0.1:PORT",
        "",
        &files_wimse(dir.path(), true),
    );
    let (d, port) = Daemon::start(dir, &cfg);
    let addr = format!("127.0.0.1:{port}");
    let to = Target {
        method: "POST",
        scheme: "http",
        authority: &addr,
        path: "/",
        query: None,
    };
    let me = Workload::new(&issuer, CALLER, 600);
    let body = status_body();
    let (h, nonce) = me.signed(&to, &[("A2A-Extensions", OPERATOR_EXT)], &body, AUD, true);
    let a = exchange(plain(&addr), &addr, "/", &h, &body);
    assert!(a.status == 200 && a.json()["result"].is_object(), "{a:?}");
    let policy = Policy {
        now: now() as u64,
        skew: 60,
        max_lifetime: 300,
        audiences: &[],
        algs: None,
    };
    let resp = Response {
        status: a.status,
        headers: &a.headers,
        body: &a.body,
    };
    let (wit, _) = httpsig::authenticate_response(&resp, &to, &nonce, &issuer.anchors(), &policy)
        .unwrap_or_else(|e| panic!("the signed answer does not verify: {e:?} {a:?}"));
    assert_eq!(wit.id.normalized(), "spiffe://td.example/agentd");
    // An answer altered on the way does not.
    let altered = Response {
        status: a.status,
        headers: &a.headers,
        body: b"{\"altered\":true}",
    };
    assert!(
        httpsig::authenticate_response(&altered, &to, &nonce, &issuer.anchors(), &policy).is_err()
    );

    // A stream cannot carry Content-Digest: refused before it starts.
    let body = streaming_body();
    let (h, _) = me.signed(&to, &[], &body, AUD, true);
    let a = exchange(plain(&addr), &addr, "/", &h, &body);
    assert!(
        a.is_problem(400, "wimse-signed-response-unavailable"),
        "{a:?}"
    );
    // So is every request not answered whole (finding 5): the event feed's
    // stream, a JSON-RPC batch, and a method nobody knows.
    for (what, body) in [
        (
            "SubscribeToEvents",
            json!({"jsonrpc": "2.0", "id": 3, "method": "agentd.events/SubscribeToEvents", "params": {}}),
        ),
        (
            "a batch",
            json!([{"jsonrpc": "2.0", "id": 4, "method": "agentd.operator/status", "params": {}}]),
        ),
        (
            "an unknown method",
            json!({"jsonrpc": "2.0", "id": 5, "method": "agentd.nowhere/Stream", "params": {}}),
        ),
    ] {
        let body = body.to_string().into_bytes();
        let (h, _) = me.signed(&to, &[("A2A-Extensions", OPERATOR_EXT)], &body, AUD, true);
        let a = exchange(plain(&addr), &addr, "/", &h, &body);
        assert!(
            a.is_problem(400, "wimse-signed-response-unavailable"),
            "{what}: {a:?}"
        );
    }
    let body = streaming_body();
    // Without the ask, the same stream is served.
    let (h, _) = me.signed(&to, &[], &body, AUD, false);
    let a = exchange(plain(&addr), &addr, "/", &h, &body);
    assert_eq!(a.status, 200, "{a:?}");
    drop(d);
}

// ---------------------------------------------------------------------
// Webhooks.

#[test]
fn a_webhook_run_reads_its_wimse_caller_and_no_identity_signs_nothing() {
    let issuer = Issuer::new(TD);
    let dir = dir_for(&issuer, None);
    let cfg = format!(
        "{COMMON}\
webhooks:
  listen: http://127.0.0.1:PORT
workflows:
  - name: hook
    steps:
      h: {{kind: webhook, path: /hooks/w, methods: [POST], respond: sync}}
      f: {{kind: finish, depends_on: [h], status: completed, output: \"from {{{{steps.h.output.caller.workload}}}} in {{{{steps.h.output.caller.trust_domain}}}}\"}}
wimse:
{}",
        files_wimse(dir.path(), false)
    );
    let (d, port) = Daemon::start(dir, &cfg);
    let addr = format!("127.0.0.1:{port}");
    let to = Target {
        method: "POST",
        scheme: "http",
        authority: &addr,
        path: "/hooks/w",
        query: None,
    };
    let me = Workload::new(&issuer, "spiffe://td.example/agents/hook", 600);
    let body = br#"{"x":1}"#;
    let (h, _) = me.signed(&to, &[], body, AUD, false);
    let a = exchange(plain(&addr), &addr, "/hooks/w", &h, body);
    assert_eq!(a.status, 200, "{a:?}\n{}", d.read());
    assert!(
        a.text()
            .contains("from spiffe://td.example/agents/hook in td.example"),
        "{a:?}"
    );

    // A broken one is refused before the route reads it.
    let (h, _) = me.signed(&to, &[], body, AUD, false);
    let a = exchange(plain(&addr), &addr, "/hooks/w", &h, b"{\"x\":2}");
    assert!(a.is_problem(400, "wimse-signature-invalid"), "{a:?}");
    let a = exchange(
        plain(&addr),
        &addr,
        "/hooks/w",
        &me.wpt(&[], "https://elsewhere.example"),
        body,
    );
    assert!(a.is_wpt_refusal(), "{a:?}");

    // No identity of its own: a signed answer is refused, never sent unsigned.
    let (h, _) = me.signed(&to, &[], body, AUD, true);
    let a = exchange(plain(&addr), &addr, "/hooks/w", &h, body);
    assert!(
        a.is_problem(501, "wimse-signed-response-unsupported"),
        "{a:?}"
    );
}

// ---------------------------------------------------------------------
// Mutual TLS.

#[test]
fn a_workload_identity_certificate_is_a_workload_and_two_uri_sans_are_refused() {
    let issuer = Issuer::new(TD);
    let dir = dir_for(&issuer, None);
    let tls = format!(
        "  tls: {{cert: \"{}\", key: \"{}\"}}\n",
        fixture("server.pem"),
        fixture("server.key")
    );
    let wimse = format!(
        "  trust_domains: [{{name: {TD}, keys: \"{}\", ca_file: \"{}\"}}]\n  audiences: [\"{AUD}\"]\n",
        p(dir.path(), "td.jwks"),
        fixture("wimse-ca.pem")
    );
    let cfg = listener_config(dir.path(), "https://127.0.0.1:PORT", &tls, &wimse);
    let (d, port) = Daemon::start(dir, &cfg);
    let addr = format!("127.0.0.1:{port}");
    let ca = std::fs::read(fixture("ca.pem")).unwrap();
    let call = |cert: &str| {
        let id = agentd::net::tls::ClientIdentity::from_pem(
            &std::fs::read(fixture(&format!("{cert}.pem"))).unwrap(),
            &std::fs::read(fixture(&format!("{cert}.key"))).unwrap(),
        )
        .unwrap();
        let tcp = plain(&addr);
        let s = agentd::net::tls::connect_with_ca(tcp, "localhost", &ca, Some(&id)).unwrap();
        exchange(
            s,
            &format!("localhost:{port}"),
            "/",
            &[("A2A-Extensions".into(), OPERATOR_EXT.into())],
            &status_body(),
        )
    };
    let a = call("wic");
    assert!(
        a.status == 200 && a.json()["result"].is_object(),
        "{a:?}\n{}",
        d.read()
    );
    let audits = d.status_audits(1);
    assert_eq!(audits[0]["principal"], "operator:fleet", "{audits:?}");
    assert_eq!(
        audits[0]["workload"], "spiffe://td.example/agents/tls",
        "{audits:?}"
    );
    let a = call("wic-two-uris");
    assert_eq!(a.status, 401, "{a:?}");
    assert!(!a.json()["result"].is_object(), "{a:?}");
    assert!(
        d.events("wimse.refused")
            .iter()
            .any(|r| r["proof"] == "mtls"),
        "{}",
        d.read()
    );
}

#[test]
fn a_workload_identity_certificate_fires_a_webhook_as_its_workload() {
    let issuer = Issuer::new(TD);
    let dir = dir_for(&issuer, None);
    let cfg = format!(
        "{COMMON}\
webhooks:
  listen: https://127.0.0.1:PORT
  tls: {{cert: \"{cert}\", key: \"{key}\"}}
workflows:
  - name: hook
    steps:
      h: {{kind: webhook, path: /hooks/tls, methods: [POST], respond: sync}}
      f: {{kind: finish, depends_on: [h], status: completed, output: \"from {{{{steps.h.output.caller.workload}}}} by {{{{steps.h.output.caller.proof}}}}\"}}
wimse:
  trust_domains: [{{name: {TD}, keys: \"{jwks}\", ca_file: \"{ca}\"}}]
  audiences: [\"{AUD}\"]
",
        cert = fixture("server.pem"),
        key = fixture("server.key"),
        jwks = p(dir.path(), "td.jwks"),
        ca = fixture("wimse-ca.pem"),
    );
    let (d, port) = Daemon::start(dir, &cfg);
    let addr = format!("127.0.0.1:{port}");
    let ca = std::fs::read(fixture("ca.pem")).unwrap();
    let call = |cert: &str| {
        let id = agentd::net::tls::ClientIdentity::from_pem(
            &std::fs::read(fixture(&format!("{cert}.pem"))).unwrap(),
            &std::fs::read(fixture(&format!("{cert}.key"))).unwrap(),
        )
        .unwrap();
        let s =
            agentd::net::tls::connect_with_ca(plain(&addr), "localhost", &ca, Some(&id)).unwrap();
        exchange(s, &format!("localhost:{port}"), "/hooks/tls", &[], b"{}")
    };
    let a = call("wic");
    assert_eq!(a.status, 200, "{a:?}\n{}", d.read());
    assert!(
        a.text()
            .contains("from spiffe://td.example/agents/tls by mtls"),
        "{a:?}"
    );
    let a = call("wic-two-uris");
    assert_eq!(a.status, 401, "{a:?}");
    assert!(
        d.events("wimse.refused")
            .iter()
            .any(|r| r["proof"] == "mtls"),
        "{}",
        d.read()
    );
}

/// Under `security.zero_trust` a webhook route needs a verifier, and
/// `auth.workload` is one: only a verified workload its pattern admits gets
/// through — another workload of the same trust domain, or a delivery with
/// no proof, is refused. The same configuration with the route left open
/// does not start: exit 2, the route named.
#[cfg(feature = "mock-models")]
#[test]
fn a_zero_trust_route_admits_only_the_workload_it_names() {
    let issuer = Issuer::new(TD);
    let config = |dir: &Path, auth: &str| {
        format!(
            "\
agent: {{name: zt, instruction: You are a test agent., preflight: never}}
intelligence: {{endpoints: mock:final}}
store: {{kind: memory}}
lifecycle: {{run_until: drained}}
security: {{zero_trust: true, egress: closed, post_quantum: required, workflows: {{immutable: true}}}}
observability:
  log_level: info
  audit:
    sink: [log]
webhooks:
  listen: https://127.0.0.1:PORT
  tls: {{cert: \"{cert}\", key: \"{key}\"}}
workflows:
  - name: hook
    steps:
      h: {{kind: webhook, path: /hooks/zt, methods: [POST], respond: sync{auth}}}
      f: {{kind: finish, depends_on: [h], status: completed, output: \"from {{{{steps.h.output.caller.workload}}}}\"}}
wimse:
  trust_domains: [{{name: {TD}, keys: \"{jwks}\"}}]
  audiences: [\"{AUD}\"]
",
            cert = fixture("server.pem"),
            key = fixture("server.key"),
            jwks = p(dir, "td.jwks"),
        )
    };

    // Left open, it is refused before anything is served.
    let dir = dir_for(&issuer, None);
    let cfg = dir.path().join("agentd.yaml");
    std::fs::write(&cfg, config(dir.path(), "").replace("PORT", "0")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_agentd"))
        .args(["--config", &cfg.display().to_string()])
        .env_remove("SPIFFE_ENDPOINT_SOCKET")
        .stdin(Stdio::null())
        .output()
        .expect("run agentd");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(
        err.contains("security.zero_trust: webhook routes with no auth: hook/h"),
        "{err}"
    );

    let dir = dir_for(&issuer, None);
    let cfg = config(
        dir.path(),
        &format!(", auth: {{workload: \"spiffe://{TD}/agents/*\"}}"),
    );
    let (d, port) = Daemon::start(dir, &cfg);
    let authority = format!("localhost:{port}");
    let ca = std::fs::read(fixture("ca.pem")).unwrap();
    let call = |headers: &[(String, String)], body: &[u8]| {
        let s = agentd::net::tls::connect_with_ca(
            plain(&format!("127.0.0.1:{port}")),
            "localhost",
            &ca,
            None,
        )
        .unwrap();
        exchange(s, &authority, "/hooks/zt", headers, body)
    };
    let to = Target {
        method: "POST",
        scheme: "https",
        authority: &authority,
        path: "/hooks/zt",
        query: None,
    };
    let body = br#"{"x":1}"#;

    let named = Workload::new(&issuer, "spiffe://td.example/agents/hook", 600);
    let (h, _) = named.signed(&to, &[], body, AUD, false);
    let a = call(&h, body);
    assert_eq!(a.status, 200, "{a:?}\n{}", d.read());
    assert!(
        a.text().contains("from spiffe://td.example/agents/hook"),
        "{a:?}"
    );

    // Another workload of the same domain proves who it is, and is not
    // the one the route names.
    let other = Workload::new(&issuer, "spiffe://td.example/billing/api", 600);
    let (h, _) = other.signed(&to, &[], body, AUD, false);
    assert_eq!(call(&h, body).status, 401);

    // No proof at all.
    assert_eq!(call(&[], body).status, 401);
}

// ---------------------------------------------------------------------
// The SPIFFE Workload API.

#[cfg(feature = "internal-mocks")]
#[test]
fn anchors_and_the_own_identity_come_from_the_workload_api() {
    use agentd::wimse::workload_api::WitSvid;
    use agentd::wimse::workload_api::mock::MockWorkloadApi;
    let issuer = Issuer::new(TD);
    let dir = tempfile::tempdir().unwrap();
    let api = MockWorkloadApi::unix(&dir.path().join("api.sock")).unwrap();
    let (key, pem) = ed_key();
    api.set_svids(vec![WitSvid {
        spiffe_id: "spiffe://td.example/agentd".into(),
        wit_svid: issuer.wit("spiffe://td.example/agentd", &key, 3600),
        wit_svid_key: pem,
        hint: String::new(),
    }]);
    api.set_bundles([(format!("spiffe://{TD}"), issuer.jwks.to_string())].into());
    let wimse = format!(
        "  identity: {{workload_api: {{socket: \"{}\"}}}}\n  trust_domains: [{{name: {TD}, keys: workload_api}}]\n  audiences: [\"{AUD}\"]\n",
        api.address()
    );
    let cfg = listener_config(dir.path(), "http://127.0.0.1:PORT", "", &wimse);
    let (d, port) = Daemon::start(dir, &cfg);
    let addr = format!("127.0.0.1:{port}");
    let to = Target {
        method: "POST",
        scheme: "http",
        authority: &addr,
        path: "/",
        query: None,
    };
    let me = Workload::new(&issuer, CALLER, 600);
    let body = status_body();
    // The bundles arrive over a stream: the first call may come before.
    let deadline = Instant::now() + Duration::from_secs(10);
    let a = loop {
        let (h, nonce) = me.signed(&to, &[("A2A-Extensions", OPERATOR_EXT)], &body, AUD, true);
        let a = exchange(plain(&addr), &addr, "/", &h, &body);
        if a.status == 200 || Instant::now() > deadline {
            break (a, nonce);
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let (a, nonce) = a;
    assert!(
        a.status == 200 && a.json()["result"].is_object(),
        "{a:?}\n{}",
        d.read()
    );
    let policy = Policy {
        now: now() as u64,
        skew: 60,
        max_lifetime: 300,
        audiences: &[],
        algs: None,
    };
    let resp = Response {
        status: a.status,
        headers: &a.headers,
        body: &a.body,
    };
    let (wit, _) = httpsig::authenticate_response(&resp, &to, &nonce, &issuer.anchors(), &policy)
        .unwrap_or_else(|e| panic!("the signed answer does not verify: {e:?} {a:?}"));
    assert_eq!(wit.id.normalized(), "spiffe://td.example/agentd");
    assert!(api.calls() >= 2, "both streams were opened");
    // The status document says which identity, and the `_runtime` stream
    // heard it arrive.
    let st = &a.json()["result"]["wimse"];
    assert_eq!(
        st["identity"]["workload"], "spiffe://td.example/agentd",
        "{a:?}"
    );
    assert_eq!(st["trust_domains"], json!([TD]), "{a:?}");
    assert!(
        d.events("wimse.identity.reloaded")
            .iter()
            .any(|e| e["workload"] == "spiffe://td.example/agentd"),
        "{}",
        d.read()
    );
}
