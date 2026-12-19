// SPDX-License-Identifier: AGPL-3.0-only
//! Shared E2E harness: launch the built-in **HTTP** mock MCP server as a
//! subprocess and hand agentd its loopback-TCP endpoint. The mock binds
//! `127.0.0.1:0` and announces the bound address through an **addr-file**
//! (`agentd::announce_addr`); the harness waits for the file, reads the
//! address, and dials `http://<addr>`.
//!
//! It is also the A2A client every listener test speaks through — see the
//! section below.
#![allow(dead_code)] // each test file uses a different subset of these helpers.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// A running mock HTTP MCP server. Killed (and its addr-file and log removed)
/// on drop.
pub struct MockMcp {
    child: Child,
    addr_file: String,
    addr: String,
    /// The mock's stderr: its `MOCK_*` lines are the server side's own record
    /// of what reached it.
    log_path: String,
    /// The MCP revision it speaks: "2025-11-25" (the `initialize` handshake)
    /// or "2026-07-28" (`server/discover`).
    protocol_version: String,
}

impl MockMcp {
    /// The bare `http://<addr>` endpoint agentd dials.
    pub fn uri(&self) -> String {
        format!("http://{}", self.addr)
    }
    /// The MCP revision the mock speaks.
    pub fn protocol_version(&self) -> &str {
        &self.protocol_version
    }
    /// Everything the mock wrote to stderr so far.
    pub fn log(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_default()
    }
    /// How many `marker` lines the mock wrote (`MOCK_GET`, or `MOCK_LISTEN …`
    /// but not `MOCK_LISTEN_CLOSED …`).
    fn marked(&self, marker: &str) -> usize {
        let with_rest = format!("{marker} ");
        self.log()
            .lines()
            .filter(|l| *l == marker || l.starts_with(&with_rest))
            .count()
    }
    /// `server/discover` requests that reached the mock, at either revision.
    pub fn discovers(&self) -> usize {
        self.marked("MOCK_DISCOVER")
    }
    /// `initialize` requests that reached the mock, at either revision.
    pub fn initializes(&self) -> usize {
        self.marked("MOCK_INITIALIZE")
    }
    /// Requests the 2026-07-28 mock refused for breaking the revision's rules.
    pub fn refused(&self) -> usize {
        self.marked("MOCK_REFUSED")
    }
    /// Requests that carried a session to the 2026-07-28 mock, which has none.
    pub fn sessions(&self) -> usize {
        self.marked("MOCK_SESSION")
    }
    /// `GET` requests to the 2026-07-28 mock, which has no `GET` stream.
    pub fn gets(&self) -> usize {
        self.marked("MOCK_GET")
    }
    /// `subscriptions/listen` requests that reached the 2026-07-28 mock.
    pub fn listens(&self) -> usize {
        self.marked("MOCK_LISTEN")
    }
    /// Call one of the mock's own `mock.*` tools, as an operator's script
    /// would ([`mock_control`]); returns its structured result.
    pub fn control(&self, tool: &str, args: Value) -> Value {
        mock_control(&self.uri(), &self.protocol_version, tool, args)
    }
    /// How many `resources/read` calls for exactly `uri` reached the mock —
    /// counted by the server, so a read the client answered from anywhere else
    /// does not count.
    pub fn reads(&self, uri: &str) -> usize {
        let want = format!("MOCK_READ {uri}");
        self.log().lines().filter(|l| *l == want).count()
    }
    /// How many `resources/subscribe` calls for exactly `uri` reached the
    /// mock. A subscription lives on its connection, so this is how a test
    /// sees one made again on a connection that replaced another.
    pub fn subscribes(&self, uri: &str) -> usize {
        let want = format!("MOCK_SUBSCRIBE {uri}");
        self.log().lines().filter(|l| *l == want).count()
    }
    /// Every request that reached the mock, in arrival order, as
    /// `{"method": …, "_meta": …}`: what each carried in `params._meta`.
    pub fn metas(&self) -> Vec<Value> {
        self.log()
            .lines()
            .filter_map(|l| l.strip_prefix("MOCK_META "))
            .filter_map(|m| serde_json::from_str(m).ok())
            .collect()
    }
    /// Stop the server mid-test: afterwards its port refuses connections.
    /// Idempotent — a second call (or the drop) is a no-op on a reaped child.
    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for MockMcp {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_file(&self.addr_file);
        let _ = std::fs::remove_file(&self.log_path);
    }
}

/// Launch the mock HTTP MCP server serving one resource at `uri`, at
/// 2025-11-25. `emit` controls the post-subscribe `resources/updated` push on
/// the GET SSE stream. Blocks until the mock has bound and announced its
/// address (so agentd can connect immediately).
pub fn spawn_mock_mcp(uri: &str, emit: bool) -> MockMcp {
    spawn_mock_mcp_at("2025-11-25", uri, emit)
}

/// [`spawn_mock_mcp`] speaking `protocol_version`: "2025-11-25" (the
/// `initialize` handshake and a session) or "2026-07-28" (`server/discover`,
/// every request held to the revision's rules, subscriptions as
/// `subscriptions/listen` streams).
pub fn spawn_mock_mcp_at(protocol_version: &str, uri: &str, emit: bool) -> MockMcp {
    spawn_mock_mcp_with(protocol_version, uri, emit, &[])
}

/// [`spawn_mock_mcp_at`] with more of the mock's flags (`--events none`).
pub fn spawn_mock_mcp_with(
    protocol_version: &str,
    uri: &str,
    emit: bool,
    extra: &[&str],
) -> MockMcp {
    let exe = env!("CARGO_BIN_EXE_agentd");
    let addr_file = unique_path("mock-mcp", "addr");
    let _ = std::fs::remove_file(&addr_file);
    let mut args = vec![
        "--internal-mock-mcp-http".to_string(),
        addr_file.clone(),
        uri.to_string(),
        "--protocol-version".to_string(),
        protocol_version.to_string(),
    ];
    if !emit {
        args.push("--no-emit".to_string());
    }
    args.extend(extra.iter().map(|a| a.to_string()));
    let log_path = unique_path("mock-mcp", "log");
    let log = std::fs::File::create(&log_path).expect("mock log");
    let child = Command::new(exe)
        .args(&args)
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .expect("spawn mock http mcp");
    let addr = read_addr_file(&addr_file);
    MockMcp {
        child,
        addr_file,
        addr,
        log_path,
        protocol_version: protocol_version.to_string(),
    }
}

/// Serve the mock with `opts` on a thread of this test process, for a variant
/// no command-line flag reaches (subscriptions off, listens closed at once).
/// Returns its bare `http://<addr>` endpoint once it is bound. Its `MOCK_*`
/// lines go to this process's stderr.
pub fn mock_in_thread(opts: agentd::mcp::mock_http::Options) -> String {
    let addr_file = unique_path("mock-thread", "addr");
    let _ = std::fs::remove_file(&addr_file);
    let thread_file = addr_file.clone();
    std::thread::spawn(move || agentd::mcp::mock_http::run_with(&thread_file, &opts));
    let addr = read_addr_file(&addr_file);
    let _ = std::fs::remove_file(&addr_file);
    format!("http://{addr}")
}

/// Call the mock's own tool `tool` with `args` at `endpoint`, as an operator's
/// script would, and return its structured result. At 2026-07-28 the request
/// carries what the revision requires of every request — the
/// `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` headers and the `_meta`
/// beside them — so a control call is never what the mock refuses; at
/// 2025-11-25 it carries no session, which the mock serves. Asserts the mock
/// answered 200.
pub fn mock_control(endpoint: &str, protocol_version: &str, tool: &str, args: Value) -> Value {
    let addr = endpoint
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or_default();
    let mut params = json!({"name": tool, "arguments": args});
    let mut head = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\n"
    );
    if protocol_version == "2026-07-28" {
        params["_meta"] = json!({
            "io.modelcontextprotocol/protocolVersion": protocol_version,
            "io.modelcontextprotocol/clientInfo": {"name": "agentd-e2e", "version": "0"},
            "io.modelcontextprotocol/clientCapabilities": {}
        });
        head.push_str(&format!(
            "MCP-Protocol-Version: {protocol_version}\r\nMcp-Method: tools/call\r\nMcp-Name: {tool}\r\n"
        ));
    }
    let body =
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}).to_string();
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    let mut s = TcpStream::connect(addr).unwrap_or_else(|e| panic!("dial mock {addr}: {e}"));
    s.set_read_timeout(Some(Duration::from_secs(60))).ok();
    s.write_all(head.as_bytes())
        .and_then(|()| s.write_all(body.as_bytes()))
        .expect("send to mock");
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let reply = parse_reply(&raw);
    assert_eq!(reply.status, 200, "mock tool {tool}: {reply:?}");
    let v = reply.json();
    assert!(
        v["result"]["isError"] != true,
        "mock tool {tool} failed: {v}"
    );
    v["result"]["structuredContent"].clone()
}

/// A loopback TCP port nothing holds, for something the test then tells to
/// listen on it.
///
/// Not one the kernel picks for `bind :0`: a port read back that way and
/// released returns to the ephemeral pool, where any socket on the host — a
/// test running beside this one asking for its own port, a launcher's
/// `--port 0`, the source port of an outgoing connection — can be handed it
/// before the daemon binds. The daemon then fails with `Address already in
/// use`, and the test talks to whatever got the port instead. So ports come
/// from below the ephemeral range, which the kernel never hands out on its
/// own. Each process claims blocks of them ([`claim_ports`]) and hands a port
/// out once, so no test is given a port another test was given, however long
/// that one takes to listen on it or means it to stay dead.
pub fn free_port() -> u16 {
    const LOW: u16 = 10_000;
    const BLOCK: u16 = 32;
    // The claims, held until this process ends, and what is left of the last.
    type Held = (Vec<std::os::unix::net::UnixDatagram>, std::ops::Range<u16>);
    static HELD: std::sync::Mutex<Held> = std::sync::Mutex::new((Vec::new(), 0..0));
    let high = ephemeral_low() as u16;
    let blocks = (high.saturating_sub(LOW)) / BLOCK;
    assert!(
        blocks > 30,
        "the ephemeral port range starts at {high}: no room below it for test ports"
    );
    let mut held = HELD.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        if let Some(port) = held.1.find(|p| port_is_free(*p)) {
            return port;
        }
        // Another block: the first one, from an offset the pid picks, that no
        // process holds.
        let start = std::process::id() % u32::from(blocks);
        let (claim, first) = (0..u32::from(blocks))
            .map(|n| LOW + ((start + n) % u32::from(blocks)) as u16 * BLOCK)
            .find_map(|first| Some((claim_ports(first)?, first)))
            .unwrap_or_else(|| panic!("every block of ports in {LOW}..{high} is claimed"));
        held.0.push(claim);
        held.1 = first..first + BLOCK;
    }
}

/// Claim the block of ports that starts at `first`, for as long as the result
/// lives: a name in the abstract socket namespace, which every process that
/// shares this host's ports shares too, and which the kernel gives back when
/// the process ends. `None` when another claim holds it.
pub fn claim_ports(first: u16) -> Option<std::os::unix::net::UnixDatagram> {
    use std::os::linux::net::SocketAddrExt;
    let name =
        std::os::unix::net::SocketAddr::from_abstract_name(format!("agentd-test-ports-{first}"))
            .expect("an abstract name");
    match std::os::unix::net::UnixDatagram::bind_addr(&name) {
        Ok(claim) => Some(claim),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => None,
        Err(e) => panic!("claim ports {first}..: {e}"),
    }
}

/// Whether nothing listens on this loopback port. It binds and never listens:
/// a probe that listened would accept a connection, and a test beside this one
/// waiting for its own daemon there would take that for the daemon.
pub fn port_is_free(port: u16) -> bool {
    // SAFETY: plain socket calls on a descriptor this function owns, with an
    // address and an option value that outlive them.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
        // As the daemon's own bind does, so a port in TIME_WAIT is free.
        let on: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&raw const on).cast(),
            size_of_val(&on) as libc::socklen_t,
        );
        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = port.to_be();
        addr.sin_addr.s_addr = u32::from(std::net::Ipv4Addr::LOCALHOST).to_be();
        let bound = libc::bind(
            fd,
            (&raw const addr).cast(),
            size_of_val(&addr) as libc::socklen_t,
        ) == 0;
        libc::close(fd);
        bound
    }
}

/// The lowest port the kernel picks on its own. Linux says in procfs; the
/// default elsewhere (the BSDs, macOS: 49152) starts no lower than Linux's.
pub fn ephemeral_low() -> u64 {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|r| r.split_whitespace().next()?.parse().ok())
        .unwrap_or(32_768)
}

/// A unique path under the temp dir (per-process + per-call), for addr-files
/// and other per-test artifacts.
pub fn unique_path(tag: &str, ext: &str) -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir();
    dir.join(format!("agentd-{tag}-{}-{n}.{ext}", std::process::id()))
        .to_string_lossy()
        .into_owned()
}

/// Block until `path` exists (the mock has bound + announced), then return the
/// `host:port` address it carries.
pub fn read_addr_file(path: &str) -> String {
    wait_for_file(path);
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("read mock addr-file {path}: {e}"))
        .trim()
        .to_string()
}

/// Block until `path` exists (bounded).
pub fn wait_for_file(path: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !std::path::Path::new(path).exists() {
        assert!(
            Instant::now() < deadline,
            "mock addr-file never appeared: {path}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The A2A authority a daemon ACTUALLY bound, read from its telemetry.
///
/// `a2a.listen` refuses port 0, so a test hands the daemon a probed free port
/// — and must learn here whether the daemon got it: under parallel load
/// another process can take that port in the gap, and a bare connect then
/// talks to a stranger's listener (or to nothing). The daemon logs the bound
/// authority on its `a2a.listen` line, which is the only race-free source.
pub fn wait_a2a_bound(stderr_path: &str) -> String {
    try_a2a_bound(stderr_path, Duration::from_secs(20)).unwrap_or_else(|| {
        let log = std::fs::read_to_string(stderr_path).unwrap_or_default();
        panic!("no a2a.listen line; daemon stderr:\n{log}")
    })
}

/// [`wait_a2a_bound`] that gives up instead of panicking — a caller retrying a
/// stolen port needs to distinguish "not yet" from "this daemon is dead".
pub fn try_a2a_bound(stderr_path: &str, timeout: Duration) -> Option<String> {
    try_bound(stderr_path, "a2a.listen", timeout)
}

/// The authority a daemon's listener ACTUALLY bound, from the `bound` field of
/// its `event` line (`a2a.listen`, `webhooks.listen`); `None` once the daemon
/// has exited or the timeout passes.
pub fn try_bound(stderr_path: &str, event: &str, timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout;
    let quoted = format!("\"{event}\"");
    loop {
        if let Ok(log) = std::fs::read_to_string(stderr_path) {
            for line in log.lines().rev() {
                if !line.contains(&quoted) {
                    continue;
                }
                if let Some(rest) = line.split("\"bound\":\"").nth(1)
                    && let Some(addr) = rest.split('"').next()
                {
                    return Some(addr.to_string());
                }
            }
            // A daemon whose bind lost the race exits at once — do not wait out
            // the whole timeout for a process that is already gone. Keyed on
            // the exit, not on the text `a2a.listen:`: a no-credential
            // loopback daemon logs a `config.warning` starting with exactly
            // that, before it binds, and reading it as a failed bind made a
            // healthy daemon look dead whenever the poll landed in between.
            if log.contains("\"proc.exit\"") || log.contains("\"config.invalid\"") {
                return None;
            }
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Spawn a test's daemon on a probed free port and return it with the A2A
/// authority it CONFIRMED binding, once it is ready to answer.
///
/// `attempt(port)` writes a config listening on `port`, spawns the daemon and
/// returns it with the path of its stderr log. The probe→bind gap is a real
/// race under parallel load — another process can take the port — so the
/// authority comes from the daemon's own `a2a.listen` line, never from the
/// probe, and a daemon whose bind lost is dropped (its `Drop` stops it) and
/// retried on a fresh port. A bare connect would instead talk to whoever holds
/// the port. Ready means `proc.ready` too: the listener binds before the
/// workflow registry is populated, so a request can otherwise arrive before
/// the start node or workflow it names exists. The config must log at `info`,
/// where both lines are written.
pub fn spawn_bound<D>(attempt: impl FnMut(u16) -> (D, String)) -> (D, String) {
    spawn_listener_bound("a2a.listen", attempt)
}

/// [`spawn_bound`] for a daemon whose listener under test is another one —
/// `webhooks.listen` — named by its bind line's event.
pub fn spawn_listener_bound<D>(
    event: &str,
    mut attempt: impl FnMut(u16) -> (D, String),
) -> (D, String) {
    let mut last = String::new();
    for _ in 0..5 {
        let (daemon, stderr_path) = attempt(free_port());
        if let Some(addr) = try_bound(&stderr_path, event, Duration::from_secs(20)) {
            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
                if log.contains("\"event\":\"proc.ready\"") {
                    return (daemon, addr);
                }
                assert!(
                    Instant::now() < deadline && !log.contains("\"proc.exit\""),
                    "the daemon bound {addr} but never became ready; stderr:\n{log}"
                );
                std::thread::sleep(Duration::from_millis(25));
            }
        }
        last = std::fs::read_to_string(&stderr_path).unwrap_or_default();
        drop(daemon);
    }
    panic!("the daemon never bound its {event} listener (5 attempts); last stderr:\n{last}")
}

// ── The A2A client harness ──────────────────────────────────────────────────
//
// Every e2e test that talks to the listener goes through here, so the request
// shape the specification asks for is written ONCE: the `A2A-Version` header,
// `ROLE_USER`, an explicit `returnImmediately`, a command marked as the
// extension it belongs to — because a suite whose tests each spell the request
// their own way ends up green against a server that accepts shapes no real
// client sends. `harness_guard.rs` holds the line: it proves the helpers send
// the spec's shape, and that no test builds a request any other way.

/// The `A2A-Version` every request carries: the protocol version the listener
/// answers, from the one constant the listener's gate and the card read.
/// `harness_guard` pins it to the spec's literal, so a drift in the constant
/// fails there rather than passing here unnoticed.
pub const A2A_VERSION: &str = agentd::runtime::surface::A2A_PROTOCOL_VERSION;

/// How long a plain request may take. A blocking `SendMessage` holds the
/// connection until its task settles, which is a model turn on a loaded runner.
const REQUEST_BUDGET: Duration = Duration::from_secs(130);

/// One HTTP response, read until the server closed the connection.
#[derive(Debug, Clone)]
pub struct HttpReply {
    pub status: u16,
    /// Header names lowercased, values as sent, in the order they arrived.
    pub headers: Vec<(String, String)>,
    /// The raw body. An SSE body is kept as the wire has it, so a test can ask
    /// whether any `data:` frame arrived at all.
    pub body: String,
}

impl HttpReply {
    /// The value of header `name` (any case), if the response carried it.
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    }

    /// The body as JSON, panicking with the whole response when it is not.
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body)
            .unwrap_or_else(|e| panic!("non-JSON reply ({e}): {} {:?}", self.status, self.body))
    }
}

/// The request line and headers of one POST to `/`. The ONE place a harness
/// request head is written, so no helper can leave out the version or the
/// content type — except by naming it in `omit`, which only a suite proving
/// the listener refuses such a request does.
fn post_head(body_len: usize, omit: &[&str], extra: &[(&str, &str)]) -> String {
    let mut head = String::from("POST / HTTP/1.1\r\nHost: x\r\n");
    for (k, v) in [
        ("Content-Type", "application/json"),
        ("A2A-Version", A2A_VERSION),
    ] {
        if !omit.iter().any(|o| o.eq_ignore_ascii_case(k)) {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    head.push_str(&format!(
        "Content-Length: {body_len}\r\nConnection: close\r\n"
    ));
    for (k, v) in extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    head
}

fn parse_reply(raw: &[u8]) -> HttpReply {
    let text = String::from_utf8_lossy(raw).into_owned();
    let (head, body) = match text.find("\r\n\r\n") {
        Some(i) => (&text[..i], text[i + 4..].to_string()),
        None => (text.as_str(), String::new()),
    };
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    HttpReply {
        status,
        headers,
        body,
    }
}

/// POST `body` and read until the connection closes, `budget` runs out, or
/// `done` says the bytes so far already answer the question. A transport
/// failure is an `Err`, because for some suites "the listener hung up" IS the
/// finding.
fn exchange(
    addr: &str,
    body: &str,
    extra: &[(&str, &str)],
    budget: Duration,
    done: &dyn Fn(&[u8]) -> bool,
) -> Result<HttpReply, String> {
    send_and_read(addr, &post_head(body.len(), &[], extra), body, budget, done)
}

/// Write `head` and `body`, then read as [`exchange`] describes.
fn send_and_read(
    addr: &str,
    head: &str,
    body: &str,
    budget: Duration,
    done: &dyn Fn(&[u8]) -> bool,
) -> Result<HttpReply, String> {
    let mut s = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    // A short poll rather than one long timeout, so `budget` bounds the whole
    // read and a stream that never ends still returns what it sent.
    s.set_read_timeout(Some(Duration::from_millis(200))).ok();
    s.write_all(head.as_bytes())
        .and_then(|()| s.write_all(body.as_bytes()))
        .and_then(|()| s.flush())
        .map_err(|e| format!("write request: {e}"))?;
    let deadline = Instant::now() + budget;
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    while Instant::now() < deadline {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if done(&raw) {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => return Err(format!("read reply: {e}")),
        }
    }
    if raw.is_empty() {
        return Err("the listener closed the connection without a response".into());
    }
    Ok(parse_reply(&raw))
}

/// POST a JSON-RPC body to a listener served over TLS at `origin`
/// (`https://host:port`), with the spec's headers plus `extra`, trusting the
/// CA the test process installed: its JSON-RPC envelope.
#[cfg(feature = "oauth")]
pub fn a2a_post_tls(origin: &str, body: &str, extra: &[(&str, &str)]) -> Value {
    let mut headers = vec![
        ("Content-Type", "application/json"),
        ("A2A-Version", A2A_VERSION),
    ];
    headers.extend_from_slice(extra);
    let r = agentd::auth::http::send(
        "POST",
        &format!("{origin}/"),
        &headers,
        body.as_bytes(),
        REQUEST_BUDGET,
        agentd::auth::http::Dial::Named,
    )
    .unwrap_or_else(|e| panic!("POST to {origin}: {e}"));
    serde_json::from_slice(&r.body).unwrap_or_else(|e| {
        panic!(
            "non-JSON reply ({e}): {} {:?}",
            r.status,
            String::from_utf8_lossy(&r.body)
        )
    })
}

/// A JSON-RPC call to a listener served over TLS at `origin`.
#[cfg(feature = "oauth")]
pub fn rpc_tls(origin: &str, id: i64, method: &str, params: Value) -> Value {
    a2a_post_tls(origin, &rpc_body(id, method, params), &[])
}

/// POST a JSON-RPC body to the listener with the spec's headers plus `extra`.
pub fn a2a_post(addr: &str, body: &str, extra: &[(&str, &str)]) -> HttpReply {
    try_a2a_post(addr, body, extra).unwrap_or_else(|e| panic!("POST to {addr}: {e}"))
}

/// [`a2a_post`] that reports a transport failure instead of panicking.
pub fn try_a2a_post(addr: &str, body: &str, extra: &[(&str, &str)]) -> Result<HttpReply, String> {
    exchange(addr, body, extra, REQUEST_BUDGET, &|_| false)
}

/// [`a2a_post`] WITHOUT the headers named in `omit` (`Content-Type`,
/// `A2A-Version`). No client should send such a request; this is for the suite
/// proving the listener refuses one.
pub fn a2a_post_omitting(
    addr: &str,
    body: &str,
    omit: &[&str],
    extra: &[(&str, &str)],
) -> HttpReply {
    send_and_read(
        addr,
        &post_head(body.len(), omit, extra),
        body,
        REQUEST_BUDGET,
        &|_| false,
    )
    .unwrap_or_else(|e| panic!("POST to {addr}: {e}"))
}

/// A plain GET of `path`, whatever it answers.
pub fn http_get(addr: &str, path: &str) -> HttpReply {
    let head = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    send_and_read(addr, &head, "", Duration::from_secs(30), &|_| false)
        .unwrap_or_else(|e| panic!("GET {path} from {addr}: {e}"))
}

/// [`a2a_post`] bounded by `budget`, returning as soon as one SSE frame has
/// arrived. For a stream that may never end: the question is whether anything
/// was delivered at all, and the first frame answers it.
pub fn a2a_post_within(
    addr: &str,
    body: &str,
    extra: &[(&str, &str)],
    budget: Duration,
) -> HttpReply {
    exchange(addr, body, extra, budget, &|raw| {
        raw.windows(6).any(|w| w == b"\ndata:")
    })
    .unwrap_or_else(|e| panic!("POST to {addr}: {e}"))
}

/// POST and hand back the open connection, for a caller that reads an SSE
/// stream line by line as it arrives.
pub fn a2a_open(
    addr: &str,
    body: &str,
    extra: &[(&str, &str)],
    read_timeout: Duration,
) -> BufReader<TcpStream> {
    let mut s = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect {addr}: {e}"));
    s.set_read_timeout(Some(read_timeout)).ok();
    s.write_all(post_head(body.len(), &[], extra).as_bytes())
        .unwrap();
    s.write_all(body.as_bytes()).unwrap();
    s.flush().unwrap();
    BufReader::new(s)
}

/// A JSON-RPC request envelope.
pub fn rpc_body(id: i64, method: &str, params: Value) -> String {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string()
}

/// A JSON-RPC call; returns the whole envelope — result or error.
pub fn rpc(addr: &str, id: i64, method: &str, params: Value) -> Value {
    a2a_post(addr, &rpc_body(id, method, params), &[]).json()
}

/// [`rpc`] presenting `bearer` as the caller's credential.
pub fn rpc_as(addr: &str, bearer: &str, id: i64, method: &str, params: Value) -> Value {
    let auth = format!("Bearer {bearer}");
    a2a_post(
        addr,
        &rpc_body(id, method, params),
        &[("Authorization", &auth)],
    )
    .json()
}

/// A JSON-RPC call that must succeed; returns its `result`.
pub fn rpc_result(addr: &str, id: i64, method: &str, params: Value) -> Value {
    let v = rpc(addr, id, method, params);
    assert!(v.get("error").is_none(), "A2A rpc error for {method}: {v}");
    v["result"].clone()
}

/// A JSON-RPC call that must fail; returns `(code, message)`.
pub fn rpc_error(addr: &str, id: i64, method: &str, params: Value) -> (i64, String) {
    error_of(&rpc(addr, id, method, params))
}

/// `(code, message)` of an envelope that must be an error.
pub fn error_of(v: &Value) -> (i64, String) {
    let e = v
        .get("error")
        .unwrap_or_else(|| panic!("expected an error: {v}"));
    (
        e["code"].as_i64().unwrap_or(0),
        e["message"].as_str().unwrap_or("").to_string(),
    )
}

/// The public agent card, read the way the spec publishes it: an
/// unauthenticated GET of the well-known path, not a JSON-RPC method.
pub fn get_card(addr: &str) -> Value {
    let mut s = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect {addr}: {e}"));
    s.set_read_timeout(Some(Duration::from_secs(30))).ok();
    s.write_all(
        b"GET /.well-known/agent-card.json HTTP/1.1\r\nHost: x\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).ok();
    let reply = parse_reply(&raw);
    assert_eq!(reply.status, 200, "GET agent-card.json: {reply:?}");
    reply.json()
}

/// The JSON-RPC method of the observation feed: the events extension's, read
/// from the daemon's own constant, so the suite calls it by the name the route
/// table serves.
pub fn feed_method() -> &'static str {
    agentd::runtime::surface::EVENTS_METHOD
}

/// The `A2A-Extensions` value a display client opens the feed with: the
/// events extension, without which the method is refused, and the task
/// annotations its `task` events carry only when activated.
pub fn feed_extensions() -> String {
    use agentd::runtime::surface::{EVENTS_EXTENSION, TASK_ANNOTATIONS_EXTENSION};
    format!("{EVENTS_EXTENSION}, {TASK_ANNOTATIONS_EXTENSION}")
}

/// Open the observation feed from `from_seq`, activating [`feed_extensions`];
/// the caller reads SSE lines.
pub fn subscribe_feed(addr: &str, from_seq: u64, read_timeout: Duration) -> BufReader<TcpStream> {
    let body = rpc_body(77, feed_method(), json!({"fromSeq": from_seq}));
    a2a_open(
        addr,
        &body,
        &[("A2A-Extensions", &feed_extensions())],
        read_timeout,
    )
}

/// [`rpc`] activating `extensions` with the `A2A-Extensions` header — a task
/// read that should carry the task-annotations facts, say.
pub fn rpc_activating(
    addr: &str,
    id: i64,
    method: &str,
    params: Value,
    extensions: &[&str],
) -> Value {
    a2a_post(
        addr,
        &rpc_body(id, method, params),
        &[("A2A-Extensions", &extensions.join(", "))],
    )
    .json()
}

/// Every SSE `data:` payload on `reader` that parses as JSON, until the stream
/// ends or its read timeout fires, each handed to `each`; stops when `each`
/// returns `false`.
pub fn read_frames(reader: &mut BufReader<TcpStream>, mut each: impl FnMut(Value) -> bool) {
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if let Some(data) = line.strip_prefix("data:")
            && let Ok(v) = serde_json::from_str::<Value>(data.trim())
            && !each(v)
        {
            return;
        }
    }
}

/// A fresh `messageId`: a message id names one message, so no two sends share
/// one, even across the daemons a test restarts.
fn message_id() -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    format!(
        "m-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )
}

/// A `SendMessage` in the shape the specification gives it.
///
/// The role is `ROLE_USER` and `returnImmediately` is always stated, never
/// left to the server's default. A command is a DataPart under `agentd`, and
/// it is MARKED: the message lists the command extension in `extensions`, and
/// the request activates it with the `A2A-Extensions` header — which is what a
/// client that read the card would send.
#[derive(Debug, Clone)]
pub struct SendMessage {
    message: Value,
    command: bool,
    return_immediately: bool,
    streaming: bool,
    bearer: Option<String>,
    /// Headers beyond the ones the spec's shape needs — a W3C `traceparent`.
    extra: Vec<(String, String)>,
}

impl SendMessage {
    /// A natural-language message.
    pub fn text(text: &str) -> Self {
        Self::of(json!([{"text": text}]), false)
    }

    /// A core A2A message of one DataPart, `data`, and no extension: what a
    /// client that speaks none of agentd's sends with structured content.
    pub fn data(data: Value) -> Self {
        Self::of(
            json!([{"data": data, "mediaType": "application/json"}]),
            false,
        )
    }

    /// A core A2A message of exactly `parts` — the Structured Input parts a
    /// client tags its answers with, say. Never a command: use
    /// [`Self::command`] for that.
    pub fn parts(parts: Value) -> Self {
        Self::of(parts, false)
    }

    /// A command: `op` with `args` merged beside it.
    pub fn command(op: &str, args: Value) -> Self {
        let mut data = json!({"op": op});
        if let (Value::Object(d), Value::Object(a)) = (&mut data, args) {
            d.extend(a);
        }
        let mut s = Self::of(json!([{"data": {"agentd": data}}]), true);
        s.message["extensions"] = json!([agentd::runtime::surface::COMMAND_EXTENSION]);
        s
    }

    fn of(parts: Value, command: bool) -> Self {
        Self {
            message: json!({"role": "ROLE_USER", "messageId": message_id(), "parts": parts}),
            command,
            return_immediately: false,
            streaming: false,
            bearer: None,
            extra: Vec::new(),
        }
    }

    /// Continue the task `id` (a reply to a gate, say).
    pub fn task(mut self, id: &str) -> Self {
        self.message["taskId"] = json!(id);
        self
    }

    /// Send within the conversation `id`.
    pub fn context(mut self, id: &str) -> Self {
        self.message["contextId"] = json!(id);
        self
    }

    /// Answer as soon as the task exists rather than when it settles.
    pub fn return_immediately(mut self) -> Self {
        self.return_immediately = true;
        self
    }

    /// Send as `SendStreamingMessage`.
    pub fn streaming(mut self) -> Self {
        self.streaming = true;
        self
    }

    /// Present `bearer` as the caller's credential.
    pub fn bearer(mut self, bearer: &str) -> Self {
        self.bearer = Some(bearer.to_string());
        self
    }

    /// Send the header `name: value` too — a W3C `traceparent`, say.
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.extra.push((name.to_string(), value.to_string()));
        self
    }

    /// Set the message's `metadata`.
    pub fn metadata(mut self, metadata: Value) -> Self {
        self.message["metadata"] = metadata;
        self
    }

    pub fn method(&self) -> &'static str {
        if self.streaming {
            "SendStreamingMessage"
        } else {
            "SendMessage"
        }
    }

    /// The `params` of the request.
    pub fn params(&self) -> Value {
        json!({
            "message": self.message,
            "configuration": {"returnImmediately": self.return_immediately},
        })
    }

    /// The headers the request carries beyond the ones every request does.
    pub fn headers(&self) -> Vec<(String, String)> {
        let mut h = Vec::new();
        if self.command {
            h.push((
                "A2A-Extensions".to_string(),
                agentd::runtime::surface::COMMAND_EXTENSION.to_string(),
            ));
        }
        if let Some(b) = &self.bearer {
            h.push(("Authorization".to_string(), format!("Bearer {b}")));
        }
        h.extend(self.extra.iter().cloned());
        h
    }

    /// The whole JSON-RPC request body.
    pub fn body(&self, id: i64) -> String {
        rpc_body(id, self.method(), self.params())
    }

    /// Send, returning the raw response.
    pub fn post_raw(&self, addr: &str) -> HttpReply {
        self.try_post_raw(addr)
            .unwrap_or_else(|e| panic!("{} to {addr}: {e}", self.method()))
    }

    /// [`Self::post_raw`] that reports a transport failure instead of panicking.
    pub fn try_post_raw(&self, addr: &str) -> Result<HttpReply, String> {
        let headers = self.headers();
        let extra: Vec<(&str, &str)> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        try_a2a_post(addr, &self.body(1), &extra)
    }

    /// Send, returning the JSON-RPC envelope — result or error.
    pub fn post(&self, addr: &str) -> Value {
        self.post_raw(addr).json()
    }

    /// [`Self::post`] to a listener served over TLS at `origin`.
    #[cfg(feature = "oauth")]
    pub fn post_tls(&self, origin: &str) -> Value {
        let headers = self.headers();
        let extra: Vec<(&str, &str)> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        a2a_post_tls(origin, &self.body(1), &extra)
    }

    /// Send a request that must succeed; returns its `result`.
    pub fn result(&self, addr: &str) -> Value {
        let v = self.post(addr);
        assert!(v.get("error").is_none(), "{} error: {v}", self.method());
        v["result"].clone()
    }
}

/// A call of an operator method — `agentd.operator/<op>`, its params the
/// op's arguments — in the shape the operator extension gives it: the
/// request activates the extension with the `A2A-Extensions` header, which
/// is what a client that read the card would send. A read's `result` is its
/// document; work's is the Task it created.
#[derive(Debug, Clone)]
pub struct OperatorCall {
    op: String,
    args: Value,
    bearer: Option<String>,
    /// The extensions the request activates: the operator extension unless
    /// a test says otherwise.
    extensions: Vec<String>,
    extra: Vec<(String, String)>,
}

#[allow(dead_code)]
impl OperatorCall {
    pub fn new(op: &str, args: Value) -> Self {
        Self {
            op: op.to_string(),
            args,
            bearer: None,
            extensions: vec![agentd::runtime::surface::OPERATOR_EXTENSION.to_string()],
            extra: Vec::new(),
        }
    }

    /// Present `bearer` as the caller's credential.
    pub fn bearer(mut self, bearer: &str) -> Self {
        self.bearer = Some(bearer.to_string());
        self
    }

    /// Activate `extensions` instead of the operator extension alone.
    pub fn activating(mut self, extensions: &[&str]) -> Self {
        self.extensions = extensions.iter().map(|e| (*e).to_string()).collect();
        self
    }

    /// Send the header `name: value` too.
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.extra.push((name.to_string(), value.to_string()));
        self
    }

    pub fn method(&self) -> String {
        agentd::runtime::surface::operator_method(&self.op)
    }

    pub fn body(&self, id: i64) -> String {
        rpc_body(id, &self.method(), self.args.clone())
    }

    pub fn headers(&self) -> Vec<(String, String)> {
        let mut h = Vec::new();
        if !self.extensions.is_empty() {
            h.push(("A2A-Extensions".to_string(), self.extensions.join(", ")));
        }
        if let Some(b) = &self.bearer {
            h.push(("Authorization".to_string(), format!("Bearer {b}")));
        }
        h.extend(self.extra.iter().cloned());
        h
    }

    pub fn post_raw(&self, addr: &str) -> HttpReply {
        let headers = self.headers();
        let extra: Vec<(&str, &str)> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        try_a2a_post(addr, &self.body(1), &extra)
            .unwrap_or_else(|e| panic!("{} to {addr}: {e}", self.method()))
    }

    /// Call, returning the JSON-RPC envelope — result or error.
    pub fn post(&self, addr: &str) -> Value {
        self.post_raw(addr).json()
    }

    /// [`Self::post`] to a listener served over TLS at `origin`.
    #[cfg(feature = "oauth")]
    pub fn post_tls(&self, origin: &str) -> Value {
        let headers = self.headers();
        let extra: Vec<(&str, &str)> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        a2a_post_tls(origin, &self.body(1), &extra)
    }

    /// Call a method that must succeed; returns its `result`.
    pub fn result(&self, addr: &str) -> Value {
        let v = self.post(addr);
        assert!(v.get("error").is_none(), "{} error: {v}", self.method());
        v["result"].clone()
    }
}

/// Whether `op` is an operator op: one the operator extension carries as its
/// method, rather than a command DataPart.
#[allow(dead_code)]
pub fn is_operator_op(op: &str) -> bool {
    agentd::runtime::surface::operator_op_of(&agentd::runtime::surface::operator_method(op))
        .is_some()
}

/// Whether `v` is an A2A `Task`: an id, a contextId and a status whose state
/// is a TaskState — which no op's document is.
#[allow(dead_code)]
pub fn is_task(v: &Value) -> bool {
    v["id"].is_string()
        && v["contextId"].is_string()
        && v["status"]["state"]
            .as_str()
            .is_some_and(|s| s.starts_with("TASK_STATE_"))
}

/// The Task an op's answer carries: an operator method's `result`, or a
/// command's `{task}`.
#[allow(dead_code)]
pub fn task_of(v: &Value) -> Value {
    let r = &v["result"];
    if is_task(r) {
        r.clone()
    } else {
        r["task"].clone()
    }
}

/// The document an op answered with, however its extension carries it: an
/// operator read's `result`, a command read's Message DataPart, or the data
/// of the result artifact of the Task work completed.
#[allow(dead_code)]
pub fn answer_of(v: &Value) -> Value {
    let r = &v["result"];
    if let Some(doc) = r["message"]["parts"][0].get("data") {
        return doc.clone();
    }
    let task = if is_task(r) { r } else { &r["task"] };
    if task.is_object() {
        let want = format!("{}.result", task["id"].as_str().unwrap_or_default());
        return task["artifacts"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|a| a["artifactId"] == want.as_str())
            .or_else(|| task["artifacts"].get(0))
            .map(|a| a["parts"][0]["data"].clone())
            .unwrap_or(Value::Null);
    }
    r.clone()
}

/// Call operator op `op` with `args`; returns the envelope.
#[allow(dead_code)]
pub fn operator(addr: &str, op: &str, args: Value) -> Value {
    OperatorCall::new(op, args).post(addr)
}

/// [`operator`] presenting `bearer`.
#[allow(dead_code)]
pub fn operator_as(addr: &str, bearer: &str, op: &str, args: Value) -> Value {
    OperatorCall::new(op, args).bearer(bearer).post(addr)
}

/// Send `text` and wait for the task to settle; returns the envelope.
pub fn send_text(addr: &str, text: &str) -> Value {
    SendMessage::text(text).post(addr)
}

/// Run the command `op` with `args`; returns the envelope.
pub fn send_command(addr: &str, op: &str, args: Value) -> Value {
    SendMessage::command(op, args).post(addr)
}

/// Start a binary a test has just copied, retrying while the kernel says
/// it is busy. Another test thread's `fork` inherits the copy's write
/// descriptor until its own child execs, and until then executing the copy
/// fails with `ETXTBSY` — a race in the harness, not in agentd.
pub fn retry_busy<T>(mut start: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match start() {
            Err(e)
                if e.kind() == std::io::ErrorKind::ExecutableFileBusy
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            r => return r,
        }
    }
}
