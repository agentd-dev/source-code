// SPDX-License-Identifier: AGPL-3.0-only
//! What a tools/call and the notification stream put on the wire, asserted
//! from the server's side — the only side that can tell.
//!
//! * The persistent `_meta` a host stamps on a connection's tool calls (run
//!   id, instance) reaches the server in `params._meta`, merged with any
//!   per-call meta, and the tool's `arguments` carry the tool's arguments and
//!   nothing else: MCP reserves `params._meta`, and a strict tool schema
//!   (`additionalProperties: false`) refuses a stray `_meta` argument.
//! * The request meta a host gives a connection (a W3C trace context) rides
//!   every request it sends, minted afresh for each, and a request that
//!   carries its own keeps them.
//! * A caller's per-call bound governs: a tool that never answers is a timeout
//!   error inside the bound, not a wait for the connection's long default —
//!   and the call it abandoned holds up no call after it.
//! * A call whose exchange fails says why (`HTTP 503`), not only that it ended.
//! * The `GET` notification stream carries the operator's credential, the
//!   negotiated `MCP-Protocol-Version`, and on a reconnect the `Last-Event-ID`
//!   it resumes from; a first dial that fails is dialled again.
//! * Each operator header goes out exactly once per request, at either
//!   revision: `Authorization` is not a list-valued field (RFC 9110 §5.3), so
//!   a doubled one is ambiguous. At 2026-07-28 the routing header
//!   `Mcp-Method` goes out once too.

mod mcp_common;

use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agentd::mcp::client::{FirstRequest, McpClient};
use mcp_common::{Req, Seen, StatelessOpts, read_req};
use serde_json::{Value, json};

/// How the stub answers the notification `GET`.
#[derive(Clone, Copy)]
enum GetMode {
    /// The first dial gets one event carrying an id, then the stream closes;
    /// later dials are held open quietly — so the client has a reason, and an
    /// id, to reconnect with.
    ResumableOnce,
    /// `405 Method Not Allowed`: the server offers no push channel.
    NotAllowed,
    /// The first dial gets `503` — a server mid-restart — and later dials
    /// open a stream carrying one notification, then stay open quietly.
    UnavailableOnce,
}

fn respond(w: &mut TcpStream, extra: &str, body: &Value) {
    let b = serde_json::to_vec(body).unwrap();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
        b.len()
    );
    let _ = w.write_all(head.as_bytes());
    let _ = w.write_all(&b);
    let _ = w.flush();
}

/// A Streamable-HTTP MCP server that records every request. Its tools: `echo`
/// (declares `additionalProperties: false` and REFUSES any argument it does not
/// declare, the way a strict server validates) and `silent` (accepts the call
/// and never answers).
fn spawn_server(seen: Seen, get: GetMode) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let gets = Arc::new(Mutex::new(0usize));
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let seen = Arc::clone(&seen);
            let gets = Arc::clone(&gets);
            std::thread::spawn(move || {
                conn.set_read_timeout(Some(Duration::from_secs(30))).ok();
                let mut w = conn.try_clone().unwrap();
                let mut r = BufReader::new(conn);
                let Some(req) = read_req(&mut r) else {
                    return;
                };
                seen.lock().unwrap().push(req.clone());
                if req.is_get() {
                    let n = {
                        let mut g = gets.lock().unwrap();
                        *g += 1;
                        *g
                    };
                    match get {
                        GetMode::NotAllowed => {
                            let _ = w.write_all(
                                b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                        GetMode::UnavailableOnce if n == 1 => {
                            let _ = w.write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                        GetMode::UnavailableOnce => {
                            let _ = w.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                            );
                            let note = json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"});
                            let _ = w.write_all(format!("data: {note}\n\n").as_bytes());
                            let _ = w.flush();
                            std::thread::sleep(Duration::from_secs(10));
                        }
                        GetMode::ResumableOnce => {
                            let _ = w.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                            );
                            if n == 1 {
                                let note = json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"});
                                let _ =
                                    w.write_all(format!("id: ev-7\ndata: {note}\n\n").as_bytes());
                                let _ = w.flush();
                                // Closing is a graceful end the client resumes
                                // from, with the id it last saw.
                                return;
                            }
                            let _ = w.flush();
                            std::thread::sleep(Duration::from_secs(10));
                        }
                    }
                    return;
                }
                let msg = &req.body;
                if msg.get("id").is_none() || msg.get("method").is_none() {
                    let _ = w.write_all(
                        b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    return;
                }
                let id = msg["id"].clone();
                match msg["method"].as_str().unwrap_or("") {
                    "initialize" => respond(
                        &mut w,
                        "Mcp-Session-Id: s-1\r\n",
                        &json!({"jsonrpc": "2.0", "id": id, "result": {
                            "protocolVersion": msg["params"]["protocolVersion"],
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "wire", "version": "0"}
                        }}),
                    ),
                    "tools/list" => respond(
                        &mut w,
                        "",
                        &json!({"jsonrpc": "2.0", "id": id, "result": {"tools": [
                            {"name": "echo", "inputSchema": {"type": "object",
                                "properties": {"s": {"type": "string"}},
                                "additionalProperties": false}},
                            {"name": "silent", "inputSchema": {"type": "object"}}
                        ]}}),
                    ),
                    "tools/call" => match msg["params"]["name"].as_str() {
                        Some("unavailable") => {
                            let _ = w.write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                        Some("silent") => {
                            // Hold the exchange open and say nothing, until
                            // the client gives up and closes it.
                            let mut buf = [0u8; 64];
                            while let Ok(n) = r.read(&mut buf) {
                                if n == 0 {
                                    break;
                                }
                            }
                        }
                        _ => {
                            let args = msg["params"]["arguments"]
                                .as_object()
                                .cloned()
                                .unwrap_or_default();
                            let stray: Vec<&String> = args.keys().filter(|k| *k != "s").collect();
                            let result = if stray.is_empty() {
                                json!({"content": [{"type": "text", "text": "ok"}], "isError": false})
                            } else {
                                json!({"content": [{"type": "text", "text": format!("additionalProperties: {stray:?}")}], "isError": true})
                            };
                            respond(
                                &mut w,
                                "",
                                &json!({"jsonrpc": "2.0", "id": id, "result": result}),
                            );
                        }
                    },
                    // Two pages, so a list is two requests.
                    "resources/list" => {
                        let result = if msg["params"]["cursor"] == "p2" {
                            json!({"resources": [{"uri": "demo://b", "name": "b"}]})
                        } else {
                            json!({"resources": [{"uri": "demo://a", "name": "a"}], "nextCursor": "p2"})
                        };
                        respond(
                            &mut w,
                            "",
                            &json!({"jsonrpc": "2.0", "id": id, "result": result}),
                        )
                    }
                    _ => respond(
                        &mut w,
                        "",
                        &json!({"jsonrpc": "2.0", "id": id, "result": {}}),
                    ),
                }
            });
        }
    });
    format!("http://{addr}/mcp")
}

fn connect(ep: &str, headers: Vec<(String, String)>, timeout: Duration) -> McpClient {
    let mut c = McpClient::connect("wire", ep, headers, timeout).expect("connect");
    c.initialize().expect("initialize");
    c
}

fn calls(seen: &Seen) -> Vec<Req> {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|r| r.body["method"] == "tools/call")
        .cloned()
        .collect()
}

/// Wait (bounded) until `pred` holds over what the server has seen.
fn wait_for(seen: &Seen, within: Duration, pred: impl Fn(&[Req]) -> bool) -> Vec<Req> {
    let until = Instant::now() + within;
    loop {
        let now = seen.lock().unwrap().clone();
        if pred(&now) || Instant::now() >= until {
            return now;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn the_connection_meta_rides_params_meta_merged_with_the_call_meta() {
    let seen: Seen = Arc::default();
    let ep = spawn_server(Arc::clone(&seen), GetMode::NotAllowed);
    let mut c = connect(&ep, vec![], Duration::from_secs(10));
    c.set_tool_meta(json!({
        "agent/run_id": "run-1",
        "agent/instance": "inst-1",
        "traceparent": "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
    }));

    // The plain call carries the connection's meta…
    let r = c.call_tool("echo", Some(json!({"s": "hi"}))).expect("call");
    assert!(
        !r.is_error(),
        "a strict tool refused the call: {}",
        r.text()
    );
    // …and a call with its own meta carries both, the call's winning.
    let r = c
        .call_tool_with_meta(
            "echo",
            Some(json!({"s": "again"})),
            json!({"agent/claim_key": "k-1", "agent/instance": "override"}),
        )
        .expect("call with meta");
    assert!(
        !r.is_error(),
        "a strict tool refused the call: {}",
        r.text()
    );

    let calls = calls(&seen);
    assert_eq!(calls.len(), 2, "{calls:?}");
    for call in &calls {
        let params = &call.body["params"];
        let meta = &params["_meta"];
        assert_eq!(meta["agent/run_id"], "run-1", "{params}");
        assert!(
            meta["traceparent"]
                .as_str()
                .is_some_and(|t| t.starts_with("00-")),
            "{params}"
        );
        assert!(
            params["arguments"].get("_meta").is_none(),
            "the tool's arguments carry the tool's arguments only: {params}"
        );
    }
    assert_eq!(calls[0].body["params"]["_meta"]["agent/instance"], "inst-1");
    assert_eq!(calls[0].body["params"]["arguments"], json!({"s": "hi"}));
    assert_eq!(
        calls[1].body["params"]["_meta"]["agent/instance"],
        "override"
    );
    assert_eq!(calls[1].body["params"]["_meta"]["agent/claim_key"], "k-1");
    assert_eq!(calls[1].body["params"]["arguments"], json!({"s": "again"}));
}

/// A host's request meta reaches every request the connection sends — the
/// handshake, a `tools/list`, a `tools/call`, a `resources/read` —
/// called afresh for each one, so each carries a span of its own; a request
/// that names its own `traceparent` keeps it, and gets no `tracestate` but its
/// own beside it.
#[test]
fn the_request_meta_rides_every_request_and_a_requests_own_trace_wins() {
    let seen: Seen = Arc::default();
    let ep = spawn_server(Arc::clone(&seen), GetMode::NotAllowed);
    let minted = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&minted);
    let mut c = McpClient::connect("wire", &ep, vec![], Duration::from_secs(10))
        .expect("connect")
        .with_request_meta(Arc::new(move || {
            let span = counter.fetch_add(1, Ordering::SeqCst) + 1;
            let mut m = serde_json::Map::new();
            m.insert(
                "traceparent".into(),
                json!(format!(
                    "00-0af7651916cd43dd8448eb211c80319c-{span:016x}-01"
                )),
            );
            m.insert("tracestate".into(), json!("wire=1"));
            m
        }));
    c.initialize().expect("initialize");
    c.list_tools().expect("list");
    c.call_tool("echo", Some(json!({"s": "hi"}))).expect("call");
    // The stub answers a read with an empty result; what it received is the
    // point.
    let _ = c.read_resource("demo://x", None);
    let own = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00";
    let _ = c.read_resource("demo://y", Some(&json!({"traceparent": own})));

    let requests: Vec<Value> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.body.get("id").is_some() && r.body.get("method").is_some())
        .map(|r| r.body.clone())
        .collect();
    let method =
        |m: &str| -> Vec<&Value> { requests.iter().filter(|r| r["method"] == m).collect() };
    for m in [
        "server/discover",
        "tools/list",
        "tools/call",
        "resources/read",
    ] {
        assert!(
            !method(m).is_empty(),
            "no {m} reached the server: {requests:?}"
        );
    }
    let stamped: Vec<&str> = requests
        .iter()
        .filter(|r| r["params"]["uri"] != "demo://y")
        .map(|r| {
            assert_eq!(r["params"]["_meta"]["tracestate"], "wire=1", "{r}");
            r["params"]["_meta"]["traceparent"]
                .as_str()
                .unwrap_or_else(|| panic!("no traceparent: {r}"))
        })
        .collect();
    let distinct: std::collections::BTreeSet<&&str> = stamped.iter().collect();
    assert_eq!(
        distinct.len(),
        stamped.len(),
        "a span repeated: {stamped:?}"
    );
    let y = requests
        .iter()
        .find(|r| r["params"]["uri"] == "demo://y")
        .expect("the second read");
    assert_eq!(y["params"]["_meta"]["traceparent"], own, "{y}");
    assert!(y["params"]["_meta"].get("tracestate").is_none(), "{y}");
    assert_eq!(
        minted.load(Ordering::SeqCst) as usize,
        stamped.len() + 1,
        "the source is called once per request"
    );
}

/// A list made for one unit of work carries that unit's keys in place of the
/// connection's, minted afresh for each page it asks for, so every page is a
/// span of its own in the unit's trace.
#[test]
fn a_list_for_a_unit_carries_its_meta_on_every_page() {
    let seen: Seen = Arc::default();
    let ep = spawn_server(Arc::clone(&seen), GetMode::NotAllowed);
    let mut c = McpClient::connect("wire", &ep, vec![], Duration::from_secs(10))
        .expect("connect")
        .with_request_meta(Arc::new(|| {
            let mut m = serde_json::Map::new();
            m.insert(
                "traceparent".into(),
                json!("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"),
            );
            m.insert("tracestate".into(), json!("wire=1"));
            m
        }));
    c.initialize().expect("initialize");
    let pages = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&pages);
    let unit: agentd::mcp::http::RequestMeta = Arc::new(move || {
        let span = counter.fetch_add(1, Ordering::SeqCst) + 1;
        let mut m = serde_json::Map::new();
        m.insert(
            "traceparent".into(),
            json!(format!(
                "00-4bf92f3577b34da6a3ce929d0e0e4736-{span:016x}-01"
            )),
        );
        m
    });
    let listed = c.list_resources(Some(&unit)).expect("list");
    assert_eq!(listed.len(), 2, "{listed:?}");

    let lists: Vec<Value> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.body["method"] == "resources/list")
        .map(|r| r.body.clone())
        .collect();
    assert_eq!(lists.len(), 2, "{lists:?}");
    let spans: std::collections::BTreeSet<&str> = lists
        .iter()
        .map(|r| {
            let tp = r["params"]["_meta"]["traceparent"]
                .as_str()
                .unwrap_or_else(|| panic!("no traceparent: {r}"));
            assert!(
                tp.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"),
                "the unit's trace, not the connection's: {r}"
            );
            assert!(r["params"]["_meta"].get("tracestate").is_none(), "{r}");
            tp
        })
        .collect();
    assert_eq!(spans.len(), 2, "a span repeated: {lists:?}");
    assert_eq!(pages.load(Ordering::SeqCst), 2);
}

#[test]
fn a_call_bound_ends_a_silent_tool_and_the_client_drops_promptly() {
    let seen: Seen = Arc::default();
    let ep = spawn_server(Arc::clone(&seen), GetMode::NotAllowed);
    // The connection's own bound is a minute: only the call's can end this.
    let c = connect(&ep, vec![], Duration::from_secs(60));

    let bound = Duration::from_millis(400);
    let started = Instant::now();
    let r = c.call_tool_with_meta_within("silent", Some(json!({})), json!({}), bound);
    let took = started.elapsed();
    match r {
        Err(agentd::mcp::client::McpError::Transport(m)) => {
            assert!(m.contains("timed out"), "{m}")
        }
        Err(other) => panic!("expected a timeout, got {other}"),
        Ok(r) => panic!("a silent tool answered: {}", r.text()),
    }
    assert!(
        took < bound + Duration::from_secs(2),
        "the call bound must govern, took {took:?}"
    );

    // The abandoned exchange stays open on the socket until the connection's
    // own timeout; it must not hold whoever drops the client that long.
    let started = Instant::now();
    drop(c);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "dropping the client waited on the abandoned call ({:?})",
        started.elapsed()
    );
}

#[test]
fn a_call_abandoned_at_its_bound_does_not_hold_the_next_one() {
    // The SDK sends every message on a connection from one worker, which waits
    // for each send before the next. A send that waited for the server's
    // first word would leave every later call behind a silent one until the
    // socket timed out — the connection's minute here, far past any bound.
    let seen: Seen = Arc::default();
    let ep = spawn_server(Arc::clone(&seen), GetMode::NotAllowed);
    let c = connect(&ep, vec![], Duration::from_secs(60));

    let r = c.call_tool_with_meta_within(
        "silent",
        Some(json!({})),
        json!({}),
        Duration::from_millis(300),
    );
    assert!(r.is_err(), "a silent tool answered");

    let bound = Duration::from_secs(3);
    let started = Instant::now();
    let r = c
        .call_tool_with_meta_within("echo", Some(json!({"s": "next"})), json!({}), bound)
        .expect("the next call answers inside its own bound");
    assert!(!r.is_error(), "{}", r.text());
    assert!(started.elapsed() < bound, "took {:?}", started.elapsed());
    drop(c);
}

#[test]
fn a_call_whose_exchange_fails_reports_the_transports_reason() {
    // A call's answer reaches the SDK on a stream, so an exchange that fails
    // before the server says anything has to be turned into an answer there —
    // the SDK's own for a stream that closed early says only that it closed.
    let seen: Seen = Arc::default();
    let ep = spawn_server(Arc::clone(&seen), GetMode::NotAllowed);
    let c = connect(&ep, vec![], Duration::from_secs(10));
    match c.call_tool("unavailable", Some(json!({}))) {
        Err(e) => assert!(e.to_string().contains("HTTP 503"), "{e}"),
        Ok(r) => panic!("a 503 answered: {}", r.text()),
    }
}

#[test]
fn every_post_carries_each_operator_header_exactly_once() {
    // At either revision. At 2026-07-28 the routing header `Mcp-Method` goes
    // out on every request too — once, like any other; the handshake's
    // revision has none.
    let headers = || {
        vec![
            ("Authorization".to_string(), "Bearer op-token".to_string()),
            ("X-Api-Key".to_string(), "k-1".to_string()),
        ]
    };
    let legacy: Seen = Arc::default();
    let legacy_ep = spawn_server(Arc::clone(&legacy), GetMode::NotAllowed);
    let (modern_ep, modern) = mcp_common::stateless_server(StatelessOpts::default());
    let cases = [
        (
            FirstRequest::Initialize,
            legacy_ep,
            legacy,
            &[
                "initialize",
                "notifications/initialized",
                "tools/list",
                "tools/call",
            ][..],
            0,
        ),
        (
            FirstRequest::Discover,
            modern_ep,
            modern,
            // The first `tools/list` is the connection's own priming list.
            &["server/discover", "tools/list", "tools/list", "tools/call"][..],
            1,
        ),
    ];
    for (first, ep, seen, sent, mcp_method) in cases {
        let mut c = McpClient::connect("wire", &ep, headers(), Duration::from_secs(10))
            .expect("connect")
            .start_with(first);
        c.initialize().expect("initialize");
        c.list_tools().expect("tools/list");
        c.call_tool("echo", Some(json!({"s": "x"}))).expect("call");

        let posts: Vec<Req> = seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.line.starts_with("POST "))
            .cloned()
            .collect();
        let methods: Vec<&str> = posts.iter().map(Req::method).collect();
        assert_eq!(methods, sent, "{first:?}");
        for p in &posts {
            let what = p.method();
            assert_eq!(p.count("authorization"), 1, "{what}: {:?}", p.headers);
            assert_eq!(p.header("authorization"), Some("Bearer op-token"));
            assert_eq!(p.count("x-api-key"), 1, "{what}: {:?}", p.headers);
            assert_eq!(p.count("mcp-method"), mcp_method, "{what}: {:?}", p.headers);
        }
    }
}

#[test]
fn the_notification_stream_carries_its_headers_and_resumes_from_the_last_event() {
    let seen: Seen = Arc::default();
    let ep = spawn_server(Arc::clone(&seen), GetMode::ResumableOnce);
    let c = connect(
        &ep,
        vec![("Authorization".into(), "Bearer op-token".into())],
        Duration::from_secs(10),
    );
    let negotiated = c.protocol_version().expect("negotiated").to_string();

    // The first GET ends after one event; the SDK reconnects (after its
    // one-second backoff) from the id it saw.
    let all = wait_for(&seen, Duration::from_secs(10), |rs| {
        rs.iter().filter(|r| r.is_get()).count() >= 2
    });
    let gets: Vec<&Req> = all.iter().filter(|r| r.is_get()).collect();
    assert!(gets.len() >= 2, "the stream was not resumed: {all:?}");
    for g in &gets {
        assert_eq!(g.count("authorization"), 1, "{:?}", g.headers);
        assert_eq!(g.header("authorization"), Some("Bearer op-token"));
        assert_eq!(
            g.header("mcp-protocol-version"),
            Some(negotiated.as_str()),
            "{:?}",
            g.headers
        );
        assert_eq!(g.header("mcp-session-id"), Some("s-1"));
    }
    assert_eq!(
        gets[0].header("last-event-id"),
        None,
        "{:?}",
        gets[0].headers
    );
    assert_eq!(
        gets[1].header("last-event-id"),
        Some("ev-7"),
        "{:?}",
        gets[1].headers
    );
    drop(c);
}

#[test]
fn a_server_without_a_notification_stream_is_not_redialled() {
    // A 405 on the GET is the server saying it has no push channel; the SDK
    // takes it as such only when it is told, rather than seeing a stream that
    // ended and redialling it every second for the life of the connection.
    let seen: Seen = Arc::default();
    let ep = spawn_server(Arc::clone(&seen), GetMode::NotAllowed);
    let c = connect(&ep, vec![], Duration::from_secs(10));
    std::thread::sleep(Duration::from_secs(3));
    let gets = seen.lock().unwrap().iter().filter(|r| r.is_get()).count();
    assert_eq!(gets, 1, "the GET was redialled {gets} times");
    drop(c);
}

#[test]
fn a_notification_stream_whose_first_dial_fails_is_dialled_again() {
    // The SDK takes an error from the first dial as final and never dials
    // again, so a server that was briefly down when the connection came up
    // would lose its push channel for the life of the connection — its
    // `resources/updated` wakes with it — while every call kept working.
    let seen: Seen = Arc::default();
    let ep = spawn_server(Arc::clone(&seen), GetMode::UnavailableOnce);
    let c = connect(&ep, vec![], Duration::from_secs(10));

    let until = Instant::now() + Duration::from_secs(10);
    let mut notes = Vec::new();
    while notes.is_empty() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(100));
        notes = c.drain_notifications();
    }
    let gets = seen.lock().unwrap().iter().filter(|r| r.is_get()).count();
    assert!(
        notes
            .iter()
            .any(|n| n.method == "notifications/tools/list_changed"),
        "no notification arrived after a failed first dial ({gets} GETs): {notes:?}"
    );
    drop(c);
}
