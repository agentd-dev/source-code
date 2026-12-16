// SPDX-License-Identifier: AGPL-3.0-only
//! `security.post_quantum`, end to end: the daemon names its key exchange at
//! start, and with `required` its HTTPS listener agrees only a post-quantum
//! key — agentd's own client gets X25519MLKEM768, a client with no ML-KEM is
//! refused.
#![cfg(all(unix, feature = "a2a"))]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::Value;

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

/// The child, its log, and the directory both live in (kept until drop).
struct Daemon(
    Child,
    std::path::PathBuf,
    #[allow(dead_code)] tempfile::TempDir,
);

impl Daemon {
    fn log(&self) -> String {
        std::fs::read_to_string(&self.1).unwrap_or_default()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(extra: &[&str]) -> (Daemon, u16) {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let cfg = dir.path().join("agentd.yaml");
    std::fs::write(
        &cfg,
        format!(
            "agent: {{ name: pq }}\nstore: {{ kind: memory }}\n\
             intelligence: {{ endpoints: \"mock:final\", model: mock }}\n\
             a2a:\n  listen: https://127.0.0.1:{port}\n  bearer: \"{{{{secret:PQ_E2E_TOKEN}}}}\"\n\
             \x20 tls: {{ cert: \"{}\", key: \"{}\" }}\n",
            fixture("server.pem"),
            fixture("server.key")
        ),
    )
    .unwrap();
    let log = dir.path().join("agentd.log");
    let child = Command::new(env!("CARGO_BIN_EXE_agentd"))
        .args(["--config", &cfg.display().to_string()])
        .args(extra)
        .env("PQ_E2E_TOKEN", "pq-test-token")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(std::fs::File::create(&log).unwrap()))
        .spawn()
        .unwrap();
    let mut d = Daemon(child, log, dir);
    let deadline = Instant::now() + Duration::from_secs(20);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        if let Ok(Some(st)) = d.0.try_wait() {
            panic!("agentd exited {st}: {}", d.log());
        }
        assert!(Instant::now() < deadline, "agentd never bound: {}", d.log());
        std::thread::sleep(Duration::from_millis(50));
    }
    (d, port)
}

fn key_exchange(d: &Daemon) -> Value {
    d.log()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["event"] == "tls.key_exchange")
        .unwrap_or_else(|| panic!("no tls.key_exchange line: {}", d.log()))
}

fn dial(port: u16) -> TcpStream {
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).ok();
    tcp
}

/// One request over `s`; the status line's code.
fn status<S: Read + Write>(s: &mut S, port: u16) -> std::io::Result<String> {
    write!(
        s,
        "GET /.well-known/agent-card.json HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    )?;
    s.flush()?;
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    if buf.is_empty() {
        return Err(std::io::Error::other("no answer"));
    }
    Ok(String::from_utf8_lossy(&buf)
        .lines()
        .next()
        .unwrap_or_default()
        .to_string())
}

#[test]
fn the_default_prefers_the_hybrid_and_names_it() {
    let (d, port) = start(&[]);
    let k = key_exchange(&d);
    assert_eq!(k["post_quantum"], "preferred", "{k}");
    assert_eq!(k["groups"][0], "X25519MLKEM768", "{k}");
    let ca = std::fs::read(fixture("ca.pem")).unwrap();
    let mut s = agentd::net::tls::connect_with_ca(dial(port), "127.0.0.1", &ca, None).unwrap();
    assert!(status(&mut s, port).unwrap().contains("200"));
    let g = s.conn.negotiated_key_exchange_group().unwrap().name();
    assert_eq!(g, rustls::NamedGroup::X25519MLKEM768);
}

#[test]
fn required_refuses_a_client_with_no_ml_kem() {
    let (d, port) = start(&["--post-quantum", "required"]);
    let k = key_exchange(&d);
    assert_eq!(k["post_quantum"], "required", "{k}");
    assert_eq!(
        k["groups"],
        serde_json::json!(["X25519MLKEM768", "secp256r1MLKEM768"])
    );

    // agentd's own client: a hybrid key, TLS 1.3.
    let ca = std::fs::read(fixture("ca.pem")).unwrap();
    let mut s = agentd::net::tls::connect_with_ca(dial(port), "127.0.0.1", &ca, None).unwrap();
    assert!(status(&mut s, port).unwrap().contains("200"), "{}", d.log());
    assert!(agentd::net::tls::is_post_quantum(
        s.conn.negotiated_key_exchange_group().unwrap().name()
    ));

    // A client that knows only X25519 and P-256: no handshake.
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
    ];
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&ca) {
        roots.add(c.unwrap()).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn =
        rustls::ClientConnection::new(Arc::new(config), ServerName::try_from("127.0.0.1").unwrap())
            .unwrap();
    let mut classical = rustls::StreamOwned::new(conn, dial(port));
    assert!(
        status(&mut classical, port).is_err(),
        "a classical client reached a post-quantum-only listener"
    );
}

#[test]
fn an_unknown_value_is_refused_at_load() {
    let out = Command::new(env!("CARGO_BIN_EXE_agentd"))
        .args(["--validate-config", "--post-quantum", "maybe"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("maybe"));
}
