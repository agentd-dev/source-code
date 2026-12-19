// SPDX-License-Identifier: AGPL-3.0-only
//! `security.post_quantum: required`, both directions, over a real loopback
//! handshake. Its own test binary: the key exchange is process-wide and
//! set once, so nothing else in this process may dial with the default.
#![cfg(feature = "tls")]

use agentd::net::tls::{
    KeyExchange, ServerIdentity, TlsAcceptor, connect_with_ca, install_key_exchange,
    is_post_quantum, key_exchange_groups,
};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("read fixture {path}: {e}"))
}

/// A provider that knows only the classical groups: a peer with no ML-KEM.
fn classical() -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = default_provider();
    p.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1];
    Arc::new(p)
}

fn dial(port: u16) -> TcpStream {
    let tcp = TcpStream::connect(("127.0.0.1", port)).expect("tcp connect");
    tcp.set_read_timeout(Some(Duration::from_secs(5))).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).ok();
    tcp
}

/// Serve one connection with `serve`, which reports whether it echoed.
fn spawn<F: FnOnce(TcpStream) + Send + 'static>(serve: F) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept tcp");
        tcp.set_read_timeout(Some(Duration::from_secs(5))).ok();
        serve(tcp);
    });
    port
}

fn echo<S: Read + Write>(s: &mut S) -> std::io::Result<()> {
    let mut buf = [0u8; 5];
    s.read_exact(&mut buf)?;
    s.write_all(&buf)?;
    s.flush()
}

fn round_trip<S: Read + Write>(s: &mut S) -> std::io::Result<()> {
    s.write_all(b"hello")?;
    s.flush()?;
    let mut buf = [0u8; 5];
    s.read_exact(&mut buf)?;
    assert_eq!(&buf, b"hello");
    Ok(())
}

/// One test fn on purpose: the key exchange is process-wide set-once state.
#[test]
fn required_agrees_only_post_quantum_keys_in_both_directions() {
    install_key_exchange(KeyExchange::Required).expect("install");
    install_key_exchange(KeyExchange::Required).expect("the same value again is a no-op");
    assert_eq!(
        install_key_exchange(KeyExchange::Preferred)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::AlreadyExists,
        "a different value is refused — restart to change it"
    );
    assert_eq!(
        key_exchange_groups(),
        ["X25519MLKEM768", "secp256r1MLKEM768"]
    );

    // agentd to agentd: a hybrid key.
    let acceptor = Arc::new(
        TlsAcceptor::new(
            ServerIdentity::from_pem(&fixture("server.pem"), &fixture("server.key")).unwrap(),
            None,
        )
        .unwrap(),
    );
    let a = acceptor.clone();
    let port = spawn(move |tcp| {
        if let Ok(mut tls) = a.accept(tcp) {
            let _ = echo(&mut tls);
        }
    });
    let mut tls = connect_with_ca(dial(port), "127.0.0.1", &fixture("ca.pem"), None).unwrap();
    round_trip(&mut tls).expect("post-quantum round trip");
    let group = tls.conn.negotiated_key_exchange_group().unwrap().name();
    assert!(is_post_quantum(group), "{group:?}");
    assert_eq!(
        tls.conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );

    // A classical client against agentd's listener: refused.
    let a = acceptor.clone();
    let port = spawn(move |tcp| {
        if let Ok(mut tls) = a.accept(tcp) {
            let _ = echo(&mut tls);
        }
    });
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&fixture("ca.pem")) {
        roots.add(c.unwrap()).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(classical())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn =
        rustls::ClientConnection::new(Arc::new(config), ServerName::try_from("127.0.0.1").unwrap())
            .unwrap();
    let mut classical_client = rustls::StreamOwned::new(conn, dial(port));
    assert!(
        round_trip(&mut classical_client).is_err(),
        "a client with no ML-KEM must not reach a required listener"
    );

    // agentd dialling a classical server: refused before a byte is sent.
    let certs: Vec<_> = CertificateDer::pem_slice_iter(&fixture("server.pem"))
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_slice(&fixture("server.key")).unwrap();
    let server = Arc::new(
        rustls::ServerConfig::builder_with_provider(classical())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
    );
    let port = spawn(move |tcp| {
        let conn = rustls::ServerConnection::new(server).unwrap();
        let _ = echo(&mut rustls::StreamOwned::new(conn, tcp));
    });
    let refused = connect_with_ca(dial(port), "127.0.0.1", &fixture("ca.pem"), None)
        .and_then(|mut tls| round_trip(&mut tls));
    assert!(
        refused.is_err(),
        "agentd must not agree a classical key when required"
    );
}
