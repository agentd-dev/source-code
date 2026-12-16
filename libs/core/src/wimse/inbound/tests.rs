// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::config::WimseSpec;
use crate::config::settings::wimse::{TrustDomain, WimseIdentity};
use crate::wimse::identity::tests::ed_pem;
use crate::wimse::jose::{Alg, SigningKey};
use crate::wimse::wit::tests::{claims, issuer, mint_with};
use ::mcp::http::{Outgoing, RequestSigner};

const AUD: &str = "https://agentd.example/";

fn wit_now(iss: &SigningKey, sub: &str, cnf: &SigningKey, ttl: i64) -> String {
    let now = crate::wimse::now_s() as i64;
    let mut c = claims(sub, cnf);
    c["iat"] = json!(now - 60);
    c["exp"] = json!(now + ttl);
    c["jti"] = json!(format!("{sub}-{ttl}"));
    mint_with(iss, &json!({"typ": "wit+jwt", "kid": "issuer-1"}), &c)
}

struct World {
    dir: tempfile::TempDir,
    iss: SigningKey,
    anchors: Anchors,
    section: Wimse,
}

impl World {
    /// Trust domain `td.example` on disk, agentd's own identity in it.
    fn new() -> World {
        let dir = tempfile::tempdir().unwrap();
        let (iss, anchors) = issuer("td.example", Alg::Es256);
        let mut jwk = iss.public().jwk().clone();
        jwk["kid"] = json!("issuer-1");
        std::fs::write(
            dir.path().join("td.jwks"),
            json!({"keys": [jwk]}).to_string(),
        )
        .unwrap();
        let (pem, key) = ed_pem();
        std::fs::write(
            dir.path().join("me.wit"),
            wit_now(&iss, "spiffe://td.example/agentd", &key, 3600),
        )
        .unwrap();
        std::fs::write(dir.path().join("me.key"), pem).unwrap();
        let p = |f: &str| dir.path().join(f).display().to_string();
        let section = Wimse {
            identity: Some(WimseIdentity {
                wit_file: Some(p("me.wit")),
                key_file: Some(p("me.key")),
                workload_api: None,
            }),
            trust_domains: vec![TrustDomain {
                name: "td.example".into(),
                keys: p("td.jwks"),
                ca_file: None,
            }],
            audiences: vec![AUD.into()],
            ..Wimse::default()
        };
        World {
            dir,
            iss,
            anchors,
            section,
        }
    }

    fn verifier(&self) -> Arc<Verifier> {
        Verifier::new(&self.section).unwrap().unwrap()
    }

    /// A caller's signer, `sub` of `td.example` (or `iss`'s domain).
    fn caller(
        &self,
        iss: &SigningKey,
        sub: &str,
        proof: Proof,
        ttl: i64,
        sign_response: bool,
    ) -> Arc<dyn RequestSigner> {
        let (pem, key) = ed_pem();
        // Each caller its own files: two of the same subject length made
        // in one second shared a path, and the second signer could read
        // the first's identity (a flaky `every_broken_proof_is_refused`).
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let w = self.dir.path().join(format!("c-{n}.wit"));
        let k = self.dir.path().join(format!("c-{n}.key"));
        std::fs::write(&w, wit_now(iss, sub, &key, ttl)).unwrap();
        std::fs::write(&k, pem).unwrap();
        crate::wimse::outbound::signer(
            &WimseSpec {
                proof,
                audience: Some(AUD.into()),
                sign_response,
                identity: WimseIdentity {
                    wit_file: Some(w.display().to_string()),
                    key_file: Some(k.display().to_string()),
                    workload_api: None,
                },
                trust_domains: Vec::new(),
                max_skew_s: 60,
            },
            "test",
        )
        .unwrap()
    }
}

const BODY: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"GetTask"}"#;

/// The headers a signer adds to a POST of `BODY` to `/`, after `base`.
fn signed(s: &dyn RequestSigner, base: &[(&str, &str)]) -> Vec<(String, String)> {
    let added = s
        .sign_outgoing(&Outgoing {
            scheme: "https",
            method: "POST",
            authority: "agentd.example",
            target: "/",
            headers: base,
            body: BODY,
        })
        .unwrap();
    base.iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
        .chain(added.into_iter().map(|(k, v)| (k.to_ascii_lowercase(), v)))
        .collect()
}

fn received<'a>(headers: &'a [(String, String)], body: &'a [u8]) -> Received<'a> {
    Received {
        method: "POST",
        scheme: "https",
        authority: "agentd.example",
        path: "/",
        query: None,
        headers,
        body,
    }
}

fn why(c: Checked) -> String {
    match c {
        Checked::Refused { why, .. } => why,
        other => panic!("not refused: {other:?}"),
    }
}

#[test]
fn no_proof_falls_through() {
    let w = World::new();
    let h = vec![("authorization".to_string(), "Bearer x".to_string())];
    assert_eq!(w.verifier().check(&received(&h, BODY)), Checked::Absent);
}

#[test]
fn each_proof_names_its_workload_and_a_replay_is_refused() {
    let w = World::new();
    let v = w.verifier();
    for proof in [Proof::HttpSignature, Proof::Wpt] {
        let s = w.caller(&w.iss, "spiffe://td.example/billing", proof, 3600, false);
        let h = signed(s.as_ref(), &[("content-type", "application/json")]);
        match v.check(&received(&h, BODY)) {
            Checked::Verified(c) => {
                assert_eq!(c.workload, "spiffe://td.example/billing");
                assert_eq!(c.trust_domain, "td.example");
                assert_eq!(
                    c.proof,
                    if proof == Proof::Wpt {
                        "wpt"
                    } else {
                        "http-signature"
                    }
                );
            }
            other => panic!("{proof:?}: {other:?}"),
        }
        assert!(
            why(v.check(&received(&h, BODY))).contains("before"),
            "{proof:?}"
        );
    }
}

#[test]
fn every_broken_proof_is_refused() {
    let w = World::new();
    let v = w.verifier();
    let sig = |sub: &str, ttl| w.caller(&w.iss, sub, Proof::HttpSignature, ttl, false);
    // Another trust domain's issuer.
    let (other, _) = issuer("td.example", Alg::Es256);
    let h = signed(sig("spiffe://td.example/a", 3600).as_ref(), &[]);
    let _ = h;
    let s = w.caller(
        &other,
        "spiffe://td.example/a",
        Proof::HttpSignature,
        3600,
        false,
    );
    assert!(matches!(
        v.check(&received(&signed(s.as_ref(), &[]), BODY)),
        Checked::Refused { .. }
    ));
    // A domain not configured.
    let s = sig("spiffe://elsewhere.example/a", 3600);
    assert!(matches!(
        v.check(&received(&signed(s.as_ref(), &[]), BODY)),
        Checked::Refused { .. }
    ));
    // Expired: signed with a key whose WIT has lapsed (the signer itself
    // refuses to, so the headers are made directly).
    let (pem, key) = ed_pem();
    let _ = pem;
    let late = wit_now(&w.iss, "spiffe://td.example/late", &key, -600);
    let base: Vec<(String, String)> = Vec::new();
    let made = httpsig::sign_request(
        &httpsig::Request {
            target: Target {
                method: "POST",
                scheme: "https",
                authority: "agentd.example",
                path: "/",
                query: None,
            },
            headers: &base,
            body: BODY,
        },
        &late,
        &key,
        &httpsig::RequestSigning {
            audience: AUD,
            sign_response: false,
            created: crate::wimse::now_s(),
            ttl: 60,
        },
    )
    .unwrap();
    let h: Vec<(String, String)> = made
        .headers
        .into_iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v))
        .collect();
    assert!(
        why(v.check(&received(&h, BODY)))
            .to_lowercase()
            .contains("expired")
    );
    // The body changed.
    let s = sig("spiffe://td.example/b", 3600);
    let h = signed(s.as_ref(), &[]);
    assert!(
        why(v.check(&received(&h, b"{}")))
            .to_lowercase()
            .contains("digest")
    );
    // A covered header changed.
    let s = sig("spiffe://td.example/c", 3600);
    let mut h = signed(s.as_ref(), &[("content-type", "application/json")]);
    h[0].1 = "text/plain".into();
    assert!(matches!(
        v.check(&received(&h, BODY)),
        Checked::Refused { .. }
    ));
    // Two tagged signatures.
    let s = sig("spiffe://td.example/d", 3600);
    let mut h = signed(s.as_ref(), &[]);
    for (k, val) in h.iter_mut() {
        if k == "signature-input" {
            let again = val.replacen("wimse=", "second=", 1);
            *val = format!("{val}, {again}");
        }
    }
    assert!(
        why(v.check(&received(&h, BODY)))
            .to_lowercase()
            .contains("more than one")
            || matches!(v.check(&received(&h, BODY)), Checked::Refused { .. })
    );
    // Both proofs.
    let s = sig("spiffe://td.example/e", 3600);
    let mut h = signed(s.as_ref(), &[]);
    h.push(("authorization".into(), "WPT x.y.z".into()));
    assert!(why(v.check(&received(&h, BODY))).contains("both"));
    // Another audience.
    let mut narrow = w.section.clone();
    narrow.audiences = vec!["https://other.example/".into()];
    let v2 = Verifier::new(&narrow).unwrap().unwrap();
    let s = sig("spiffe://td.example/f", 3600);
    assert!(matches!(
        v2.check(&received(&signed(s.as_ref(), &[]), BODY)),
        Checked::Refused { .. }
    ));
    // A proof not accepted.
    let mut sig_only = w.section.clone();
    sig_only.proofs = vec![Proof::HttpSignature];
    let v3 = Verifier::new(&sig_only).unwrap().unwrap();
    let s = w.caller(&w.iss, "spiffe://td.example/g", Proof::Wpt, 3600, false);
    assert!(why(v3.check(&received(&signed(s.as_ref(), &[]), BODY))).contains("wimse.proofs"));
}

#[test]
fn a_signed_answer_verifies_at_the_caller_and_a_stream_or_no_identity_is_refused() {
    let w = World::new();
    let v = w.verifier();
    let s = w.caller(
        &w.iss,
        "spiffe://td.example/asker",
        Proof::HttpSignature,
        3600,
        true,
    );
    let h = signed(s.as_ref(), &[]);
    let Checked::Verified(c) = v.check(&received(&h, BODY)) else {
        panic!()
    };
    assert!(c.sign_response.is_some());
    let answer = br#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
    let base = vec![("content-type".to_string(), "application/json".to_string())];
    let added = v
        .sign_answer(&c, &received(&h, BODY), 200, &base, Some(answer))
        .unwrap();
    let all: Vec<(String, String)> = base
        .iter()
        .cloned()
        .chain(added.into_iter().map(|(k, v)| (k.to_ascii_lowercase(), v)))
        .collect();
    let target = Target {
        method: "POST",
        scheme: "https",
        authority: "agentd.example",
        path: "/",
        query: None,
    };
    let nonce = c.sign_response.clone().unwrap();
    let policy = Policy {
        now: crate::wimse::now_s(),
        skew: 60,
        max_lifetime: 300,
        audiences: &[],
        algs: None,
    };
    let (wit, _) = httpsig::authenticate_response(
        &httpsig::Response {
            status: 200,
            headers: &all,
            body: answer,
        },
        &target,
        &nonce,
        &w.anchors,
        &policy,
    )
    .unwrap();
    assert_eq!(wit.id.normalized(), "spiffe://td.example/agentd");
    assert_eq!(
        v.sign_answer(&c, &received(&h, BODY), 200, &base, None),
        Err(Unsigned::Streamed)
    );
    let mut bare = w.section.clone();
    bare.identity = None;
    let v2 = Verifier::new(&bare).unwrap().unwrap();
    assert!(matches!(
        v2.sign_answer(&c, &received(&h, BODY), 200, &base, Some(answer)),
        Err(Unsigned::NoIdentity(_))
    ));
}

#[test]
fn refusals_say_nothing_of_why() {
    let (status, headers, body) = refusal(Proof::HttpSignature);
    assert_eq!(status, 400);
    let b: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(b["type"], format!("{PROBLEM_BASE}{SIGNATURE_INVALID}"));
    assert!(
        headers
            .iter()
            .any(|(k, v)| *k == "content-type" && v == "application/problem+json")
    );
    let (status, headers, _) = refusal(Proof::Wpt);
    assert_eq!(status, 401);
    assert!(
        headers
            .iter()
            .any(|(k, v)| *k == "www-authenticate" && v == "WPT")
    );
    assert_eq!(unsigned(&Unsigned::Streamed).0, 400);
    assert_eq!(unsigned(&Unsigned::NoIdentity(String::new())).0, 501);
}

/// Finding 1: anyone may send a `Signature-Input`, and it is read before
/// any WIT is checked. A 400 KB one of many members took 24 s of a tokio
/// worker; it is now refused before it is parsed.
#[test]
fn a_huge_signature_input_is_refused_at_once() {
    let w = World::new();
    let v = w.verifier();
    let members: Vec<String> = (0..40_000).map(|i| format!("s{i}=(\"@method\")")).collect();
    let h = vec![("signature-input".to_string(), members.join(", "))];
    let t = std::time::Instant::now();
    let c = v.check(&received(&h, BODY));
    assert!(
        t.elapsed() < std::time::Duration::from_millis(100),
        "{:?}",
        t.elapsed()
    );
    assert!(why(c).contains("Signature-Input"));
}

#[cfg(feature = "a2a")]
fn fixture(name: &str) -> Vec<u8> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../libs/net/tests/fixtures")
        .join(name);
    let pem = std::fs::read(p).unwrap();
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    tokio_rustls::rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
        .next()
        .unwrap()
        .unwrap()
        .to_vec()
}

#[cfg(feature = "a2a")]
fn with_cas(domains: &[(&str, &str)]) -> Arc<Verifier> {
    let w = World::new();
    let base = env!("CARGO_MANIFEST_DIR");
    let mut section = w.section.clone();
    section.trust_domains = domains
        .iter()
        .map(|(name, ca)| TrustDomain {
            name: (*name).into(),
            keys: section.trust_domains[0].keys.clone(),
            ca_file: Some(format!("{base}/../../libs/net/tests/fixtures/{ca}")),
        })
        .collect();
    let v = Verifier::new(&section).unwrap().unwrap();
    drop(w);
    v
}

/// Finding 2: a Workload Identity Certificate that no longer verifies (it
/// expired after the handshake on a kept-alive connection) was "no WIC",
/// and fell through to the ordinary certificate rules — the operator, with
/// none written. It is refused; a certificate from another CA still falls
/// through.
#[cfg(feature = "a2a")]
#[test]
fn a_wic_that_no_longer_verifies_is_refused_not_passed_on() {
    use tokio_rustls::rustls::pki_types::UnixTime;
    let v = with_cas(&[("td.example", "wimse-ca.pem")]);
    let wic = vec![fixture("wic.pem")];
    let now = UnixTime::now();
    let c = v.workload_of_cert_at(&wic, now).unwrap().unwrap();
    assert_eq!(c.workload, "spiffe://td.example/agents/tls");
    // Past its notAfter (2051).
    let later = UnixTime::since_unix_epoch(std::time::Duration::from_secs(4_102_444_800));
    let e = v.workload_of_cert_at(&wic, later).unwrap().unwrap_err();
    assert!(e.contains("does not verify"), "{e}");
    // A client_ca certificate is no WIC: the ordinary rules judge it.
    assert!(
        v.workload_of_cert_at(&[fixture("client.pem")], now)
            .is_none()
    );
    // The bytes the acceptors take are the ones judged by.
    assert_eq!(v.ca_pems().len(), 1);
}

/// Finding 6c: the trust domain is the one the URI SAN names, and only
/// its CA is asked — not the first domain whose CA happens to verify.
#[cfg(feature = "a2a")]
#[test]
fn a_wic_is_judged_by_the_domain_it_names() {
    let v = with_cas(&[
        ("other.example", "wimse-ca.pem"),
        ("td.example", "wimse-ca.pem"),
    ]);
    let c = v.workload_of_cert(&[fixture("wic.pem")]).unwrap().unwrap();
    assert_eq!(c.trust_domain, "td.example");
    // Named by a domain whose CA did not issue it: refused.
    let v = with_cas(&[("td.example", "ca.pem"), ("other.example", "wimse-ca.pem")]);
    let e = v
        .workload_of_cert(&[fixture("wic.pem")])
        .unwrap()
        .unwrap_err();
    assert!(e.contains("td.example"), "{e}");
    // Two URI SANs: refused.
    let v = with_cas(&[("td.example", "wimse-ca.pem")]);
    assert!(
        v.workload_of_cert(&[fixture("wic-two-uris.pem")])
            .unwrap()
            .is_err()
    );
}
