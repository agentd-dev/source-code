// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::config::settings::wimse::TrustDomain;
use crate::wimse::identity::tests::ed_pem;
use crate::wimse::jose::{Alg, SigningKey};
use crate::wimse::wit::tests::{claims, issuer, mint_with};
use serde_json::json;

/// A WIT for `sub` around now, with `exp` `ttl` seconds away.
fn wit_now(iss: &SigningKey, sub: &str, cnf: &SigningKey, ttl: i64) -> String {
    let now = crate::wimse::now_s() as i64;
    let mut c = claims(sub, cnf);
    c["iat"] = json!(now - 60);
    c["exp"] = json!(now + ttl);
    mint_with(iss, &json!({"typ": "wit+jwt", "kid": "issuer-1"}), &c)
}

struct World {
    _dir: tempfile::TempDir,
    spec: WimseSpec,
    iss: SigningKey,
    anchors: crate::wimse::wit::Anchors,
    jwks: std::path::PathBuf,
}

/// An identity in files, the issuer of trust domain `td.example`, and its
/// key set on disk.
fn world(proof: Proof, sign_response: bool, ttl: i64) -> World {
    let dir = tempfile::tempdir().unwrap();
    let (iss, anchors) = issuer("td.example", Alg::Es256);
    let (pem, key) = ed_pem();
    let wit = wit_now(&iss, "spiffe://td.example/agentd", &key, ttl);
    let (w, k) = (dir.path().join("wit"), dir.path().join("key"));
    std::fs::write(&w, wit).unwrap();
    std::fs::write(&k, pem).unwrap();
    let jwks = dir.path().join("td.jwks");
    let mut jwk = iss.public().jwk().clone();
    jwk["kid"] = json!("issuer-1");
    std::fs::write(&jwks, json!({"keys": [jwk]}).to_string()).unwrap();
    let spec = WimseSpec {
        proof,
        audience: None,
        sign_response,
        identity: WimseIdentity {
            wit_file: Some(w.display().to_string()),
            key_file: Some(k.display().to_string()),
            workload_api: None,
        },
        trust_domains: vec![TrustDomain {
            name: "td.example".into(),
            keys: jwks.display().to_string(),
            ca_file: None,
        }],
        max_skew_s: 60,
    };
    World {
        _dir: dir,
        spec,
        iss,
        anchors,
        jwks,
    }
}

const BODY: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;

fn outgoing<'a>(headers: &'a [(&'a str, &'a str)]) -> Outgoing<'a> {
    Outgoing {
        scheme: "https",
        method: "POST",
        authority: "svc.example",
        target: "/mcp?x=1",
        headers,
        body: BODY,
    }
}

fn owned(h: &[(&str, &str)], added: &[(String, String)]) -> Vec<(String, String)> {
    h.iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .chain(added.iter().cloned())
        .collect()
}

#[test]
fn a_signed_request_verifies_at_the_recipient_with_another_layers_authorization_covered() {
    let w = world(Proof::HttpSignature, false, 3600);
    let s = signer(&w.spec, "mcp:svc").unwrap();
    let base = [
        ("Content-Type", "application/json"),
        ("Authorization", "Bearer other-layer"),
    ];
    let added = s.sign_outgoing(&outgoing(&base)).unwrap();
    let names: Vec<&str> = added.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        names,
        [
            "Workload-Identity-Token",
            "Content-Digest",
            "Signature-Input",
            "Signature"
        ]
    );
    let input = &added[2].1;
    for c in [
        "\"authorization\"",
        "\"content-type\"",
        "\"content-digest\"",
        "\"@query\"",
    ] {
        assert!(input.contains(c), "{c} covered: {input}");
    }
    assert!(
        input.contains("wimse-aud=\"https://svc.example/mcp\""),
        "{input}"
    );
    let headers = owned(&base, &added);
    let req = httpsig::Request {
        target: Target {
            method: "POST",
            scheme: "https",
            authority: "svc.example",
            path: "/mcp",
            query: Some("x=1"),
        },
        headers: &headers,
        body: BODY,
    };
    let aud = vec!["https://svc.example/mcp".to_string()];
    let policy = Policy {
        now: crate::wimse::now_s(),
        skew: 60,
        max_lifetime: 300,
        audiences: &aud,
        algs: None,
    };
    let (wit, v) = httpsig::authenticate_request(&req, &w.anchors, &policy).unwrap();
    assert_eq!(wit.id.normalized(), "spiffe://td.example/agentd");
    assert!(!v.sign_response);
    // Another layer's Authorization changed after signing: refused.
    let mut tampered = headers.clone();
    tampered[1].1 = "Bearer swapped".into();
    let req = httpsig::Request {
        headers: &tampered,
        ..req
    };
    assert!(httpsig::authenticate_request(&req, &w.anchors, &policy).is_err());
}

#[test]
fn each_request_gets_its_own_nonce() {
    let w = world(Proof::HttpSignature, false, 3600);
    let s = signer(&w.spec, "mcp:svc").unwrap();
    let a = s.sign_outgoing(&outgoing(&[])).unwrap();
    let b = s.sign_outgoing(&outgoing(&[])).unwrap();
    assert_ne!(a[2].1, b[2].1);
}

#[test]
fn a_wpt_verifies_and_binds_a_txn_token() {
    let mut w = world(Proof::Wpt, false, 3600);
    w.spec.audience = Some("urn:svc".into());
    let s = signer(&w.spec, "http:svc").unwrap();
    let base = [("Txn-Token", "txn.value")];
    let added = s.sign_outgoing(&outgoing(&base)).unwrap();
    assert_eq!(added[0].0, "Workload-Identity-Token");
    let jwt = added[1].1.strip_prefix("WPT ").unwrap();
    let wit =
        crate::wimse::wit::verify(&added[0].1, &w.anchors, crate::wimse::now_s(), 60).unwrap();
    let aud = vec!["urn:svc".to_string()];
    let policy = crate::wimse::wpt::WptPolicy {
        now: crate::wimse::now_s(),
        skew: 60,
        max_ahead: 300,
        audiences: &aud,
    };
    let bound = crate::wimse::wpt::Bound {
        txn_token: Some("txn.value"),
        other: &[],
    };
    crate::wimse::wpt::verify(jwt, &wit, &policy, &bound).unwrap();
}

#[test]
fn an_expired_identity_sends_nothing() {
    let w = world(Proof::HttpSignature, false, -120);
    let s = signer(&w.spec, "mcp:late").unwrap();
    let e = s.sign_outgoing(&outgoing(&[])).unwrap_err();
    assert!(e.contains("mcp:late") && e.contains("expired"), "{e}");
    // No identity at all.
    let mut spec = w.spec.clone();
    spec.identity.wit_file = Some("/nonexistent/wit".into());
    let s = signer(&spec, "mcp:none").unwrap();
    let e = s.sign_outgoing(&outgoing(&[])).unwrap_err();
    assert!(e.contains("not sent"), "{e}");
}

/// A server's signed answer to `sent`, by a workload of `td.example`.
fn signed_answer(
    w: &World,
    sent: &[(String, String)],
    body: &[u8],
    nonce_override: Option<&str>,
) -> Vec<(String, String)> {
    let (pem, key) = ed_pem();
    let _ = pem;
    let wit = wit_now(&w.iss, "spiffe://td.example/svc", &key, 3600);
    let ours = httpsig::select(sent).unwrap().unwrap();
    let nonce = match crate::wimse::sf::param(&ours.params, "nonce") {
        Some(crate::wimse::sf::Bare::String(n)) => n.clone(),
        _ => panic!(),
    };
    let headers = vec![("content-type".to_string(), "application/json".to_string())];
    let resp = Response {
        status: 200,
        headers: &headers,
        body,
    };
    let target = Target {
        method: "POST",
        scheme: "https",
        authority: "svc.example",
        path: "/mcp",
        query: Some("x=1"),
    };
    let signed = httpsig::sign_response(
        &resp,
        &target,
        nonce_override.unwrap_or(&nonce),
        &wit,
        &key,
        crate::wimse::now_s(),
        60,
    )
    .unwrap();
    let mut out = headers;
    out.extend(
        signed
            .headers
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v)),
    );
    out
}

#[test]
fn a_signed_answer_is_checked_and_a_missing_or_bad_one_refused() {
    let w = world(Proof::HttpSignature, true, 3600);
    let s = signer(&w.spec, "mcp:svc").unwrap();
    let added = s.sign_outgoing(&outgoing(&[])).unwrap();
    let sent = owned(&[], &added);
    let refs: Vec<(&str, &str)> = sent.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let req = outgoing(&refs);
    assert!(
        req.headers
            .iter()
            .any(|(_, v)| v.contains("wimse-sign-response"))
    );
    let body = br#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
    // Good.
    let good = signed_answer(&w, &sent, body, None);
    fn answer<'a>(h: &'a [(String, String)], b: Option<&'a [u8]>) -> Incoming<'a> {
        Incoming {
            status: 200,
            headers: h,
            body: b,
        }
    }
    s.check_answer(&req, &answer(&good, Some(body))).unwrap();
    // Missing.
    let plain = vec![("content-type".to_string(), "application/json".to_string())];
    let e = s
        .check_answer(&req, &answer(&plain, Some(body)))
        .unwrap_err();
    assert!(e.contains("not signed"), "{e}");
    // Bad: the body changed under it.
    let e = s
        .check_answer(&req, &answer(&good, Some(b"{\"tampered\":1}")))
        .unwrap_err();
    assert!(e.contains("signature"), "{e}");
    // Bad: another request's nonce.
    let other = signed_answer(&w, &sent, body, Some("someone-elses"));
    assert!(s.check_answer(&req, &answer(&other, Some(body))).is_err());
    // A streamed answer cannot be checked.
    let e = s.check_answer(&req, &answer(&good, None)).unwrap_err();
    assert!(e.contains("streamed"), "{e}");
    // A peer that will not sign a streamed answer says so, and so do we.
    let problem = br#"{"type":"urn:ietf:params:wimse:wimse-signed-response-unavailable"}"#;
    let e = s
        .check_answer(
            &req,
            &Incoming {
                status: 400,
                headers: &[],
                body: Some(problem),
            },
        )
        .unwrap_err();
    assert!(
        e.contains("sign_response is for calls answered whole"),
        "{e}"
    );
    // Untrusted: the trust domain's keys are another issuer's.
    std::fs::write(
        &w.jwks,
        json!({"keys": [crate::wimse::jose::tests::key(Alg::Es256).public().jwk()]}).to_string(),
    )
    .unwrap();
    assert!(s.check_answer(&req, &answer(&good, Some(body))).is_err());
}

#[test]
fn unasked_an_absent_signature_is_fine_and_a_present_one_still_checked() {
    let w = world(Proof::HttpSignature, false, 3600);
    let s = signer(&w.spec, "mcp:svc").unwrap();
    let added = s.sign_outgoing(&outgoing(&[])).unwrap();
    let sent = owned(&[], &added);
    let refs: Vec<(&str, &str)> = sent.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let req = outgoing(&refs);
    let body = b"{}";
    let plain = vec![("content-type".to_string(), "application/json".to_string())];
    s.check_answer(
        &req,
        &Incoming {
            status: 200,
            headers: &plain,
            body: Some(body),
        },
    )
    .unwrap();
    let good = signed_answer(&w, &sent, body, None);
    s.check_answer(
        &req,
        &Incoming {
            status: 200,
            headers: &good,
            body: Some(body),
        },
    )
    .unwrap();
    assert!(
        s.check_answer(
            &req,
            &Incoming {
                status: 200,
                headers: &good,
                body: Some(b"[]"),
            },
        )
        .is_err()
    );
}

#[test]
fn an_a2a_peer_takes_a_wpt_alone() {
    let w = world(Proof::HttpSignature, false, 3600);
    let e = per_request(&w.spec, "a2a:p", "https://p.example/a2a")
        .err()
        .unwrap();
    assert!(e.contains("proof wpt only"), "{e}");
    let mut spec = w.spec.clone();
    spec.proof = Proof::Wpt;
    let make = per_request(&spec, "a2a:p", "https://p.example/a2a").unwrap();
    let a = make().unwrap();
    let b = make().unwrap();
    assert_eq!(a[1].0, "Authorization");
    assert_ne!(a[1].1, b[1].1, "a WPT per request");
    let jwt = a[1].1.strip_prefix("WPT ").unwrap();
    let c = crate::wimse::jose::split_compact(jwt).unwrap();
    assert_eq!(c.claims["aud"], "https://p.example/a2a");
}

#[test]
fn the_debug_form_names_no_secret() {
    let w = world(Proof::HttpSignature, false, 3600);
    let s = signer(&w.spec, "mcp:svc").unwrap();
    let d = format!("{s:?}");
    assert!(d.contains("mcp:svc") && !d.contains("BEGIN"), "{d}");
}

/// Finding 6e: any status but a success was accepted without a look at
/// its signature. A present signature is checked whatever the status; an
/// unsigned error answer is still fine.
#[test]
fn an_error_answer_with_a_bad_signature_is_refused() {
    let w = world(Proof::HttpSignature, true, 3600);
    let s = signer(&w.spec, "mcp:svc").unwrap();
    let added = s.sign_outgoing(&outgoing(&[])).unwrap();
    let sent = owned(&[], &added);
    let refs: Vec<(&str, &str)> = sent.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let req = outgoing(&refs);
    let body = br#"{"error":"nope"}"#;
    // Signed as a 200, presented as a 500: the signature covers @status.
    let good = signed_answer(&w, &sent, body, None);
    let at = |h: &[(String, String)], b: &[u8]| {
        s.check_answer(
            &req,
            &Incoming {
                status: 500,
                headers: h,
                body: Some(b),
            },
        )
    };
    assert!(at(&good, body).is_err());
    assert!(at(&good, b"{\"tampered\":1}").is_err());
    let plain = vec![("content-type".to_string(), "application/json".to_string())];
    at(&plain, body).unwrap();
}
