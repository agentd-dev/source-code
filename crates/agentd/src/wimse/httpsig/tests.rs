// SPDX-License-Identifier: AGPL-3.0-only
//! The WIMSE HTTP signature profile, tested two ways: against the public
//! test vectors of draft-miao-wimse-http-signature-test-vectors-00 (an
//! individual draft citing http-signature -08, whose key material is all
//! published), and against messages agentd signs itself, mutated one rule
//! at a time.
//!
//! The vectors draft prints its signature bases with a placeholder,
//! `[WIT-A，§2 全文]`, where the Workload-Identity-Token value belongs.
//! Rebuilt with the full WIT of its Test Key Material section, all six
//! positive vectors (P-01…P-06, and P-06's decoy `sig1`) verify with the
//! published public keys; with the placeholder left in, none does. So the
//! published signatures are over the full WIT, and every one is pinned
//! below. The one place agentd differs is N-09b, the right edge of the
//! window: it is rejected one second past `expires` only with no clock
//! skew, since agentd tolerates `wimse.max_skew` (60 s by default) on
//! both edges (RFC 0060 §5) — see `n09b_the_right_edge_of_the_window`.

use super::*;
use crate::wimse::jose::{PublicKey, SigningKey};
use crate::wimse::wit::{Anchors, Wit};
use serde_json::{Value, json};

const T0: u64 = 1_795_000_000;

const ISSUER: &str = r#"{"alg":"Ed25519","crv":"Ed25519","kid":"issuer-key","kty":"OKP","x":"QH_Zu0pnwyO8xdFQm9upOUFAbpb4nhMrGc29L3uJXDA","d":"4nRAPQQyr8cUgAtCESLc4ZIGIxZT9-guqxcc3wV-2NI"}"#;
const SVC_A: &str = r#"{"alg":"Ed25519","crv":"Ed25519","kid":"vec-a-key","kty":"OKP","x":"O3OfVmPJ3peYhdDrMweNIiBOQU6JZCNcYMK2kjV0i3Y","d":"F8BhX5poMswcVwTgEMGETOhdN72PaxIiwuGYWrzSUvk"}"#;
const SVC_B: &str = r#"{"alg":"Ed25519","crv":"Ed25519","kid":"vec-b-key","kty":"OKP","x":"4jVAzgEPO5n-6jujSiyQME5t-tIzZApbhR5cTPoedII","d":"4MaIKp1h5mkTS7ZSawz6QYN6FYA_rOYBPDfGEZCpPDg"}"#;
const SVC_C: &str = r#"{"alg":"ES256","crv":"P-256","kid":"vec-c-key","kty":"EC","x":"jZjfUBQgD1l9R_lm4nzo1rP82pGVDBxHD6YmOo_xoCo","y":"CBGv9b8hB-l0mov9rlu223g-vNE_SquCC2IhPi2IweE","d":"X94ti7AkOiC4JcxdbSmLkwWEzyEU4wMqBX_9LHfXQaU"}"#;
const OTHER: &str = r#"{"alg":"Ed25519","crv":"Ed25519","kid":"other-key","kty":"OKP","x":"Lo6grJBjN252d2huS1-ckJIql2FZR2vrTOF2qKRBTm4"}"#;

const WIT_A: &str = "eyJhbGciOiJFZDI1NTE5Iiwia2lkIjoiaXNzdWVyLWtleSIsInR5cCI6IndpdCtqd3QifQ.eyJjbmYiOnsiandrIjp7ImFsZyI6IkVkMjU1MTkiLCJjcnYiOiJFZDI1NTE5Iiwia2lkIjoidmVjLWEta2V5Iiwia3R5IjoiT0tQIiwieCI6Ik8zT2ZWbVBKM3BlWWhkRHJNd2VOSWlCT1FVNkpaQ05jWU1LMmtqVjBpM1kifX0sImV4cCI6MTc5NTAwMzYwMCwiaWF0IjoxNzk0OTk5OTQwLCJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tL2lzc3VlciIsImp0aSI6IndpdC1hLTE3OTUwMDAwMDAiLCJzdWIiOiJ3aW1zZTovL2V4YW1wbGUuY29tL3N2Y0EifQ.JCh9sN__1Al9xVB-K7CFafw1tDV8PCeZvyKdFyMmb9vvN4mK2ZGNbC6VLFpNzpVsgGBV0FwmzerDAFuikSJBCw";
const WIT_B: &str = "eyJhbGciOiJFZDI1NTE5Iiwia2lkIjoiaXNzdWVyLWtleSIsInR5cCI6IndpdCtqd3QifQ.eyJjbmYiOnsiandrIjp7ImFsZyI6IkVkMjU1MTkiLCJjcnYiOiJFZDI1NTE5Iiwia2lkIjoidmVjLWIta2V5Iiwia3R5IjoiT0tQIiwieCI6IjRqVkF6Z0VQTzVuLTZqdWpTaXlRTUU1dC10SXpaQXBiaFI1Y1RQb2VkSUkifX0sImV4cCI6MTc5NTAwMzYwMCwiaWF0IjoxNzk0OTk5OTQwLCJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tL2lzc3VlciIsImp0aSI6IndpdC1iLTE3OTUwMDAwMDAiLCJzdWIiOiJ3aW1zZTovL2V4YW1wbGUuY29tL3N2Y0IifQ.iBAAT-2xF6Polfa49cDu4THgh3zhCdbAitBM5JIgxuuCEdbjMKglKVskt7E78jdE42i3FMMP9-Lw0PLRXwXaBQ";
const WIT_C: &str = "eyJhbGciOiJFZDI1NTE5Iiwia2lkIjoiaXNzdWVyLWtleSIsInR5cCI6IndpdCtqd3QifQ.eyJjbmYiOnsiandrIjp7ImFsZyI6IkVTMjU2IiwiY3J2IjoiUC0yNTYiLCJraWQiOiJ2ZWMtYy1rZXkiLCJrdHkiOiJFQyIsIngiOiJqWmpmVUJRZ0QxbDlSX2xtNG56bzFyUDgycEdWREJ4SEQ2WW1Pb194b0NvIiwieSI6IkNCR3Y5YjhoQi1sMG1vdjlybHUyMjNnLXZORV9TcXVDQzJJaFBpMkl3ZUUifX0sImV4cCI6MTc5NTAwMzYwMCwiaWF0IjoxNzk0OTk5OTQwLCJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tL2lzc3VlciIsImp0aSI6IndpdC1jLTE3OTUwMDAwMDAiLCJzdWIiOiJ3aW1zZTovL2V4YW1wbGUuY29tL3N2Y0MifQ.8-bmHNavOVSxyr2hAtnKfrC-kdm5L4XMP4n1cGGMLh5DjSPmdjTWkpKtTO9tPZfKMIfLVC7xGaDvoJXUdizGCg";

fn jwk(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

fn signer(s: &str) -> SigningKey {
    let j = jwk(s);
    SigningKey::from_jwk(
        &j,
        crate::wimse::jose::Alg::parse(j["alg"].as_str().unwrap()).unwrap(),
    )
    .unwrap()
}

fn anchors() -> Anchors {
    let mut issuer = jwk(ISSUER);
    issuer.as_object_mut().unwrap().remove("d");
    let mut a = Anchors::new();
    a.set("example.com", &json!({ "keys": [issuer] })).unwrap();
    a
}

fn audiences() -> Vec<String> {
    [
        "https://svcb.example.com/gimme-ice-cream",
        "https://svcb.example.com/inventory/cones",
        "https://svcb.example.com/status",
        "https://svcb.example.com",
    ]
    .map(String::from)
    .to_vec()
}

fn policy(aud: &[String], now: u64, skew: u64) -> Policy<'_> {
    Policy {
        now,
        skew,
        max_lifetime: 300,
        audiences: aud,
        algs: None,
    }
}

fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

const ICE_CREAM: Target<'static> = Target {
    method: "GET",
    scheme: "https",
    authority: "svcb.example.com",
    path: "/gimme-ice-cream",
    query: Some("flavor=vanilla"),
};

fn p01_headers() -> Vec<(String, String)> {
    h(&[
        ("Host", "svcb.example.com"),
        ("Workload-Identity-Token", WIT_A),
        (
            "Signature-Input",
            r#"sig1=("@method" "@path" "@query" "workload-identity-token");created=1795000000;expires=1795000300;nonce="7f3a9c1e5b284d06a1f4e8c2b6d50937";tag="wimse-workload-to-workload";wimse-aud="https://svcb.example.com/gimme-ice-cream";wimse-sign-response"#,
        ),
        (
            "Signature",
            "sig1=:qrIGE6wS80/UvhJx96iDiz90OIYmUX8CFO4vOeK/40D7pnukeikqvsYGDs6aqXx099ILxgZliEepCw1P5M7YDg==:",
        ),
    ])
}

/// The base agentd builds for a selected request signature.
fn request_base(req: &Request<'_>) -> String {
    let sel = select(req.headers).unwrap().unwrap();
    let t = req.target;
    signature_base(&sel.items, &sel.params, &|n, _| {
        derived(&t, n).or_else(|| field(req.headers, n))
    })
    .unwrap()
}

#[test]
fn p01_signed_request_ed25519_asking_for_a_signed_response() {
    let headers = p01_headers();
    let req = Request {
        target: ICE_CREAM,
        headers: &headers,
        body: b"",
    };
    // The draft's base, with the WIT where its placeholder stands.
    assert_eq!(
        request_base(&req),
        format!(
            "\"@method\": GET\n\"@path\": /gimme-ice-cream\n\"@query\": ?flavor=vanilla\n\
             \"workload-identity-token\": {WIT_A}\n\
             \"@signature-params\": (\"@method\" \"@path\" \"@query\" \"workload-identity-token\");created=1795000000;expires=1795000300;nonce=\"7f3a9c1e5b284d06a1f4e8c2b6d50937\";tag=\"wimse-workload-to-workload\";wimse-aud=\"https://svcb.example.com/gimme-ice-cream\";wimse-sign-response"
        )
    );
    let aud = audiences();
    let (wit, v) = authenticate_request(&req, &anchors(), &policy(&aud, T0 + 60, 60)).unwrap();
    assert_eq!(wit.id.normalized(), "wimse://example.com/svcA");
    assert_eq!(v.label, "sig1");
    assert_eq!(v.nonce, "7f3a9c1e5b284d06a1f4e8c2b6d50937");
    assert!(v.sign_response);
    assert_eq!(v.audience, "https://svcb.example.com/gimme-ice-cream");
    // The same verification with no skew at all.
    assert!(authenticate_request(&req, &anchors(), &policy(&aud, T0 + 60, 0)).is_ok());
}

fn p02_headers() -> Vec<(String, String)> {
    h(&[
        ("Content-Type", "text/plain"),
        (
            "Content-Digest",
            "sha-256=:uJC3qmCc7n6/6w4N2I0vAfj1cd/hTOAhxLEYXmPbNno=:",
        ),
        ("Workload-Identity-Token", WIT_B),
        (
            "Signature-Input",
            r#"sig1=("@status" "workload-identity-token" "content-type" "content-digest" "@method";req "@path";req "@query";req);created=1795000002;expires=1795000302;nonce="2b8e4f0a9d1c3756e0a2b4c6d8f0a1b3";tag="wimse-workload-to-workload";wimse-req-nonce="7f3a9c1e5b284d06a1f4e8c2b6d50937""#,
        ),
        (
            "Signature",
            "sig1=:XugjjXCtpc0lkt5QSnjVF/OcQwqhQAqAzuykBUw36FsGV6BmXcMKfY0YZTMTnvpsjIZkmOeTN+PvQEzAb/veDQ==:",
        ),
    ])
}

const P01_NONCE: &str = "7f3a9c1e5b284d06a1f4e8c2b6d50937";

#[test]
fn p02_signed_response_answering_p01() {
    let headers = p02_headers();
    let resp = Response {
        status: 404,
        headers: &headers,
        body: b"No ice cream today.\n",
    };
    assert_eq!(
        content_digest(resp.body),
        "sha-256=:uJC3qmCc7n6/6w4N2I0vAfj1cd/hTOAhxLEYXmPbNno=:"
    );
    let aud = audiences();
    let (wit, v) = authenticate_response(
        &resp,
        &ICE_CREAM,
        P01_NONCE,
        &anchors(),
        &policy(&aud, T0 + 60, 60),
    )
    .unwrap();
    assert_eq!(wit.id.normalized(), "wimse://example.com/svcB");
    assert_eq!(v.nonce, "2b8e4f0a9d1c3756e0a2b4c6d8f0a1b3");
    // N-13: another request's nonce.
    assert_eq!(
        authenticate_response(
            &resp,
            &ICE_CREAM,
            "00000000000000000000000000000000",
            &anchors(),
            &policy(&aud, T0 + 60, 60),
        )
        .unwrap_err(),
        Reason::ReqNonce
    );
    // N-14: the same answer with no signature at all.
    let unsigned: Vec<(String, String)> = headers
        .iter()
        .filter(|(k, _)| !k.starts_with("Signature"))
        .cloned()
        .collect();
    let resp = Response {
        status: 404,
        headers: &unsigned,
        body: b"No ice cream today.\n",
    };
    assert_eq!(
        authenticate_response(
            &resp,
            &ICE_CREAM,
            P01_NONCE,
            &anchors(),
            &policy(&aud, T0 + 60, 60)
        )
        .unwrap_err(),
        Reason::NoSignature
    );
}

#[test]
fn p03_signed_request_with_body_es256() {
    let body = br#"{"flavor":"vanilla","amount":1}"#;
    let headers = h(&[
        ("Host", "svcb.example.com"),
        ("Content-Type", "application/json"),
        (
            "Content-Digest",
            "sha-256=:TzKXT0tUEfiTFkjRzwE8nCFnQljMuX5xwJaJgJCp+1g=:",
        ),
        ("Workload-Identity-Token", WIT_C),
        (
            "Signature-Input",
            r#"sig1=("@method" "@path" "@query" "workload-identity-token" "content-type" "content-digest");created=1795000000;expires=1795000300;nonce="c51d7a2e8f093b46a5c1d2e3f4a5b6c7";tag="wimse-workload-to-workload";wimse-aud="https://svcb.example.com/inventory/cones""#,
        ),
        (
            "Signature",
            "sig1=:n7QUfcBz5ruH3anRYFpW7drn1CInZfV4TZPxlqBIlHg1g78FnRhk7CQudkHN8kNGAHfsBTgIvfHGJMZ8f2QTbQ==:",
        ),
    ]);
    assert_eq!(content_digest(body), headers[2].1);
    let target = Target {
        method: "POST",
        scheme: "https",
        authority: "svcb.example.com",
        path: "/inventory/cones",
        query: None,
    };
    let req = Request {
        target,
        headers: &headers,
        body,
    };
    assert!(request_base(&req).contains("\n\"@query\": ?\n"));
    let aud = audiences();
    let (wit, _) = authenticate_request(&req, &anchors(), &policy(&aud, T0 + 60, 60)).unwrap();
    assert_eq!(wit.cnf.alg(), crate::wimse::jose::Alg::Es256);
    // N-03: the digest and its coverage removed, the signature kept.
    let n03: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| {
            if k == "Signature-Input" {
                (k.clone(), v.replace(" \"content-digest\"", ""))
            } else {
                (k.clone(), v.clone())
            }
        })
        .filter(|(k, _)| k != "Content-Digest")
        .collect();
    let r = Request {
        target,
        headers: &n03,
        body,
    };
    assert_eq!(
        authenticate_request(&r, &anchors(), &policy(&aud, T0 + 60, 60)).unwrap_err(),
        Reason::NoContentDigest
    );
    // N-04: another body under the same digest.
    let r = Request {
        target,
        headers: &headers,
        body: br#"{"flavor":"chocolate","amount":1}"#,
    };
    assert_eq!(
        authenticate_request(&r, &anchors(), &policy(&aud, T0 + 60, 60)).unwrap_err(),
        Reason::ContentDigestMismatch
    );
}

#[test]
fn p04_connect_covers_method_and_authority() {
    let headers = h(&[
        ("Host", "svcb.example.com:443"),
        ("Workload-Identity-Token", WIT_A),
        (
            "Signature-Input",
            r#"sig1=("@method" "@authority" "workload-identity-token");created=1795000000;expires=1795000300;nonce="9a0b1c2d3e4f5061728394a5b6c7d8e9";tag="wimse-workload-to-workload";wimse-aud="https://svcb.example.com""#,
        ),
        (
            "Signature",
            "sig1=:oQvU3xBjXSOTm2zDvjGMWa/lsOGPyB8+AYxoA9aNd1Dgx2ulyMynph+/lR6d6Vkdl1rXR62kHuaG0sG4q3m2AQ==:",
        ),
    ]);
    // The request target and Host carry the port; @authority omits the
    // default one (RFC 9421 §2.2.3).
    let target = Target {
        method: "CONNECT",
        scheme: "https",
        authority: "SVCB.example.com:443",
        path: "",
        query: None,
    };
    let req = Request {
        target,
        headers: &headers,
        body: b"",
    };
    assert!(request_base(&req).contains("\"@authority\": svcb.example.com\n"));
    let aud = audiences();
    authenticate_request(&req, &anchors(), &policy(&aud, T0 + 60, 60)).unwrap();
}

#[test]
fn p05_no_query_is_a_question_mark() {
    let headers = h(&[
        ("Host", "svcb.example.com"),
        ("Workload-Identity-Token", WIT_A),
        (
            "Signature-Input",
            r#"sig1=("@method" "@path" "@query" "workload-identity-token");created=1795000000;expires=1795000300;nonce="13579bdf2468ace013579bdf2468ace0";tag="wimse-workload-to-workload";wimse-aud="https://svcb.example.com/status""#,
        ),
        (
            "Signature",
            "sig1=:62NICDRikwhl4IlI2ls8cGIACVyuFNtmSZdYOZKiO88AqsKZLQuybOkQx5SQYkREcB0OiU4xT+qn9/hoAj1LAg==:",
        ),
    ]);
    let target = Target {
        method: "GET",
        scheme: "https",
        authority: "svcb.example.com",
        path: "/status",
        query: None,
    };
    let req = Request {
        target,
        headers: &headers,
        body: b"",
    };
    let aud = audiences();
    let (_, v) = authenticate_request(&req, &anchors(), &policy(&aud, T0 + 60, 60)).unwrap();
    assert!(!v.sign_response);
}

#[test]
fn p06_the_signature_is_chosen_by_tag_never_by_label() {
    let headers = h(&[
        ("Host", "svcb.example.com"),
        ("Workload-Identity-Token", WIT_A),
        (
            "Signature-Input",
            r#"sig1=("@method" "@path");created=1795000000;keyid="other-key";tag="example-other", sig2=("@method" "@path" "@query" "workload-identity-token");created=1795000000;expires=1795000300;nonce="f0e1d2c3b4a5968778695a4b3c2d1e0f";tag="wimse-workload-to-workload";wimse-aud="https://svcb.example.com/gimme-ice-cream""#,
        ),
        (
            "Signature",
            "sig1=:C9vDZlqwPqD3dPtkwhQDz0cmpsy0Z2tSE/ewIHjMCdgmdNN7nqrZTLLZqGobMOjswZF43HMaJXGGjFVuRYB5BQ==:, sig2=:Dyr5ErLhw5LmeYIztg6QZmfARn96ucIGuMXUgsyGj9MMc4Y9cQmQ6345/c8/n584kmlk1TfL7xmNVDQKkG7EAw==:",
        ),
    ]);
    let req = Request {
        target: ICE_CREAM,
        headers: &headers,
        body: b"",
    };
    let aud = audiences();
    let (_, v) = authenticate_request(&req, &anchors(), &policy(&aud, T0 + 60, 60)).unwrap();
    assert_eq!(v.label, "sig2");
    // The decoy verifies under its own key, over its own base: it is a real
    // signature, just not the WIMSE one.
    let other = PublicKey::from_jwk_with_alg(&jwk(OTHER)).unwrap();
    let decoy_base = "\"@method\": GET\n\"@path\": /gimme-ice-cream\n\"@signature-params\": (\"@method\" \"@path\");created=1795000000;keyid=\"other-key\";tag=\"example-other\"";
    let sig1 = crate::b64::std_decode(
        "C9vDZlqwPqD3dPtkwhQDz0cmpsy0Z2tSE/ewIHjMCdgmdNN7nqrZTLLZqGobMOjswZF43HMaJXGGjFVuRYB5BQ==",
    )
    .unwrap();
    assert!(other.verify(decoy_base.as_bytes(), &sig1));
}

/// The vectors' placeholder bases do not verify: the signatures are over
/// the full WIT.
#[test]
fn the_vectors_placeholder_bases_are_not_what_was_signed() {
    let headers = p01_headers();
    let req = Request {
        target: ICE_CREAM,
        headers: &headers,
        body: b"",
    };
    let base = request_base(&req).replace(WIT_A, "[WIT-A，§2 全文]");
    let sel = select(&headers).unwrap().unwrap();
    let a = PublicKey::from_jwk_with_alg(&{
        let mut j = jwk(SVC_A);
        j.as_object_mut().unwrap().remove("d");
        j
    })
    .unwrap();
    assert!(!a.verify(base.as_bytes(), &sel.signature));
}

#[test]
fn n09b_the_right_edge_of_the_window() {
    let headers = p01_headers();
    let req = Request {
        target: ICE_CREAM,
        headers: &headers,
        body: b"",
    };
    let aud = audiences();
    // With no skew: accept at expires, reject one second past it.
    assert!(authenticate_request(&req, &anchors(), &policy(&aud, T0 + 300, 0)).is_ok());
    assert_eq!(
        authenticate_request(&req, &anchors(), &policy(&aud, T0 + 301, 0)).unwrap_err(),
        Reason::Expired
    );
    // agentd's skew stretches the edge by max_skew (RFC 0060 §5).
    assert!(authenticate_request(&req, &anchors(), &policy(&aud, T0 + 360, 60)).is_ok());
    assert_eq!(
        authenticate_request(&req, &anchors(), &policy(&aud, T0 + 361, 60)).unwrap_err(),
        Reason::Expired
    );
    // N-09: an hour on.
    assert_eq!(
        authenticate_request(&req, &anchors(), &policy(&aud, T0 + 3600, 0)).unwrap_err(),
        Reason::Expired
    );
}

#[test]
fn n15_a_signature_by_another_key_and_algorithm_is_refused() {
    let headers = h(&[
        ("Workload-Identity-Token", WIT_A),
        (
            "Signature-Input",
            r#"sig1=("@method" "@path" "@query" "workload-identity-token");created=1795000000;expires=1795000300;nonce="abcdef0123456789abcdef0123456789";tag="wimse-workload-to-workload";wimse-aud="https://svcb.example.com/gimme-ice-cream""#,
        ),
        (
            "Signature",
            "sig1=:28GmtKZAQJ1w6QtPGGrrrXMhdSgWXCmMbTVIuFNUh+PvOWS1oySwSUAPGhhvoad18zrTZXYh/Dh0ixcHcfB77g==:",
        ),
    ]);
    let req = Request {
        target: ICE_CREAM,
        headers: &headers,
        body: b"",
    };
    let aud = audiences();
    assert_eq!(
        authenticate_request(&req, &anchors(), &policy(&aud, T0 + 60, 60)).unwrap_err(),
        Reason::Signature
    );
    // …and it is a valid ES256 signature under svcC's key, as the draft says.
    let sel = select(&headers).unwrap().unwrap();
    let mut c = jwk(SVC_C);
    c.as_object_mut().unwrap().remove("d");
    let c = PublicKey::from_jwk_with_alg(&c).unwrap();
    assert!(c.verify(request_base(&req).as_bytes(), &sel.signature));
}

// ---- messages agentd signs itself ----

fn wit_a() -> Wit {
    crate::wimse::wit::verify(WIT_A, &anchors(), T0, 60).unwrap()
}

/// Sign arbitrary components and parameters with svcA's key — the tool
/// for building each mutation with a VALID signature, so the rule under
/// test is the only thing wrong.
fn custom(
    target: &Target<'_>,
    headers: &[(String, String)],
    comps: &[(&str, bool)],
    params: Params,
    key: &SigningKey,
) -> Vec<(String, String)> {
    let items: Vec<(Bare, Params)> = comps
        .iter()
        .map(|(n, r)| component_item(&(n.to_string(), *r)))
        .collect();
    let t = *target;
    // A derived component agentd does not implement, or a header the
    // message lacks, still gets a value, so the signer can cover it and the
    // verifier is what refuses it.
    let base = signature_base(&items, &params, &|n, _| {
        Some(
            derived(&t, n)
                .or_else(|| field(headers, n))
                .unwrap_or_else(|| "absent".to_string()),
        )
    })
    .unwrap();
    let sig = key.sign(base.as_bytes()).unwrap();
    let mut out = headers.to_vec();
    out.push((
        "Signature-Input".into(),
        format!("w={}", sf::ser_inner_list(&items, &params)),
    ));
    out.push((
        "Signature".into(),
        format!("w={}", sf::ser_bare(&Bare::Bytes(sig))),
    ));
    out
}

fn params(over: &[(&str, Option<Bare>)]) -> Params {
    let mut p: Params = vec![
        ("created".into(), Bare::Integer(T0 as i64)),
        ("expires".into(), Bare::Integer(T0 as i64 + 60)),
        (
            "nonce".into(),
            Bare::String("0123456789abcdef0123456789abcdef".into()),
        ),
        ("tag".into(), Bare::String(crate::wimse::TAG.into())),
        (
            "wimse-aud".into(),
            Bare::String("https://svcb.example.com/gimme-ice-cream".into()),
        ),
    ];
    for (k, v) in over {
        p.retain(|(kk, _)| kk != k);
        if let Some(v) = v {
            p.push((k.to_string(), v.clone()));
        }
    }
    p
}

const STD: [(&str, bool); 4] = [
    ("@method", false),
    ("@path", false),
    ("@query", false),
    ("workload-identity-token", false),
];

fn check(
    headers: &[(String, String)],
    target: &Target<'_>,
    body: &[u8],
) -> Result<VerifiedRequest, Reason> {
    let aud = audiences();
    let req = Request {
        target: *target,
        headers,
        body,
    };
    verify_request(&req, &wit_a(), &policy(&aud, T0 + 10, 60))
}

fn base_headers() -> Vec<(String, String)> {
    h(&[("Workload-Identity-Token", WIT_A)])
}

#[test]
fn the_custom_signer_makes_a_valid_baseline() {
    let k = signer(SVC_A);
    let hs = custom(&ICE_CREAM, &base_headers(), &STD, params(&[]), &k);
    check(&hs, &ICE_CREAM, b"").unwrap();
}

#[test]
fn each_request_rule_refuses_alone() {
    let k = signer(SVC_A);
    let b = base_headers();
    let mk = |comps: &[(&str, bool)], p: Params| custom(&ICE_CREAM, &b, comps, p, &k);
    let refused = |hs: Vec<(String, String)>| check(&hs, &ICE_CREAM, b"").unwrap_err();

    // N-01: @query not covered.
    assert_eq!(
        refused(mk(
            &STD[..2]
                .iter()
                .chain(&STD[3..])
                .copied()
                .collect::<Vec<_>>(),
            params(&[])
        )),
        Reason::NotCovered("@query".into())
    );
    assert_eq!(
        refused(mk(
            &[
                ("@method", false),
                ("@query", false),
                ("workload-identity-token", false)
            ],
            params(&[])
        )),
        Reason::NotCovered("@path".into())
    );
    assert_eq!(
        refused(mk(
            &[
                ("@path", false),
                ("@query", false),
                ("workload-identity-token", false)
            ],
            params(&[])
        )),
        Reason::NotCovered("@method".into())
    );
    // A present WIT header that is not covered.
    assert_eq!(
        refused(mk(&STD[..3], params(&[]))),
        Reason::NotCovered("workload-identity-token".into())
    );
    // N-05 and each other required parameter.
    for p in ["created", "expires", "nonce", "wimse-aud"] {
        assert_eq!(
            refused(mk(&STD, params(&[(p, None)]))),
            Reason::MissingParam(match p {
                "created" => "created",
                "expires" => "expires",
                "nonce" => "nonce",
                _ => "wimse-aud",
            }),
            "{p}"
        );
    }
    // A parameter of the wrong type.
    assert_eq!(
        refused(mk(
            &STD,
            params(&[("created", Some(Bare::String("1".into())))])
        )),
        Reason::MissingParam("created")
    );
    assert_eq!(
        refused(mk(
            &STD,
            params(&[("wimse-sign-response", Some(Bare::Integer(1)))])
        )),
        Reason::MissingParam("wimse-sign-response")
    );
    // No tag: not a WIMSE signature at all.
    assert_eq!(
        refused(mk(&STD, params(&[("tag", None)]))),
        Reason::NoSignature
    );
    // N-06, N-07.
    assert_eq!(
        refused(mk(
            &STD,
            params(&[("keyid", Some(Bare::String("vec-a-key".into())))])
        )),
        Reason::ForbiddenParam("keyid")
    );
    assert_eq!(
        refused(mk(
            &STD,
            params(&[("alg", Some(Bare::String("ed25519".into())))])
        )),
        Reason::ForbiddenParam("alg")
    );
    // N-10: a trailing slash is another audience.
    assert_eq!(
        refused(mk(
            &STD,
            params(&[(
                "wimse-aud",
                Some(Bare::String(
                    "https://svcb.example.com/gimme-ice-cream/".into()
                ))
            )])
        )),
        Reason::Audience
    );
    // The window.
    assert_eq!(
        refused(mk(
            &STD,
            params(&[("created", Some(Bare::Integer(T0 as i64 + 71)))])
        )),
        Reason::NotYetValid
    );
    assert_eq!(
        refused(mk(
            &STD,
            params(&[
                ("created", Some(Bare::Integer(T0 as i64 - 100))),
                ("expires", Some(Bare::Integer(T0 as i64 - 51)))
            ])
        )),
        Reason::Expired
    );
    assert_eq!(
        refused(mk(
            &STD,
            params(&[("expires", Some(Bare::Integer(T0 as i64 + 301)))])
        )),
        Reason::Lifetime
    );
    assert_eq!(
        refused(mk(
            &STD,
            params(&[("expires", Some(Bare::Integer(T0 as i64 - 1)))])
        )),
        Reason::Lifetime
    );
    // A component repeated, one with an unknown parameter, `;req` on a
    // request, a derived component agentd does not implement, @status on a
    // request.
    let mut twice = STD.to_vec();
    twice.push(("@method", false));
    assert_eq!(
        refused(mk(&twice, params(&[]))),
        Reason::BadComponent("@method".into())
    );
    let mut req_on_request = STD.to_vec();
    req_on_request.push(("@path", true));
    assert_eq!(
        refused(mk(&req_on_request, params(&[]))),
        Reason::BadComponent("@path".into())
    );
    let mut unknown = STD.to_vec();
    unknown.push(("@target-uri", false));
    assert_eq!(
        refused(mk(&unknown, params(&[]))),
        Reason::BadComponent("@target-uri".into())
    );
    let mut status = STD.to_vec();
    status.push(("@status", false));
    assert_eq!(
        refused(mk(&status, params(&[]))),
        Reason::ForbiddenComponent("@status".into())
    );
    // A covered header the message does not carry.
    let mut absent = STD.to_vec();
    absent.push(("x-absent", false));
    assert_eq!(
        check(&mk(&absent, params(&[])), &ICE_CREAM, b"").unwrap_err(),
        Reason::CoveredAbsent("x-absent".into())
    );
}

#[test]
fn present_profile_headers_must_be_covered() {
    let k = signer(SVC_A);
    for (name, value) in [
        ("Content-Type", "text/plain"),
        ("Authorization", "Bearer x"),
        ("Txn-Token", "eyJ.txn.token"),
    ] {
        let mut b = base_headers();
        b.push((name.into(), value.into()));
        let hs = custom(&ICE_CREAM, &b, &STD, params(&[]), &k);
        assert_eq!(
            check(&hs, &ICE_CREAM, b"").unwrap_err(),
            Reason::NotCovered(name.to_ascii_lowercase()),
            "{name}"
        );
        let mut comps = STD.to_vec();
        let lower = name.to_ascii_lowercase();
        comps.push((lower.as_str(), false));
        let hs = custom(&ICE_CREAM, &b, &comps, params(&[]), &k);
        check(&hs, &ICE_CREAM, b"").unwrap();
    }
}

#[test]
fn a_tampered_covered_component_breaks_the_signature() {
    let k = signer(SVC_A);
    let hs = custom(&ICE_CREAM, &base_headers(), &STD, params(&[]), &k);
    for t in [
        Target {
            method: "POST",
            ..ICE_CREAM
        },
        Target {
            path: "/other",
            ..ICE_CREAM
        },
        Target {
            query: Some("flavor=chocolate"),
            ..ICE_CREAM
        },
        Target {
            query: None,
            ..ICE_CREAM
        },
    ] {
        assert_eq!(check(&hs, &t, b"").unwrap_err(), Reason::Signature);
    }
    // The authority is not covered outside CONNECT: a proxy may rewrite it.
    check(
        &hs,
        &Target {
            authority: "internal.svc:8443",
            ..ICE_CREAM
        },
        b"",
    )
    .unwrap();
}

#[test]
fn n02_connect_must_not_cover_path_or_query() {
    let k = signer(SVC_A);
    let connect = Target {
        method: "CONNECT",
        scheme: "https",
        authority: "svcb.example.com:443",
        path: "",
        query: None,
    };
    let b = base_headers();
    let p = params(&[(
        "wimse-aud",
        Some(Bare::String("https://svcb.example.com".into())),
    )]);
    let ok = custom(
        &connect,
        &b,
        &[
            ("@method", false),
            ("@authority", false),
            ("workload-identity-token", false),
        ],
        p.clone(),
        &k,
    );
    check(&ok, &connect, b"").unwrap();
    for extra in ["@path", "@query"] {
        let hs = custom(
            &connect,
            &b,
            &[
                ("@method", false),
                ("@authority", false),
                (extra, false),
                ("workload-identity-token", false),
            ],
            p.clone(),
            &k,
        );
        assert_eq!(
            check(&hs, &connect, b"").unwrap_err(),
            Reason::ForbiddenComponent(extra.into())
        );
    }
    let hs = custom(
        &connect,
        &b,
        &[("@method", false), ("workload-identity-token", false)],
        p,
        &k,
    );
    assert_eq!(
        check(&hs, &connect, b"").unwrap_err(),
        Reason::NotCovered("@authority".into())
    );
}

#[test]
fn n08_two_tagged_signatures_refuse_the_message() {
    let k = signer(SVC_A);
    let one = custom(&ICE_CREAM, &base_headers(), &STD, params(&[]), &k);
    // A second member, another label, the same tag.
    let mut two = one.clone();
    let input = field(&one, "signature-input")
        .unwrap()
        .replacen("w=", "x=", 1);
    let sig = field(&one, "signature").unwrap().replacen("w=", "x=", 1);
    two.push(("Signature-Input".into(), input));
    two.push(("Signature".into(), sig));
    assert_eq!(
        check(&two, &ICE_CREAM, b"").unwrap_err(),
        Reason::MultipleTagged
    );
}

#[test]
fn the_wit_header_is_the_one_verified() {
    let k = signer(SVC_A);
    let hs = custom(&ICE_CREAM, &base_headers(), &STD, params(&[]), &k);
    let aud = audiences();
    let req = Request {
        target: ICE_CREAM,
        headers: &hs,
        body: b"",
    };
    let wit_b = crate::wimse::wit::verify(WIT_B, &anchors(), T0, 60).unwrap();
    assert_eq!(
        verify_request(&req, &wit_b, &policy(&aud, T0 + 10, 60)).unwrap_err(),
        Reason::WitMismatch
    );
    let mut doubled = hs.clone();
    doubled.push(("workload-identity-token".into(), WIT_A.into()));
    let req = Request {
        target: ICE_CREAM,
        headers: &doubled,
        body: b"",
    };
    assert_eq!(
        authenticate_request(&req, &anchors(), &policy(&aud, T0 + 10, 60)).unwrap_err(),
        Reason::MultipleWits
    );
    let none: Vec<(String, String)> = hs
        .iter()
        .filter(|(k, _)| k != "Workload-Identity-Token")
        .cloned()
        .collect();
    let req = Request {
        target: ICE_CREAM,
        headers: &none,
        body: b"",
    };
    assert_eq!(
        authenticate_request(&req, &anchors(), &policy(&aud, T0 + 10, 60)).unwrap_err(),
        Reason::NoWit
    );
    // N-20's probe: a valid signature with an expired WIT is refused at the
    // WIT, before the signature is looked at.
    let req = Request {
        target: ICE_CREAM,
        headers: &hs,
        body: b"",
    };
    assert_eq!(
        authenticate_request(&req, &anchors(), &policy(&aud, T0 + 3600 + 61, 60)).unwrap_err(),
        Reason::Wit(crate::wimse::wit::WitError::Expired)
    );
}

#[test]
fn an_algorithm_the_policy_does_not_allow_is_refused() {
    let k = signer(SVC_A);
    let hs = custom(&ICE_CREAM, &base_headers(), &STD, params(&[]), &k);
    let aud = audiences();
    let req = Request {
        target: ICE_CREAM,
        headers: &hs,
        body: b"",
    };
    let only_es = [crate::wimse::jose::Alg::Es256];
    let p = Policy {
        algs: Some(&only_es),
        ..policy(&aud, T0 + 10, 60)
    };
    assert_eq!(
        verify_request(&req, &wit_a(), &p).unwrap_err(),
        Reason::AlgNotAllowed(crate::wimse::jose::Alg::Ed25519)
    );
}

#[test]
fn malformed_signature_fields_are_refused() {
    let mut hs = base_headers();
    hs.push(("Signature-Input".into(), "w=(\"@method\" ".into()));
    hs.push(("Signature".into(), "w=:AA==:".into()));
    assert_eq!(
        check(&hs, &ICE_CREAM, b"").unwrap_err(),
        Reason::Malformed("Signature-Input")
    );
    let k = signer(SVC_A);
    let good = custom(&ICE_CREAM, &base_headers(), &STD, params(&[]), &k);
    let mut no_sig: Vec<(String, String)> = good
        .iter()
        .filter(|(k, _)| k != "Signature")
        .cloned()
        .collect();
    assert_eq!(
        check(&no_sig, &ICE_CREAM, b"").unwrap_err(),
        Reason::NoSignatureValue
    );
    no_sig.push(("Signature".into(), "w=\"not bytes\"".into()));
    assert_eq!(
        check(&no_sig, &ICE_CREAM, b"").unwrap_err(),
        Reason::Malformed("the Signature member is not a byte sequence")
    );
    // No Signature-Input at all: no WIMSE signature.
    assert_eq!(
        check(&base_headers(), &ICE_CREAM, b"").unwrap_err(),
        Reason::NoSignature
    );
}

#[test]
fn content_digests_in_either_algorithm_and_unknown_ones() {
    let body = b"hello";
    check_digest(&content_digest(body), body).unwrap();
    let sha512 = format!(
        "sha-512=:{}:",
        crate::b64::std_pad(ring::digest::digest(&ring::digest::SHA512, body).as_ref())
    );
    check_digest(&sha512, body).unwrap();
    check_digest(&format!("md5=:AAAA:, {}", content_digest(body)), body).unwrap();
    assert_eq!(
        check_digest("md5=:AAAA:", body).unwrap_err(),
        Reason::ContentDigestUnsupported
    );
    assert_eq!(
        check_digest(&content_digest(b"other"), body).unwrap_err(),
        Reason::ContentDigestMismatch
    );
    assert_eq!(
        check_digest("sha-256=\"text\"", body).unwrap_err(),
        Reason::Malformed("a Content-Digest member is not a byte sequence")
    );
}

// ---- sign → verify round trips ----

/// A WIT for `sub` bound to `cnf`, from the vectors' issuer.
fn wit_for_key(sub: &str, cnf: &SigningKey) -> String {
    let issuer = signer(ISSUER);
    crate::wimse::jose::sign_compact(
        &json!({"typ": "wit+jwt", "kid": "issuer-key"}),
        &json!({"sub": sub, "exp": T0 + 3600, "cnf": {"jwk": cnf.public().jwk()}}),
        &issuer,
    )
    .unwrap()
}

#[test]
fn requests_round_trip_for_every_algorithm() {
    for alg in crate::wimse::jose::Alg::ALL {
        let key = crate::wimse::jose::tests::key(alg);
        let wit = wit_for_key("wimse://example.com/caller", &key);
        let body = br#"{"jsonrpc":"2.0"}"#;
        let headers = h(&[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer t"),
        ]);
        let target = Target {
            method: "POST",
            scheme: "https",
            authority: "svcb.example.com",
            path: "/mcp",
            query: Some("a=1"),
        };
        let req = Request {
            target,
            headers: &headers,
            body,
        };
        let signed = sign_request(
            &req,
            &wit,
            &key,
            &RequestSigning {
                audience: "https://svcb.example.com",
                sign_response: true,
                created: T0,
                ttl: 60,
            },
        )
        .unwrap();
        assert_eq!(signed.nonce.len(), 32, "128 bits, hex");
        assert_eq!(signed.expires, T0 + 60);
        let mut all = headers.clone();
        all.extend(signed.headers.clone());
        let input = field(&all, "signature-input").unwrap();
        assert_eq!(
            input,
            format!(
                "wimse=(\"@method\" \"@path\" \"@query\" \"content-type\" \"content-digest\" \"authorization\" \"workload-identity-token\");created={T0};expires={};nonce=\"{}\";tag=\"wimse-workload-to-workload\";wimse-aud=\"https://svcb.example.com\";wimse-sign-response",
                T0 + 60,
                signed.nonce
            ),
            "{alg}"
        );
        assert!(!input.contains("keyid") && !input.contains("alg="));
        assert_eq!(field(&all, "content-digest").unwrap(), content_digest(body));
        let req = Request {
            target,
            headers: &all,
            body,
        };
        let aud = vec!["https://svcb.example.com".to_string()];
        let (w, v) = authenticate_request(&req, &anchors(), &policy(&aud, T0 + 5, 60))
            .unwrap_or_else(|e| panic!("{alg}: {e}"));
        assert_eq!(w.id.normalized(), "wimse://example.com/caller");
        assert!(v.sign_response);
        assert_eq!(v.nonce, signed.nonce);

        // The server answers, signed with its own WIT, echoing the nonce.
        let server_key = crate::wimse::jose::tests::key(alg);
        let server_wit = wit_for_key("wimse://example.com/server", &server_key);
        let rbody = b"{\"result\":1}";
        let rheaders = h(&[("Content-Type", "application/json")]);
        let resp = Response {
            status: 200,
            headers: &rheaders,
            body: rbody,
        };
        let rs = sign_response(
            &resp,
            &target,
            &v.nonce,
            &server_wit,
            &server_key,
            T0 + 6,
            60,
        )
        .unwrap();
        let mut rall = rheaders.clone();
        rall.extend(rs.headers);
        assert_eq!(
            field(&rall, "signature-input").unwrap(),
            format!(
                "wimse=(\"@status\" \"workload-identity-token\" \"content-type\" \"content-digest\" \"@method\";req \"@path\";req \"@query\";req);created={};expires={};nonce=\"{}\";tag=\"wimse-workload-to-workload\";wimse-req-nonce=\"{}\"",
                T0 + 6,
                T0 + 66,
                rs.nonce,
                v.nonce
            )
        );
        let resp = Response {
            status: 200,
            headers: &rall,
            body: rbody,
        };
        let (sw, _) = authenticate_response(
            &resp,
            &target,
            &signed.nonce,
            &anchors(),
            &policy(&aud, T0 + 7, 60),
        )
        .unwrap_or_else(|e| panic!("{alg} response: {e}"));
        assert_eq!(sw.id.normalized(), "wimse://example.com/server");
        // Another status under the same signature is refused.
        let resp = Response {
            status: 500,
            headers: &rall,
            body: rbody,
        };
        assert_eq!(
            authenticate_response(
                &resp,
                &target,
                &signed.nonce,
                &anchors(),
                &policy(&aud, T0 + 7, 60)
            )
            .unwrap_err(),
            Reason::Signature
        );
        // …and so is the answer to another request.
        let other = Target {
            path: "/elsewhere",
            ..target
        };
        let resp = Response {
            status: 200,
            headers: &rall,
            body: rbody,
        };
        assert_eq!(
            authenticate_response(
                &resp,
                &other,
                &signed.nonce,
                &anchors(),
                &policy(&aud, T0 + 7, 60)
            )
            .unwrap_err(),
            Reason::Signature
        );
    }
}

#[test]
fn signing_keeps_other_signatures_and_picks_a_free_label() {
    let key = signer(SVC_A);
    let headers = h(&[
        (
            "Signature-Input",
            "wimse=(\"@method\");created=1;tag=\"aauth\"",
        ),
        ("Signature", "wimse=:AAAA:"),
        ("Workload-Identity-Token", WIT_A),
    ]);
    let req = Request {
        target: ICE_CREAM,
        headers: &headers,
        body: b"",
    };
    let s = sign_request(
        &req,
        WIT_A,
        &key,
        &RequestSigning {
            audience: "https://svcb.example.com/gimme-ice-cream",
            sign_response: false,
            created: T0,
            ttl: 60,
        },
    )
    .unwrap();
    assert_eq!(s.label, "wimse-1");
    // The WIT the message already carries is not added twice.
    assert!(
        !s.headers
            .iter()
            .any(|(k, _)| k == "Workload-Identity-Token")
    );
    let mut all = headers.clone();
    all.extend(s.headers);
    let aud = audiences();
    let req = Request {
        target: ICE_CREAM,
        headers: &all,
        body: b"",
    };
    let (_, v) = authenticate_request(&req, &anchors(), &policy(&aud, T0 + 1, 60)).unwrap();
    assert_eq!(v.label, "wimse-1");
    assert!(!v.sign_response);
}

#[test]
fn signing_refuses_what_it_cannot_cover_honestly() {
    let key = signer(SVC_A);
    let opts = RequestSigning {
        audience: "https://svcb.example.com",
        sign_response: false,
        created: T0,
        ttl: 60,
    };
    // A message carrying another WIT.
    let headers = h(&[("Workload-Identity-Token", WIT_B)]);
    let req = Request {
        target: ICE_CREAM,
        headers: &headers,
        body: b"",
    };
    assert!(sign_request(&req, WIT_A, &key, &opts).is_err());
    // A digest that does not match the body.
    let headers = h(&[("Content-Digest", &content_digest(b"x"))]);
    let req = Request {
        target: ICE_CREAM,
        headers: &headers,
        body: b"y",
    };
    assert!(sign_request(&req, WIT_A, &key, &opts).is_err());
    // An audience that is not an sf-string.
    let req = Request {
        target: ICE_CREAM,
        headers: &[],
        body: b"",
    };
    let bad = RequestSigning {
        audience: "https://x\u{7f}",
        ..opts
    };
    assert!(sign_request(&req, WIT_A, &key, &bad).is_err());
}

#[test]
fn a_connect_answer_covers_the_requests_authority() {
    let key = signer(SVC_B);
    let connect = Target {
        method: "CONNECT",
        scheme: "https",
        authority: "svcb.example.com:443",
        path: "",
        query: None,
    };
    let resp = Response {
        status: 200,
        headers: &[],
        body: b"",
    };
    let s = sign_response(&resp, &connect, P01_NONCE, WIT_B, &key, T0, 60).unwrap();
    let input = field(&s.headers, "signature-input").unwrap();
    assert!(
        input.contains("\"@method\";req \"@authority\";req)"),
        "{input}"
    );
    let resp = Response {
        status: 200,
        headers: &s.headers,
        body: b"",
    };
    let aud = audiences();
    authenticate_response(
        &resp,
        &connect,
        P01_NONCE,
        &anchors(),
        &policy(&aud, T0 + 1, 60),
    )
    .unwrap();
    // N-21: a CONNECT answer covering @path;req is refused.
    let items = [
        ("@status", false),
        ("workload-identity-token", false),
        ("@method", true),
        ("@authority", true),
        ("@path", true),
    ];
    let p: Params = vec![
        ("created".into(), Bare::Integer(T0 as i64)),
        ("expires".into(), Bare::Integer(T0 as i64 + 60)),
        ("nonce".into(), Bare::String("ab".repeat(16))),
        ("tag".into(), Bare::String(crate::wimse::TAG.into())),
        ("wimse-req-nonce".into(), Bare::String(P01_NONCE.into())),
    ];
    let items: Vec<(Bare, Params)> = items
        .iter()
        .map(|(n, r)| component_item(&(n.to_string(), *r)))
        .collect();
    let rh = h(&[("Workload-Identity-Token", WIT_B)]);
    let base = signature_base(&items, &p, &|n, r| {
        if r {
            derived(&connect, n)
        } else if n == "@status" {
            Some("200".into())
        } else {
            field(&rh, n)
        }
    })
    .unwrap();
    let mut hs = rh.clone();
    hs.push((
        "Signature-Input".into(),
        format!("r={}", sf::ser_inner_list(&items, &p)),
    ));
    hs.push((
        "Signature".into(),
        format!(
            "r={}",
            sf::ser_bare(&Bare::Bytes(key.sign(base.as_bytes()).unwrap()))
        ),
    ));
    let resp = Response {
        status: 200,
        headers: &hs,
        body: b"",
    };
    assert_eq!(
        authenticate_response(
            &resp,
            &connect,
            P01_NONCE,
            &anchors(),
            &policy(&aud, T0 + 1, 60)
        )
        .unwrap_err(),
        Reason::ForbiddenComponent("@path;req".into())
    );
}

#[test]
fn n12_a_response_without_wimse_req_nonce_is_refused() {
    let key = signer(SVC_B);
    let rh = h(&[("Workload-Identity-Token", WIT_B)]);
    let comps = [
        ("@status", false),
        ("workload-identity-token", false),
        ("@method", true),
        ("@path", true),
        ("@query", true),
    ];
    let items: Vec<(Bare, Params)> = comps
        .iter()
        .map(|(n, r)| component_item(&(n.to_string(), *r)))
        .collect();
    let p: Params = vec![
        ("created".into(), Bare::Integer(T0 as i64)),
        ("expires".into(), Bare::Integer(T0 as i64 + 60)),
        ("nonce".into(), Bare::String("ab".repeat(16))),
        ("tag".into(), Bare::String(crate::wimse::TAG.into())),
    ];
    let base = signature_base(&items, &p, &|n, r| {
        if r {
            derived(&ICE_CREAM, n)
        } else if n == "@status" {
            Some("404".into())
        } else {
            field(&rh, n)
        }
    })
    .unwrap();
    let mut hs = rh.clone();
    hs.push((
        "Signature-Input".into(),
        format!("r={}", sf::ser_inner_list(&items, &p)),
    ));
    hs.push((
        "Signature".into(),
        format!(
            "r={}",
            sf::ser_bare(&Bare::Bytes(key.sign(base.as_bytes()).unwrap()))
        ),
    ));
    let resp = Response {
        status: 404,
        headers: &hs,
        body: b"",
    };
    let aud = audiences();
    assert_eq!(
        authenticate_response(
            &resp,
            &ICE_CREAM,
            P01_NONCE,
            &anchors(),
            &policy(&aud, T0 + 1, 60)
        )
        .unwrap_err(),
        Reason::MissingParam("wimse-req-nonce")
    );
}

#[test]
fn derived_components_follow_rfc_9421() {
    let t = Target {
        method: "GET",
        scheme: "http",
        authority: "Example.COM:80",
        path: "",
        query: Some(""),
    };
    assert_eq!(derived(&t, "@authority").unwrap(), "example.com");
    assert_eq!(derived(&t, "@path").unwrap(), "/");
    assert_eq!(derived(&t, "@query").unwrap(), "?");
    let t = Target {
        scheme: "https",
        authority: "example.com:8443",
        ..t
    };
    assert_eq!(derived(&t, "@authority").unwrap(), "example.com:8443");
    // Field values: trimmed, repeated lines joined with ", ".
    let hs = h(&[("X-A", " one "), ("x-a", "two")]);
    assert_eq!(field(&hs, "x-a").unwrap(), "one, two");
}
