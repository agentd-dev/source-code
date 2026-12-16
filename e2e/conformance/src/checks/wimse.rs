// SPDX-License-Identifier: AGPL-3.0-only
//! WIMSE workload authentication at the A2A listener (RFC 0060 §5), held from
//! outside: a workload that knows agentd only by its card mints its Workload
//! Identity Token and its proofs here, from the drafts — the WIT
//! (draft-ietf-wimse-workload-creds), the Workload Proof Token
//! (draft-ietf-wimse-wpt) and the http-signature profile's refusal
//! (draft-ietf-wimse-http-signature) — with `ring`'s Ed25519, never from
//! agentd's library.

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};

use crate::checks::probe::{b64url, now, random_id, sha256};
use crate::checks::util::{
    Headers, free_port, get_card, header, mock_llm, post_full, rpc_body, wait_ready, write_file,
};
use crate::harness::{Daemon, MockLlm, TempDir};
use crate::{Category, Check, Harness, Outcome};

pub fn checks() -> Vec<Check> {
    vec![
        Check {
            id: "wimse/card-declares-the-proofs",
            category: Category::Wimse,
            desc: "a listener with a WIMSE trust domain declares an HTTP scheme `WPT` and the wimse extension, never required, naming the trust domain and both proofs",
            run: card_declares_the_proofs,
        },
        Check {
            id: "wimse/wpt-names-the-workload",
            category: Category::Wimse,
            desc: "a WIT and a Workload Proof Token bound to it (`wth`) are the principal the `workload` rule matching its identifier names; the same WPT again (its `jti`) is refused 401 `WWW-Authenticate: WPT`, and a workload no rule names is given nothing",
            run: wpt_names_the_workload,
        },
        Check {
            id: "wimse/wpt-refusals-say-nothing",
            category: Category::Wimse,
            desc: "a WPT for another audience, one beside an expired WIT, one beside a WIT from a trust domain the listener does not name, and one not bound to the WIT presented are each refused 401 `WWW-Authenticate: WPT` with the same answer",
            run: wpt_refusals_say_nothing,
        },
        Check {
            id: "wimse/signature-refusal-is-a-problem",
            category: Category::Wimse,
            desc: "a request signed under the wimse-workload-to-workload tag whose signature does not verify is refused 400 with the RFC 9457 problem `wimse-signature-invalid`, and a request carrying both proofs is refused too",
            run: signature_refusal_is_a_problem,
        },
    ]
}

const TD: &str = "td.example";
const AUD: &str = "https://agent.conformance.example";
const WORKLOAD: &str = "spiffe://td.example/agents/caller";

/// An Ed25519 key and its public JWK.
struct Ed {
    pair: Ed25519KeyPair,
    jwk: Value,
}

impl Ed {
    fn generate(kid: Option<&str>) -> Ed {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate an Ed25519 key");
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("read it back");
        let mut jwk = json!({
            "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA",
            "x": b64url(pair.public_key().as_ref()),
        });
        if let Some(kid) = kid {
            jwk["kid"] = json!(kid);
        }
        Ed { pair, jwk }
    }

    /// A compact JWS over `header` and `claims`, EdDSA.
    fn sign(&self, header: &Value, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            b64url(header.to_string().as_bytes()),
            b64url(claims.to_string().as_bytes())
        );
        let sig = self.pair.sign(input.as_bytes());
        format!("{input}.{}", b64url(sig.as_ref()))
    }
}

/// A trust domain's issuer, and a workload's key.
struct World {
    issuer: Ed,
    workload: Ed,
}

impl World {
    fn new() -> World {
        World {
            issuer: Ed::generate(Some("issuer-1")),
            workload: Ed::generate(None),
        }
    }

    /// A WIT for `sub`, expiring `exp_in` seconds from now, issued by
    /// `issuer`, binding the workload's key.
    fn wit_by(&self, issuer: &Ed, sub: &str, exp_in: i64) -> String {
        let t = now() as i64;
        issuer.sign(
            &json!({"alg": "EdDSA", "typ": "wit+jwt", "kid": "issuer-1"}),
            &json!({
                "iss": format!("https://issuer.{TD}"),
                "sub": sub,
                "iat": t.min(t + exp_in - 1),
                "exp": t + exp_in,
                "jti": random_id(),
                "cnf": {"jwk": self.workload.jwk},
            }),
        )
    }

    fn wit(&self, sub: &str) -> String {
        self.wit_by(&self.issuer, sub, 300)
    }

    /// A WPT for `aud`, bound to `wit`.
    fn wpt(&self, wit: &str, aud: &str) -> String {
        self.workload.sign(
            &json!({"alg": "EdDSA", "typ": "wpt+jwt"}),
            &json!({
                "aud": aud,
                "exp": now() + 60,
                "jti": random_id(),
                "wth": b64url(&sha256(wit.as_bytes())),
            }),
        )
    }
}

/// A booted daemon with a WIMSE trust domain; everything stops on drop.
struct Booted {
    _daemon: Daemon,
    _llm: MockLlm,
    _tmp: TempDir,
    addr: String,
}

fn boot(h: &Harness, w: &World) -> Booted {
    let tmp = h.tempdir();
    let llm = mock_llm(h, &tmp, &json!({"turns": [{"content": "unused"}]}));
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let keys = write_file(
        &tmp,
        "td.jwks",
        &json!({"keys": [w.issuer.jwk]}).to_string(),
    );
    let cfg = format!(
        "\
         agent:\n  name: wimse-conf\n  instruction: You are a helpful test agent.\n  preflight: never\n\
         intelligence:\n  endpoints: {llm}\n  model: mock\n\
         store:\n  kind: memory\n\
         a2a:\n  listen: http://127.0.0.1:{port}\n  principals:\n    - id: caller\n      role: operator\n      match: {{ workload: \"spiffe://{TD}/agents/caller\" }}\n\
         wimse:\n  trust_domains:\n    - name: {TD}\n      keys: {keys}\n  audiences: [\"{AUD}\"]\n\
         lifecycle:\n  run_until: drained\n",
        llm = llm.uri
    );
    let cfg = write_file(&tmp, "agentd.yaml", &cfg);
    let daemon = h.spawn(&["--config", &cfg]);
    wait_ready(&addr);
    Booted {
        _daemon: daemon,
        _llm: llm,
        _tmp: tmp,
        addr,
    }
}

/// `agentd.operator/status`, the operator extension activated, with
/// `extra` headers: the status, the headers and the envelope.
fn status_with(addr: &str, extra: &[(&str, &str)]) -> (u16, Headers, Value) {
    let mut h: Vec<(&str, &str)> = vec![("A2A-Extensions", "https://agentd.dev/a2a/ext/operator")];
    h.extend_from_slice(extra);
    let (status, headers, body) =
        post_full(addr, &rpc_body(1, "agentd.operator/status", json!({})), &h);
    (
        status,
        headers,
        serde_json::from_str(&body).unwrap_or(Value::Null),
    )
}

/// Call with a WIT and a WPT.
fn with_wpt(addr: &str, wit: &str, wpt: &str) -> (u16, Headers, Value) {
    let auth = format!("WPT {wpt}");
    status_with(
        addr,
        &[("Workload-Identity-Token", wit), ("Authorization", &auth)],
    )
}

fn wpt_refused(what: &str, (status, headers, _): &(u16, Headers, Value)) -> Result<(), String> {
    let challenge = header(headers, "www-authenticate").unwrap_or_default();
    if *status == 401 && challenge.trim().eq_ignore_ascii_case("WPT") {
        Ok(())
    } else {
        Err(format!(
            "{what}: want 401 with WWW-Authenticate: WPT, got {status} {challenge:?}"
        ))
    }
}

fn card_declares_the_proofs(h: &Harness) -> Outcome {
    let w = World::new();
    let b = boot(h, &w);
    let card = get_card(&b.addr);
    let wpt = card["securitySchemes"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .any(|s| {
            s["httpAuthSecurityScheme"]["scheme"]
                .as_str()
                .is_some_and(|x| x.eq_ignore_ascii_case("WPT"))
        });
    if !wpt {
        return Outcome::fail(format!("no HTTP scheme `WPT` on the card: {card}"));
    }
    let Some(ext) = card["capabilities"]["extensions"].as_array().and_then(|e| {
        e.iter()
            .find(|x| x["uri"] == "https://agentd.dev/a2a/ext/wimse")
    }) else {
        return Outcome::fail(format!("the wimse extension is not declared: {card}"));
    };
    let mut proofs: Vec<&str> = ext["params"]["proofs"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    proofs.sort_unstable();
    Outcome::require(
        ext["required"] != true
            && ext["params"]["trustDomains"] == json!([TD])
            && proofs == ["http-signature", "wpt"],
        format!("the wimse extension should name {TD} and both proofs, not required: {ext}"),
    )
}

fn wpt_names_the_workload(h: &Harness) -> Outcome {
    let w = World::new();
    let b = boot(h, &w);
    let wit = w.wit(WORKLOAD);
    let wpt = w.wpt(&wit, AUD);
    let (status, _, v) = with_wpt(&b.addr, &wit, &wpt);
    if status != 200 || !v["result"].is_object() {
        return Outcome::fail(format!(
            "a WIT and WPT the `workload` rule names should read the operator status: {status} {v}"
        ));
    }
    if let Err(e) = wpt_refused("the same WPT again", &with_wpt(&b.addr, &wit, &wpt)) {
        return Outcome::fail(e);
    }
    // Proven, but named by no rule: no role here.
    let other = w.wit("spiffe://td.example/elsewhere/x");
    let (status, _, v) = with_wpt(&b.addr, &other, &w.wpt(&other, AUD));
    if v["result"].is_object() {
        return Outcome::fail(format!(
            "a workload no rule names was answered: {status} {v}"
        ));
    }
    // Nothing presented: the workload rule names nobody.
    let (status, _, v) = status_with(&b.addr, &[]);
    Outcome::require(
        !v["result"].is_object(),
        format!("a caller presenting nothing was answered: {status} {v}"),
    )
}

fn wpt_refusals_say_nothing(h: &Harness) -> Outcome {
    let w = World::new();
    let b = boot(h, &w);
    let wit = w.wit(WORKLOAD);
    let expired = w.wit_by(&w.issuer, WORKLOAD, -900);
    let stranger = w.wit_by(&w.issuer, "spiffe://other.example/agents/caller", 300);
    let forged = w.wit_by(&Ed::generate(Some("issuer-1")), WORKLOAD, 300);
    let another = w.wit(WORKLOAD);
    let cases = [
        (
            "another audience",
            wit.clone(),
            w.wpt(&wit, "https://elsewhere.example"),
        ),
        ("an expired WIT", expired.clone(), w.wpt(&expired, AUD)),
        (
            "an untrusted domain",
            stranger.clone(),
            w.wpt(&stranger, AUD),
        ),
        (
            "a WIT its issuer did not sign",
            forged.clone(),
            w.wpt(&forged, AUD),
        ),
        (
            "a WPT bound to another WIT",
            wit.clone(),
            w.wpt(&another, AUD),
        ),
    ];
    let mut bodies = Vec::new();
    for (what, wit, wpt) in cases {
        let r = with_wpt(&b.addr, &wit, &wpt);
        if let Err(e) = wpt_refused(what, &r) {
            return Outcome::fail(e);
        }
        bodies.push(r.2.to_string());
    }
    bodies.dedup();
    Outcome::require(
        bodies.len() == 1,
        format!("the refusals should not differ: {bodies:?}"),
    )
}

fn signature_refusal_is_a_problem(h: &Harness) -> Outcome {
    let w = World::new();
    let b = boot(h, &w);
    let wit = w.wit(WORKLOAD);
    let t = now();
    let input = format!(
        "wimse=(\"@method\" \"@target-uri\" \"workload-identity-token\");created={t};expires={};nonce=\"{}\";tag=\"wimse-workload-to-workload\"",
        t + 60,
        random_id()
    );
    let sig = format!("wimse=:{}:", "A".repeat(86) + "==");
    let signed = [
        ("Workload-Identity-Token", wit.as_str()),
        ("Signature-Input", input.as_str()),
        ("Signature", sig.as_str()),
    ];
    let (status, headers, v) = status_with(&b.addr, &signed);
    let ctype = header(&headers, "content-type").unwrap_or_default();
    if status != 400
        || !ctype.starts_with("application/problem+json")
        || v["type"] != "https://iana.org/assignments/http-problem-types#wimse-signature-invalid"
    {
        return Outcome::fail(format!(
            "a WIMSE signature that does not verify: want 400 problem wimse-signature-invalid, got {status} {ctype:?} {v}"
        ));
    }
    // Both proofs at once: refused, whichever would verify.
    let auth = format!("WPT {}", w.wpt(&wit, AUD));
    let mut both = signed.to_vec();
    both.push(("Authorization", &auth));
    let (status, _, v) = status_with(&b.addr, &both);
    Outcome::require(
        !v["result"].is_object() && (status == 400 || status == 401),
        format!("a request with both proofs should be refused: {status} {v}"),
    )
}
