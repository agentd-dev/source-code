// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use serde_json::json;

fn settings(doc: Value) -> Settings {
    Settings::from_document(doc, "t").unwrap()
}

/// `wimse::validate`'s errors, and each `auth:` block's own, but for the
/// refusals of a build without the feature.
fn errors(doc: Value) -> Vec<String> {
    let mut e = all_errors(doc);
    e.retain(|m| !m.contains(NO_FEATURE));
    e
}

fn all_errors(doc: Value) -> Vec<String> {
    let s = settings(doc);
    let mut d = Diagnostics::default();
    validate(&s, &mut d);
    for x in sites(&s) {
        d.errors.extend(auth_block(x.auth, &x.at));
    }
    d.errors
}

fn has(errs: &[String], needle: &str) -> bool {
    errs.iter().any(|e| e.contains(needle))
}

fn files() -> Value {
    json!({"wit_file": "/run/wimse/wit.jwt", "key_file": "/run/wimse/key.jwk"})
}

#[test]
fn defaults_accept_both_proofs_with_a_minute_of_skew() {
    let s = settings(json!({}));
    assert!(!s.wimse.is_set());
    assert_eq!(s.wimse.proofs, [Proof::HttpSignature, Proof::Wpt]);
    assert_eq!(s.wimse.max_skew.0, DEFAULT_MAX_SKEW);
    let s = settings(json!({"wimse": {"proofs": ["wpt"], "max_skew": "30s"}}));
    assert_eq!(s.wimse.proofs, [Proof::Wpt]);
    assert_eq!(s.wimse.max_skew.0, Duration::from_secs(30));
}

#[test]
fn unknown_fields_are_refused() {
    for doc in [
        json!({"wimse": {"nope": 1}}),
        json!({"wimse": {"identity": {"wit": "x"}}}),
        json!({"wimse": {"identity": {"workload_api": {"path": "x"}}}}),
        json!({"wimse": {"trust_domains": [{"name": "a", "keys": "b", "x": 1}]}}),
        json!({"wimse": {"proofs": ["dpop"]}}),
    ] {
        assert!(Settings::from_document(doc.clone(), "t").is_err(), "{doc}");
    }
}

#[cfg(feature = "wimse")]
#[test]
fn a_full_section_validates() {
    let errs = errors(json!({"wimse": {
        "identity": {"workload_api": {"socket": "unix:///run/spire/agent.sock",
                                      "spiffe_id": "spiffe://prod.example.com/agentd"}},
        "trust_domains": [
            {"name": "prod.example.com", "keys": "workload_api"},
            {"name": "Partner.Example", "keys": "/etc/wimse/partner.jwks", "ca_file": "/etc/wimse/partner.pem"}
        ],
        "audiences": ["https://agentd.prod.example.com"],
    }}));
    assert_eq!(errs, Vec::<String>::new());
    let errs = errors(json!({"wimse": {"identity": files()}}));
    assert_eq!(errs, Vec::<String>::new());
}

#[cfg(not(feature = "wimse"))]
#[test]
fn without_the_feature_everything_wimse_is_refused_by_name() {
    let errs = all_errors(json!({
        "wimse": {"identity": files()},
        "a2a": {"principals": [{"id": "p", "role": "agent", "match": {"workload": "spiffe://a/b"}}]},
        "http": {"endpoints": {"api": {"endpoint": "https://api.example", "auth": {"kind": "wimse"}}}},
    }));
    assert!(
        has(&errs, "wimse: this agentd was built without"),
        "{errs:?}"
    );
    assert!(
        has(&errs, "http.endpoints.api: auth.kind wimse: this agentd"),
        "{errs:?}"
    );
    assert!(has(&errs, "match.workload: this agentd"), "{errs:?}");
}

#[test]
fn the_identity_is_one_form_or_the_other() {
    let api = json!({"socket": "unix:///run/a.sock"});
    for (id, ok) in [
        (files(), true),
        (json!({"workload_api": api}), true),
        (json!({"workload_api": {}}), true),
        (json!({"wit_file": "/a"}), false),
        (json!({"key_file": "/a"}), false),
        (
            json!({"wit_file": "/a", "key_file": "/b", "workload_api": api}),
            false,
        ),
        (json!({}), false),
        (json!({"wit_file": " ", "key_file": "/b"}), false),
    ] {
        let errs = errors(json!({"wimse": {"identity": id}}));
        let bad = has(&errs, "wimse.identity");
        assert_eq!(bad, !ok, "{id}: {errs:?}");
    }
}

#[cfg(feature = "wimse")]
#[test]
fn the_workload_api_is_checked() {
    for (api, why) in [
        (json!({"socket": "unix://relative"}), "socket"),
        (json!({"socket": "tcp://localhost:1"}), "socket"),
        (json!({"spiffe_id": "wimse://td/x"}), "spiffe://"),
        (json!({"spiffe_id": "spiffe://td/x?q"}), "spiffe_id"),
        (json!({"hint": ""}), "hint"),
    ] {
        let errs = errors(json!({"wimse": {"identity": {"workload_api": api}}}));
        assert!(has(&errs, why), "{api}: {errs:?}");
    }
}

#[test]
fn trust_domains_are_checked() {
    // Workload API keys need the Workload API.
    let errs = errors(json!({"wimse": {"identity": files(),
        "trust_domains": [{"name": "td.example", "keys": "workload_api"}]}}));
    assert!(has(&errs, "keys: workload_api"), "{errs:?}");
    let errs = errors(json!({"wimse": {"trust_domains": [
        {"name": "td.example", "keys": ""},
        {"name": "td2.example", "keys": "/k", "ca_file": ""}]}}));
    assert!(has(&errs, "trust_domains[0].keys"), "{errs:?}");
    assert!(has(&errs, "trust_domains[1].ca_file"), "{errs:?}");
}

#[cfg(feature = "wimse")]
#[test]
fn a_trust_domain_is_named_once_and_validly() {
    let errs = errors(json!({"wimse": {"trust_domains": [
        {"name": "TD.example", "keys": "/a"},
        {"name": "td.example", "keys": "/b"},
        {"name": "bad domain", "keys": "/c"},
        {"name": "td:8443", "keys": "/d"}]}}));
    assert!(has(&errs, "td.example is listed twice"), "{errs:?}");
    assert!(has(&errs, "trust_domains[2].name"), "{errs:?}");
    assert!(has(&errs, "trust_domains[3].name"), "{errs:?}");
}

#[test]
fn audiences_proofs_and_skew_are_checked() {
    let errs = errors(json!({"wimse": {
        "audiences": ["", "ok", "tab\there", "naïve"],
        "proofs": ["wpt", "wpt"],
        "max_skew": "10m"}}));
    assert!(has(&errs, "audiences[0]"), "{errs:?}");
    assert!(!has(&errs, "audiences[1]"), "{errs:?}");
    assert!(has(&errs, "audiences[2]"), "{errs:?}");
    assert!(has(&errs, "audiences[3]"), "{errs:?}");
    assert!(has(&errs, "wpt is listed twice"), "{errs:?}");
    assert!(has(&errs, "max_skew"), "{errs:?}");
    let errs = errors(json!({"wimse": {"proofs": []}}));
    assert!(has(&errs, "wimse.proofs"), "{errs:?}");
}

#[test]
fn an_auth_block_signs_with_wimse_identity_or_its_own_files() {
    let ep = |auth: Value| json!({"http": {"endpoints": {"api": {"endpoint": "https://api.example", "auth": auth}}}});
    // No identity anywhere.
    let errs = errors(ep(json!({"kind": "wimse"})));
    assert!(has(&errs, "wimse.identity, which is not set"), "{errs:?}");
    // Its own pair.
    let errs = errors(ep(
        json!({"kind": "wimse", "wit_file": "/w", "key_file": "/k"}),
    ));
    assert!(!has(&errs, "not set"), "{errs:?}");
    // Half a pair.
    let errs = errors(ep(json!({"kind": "wimse", "wit_file": "/w"})));
    assert!(has(&errs, "wit_file and key_file together"), "{errs:?}");
    // The section's identity.
    let mut doc = ep(json!({"kind": "wimse", "proof": "wpt", "audience": "https://api.example"}));
    doc["wimse"] = json!({"identity": files()});
    let errs = errors(doc);
    assert!(!has(&errs, "api"), "{errs:?}");
}

#[test]
fn wimse_fields_belong_to_kind_wimse_and_other_kinds_fields_do_not() {
    let ep = |auth: Value| json!({"http": {"endpoints": {"api": {"endpoint": "https://api.example", "auth": auth}}}});
    let errs = errors(ep(
        json!({"kind": "static", "token": "{{secret:T}}", "proof": "wpt", "sign_response": true, "wit_file": "/w"}),
    ));
    for f in AUTH_FIELDS {
        assert!(
            has(&errs, &format!("auth.{f} is for auth.kind wimse")),
            "{f}: {errs:?}"
        );
    }
    let errs = errors(ep(
        json!({"kind": "wimse", "wit_file": "/w", "key_file": "/k", "token": "{{secret:T}}", "svid": "jwt"}),
    ));
    assert!(
        has(&errs, "auth.token is not for auth.kind wimse"),
        "{errs:?}"
    );
    assert!(
        has(&errs, "auth.svid is not for auth.kind wimse"),
        "{errs:?}"
    );
    // A WPT signs no response.
    let errs = errors(ep(
        json!({"kind": "wimse", "wit_file": "/w", "key_file": "/k", "proof": "wpt", "sign_response": true}),
    ));
    assert!(
        has(&errs, "sign_response is for proof http-signature"),
        "{errs:?}"
    );
    // The audience is sent as an sf-string.
    let errs = errors(ep(
        json!({"kind": "wimse", "wit_file": "/w", "key_file": "/k", "audience": "a\u{7f}"}),
    ));
    assert!(has(&errs, "auth.audience"), "{errs:?}");
}

#[test]
fn a_wpt_is_the_only_authorization() {
    let wpt = json!({"kind": "wimse", "proof": "wpt", "wit_file": "/w", "key_file": "/k"});
    let errs = errors(
        json!({"http": {"endpoints": {"api": {"endpoint": "https://api.example",
        "headers": {"authorization": "Bearer x"}, "auth": wpt}}}}),
    );
    assert!(has(&errs, "one Authorization only"), "{errs:?}");
    let errs = errors(
        json!({"intelligence": {"endpoints": ["https://llm.example/v1"],
        "token": "{{secret:K}}", "auth": wpt}}),
    );
    assert!(
        has(&errs, "intelligence: auth.kind wimse with proof wpt"),
        "{errs:?}"
    );
    let errs = errors(
        json!({"a2a": {"peers": [{"name": "p", "endpoint": "https://p.example",
        "headers": {"Authorization": "Bearer x"}, "auth": wpt}]}}),
    );
    assert!(has(&errs, "a2a peer 'p'"), "{errs:?}");
    // A signature travels beside another Authorization.
    let sig = json!({"kind": "wimse", "wit_file": "/w", "key_file": "/k"});
    let errs = errors(
        json!({"http": {"endpoints": {"api": {"endpoint": "https://api.example",
        "headers": {"authorization": "Bearer x"}, "auth": sig}}}}),
    );
    assert!(!has(&errs, "one Authorization only"), "{errs:?}");
}

#[test]
fn an_a2a_peer_takes_a_wpt_alone() {
    let peer = |auth: Value| json!({"a2a": {"peers": [{"name": "p", "endpoint": "https://p.example", "auth": auth}]}});
    for auth in [
        json!({"kind": "wimse", "wit_file": "/w", "key_file": "/k"}),
        json!({"kind": "wimse", "wit_file": "/w", "key_file": "/k", "proof": "http-signature", "sign_response": true}),
    ] {
        let errs = errors(peer(auth.clone()));
        assert!(
            has(&errs, "an A2A peer takes auth.kind wimse with proof: wpt"),
            "{auth}: {errs:?}"
        );
    }
    let errs = errors(peer(
        json!({"kind": "wimse", "wit_file": "/w", "key_file": "/k", "proof": "wpt"}),
    ));
    assert!(!has(&errs, "an A2A peer takes"), "{errs:?}");
}

#[test]
fn a_block_resolves_to_its_spec() {
    let s: Settings = serde_json::from_value(json!({
        "wimse": {"identity": {"wit_file": "/id/wit", "key_file": "/id/key"},
                  "trust_domains": [{"name": "td.example", "keys": "/td.jwks"}],
                  "max_skew": "30s"},
    }))
    .unwrap();
    let auth: Auth = serde_json::from_value(
        json!({"kind": "wimse", "audience": "urn:svc", "sign_response": true}),
    )
    .unwrap();
    let spec = s.auth_spec(&auth).wimse.expect("a wimse block has a spec");
    assert_eq!(spec.proof, Proof::HttpSignature);
    assert_eq!(spec.audience.as_deref(), Some("urn:svc"));
    assert!(spec.sign_response);
    assert_eq!(spec.identity.wit_file.as_deref(), Some("/id/wit"));
    assert_eq!(spec.trust_domains.len(), 1);
    assert_eq!(spec.max_skew_s, 30);
    // A block's own files win; another kind has none.
    let own: Auth = serde_json::from_value(
        json!({"kind": "wimse", "proof": "wpt", "wit_file": "/b/wit", "key_file": "/b/key"}),
    )
    .unwrap();
    let spec = s.auth_spec(&own).wimse.unwrap();
    assert_eq!(spec.identity.key_file.as_deref(), Some("/b/key"));
    assert_eq!(spec.proof, Proof::Wpt);
    let bearer: Auth = serde_json::from_value(json!({"kind": "static", "token": "t"})).unwrap();
    assert!(s.auth_spec(&bearer).wimse.is_none());
    // The spec rides a spawn payload: no WIT and no key in it, only paths.
    let text = serde_json::to_string(&s.auth_spec(&auth)).unwrap();
    assert!(
        text.contains("/id/wit") && !text.contains("BEGIN"),
        "{text}"
    );
}

#[cfg(feature = "wimse")]
#[test]
fn a_workload_principal_is_a_valid_pattern() {
    let p = |m: Value| json!({"a2a": {"principals": [{"id": "p", "role": "agent", "match": m}]}});
    assert_eq!(
        errors(p(json!({"workload": "spiffe://prod.example.com/agents/*"}))),
        Vec::<String>::new()
    );
    for bad in [
        "spiffe://*.example.com/a",
        "spiffe://td/a/*/b/*",
        "not a uri",
        "spiffe://td/a?q",
    ] {
        let errs = errors(p(json!({ "workload": bad })));
        assert!(has(&errs, "match.workload"), "{bad}: {errs:?}");
    }
}

#[cfg(feature = "wimse")]
#[test]
fn a_workload_rule_ands_with_certificate_and_bearer_matchers_only() {
    let p = |m: Value| json!({"a2a": {"principals": [{"id": "p", "role": "agent", "match": m}]}});
    // The whole configuration's checks, where the matcher rules live.
    let errors = |doc: Value| -> Vec<String> {
        let loaded = crate::config::settings::Loaded {
            settings: settings(doc.clone()),
            trace: Default::default(),
            doc: doc.clone(),
            file_doc: doc,
            files: Vec::new(),
            warnings: Vec::new(),
        };
        crate::config::settings::validate(&loaded).errors
    };
    let w = "spiffe://prod.example.com/agents/*";
    for ok in [
        json!({"workload": w, "san": "*.example.com"}),
        json!({"workload": w, "spki": "ab".repeat(32)}),
    ] {
        let errs = errors(p(ok.clone()));
        assert!(!has(&errs, "`workload` combines"), "{ok}: {errs:?}");
    }
    for bad in [
        json!({"workload": w, "token_iss": "https://idp.example"}),
        json!({"workload": w, "uid": 0}),
    ] {
        let errs = errors(p(bad.clone()));
        assert!(has(&errs, "`workload` combines"), "{bad}: {errs:?}");
    }
    let errs = errors(p(json!({"workload": w, "any": true})));
    assert!(has(&errs, "rule's only matcher"), "{errs:?}");
}

/// A trust domain is client authentication on a public listener, as an
/// inbound-token issuer is: a caller with no proof is nobody.
#[test]
fn a_trust_domain_authenticates_a_public_listener() {
    let errors = |doc: Value| -> Vec<String> {
        let loaded = crate::config::settings::Loaded {
            settings: settings(doc.clone()),
            trace: Default::default(),
            doc: doc.clone(),
            file_doc: doc,
            files: Vec::new(),
            warnings: Vec::new(),
        };
        crate::config::settings::validate(&loaded).errors
    };
    let a2a = json!({"listen": "https://0.0.0.0:8443", "url": "https://agent.example:8443",
        "tls": {"cert": "c.pem", "key": "k.pem"}});
    let errs = errors(json!({"a2a": a2a}));
    assert!(has(&errs, "needs client auth"), "{errs:?}");
    let errs = errors(json!({"a2a": a2a, "wimse": {
        "trust_domains": [{"name": "prod.example.com", "keys": "/etc/wimse/prod.jwks"}],
        "audiences": ["https://agent.example:8443"]}}));
    assert!(!has(&errs, "needs client auth"), "{errs:?}");
}

#[test]
fn a_document_chooses_neither_the_identity_files_nor_the_audience() {
    let frag = json!({
        "mcp": {"servers": [
            {"name": "a", "endpoint": "https://a.example", "auth": {"kind": "wimse"}},
            {"name": "b", "endpoint": "https://b.example",
             "auth": {"kind": "wimse", "wit_file": "/w", "key_file": "/k", "audience": "x"}},
            {"name": "c", "endpoint": "https://c.example", "auth": {"kind": "spiffe", "key_file": "/k"}}
        ]},
        "a2a": {"peers": [{"name": "p", "endpoint": "https://p.example",
                           "auth": {"kind": "wimse", "proof": "wpt", "key_file": "/k"}}]}
    });
    let out = document_declared(frag.as_object().unwrap());
    assert_eq!(
        out,
        [
            "mcp.servers[1].auth.wit_file (auth.kind wimse)",
            "mcp.servers[1].auth.key_file (auth.kind wimse)",
            "mcp.servers[1].auth.audience (auth.kind wimse)",
            "a2a.peers[0].auth.key_file (auth.kind wimse)",
        ]
    );
}

#[test]
fn the_schema_names_every_field() {
    let sch = schema();
    let props = |v: &Value| -> Vec<String> {
        let mut k: Vec<String> = v["properties"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        k.sort();
        k
    };
    assert_eq!(
        props(&sch),
        [
            "audiences",
            "identity",
            "max_skew",
            "proofs",
            "trust_domains"
        ]
    );
    assert_eq!(
        props(&sch["properties"]["identity"]),
        ["key_file", "wit_file", "workload_api"]
    );
    assert_eq!(
        props(&sch["properties"]["identity"]["properties"]["workload_api"]),
        ["hint", "socket", "spiffe_id"]
    );
    assert_eq!(
        props(&sch["properties"]["trust_domains"]["items"]),
        ["ca_file", "keys", "name"]
    );
}
