//! `security.zero_trust`: the zero-trust posture, enforced at load.
//!
//! agentd's defaults are built for one developer on one machine, and one of
//! them trusts the network: a loopback listener with no credential makes
//! every local process the operator. Each other piece of a zero-trust
//! deployment is a setting. This module is the switch that makes the posture
//! a property the load proves rather than a checklist someone followed: with
//! it on, a configuration that leaves any trust implicit is refused, every
//! refusal at once, each naming the setting that ends it.
//!
//! It runs inside `validate`, so `--validate-config`, the start and every
//! reload judge the same way, and a reload that would break the posture is
//! refused with the running configuration kept. The switch itself is
//! restart-only and operator-only: neither a reload nor a served document
//! can turn it off.
//!
//! What it cannot reach — the network around the process, the sandbox, what
//! an MCP server does on its own — is stated in `docs/zero-trust.md`, not
//! pretended here.

use serde_json::Value;

use super::{Approval, Egress, EgressPolicy, Loaded, PostQuantum, Role, Settings};
use crate::config::ServeTarget;

/// The prefix every refusal carries, so an operator reading the aggregate
/// report sees which ones the posture added.
const AT: &str = "security.zero_trust";

/// Every way `loaded` leaves trust implicit. Empty when the posture holds.
pub fn refusals(loaded: &Loaded) -> Vec<String> {
    let s = &loaded.settings;
    let mut out = Vec::new();
    let mut refuse = |what: String| out.push(format!("{AT}: {what}"));

    // ── who may call ───────────────────────────────────────────────────
    if let Some(l) = s.a2a.listen.as_deref()
        && let Ok(ServeTarget::Http { tls, .. }) = ServeTarget::parse(l)
    {
        let posture = crate::runtime::surface::auth::listener_auth_of(&s.a2a);
        if posture.implicit_operator {
            refuse(format!(
                "a2a.listen {l} admits a request that presents nothing as the operator — set a2a.bearer, an a2a.principals rule, a2a.tls.client_ca or a2a.device_grant, or listen on unix:// where the kernel checks the caller's uid"
            ));
        }
        if !tls {
            refuse(format!(
                "a2a.listen {l} is plaintext — serve https:// with a2a.tls, or listen on unix://"
            ));
        }
    }
    for (i, p) in s.a2a.principals.iter().enumerate() {
        if p.matcher.any && p.role != Role::Anonymous {
            refuse(format!(
                "a2a.principals[{i}] ({}) gives every caller that proves nothing a role — match callers by bearer_ref, certificate, token issuer or workload instead",
                p.id.as_deref().unwrap_or("-")
            ));
        }
    }
    if let Some(l) = s.webhooks.listen.as_deref()
        && let Ok(ServeTarget::Http { tls: false, .. }) = ServeTarget::parse(l)
    {
        refuse(format!(
            "webhooks.listen {l} is plaintext — serve https:// with webhooks.tls"
        ));
    }
    if let Some(d) = &s.webhooks.default_auth
        && d.none
    {
        refuse("webhooks.default_auth.none admits every delivery — name a verifier: hmac, bearer, header, jwt or workload".into());
    }
    let open = open_routes(s);
    if !open.is_empty() {
        refuse(format!(
            "webhook routes with no auth: {} — give each its own `auth` (hmac, bearer, header, jwt or workload), or set webhooks.default_auth",
            open.join(", ")
        ));
    }

    // ── where it may go ────────────────────────────────────────────────
    if s.security.egress != Egress::Closed {
        refuse("security.egress is open, so agentd dials any destination — set `security.egress: closed` and declare each endpoint in its section".into());
    }
    if s.security.post_quantum != PostQuantum::Required {
        refuse("security.post_quantum is preferred, so a peer without ML-KEM gets a classical key exchange that traffic recorded today can be decrypted from later — set `security.post_quantum: required`".into());
    }
    let policy = EgressPolicy::of(s);
    let mut plain: Vec<String> = [
        ("mcp.servers", &policy.mcp),
        ("intelligence", &policy.intelligence),
        ("a2a.peers", &policy.peers),
        ("a2a.push.allow", &policy.push),
        ("http.endpoints", &policy.http),
    ]
    .into_iter()
    .flat_map(|(at, urls)| {
        urls.iter()
            .filter(|u| u.trim().to_ascii_lowercase().starts_with("http://"))
            .map(move |u| format!("{at} {}", super::url_locator(u)))
    })
    .collect();
    plain.sort();
    plain.dedup();
    if !plain.is_empty() {
        refuse(format!(
            "plaintext outbound endpoints: {} — use https://",
            plain.join(", ")
        ));
    }

    // ── what the agent may do ──────────────────────────────────────────
    if s.security.allow_trifecta {
        refuse("security.allow_trifecta lifts the Rule of Two — unset it and split the servers so no agent holds untrusted_input, sensitive and egress at once".into());
    }
    if s.security.exec.enabled {
        refuse("security.exec.enabled runs local commands outside every check here — turn it off, or delegate exec off-box through tools.overrides".into());
    }
    if s.agent.approval == Approval::Accept {
        refuse("agent.approval: accept takes the agent's own recommendation as approval — use `ask` (a person decides) or `auto` (a judge model, marked as such)".into());
    }
    if !s.security.workflows.immutable {
        refuse("security.workflows.immutable is off, so the agent can rewrite its own workflows — set it to true".into());
    }

    // ── what it runs, and the record of it ─────────────────────────────
    if let Some(why) = unverified_instruction(&loaded.doc, s) {
        refuse(why);
    }
    let audited = s
        .observability
        .audit
        .sink
        .as_ref()
        .is_some_and(|v| !v.is_empty())
        || s.observability.audit.chain.is_some();
    if !audited {
        refuse("no audit trail — set observability.audit.sink (log, store or stream) or observability.audit.chain".into());
    }
    out
}

/// The inline webhook routes no verifier guards, as `workflow/step`. The
/// webhook listener refuses the rest — a definition from a file, a URL or
/// the store — when it builds the route ([`route_refusal`]).
fn open_routes(s: &Settings) -> Vec<String> {
    if super::webhook_default_verifies(s.webhooks.default_auth.as_ref()) {
        // Each route without its own auth takes the default; one with its
        // own is judged by it.
        return routes(s)
            .filter(|(_, auth)| {
                auth.is_some_and(|a| a.get("none").and_then(Value::as_bool) == Some(true))
            })
            .map(|(at, _)| at)
            .collect();
    }
    routes(s)
        .filter(|(_, auth)| !super::webhook_auth_verifies(*auth))
        .map(|(at, _)| at)
        .collect()
}

/// Every inline route, with the `auth` it declares.
fn routes(s: &Settings) -> impl Iterator<Item = (String, Option<&Value>)> {
    s.workflows.iter().flat_map(|w| {
        let wf = w.get("name").and_then(Value::as_str).unwrap_or("?");
        crate::engine::model::inbound_routes(w)
            .into_iter()
            .map(move |r| (format!("{wf}/{}", r.step), r.auth))
    })
}

/// Why the instruction is unverified, when it comes from elsewhere and
/// nothing checks it. A file, a folder or inline text is the operator's own,
/// like the configuration naming it. A URL, a registry resource or an OCI
/// artifact is someone else's bytes: it needs a `trust` pin (who wrote it),
/// and an OCI artifact may instead be pinned by digest or checked with
/// cosign.
fn unverified_instruction(doc: &Value, s: &Settings) -> Option<String> {
    let v = doc.pointer("/agent/instruction")?;
    let (source, value): (&str, Value) = match v {
        Value::String(t) => (super::instruction_key(t), v.clone()),
        Value::Object(o) => super::INSTRUCTION_SOURCE_KEYS
            .iter()
            .find_map(|k| o.get(*k).map(|x| (*k, x.clone())))?,
        _ => return None,
    };
    if !matches!(source, "url" | "mcp" | "oci") || !s.agent.instruction_spec.trust.is_empty() {
        return None;
    }
    if source == "oci" {
        let reference = match &value {
            Value::String(r) => r.as_str(),
            Value::Object(o) => o.get("ref").and_then(Value::as_str).unwrap_or(""),
            _ => "",
        };
        let cosign = value.get("cosign_key").is_some_and(|k| !k.is_null());
        if cosign || reference.contains("@sha256:") {
            return None;
        }
        return Some("agent.instruction comes from an OCI artifact nothing verifies — pin it by digest (@sha256:…), set its cosign_key, or pin its publisher in agent.instruction.trust".into());
    }
    Some(format!(
        "agent.instruction comes from a {} source nothing verifies — pin its publisher and author keys in agent.instruction.trust",
        if source == "url" { "URL" } else { "registry" }
    ))
}

/// The refusal for a route the webhook listener is about to serve with no
/// verifier, under the posture. Every route reaches this — a configured
/// one, one from a file, a URL or the store, and a `wait {on: webhook}`
/// callback — so none is served open, whatever defined it.
pub fn route_refusal(s: &Settings) -> String {
    debug_assert!(s.security.zero_trust);
    format!(
        "{AT}: this route has no auth — give it `auth` (hmac, bearer, header, jwt or workload), or set webhooks.default_auth"
    )
}

/// `auth.workload` on a webhook route, posture or not: the pattern must
/// parse, name a trust domain agentd trusts, and stand alone. A route whose
/// pattern names an unknown domain could never admit anyone.
pub fn route_auth_refusals(s: &Settings) -> Vec<String> {
    let mut out = Vec::new();
    let mut check = |at: String, auth: &serde_json::Map<String, Value>| {
        let Some(w) = auth.get("workload") else {
            return;
        };
        let Some(pattern) = w.as_str() else {
            out.push(format!("{at}.workload: a workload pattern, as a string"));
            return;
        };
        if !cfg!(feature = "wimse") {
            out.push(format!(
                "{at}.workload: this agentd was built without the `wimse` feature (RFC 0060)"
            ));
            return;
        }
        let others: Vec<&str> = ["hmac", "bearer", "header", "jwt", "none"]
            .into_iter()
            .filter(|k| auth.contains_key(*k))
            .collect();
        if !others.is_empty() {
            out.push(format!(
                "{at}: `workload` is the route's whole verifier — drop {}",
                others.join(", ")
            ));
        }
        match super::wimse::pattern_trust_domain(pattern) {
            Err(e) => out.push(format!("{at}.workload {pattern:?}: {e}")),
            Ok(td)
                if !s
                    .wimse
                    .trust_domains
                    .iter()
                    .any(|d| super::wimse::trust_domain_name(&d.name).is_ok_and(|n| n == td)) =>
            {
                out.push(format!(
                    "{at}.workload {pattern:?}: trust domain {td} is not under wimse.trust_domains, so no delivery could prove it"
                ));
            }
            Ok(_) => {}
        }
    };
    if let Some(d) = &s.webhooks.default_auth
        && let Some(w) = &d.workload
    {
        // The typed twin of a route's map: which verifiers sit beside it is
        // all `check` reads besides the pattern.
        let mut o = serde_json::Map::new();
        o.insert("workload".into(), Value::String(w.clone()));
        for (k, set) in [
            ("hmac", d.hmac.is_some()),
            ("bearer", d.bearer.is_some()),
            ("header", d.header.is_some()),
            ("jwt", d.jwt.is_some()),
            ("none", d.none),
        ] {
            if set {
                o.insert(k.into(), Value::Bool(true));
            }
        }
        check("webhooks.default_auth".into(), &o);
    }
    for (at, auth) in routes(s) {
        if let Some(o) = auth.and_then(Value::as_object) {
            check(format!("workflow {at}: auth"), o);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn loaded(doc: Value) -> Loaded {
        Loaded {
            settings: Settings::from_document(doc.clone(), "t").unwrap(),
            trace: Default::default(),
            doc: doc.clone(),
            file_doc: doc,
            files: Vec::new(),
            warnings: Vec::new(),
        }
    }

    fn has(errs: &[String], needle: &str) -> bool {
        errs.iter().any(|e| e.contains(needle))
    }

    /// The configuration `docs/zero-trust.md` gives, its instruction inline:
    /// the posture holds, so the switch refuses nothing.
    fn compliant() -> Value {
        json!({
            "agent": {"name": "triage", "instruction": "Triage issues.\n", "approval": "ask"},
            "intelligence": {"endpoints": "https://api.openai.com/v1/chat/completions",
                "token": "{{secret:OPENAI_API_KEY}}", "model": "gpt-5.1"},
            "wimse": {
                "identity": {"workload_api": {"socket": "unix:///run/spire/agent.sock"}},
                "trust_domains": [{"name": "prod.example.com", "keys": "workload_api"}],
                "audiences": ["https://triage.prod.example.com"]},
            "mcp": {"servers": [{"name": "tracker", "endpoint": "https://tracker.prod.example.com/mcp",
                "tags": {"*": ["untrusted_input", "egress"]},
                "auth": {"kind": "wimse", "sign_response": true}}]},
            "security": {"zero_trust": true, "egress": "closed", "post_quantum": "required",
                "workflows": {"immutable": true}},
            "a2a": {"listen": "https://0.0.0.0:8443", "url": "https://triage.prod.example.com",
                "bearer": "{{secret:AGENTD_OPERATOR_TOKEN}}",
                "tls": {"cert": "/etc/agentd/tls/server.crt", "key": "/etc/agentd/tls/server.key"},
                "principals": [{"id": "dispatcher", "role": "agent",
                    "match": {"workload": "spiffe://prod.example.com/dispatch/*"},
                    "grants": ["message.send", "tasks.get"]}]},
            "webhooks": {"listen": "https://127.0.0.1:9450",
                "tls": {"cert": "/etc/agentd/tls/hooks.crt", "key": "/etc/agentd/tls/hooks.key"}},
            "workflows": [{"name": "restock", "steps": {
                "hook": {"kind": "webhook", "path": "/hooks/restock",
                    "auth": {"workload": "spiffe://prod.example.com/warehouse/*"}}}}],
            "observability": {"audit": {"sink": ["log", "store"]}}
        })
    }

    #[test]
    fn a_compliant_configuration_is_refused_nothing() {
        let errs = refusals(&loaded(compliant()));
        assert!(errs.is_empty(), "{errs:#?}");
        // The route's `auth.workload` needs the feature: without it the
        // route is refused by name, never served as if it verified.
        let routes = route_auth_refusals(&loaded(compliant()).settings);
        if cfg!(feature = "wimse") {
            assert!(routes.is_empty(), "{routes:#?}");
        } else {
            assert!(
                has(&routes, "built without the `wimse` feature"),
                "{routes:#?}"
            );
        }
    }

    #[test]
    fn the_defaults_are_refused_every_implicit_trust_at_once() {
        let errs = refusals(&loaded(json!({
            "security": {"zero_trust": true},
            "a2a": {"listen": "http://127.0.0.1:8080"}
        })));
        for needle in [
            "presents nothing as the operator",
            "a2a.listen http://127.0.0.1:8080 is plaintext",
            "security.egress is open",
            "security.post_quantum is preferred",
            "security.workflows.immutable is off",
            "no audit trail",
        ] {
            assert!(has(&errs, needle), "{needle}: {errs:#?}");
        }
        assert!(errs.iter().all(|e| e.starts_with("security.zero_trust: ")));
    }

    #[test]
    fn a_unix_listener_is_authenticated_by_the_kernel() {
        let mut doc = compliant();
        doc["a2a"] = json!({"listen": "unix:///run/agentd/a2a.sock"});
        let errs = refusals(&loaded(doc));
        assert!(!has(&errs, "a2a.listen"), "{errs:#?}");
    }

    #[test]
    fn a_credential_on_loopback_ends_the_implicit_operator() {
        let mut doc = compliant();
        doc["a2a"] = json!({"listen": "https://127.0.0.1:8443",
            "tls": {"cert": "/c.pem", "key": "/k.pem"},
            "bearer": "{{secret:AGENTD_OPERATOR_TOKEN}}"});
        assert!(refusals(&loaded(doc.clone())).is_empty());
        doc["a2a"].as_object_mut().unwrap().remove("bearer");
        let errs = refusals(&loaded(doc));
        assert!(has(&errs, "presents nothing as the operator"), "{errs:#?}");
    }

    #[test]
    fn an_any_rule_with_a_role_is_refused() {
        let mut doc = compliant();
        doc["a2a"]["principals"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "everyone", "role": "user", "match": {"any": true}}));
        let errs = refusals(&loaded(doc));
        assert!(has(&errs, "(everyone) gives every caller"), "{errs:#?}");
    }

    #[test]
    fn an_open_webhook_route_is_named() {
        let mut doc = compliant();
        doc["workflows"] = json!([{"name": "intake", "steps": {
            "hook": {"kind": "webhook", "path": "/hooks/mail"}}}]);
        let errs = refusals(&loaded(doc.clone()));
        assert!(
            has(&errs, "webhook routes with no auth: intake/hook"),
            "{errs:#?}"
        );
        // A listener default that verifies covers a route without its own…
        doc["webhooks"]["default_auth"] = json!({"hmac": {"secret": "{{secret:HOOK}}"}});
        assert!(refusals(&loaded(doc.clone())).is_empty());
        // …but not one that opts out.
        doc["workflows"][0]["steps"]["hook"]["auth"] = json!({"none": true});
        let errs = refusals(&loaded(doc));
        assert!(has(&errs, "intake/hook"), "{errs:#?}");
    }

    #[test]
    fn plaintext_outbound_is_refused_even_to_loopback() {
        let mut doc = compliant();
        doc["mcp"]["servers"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": "local", "endpoint": "http://127.0.0.1:9000/mcp"}));
        let errs = refusals(&loaded(doc));
        assert!(
            has(
                &errs,
                "plaintext outbound endpoints: mcp.servers http://127.0.0.1:9000/mcp"
            ),
            "{errs:#?}"
        );
    }

    #[test]
    fn the_relaxations_are_each_refused() {
        let mut doc = compliant();
        doc["security"]["allow_trifecta"] = json!(true);
        doc["agent"]["approval"] = json!("accept");
        doc["observability"] = json!({});
        let errs = refusals(&loaded(doc));
        for needle in [
            "security.allow_trifecta lifts the Rule of Two",
            "agent.approval: accept",
            "no audit trail",
        ] {
            assert!(has(&errs, needle), "{needle}: {errs:#?}");
        }
    }

    #[test]
    fn a_remote_instruction_needs_a_verification() {
        let s = Settings::from_document(json!({}), "t").unwrap();
        let why = |v: Value| unverified_instruction(&json!({"agent": {"instruction": v}}), &s);
        assert!(why(json!("https://docs.example.com/agent.md")).is_some_and(|w| w.contains("URL")));
        assert!(
            why(json!({"mcp": {"server": "reg", "resource": "instruction://acme/a"}}))
                .is_some_and(|w| w.contains("registry"))
        );
        assert!(why(json!("oci://ghcr.io/acme/agent:v3")).is_some_and(|w| w.contains("OCI")));
        assert!(why(json!("oci://ghcr.io/acme/agent@sha256:abc")).is_none());
        assert!(
            why(json!({"oci": {"ref": "ghcr.io/acme/agent:v3", "cosign_key": "/k.pub"}})).is_none()
        );
        assert!(why(json!("./agent.md")).is_none());
        assert!(why(json!("Be helpful.\n")).is_none());
        let mut pinned = s.clone();
        pinned
            .agent
            .instruction_spec
            .trust
            .push(super::super::InstructionSource {
                uri: "instruction://acme/a".into(),
                publisher: "https://instruction.md/pub/acme".into(),
                ..Default::default()
            });
        assert!(
            unverified_instruction(
                &json!({"agent": {"instruction": "https://docs.example.com/agent.md"}}),
                &pinned
            )
            .is_none()
        );
    }

    #[cfg(feature = "wimse")]
    #[test]
    fn a_workload_route_names_a_trusted_domain_and_stands_alone() {
        let with_auth = |auth: Value| {
            let mut doc = compliant();
            doc["workflows"][0]["steps"]["hook"]["auth"] = auth;
            route_auth_refusals(&loaded(doc).settings)
        };
        assert!(with_auth(json!({"workload": "spiffe://prod.example.com/warehouse/*"})).is_empty());
        let errs = with_auth(json!({"workload": "spiffe://other.example.com/x"}));
        assert!(
            has(
                &errs,
                "trust domain other.example.com is not under wimse.trust_domains"
            ),
            "{errs:#?}"
        );
        let errs = with_auth(json!({"workload": "spiffe://prod.example.com/*/*"}));
        assert!(has(&errs, "at most one `*`"), "{errs:#?}");
        let errs = with_auth(json!({"workload": "spiffe://prod.example.com/x",
            "hmac": {"secret": "{{secret:H}}"}}));
        assert!(has(&errs, "drop hmac"), "{errs:#?}");
    }

    #[test]
    fn validate_adds_the_refusals_only_with_the_switch_on() {
        let doc = json!({"a2a": {"listen": "http://127.0.0.1:8080"}});
        let off = super::super::validate(&loaded(doc.clone())).errors;
        assert!(!has(&off, AT), "{off:#?}");
        let mut on = doc;
        on["security"] = json!({"zero_trust": true});
        let errs = super::super::validate(&loaded(on)).errors;
        assert!(has(&errs, "security.zero_trust: a2a.listen"), "{errs:#?}");
    }
}
