// SPDX-License-Identifier: AGPL-3.0-only
//! WIMSE workload identity (RFC 0060): the top-level `wimse:` section —
//! agentd's own identity (a WIT and its key, from files or the SPIFFE
//! Workload API), the trust domains whose WITs it accepts, the audiences it
//! answers to, the proofs it accepts and the clock skew it allows — and the
//! checks on `auth.kind: wimse` blocks and `a2a.principals[].match.workload`.
//!
//! Parsed whatever the build; without the `wimse` feature the section, an
//! `auth.kind: wimse` block and a `match.workload` are refused by name.
//! Operator-only (RFC 0042): which key agentd signs with, and whose
//! signatures it believes, are the deployment's. Restart-only: the identity
//! source and the trust anchors are built once at start (a file identity is
//! re-read on change by the source itself; a Workload API identity streams).

use super::{Auth, AuthKind, Diagnostics, Dur, Settings};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::time::Duration;

/// `trust_domains[].keys` for a domain whose keys are the Workload API's
/// WIT bundle.
pub const WORKLOAD_API: &str = "workload_api";
/// The clock skew allowed when `max_skew` says nothing.
pub const DEFAULT_MAX_SKEW: Duration = Duration::from_secs(60);
/// The most `max_skew` may be: a proof's whole lifetime.
pub const MAX_SKEW_LIMIT: Duration = Duration::from_secs(300);

/// `wimse`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Wimse {
    /// agentd's own WIT and key.
    pub identity: Option<WimseIdentity>,
    /// The trust domains whose WITs agentd accepts, each with the keys its
    /// issuer signs with.
    pub trust_domains: Vec<TrustDomain>,
    /// The values a caller's `wimse-aud` (or a WPT's `aud`) may name to
    /// reach agentd.
    pub audiences: Vec<String>,
    /// The proofs of possession accepted inbound; default both.
    pub proofs: Vec<Proof>,
    /// The clock skew allowed on a WIT's and a proof's times; default 60s,
    /// at most 5m.
    pub max_skew: Dur,
}

impl Default for Wimse {
    fn default() -> Self {
        Wimse {
            identity: None,
            trust_domains: Vec::new(),
            audiences: Vec::new(),
            proofs: vec![Proof::HttpSignature, Proof::Wpt],
            max_skew: Dur(DEFAULT_MAX_SKEW),
        }
    }
}

impl Wimse {
    /// Whether the section configures anything.
    pub fn is_set(&self) -> bool {
        self.identity.is_some() || !self.trust_domains.is_empty() || !self.audiences.is_empty()
    }

    /// Whether some trust domain takes its keys from the Workload API.
    pub fn wants_bundles(&self) -> bool {
        self.trust_domains.iter().any(|t| t.keys == WORKLOAD_API)
    }
}

/// `wimse.identity`: `wit_file` + `key_file`, or `workload_api`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct WimseIdentity {
    /// The WIT, compact JWS; re-read when it changes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wit_file: Option<String>,
    /// Its private key, a JWK or PKCS #8 PEM; re-read with the WIT.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload_api: Option<WorkloadApi>,
}

/// `wimse.identity.workload_api`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct WorkloadApi {
    /// `unix:///abs/path` or `tcp://ip:port`; unset, `SPIFFE_ENDPOINT_SOCKET`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
    /// Which WIT-SVID is agentd's when the agent offers several.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spiffe_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// `wimse.trust_domains[]`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrustDomain {
    pub name: String,
    /// A JWK set file of the domain's WIT issuer keys, or `workload_api`.
    pub keys: String,
    /// The domain's X.509 CA bundle, for its workloads' TLS identities.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<String>,
}

/// A proof of possession of a WIT's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Proof {
    /// HTTP Message Signatures (RFC 9421), the WIMSE profile.
    HttpSignature,
    /// A Workload Proof Token in `Authorization: WPT`.
    Wpt,
}

impl Proof {
    /// Every proof agentd verifies and sends, in the order the card lists them.
    pub const ALL: &[Proof] = &[Proof::HttpSignature, Proof::Wpt];

    pub fn as_str(self) -> &'static str {
        match self {
            Proof::HttpSignature => "http-signature",
            Proof::Wpt => "wpt",
        }
    }
}

const NO_FEATURE: &str = "this agentd was built without the `wimse` feature (RFC 0060)";

/// The auth fields only `kind: wimse` takes.
pub const AUTH_FIELDS: &[&str] = &["proof", "sign_response", "wit_file"];

/// One `auth:` block and what else sets a credential beside it.
struct Site<'a> {
    at: String,
    auth: &'a Auth,
    /// Something else in the entry sends `Authorization`.
    other_authorization: Option<&'static str>,
    /// An A2A peer: dialled through the official A2A client, which signs
    /// nothing over the request it sends.
    a2a_peer: bool,
}

fn has_authorization(h: &BTreeMap<String, String>) -> bool {
    h.keys().any(|k| k.eq_ignore_ascii_case("authorization"))
}

/// Every `auth:` block in the settings.
fn sites(s: &Settings) -> Vec<Site<'_>> {
    let mut out = Vec::new();
    for c in s.intelligence.connections() {
        if let Some(auth) = c.auth {
            let other = if c.token.is_some() || c.token_file.is_some() {
                Some("token")
            } else if has_authorization(c.headers) {
                Some("an Authorization header")
            } else {
                None
            };
            out.push(Site {
                at: c.at(),
                auth,
                other_authorization: other,
                a2a_peer: false,
            });
        }
    }
    for srv in &s.mcp.servers {
        if let Some(auth) = &srv.auth {
            let other = if srv.oauth.is_some() {
                Some("oauth")
            } else if has_authorization(&srv.headers) {
                Some("an Authorization header")
            } else {
                None
            };
            out.push(Site {
                at: format!("mcp server '{}'", srv.name),
                auth,
                other_authorization: other,
                a2a_peer: false,
            });
        }
    }
    for r in &s.mcp.registries {
        if let Some(auth) = &r.auth {
            out.push(Site {
                at: format!("mcp registry '{}'", r.name),
                auth,
                other_authorization: None,
                a2a_peer: false,
            });
        }
    }
    for (name, ep) in &s.http.endpoints {
        if let Some(auth) = &ep.auth {
            out.push(Site {
                at: format!("http.endpoints.{name}"),
                auth,
                other_authorization: has_authorization(&ep.headers)
                    .then_some("an Authorization header"),
                a2a_peer: false,
            });
        }
    }
    for p in &s.a2a.peers {
        if let Some(auth) = &p.auth {
            out.push(Site {
                at: format!("a2a peer '{}'", p.name),
                auth,
                other_authorization: has_authorization(&p.headers)
                    .then_some("an Authorization header"),
                a2a_peer: true,
            });
        }
    }
    out
}

/// The checks of one `auth:` block that need nothing else: the wimse
/// fields on another kind, and a `kind: wimse` block's own coherence.
pub(super) fn auth_block(auth: &Auth, ctx: &str) -> Vec<String> {
    let mut out = Vec::new();
    if auth.kind != AuthKind::Wimse {
        for (f, set) in [
            ("proof", auth.proof.is_some()),
            ("sign_response", auth.sign_response.is_some()),
            ("wit_file", auth.wit_file.is_some()),
        ] {
            if set {
                out.push(format!("{ctx}: auth.{f} is for auth.kind wimse"));
            }
        }
        return out;
    }
    if auth.wit_file.is_some() != auth.key_file.is_some() {
        out.push(format!(
            "{ctx}: auth.kind wimse takes wit_file and key_file together (its own identity), or neither (wimse.identity)"
        ));
    }
    for (f, v) in [("wit_file", &auth.wit_file), ("key_file", &auth.key_file)] {
        if v.as_deref().is_some_and(|p| p.trim().is_empty()) {
            out.push(format!("{ctx}: auth.{f} is empty"));
        }
    }
    if auth.proof == Some(Proof::Wpt) && auth.sign_response.is_some() {
        out.push(format!(
            "{ctx}: auth.sign_response is for proof http-signature: a WPT signs no response"
        ));
    }
    if let Some(a) = &auth.audience
        && !is_sf_string(a)
    {
        out.push(format!(
            "{ctx}: auth.audience {a:?} must be non-empty printable ASCII (it is sent as wimse-aud, a structured-field string)"
        ));
    }
    // Everything a block of another kind sets is not for this one.
    let foreign = [
        ("issuer", auth.issuer.is_some()),
        ("token_url", auth.token_url.is_some()),
        ("client_id", auth.client_id.is_some()),
        ("client_secret", auth.client_secret.is_some()),
        ("grant", auth.grant.is_some()),
        ("token", auth.token.is_some()),
        ("header", auth.header.is_some()),
        ("value", auth.value.is_some()),
        ("region", auth.region.is_some()),
        ("service", auth.service.is_some()),
        ("svid", auth.svid.is_some()),
        ("jwt_svid_file", auth.jwt_svid_file.is_some()),
        ("svid_file", auth.svid_file.is_some()),
    ];
    for (f, set) in foreign {
        if set {
            out.push(format!("{ctx}: auth.{f} is not for auth.kind wimse"));
        }
    }
    out
}

/// The runtime spec of a `kind: wimse` block: the block's proof and
/// audience, its own identity files or else `wimse.identity` (a Workload
/// API socket left to `SPIFFE_ENDPOINT_SOCKET` is read now, so the process
/// that dials needs no environment), and the section's trust domains and
/// skew.
pub fn spec_of(s: &Settings, auth: &Auth) -> Option<crate::config::WimseSpec> {
    if auth.kind != AuthKind::Wimse {
        return None;
    }
    let identity = match (&auth.wit_file, &auth.key_file) {
        (Some(w), Some(k)) => WimseIdentity {
            wit_file: Some(w.clone()),
            key_file: Some(k.clone()),
            workload_api: None,
        },
        _ => {
            let mut id = s.wimse.identity.clone().unwrap_or_default();
            if let Some(api) = id.workload_api.as_mut()
                && api.socket.is_none()
            {
                api.socket = std::env::var(SOCKET_ENV).ok().filter(|v| !v.is_empty());
            }
            id
        }
    };
    Some(crate::config::WimseSpec {
        proof: auth.proof.unwrap_or(Proof::HttpSignature),
        audience: auth.audience.clone(),
        sign_response: auth.sign_response.unwrap_or(false),
        identity,
        trust_domains: s.wimse.trust_domains.clone(),
        max_skew_s: s.wimse.max_skew.0.as_secs(),
    })
}

/// The environment variable that names the Workload API's socket when the
/// configuration does not.
pub const SOCKET_ENV: &str = "SPIFFE_ENDPOINT_SOCKET";

/// A structured-field string's characters (RFC 8941 §3.3.3), non-empty.
fn is_sf_string(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// Whether some `auth:` block is `kind: wimse`.
pub fn any_auth(s: &Settings) -> bool {
    sites(s).iter().any(|x| x.auth.kind == AuthKind::Wimse)
}

/// Whether some principal matches by workload.
fn any_workload_match(s: &Settings) -> bool {
    s.a2a
        .principals
        .iter()
        .any(|p| p.matcher.workload.is_some())
}

/// The whole section's checks, and the `auth.kind: wimse` blocks' that
/// need it.
pub fn validate(s: &Settings, d: &mut Diagnostics) {
    let w = &s.wimse;
    let mut err = |m: String| d.errors.push(m);
    if !cfg!(feature = "wimse") {
        if w.is_set() {
            err(format!("wimse: {NO_FEATURE}"));
        }
        for x in sites(s) {
            if x.auth.kind == AuthKind::Wimse {
                err(format!("{}: auth.kind wimse: {NO_FEATURE}", x.at));
            }
        }
        if any_workload_match(s) {
            err(format!("a2a.principals[].match.workload: {NO_FEATURE}"));
        }
    }
    if let Some(id) = &w.identity {
        identity(id, &mut err);
    }
    let mut seen = std::collections::BTreeSet::new();
    for (i, td) in w.trust_domains.iter().enumerate() {
        let at = format!("wimse.trust_domains[{i}]");
        match trust_domain_name(&td.name) {
            Ok(n) => {
                if !seen.insert(n.clone()) {
                    err(format!("{at}.name: trust domain {n} is listed twice"));
                }
            }
            Err(e) => err(format!("{at}.name {:?}: {e}", td.name)),
        }
        if td.keys.trim().is_empty() {
            err(format!(
                "{at}.keys: a JWK set file of the domain's WIT issuer keys, or {WORKLOAD_API}"
            ));
        } else if td.keys == WORKLOAD_API
            && w.identity.as_ref().is_none_or(|i| i.workload_api.is_none())
        {
            err(format!(
                "{at}.keys: {WORKLOAD_API} takes the bundle from wimse.identity.workload_api, which is not set"
            ));
        }
        if td.ca_file.as_deref().is_some_and(|c| c.trim().is_empty()) {
            err(format!("{at}.ca_file is empty"));
        }
    }
    for (i, a) in w.audiences.iter().enumerate() {
        if !is_sf_string(a) {
            err(format!(
                "wimse.audiences[{i}] {a:?}: non-empty printable ASCII (compared with wimse-aud, a structured-field string)"
            ));
        }
    }
    if w.proofs.is_empty() {
        err("wimse.proofs: name at least one of http-signature, wpt".into());
    }
    for (i, p) in w.proofs.iter().enumerate() {
        if w.proofs[..i].contains(p) {
            err(format!("wimse.proofs: {} is listed twice", p.as_str()));
        }
    }
    if w.max_skew.0 > MAX_SKEW_LIMIT {
        err(format!(
            "wimse.max_skew: at most {}s, a proof's whole lifetime",
            MAX_SKEW_LIMIT.as_secs()
        ));
    }
    for x in sites(s) {
        if x.auth.kind != AuthKind::Wimse {
            continue;
        }
        if x.auth.wit_file.is_none() && x.auth.key_file.is_none() && w.identity.is_none() {
            err(format!(
                "{}: auth.kind wimse signs with wimse.identity, which is not set — set it, or give this block its own wit_file and key_file",
                x.at
            ));
        }
        // The official A2A client hands agentd the headers of each request
        // and nothing of its URL or body (RFC 0060 §4): a WPT, which covers
        // no body, is what it can carry.
        if x.a2a_peer && (x.auth.proof != Some(Proof::Wpt) || x.auth.sign_response.is_some()) {
            err(format!(
                "{}: an A2A peer takes auth.kind wimse with proof: wpt, and no sign_response — the official A2A client lets agentd add headers to a request, not sign the request it sends or check its answer",
                x.at
            ));
        }
        if x.auth.proof == Some(Proof::Wpt)
            && let Some(other) = x.other_authorization
        {
            err(format!(
                "{}: auth.kind wimse with proof wpt sends Authorization: WPT, and {other} sends another — one Authorization only",
                x.at
            ));
        }
    }
    for (i, p) in s.a2a.principals.iter().enumerate() {
        if let Some(g) = &p.matcher.workload
            && let Err(e) = workload_pattern(g)
        {
            err(format!(
                "a2a.principals[{i}] ({}): match.workload {g:?}: {e}",
                p.id.as_deref().unwrap_or("-")
            ));
        }
    }
}

fn identity(id: &WimseIdentity, err: &mut impl FnMut(String)) {
    match (&id.wit_file, &id.key_file, &id.workload_api) {
        (Some(_), Some(_), None) | (None, None, Some(_)) => {}
        _ => err(
            "wimse.identity: wit_file and key_file (both), or workload_api — one of the two".into(),
        ),
    }
    for (f, v) in [("wit_file", &id.wit_file), ("key_file", &id.key_file)] {
        if v.as_deref().is_some_and(|p| p.trim().is_empty()) {
            err(format!("wimse.identity.{f} is empty"));
        }
    }
    let Some(api) = &id.workload_api else {
        return;
    };
    if let Some(sock) = &api.socket
        && let Err(e) = socket(sock)
    {
        err(format!("wimse.identity.workload_api.socket: {e}"));
    }
    if let Some(sid) = &api.spiffe_id
        && let Err(e) = spiffe_id(sid)
    {
        err(format!(
            "wimse.identity.workload_api.spiffe_id {sid:?}: {e}"
        ));
    }
    if api.hint.as_deref().is_some_and(str::is_empty) {
        err("wimse.identity.workload_api.hint is empty".into());
    }
}

// The library's parsers when it is built; without it the section is refused
// above, and these accept what they cannot check.

#[cfg(feature = "wimse")]
pub(super) fn trust_domain_name(n: &str) -> Result<String, String> {
    crate::wimse::identifier::normalize_trust_domain(n).map_err(|e| e.to_string())
}
#[cfg(not(feature = "wimse"))]
pub(super) fn trust_domain_name(n: &str) -> Result<String, String> {
    Ok(n.to_ascii_lowercase())
}

#[cfg(feature = "wimse")]
fn socket(s: &str) -> Result<(), String> {
    crate::wimse::workload_api::parse_socket(s).map(|_| ())
}
#[cfg(not(feature = "wimse"))]
fn socket(_: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(feature = "wimse")]
fn spiffe_id(s: &str) -> Result<(), String> {
    let id = crate::wimse::identifier::WorkloadId::parse(s).map_err(|e| e.to_string())?;
    if id.scheme() != "spiffe" {
        return Err("a WIT-SVID's ID is a spiffe:// URI".into());
    }
    Ok(())
}
#[cfg(not(feature = "wimse"))]
fn spiffe_id(_: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(feature = "wimse")]
fn workload_pattern(g: &str) -> Result<(), String> {
    crate::wimse::identifier::Pattern::parse(g).map(|_| ())
}
#[cfg(not(feature = "wimse"))]
fn workload_pattern(_: &str) -> Result<(), String> {
    Ok(())
}

/// The trust domain a workload pattern names, normalised as
/// [`trust_domain_name`] normalises a configured one.
#[cfg(feature = "wimse")]
pub(super) fn pattern_trust_domain(g: &str) -> Result<String, String> {
    crate::wimse::identifier::Pattern::parse(g).map(|p| p.trust_domain().to_string())
}
#[cfg(not(feature = "wimse"))]
pub(super) fn pattern_trust_domain(_: &str) -> Result<String, String> {
    Err("this agentd was built without the `wimse` feature (RFC 0060)".into())
}

/// What a served document's configuration `fragment` sets on a `kind:
/// wimse` block that only the operator may: the files agentd's identity is
/// read from (a document would point agentd at another key) and the
/// audience it signs for (a document would aim a signed request at another
/// service, which could replay it within the proof's lifetime).
pub fn document_declared(fragment: &Map<String, Value>) -> Vec<String> {
    let mut out = Vec::new();
    let mut check = |at: String, auth: Option<&Value>| {
        let Some(auth) = auth.and_then(Value::as_object) else {
            return;
        };
        if auth.get("kind").and_then(Value::as_str) != Some("wimse") {
            return;
        }
        for f in ["wit_file", "key_file", "audience"] {
            if auth.contains_key(f) {
                out.push(format!("{at}.auth.{f} (auth.kind wimse)"));
            }
        }
    };
    let list = |k1: &str, k2: &str| -> Vec<Value> {
        fragment
            .get(k1)
            .and_then(|m| m.get(k2))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    for (i, srv) in list("mcp", "servers").iter().enumerate() {
        check(format!("mcp.servers[{i}]"), srv.get("auth"));
    }
    for (i, p) in list("a2a", "peers").iter().enumerate() {
        check(format!("a2a.peers[{i}]"), p.get("auth"));
    }
    out
}

/// The JSON Schema of `wimse`.
pub fn schema() -> Value {
    serde_json::json!({ "type": "object", "additionalProperties": false,
        "description": "WIMSE workload identity (RFC 0060): agentd's own Workload Identity Token and key, the trust domains whose WITs it accepts, the audiences it answers to, and the proofs of possession it accepts. Operator-only, restart-only; needs the `wimse` feature",
        "properties": {
            "identity": { "type": "object", "additionalProperties": false,
                "description": "agentd's WIT and key: wit_file + key_file, or workload_api",
                "properties": {
                    "wit_file": { "type": "string", "description": "the WIT (compact JWS), re-read when it changes; the last good pair is kept" },
                    "key_file": { "type": "string", "description": "its private key, a JWK or PKCS #8 PEM, the private half of the WIT's cnf.jwk" },
                    "workload_api": { "type": "object", "additionalProperties": false,
                        "description": "the SPIFFE Workload API's WIT-SVID profile: FetchWITSVID and FetchWITBundles, held open",
                        "properties": {
                            "socket": { "type": "string", "description": "unix:///abs/path or tcp://ip:port; unset, SPIFFE_ENDPOINT_SOCKET" },
                            "spiffe_id": { "type": "string", "description": "the WIT-SVID that is agentd's, when the agent offers several" },
                            "hint": { "type": "string", "description": "the WIT-SVID's hint, when the agent offers several" } } } } },
            "trust_domains": { "type": "array", "items": { "type": "object", "additionalProperties": false, "required": ["name", "keys"],
                "properties": {
                    "name": { "type": "string", "description": "the trust domain (a WIT's sub authority)" },
                    "keys": { "type": "string", "description": "a JWK set file of its WIT issuer keys, or workload_api for the Workload API's bundle" },
                    "ca_file": { "type": "string", "description": "the domain's X.509 CA bundle, for its workloads' TLS identities" } } } },
            "audiences": { "type": "array", "items": { "type": "string" }, "description": "the values a caller's wimse-aud or WPT aud may name to reach agentd" },
            "proofs": { "type": "array", "items": { "enum": ["http-signature", "wpt"] }, "description": "the proofs of possession accepted inbound; default both" },
            "max_skew": { "type": ["string", "integer"], "description": "a duration: the clock skew allowed on a WIT's and a proof's times; default 60s, at most 5m" } } })
}

#[cfg(test)]
mod tests;
