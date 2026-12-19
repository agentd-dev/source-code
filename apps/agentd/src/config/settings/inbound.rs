// SPDX-License-Identifier: AGPL-3.0-only
//! The A2A listener as an OAuth resource server (RFC 0044 §5.9, P3):
//! `a2a.resource`, the resource identifier inbound access tokens are issued
//! for, and `a2a.inbound_tokens`, the enterprise authorization servers whose
//! JWT access tokens (RFC 9068) name a caller.
//!
//! Each issuer is pinned: its keys come only from the key set its own
//! metadata names (or one pinned beside it, on its origin), its algorithms
//! from an asymmetric allow-list, its tokens' `typ` from its profile, and the
//! clients that may call from a list. A token that passes names a principal
//! `user:oidc:<iss>#<subject>`; a token issued to a client alone
//! (`client_credentials`) never names a user.
//!
//! An issuer of `profile: assertion` (RFC 0058 §3) is no authorization
//! server: it is a platform that signs a short-lived JWT assertion (RFC 7523
//! §3) per request. Its `issuer` is any StringOrURI, its key set is pinned by
//! `jwks_uri` on any origin with no metadata read, its `audiences` are named,
//! and no client or scope is read. Its caller is the person its subject claim
//! names, `user:assertion:<iss>#<tenant>/<subject>`, or with no person and
//! `require_user_token: false` the tenant itself,
//! `agent:assertion:<iss>#<tenant>`.
//!
//! `subject_claim` and `tenant_claim` are a top-level claim name or, in every
//! profile, an RFC 6901 JSON Pointer (`/app/installationId`).
//!
//! Also here: `webhooks.*.auth.jwt`, a webhook start a person's token signs,
//! verified by the same issuers with the webhook's own audience, a short
//! life and a `jti` that is never accepted twice.
//!
//! An issuer's `forward` names the credentials its verified callers hand
//! over in request headers, each held for that caller's work alone and sent
//! only to the URLs its `to` pins; its `claims` name what of a verified
//! token the work reads as `caller.<name>` (RFC 0058 §5). Both need the
//! issuer's explicit `name`, which an `auth: {kind: forwarded, from}` block
//! names it by.
//!
//! Parsed whatever the build; without the `a2a` and `oauth` features it is
//! refused by name.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer};

use super::{Diagnostics, Dur, Role, Settings};

/// How old an inbound token may be, by its `iat`, when the issuer names no
/// `max_token_age`.
pub const MAX_TOKEN_AGE: std::time::Duration = std::time::Duration::from_secs(60 * 60);
/// The longest `max_token_age` may be.
pub const MAX_TOKEN_AGE_CAP: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);
/// How deep a token's `act` chain may nest, by default; a deeper one is
/// refused, never cut.
pub const MAX_CHAIN_DEPTH: u32 = 4;
/// The deepest `max_chain_depth` may say.
pub const MAX_CHAIN_DEPTH_CAP: u32 = 16;
/// How long a webhook's token may live, from `iat` to `exp`, by default.
pub const WEBHOOK_LIFETIME: std::time::Duration = std::time::Duration::from_secs(5 * 60);
/// The longest `max_lifetime` may say.
pub const WEBHOOK_LIFETIME_CAP: std::time::Duration = std::time::Duration::from_secs(15 * 60);
/// The asymmetric algorithms an issuer may sign with: the classical three
/// and ML-DSA (RFC 9964, post-quantum).
pub const ALGS: &[&str] = &[
    "RS256",
    "ES256",
    "EdDSA",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
];
/// The scheme names the card already gives to other mechanisms.
const RESERVED_SCHEMES: &[&str] = &["bearer", "mtls", "device_code"];

/// `a2a.inbound_tokens[]`: one enterprise authorization server, or one
/// platform that signs invocation assertions (`profile: assertion`).
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InboundIssuer {
    /// The issuer, pinned: its metadata's `issuer` must equal it byte for
    /// byte, and every token's `iss` too. An assertion issuer's is any
    /// StringOrURI (RFC 7519 §2), and it has no metadata.
    pub issuer: String,
    /// The card's scheme name; unset, `enterprise` for the first issuer and
    /// `enterprise-<n>` for the n-th.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub profile: InboundProfile,
    /// The `aud` values a token may carry; unset, `a2a.resource` alone.
    /// Required under `assertion`.
    #[serde(default)]
    pub audiences: Vec<String>,
    /// The key set, pinned on the issuer's origin; unset, the metadata's
    /// `jwks_uri`. Required under `assertion`, on any origin.
    #[serde(default)]
    pub jwks_uri: Option<String>,
    /// The algorithms a token may be signed with; unset, `[RS256, ES256]`.
    #[serde(default)]
    pub algs: Vec<String>,
    /// The JOSE `typ` a token may carry; unset, the profile's.
    #[serde(default)]
    pub typ: Option<TypRule>,
    /// The claim that names the person — a top-level name or an RFC 6901
    /// JSON Pointer; unset, the profile's (`sub`, `uid` under `okta`).
    #[serde(default)]
    pub subject_claim: Option<String>,
    /// The claim that names a multi-tenant issuer's tenant — a top-level
    /// name or an RFC 6901 JSON Pointer. Required under `assertion`.
    #[serde(default)]
    pub tenant_claim: Option<String>,
    /// The front-end clients (`azp`, `cid` or `client_id`) that may call.
    #[serde(default)]
    pub clients: Vec<String>,
    /// Refuse a token issued to a client alone; default true.
    #[serde(default)]
    pub require_user_token: Option<bool>,
    /// How old a token may be by its `iat`; default 1h.
    #[serde(default)]
    pub max_token_age: Option<Dur>,
    /// How deep its `act` chain may nest; default 4.
    #[serde(default)]
    pub max_chain_depth: Option<u32>,
    /// The flow the card declares for getting a token here; default
    /// `authorization_code`.
    #[serde(default)]
    pub flow: Option<InboundFlow>,
    /// The skills each scope lets its holder use: `conversation`,
    /// `workflow:<name glob>`, `command:<op>`. Empty, the scopes narrow
    /// nothing.
    #[serde(default)]
    pub scopes_to_skills: BTreeMap<String, Vec<String>>,
    /// The credentials a verified caller of this issuer forwards, by name
    /// (RFC 0058 §5): the header each arrives in, how long it is held, and
    /// where it may be sent. Needs `name`.
    #[serde(default)]
    pub forward: BTreeMap<String, Forward>,
    /// The claims of a verified token a run started by its caller reads as
    /// `caller.<name>`: each a top-level claim name or an RFC 6901 JSON
    /// Pointer. Needs `name`.
    #[serde(default)]
    pub claims: BTreeMap<String, String>,
}

/// `a2a.inbound_tokens[].forward.<name>`: a credential a verified caller
/// hands over in a request header, for calling it back on the endpoints
/// `to` pins (RFC 0058 §5).
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    /// The request header it arrives in.
    pub header: String,
    /// How long a value is held: a JWT's own `exp`, when that is sooner.
    pub ttl: Dur,
    /// The URL patterns it may be sent to: `https://` (plain `http` only to
    /// a loopback host), `*` only in the path.
    pub to: Vec<String>,
}

/// The most credentials one issuer forwards.
pub const FORWARD_CAP: usize = 8;
/// The most `to` patterns one credential has.
pub const FORWARD_TO_CAP: usize = 16;
/// The most claims one issuer exposes.
pub const CLAIMS_CAP: usize = 16;
/// The longest a forwarded credential is held.
pub const FORWARD_TTL_CAP: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);
/// The largest forwarded value kept; a longer one is dropped.
pub const FORWARD_VALUE_CAP: usize = 16 * 1024;
/// The headers a credential may not arrive in: the caller's own
/// credential, and the hop-by-hop and framing headers (RFC 9110 §7.6.1).
pub const FORWARD_HEADERS_REFUSED: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "proxy-authenticate",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];
/// The names a claim may not take: the `caller` object's own keys.
const CLAIMS_RESERVED: &[&str] = &["principal", "labels"];

/// An issuer's quirks pack.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundProfile {
    /// RFC 9068: `typ: at+jwt`, `sub`, `client_id` and `scope`.
    #[default]
    Generic,
    /// An Okta custom authorization server: no `typ` (or `at+jwt`), the
    /// person in `uid`, the client in `cid`, the scopes in `scp`.
    Okta,
    /// A platform's signed invocation assertion (RFC 7523 §3, RFC 0058 §3):
    /// a pinned key set, no metadata, `typ` absent or `JWT`, named
    /// audiences, no client and no scope.
    Assertion,
}

/// The card's flow for an issuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundFlow {
    AuthorizationCode,
    DeviceCode,
}

/// `typ`: `none` — a token may carry no `typ`, or `at+jwt` — or the list
/// of values it may carry (`at+jwt` is always one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypRule {
    None,
    Any(Vec<String>),
}

impl<'de> Deserialize<'de> for TypRule {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            One(String),
            List(Vec<String>),
        }
        match Raw::deserialize(d)? {
            Raw::One(s) if s == "none" => Ok(TypRule::None),
            Raw::One(s) => Err(serde::de::Error::custom(format!(
                "typ {s:?}: `none`, or a list of the values a token may carry"
            ))),
            Raw::List(v) => Ok(TypRule::Any(v)),
        }
    }
}

impl InboundIssuer {
    /// Whether the issuer signs invocation assertions rather than issuing
    /// access tokens.
    pub fn is_assertion(&self) -> bool {
        self.profile == InboundProfile::Assertion
    }

    /// The JOSE `typ` rule in force for an access-token profile.
    pub fn typ_rule(&self) -> TypRule {
        self.typ.clone().unwrap_or(match self.profile {
            InboundProfile::Generic => TypRule::Any(Vec::new()),
            InboundProfile::Okta | InboundProfile::Assertion => TypRule::None,
        })
    }

    /// Whether a token whose header carries `typ` (lowercased, any
    /// `application/` prefix dropped; `None` when absent) is of the kind
    /// this issuer's profile takes. An access-token profile always takes
    /// `at+jwt`; an assertion takes none or `JWT` unless `typ` is
    /// configured, and `at+jwt` only when it is listed (RFC 8725 §3.11).
    pub fn typ_ok(&self, typ: Option<&str>) -> bool {
        if self.is_assertion() {
            return match (&self.typ, typ) {
                (None, None) => true,
                (None, Some(t)) => t == "jwt",
                (Some(TypRule::None), t) => t.is_none(),
                (Some(TypRule::Any(list)), Some(t)) => list
                    .iter()
                    .any(|v| v.trim_start_matches("application/").eq_ignore_ascii_case(t)),
                (Some(TypRule::Any(_)), None) => false,
            };
        }
        match (self.typ_rule(), typ) {
            (_, Some("at+jwt")) => true,
            (TypRule::None, None) => true,
            (TypRule::None, Some(_)) => false,
            (TypRule::Any(list), Some(t)) => list.iter().any(|v| v.eq_ignore_ascii_case(t)),
            (TypRule::Any(_), None) => false,
        }
    }

    /// The claim that names the person: a top-level name or a JSON Pointer.
    pub fn subject_claim(&self) -> &str {
        self.subject_claim.as_deref().unwrap_or(match self.profile {
            InboundProfile::Generic => "sub",
            InboundProfile::Okta => "uid",
            InboundProfile::Assertion => "/sub",
        })
    }

    /// The claim that names the calling client; an assertion names none.
    pub fn client_claim(&self) -> &'static str {
        match self.profile {
            InboundProfile::Generic | InboundProfile::Assertion => "client_id",
            InboundProfile::Okta => "cid",
        }
    }

    /// The claim that carries the scopes, and whether it is a list (Okta's
    /// `scp`) rather than a space-separated string (RFC 9068's `scope`).
    pub fn scope_claim(&self) -> (&'static str, bool) {
        match self.profile {
            InboundProfile::Generic | InboundProfile::Assertion => ("scope", false),
            InboundProfile::Okta => ("scp", true),
        }
    }

    pub fn algs(&self) -> Vec<String> {
        if self.algs.is_empty() {
            vec!["RS256".into(), "ES256".into()]
        } else {
            self.algs.clone()
        }
    }

    pub fn require_user_token(&self) -> bool {
        self.require_user_token.unwrap_or(true)
    }

    pub fn max_token_age(&self) -> std::time::Duration {
        self.max_token_age.map_or(MAX_TOKEN_AGE, |d| d.0)
    }

    pub fn max_chain_depth(&self) -> u32 {
        self.max_chain_depth.unwrap_or(MAX_CHAIN_DEPTH)
    }

    pub fn flow(&self) -> InboundFlow {
        self.flow.unwrap_or(InboundFlow::AuthorizationCode)
    }

    /// The `aud` values a token may carry: an assertion's, only those named.
    pub fn audiences(&self, resource: Option<&str>) -> Vec<String> {
        if self.audiences.is_empty() && !self.is_assertion() {
            resource.map(str::to_string).into_iter().collect()
        } else {
            self.audiences.clone()
        }
    }

    /// The key set pinned by the profile, when the metadata is not to be
    /// asked: an Okta custom authorization server (`…/oauth2/<id>`) serves
    /// it at `{issuer}/v1/keys`. Any other issuer's comes from its metadata.
    pub fn jwks_pin(&self) -> Option<String> {
        self.jwks_uri.clone().or_else(|| {
            (self.profile == InboundProfile::Okta && self.issuer.contains("/oauth2/"))
                .then(|| format!("{}/v1/keys", self.issuer.trim_end_matches('/')))
        })
    }
}

/// Whether `name` is a forwarded credential's or a claim's name: 1..=64 of
/// `A-Z a-z 0-9 _`, a letter first, so it reads as `caller.<name>`.
fn ident_ok(name: &str) -> bool {
    name.len() <= 64
        && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Whether `h` is a header name: an RFC 9110 §5.6.2 token.
pub fn header_name_ok(h: &str) -> bool {
    !h.is_empty()
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// `url` as (scheme, authority lowercased, path without query or
/// fragment); `None` for no absolute http(s) URL with a host, or one with
/// userinfo.
fn url_parts(url: &str) -> Option<(String, String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let path = tail.split(['?', '#']).next().unwrap_or("");
    Some((scheme, authority.to_ascii_lowercase(), path.to_string()))
}

/// Why `pattern` is no `to` pattern, or `None` when it is one: an
/// `https://` URL (plain `http` only to a loopback host) with a host and no
/// userinfo, `*` only in its path, no query or fragment, no dot-segment.
pub fn to_pattern_refusal(pattern: &str) -> Option<&'static str> {
    let Some((scheme, authority, _)) = url_parts(pattern) else {
        return Some("an absolute https:// URL with a host and no userinfo");
    };
    if authority.contains('*') {
        return Some("`*` is allowed only in the path, never in the host");
    }
    if scheme == "http" && !super::delegation::https_or_loopback(pattern) {
        return Some("https:// (plain http only to a loopback host)");
    }
    if pattern.contains(['?', '#']) {
        return Some("no query or fragment: a pattern matches a path");
    }
    if super::has_dot_segment(pattern) {
        return Some("no dot-segment (`.` or `..`) in its path");
    }
    None
}

/// Whether `url` falls under `to`: one pattern's scheme and host (and port)
/// exactly, and its path — `*` matching any run of characters, `/`
/// included; without a `*`, the pattern's path or any path under it, the
/// rule an `http.endpoints` entry matches by. A URL with a dot-segment or
/// userinfo, and a pattern that is no pattern, match nothing. The query is
/// not the path.
pub fn forward_allows(to: &[String], url: &str) -> bool {
    if super::has_dot_segment(url) {
        return false;
    }
    let Some((scheme, authority, path)) = url_parts(url) else {
        return false;
    };
    to.iter().any(|p| {
        if to_pattern_refusal(p).is_some() {
            return false;
        }
        let Some((ps, pa, pp)) = url_parts(p) else {
            return false;
        };
        if ps != scheme || pa != authority {
            return false;
        }
        if pp.contains('*') {
            glob(&pp, &path)
        } else {
            pp.is_empty()
                || pp == "/"
                || path == pp
                || (path.starts_with(&pp)
                    && (pp.ends_with('/') || path.as_bytes().get(pp.len()) == Some(&b'/')))
        }
    })
}

/// Whether an `http.endpoints` entry at `endpoint` reaches a URL `to`
/// matches: the endpoint itself matches, or a pattern of its scheme and
/// host lies under its path — the pattern's path, up to its first `*`, is
/// the endpoint's path or one below it. A step's URL under the endpoint is
/// still held to `to` when it is sent.
pub fn forward_reaches(to: &[String], endpoint: &str) -> bool {
    if forward_allows(to, endpoint) {
        return true;
    }
    let Some((scheme, authority, path)) = url_parts(endpoint) else {
        return false;
    };
    if super::has_dot_segment(endpoint) {
        return false;
    }
    let ep = path.trim_end_matches('/');
    to.iter().any(|p| {
        if to_pattern_refusal(p).is_some() {
            return false;
        }
        let Some((ps, pa, pp)) = url_parts(p) else {
            return false;
        };
        let fixed = pp.split('*').next().unwrap_or("");
        ps == scheme
            && pa == authority
            && (ep.is_empty() || fixed == ep || fixed.starts_with(&format!("{ep}/")))
    })
}

/// A `*`-only glob over bytes: `*` matches any run, every other byte
/// itself.
fn glob(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|b| *b == b'*')
}

/// The `a2a.inbound_tokens` issuer whose explicit `name` is `name`: what
/// `auth.from` names.
pub fn issuer_named<'a>(s: &'a Settings, name: &str) -> Option<&'a InboundIssuer> {
    s.a2a
        .inbound_tokens
        .iter()
        .find(|t| t.name.as_deref() == Some(name))
}

/// What refuses an `auth: {kind: forwarded}` block at `at` that sends to
/// `url` — an MCP server's endpoint (`exact`), which every call goes to and
/// `to` must match; an `http.endpoints` entry's, which must reach a URL `to`
/// matches ([`forward_reaches`]): a `from` that names no issuer with that
/// credential, a URL outside the credential's `to`, a `header` that is no
/// header, and every field of another kind.
pub fn forwarded_auth_refusals(
    s: &Settings,
    auth: &super::Auth,
    at: &str,
    url: &str,
    exact: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    if !cfg!(all(feature = "a2a", feature = "oauth")) {
        out.push(format!(
            "{at}: auth.kind forwarded needs the `a2a` and `oauth` features (build with --features a2a,oauth)"
        ));
        return out;
    }
    let (Some(from), Some(cred)) = (auth.from.as_deref(), auth.credential.as_deref()) else {
        out.push(format!(
            "{at}: auth.kind forwarded needs `from` (an a2a.inbound_tokens issuer's name) and `credential` (one of its forward names)"
        ));
        return out;
    };
    match issuer_named(s, from) {
        None => out.push(format!(
            "{at}.auth.from {from:?} names no a2a.inbound_tokens issuer by its name"
        )),
        Some(t) => match t.forward.get(cred) {
            None => out.push(format!(
                "{at}.auth.credential {cred:?} is no forward credential of issuer {from:?}"
            )),
            Some(f)
                if !(if exact {
                    forward_allows(&f.to, url)
                } else {
                    forward_reaches(&f.to, url)
                }) =>
            {
                out.push(format!(
                    "{at}: {url} is outside a2a.inbound_tokens {from:?} forward.{cred}.to {:?}: the credential is sent nowhere else",
                    f.to
                ))
            }
            Some(_) => {}
        },
    }
    if let Some(h) = &auth.header {
        let lower = h.to_ascii_lowercase();
        if !header_name_ok(h)
            || (lower != "authorization" && FORWARD_HEADERS_REFUSED.contains(&lower.as_str()))
        {
            out.push(format!(
                "{at}.auth.header {h:?}: a request header name, never a hop-by-hop one"
            ));
        }
    }
    if auth
        .prefix
        .as_deref()
        .is_some_and(|p| p.chars().any(|c| c.is_control()))
    {
        out.push(format!("{at}.auth.prefix: no control character"));
    }
    let others = [
        ("issuer", auth.issuer.is_some()),
        ("token_url", auth.token_url.is_some()),
        (
            "device_authorization_url",
            auth.device_authorization_url.is_some(),
        ),
        ("authorization_url", auth.authorization_url.is_some()),
        ("client_id", auth.client_id.is_some()),
        ("client_secret", auth.client_secret.is_some()),
        ("client_auth", auth.client_auth.is_some()),
        ("grant", auth.grant.is_some()),
        ("scopes", !auth.scopes.is_empty()),
        ("audience", auth.audience.is_some()),
        ("resource", auth.resource.is_some()),
        ("token", auth.token.is_some()),
        ("value", auth.value.is_some()),
        ("region", auth.region.is_some()),
        ("service", auth.service.is_some()),
        ("source", auth.source.is_some()),
        ("svid", auth.svid.is_some()),
        ("jwt_svid_file", auth.jwt_svid_file.is_some()),
        ("idp", auth.idp.is_some()),
        ("subject", auth.subject.is_some()),
        ("id_jag", auth.id_jag.is_some()),
        ("id_jag_reuse", auth.id_jag_reuse.is_some()),
        ("tool_scopes", !auth.tool_scopes.is_empty()),
        ("scope_mode", auth.scope_mode.is_some()),
        ("allow_unbound_at", auth.allow_unbound_at.is_some()),
        ("attribution", auth.attribution.is_some()),
        ("max_at_age", auth.max_at_age.is_some()),
        ("dpop", auth.dpop.is_some()),
        ("on_revoked", auth.on_revoked.is_some()),
    ];
    for (f, set) in others {
        if set {
            out.push(format!(
                "{at}.auth.{f}: not a field of auth.kind forwarded, which sends what the caller forwarded"
            ));
        }
    }
    out
}

/// What refuses MCP server `m`, whose `auth` is `kind: forwarded`: the
/// block's own refusals, and what a server the supervisor alone dials
/// needs — the `xaa` feature its machinery is built in, a `tools_file` (no
/// enrolment lists a forwarding server's tools), and a trifecta tag, as
/// every delegated server carries.
pub fn forwarded_mcp_refusals(s: &Settings, m: &super::McpServer) -> Vec<String> {
    let at = format!("mcp.servers.{}", m.name);
    let Some(auth) = &m.auth else {
        return Vec::new();
    };
    let mut out = forwarded_auth_refusals(s, auth, &at, &m.endpoint, true);
    if !cfg!(feature = "xaa") {
        out.push(format!(
            "{at}: auth.kind forwarded on an MCP server needs the `xaa` feature, whose supervisor makes delegated calls (build with --features xaa); an http.endpoints entry forwards without it"
        ));
    }
    match (auth.tools_from, &auth.tools_file) {
        (None | Some(super::delegation::ToolsFrom::File), Some(_)) => {}
        _ => out.push(format!(
            "{at}.auth.tools_file: required under auth.kind forwarded — the server's tool catalogue, as no enrolment lists it"
        )),
    }
    if m.tags.values().flatten().next().is_none() {
        out.push(format!(
            "{at}: a forwarding server needs a trifecta tag (sensitive, egress, untrusted_input) — what a caller's platform answers is anyone's to write"
        ));
    }
    if m.oauth.is_some() || m.aauth.is_some() {
        out.push(format!(
            "{at}: a forwarding server presents the caller's credential alone — drop oauth and aauth"
        ));
    }
    out
}

/// The card's scheme name of the `i`-th issuer.
pub fn scheme_name(i: usize, t: &InboundIssuer) -> String {
    t.name.clone().unwrap_or_else(|| {
        if i == 0 {
            "enterprise".to_string()
        } else {
            format!("enterprise-{}", i + 1)
        }
    })
}

/// `webhooks.default_auth.jwt`, or a webhook start node's `auth.jwt`: the
/// start is signed by a person's token from one of `a2a.inbound_tokens`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WebhookJwt {
    /// An `a2a.inbound_tokens` issuer.
    pub issuer: String,
    /// The webhook's own resource identifier: the token's `aud`, never the
    /// A2A listener's.
    pub audience: String,
    /// How long a token may live, `iat` to `exp`; default 5m, at most 15m.
    #[serde(default)]
    pub max_lifetime: Option<Dur>,
}

impl WebhookJwt {
    pub fn max_lifetime(&self) -> std::time::Duration {
        self.max_lifetime.map_or(WEBHOOK_LIFETIME, |d| d.0)
    }
}

/// Whether `skill` is a `scopes_to_skills` entry: `conversation`,
/// `workflow:<name glob>` or `command:<op>`.
fn skill_ok(skill: &str) -> bool {
    skill == "conversation"
        || skill
            .strip_prefix("workflow:")
            .is_some_and(|n| !n.trim().is_empty())
        || skill
            .strip_prefix("command:")
            .is_some_and(|n| !n.trim().is_empty())
}

/// Whether `p` is a claim a token is read by: a top-level name, or an RFC
/// 6901 JSON Pointer — a leading `/`, each `~` followed by `0` or `1`.
pub fn claim_ok(p: &str) -> bool {
    if p.trim().is_empty() {
        return false;
    }
    if !p.starts_with('/') {
        return true;
    }
    let b = p.as_bytes();
    b.iter()
        .enumerate()
        .all(|(i, c)| *c != b'~' || matches!(b.get(i + 1), Some(b'0' | b'1')))
}

/// Whether `s` is a StringOrURI (RFC 7519 §2): any non-empty string with no
/// whitespace or control character, and one holding a `:` a URI by its
/// scheme (RFC 3986 §3.1).
pub fn string_or_uri(s: &str) -> bool {
    if s.is_empty() || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    match s.split_once(':') {
        None => true,
        Some((scheme, _)) => {
            let mut c = scheme.chars();
            c.next().is_some_and(|f| f.is_ascii_alphabetic())
                && c.all(|x| x.is_ascii_alphanumeric() || matches!(x, '+' | '-' | '.'))
        }
    }
}

/// Whether `name` is a scheme name a card may carry.
fn scheme_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether the inbound-token surface is declared at all.
pub fn declared(s: &Settings) -> bool {
    !s.a2a.inbound_tokens.is_empty()
        || s.a2a.resource.is_some()
        || s.a2a
            .principals
            .iter()
            .any(|p| p.matcher.token_iss.is_some())
}

/// The webhook JWT blocks the configuration names, with where.
fn webhook_jwts(s: &Settings) -> Vec<(String, WebhookJwt)> {
    let mut out = Vec::new();
    if let Some(j) = s.webhooks.default_auth.as_ref().and_then(|a| a.jwt.clone()) {
        out.push(("webhooks.default_auth.jwt".to_string(), j));
    }
    for w in &s.workflows {
        let name = w
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?");
        for (id, step) in w
            .get("steps")
            .and_then(serde_json::Value::as_object)
            .into_iter()
            .flatten()
        {
            if step.get("kind").and_then(serde_json::Value::as_str) != Some("webhook") {
                continue;
            }
            // A malformed block is the workflow's own validation's to name.
            if let Some(j) = step.pointer("/auth/jwt")
                && let Ok(j) = serde_json::from_value::<WebhookJwt>(j.clone())
            {
                out.push((format!("workflows.{name}.steps.{id}.auth.jwt"), j));
            }
        }
    }
    out
}

/// Every rule above, collected.
pub(crate) fn validate(s: &Settings, d: &mut Diagnostics) {
    let jwts = webhook_jwts(s);
    if !declared(s) && jwts.is_empty() {
        return;
    }
    let mut err = |m: String| d.errors.push(m);
    if !cfg!(all(feature = "a2a", feature = "oauth")) {
        err("a2a.resource, a2a.inbound_tokens, a2a.principals match.token_iss and a webhook's auth.jwt need the `a2a` and `oauth` features (build with --features a2a,oauth)".into());
        return;
    }
    let a = &s.a2a;
    let unix = a
        .listen
        .as_deref()
        .is_some_and(|l| crate::config::unix_socket_path(l).is_some());
    // An access-token issuer's tokens name a2a.resource; an assertion
    // issuer's name its own audiences.
    let access = a.inbound_tokens.iter().any(|t| !t.is_assertion());
    if !a.inbound_tokens.is_empty() {
        if a.listen.is_none() || unix {
            err("a2a.inbound_tokens needs a TCP A2A listener: a token is presented over HTTP, and a unix socket's peer is named by the kernel".into());
        }
        if access && a.resource.is_none() {
            err("a2a.inbound_tokens needs a2a.resource: the resource identifier every access token's aud names (an assertion issuer names its own audiences)".into());
        }
    }
    if a.resource.is_some() && !access {
        err(if a.inbound_tokens.is_empty() {
            "a2a.resource names the resource inbound tokens are issued for, and a2a.inbound_tokens names no issuer".into()
        } else {
            "a2a.resource names the resource access tokens are issued for, and every a2a.inbound_tokens issuer has profile: assertion, whose tokens name its own audiences — drop a2a.resource".into()
        });
    }
    if let Some(r) = &a.resource {
        if !super::delegation::https_or_loopback(r)
            || r.contains('#')
            || r.ends_with('/')
            || super::canonical_resource(r).as_deref() != Some(r.as_str())
        {
            err(format!(
                "a2a.resource {r:?}: an https:// URI in canonical form (lowercase scheme and host, no trailing slash, no fragment; plain http only to a loopback host)"
            ));
        }
        if let (Some(url), Some(origin)) = (
            crate::runtime::surface::auth::configured_url(s),
            crate::runtime::surface::auth::origin_of(r),
        ) && crate::runtime::surface::auth::origin_of(&url).as_deref() != Some(origin.as_str())
        {
            err(format!(
                "a2a.resource {r:?} is not on the listener's origin {url:?}: its protected-resource metadata is served there"
            ));
        }
    }
    let mut issuers = BTreeSet::new();
    let mut names = BTreeSet::new();
    let resource = a.resource.as_deref();
    for (i, t) in a.inbound_tokens.iter().enumerate() {
        let at = format!("a2a.inbound_tokens[{i}]");
        let assertion = t.is_assertion();
        if assertion {
            if !string_or_uri(&t.issuer) {
                err(format!(
                    "{at}.issuer {:?}: a StringOrURI (RFC 7519 §2) — no whitespace, and a value holding `:` a URI",
                    t.issuer
                ));
            }
        } else if !super::delegation::https_or_loopback(&t.issuer) {
            err(format!(
                "{at}.issuer {:?} is not an https:// URL (plain http only to a loopback host)",
                t.issuer
            ));
        }
        if !issuers.insert(t.issuer.as_str()) {
            err(format!("{at}.issuer {:?} is listed twice", t.issuer));
        }
        let name = scheme_name(i, t);
        if !scheme_ok(&name) || RESERVED_SCHEMES.contains(&name.as_str()) {
            err(format!(
                "{at}.name {name:?}: the card's scheme name, 1..=64 of A-Z a-z 0-9 . _ - and none of {RESERVED_SCHEMES:?}"
            ));
        }
        if !names.insert(name.clone()) {
            err(format!(
                "{at}.name {name:?} is another issuer's scheme name"
            ));
        }
        if assertion {
            // An assertion is no OAuth access token: it names no client and
            // no scope, and there is no flow to get one by.
            if !t.clients.is_empty() {
                err(format!(
                    "{at}.clients: an assertion names no client — profile: assertion reads none, so drop clients"
                ));
            }
            if !t.scopes_to_skills.is_empty() {
                err(format!(
                    "{at}.scopes_to_skills: an assertion carries no scope — profile: assertion reads none; narrow its callers with a2a.principals grants"
                ));
            }
            if t.flow.is_some() {
                err(format!(
                    "{at}.flow: a platform signs its own assertions, and the card declares no flow to get one by — drop flow"
                ));
            }
            if t.audiences.is_empty() {
                err(format!(
                    "{at}.audiences: required under profile: assertion — the values its aud names this agent by (RFC 7523 §3 item 3)"
                ));
            }
            if t.tenant_claim.is_none() {
                err(format!(
                    "{at}.tenant_claim: required under profile: assertion — the claim (a name or a JSON Pointer such as /app/installationId) that names the platform's tenant"
                ));
            }
            match &t.jwks_uri {
                None => err(format!(
                    "{at}.jwks_uri: required under profile: assertion — the pinned key set, as no metadata is read"
                )),
                Some(j) if !super::delegation::https_or_loopback(j) => err(format!(
                    "{at}.jwks_uri {j:?}: an https:// URL (plain http only to a loopback host)"
                )),
                Some(_) => {}
            }
        } else if t.clients.is_empty() || t.clients.iter().any(|c| c.trim().is_empty()) {
            err(format!(
                "{at}.clients: the front-end clients (azp, cid or client_id) that may call — at least one; a token from any other is refused"
            ));
        }
        for aud in t.audiences(resource) {
            if aud.trim().is_empty() {
                err(format!("{at}.audiences: an empty audience"));
            } else if assertion && !string_or_uri(&aud) {
                err(format!(
                    "{at}.audiences: {aud:?} is no StringOrURI (RFC 7519 §2)"
                ));
            }
            if t.clients.contains(&aud) {
                err(format!(
                    "{at}.audiences: {aud:?} is a client id, and a token whose aud is a client is an ID token, never an access token for this agent"
                ));
            }
        }
        for alg in t.algs() {
            match alg.as_str() {
                a if ALGS.contains(&a) => {}
                "none" => err(format!(
                    "{at}.algs: none — an unsigned token proves nothing"
                )),
                a if a.starts_with("HS") => err(format!(
                    "{at}.algs: {a} — an HMAC algorithm would let the issuer's public key verify as a shared secret"
                )),
                a => err(format!("{at}.algs: {a:?} (want {})", ALGS.join(", "))),
            }
        }
        if let Some(TypRule::Any(list)) = &t.typ
            && list.iter().any(|v| v.trim().is_empty())
        {
            err(format!("{at}.typ: an empty value"));
        }
        for (field, v) in [
            ("subject_claim", &t.subject_claim),
            ("tenant_claim", &t.tenant_claim),
        ] {
            if v.as_deref().is_some_and(|c| !claim_ok(c)) {
                err(format!(
                    "{at}.{field} {v:?}: a claim name, or an RFC 6901 JSON Pointer (a leading /, ~ only as ~0 or ~1)"
                ));
            }
        }
        if let Some(j) = &t.jwks_uri
            && !assertion
            && (!super::delegation::https_or_loopback(j)
                || crate::runtime::surface::auth::origin_of(j)
                    != crate::runtime::surface::auth::origin_of(&t.issuer))
        {
            err(format!(
                "{at}.jwks_uri {j:?}: an https:// URL on the issuer's own origin"
            ));
        }
        if let Some(m) = t.max_token_age
            && (m.0.is_zero() || m.0 > MAX_TOKEN_AGE_CAP)
        {
            err(format!("{at}.max_token_age: between 1s and 24h"));
        }
        if t.max_chain_depth.is_some_and(|n| n > MAX_CHAIN_DEPTH_CAP) {
            err(format!(
                "{at}.max_chain_depth: at most {MAX_CHAIN_DEPTH_CAP}"
            ));
        }
        for (scope, skills) in &t.scopes_to_skills {
            if scope.trim().is_empty() || scope.contains(char::is_whitespace) {
                err(format!("{at}.scopes_to_skills: {scope:?} is not one scope"));
            }
            for k in skills {
                if !skill_ok(k) {
                    err(format!(
                        "{at}.scopes_to_skills.{scope}: {k:?} — conversation, workflow:<name glob> or command:<op>"
                    ));
                }
            }
        }
        for e in forward_refusals(&at, t) {
            err(e);
        }
    }
    // Rules naming a token's issuer.
    for (i, p) in a.principals.iter().enumerate() {
        let Some(iss) = &p.matcher.token_iss else {
            continue;
        };
        let at = format!("a2a.principals[{i}]");
        if !a.inbound_tokens.iter().any(|t| &t.issuer == iss) {
            err(format!(
                "{at}.match.token_iss {iss:?} is no a2a.inbound_tokens issuer"
            ));
        }
        let m = &p.matcher;
        if m.san.is_some() || m.spki.is_some() || m.bearer_ref.is_some() || m.uid.is_some() || m.any
        {
            err(format!(
                "{at}.match.token_iss names an inbound token, and san, spki, bearer_ref, uid and any are other evidence — say token_iss, with sub to match the issuer's subject"
            ));
        }
        if p.id.is_some() {
            err(format!(
                "{at}.id: a token's principal is the issuer's subject, user:oidc:<iss>#<subject> (an assertion's user:assertion:<iss>#<tenant>/<subject>) — an id would merge every person the rule matches into one"
            ));
        }
        if p.idp_subject.is_some() {
            err(format!(
                "{at}.idp_subject: a token's principal is already the issuer's subject; its grant is found through identity.providers.<idp>.equivalent_issuers"
            ));
        }
        if !matches!(p.role, Role::User | Role::Agent) {
            err(format!(
                "{at}.role: a token names a user, or with require_user_token false an agent"
            ));
        }
    }
    // Issuer equivalence: an inbound issuer whose subject is a provider's.
    let mut claimed: BTreeMap<&str, &str> = BTreeMap::new();
    for (name, p) in &s.identity.providers {
        for e in &p.equivalent_issuers {
            let at = format!("identity.providers.{name}.equivalent_issuers");
            match a.inbound_tokens.iter().find(|t| &t.issuer == e) {
                None => err(format!("{at}: {e:?} is no a2a.inbound_tokens issuer")),
                Some(t) if t.is_assertion() => err(format!(
                    "{at}: {e:?} signs invocation assertions (profile: assertion), whose subjects are the platform's own, never an identity provider's"
                )),
                Some(_) => {}
            }
            if e == &p.issuer {
                err(format!(
                    "{at}: {e:?} is the provider's own issuer, its subjects its own already"
                ));
            }
            if let Some(other) = claimed.insert(e.as_str(), name.as_str())
                && other != name
            {
                err(format!(
                    "{at}: {e:?} is also identity.providers.{other}'s — an inbound subject is one provider's at most"
                ));
            }
        }
    }
    // Webhooks a person's token signs.
    for (at, j) in &jwts {
        for e in webhook_jwt_refusals(a, at, &j.issuer, &j.audience, j.max_lifetime()) {
            err(e);
        }
    }
}

/// What refuses issuer `t`'s `forward` and `claims`, at `at` (RFC 0058 §5).
fn forward_refusals(at: &str, t: &InboundIssuer) -> Vec<String> {
    let mut out = Vec::new();
    if t.forward.is_empty() && t.claims.is_empty() {
        return out;
    }
    // `auth.from` and the operator read an issuer by its name: a default
    // one (`enterprise-<n>`) moves when an issuer is added before it.
    if t.name.is_none() {
        out.push(format!(
            "{at}: forward and claims need the issuer's name, which auth.from names it by"
        ));
    }
    if t.forward.len() > FORWARD_CAP {
        out.push(format!("{at}.forward: at most {FORWARD_CAP} credentials"));
    }
    if t.claims.len() > CLAIMS_CAP {
        out.push(format!("{at}.claims: at most {CLAIMS_CAP} claims"));
    }
    let mut headers: BTreeMap<String, &str> = BTreeMap::new();
    for (name, f) in &t.forward {
        let at = format!("{at}.forward.{name}");
        if !ident_ok(name) {
            out.push(format!(
                "{at}: a credential's name is 1..=64 of A-Z a-z 0-9 _, a letter first"
            ));
        }
        let lower = f.header.to_ascii_lowercase();
        if !header_name_ok(&f.header) {
            out.push(format!("{at}.header {:?}: a request header name", f.header));
        } else if FORWARD_HEADERS_REFUSED.contains(&lower.as_str()) {
            out.push(format!(
                "{at}.header {:?}: the caller's own credential, or a hop-by-hop or framing header — never a forwarded one",
                f.header
            ));
        }
        if let Some(other) = headers.insert(lower, name) {
            out.push(format!(
                "{at}.header {:?} is also forward.{other}'s",
                f.header
            ));
        }
        if f.ttl.0.is_zero() || f.ttl.0 > FORWARD_TTL_CAP {
            out.push(format!("{at}.ttl: between 1s and 24h"));
        }
        if f.to.is_empty() || f.to.len() > FORWARD_TO_CAP {
            out.push(format!(
                "{at}.to: 1..={FORWARD_TO_CAP} URL patterns the credential may be sent to"
            ));
        }
        for p in &f.to {
            if let Some(why) = to_pattern_refusal(p) {
                out.push(format!("{at}.to {p:?}: {why}"));
            }
        }
    }
    for (name, claim) in &t.claims {
        if !ident_ok(name) || CLAIMS_RESERVED.contains(&name.as_str()) {
            out.push(format!(
                "{at}.claims.{name}: a name is 1..=64 of A-Z a-z 0-9 _, a letter first, and none of {CLAIMS_RESERVED:?}"
            ));
        }
        if !claim_ok(claim) {
            out.push(format!(
                "{at}.claims.{name} {claim:?}: a claim name, or an RFC 6901 JSON Pointer (a leading /, ~ only as ~0 or ~1)"
            ));
        }
    }
    out
}

/// What refuses a webhook route a person's token signs — issuer `issuer`,
/// audience `audience`, tokens living at most `max_lifetime` — at `at`: an
/// issuer `a2a.inbound_tokens` does not name, an audience a listener token
/// is issued for, a lifetime outside 1s..15m. Asked of the configuration at
/// load and of every route as it is built, whatever defined it.
pub fn webhook_jwt_refusals(
    a: &super::A2a,
    at: &str,
    issuer: &str,
    audience: &str,
    max_lifetime: std::time::Duration,
) -> Vec<String> {
    let mut out = Vec::new();
    let resource = a.resource.as_deref();
    if !a.inbound_tokens.iter().any(|t| t.issuer == issuer) {
        out.push(format!(
            "{at}.issuer {issuer:?} is no a2a.inbound_tokens issuer"
        ));
    }
    let listener_aud = a
        .inbound_tokens
        .iter()
        .flat_map(|t| t.audiences(resource))
        .any(|x| x == audience);
    if audience.trim().is_empty() || listener_aud || Some(audience) == resource {
        out.push(format!(
            "{at}.audience {audience:?}: the webhook's own resource identifier, never one an A2A token is issued for — a token for the listener would otherwise start runs here too"
        ));
    }
    if max_lifetime.is_zero() || max_lifetime > WEBHOOK_LIFETIME_CAP {
        out.push(format!("{at}.max_lifetime: between 1s and 15m"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `typ` is `none` or a list, and the profile decides the rest.
    #[test]
    fn the_profile_decides_typ_subject_client_and_scope_claims() {
        let t: InboundIssuer = serde_json::from_value(serde_json::json!({
            "issuer": "https://acme.okta.com/oauth2/ausA2A", "profile": "okta", "clients": ["c"]
        }))
        .unwrap();
        assert_eq!(t.typ_rule(), TypRule::None);
        assert_eq!(t.subject_claim(), "uid");
        assert_eq!(t.client_claim(), "cid");
        assert_eq!(t.scope_claim(), ("scp", true));
        assert_eq!(
            t.jwks_pin().as_deref(),
            Some("https://acme.okta.com/oauth2/ausA2A/v1/keys")
        );
        // Okta's org server keeps its keys elsewhere: its metadata says.
        let org: InboundIssuer = serde_json::from_value(serde_json::json!({
            "issuer": "https://acme.okta.com", "profile": "okta", "clients": ["c"]
        }))
        .unwrap();
        assert_eq!(org.jwks_pin(), None);
        let g: InboundIssuer = serde_json::from_value(serde_json::json!({
            "issuer": "https://as.example", "typ": ["JWT"], "clients": ["c"]
        }))
        .unwrap();
        assert_eq!(g.typ_rule(), TypRule::Any(vec!["JWT".into()]));
        assert_eq!((g.subject_claim(), g.client_claim()), ("sub", "client_id"));
        assert_eq!(g.jwks_pin(), None);
        assert_eq!(g.audiences(Some("https://a/a2a")), vec!["https://a/a2a"]);
        assert!(
            serde_json::from_value::<InboundIssuer>(serde_json::json!({
                "issuer": "https://as.example", "typ": "JWT"
            }))
            .is_err()
        );
        assert_eq!(scheme_name(0, &g), "enterprise");
        assert_eq!(scheme_name(2, &g), "enterprise-3");
        assert!(
            skill_ok("workflow:tri*") && skill_ok("command:status") && skill_ok("conversation")
        );
        assert!(!skill_ok("triage") && !skill_ok("workflow:"));
    }

    /// The load's errors for `a2a` and the rest of `extra`.
    #[cfg(all(feature = "a2a", feature = "oauth"))]
    fn errors(a2a: serde_json::Value) -> Vec<String> {
        let doc = serde_json::json!({
            "agent": {"name": "t", "instruction": "Help."},
            "intelligence": {"endpoints": "mock:final", "model": "mock"},
            "a2a": a2a,
        });
        let settings = Settings::from_document(doc.clone(), super::super::MERGED_DOCUMENT).unwrap();
        let loaded = super::super::Loaded {
            settings,
            trace: Default::default(),
            doc: doc.clone(),
            file_doc: doc,
            files: Vec::new(),
            warnings: Vec::new(),
        };
        super::super::validate(&loaded).errors
    }

    #[cfg(all(feature = "a2a", feature = "oauth"))]
    fn platform() -> serde_json::Value {
        serde_json::json!({"issuer": "forge/invocation-token", "profile": "assertion",
            "jwks_uri": "https://keys.example.net/.well-known/jwks.json",
            "audiences": ["ari:cloud:ecosystem::app/8db3"],
            "tenant_claim": "/app/installationId", "subject_claim": "/principal",
            "require_user_token": false})
    }

    #[cfg(all(feature = "a2a", feature = "oauth"))]
    fn listener(tokens: serde_json::Value) -> serde_json::Value {
        serde_json::json!({"listen": "https://0.0.0.0:8443", "url": "https://agent.example:8443",
            "tls": {"cert": "c.pem", "key": "k.pem"}, "inbound_tokens": tokens})
    }

    /// RFC 0058 §3 and §4.3: an assertion issuer loads with no a2a.resource
    /// and no other client authentication on a public listener; each rule
    /// refuses, naming the key. Without `a2a` and `oauth` the keys are
    /// refused by name, which other tests hold.
    #[cfg(all(feature = "a2a", feature = "oauth"))]
    #[test]
    fn an_assertion_issuer_loads_and_each_rule_refuses() {
        let ours = |e: &Vec<String>| {
            e.iter()
                .filter(|m| {
                    m.contains("inbound_tokens")
                        || m.contains("client auth")
                        || m.contains("a2a.resource")
                        || m.contains("blocking_wait")
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        let ok = errors(listener(serde_json::json!([platform()])));
        assert_eq!(ours(&ok), Vec::<String>::new(), "{ok:?}");
        let refuses = |edit: &dyn Fn(&mut serde_json::Value), says: &str| {
            let mut a = listener(serde_json::json!([platform()]));
            edit(&mut a);
            let e = errors(a);
            assert!(e.iter().any(|m| m.contains(says)), "want {says:?} in {e:?}");
        };
        let set = |k: &'static str, v: serde_json::Value| {
            move |a: &mut serde_json::Value| a["inbound_tokens"][0][k] = v.clone()
        };
        let drop = |k: &'static str| {
            move |a: &mut serde_json::Value| {
                a["inbound_tokens"][0].as_object_mut().unwrap().remove(k);
            }
        };
        refuses(
            &drop("jwks_uri"),
            "jwks_uri: required under profile: assertion",
        );
        refuses(
            &set("jwks_uri", "http://keys.example.net/j".into()),
            "jwks_uri \"http://keys.example.net/j\"",
        );
        refuses(
            &drop("audiences"),
            "audiences: required under profile: assertion",
        );
        refuses(
            &set("audiences", serde_json::json!(["has space"])),
            "no StringOrURI",
        );
        refuses(
            &drop("tenant_claim"),
            "tenant_claim: required under profile: assertion",
        );
        refuses(
            &set("clients", serde_json::json!(["c"])),
            "an assertion names no client",
        );
        refuses(
            &set(
                "scopes_to_skills",
                serde_json::json!({"s": ["conversation"]}),
            ),
            "an assertion carries no scope",
        );
        refuses(&set("flow", "device_code".into()), "declares no flow");
        refuses(&set("issuer", "has space".into()), "StringOrURI");
        refuses(&set("issuer", "1bad:scheme".into()), "StringOrURI");
        refuses(&set("subject_claim", "/a~2b".into()), "JSON Pointer");
        refuses(&set("algs", serde_json::json!(["HS256"])), "HMAC");
        refuses(&set("max_token_age", "25h".into()), "max_token_age");
        // An off-origin pinned key set is fine for an assertion issuer.
        let mut off = listener(serde_json::json!([platform()]));
        off["inbound_tokens"][0]["jwks_uri"] = "https://cdn.example.org/jwks.json".into();
        assert_eq!(ours(&errors(off)), Vec::<String>::new());
        // a2a.resource is an access token's; with only assertion issuers it
        // names nothing.
        let mut res = listener(serde_json::json!([platform()]));
        res["resource"] = "https://agent.example:8443".into();
        assert!(errors(res).iter().any(|m| m.contains("drop a2a.resource")));
        // Beside an access-token issuer, a2a.resource is required again.
        let both = listener(serde_json::json!([platform(),
            {"issuer": "https://idp.example", "clients": ["fe"]}]));
        assert!(
            errors(both)
                .iter()
                .any(|m| m.contains("needs a2a.resource"))
        );
        // §4.3: with no issuer, a public listener still needs client auth.
        let mut bare = listener(serde_json::json!([]));
        bare.as_object_mut().unwrap().remove("inbound_tokens");
        assert!(errors(bare).iter().any(|m| m.contains("needs client auth")));
        // A principal rule names the issuer, with a blocking_wait of its own.
        let mut rule = listener(serde_json::json!([platform()]));
        rule["principals"] = serde_json::json!([{"match": {"token_iss": "forge/invocation-token"},
            "role": "agent", "blocking_wait": "45s"}]);
        assert_eq!(ours(&errors(rule.clone())), Vec::<String>::new());
        rule["principals"][0]["blocking_wait"] = 0.into();
        assert!(
            errors(rule)
                .iter()
                .any(|m| m.contains("blocking_wait: more than 0"))
        );
    }

    /// RFC 0058 §5: `to` holds a URL by its scheme and host exactly and its
    /// path — `*` in the path alone, the http.endpoints rule without one —
    /// and a dot-segment, userinfo or another host matches nothing.
    #[test]
    fn a_forwarded_credential_goes_only_where_to_matches() {
        let to = |p: &[&str]| p.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let jira = to(&["https://api.atlassian.com/ex/jira/*"]);
        assert!(forward_allows(
            &jira,
            "https://api.atlassian.com/ex/jira/abc/rest/api/3/issue/P-1/comment"
        ));
        assert!(forward_allows(
            &jira,
            "https://API.atlassian.com/ex/jira/x?y=1"
        ));
        assert!(!forward_allows(
            &jira,
            "https://api.atlassian.com/ex/confluence/x"
        ));
        assert!(!forward_allows(&jira, "https://api.atlassian.com/ex/jira"));
        assert!(!forward_allows(&jira, "http://api.atlassian.com/ex/jira/x"));
        assert!(!forward_allows(
            &jira,
            "https://api.atlassian.com:444/ex/jira/x"
        ));
        assert!(!forward_allows(&jira, "https://evil.example/ex/jira/x"));
        assert!(!forward_allows(
            &jira,
            "https://u@api.atlassian.com/ex/jira/x"
        ));
        // A dot-segment, plain or encoded, matches nothing.
        assert!(!forward_allows(
            &jira,
            "https://api.atlassian.com/ex/jira/../../admin"
        ));
        assert!(!forward_allows(
            &jira,
            "https://api.atlassian.com/ex/jira/%2e%2e/x"
        ));
        // Without `*`: the path, and any path under it — never a sibling.
        let api = to(&["https://api.example/v1"]);
        assert!(forward_allows(&api, "https://api.example/v1"));
        assert!(forward_allows(&api, "https://api.example/v1/issues"));
        assert!(!forward_allows(&api, "https://api.example/v10"));
        // A star in the middle.
        let mid = to(&["https://api.example/t/*/comments"]);
        assert!(forward_allows(&mid, "https://api.example/t/42/comments"));
        assert!(!forward_allows(&mid, "https://api.example/t/42/likes"));
        // An http.endpoints entry reaches a pattern below its path; an MCP
        // server's endpoint must match one.
        assert!(forward_reaches(&mid, "https://api.example/t"));
        assert!(forward_reaches(&mid, "https://api.example/t/"));
        assert!(forward_reaches(&jira, "https://api.atlassian.com/ex/jira"));
        assert!(!forward_reaches(&mid, "https://api.example/u"));
        assert!(!forward_reaches(&mid, "https://api.example/tt"));
        assert!(!forward_reaches(&mid, "https://other.example/t"));
        assert!(!forward_allows(&mid, "https://api.example/t"));
        // A host wildcard is no pattern, and matches nothing.
        let host = to(&["https://*.atlassian.com/ex/*"]);
        assert!(!forward_allows(&host, "https://api.atlassian.com/ex/jira"));
        assert_eq!(
            to_pattern_refusal("https://*.atlassian.com/ex/*"),
            Some("`*` is allowed only in the path, never in the host")
        );
        assert!(to_pattern_refusal("http://api.example/x").is_some());
        assert!(to_pattern_refusal("http://127.0.0.1:9/x/*").is_none());
        assert!(to_pattern_refusal("https://api.example/a/../b").is_some());
        assert!(to_pattern_refusal("https://api.example/a?x=*").is_some());
    }

    /// RFC 0058 §5: what `forward` and `claims` refuse, and what an `auth:
    /// {kind: forwarded}` block refuses where it may appear and everywhere
    /// it may not.
    #[cfg(all(feature = "a2a", feature = "oauth"))]
    #[test]
    fn forward_claims_and_forwarded_auth_refuse_by_name() {
        let named = || {
            let mut p = platform();
            p["name"] = "platform".into();
            p["forward"] = serde_json::json!({"user": {"header": "x-forge-oauth-user", "ttl": "4h",
                "to": ["https://api.atlassian.com/ex/jira/*"]}});
            p["claims"] = serde_json::json!({"api_base": "/app/apiBaseUrl"});
            p
        };
        let ours = |e: &Vec<String>| {
            e.iter()
                .filter(|m| m.contains("inbound_tokens") || m.contains("forward"))
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(
            ours(&errors(listener(serde_json::json!([named()])))),
            Vec::<String>::new()
        );
        let refuses = |edit: &dyn Fn(&mut serde_json::Value), says: &str| {
            let mut t = named();
            edit(&mut t);
            let e = errors(listener(serde_json::json!([t])));
            assert!(e.iter().any(|m| m.contains(says)), "want {says:?} in {e:?}");
        };
        refuses(
            &|t| {
                t.as_object_mut().unwrap().remove("name");
            },
            "forward and claims need the issuer's name",
        );
        for h in ["Authorization", "connection", "Transfer-Encoding", "host"] {
            refuses(
                &|t| t["forward"]["user"]["header"] = h.into(),
                "never a forwarded one",
            );
        }
        refuses(
            &|t| {
                t["forward"]["system"] = serde_json::json!({"header": "X-Forge-OAuth-User",
                    "ttl": "1h", "to": ["https://api.atlassian.com/ex/jira/*"]})
            },
            "is also forward.",
        );
        refuses(
            &|t| t["forward"]["user"]["ttl"] = "25h".into(),
            "ttl: between 1s and 24h",
        );
        // A missing `ttl` or `to` is the parse's to refuse.
        let mut no_ttl = named();
        no_ttl["forward"]["user"]
            .as_object_mut()
            .unwrap()
            .remove("ttl");
        assert!(serde_json::from_value::<InboundIssuer>(no_ttl).is_err());
        refuses(
            &|t| t["forward"]["user"]["to"] = serde_json::json!([]),
            "1..=16 URL patterns",
        );
        refuses(
            &|t| {
                t["forward"]["user"]["to"] = serde_json::json!(
                    (0..17)
                        .map(|i| format!("https://a.example/{i}"))
                        .collect::<Vec<_>>()
                )
            },
            "1..=16 URL patterns",
        );
        refuses(
            &|t| t["forward"]["user"]["to"] = serde_json::json!(["https://*.atlassian.com/x/*"]),
            "never in the host",
        );
        refuses(
            &|t| t["forward"]["user"]["to"] = serde_json::json!(["http://api.atlassian.com/x"]),
            "plain http only to a loopback host",
        );
        refuses(
            &|t| {
                for i in 0..9 {
                    t["forward"][format!("c{i}")] = serde_json::json!({"header": format!("x-c{i}"),
                        "ttl": "1h", "to": ["https://a.example/*"]});
                }
            },
            "at most 8 credentials",
        );
        refuses(
            &|t| {
                for i in 0..17 {
                    t["claims"][format!("c{i}")] = "sub".into();
                }
            },
            "at most 16 claims",
        );
        refuses(
            &|t| t["claims"]["principal"] = "sub".into(),
            "claims.principal",
        );
        refuses(&|t| t["claims"]["api_base"] = "/a~2".into(), "JSON Pointer");
        // The block that spends it: where it may appear, held to `to`.
        let with = |http: serde_json::Value, mcp: serde_json::Value| {
            let doc = serde_json::json!({
                "agent": {"name": "t", "instruction": "Help."},
                "intelligence": {"endpoints": "mock:final", "model": "mock"},
                "a2a": listener(serde_json::json!([named()])),
                "http": {"endpoints": http},
                "mcp": {"servers": mcp},
            });
            let settings =
                Settings::from_document(doc.clone(), super::super::MERGED_DOCUMENT).unwrap();
            let loaded = super::super::Loaded {
                settings,
                trace: Default::default(),
                doc: doc.clone(),
                file_doc: doc,
                files: Vec::new(),
                warnings: Vec::new(),
            };
            super::super::validate(&loaded).errors
        };
        let fwd =
            serde_json::json!({"kind": "forwarded", "from": "platform", "credential": "user"});
        let ok = with(
            serde_json::json!({"jira": {"endpoint": "https://api.atlassian.com/ex/jira/", "auth": fwd}}),
            serde_json::json!([]),
        );
        assert!(
            !ok.iter()
                .any(|m| m.contains("forwarded") || m.contains("auth")),
            "{ok:?}"
        );
        let outside = with(
            serde_json::json!({"x": {"endpoint": "https://api.atlassian.com/ex/confluence", "auth": fwd}}),
            serde_json::json!([]),
        );
        assert!(
            outside.iter().any(|m| m.contains("is outside")),
            "{outside:?}"
        );
        let mut bad = fwd.clone();
        bad["from"] = "nobody".into();
        let e = with(
            serde_json::json!({"x": {"endpoint": "https://api.atlassian.com/ex/jira/", "auth": bad}}),
            serde_json::json!([]),
        );
        assert!(
            e.iter()
                .any(|m| m.contains("names no a2a.inbound_tokens issuer")),
            "{e:?}"
        );
        let mut bad = fwd.clone();
        bad["credential"] = "system".into();
        bad["token"] = "{{secret:T}}".into();
        let e = with(
            serde_json::json!({"x": {"endpoint": "https://api.atlassian.com/ex/jira/", "auth": bad}}),
            serde_json::json!([]),
        );
        assert!(
            e.iter().any(|m| m.contains("no forward credential")),
            "{e:?}"
        );
        assert!(
            e.iter().any(|m| m.contains("auth.token: not a field")),
            "{e:?}"
        );
        // An MCP server forwards with a tools file and a tag, under xaa.
        let mut mcp_auth = fwd.clone();
        mcp_auth["tools_file"] = "./jira-tools.json".into();
        let server = |auth: serde_json::Value, tags: serde_json::Value| {
            serde_json::json!([{"name": "jira", "endpoint": "https://api.atlassian.com/ex/jira/mcp",
                "auth": auth, "tags": tags}])
        };
        let e = with(
            serde_json::json!({}),
            server(mcp_auth.clone(), serde_json::json!({"*": ["sensitive"]})),
        );
        let mcp_errs: Vec<_> = e
            .iter()
            .filter(|m| m.contains("mcp.servers.jira"))
            .collect();
        if cfg!(feature = "xaa") {
            assert!(mcp_errs.is_empty(), "{mcp_errs:?}");
        } else {
            assert!(
                mcp_errs.iter().any(|m| m.contains("`xaa` feature")),
                "{mcp_errs:?}"
            );
        }
        let e = with(
            serde_json::json!({}),
            server(fwd.clone(), serde_json::json!({})),
        );
        assert!(
            e.iter().any(|m| m.contains("tools_file: required")),
            "{e:?}"
        );
        assert!(
            e.iter().any(|m| m.contains("needs a trifecta tag")),
            "{e:?}"
        );
        // Nowhere else: not a model endpoint, not a peer.
        let doc = serde_json::json!({
            "agent": {"name": "t", "instruction": "Help."},
            "intelligence": {"endpoints": "mock:final", "model": "mock", "auth": fwd},
            "a2a": {"peers": [{"name": "p", "endpoint": "https://p.example", "auth": fwd}]},
        });
        let settings = Settings::from_document(doc.clone(), super::super::MERGED_DOCUMENT).unwrap();
        let loaded = super::super::Loaded {
            settings,
            trace: Default::default(),
            doc: doc.clone(),
            file_doc: doc,
            files: Vec::new(),
            warnings: Vec::new(),
        };
        let e = super::super::validate(&loaded).errors;
        assert!(
            e.iter()
                .filter(|m| m
                    .contains("is for http.endpoints.<name>.auth and mcp.servers[].auth alone"))
                .count()
                >= 2,
            "{e:?}"
        );
    }

    /// Claims by name or by RFC 6901 pointer; a StringOrURI.
    #[test]
    fn claim_pointers_and_string_or_uris() {
        assert!(claim_ok("sub") && claim_ok("/app/installationId") && claim_ok("/a~0b~1c"));
        assert!(!claim_ok("") && !claim_ok("/a~") && !claim_ok("/a~2"));
        assert!(string_or_uri("forge/invocation-token"));
        assert!(string_or_uri("ari:cloud:ecosystem::app/8db3"));
        assert!(string_or_uri("https://as.example"));
        assert!(!string_or_uri("") && !string_or_uri("a b") && !string_or_uri("9x:y"));
        let t: InboundIssuer = serde_json::from_value(serde_json::json!({
            "issuer": "forge/invocation-token", "profile": "assertion", "audiences": ["a"]
        }))
        .unwrap();
        assert!(t.is_assertion());
        assert_eq!(t.subject_claim(), "/sub");
        assert_eq!(t.audiences(Some("https://a/a2a")), vec!["a"]);
        assert!(t.typ_ok(None) && t.typ_ok(Some("jwt")) && !t.typ_ok(Some("at+jwt")));
    }
}
