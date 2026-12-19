// SPDX-License-Identifier: AGPL-3.0-only
//! Configuration: precedence, then validate-at-startup.
//!
//! Precedence, top wins: `built-in default < config FILE < env var < CLI flag`.
//! Everything is env-settable (12-factor). The optional
//! declarative file ([`file`] — YAML or JSON, `--config`/`AGENTD_CONFIG`)
//! carries the whole declarative agent — its instruction, its workflows, its
//! MCP servers (`mcp.servers`), A2A peers (`a2a.peers`), store, context,
//! lifecycle, limits and security policy — and **never** a literal secret:
//! those arrive as `{{secret:…}}` / `{{secret-file:…}}` references, or stay
//! env/flag only. The whole config is validated **before any side
//! effect** — a bad config exits `2` in milliseconds, not after an LLM
//! round-trip.
//!
//! Module layout: [`file`] (the config document: format detection, parsing and
//! the merge across files), [`settings`] (the typed [`settings::Settings`], its
//! JSON Schema, and the loader that merges file < env < flag), [`yaml`] (the
//! hand-rolled YAML-subset reader), [`paths`] (schema-derived path bindings:
//! `AGENTD_<PATH>` env names and `--<path>` flags for every config-file path),
//! [`watch`] (the inotify reload trigger).

pub mod agents_md; // a workspace's AGENTS.md files, read as prompt text (RFC 0053)
#[cfg(feature = "sign")]
pub mod attest; // instruction/1 author and delivery signatures (the SDK's checks, agentd's pins)
#[cfg(feature = "decrypt")]
pub mod decrypt; // on-the-fly instruction decryption: age v1 + JWE compact (RFC 0041)
pub mod effective; // --effective-config: the assembled document + where each setting came from
pub mod envelope;
pub mod fileset; // dir:+glob:+order: — one implementation, shared by workflows and instructions

/// GET a document over HTTP(S) — the `url:` document source. Redirects are
/// followed; a non-2xx is a refusal naming the status, because an error page
/// silently installed as an agent's instruction is the worst outcome here.
///
/// Every hop is held to the rule the first URL is: plaintext `http://` to a
/// loopback host only, and never after `https://` — a source cannot be
/// bounced to plaintext, or to a local service, by its own server. The caller
/// holds the first URL to the egress policy; `egress` holds each redirect
/// target to it.
pub fn http_get(url: &str, egress: &dyn Fn(&str) -> Result<(), String>) -> Result<String, String> {
    use crate::net::http::{self, Url};
    const MAX_REDIRECTS: usize = 3;
    const MAX_BYTES: usize = 8 * 1024 * 1024;
    let mut current = url.to_string();
    let mut was_tls = false;
    for hop in 0..=MAX_REDIRECTS {
        let u = Url::parse(&current).map_err(|e| format!("url {current}: {e}"))?;
        if !u.is_tls() {
            if was_tls {
                return Err(format!(
                    "{current}: a redirect from https:// to plaintext http:// is refused"
                ));
            }
            if !http::is_loopback_host(&u.host) {
                return Err(format!(
                    "{current}: plaintext http:// is allowed for a loopback host only; use https://"
                ));
            }
        }
        if hop > 0 {
            egress(&current).map_err(|e| format!("redirect to {current}: {e}"))?;
        }
        was_tls = u.is_tls();
        let tcp = http::connect_tcp(&u.host, u.port, std::time::Duration::from_secs(30))
            .map_err(|e| format!("connect {}: {e}", u.host))?;
        let mut stream: Box<dyn http::Stream> = if u.is_tls() {
            #[cfg(feature = "tls")]
            {
                Box::new(
                    crate::net::tls::connect(tcp, &u.host, None)
                        .map_err(|e| format!("tls {}: {e}", u.host))?,
                )
            }
            #[cfg(not(feature = "tls"))]
            {
                return Err("https requires building with --features tls".into());
            }
        } else {
            Box::new(tcp)
        };
        let resp = http::send(
            stream.as_mut(),
            &u.host_header(),
            "GET",
            &u.path,
            &[("Accept", "text/markdown, text/plain, */*")],
            &[],
        )
        .map_err(|e| format!("GET {current}: {e}"))?;
        if (301..=308).contains(&resp.status) {
            match resp.header("location") {
                Some(loc) => {
                    current = loc.to_string();
                    continue;
                }
                None => return Err(format!("{current}: redirect with no Location")),
            }
        }
        if !resp.is_success() {
            return Err(format!("{current}: HTTP {}", resp.status));
        }
        if resp.body.len() > MAX_BYTES {
            return Err(format!("{current}: document exceeds {MAX_BYTES} bytes"));
        }
        return match String::from_utf8(resp.body) {
            Ok(t) => Ok(t),
            Err(e) if envelope::looks_encrypted(e.as_bytes()) => Ok(envelope::armor(e.as_bytes())),
            Err(_) => Err(format!(
                "{current}: not UTF-8 and not a recognized encrypted envelope"
            )),
        };
    }
    Err(format!("{url}: too many redirects"))
} // encrypted-envelope detection (RFC 0041) — always compiled, no crypto
pub mod envfile;
pub mod file;
pub mod humans; // a document's people, as its `human` gates address them
pub mod idoc;
pub mod paths;
pub mod prompt;
pub mod settings;
pub mod taint; // RFC 0045 §5.11.3: streams carry the taint of what feeds them, checked at load
pub mod templates;
#[cfg(all(unix, feature = "config-watch"))]
pub mod watch;
pub mod yaml;

use crate::sec::scope::TrifectaTag;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Model hot-swap policy (`--model-swap` / `AGENTD_MODEL_SWAP`): what an
/// in-flight run does when a reload changes the `model` under it. An endpoint
/// repoint that leaves the model unchanged is ALWAYS finish-on-old and
/// invisible, whatever this policy says — nothing about the turn changed.
/// Default `FinishOnOld`. Serialized into the `ControlMsg::SwapIntel` frame so
/// the child applies the same policy the supervisor was configured with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SwapPolicy {
    /// The turn in flight when the reload lands completes on the OLD model; the
    /// NEXT turn uses the new model over the full existing transcript. The
    /// natural turn-boundary behaviour — cheapest, and no work is thrown away.
    #[default]
    FinishOnOld,
    /// The turn in flight finishes (we never tear a `complete_once`) but its
    /// result is DISCARDED and the turn is RE-RUN on the new model from the same
    /// pre-turn transcript state. Costs one turn, and the step budget bounds
    /// how often it can happen. Opt-in.
    RestartTurn,
}

impl SwapPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            SwapPolicy::FinishOnOld => "finish-on-old",
            SwapPolicy::RestartTurn => "restart-turn",
        }
    }
    pub fn parse(s: &str) -> Option<SwapPolicy> {
        match s {
            "finish-on-old" => Some(SwapPolicy::FinishOnOld),
            "restart-turn" => Some(SwapPolicy::RestartTurn),
            _ => None,
        }
    }
}

/// Where a listener binds — the parsed form of a `listen` target. `a2a.listen`
/// (spelled `--listen`) is the main one;
/// `webhooks.listen` parses through the same type. Two transports:
/// [`Http`](ServeTarget::Http), `https://HOST:PORT` (TLS, the control plane) or
/// `http://LOOPBACK:PORT` (plaintext, loopback-only dev/tests), and
/// [`Unix`](ServeTarget::Unix), `unix:///PATH` for co-located peers — which the
/// A2A listener accepts and the webhook surface, being external, refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServeTarget {
    /// Bind an HTTP(S) listener at `bind` (a `host:port` authority). `tls` is the
    /// production control plane (`https://`); plaintext (`http://`) is admitted
    /// only for a loopback host (dev/tests).
    Http { bind: String, tls: bool },
    /// Bind a **unix domain socket** at `path` (`unix:///run/agentd/a2a.sock`) —
    /// the co-located-peers transport: same HTTP/1.1 + JSON-RPC over the socket,
    /// no TLS (the kernel authenticates the peer by uid), no TCP overhead.
    Unix { path: String },
}

/// The socket path a listen or peer spec names, when it names a unix socket
/// (`unix:///run/a.sock` or `unix:/run/a.sock`). The one statement of the
/// unix spellings: whatever asks "is this a socket?" asks it here, so a
/// spelling added later cannot open, on a socket, what only a TCP listener
/// serves.
pub fn unix_socket_path(spec: &str) -> Option<&str> {
    spec.strip_prefix("unix://")
        .or_else(|| spec.strip_prefix("unix:"))
}

impl ServeTarget {
    /// Parse an `a2a.listen` value: `https://host:port` (or loopback
    /// `http://host:port` for dev). Returns a [`ConfigError::Usage`] (exit 2,
    /// before any side effect) on a bad scheme / missing port / a path.
    pub fn parse(spec: &str) -> Result<ServeTarget, ConfigError> {
        // The transport: `https://HOST:PORT` (TLS control plane) or
        // `http://LOOPBACK:PORT` (plaintext, loopback-only dev/tests). The bind is
        // the `host:port` authority (path/query rejected — this is a listener, not
        // a URL to fetch).
        if let Some(tls) = spec
            .strip_prefix("https://")
            .map(|_| true)
            .or_else(|| spec.strip_prefix("http://").map(|_| false))
        {
            let authority = spec.split("://").nth(1).unwrap_or("");
            if authority.is_empty() || authority.contains('/') {
                return Err(usage(format!(
                    "a2a.listen: want http(s)://HOST:PORT with no path (got: {spec})"
                )));
            }
            let host = serve_host_of(authority);
            let port_ok = serve_port_of(authority).is_some();
            if host.is_empty() || !port_ok {
                return Err(usage(format!(
                    "a2a.listen: HTTP(S) target needs an explicit host:port (got: {spec})"
                )));
            }
            if !tls && !crate::net::http::is_loopback_host(host) {
                return Err(usage(format!(
                    "a2a.listen: plaintext http:// is allowed for loopback only; use https:// (got: {spec})"
                )));
            }
            return Ok(ServeTarget::Http {
                bind: authority.to_string(),
                tls,
            });
        }
        if let Some(path) = unix_socket_path(spec) {
            if path.is_empty() {
                return Err(usage(format!("unix listener needs a socket path: {spec}")));
            }
            if !cfg!(unix) {
                return Err(usage(format!(
                    "unix:// listeners are unix-only (got: {spec}); use https://"
                )));
            }
            return Ok(ServeTarget::Unix {
                path: path.to_string(),
            });
        }
        Err(usage(format!(
            "a2a.listen: want https://host:port (or loopback http://host:port for dev): {spec}"
        )))
    }
}

/// The host part of a `host:port` authority, unbracketing an IPv6 literal
/// (`[::1]:8443` → `::1`). Never resolves — classifies the written form.
pub(crate) fn serve_host_of(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    authority.rsplit_once(':').map_or(authority, |(h, _)| h)
}

/// The port of a `host:port` authority (`Some` iff a non-zero `u16` is present).
fn serve_port_of(authority: &str) -> Option<u16> {
    let port_str = if authority.starts_with('[') {
        authority.rsplit_once("]:").map(|(_, p)| p)?
    } else {
        authority.rsplit_once(':').map(|(_, p)| p)?
    };
    port_str.parse::<u16>().ok().filter(|p| *p != 0)
}

/// A declared **A2A peer**: a name and a client transport endpoint to reach a
/// remote A2A agent (or the on-node gateway that forwards into the mesh).
/// `a2a.delegate` looks a peer up here and runs the A2A client against
/// `endpoint`, which is `https://host[:port]` (loopback `http://` for dev) or
/// `unix:/path` for a co-located peer. No secrets live here. Serializable so it
/// travels in the spawn payload to subagents, exactly like `mcp_servers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A2aPeerSpec {
    pub name: String,
    pub endpoint: String,
    /// Secret-FREE auth header templates presented TO the peer (e.g.
    /// `("authorization", "Bearer {{secret:PEER_TOKEN}}")`), resolved at dial
    /// time exactly like an MCP server's, so no credential is ever present in
    /// the spec, the manifest, the spawn payload or the logs. This is the
    /// bearer leg of peer client-auth.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<(String, String)>,
    /// Client-certificate PEM **file paths** for mutual TLS to the peer (the
    /// mTLS leg of peer client-auth). Both or neither; contents are loaded at
    /// dial time and never inlined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key: Option<String>,
}

impl A2aPeerSpec {
    /// Resolve this peer's endpoint string to a parsed [`A2aEndpoint`] for the
    /// A2A client to dial. Returns the validation message (without the `agentd:`
    /// prefix) on a bad scheme. The endpoint is validated at startup, so at run
    /// time this is expected to succeed; the `Result` keeps the call total.
    pub fn endpoint_of(&self) -> Result<A2aEndpoint, String> {
        A2aEndpoint::parse(&self.endpoint).map_err(|e| e.to_string())
    }
}

/// The client transport an [`A2aPeerSpec`] endpoint resolves to. Parsed once
/// (scheme-validated at startup), then the A2A client dials it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum A2aEndpoint {
    /// Dial an A2A peer over HTTP(S):
    /// `https://host[:port][/path]` (or loopback `http://` for dev/tests). The
    /// raw URL, parsed by the A2A client's HTTP dialer. A co-located peer may
    /// instead be dialled by `unix:///path` (same URL string, socket dial).
    Https(String),
    /// The parent an instance child reports to, through the channel it was
    /// handed at spawn (`a2a::channel`). Never parsed from configuration:
    /// only an instance child holding one dials it.
    Parent,
}

impl A2aEndpoint {
    /// Parse an `--a2a-peer` endpoint. HTTPS-only: an `https://` peer URL, or
    /// a loopback `http://` for dev/tests. Returns a
    /// [`ConfigError::Usage`] (exit 2, before any side effect) on any problem.
    pub fn parse(spec: &str) -> Result<A2aEndpoint, ConfigError> {
        if spec.starts_with("https://") {
            return Ok(A2aEndpoint::Https(spec.to_string()));
        }
        if spec.starts_with("http://") {
            let host = crate::net::http::Url::parse(spec)
                .map(|u| u.host)
                .unwrap_or_default();
            if !crate::net::http::is_loopback_host(&host) {
                return Err(usage(format!(
                    "--a2a-peer: plaintext http:// is allowed for loopback only; use https:// (got: {spec})"
                )));
            }
            return Ok(A2aEndpoint::Https(spec.to_string()));
        }
        // `unix:///run/agentd/peer.sock` — the co-located fast lane: same A2A
        // protocol over a unix socket, authenticated by the kernel (uid) and
        // the socket file's mode instead of TLS. The client dialer branches on
        // the same string, so the variant stays one.
        if let Some(path) = unix_socket_path(spec) {
            if path.is_empty() || !cfg!(unix) {
                return Err(usage(format!(
                    "--a2a-peer: unix: endpoint needs a socket path (unix-only): {spec}"
                )));
            }
            return Ok(A2aEndpoint::Https(spec.to_string()));
        }
        Err(usage(format!(
            "--a2a-peer: endpoint must be https://host[:port] (or loopback http:// for dev, or unix:///path for a co-located peer): {spec}"
        )))
    }
}

/// A declared MCP server. Serializable because it travels in the subagent spawn
/// payload as the child's scoped server subset.
///
/// The sole transport is a remote [`endpoint`](Self::endpoint) reached over
/// Streamable HTTP. There is no local process spawn, so no configuration path
/// can turn an MCP server into command execution on this host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct McpServerSpec {
    pub name: String,
    /// Remote MCP endpoint — `https://host[:port][/path]` (loopback `http://`
    /// for dev), reached over Streamable HTTP.
    pub endpoint: String,
    /// Secret-FREE auth/framing header templates (e.g. `("Authorization", "Bearer
    /// {{secret:MCP_TOKEN}}")`), resolved at connect time — no credential is
    /// ever present in the spec, manifest, spawn payload or logs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<(String, String)>,
    /// Operator-declared capability tags (`--mcp-tags`) for the Rule-of-Two
    /// trifecta check: the legs only. Travels in the spawn payload so a
    /// child's narrowed grant carries the same tags. Empty for a server tagged
    /// only `trusted` and for an untagged one, which the load-time check and
    /// the taint engine count as `untrusted_input` from its configuration
    /// (`McpServer::counted_tags`) — so forgetting to tag a server can only
    /// tighten the gate, never loosen it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<TrifectaTag>,
    /// Sign requests to THIS server with the AAuth agent identity.
    /// Per-server opt-in: `None` inherits the global default (sign all when an
    /// `--aauth-provider` is configured); `Some(false)` opts out; `Some(true)`
    /// opts in even if the global default were off. Travels in the spawn payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aauth: Option<bool>,
    /// OAuth 2.1 client-credentials for an endpoint behind an OAuth gateway:
    /// a refreshing `Authorization: Bearer …` fetched from the
    /// token endpoint. Secret-free (`client_secret` is a `{{secret:…}}`
    /// template). Travels in the spawn payload; takes the request-signer seam
    /// when set (mutually exclusive with per-server AAuth signing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth: Option<McpOauthSpec>,
    /// The unified credential provider. When set it takes precedence over the
    /// narrower `oauth` / `aauth` settings. Travels in the spawn payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthSpec>,
    /// The server's `rate:` — seeds the per-process pace registry at connect
    /// time, so worker and subagent processes pace their own in-loop calls
    /// too. Travels in the spawn payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<String>,
    /// What reached this server on the supervisor's connection — the
    /// `server/discover` of MCP 2026-07-28 or the `initialize` handshake — so a
    /// worker's dial starts the same way and a server reached through the
    /// handshake costs it no probe. Filled when a spawn payload is built;
    /// never configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_request: Option<crate::mcp::client::FirstRequest>,
    /// The company entry a Company's MCP server belongs to (RFC 0047). Such
    /// a server is reached only through the supervisor's Session: no spawn
    /// payload carries its spec, and [`crate::mcp::from_spec`] refuses one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company: Option<String>,
    /// A delegated server (`grant: id_jag`, RFC 0044): reached only through
    /// the supervisor's pool, with an enrolled person's minted token. No
    /// spawn payload carries its spec, and [`crate::mcp::from_spec`] refuses
    /// one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub delegated: bool,
    /// Whether the connection declares the MCP Tasks extension (RFC 0050).
    /// Travels in the spawn payload, so a worker's connection declares what
    /// the supervisor's does.
    #[serde(default, skip_serializing_if = "TasksMode::is_auto")]
    pub tasks: TasksMode,
    /// A registry server's registry and name (RFC 0055 §4): its endpoint
    /// and headers are the record's, read when it is dialed. Never in a spawn
    /// payload: a child is handed the spec as resolved.
    #[serde(skip)]
    pub registry: Option<RegistryDial>,
}

/// The `src` an instruction's `:::mcp{registry server src}` named beside the
/// registry (RFC 0055 §4.2): the record's remotes must hold it, or the
/// document's block is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentSrc {
    pub src: String,
    /// The block folded into the operator's own entry for the server: a
    /// record that disagrees refuses the document's declaration — its steps
    /// that named the server — and the operator's server resolves and
    /// connects as it would without the document. Otherwise the server is
    /// the document's own, and is refused.
    pub operator: bool,
}

/// How a registry server is resolved: the registry's API and the name and
/// version asked for, with what the operator set on it (RFC 0055 §4.1).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RegistryDial {
    /// The `mcp.registries` entry's name.
    pub registry: String,
    /// Its API base, without a trailing `/`.
    pub base: String,
    /// The server's registry name.
    pub server: String,
    /// `latest` or an exact version.
    pub version: String,
    /// The registry API's own credential and headers (secret-free templates).
    pub auth: Option<AuthSpec>,
    pub headers: Vec<(String, String)>,
    pub allow_private: bool,
    pub timeout: Duration,
    /// How long a resolution is reused.
    pub refresh: Duration,
    /// A document's `src` beside the registry name: the record's remotes must
    /// hold it.
    pub document_src: Option<DocumentSrc>,
    /// The server's own `auth` names its RFC 8707 resource `auto`: the
    /// resolved endpoint, in canonical form.
    pub resource_auto: bool,
}

impl McpServerSpec {
    /// This registry server's spec as dialed: the record's endpoint and
    /// headers, and its credential bound to that endpoint.
    pub fn resolved(&self, url: &str, headers: Vec<(String, String)>) -> McpServerSpec {
        let mut out = McpServerSpec {
            endpoint: url.to_string(),
            headers,
            registry: None,
            ..self.clone()
        };
        if let Some(a) = out.auth.as_mut() {
            if a.protected_resource.as_deref() == Some("") {
                a.protected_resource = Some(url.to_string());
            }
            if a.kind == "oauth2"
                && a.resource.is_none()
                && self.registry.as_ref().is_some_and(|r| r.resource_auto)
            {
                a.resource = settings::canonical_resource(url);
            }
        }
        out
    }
}

/// `mcp.servers[].tasks` (RFC 0050): whether agentd lets a server answer its
/// tool calls with MCP tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TasksMode {
    /// Declare the Tasks extension wherever the revision defines it.
    #[default]
    Auto,
    /// Never declare it: the server must answer every call inline.
    Off,
}

impl TasksMode {
    pub fn is_auto(&self) -> bool {
        *self == TasksMode::Auto
    }
}

/// The runtime shape of an MCP server's OAuth 2.1 client-credentials config.
/// Serializable so it rides the spawn payload verbatim; `client_secret` stays a
/// `{{secret:…}}` template and is resolved only at token-fetch time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpOauthSpec {
    pub token_url: String,
    pub client_id: String,
    /// A `{{secret:NAME}}` / `{{secret-file:PATH}}` template (never inline).
    pub client_secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// The RFC 8707 `resource`: the server's endpoint, in canonical form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

/// The runtime shape of a unified `auth:` credential provider. Every credential
/// input stays a `{{secret:…}}` template, so this struct rides the spawn payload
/// and appears in logs without ever carrying a live credential. `kind` is one of
/// `static` / `oauth2` / `aws` / `spiffe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AuthSpec {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_authorization_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// A `{{secret:…}}` template for a confidential client (never inline).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// oauth2: how the client authenticates at the token and revocation
    /// endpoints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_auth: Option<ClientAuthSpec>,
    /// oauth2: `client_id` is agentd's Client ID Metadata Document
    /// (`security.client`), presented only to an authorization server whose
    /// metadata advertises `client_id_metadata_document_supported`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub client_id_metadata_document: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// oauth2: the RFC 8707 `resource` every authorization, token, refresh
    /// and client-credentials request carries; `None` sends none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// oauth2: the MCP server whose RFC 9728 metadata names the
    /// authorization server, when the block names no `issuer` and no
    /// `token_url` — read by `--login` and by the first request that needs
    /// a token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_resource: Option<String>,
    /// oauth2, under `security.egress: closed`: the catalog's endpoints. An
    /// authorization server a server named (RFC 9728), and every endpoint its
    /// metadata names, must be one of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog: Option<Vec<String>>,
    /// static: a bearer token template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// static: an arbitrary header name (with `value`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// aws (SigV4): region, service (e.g. `bedrock`), and credential source
    /// (`env` / `static` / `sso` / `imds` / `irsa`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// aws `source: sso`: IAM Identity Center start URL, account, role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sso_start_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_name: Option<String>,
    /// spiffe: SVID type (`jwt`/`x509`) + the SPIRE-written file paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub svid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt_svid_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub svid_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<String>,
    /// wimse (RFC 0060): the proof, the audience, the identity it is made
    /// with and the trust domains a signed answer is checked against —
    /// paths and a socket, never the WIT or the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wimse: Option<WimseSpec>,
}

/// The runtime shape of an `auth.kind: wimse` block (RFC 0060 §4), resolved
/// against the `wimse:` section: rides the spawn payload, so every process
/// that dials the endpoint signs alike.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WimseSpec {
    /// `http-signature` or `wpt`.
    pub proof: crate::config::settings::wimse::Proof,
    /// `wimse-aud` / the WPT's `aud`; `None` is the request's target URI
    /// without query or fragment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// Ask for, and require, a signed answer (`http-signature` only).
    #[serde(default)]
    pub sign_response: bool,
    /// Where agentd's WIT and key come from: the endpoint's own files, or
    /// `wimse.identity` (a Workload API socket resolved from
    /// `SPIFFE_ENDPOINT_SOCKET` here, so a child needs no environment).
    pub identity: crate::config::settings::wimse::WimseIdentity,
    /// `wimse.trust_domains`: what a signed answer's WIT is verified
    /// against.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trust_domains: Vec<crate::config::settings::wimse::TrustDomain>,
    /// `wimse.max_skew`, seconds.
    pub max_skew_s: u64,
}

/// The runtime shape of an `oauth2` block's `client_auth`. `key` stays a
/// `{{secret:…}}` template, resolved at each token request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ClientAuthSpec {
    /// `private_key_jwt`, `client_secret_basic` or `client_secret_post`.
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// `issuer`, or unset for the token endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assertion_aud: Option<String>,
    /// `RS256`, or unset for `ES256`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
}

/// AAuth agent-identity settings, which the root's `aauth::setup` reads. The
/// struct is always defined rather than feature-gated; the CLI flags that
/// populate it require `--features aauth` at validation. A child is handed the
/// identity the root set up (`subagent::protocol::AAuthHandoff`), not these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AAuthSettings {
    /// The Agent Provider base URL (`https://apd.example`) — enroll + agent-token.
    pub provider: String,
    /// The durable Ed25519 key file (created 0600 if absent, when
    /// `create_key`). A child is handed this path and reads the same key from
    /// it.
    pub key_file: String,
    /// Whether a missing `key_file` is created. Not in an instance child: it
    /// signs with the key its parent named, and never makes one of its own.
    pub create_key: bool,
    /// A one-time enrollment token template (`{{secret:…}}`), if the provider is
    /// in `token` mode. Secret-free (a reference, never an inline secret).
    pub enrollment_token: Option<String>,
    /// Path to an **enrollment assertion** file the provider federates against
    /// — e.g. a Kubernetes projected ServiceAccount token whose audience is the
    /// provider. Re-read fresh on every enroll (projected tokens rotate), so this
    /// is a PATH, not the assertion itself. Presented in the `/enroll` body;
    /// never logged.
    pub enroll_assertion_file: Option<String>,
    /// The user's Person Server (`ps` claim), which scopes the identity to a
    /// user. It is carried through enrollment; agentd does not run the
    /// interactive consent flow itself.
    pub person_server: Option<String>,
}

/// Whether an MCP-server endpoint scheme is admissible: `https://`, or a
/// loopback `http://` for dev. Socket schemes (`unix:`, `vsock:`) and
/// non-loopback plaintext are rejected. This gate runs BEFORE the reusable
/// crate's `McpEndpoint::parse`, which is more permissive, so every server is
/// held to the same HTTPS-only rule wherever it was configured.
pub fn mcp_endpoint_scheme_ok(endpoint: &str) -> Result<(), ConfigError> {
    let e = endpoint.trim();
    if e.starts_with("https://") {
        return Ok(());
    }
    if let Some(rest) = e.strip_prefix("http://") {
        let host = rest.split('/').next().unwrap_or(rest);
        let host = if host.starts_with('[') {
            host.split(']').next().map_or(host, |h| &h[1..])
        } else {
            host.rsplit_once(':').map_or(host, |(h, _)| h)
        };
        if crate::net::http::is_loopback_host(host) {
            return Ok(());
        }
        return Err(usage(format!(
            "mcp endpoint plaintext http:// is allowed for loopback only; use https:// (got: {endpoint})"
        )));
    }
    Err(usage(format!(
        "mcp endpoint must be https://host[:port][/path] (got: {endpoint})"
    )))
}

/// Why a load did not produce settings. `Usage` is a validation or parse
/// failure (exit 2).
#[derive(Debug)]
pub enum ConfigError {
    Usage(String),
    /// `--validate-config`: the admission verdict. `Ok(line)` is
    /// a valid config (one `config.valid` line, exit 0); `Err(lines)` is one or
    /// more `config.invalid` diagnostics (exit 2). The caller prints to stderr.
    Validate(Result<String, String>),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Usage(s) => write!(f, "{s}"),
            ConfigError::Validate(Ok(s)) | ConfigError::Validate(Err(s)) => write!(f, "{s}"),
        }
    }
}

/// Heuristic: is this header name credential-shaped? A header so named must
/// carry a `{{secret:…}}` *reference*, never an inline literal, so a secret
/// cannot be smuggled into a config file under a plausible header name.
pub fn is_secret_shaped_key(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "authorization"
        || n == "x-api-key"
        || n == "api-key"
        || n == "token"
        || n.ends_with("-token")
        || n.ends_with("_token")
        || n == "password"
        || n == "secret"
        || n.ends_with("-key")
        || n.ends_with("_key")
}

/// One machine-actionable `config.invalid` diagnostic line, to stderr, exit 2.
/// `msg` is the human-readable reason.
fn config_invalid_line(msg: &str) -> String {
    serde_json::json!({"event": "config.invalid", "msg": msg}).to_string()
}

/// Validate the `--intelligence` value as an ORDERED, comma-separated endpoint
/// list. At least one non-empty element is required, and every element's scheme
/// is validated — exit 2 naming the bad element. Checking every element, not
/// just the first, is the point: a transport this build cannot dial would
/// otherwise only be discovered at the moment of failover.
pub(crate) fn validate_intelligence_uri(uri: &str) -> Result<(), ConfigError> {
    let elements: Vec<&str> = uri
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if elements.is_empty() {
        return Err(usage(
            "missing intelligence endpoint (AGENTD_INTELLIGENCE or --intelligence)".into(),
        ));
    }
    for el in elements {
        validate_one_intelligence_uri(el)?;
    }
    Ok(())
}

/// Validate one endpoint URI's scheme. Intelligence is **HTTPS-only**:
/// `https://host[:port][/path]`, with plaintext `http://` admitted only for a
/// loopback host — the dev/test carve-out for the built-in mock LLM. Only the
/// *scheme shape* is the startup gate, and a bad scheme on any element is exit
/// 2. Whether this build can actually dial the transport (`https:` needs
/// `tls`) is left to the client, which reports `Unsupported` at dial time, so
/// a `--capabilities` or `--validate-config` probe of an https endpoint still
/// passes on a no-tls build.
fn validate_one_intelligence_uri(uri: &str) -> Result<(), ConfigError> {
    if uri.starts_with("https://") {
        return Ok(());
    }
    // `mock:<script>` — the offline dev endpoint (in-process mock LLM over
    // loopback). Admitted only where the client can actually serve it: debug
    // builds, or a release built `--features mock-models`.
    if uri.starts_with("mock:") {
        #[cfg(any(feature = "mock-models", debug_assertions))]
        return Ok(());
        #[cfg(not(any(feature = "mock-models", debug_assertions)))]
        return Err(usage(format!(
            "mock: intelligence needs a build with --features mock-models (got: {uri})"
        )));
    }
    if let Some(rest) = uri.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        // Split off the port: bracketed IPv6 keeps its brackets for the
        // loopback classifier; bare host:port loses the port.
        let host = if authority.starts_with('[') {
            authority.split(']').next().map_or(authority, |h| &h[1..])
        } else {
            authority.rsplit_once(':').map_or(authority, |(h, _)| h)
        };
        if crate::net::http::is_loopback_host(host) {
            return Ok(());
        }
        return Err(usage(format!(
            "plaintext http:// intelligence is allowed for loopback only (dev); use https:// (got: {uri})"
        )));
    }
    Err(usage(format!(
        "intelligence endpoint must be https://host[:port][/path] (got: {uri})"
    )))
}

/// How one argument spells the config-file flag. `--config` is the canonical
/// form; `-c` is the short alias, and either may attach its value with `=`
/// (`-c=a.yaml`, `--config=a.yaml`) as well as separate it with a space.
pub(crate) enum ConfigFlag<'a> {
    /// `--config a.yaml` / `-c a.yaml` — the value is the NEXT argument.
    Separate,
    /// `--config=a.yaml` / `-c=a.yaml` — the value is attached.
    Inline(&'a str),
    /// Not the config flag at all.
    No,
}

/// Classify one argument as a spelling of the config-file flag.
pub(crate) fn config_flag(arg: &str) -> ConfigFlag<'_> {
    match arg {
        "--config" | "-c" => ConfigFlag::Separate,
        _ => match arg
            .strip_prefix("--config=")
            .or_else(|| arg.strip_prefix("-c="))
        {
            Some(v) => ConfigFlag::Inline(v),
            None => ConfigFlag::No,
        },
    }
}

/// The config files an invocation will load, and **how they were chosen**.
///
/// The provenance is not a detail: a file the operator NAMED (`--config` /
/// `AGENTD_CONFIG`) is a decision they made, while a DISCOVERED `.agentd.yml`
/// is a file that happened to be in the working directory when they typed a
/// flags-only command. The two get different trust (see the discovered-config
/// containment in `config::settings::load`), so the loader must be able to tell them
/// apart rather than seeing one flat list of paths.
pub(crate) struct ConfigPaths {
    /// The files to load, in merge order (earlier is overridden by later).
    pub paths: Vec<String>,
    /// True when `paths` came from DISCOVERY — nothing named a config, so the
    /// chain was walked. Never true alongside a named path: discovery is a
    /// fallback for an empty list.
    pub discovered: bool,
    /// Set when one RUNG of the chain had two spellings at once. Carried as
    /// data rather than returned as an error so this stays pure and the file
    /// watcher can call it; the loader turns it into a usage error.
    pub ambiguous: Option<String>,
}

/// The ordered config-file list over an env map: the
/// `AGENTD_CONFIG` entries (`:`-separated, empty entries skipped) then each
/// `--config` value. Env first so a platform-injected base is overridden by an
/// operator's explicit `--config` overlay (later wins).
pub(crate) fn config_paths_from_map(args: &[String], envmap: &HashMap<&str, &str>) -> ConfigPaths {
    let mut paths: Vec<String> = envmap
        .get("AGENTD_CONFIG")
        .map(|v| {
            v.split(':')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match config_flag(a) {
            ConfigFlag::Separate => {
                if let Some(v) = it.next() {
                    paths.push(v.clone());
                }
            }
            ConfigFlag::Inline(v) => paths.push(v.to_string()),
            ConfigFlag::No => {}
        }
    }
    // Nothing named a config, so walk the discovery chain — a user default, the
    // project's own file, a machine-local overlay — the way a linter or a
    // formatter picks up its dotfile. Only ever a fallback: an explicit
    // `--config` or `AGENTD_CONFIG` means the caller has already decided, and
    // silently merging a stray `agentd.local.yml` into a named production
    // config would be the worst kind of surprise.
    let mut discovered = false;
    let mut ambiguous = None;
    if paths.is_empty() && !is_informational(args) {
        match discovered_chain(Path::new("."), envmap) {
            Ok(found) => {
                discovered = !found.is_empty();
                paths.extend(found);
            }
            Err(e) => ambiguous = Some(e),
        }
    }
    ConfigPaths {
        paths,
        discovered,
        ambiguous,
    }
}

/// One rung of the discovery chain: the spellings that name the SAME logical
/// file. Two spellings because `.yml` and `.yaml` are both idiomatic and
/// guessing wrong should not mean silence — a config file the tool ignores is
/// the worst outcome of the three.
///
/// The user rung, under `$XDG_CONFIG_HOME` (else `~/.config`): defaults that
/// follow the person, not the checkout.
pub const USER_CONFIG_NAMES: [&str; 2] = ["config.yml", "config.yaml"];

/// The project rung, in the working directory. The dotted spellings are the
/// original discovery names and stay valid: they shipped, and silently
/// ignoring one would break the setups that adopted it.
pub const PROJECT_CONFIG_NAMES: [&str; 4] =
    ["agentd.yml", "agentd.yaml", ".agentd.yml", ".agentd.yaml"];

/// The local rung: a machine-specific overlay that is expected to be
/// git-ignored, so a checkout can be pointed at a dev endpoint without the
/// change ever being committable by accident.
pub const LOCAL_CONFIG_NAMES: [&str; 2] = ["agentd.local.yml", "agentd.local.yaml"];

/// The user rung's directory: `$XDG_CONFIG_HOME/agentd`, else `~/.config/agentd`.
/// `None` when neither variable is set — a daemon with no HOME (a scratch
/// container, a systemd unit without one) simply has no user rung rather than
/// resolving a path relative to nothing.
pub fn user_config_dir(envmap: &HashMap<&str, &str>) -> Option<PathBuf> {
    if let Some(x) = envmap.get("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(Path::new(x).join("agentd"));
    }
    envmap
        .get("HOME")
        .filter(|v| !v.is_empty())
        .map(|h| Path::new(h).join(".config").join("agentd"))
}

/// Which of `names` exist in `dir`, in order.
///
/// Returns **all** matches rather than the first, so that two spellings of one
/// rung present at once surfaces as an error rather than a silent pick between
/// them. Callers that get more than one refuse to start.
pub fn present_in(dir: &Path, names: &[&str]) -> Vec<String> {
    names
        .iter()
        .map(|n| dir.join(n))
        .filter(|p| p.is_file())
        .map(|p| p.to_string_lossy().into_owned())
        .collect()
}

/// The whole discovery chain, LOWEST precedence first: the user rung, then the
/// project rung, then the local overlay. Every rung that has a file
/// contributes one, and they merge in that order — so a user default is
/// overridden by the project's config and that by a machine-local overlay,
/// with flags and environment still on top of all three.
///
/// `Err` names the rung that is ambiguous. Ambiguity is per RUNG, not across
/// the chain: `agentd.yml` beside `agentd.local.yml` is the design, while
/// `agentd.yml` beside `agentd.yaml` is a coin toss nobody should have to
/// debug.
pub fn discovered_chain(cwd: &Path, envmap: &HashMap<&str, &str>) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut rungs: Vec<(&str, PathBuf, &[&str])> = Vec::new();
    if let Some(d) = user_config_dir(envmap) {
        rungs.push(("user", d, &USER_CONFIG_NAMES));
    }
    rungs.push(("project", cwd.to_path_buf(), &PROJECT_CONFIG_NAMES));
    rungs.push(("local", cwd.to_path_buf(), &LOCAL_CONFIG_NAMES));
    for (label, dir, names) in rungs {
        let found = present_in(&dir, names);
        if found.len() > 1 {
            return Err(format!(
                "the {label} config is ambiguous: {} are both present; keep one (or name the file with --config)",
                found.join(" and ")
            ));
        }
        out.extend(found);
    }
    Ok(out)
}

/// Whether this invocation only wants to print something.
///
/// `--help` and `--version` must work in any directory. Discovering a config
/// for them would mean a stray `.agentd.yml` two levels of `cd` away could make
/// `agentd --help` fail, which is an unreasonable way to learn a file is
/// malformed.
fn is_informational(args: &[String]) -> bool {
    args.iter().any(|a| {
        matches!(
            a.as_str(),
            "-h" | "--help"
                | "-V"
                | "--version"
                | "--build-info"
                | "--config-schema"
                | "--workflow-schema"
                | "--extensions"
                | "--extension-schema"
        )
    })
}

pub(crate) fn usage(msg: String) -> ConfigError {
    ConfigError::Usage(format!("agentd: {msg}"))
}

/// Parse `600s`, `5m`, `2h`, `30d`, `2w`, `500ms`, or a bare integer
/// (seconds). Days and weeks exist because retention, dunning, and cadence
/// windows are naturally written in them — `30d` reads, `720h` gets checked
/// with a calculator.
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty duration".into());
    }
    let (num, unit): (&str, &str) = match s.find(|c: char| c.is_ascii_alphabetic()) {
        Some(i) => (&s[..i], &s[i..]),
        None => (s, "s"),
    };
    let n: u64 = num.parse().map_err(|_| format!("invalid duration: {s}"))?;
    let d = match unit {
        "ms" => Duration::from_millis(n),
        "s" => Duration::from_secs(n),
        "m" => Duration::from_secs(n * 60),
        "h" => Duration::from_secs(n * 3600),
        "d" => Duration::from_secs(n * 86_400),
        "w" => Duration::from_secs(n * 604_800),
        other => return Err(format!("unknown duration unit '{other}' in {s}")),
    };
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A loopback server that answers every request with `status` and,
    /// when given, a `Location`; returns its base URL.
    fn redirector(status: u16, location: Option<String>) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut conn in listener.incoming().flatten() {
                let mut buf = [0u8; 2048];
                let _ = conn.read(&mut buf);
                let loc = location
                    .as_deref()
                    .map(|l| format!("Location: {l}\r\n"))
                    .unwrap_or_default();
                let _ = write!(
                    conn,
                    "HTTP/1.1 {status} X\r\n{loc}Content-Length: 2\r\nConnection: close\r\n\r\nok"
                );
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    /// A document source is HTTPS, or plaintext to a loopback host — at
    /// every hop, so a server cannot bounce the fetch elsewhere — and each
    /// redirect target is held to the egress policy.
    #[test]
    fn a_document_fetch_holds_every_hop_to_https_and_egress() {
        let open = |_: &str| Ok(());
        let e = http_get("http://example.com/agent.md", &open).unwrap_err();
        assert!(e.contains("loopback host only"), "{e}");
        let away = redirector(302, Some("http://example.com/agent.md".into()));
        let e = http_get(&format!("{away}/agent.md"), &open).unwrap_err();
        assert!(e.contains("loopback host only"), "{e}");
        let target = redirector(200, None);
        let hop = redirector(301, Some(format!("{target}/agent.md")));
        assert_eq!(http_get(&format!("{hop}/agent.md"), &open).unwrap(), "ok");
        let closed = |u: &str| Err(format!("{u} is not in the catalogue"));
        let e = http_get(&format!("{hop}/agent.md"), &closed).unwrap_err();
        assert!(
            e.contains("redirect to") && e.contains("not in the catalogue"),
            "{e}"
        );
    }

    /// The chain: a user default, the project's file, a machine-local overlay —
    /// in that order, so each is overridden by the more specific one. Rungs
    /// compose; SPELLINGS within one rung do not.
    #[test]
    fn the_discovery_chain_layers_user_then_project_then_local() {
        let root = std::env::temp_dir().join(format!("agentd-chain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (home, cwd) = (root.join("home"), root.join("work"));
        std::fs::create_dir_all(home.join(".config").join("agentd")).unwrap();
        std::fs::create_dir_all(&cwd).unwrap();
        let home_s = home.to_string_lossy().into_owned();
        let envmap: HashMap<&str, &str> = [("HOME", home_s.as_str())].into_iter().collect();

        // An empty chain is not an error: agentd runs on its built-in defaults.
        assert!(discovered_chain(&cwd, &envmap).unwrap().is_empty());

        std::fs::write(home.join(".config/agentd/config.yml"), "a: 1\n").unwrap();
        std::fs::write(cwd.join("agentd.yml"), "b: 2\n").unwrap();
        std::fs::write(cwd.join("agentd.local.yml"), "c: 3\n").unwrap();
        let chain = discovered_chain(&cwd, &envmap).unwrap();
        assert_eq!(chain.len(), 3, "{chain:?}");
        assert!(chain[0].ends_with("config.yml"), "{chain:?}");
        assert!(chain[1].ends_with("agentd.yml"), "{chain:?}");
        assert!(chain[2].ends_with("agentd.local.yml"), "{chain:?}");

        // Two spellings of ONE rung is the coin toss nobody should debug.
        std::fs::write(cwd.join("agentd.yaml"), "b: 9\n").unwrap();
        let e = discovered_chain(&cwd, &envmap).unwrap_err();
        assert!(e.contains("project config is ambiguous"), "{e}");
        std::fs::remove_file(cwd.join("agentd.yaml")).unwrap();

        // XDG wins over HOME when both are set.
        let xdg = root.join("xdg");
        std::fs::create_dir_all(xdg.join("agentd")).unwrap();
        std::fs::write(xdg.join("agentd/config.yml"), "a: 7\n").unwrap();
        let xdg_s = xdg.to_string_lossy().into_owned();
        let envmap2: HashMap<&str, &str> = [
            ("HOME", home_s.as_str()),
            ("XDG_CONFIG_HOME", xdg_s.as_str()),
        ]
        .into_iter()
        .collect();
        let chain = discovered_chain(&cwd, &envmap2).unwrap();
        assert!(chain[0].starts_with(&xdg_s), "{chain:?}");

        // No HOME at all: no user rung, and no panic reaching for one.
        let bare: HashMap<&str, &str> = HashMap::new();
        assert_eq!(discovered_chain(&cwd, &bare).unwrap().len(), 2);

        let _ = std::fs::remove_dir_all(&root);
    }
}
