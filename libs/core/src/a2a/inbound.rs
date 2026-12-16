// SPDX-License-Identifier: AGPL-3.0-only
//! **Inbound access tokens** (RFC 0044 §5.9, T19): the listener as an OAuth
//! resource server for the enterprise authorization servers
//! `a2a.inbound_tokens` names.
//!
//! agentd has no JOSE library: a token is checked here, on `ring`, rule by
//! rule, and every rule refuses rather than warns.
//!
//! - **Issuers** are the configured ones alone, matched by `iss` byte for
//!   byte. **Keys** come only from the key set the issuer's own metadata
//!   names (or one pinned on its origin): `jku`, `x5u`, `jwk` and `x5c` in
//!   a token's header are never read, and `kid` only picks among the pinned
//!   keys. A key whose `use` is not `sig`, or whose `alg` is another, is
//!   not used.
//! - **Algorithms** come from the issuer's allow-list of asymmetric ones
//!   (RS256, ES256, EdDSA): `none` and every HMAC algorithm are refused, so
//!   a public key can never verify as a shared secret. A `crit` header is
//!   refused: no extension is understood.
//! - **`typ`** is held to the issuer's profile: `at+jwt` (RFC 9068) by
//!   default; under `okta`, none or `at+jwt`; or the values configured.
//! - **Not an ID token**, whatever `typ` says: `aud` must be one of the
//!   issuer's audiences and name no client; the token must carry its
//!   profile's client and scope claims; a `nonce` or an `at_hash` refuses
//!   it.
//! - **`exp`, `nbf`, `iat`** with a minute's skew, and `iat` within
//!   `max_token_age`.
//! - **The client** (`client_id`, `cid`, or `azp`) must be listed; an `azp`
//!   naming another client refuses the token.
//! - **A user**: a `uid`, a `sub` that is not the client, or `sub_profile:
//!   user`. A token issued to a client alone never names a user — it is
//!   refused, or with `require_user_token: false` names an agent.
//! - **`act`**, nested, is recorded as attribution and refused, not cut,
//!   deeper than `max_chain_depth`.
//!
//! Keys and metadata are read with the one OAuth HTTP helper, never
//! following a redirect, cached, and read again when a token names a `kid`
//! the cached set lacks — at most once every [`REFETCH_EVERY`] per issuer.
//! An issuer whose metadata and keys are loaded is **ready**: its scheme is
//! on the card, and its tokens are checked. One that is not answers every
//! token of its with a 401 until it is.
//!
//! A webhook's token is checked the same way, for the webhook's own
//! audience, with a lifetime from `iat` to `exp` no longer than the
//! webhook's `max_lifetime` and a `jti` the replay cache has never seen.
//!
//! **Invocation assertions** (`profile: assertion`, RFC 0058 §3): a
//! platform's per-request JWT, a JWT assertion in the sense of RFC 7523 §3
//! held to the RFC 8725 best practices. Its issuer is any StringOrURI and
//! publishes no metadata: its keys come from the pinned `jwks_uri` alone, on
//! any origin. The same algorithm, key, `crit` and signature rules hold;
//! then `typ` is absent or `JWT` (an `at+jwt` is an access token, refused
//! unless configured), `aud` names one of the issuer's own audiences, `exp`
//! is required, `nbf` and `iat` are checked when present, and the lifetime
//! — `exp − iat`, or `exp − now` without `iat` — is at most
//! `max_token_age`. No client and no scope is read. The tenant claim is
//! required; the subject claim, when it resolves, names the person, and
//! without one the tenant itself is the caller (`require_user_token:
//! false`) or the token is refused. Claims are read by name or by RFC 6901
//! JSON Pointer, in every profile.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{Value, json};

use super::principals::typed::{PrincipalRef, Source};
use crate::auth::http::{self, Dial};
use crate::b64;
use crate::config::settings::Settings;
use crate::config::settings::inbound::{InboundFlow, InboundIssuer};
use crate::obs::log::Logger;

/// How far a token's times may be off this clock.
const SKEW_S: u64 = 60;
/// The longest token read at all.
const MAX_TOKEN: usize = 16 * 1024;
/// How long a key set is used before it is read again.
const JWKS_TTL_MS: u64 = 60 * 60 * 1000;
/// How often an issuer's metadata or keys may be read again on demand.
pub const REFETCH_EVERY: Duration = Duration::from_secs(30);
/// The most webhook `jti`s remembered at once; past it the oldest expired
/// ones go first, and with none expired the token is refused.
const JTI_CAP: usize = 65_536;
pub use super::INBOUND_SID_PREFIX;

/// Why a token named nobody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// Not a compact JWS, or none of the configured issuers': the bearer
    /// is no inbound token at all.
    NotOurs(String),
    /// The issuer's metadata or keys are not loaded, or no key has the
    /// token's `kid`: reading them again may help.
    Keys { issuer: String, why: String },
    /// Checked, and refused.
    Invalid { issuer: String, why: String },
}

impl Refused {
    /// What the log says.
    pub fn why(&self) -> &str {
        match self {
            Refused::NotOurs(w) => w,
            Refused::Keys { why, .. } | Refused::Invalid { why, .. } => why,
        }
    }
    pub fn issuer(&self) -> Option<&str> {
        match self {
            Refused::NotOurs(_) => None,
            Refused::Keys { issuer, .. } | Refused::Invalid { issuer, .. } => Some(issuer),
        }
    }
}

/// A token every rule passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub issuer: String,
    /// The card's scheme name of the issuer.
    pub scheme: String,
    /// The person, by the issuer's subject claim — or, for a token issued
    /// to a client alone, the client; for an assertion that names no
    /// person, empty.
    pub subject: String,
    /// The client that called: `client_id`, `cid` or `azp`; empty for an
    /// assertion, which names none.
    pub client: String,
    pub tenant: Option<String>,
    /// Whether the token names a person rather than a client.
    pub user: bool,
    pub scopes: Vec<String>,
    /// The `act` chain, outermost first: who acts for whom.
    pub act: Vec<String>,
    pub exp_ms: u64,
    pub jti: Option<String>,
    /// A platform's invocation assertion (`profile: assertion`) rather than
    /// an access token.
    pub assertion: bool,
    /// The claims the issuer's `claims` selects, by their names (RFC 0058
    /// §5): context the caller's work reads as `caller.<name>`.
    pub claims: BTreeMap<String, Value>,
}

impl Verified {
    /// The typed principal the token names.
    pub fn typed(&self) -> PrincipalRef {
        PrincipalRef {
            source: if self.assertion {
                Source::Assertion
            } else {
                Source::Oidc
            },
            issuer: self.issuer.clone(),
            tenant: self.tenant.clone(),
            stable_id: self.subject.clone(),
            client: (!self.assertion).then(|| self.client.clone()),
        }
    }

    /// The principal id: `user:oidc:<iss>#<subject>` — under a tenant claim
    /// `user:oidc:<iss>#<tenant>/<subject>` — or for a client's own token
    /// `agent:oidc:<iss>#<client>`. An assertion's is
    /// `user:assertion:<iss>#<tenant>/<subject>`, or with no person
    /// `agent:assertion:<iss>#<tenant>`.
    pub fn principal_id(&self) -> String {
        if self.user || self.assertion {
            self.typed().display()
        } else {
            format!("agent:oidc:{}#{}", self.issuer, self.subject)
        }
    }

    /// The handle the caller's inbound session is kept under: the same for
    /// every token of one person through one client, so work they started
    /// with one token goes on with the next.
    pub fn sid(&self) -> String {
        self.sid_for(b"inbound")
    }

    /// The handle the person's webhook deliveries act through: theirs and
    /// their client's like [`Self::sid`], and apart from it, so a delivery
    /// never replaces what the session their A2A work acts through holds.
    pub fn webhook_sid(&self) -> String {
        self.sid_for(b"webhook")
    }

    fn sid_for(&self, purpose: &[u8]) -> String {
        let t = self.typed();
        let parts: [&[u8]; 5] = [
            purpose,
            t.issuer.as_bytes(),
            t.tenant.as_deref().unwrap_or_default().as_bytes(),
            t.stable_id.as_bytes(),
            self.client.as_bytes(),
        ];
        let mut enc = Vec::new();
        for p in parts {
            enc.extend_from_slice(&(p.len() as u32).to_be_bytes());
            enc.extend_from_slice(p);
        }
        format!(
            "{INBOUND_SID_PREFIX}{}",
            &crate::sha::sha256_hex(&enc)[..16]
        )
    }
}

/// What a token is checked as: an A2A caller's, for the listener's
/// audiences, or a webhook's, for its own audience and lifetime.
#[derive(Debug, Clone, Copy)]
pub enum For<'a> {
    Listener,
    Webhook {
        audience: &'a str,
        max_lifetime: Duration,
    },
}

/// An issuer's metadata, as far as this module reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    /// Where the document was read: the card's `oauth2MetadataUrl`.
    pub url: String,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub device_authorization_endpoint: Option<String>,
    pub jwks_uri: Option<String>,
    pub pkce_s256: bool,
}

#[derive(Default)]
struct State {
    meta: Option<Meta>,
    jwks: Option<Value>,
    fetched_ms: u64,
    tried_ms: Option<u64>,
    error: Option<String>,
}

impl State {
    /// The key set, while it is fresh enough to check a token with: what
    /// the card's scheme and the verifier both read, so the card declares
    /// an issuer exactly while its tokens can pass.
    fn keys(&self) -> Option<&Value> {
        self.jwks
            .as_ref()
            .filter(|_| now_ms().saturating_sub(self.fetched_ms) < JWKS_TTL_MS)
    }
}

struct Issuer {
    cfg: InboundIssuer,
    scheme: String,
    audiences: Vec<String>,
    state: Mutex<State>,
}

/// What the card declares of a ready issuer, under its scheme name.
#[derive(Debug, Clone, PartialEq)]
pub struct Scheme {
    pub name: String,
    pub kind: SchemeKind,
}

/// How a ready issuer's tokens are got.
#[derive(Debug, Clone, PartialEq)]
pub enum SchemeKind {
    /// An authorization server's access token, by a flow its metadata names.
    OAuth2 {
        metadata_url: String,
        flow: InboundFlow,
        authorization_url: Option<String>,
        token_url: Option<String>,
        device_authorization_url: Option<String>,
        /// Each scope, and what it lets its holder use.
        scopes: BTreeMap<String, String>,
    },
    /// A platform's signed invocation assertion: a bearer JWT, with no flow
    /// to declare.
    Assertion,
}

/// The listener's inbound-token verifier: one per process, shared by the
/// listener and the webhook surface.
pub struct Inbound {
    issuers: Vec<Issuer>,
    resource: Option<String>,
    timeout: Duration,
    log: Logger,
    /// Webhook `jti`s seen, by issuer and value, with their `exp`.
    jtis: Mutex<HashMap<String, u64>>,
    /// The issuers whose tokens are kept for an exchange back at them
    /// (`grant: token_exchange` with `subject: inbound`, RFC 0044 §5.7).
    kept: Vec<String>,
}

fn now_ms() -> u64 {
    crate::state::now_ms()
}

impl Inbound {
    /// The verifier `settings` declare, or `None` with no issuer.
    pub fn build(settings: &Settings, log: &Logger) -> Option<std::sync::Arc<Inbound>> {
        let a = &settings.a2a;
        if a.inbound_tokens.is_empty() {
            return None;
        }
        let resource = a.resource.clone();
        let kept = crate::config::settings::delegation::delegated_servers(settings)
            .filter(|m| {
                m.auth.as_ref().is_some_and(|x| {
                    x.subject == Some(crate::config::settings::delegation::ExchangeSubject::Inbound)
                })
            })
            .filter_map(|m| {
                let idp = m.auth.as_ref()?.idp.as_deref()?;
                Some(settings.identity.providers.get(idp)?.issuer.clone())
            })
            .collect();
        Some(std::sync::Arc::new(Inbound {
            issuers: a
                .inbound_tokens
                .iter()
                .enumerate()
                .map(|(i, t)| Issuer {
                    scheme: crate::config::settings::inbound::scheme_name(i, t),
                    audiences: t.audiences(resource.as_deref()),
                    cfg: t.clone(),
                    state: Mutex::new(State::default()),
                })
                .collect(),
            resource,
            timeout: settings
                .mcp
                .default_timeout
                .map_or(Duration::from_secs(10), |d| {
                    d.0.min(Duration::from_secs(30))
                }),
            log: log.clone(),
            jtis: Mutex::new(HashMap::new()),
            kept,
        }))
    }

    /// The resource identifier tokens are issued for.
    pub fn resource(&self) -> Option<&str> {
        self.resource.as_deref()
    }

    /// The configuration of issuer `iss`.
    pub fn issuer(&self, iss: &str) -> Option<&InboundIssuer> {
        self.issuers
            .iter()
            .find(|i| i.cfg.issuer == iss)
            .map(|i| &i.cfg)
    }

    /// Every header an issuer's `forward` names, lowercased: what the
    /// listener captures from a verified caller, and drops from every
    /// request before it goes on.
    pub fn forward_headers(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .issuers
            .iter()
            .flat_map(|i| i.cfg.forward.values())
            .map(|f| f.header.to_ascii_lowercase())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Whether a token of `iss` is kept for an exchange back at it.
    pub fn keeps(&self, iss: &str) -> bool {
        self.kept.iter().any(|k| k == iss)
    }

    /// Read every issuer's metadata and keys: at start, off the listener's
    /// threads.
    pub fn warm(&self) {
        for i in &self.issuers {
            let _ = self.fetch(i, true);
        }
    }

    /// Read `i`'s metadata (once) and keys (again): `force` ignores the
    /// refetch interval. What failed is kept and logged.
    fn fetch(&self, i: &Issuer, force: bool) -> Result<(), String> {
        {
            let mut st = i.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = now_ms();
            if !force
                && st
                    .tried_ms
                    .is_some_and(|t| now.saturating_sub(t) < REFETCH_EVERY.as_millis() as u64)
            {
                return Err(st
                    .error
                    .clone()
                    .unwrap_or_else(|| "read again too recently".into()));
            }
            st.tried_ms = Some(now);
        }
        // An assertion issuer publishes no metadata: its key set is the one
        // pinned, on whatever origin it names.
        let result = if i.cfg.is_assertion() {
            self.read_pinned_keys(&i.cfg).map(|jwks| (None, jwks))
        } else {
            self.read_access_keys(i)
        };
        let mut st = i.state.lock().unwrap_or_else(|e| e.into_inner());
        match result {
            Ok((m, jwks)) => {
                let first = st.jwks.is_none();
                if m.is_some() {
                    st.meta = m;
                }
                st.jwks = Some(jwks);
                st.fetched_ms = now_ms();
                st.error = None;
                if first {
                    self.log.info(
                        "a2a.inbound.ready",
                        json!({"issuer": i.cfg.issuer, "scheme": i.scheme}),
                    );
                }
                Ok(())
            }
            Err(e) => {
                self.log.warn(
                    "a2a.inbound.unavailable",
                    json!({"issuer": i.cfg.issuer, "err": e}),
                );
                st.error = Some(e.clone());
                Err(e)
            }
        }
    }

    /// An assertion issuer's key set, from its pinned `jwks_uri` alone.
    fn read_pinned_keys(&self, cfg: &InboundIssuer) -> Result<Value, String> {
        let uri = cfg
            .jwks_uri
            .as_deref()
            .ok_or_else(|| format!("{} pins no jwks_uri", cfg.issuer))?;
        let jwks = get_json(uri, self.timeout)?;
        if !jwks["keys"].is_array() {
            return Err(format!("{uri} is no key set"));
        }
        Ok(jwks)
    }

    /// An authorization server's metadata (read once) and its key set, on
    /// its own origin.
    fn read_access_keys(&self, i: &Issuer) -> Result<(Option<Meta>, Value), String> {
        let meta = {
            let have = i
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .meta
                .clone();
            match have {
                Some(m) => Ok(m),
                None => self.read_meta(&i.cfg),
            }
        };
        meta.and_then(|m| {
            let uri = i
                .cfg
                .jwks_pin()
                .or_else(|| m.jwks_uri.clone())
                .ok_or_else(|| format!("{}'s metadata names no jwks_uri", i.cfg.issuer))?;
            if crate::runtime::surface::auth::origin_of(&uri)
                != crate::runtime::surface::auth::origin_of(&i.cfg.issuer)
            {
                return Err(format!(
                    "{}'s key set {uri} is off its own origin",
                    i.cfg.issuer
                ));
            }
            let jwks = get_json(&uri, self.timeout)?;
            if !jwks["keys"].is_array() {
                return Err(format!("{uri} is no key set"));
            }
            Ok((Some(m), jwks))
        })
    }

    /// The issuer's metadata: the first document of the RFC 8414 and OpenID
    /// discovery URLs that answers, its `issuer` the configured one byte
    /// for byte, every endpoint it names on the issuer's origin.
    fn read_meta(&self, cfg: &InboundIssuer) -> Result<Meta, String> {
        let mut last = format!("{} publishes no metadata", cfg.issuer);
        let mut found: Option<Meta> = None;
        for url in crate::auth::oauth2::discovery_urls(&cfg.issuer) {
            let doc = match get_json(&url, self.timeout) {
                Ok(d) => d,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            if doc["issuer"].as_str() != Some(cfg.issuer.as_str()) {
                return Err(format!(
                    "{url} names the issuer {}, not {:?}",
                    doc["issuer"], cfg.issuer
                ));
            }
            let s = |k: &str| doc[k].as_str().map(str::to_string);
            let origin = crate::runtime::surface::auth::origin_of(&cfg.issuer);
            for k in [
                "authorization_endpoint",
                "token_endpoint",
                "device_authorization_endpoint",
                "jwks_uri",
            ] {
                if let Some(u) = s(k)
                    && crate::runtime::surface::auth::origin_of(&u) != origin
                {
                    return Err(format!("{url}: {k} {u} is off the issuer's origin"));
                }
            }
            let pkce_s256 = doc["code_challenge_methods_supported"]
                .as_array()
                .is_some_and(|a| a.iter().any(|m| m == "S256"));
            // The first document that answers is the issuer's; a later one
            // fills what it leaves out — Okta's org server names its key
            // set only in the OpenID document.
            match &mut found {
                None => {
                    found = Some(Meta {
                        url,
                        authorization_endpoint: s("authorization_endpoint"),
                        token_endpoint: s("token_endpoint"),
                        device_authorization_endpoint: s("device_authorization_endpoint"),
                        jwks_uri: s("jwks_uri"),
                        pkce_s256,
                    });
                }
                Some(m) => {
                    m.authorization_endpoint = m
                        .authorization_endpoint
                        .take()
                        .or(s("authorization_endpoint"));
                    m.token_endpoint = m.token_endpoint.take().or(s("token_endpoint"));
                    m.device_authorization_endpoint = m
                        .device_authorization_endpoint
                        .take()
                        .or(s("device_authorization_endpoint"));
                    m.jwks_uri = m.jwks_uri.take().or(s("jwks_uri"));
                    m.pkce_s256 |= pkce_s256;
                }
            }
            if found.as_ref().is_some_and(|m| m.jwks_uri.is_some()) {
                break;
            }
        }
        found.ok_or(last)
    }

    /// Check `token` with what is loaded, reading nothing: a refusal of
    /// kind [`Refused::Keys`] may pass once [`Self::verify_fetching`] has
    /// read the issuer again.
    pub fn verify(&self, token: &str, purpose: For<'_>) -> Result<Verified, Refused> {
        let iss = issuer_of(token)?;
        let Some(i) = self.issuers.iter().find(|i| i.cfg.issuer == iss) else {
            return Err(Refused::NotOurs(format!(
                "{iss:?} is no a2a.inbound_tokens issuer"
            )));
        };
        let jwks = {
            let st = i.state.lock().unwrap_or_else(|e| e.into_inner());
            match st.keys() {
                Some(k) => k.clone(),
                None => {
                    return Err(Refused::Keys {
                        issuer: iss,
                        why: st
                            .error
                            .clone()
                            .unwrap_or_else(|| "the issuer's keys are not loaded".into()),
                    });
                }
            }
        };
        let audiences = match purpose {
            For::Listener => i.audiences.clone(),
            For::Webhook { audience, .. } => vec![audience.to_string()],
        };
        let mut v = check(&i.cfg, &audiences, &jwks, token, now_ms() / 1000)?;
        v.scheme = i.scheme.clone();
        if let For::Webhook { max_lifetime, .. } = purpose {
            self.webhook_rules(&i.cfg.issuer, token, &v, max_lifetime)?;
        }
        Ok(v)
    }

    /// [`Self::verify`], reading the issuer's metadata and keys again first
    /// when they are not loaded or lack the token's key — at most once every
    /// [`REFETCH_EVERY`]. May wait on the network.
    pub fn verify_fetching(&self, token: &str, purpose: For<'_>) -> Result<Verified, Refused> {
        match self.verify(token, purpose) {
            Err(Refused::Keys { issuer, .. }) => {
                if let Some(i) = self.issuers.iter().find(|i| i.cfg.issuer == issuer) {
                    let _ = self.fetch(i, false);
                }
                self.verify(token, purpose)
            }
            r => r,
        }
    }

    /// A webhook's own rules: a `jti`, a lifetime no longer than allowed,
    /// and a `jti` never seen before — remembered until the token's `exp`.
    fn webhook_rules(
        &self,
        iss: &str,
        token: &str,
        v: &Verified,
        max_lifetime: Duration,
    ) -> Result<(), Refused> {
        let invalid = |why: String| Refused::Invalid {
            issuer: iss.to_string(),
            why,
        };
        let (_, claims) = parts_of(token).map_err(invalid)?;
        let jti = v
            .jti
            .as_deref()
            .filter(|j| !j.is_empty())
            .ok_or_else(|| invalid("a webhook's token must carry a jti".into()))?;
        // An assertion may name no `iat`: its life is then counted from now.
        let iat = claims["iat"].as_u64().unwrap_or(now_ms() / 1000);
        let exp = v.exp_ms / 1000;
        if exp.saturating_sub(iat) > max_lifetime.as_secs() {
            return Err(invalid(format!(
                "the token lives {}s, and a webhook's at most {}s",
                exp.saturating_sub(iat),
                max_lifetime.as_secs()
            )));
        }
        let key = format!("{iss}\u{0}{jti}");
        let now = now_ms();
        let mut seen = self.jtis.lock().unwrap_or_else(|e| e.into_inner());
        if seen.contains_key(&key) {
            return Err(invalid(format!("the jti {jti:?} was presented before")));
        }
        if seen.len() >= JTI_CAP {
            seen.retain(|_, exp| *exp + SKEW_S * 1000 > now);
            if seen.len() >= JTI_CAP {
                return Err(invalid(
                    "the replay cache is full of unexpired tokens".into(),
                ));
            }
        }
        seen.insert(key, v.exp_ms);
        Ok(())
    }

    /// The ready issuers' schemes, for the card: each whose metadata and
    /// keys are loaded — the keys as fresh as a token's check needs them —
    /// and whose metadata names its flow's endpoints; an assertion issuer,
    /// once its pinned keys are.
    pub fn schemes(&self) -> Vec<Scheme> {
        let mut out = Vec::new();
        for i in &self.issuers {
            let st = i.state.lock().unwrap_or_else(|e| e.into_inner());
            if i.cfg.is_assertion() {
                if st.keys().is_some() {
                    out.push(Scheme {
                        name: i.scheme.clone(),
                        kind: SchemeKind::Assertion,
                    });
                }
                continue;
            }
            let (Some(m), Some(_)) = (&st.meta, st.keys()) else {
                continue;
            };
            let flow = i.cfg.flow();
            let ok = match flow {
                InboundFlow::AuthorizationCode => {
                    m.authorization_endpoint.is_some() && m.token_endpoint.is_some()
                }
                InboundFlow::DeviceCode => {
                    m.device_authorization_endpoint.is_some() && m.token_endpoint.is_some()
                }
            };
            if !ok {
                continue;
            }
            out.push(Scheme {
                name: i.scheme.clone(),
                kind: SchemeKind::OAuth2 {
                    metadata_url: m.url.clone(),
                    flow,
                    authorization_url: m.authorization_endpoint.clone(),
                    token_url: m.token_endpoint.clone(),
                    device_authorization_url: m.device_authorization_endpoint.clone(),
                    scopes: i
                        .cfg
                        .scopes_to_skills
                        .iter()
                        .map(|(s, k)| (s.clone(), format!("Use {}", k.join(", "))))
                        .collect(),
                },
            });
        }
        out
    }

    /// Whether any issuer is an authorization server, whose access tokens
    /// the RFC 9728 metadata names; an assertion issuer is none.
    pub fn has_access_issuer(&self) -> bool {
        self.issuers.iter().any(|i| !i.cfg.is_assertion())
    }

    /// The listener's RFC 9728 protected-resource metadata: the
    /// authorization servers alone, never an assertion issuer.
    pub fn resource_metadata(&self, name: &str) -> Value {
        let servers = || self.issuers.iter().filter(|i| !i.cfg.is_assertion());
        let mut scopes: Vec<&String> = servers()
            .flat_map(|i| i.cfg.scopes_to_skills.keys())
            .collect();
        scopes.sort();
        scopes.dedup();
        let mut v = json!({
            "resource": self.resource,
            "authorization_servers": servers().map(|i| &i.cfg.issuer).collect::<Vec<_>>(),
            "bearer_methods_supported": ["header"],
            "resource_name": name,
        });
        if !scopes.is_empty() {
            v["scopes_supported"] = json!(scopes);
        }
        v
    }

    /// The scopes of issuer `iss` that would let a token use `skill`.
    pub fn scopes_for(&self, iss: &str, skill: &str) -> Vec<String> {
        self.issuer(iss)
            .map(|c| {
                c.scopes_to_skills
                    .iter()
                    .filter(|(_, ks)| ks.iter().any(|k| skill_matches(k, skill)))
                    .map(|(s, _)| s.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether `v`'s scopes let its holder use `skill`: always, where the
    /// issuer maps no scope to a skill.
    pub fn covers(&self, v: &Verified, skill: &str) -> bool {
        self.scopes_cover(&v.issuer, &v.scopes, skill)
    }

    /// Whether `scopes`, a token of `iss`'s, let their holder use `skill`.
    pub fn scopes_cover(&self, iss: &str, scopes: &[String], skill: &str) -> bool {
        let Some(c) = self.issuer(iss) else {
            return false;
        };
        c.scopes_to_skills.is_empty()
            || scopes.iter().any(|s| {
                c.scopes_to_skills
                    .get(s)
                    .is_some_and(|ks| ks.iter().any(|k| skill_matches(k, skill)))
            })
    }
}

/// Whether the `scopes_to_skills` entry `entry` names `skill`: the same
/// word, or a `workflow:` entry whose name glob matches.
pub fn skill_matches(entry: &str, skill: &str) -> bool {
    match (
        entry.strip_prefix("workflow:"),
        skill.strip_prefix("workflow:"),
    ) {
        (Some(pat), Some(name)) => super::principals::glob(pat, name),
        _ => entry == skill,
    }
}

/// GET `url` as JSON, by the one OAuth HTTP helper: no redirect followed.
fn get_json(url: &str, timeout: Duration) -> Result<Value, String> {
    let r = http::get(url, &[("Accept", "application/json")], timeout, Dial::Named)?;
    if !r.is_success() {
        return Err(format!("{url}: HTTP {}", r.status));
    }
    serde_json::from_slice(&r.body).map_err(|e| format!("{url}: not JSON: {e}"))
}

/// Whether `s` is a JWS segment: base64url, no padding, not empty.
fn segment_ok(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A compact JWS's header and claims, undecided.
fn parts_of(token: &str) -> Result<(Value, Value), String> {
    if token.len() > MAX_TOKEN {
        return Err("the token is too long".into());
    }
    let mut it = token.split('.');
    let (Some(h), Some(c), Some(s), None) = (it.next(), it.next(), it.next(), it.next()) else {
        return Err("not a compact JWS".into());
    };
    if !segment_ok(h) || !segment_ok(c) || !(s.is_empty() || segment_ok(s)) {
        return Err("not a compact JWS".into());
    }
    let json = |seg: &str| -> Result<Value, String> {
        let bytes = b64::url_decode(seg).map_err(|e| format!("not base64url: {e}"))?;
        serde_json::from_slice::<Value>(&bytes)
            .ok()
            .filter(Value::is_object)
            .ok_or_else(|| "a JWS part is not a JSON object".to_string())
    };
    Ok((json(h)?, json(c)?))
}

/// The `iss` a token claims, read before any check to choose its issuer.
fn issuer_of(token: &str) -> Result<String, Refused> {
    let (_, c) = parts_of(token).map_err(Refused::NotOurs)?;
    c["iss"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| Refused::NotOurs("the token names no iss".into()))
}

/// The key type an algorithm needs.
fn key_fits(alg: &str, k: &Value) -> bool {
    match alg {
        "RS256" => k["kty"] == "RSA",
        "ES256" => k["kty"] == "EC" && k["crv"] == "P-256",
        "EdDSA" => k["kty"] == "OKP" && k["crv"] == "Ed25519",
        a => crate::sec::mldsa::fits(a, k),
    }
}

/// Verify `sig` over `input` with JWK `k` under `alg`.
fn verify_with(alg: &str, k: &Value, input: &[u8], sig: &[u8]) -> bool {
    let member = |m: &str| b64::url_decode(k[m].as_str().unwrap_or_default()).ok();
    use ring::signature::{
        ECDSA_P256_SHA256_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents,
        UnparsedPublicKey,
    };
    match alg {
        "RS256" => match (member("n"), member("e")) {
            (Some(n), Some(e)) if !n.is_empty() && !e.is_empty() => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA256, input, sig)
                .is_ok(),
            _ => false,
        },
        "ES256" => match (member("x"), member("y")) {
            (Some(x), Some(y)) if x.len() == 32 && y.len() == 32 => {
                let mut point = vec![0x04];
                point.extend(x);
                point.extend(y);
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                    .verify(input, sig)
                    .is_ok()
            }
            _ => false,
        },
        "EdDSA" => match member("x") {
            Some(x) if x.len() == 32 => UnparsedPublicKey::new(&ED25519, x)
                .verify(input, sig)
                .is_ok(),
            _ => false,
        },
        a => crate::sec::mldsa::verify(a, k, input, sig),
    }
}

/// The claim `name` of `claims`: a top-level name, or an RFC 6901 JSON
/// Pointer (`/app/installationId`, `~1` for `/` and `~0` for `~`) into
/// nested objects. `None` when it is absent or `null`.
pub fn claim_at<'a>(claims: &'a Value, name: &str) -> Option<&'a Value> {
    let v = if name.starts_with('/') {
        claims.pointer(name)
    } else {
        claims.get(name)
    };
    v.filter(|v| !v.is_null())
}

/// The non-empty string claim `name` of `claims`, if it holds one.
fn claim_str<'a>(claims: &'a Value, name: &str) -> Option<&'a str> {
    claim_at(claims, name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// Whether `aud` (a string or an array) names one of `audiences`, and the
/// values it names.
fn aud_values(aud: &Value) -> Vec<String> {
    match aud {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

/// Every rule of §5.9 a token of `cfg`'s issuer is held to, with its key
/// set `jwks` and the audiences it may name, at `now_s`. The scheme name is
/// the caller's to fill in.
pub fn check(
    cfg: &InboundIssuer,
    audiences: &[String],
    jwks: &Value,
    token: &str,
    now_s: u64,
) -> Result<Verified, Refused> {
    let issuer = cfg.issuer.clone();
    let invalid = |why: String| Refused::Invalid {
        issuer: issuer.clone(),
        why,
    };
    let (h, c) = parts_of(token).map_err(invalid)?;
    // The algorithm, before any key is looked at.
    let alg = h["alg"].as_str().unwrap_or_default();
    if alg.eq_ignore_ascii_case("none") {
        return Err(invalid("alg none: an unsigned token proves nothing".into()));
    }
    if alg.to_ascii_uppercase().starts_with("HS") {
        return Err(invalid(format!(
            "alg {alg}: an HMAC algorithm is never accepted — a public key is no shared secret"
        )));
    }
    if !cfg.algs().iter().any(|a| a == alg) {
        return Err(invalid(format!(
            "alg {alg:?} is not among the issuer's algs {:?}",
            cfg.algs()
        )));
    }
    if h.get("crit").is_some() {
        return Err(invalid(
            "a crit header names extensions agentd does not understand".into(),
        ));
    }
    // The type, by the issuer's profile: an access token's, or an
    // assertion's — never the other's (RFC 8725 §3.11).
    let typ = h["typ"]
        .as_str()
        .map(|t| t.trim_start_matches("application/").to_ascii_lowercase());
    if !cfg.typ_ok(typ.as_deref()) {
        return Err(invalid(format!(
            "typ {:?} is not {} under the issuer's profile",
            h["typ"],
            if cfg.is_assertion() {
                "an invocation assertion's"
            } else {
                "an access token's"
            }
        )));
    }
    if c["iss"].as_str() != Some(cfg.issuer.as_str()) {
        return Err(invalid(format!("iss {} is not {:?}", c["iss"], cfg.issuer)));
    }
    // The signature, by a pinned key alone.
    let (input, sig) = token
        .rsplit_once('.')
        .ok_or_else(|| invalid("not a compact JWS".into()))?;
    let sig = b64::url_decode(sig).map_err(|e| invalid(format!("signature: {e}")))?;
    let keys = jwks["keys"].as_array().cloned().unwrap_or_default();
    let kid = h["kid"].as_str();
    let candidates: Vec<&Value> = keys
        .iter()
        .filter(|k| kid.is_none_or(|kid| k["kid"].as_str() == Some(kid)))
        .filter(|k| key_fits(alg, k))
        .filter(|k| k.get("use").is_none_or(|u| u == "sig"))
        .filter(|k| k.get("alg").is_none_or(|a| a == alg))
        .collect();
    if candidates.is_empty() {
        return Err(Refused::Keys {
            issuer: cfg.issuer.clone(),
            why: format!("no key of the issuer's set verifies {alg} with kid {kid:?}"),
        });
    }
    if !candidates
        .iter()
        .any(|k| verify_with(alg, k, input.as_bytes(), &sig))
    {
        return Err(invalid(
            "the signature does not verify with the issuer's keys".into(),
        ));
    }
    // The times.
    let exp = c["exp"].as_u64().ok_or_else(|| invalid("no exp".into()))?;
    if exp + SKEW_S <= now_s {
        return Err(invalid("the token has expired".into()));
    }
    if c["nbf"].as_u64().is_some_and(|nbf| nbf > now_s + SKEW_S) {
        return Err(invalid("the token is not valid yet (nbf)".into()));
    }
    if cfg.is_assertion() {
        return assertion(cfg, audiences, &c, exp, now_s);
    }
    let iat = c["iat"].as_u64().ok_or_else(|| invalid("no iat".into()))?;
    if iat > now_s + SKEW_S {
        return Err(invalid("the token was issued in the future".into()));
    }
    if now_s.saturating_sub(iat) > cfg.max_token_age().as_secs() {
        return Err(invalid(format!(
            "the token is older than max_token_age ({}s)",
            cfg.max_token_age().as_secs()
        )));
    }
    // An access token for this agent, never an ID token.
    if c.get("nonce").is_some() || c.get("at_hash").is_some() {
        return Err(invalid(
            "a nonce or an at_hash marks an ID token, which is no access token".into(),
        ));
    }
    let client = c[cfg.client_claim()]
        .as_str()
        .or_else(|| c["azp"].as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            invalid(format!(
                "no {} claim: an access token names its client",
                cfg.client_claim()
            ))
        })?
        .to_string();
    if c["azp"].as_str().is_some_and(|azp| azp != client) {
        return Err(invalid(format!(
            "azp {} is another client than {client:?}",
            c["azp"]
        )));
    }
    let aud = aud_values(&c["aud"]);
    if aud.iter().any(|a| *a == client || cfg.clients.contains(a)) {
        return Err(invalid(
            "aud names a client: an ID token's audience, never an access token's for this agent"
                .into(),
        ));
    }
    if !aud.iter().any(|a| audiences.contains(a)) {
        return Err(invalid(format!("aud {aud:?} names none of {audiences:?}")));
    }
    if !cfg.clients.contains(&client) {
        return Err(invalid(format!(
            "client {client:?} is not among the issuer's clients"
        )));
    }
    let (scope_claim, list) = cfg.scope_claim();
    let scopes: Vec<String> = match (&c[scope_claim], list) {
        (Value::Array(a), true) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        (Value::String(s), false) => s.split_whitespace().map(str::to_string).collect(),
        _ => {
            return Err(invalid(format!(
                "no {scope_claim} claim of the profile's shape: an access token names its scopes"
            )));
        }
    };
    // A person, or a client alone.
    let sub = c["sub"].as_str();
    let profile_user = match &c["sub_profile"] {
        Value::String(s) => s.split_whitespace().any(|p| p == "user"),
        Value::Array(a) => a.iter().any(|p| p == "user"),
        _ => false,
    };
    let user = c["uid"].as_str().is_some_and(|u| !u.is_empty())
        || sub.is_some_and(|s| !s.is_empty() && s != client)
        || profile_user;
    let subject = if user {
        claim_str(&c, cfg.subject_claim())
            .ok_or_else(|| invalid(format!("no {} claim names the person", cfg.subject_claim())))?
            .to_string()
    } else if cfg.require_user_token() {
        return Err(invalid(
            "the token was issued to a client alone, and names no user (require_user_token)".into(),
        ));
    } else {
        client.clone()
    };
    let tenant = match &cfg.tenant_claim {
        Some(k) => Some(
            claim_str(&c, k)
                .ok_or_else(|| invalid(format!("no {k} claim names the tenant")))?
                .to_string(),
        ),
        None => None,
    };
    let act = act_chain(cfg, &c)?;
    Ok(Verified {
        issuer: cfg.issuer.clone(),
        scheme: String::new(),
        subject,
        client,
        tenant,
        user,
        scopes,
        act,
        exp_ms: exp * 1000,
        jti: c["jti"].as_str().map(str::to_string),
        assertion: false,
        claims: selected_claims(cfg, &c),
    })
}

/// The rules an invocation assertion (RFC 7523 §3) is held to past its
/// signature, `exp` and `nbf`: `iat` when present, its lifetime, its
/// audience, its tenant and — when its subject claim resolves — its person.
/// No client and no scope is read: an assertion is no access token.
fn assertion(
    cfg: &InboundIssuer,
    audiences: &[String],
    c: &Value,
    exp: u64,
    now_s: u64,
) -> Result<Verified, Refused> {
    let invalid = |why: String| Refused::Invalid {
        issuer: cfg.issuer.clone(),
        why,
    };
    let iat = match claim_at(c, "iat") {
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| invalid("iat is no NumericDate".into()))?,
        ),
        None => None,
    };
    if iat.is_some_and(|iat| iat > now_s + SKEW_S) {
        return Err(invalid("the token was issued in the future".into()));
    }
    // Short-lived: from its issue, or from now when it names none.
    let lifetime = exp.saturating_sub(iat.unwrap_or(now_s));
    if lifetime > cfg.max_token_age().as_secs() {
        return Err(invalid(format!(
            "the assertion lives {lifetime}s, longer than max_token_age ({}s)",
            cfg.max_token_age().as_secs()
        )));
    }
    let aud = aud_values(&c["aud"]);
    if !aud.iter().any(|a| audiences.contains(a)) {
        return Err(invalid(format!("aud {aud:?} names none of {audiences:?}")));
    }
    let tenant = match &cfg.tenant_claim {
        Some(k) => claim_str(c, k)
            .ok_or_else(|| invalid(format!("no {k} claim names the tenant")))?
            .to_string(),
        None => return Err(invalid("the issuer names no tenant_claim".into())),
    };
    // A person where the subject claim names one; a claim that is there and
    // is no non-empty string names nobody, and is refused.
    let claim = cfg.subject_claim();
    let subject = match claim_at(c, claim) {
        None => None,
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(_) => {
            return Err(invalid(format!(
                "{claim} is no non-empty string: it names no person"
            )));
        }
    };
    if subject.is_none() && cfg.require_user_token() {
        return Err(invalid(format!(
            "the assertion names no person by {claim}, and require_user_token is set"
        )));
    }
    let act = act_chain(cfg, c)?;
    Ok(Verified {
        issuer: cfg.issuer.clone(),
        scheme: String::new(),
        user: subject.is_some(),
        subject: subject.unwrap_or_default(),
        client: String::new(),
        tenant: Some(tenant),
        scopes: Vec::new(),
        act,
        exp_ms: exp * 1000,
        jti: c["jti"].as_str().map(str::to_string),
        assertion: true,
        claims: selected_claims(cfg, c),
    })
}

/// The claims `cfg.claims` selects from a verified token's claims `c`, by
/// their names: each that resolves to a non-null value. Context the
/// caller's work reads as `caller.<name>`, never a credential.
fn selected_claims(cfg: &InboundIssuer, c: &Value) -> BTreeMap<String, Value> {
    cfg.claims
        .iter()
        .filter_map(|(name, at)| Some((name.clone(), claim_at(c, at)?.clone())))
        .collect()
}

/// The token's `act` chain, outermost first: recorded, bounded by
/// `max_chain_depth`, never cut.
fn act_chain(cfg: &InboundIssuer, c: &Value) -> Result<Vec<String>, Refused> {
    let invalid = |why: String| Refused::Invalid {
        issuer: cfg.issuer.clone(),
        why,
    };
    let mut act = Vec::new();
    let mut cur = c.get("act");
    while let Some(a) = cur {
        let s = a["sub"]
            .as_str()
            .ok_or_else(|| invalid("an act claim names no sub".into()))?;
        act.push(s.to_string());
        if act.len() as u32 > cfg.max_chain_depth() {
            return Err(invalid(format!(
                "the act chain is deeper than max_chain_depth ({})",
                cfg.max_chain_depth()
            )));
        }
        cur = a.get("act");
    }
    Ok(act)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::client_assertion::{ClientKey, RsaClientKey};
    use crate::config::settings::inbound::TypRule;

    const ISS: &str = "https://acme.okta.com/oauth2/ausA2A";
    const AUD: &str = "https://agentd.acme.example/a2a";
    const NOW: u64 = 1_800_000_000;

    fn okta() -> InboundIssuer {
        serde_json::from_value(json!({"issuer": ISS, "profile": "okta",
            "clients": ["0oaChat"], "max_chain_depth": 2}))
        .unwrap()
    }

    fn generic() -> InboundIssuer {
        serde_json::from_value(json!({"issuer": ISS, "clients": ["0oaChat"],
            "algs": ["ES256", "RS256", "EdDSA"]}))
        .unwrap()
    }

    fn es() -> ClientKey {
        ClientKey::from_pkcs8(&ClientKey::generate_pkcs8().unwrap())
            .unwrap()
            .with_kid("k1")
    }

    fn okta_claims() -> Value {
        json!({"iss": ISS, "aud": AUD, "sub": "alice@acme.example", "uid": "00u1alice",
               "cid": "0oaChat", "scp": ["agentd:triage"], "iat": NOW - 10, "exp": NOW + 600,
               "jti": "j1"})
    }

    fn generic_claims() -> Value {
        json!({"iss": ISS, "aud": [AUD], "sub": "00u1alice", "client_id": "0oaChat",
               "scope": "agentd:triage openid", "iat": NOW - 10, "exp": NOW + 600})
    }

    fn keys(k: &ClientKey) -> Value {
        let mut jwk = k.public_jwk();
        jwk["kid"] = json!("k1");
        json!({"keys": [jwk]})
    }

    fn go(cfg: &InboundIssuer, jwks: &Value, token: &str) -> Result<Verified, Refused> {
        check(cfg, &[AUD.to_string()], jwks, token, NOW)
    }

    fn signed(k: &ClientKey, header: Value, claims: &Value) -> String {
        k.sign_jwt(header, claims).unwrap()
    }

    fn why(r: Result<Verified, Refused>) -> String {
        match r {
            Ok(v) => panic!("accepted: {v:?}"),
            Err(e) => e.why().to_string(),
        }
    }

    /// An Okta custom-AS token — no `typ`, the person in `uid`, `cid` and
    /// `scp` — and an RFC 9068 one both pass, naming the person.
    #[test]
    fn a_token_of_either_profile_names_its_person() {
        let k = es();
        let v = go(&okta(), &keys(&k), &signed(&k, json!({}), &okta_claims())).unwrap();
        assert_eq!(
            (v.subject.as_str(), v.client.as_str(), v.user),
            ("00u1alice", "0oaChat", true)
        );
        assert_eq!(v.scopes, vec!["agentd:triage"]);
        assert_eq!(v.principal_id(), format!("user:oidc:{ISS}#00u1alice"));
        assert!(v.sid().starts_with(INBOUND_SID_PREFIX));
        let g = go(
            &generic(),
            &keys(&k),
            &signed(&k, json!({"typ": "at+jwt"}), &generic_claims()),
        )
        .unwrap();
        assert_eq!(g.subject, "00u1alice");
        assert_eq!(g.scopes, vec!["agentd:triage", "openid"]);
        // One handle per person and client, whatever token.
        let mut other = generic_claims();
        other["jti"] = json!("j2");
        let g2 = go(
            &generic(),
            &keys(&k),
            &signed(&k, json!({"typ": "application/at+jwt"}), &other),
        )
        .unwrap();
        assert_eq!(g.sid(), g2.sid());
    }

    /// Every algorithm the RFC lists verifies with its own key type: an RSA
    /// key, an Ed25519 key, a P-256 key — and none verifies another's.
    #[test]
    fn rs256_es256_and_eddsa_verify_with_their_own_keys() {
        let rsa = RsaClientKey::from_pem(include_str!("../../tests/fixtures/rsa2048-test-key.pem"))
            .unwrap()
            .with_kid("r1");
        let mut rjwk = rsa.public_jwk();
        rjwk["kid"] = json!("r1");
        let rs = rsa
            .sign_jwt(json!({"typ": "at+jwt"}), &generic_claims())
            .unwrap();
        assert!(go(&generic(), &json!({"keys": [rjwk]}), &rs).is_ok());
        // Ed25519: signed here with ring, its key an OKP JWK.
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let rng = ring::rand::SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ed = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let header = b64::url_nopad(br#"{"alg":"EdDSA","typ":"at+jwt","kid":"e1"}"#);
        let body = b64::url_nopad(generic_claims().to_string().as_bytes());
        let input = format!("{header}.{body}");
        let tok = format!(
            "{input}.{}",
            b64::url_nopad(ed.sign(input.as_bytes()).as_ref())
        );
        let ejwk = json!({"kty": "OKP", "crv": "Ed25519", "kid": "e1",
                          "x": b64::url_nopad(ed.public_key().as_ref())});
        assert!(go(&generic(), &json!({"keys": [ejwk.clone()]}), &tok).is_ok());
        // EdDSA is not in an issuer's default list.
        let default: InboundIssuer =
            serde_json::from_value(json!({"issuer": ISS, "clients": ["0oaChat"]})).unwrap();
        assert!(why(go(&default, &json!({"keys": [ejwk]}), &tok)).contains("not among"));
        // An ES256 key does not verify the RSA token.
        let k = es();
        let mut swapped = keys(&k);
        swapped["keys"][0]["kid"] = json!("r1");
        assert!(matches!(
            go(&generic(), &swapped, &rs),
            Err(Refused::Keys { .. })
        ));
    }

    /// A post-quantum issuer (RFC 9964): an ML-DSA-65 token verifies with
    /// the AKP key the issuer publishes, once the issuer's `algs` lists it;
    /// the same key under another ML-DSA level, a key with no `alg`, and a
    /// tampered token verify nothing.
    #[test]
    fn an_ml_dsa_token_verifies_with_the_issuers_akp_key() {
        let (mut jwk, sign) = crate::sec::mldsa::key_from_seed("ML-DSA-65", &[5u8; 32]);
        jwk["kid"] = json!("pq1");
        let header = b64::url_nopad(br#"{"alg":"ML-DSA-65","typ":"at+jwt","kid":"pq1"}"#);
        let body = b64::url_nopad(generic_claims().to_string().as_bytes());
        let input = format!("{header}.{body}");
        let tok = format!("{input}.{}", b64::url_nopad(&sign(input.as_bytes())));
        let pq: InboundIssuer = serde_json::from_value(
            json!({"issuer": ISS, "clients": ["0oaChat"], "algs": ["ML-DSA-65"]}),
        )
        .unwrap();
        assert!(go(&pq, &json!({"keys": [jwk.clone()]}), &tok).is_ok());
        // Not in the default list: an operator opts in per issuer.
        assert!(why(go(&generic(), &json!({"keys": [jwk.clone()]}), &tok)).contains("not among"));
        let mut other = jwk.clone();
        other["alg"] = json!("ML-DSA-87");
        assert!(go(&pq, &json!({"keys": [other]}), &tok).is_err());
        let mut no_alg = jwk.clone();
        no_alg.as_object_mut().unwrap().remove("alg");
        assert!(go(&pq, &json!({"keys": [no_alg]}), &tok).is_err());
        let tampered = format!(
            "{header}.{}.{}",
            b64::url_nopad(b"{}"),
            tok.rsplit('.').next().unwrap()
        );
        assert!(go(&pq, &json!({"keys": [jwk]}), &tampered).is_err());
    }

    /// The algorithm and key rules (T19): none and HMAC are refused before
    /// a key is looked at; a key the issuer did not publish, a `jku`/`jwk`
    /// header, a key of another `use` or `alg`, and an unknown `kid` verify
    /// nothing.
    #[test]
    fn none_hmac_and_foreign_keys_are_refused() {
        let k = es();
        let set = keys(&k);
        let claims = okta_claims();
        let body = b64::url_nopad(claims.to_string().as_bytes());
        let unsigned = format!("{}.{body}.", b64::url_nopad(br#"{"alg":"none"}"#));
        assert!(why(go(&okta(), &set, &unsigned)).contains("alg none"));
        let hs_in = format!(
            "{}.{body}",
            b64::url_nopad(br#"{"alg":"HS256","kid":"k1"}"#)
        );
        let mac = crate::sha::hmac_sha256(set.to_string().as_bytes(), hs_in.as_bytes());
        let hs = format!("{hs_in}.{}", b64::url_nopad(&mac));
        assert!(why(go(&okta(), &set, &hs)).contains("HMAC"));
        // Signed by a key the issuer never published, naming the issuer's
        // kid, its own public half riding in the header: the header is not
        // read, and the pinned key does not verify it.
        let evil = es();
        let header = json!({"jwk": evil.public_jwk(), "jku": "https://evil.example/keys",
                            "x5u": "https://evil.example/cert"});
        let forged = signed(&evil, header.clone(), &claims);
        assert!(why(go(&okta(), &set, &forged)).contains("does not verify"));
        // Under a kid the set lacks, nothing verifies.
        let stranger = es().with_kid("nope");
        assert!(matches!(
            go(&okta(), &set, &signed(&stranger, header, &claims)),
            Err(Refused::Keys { .. })
        ));
        let mut enc = set.clone();
        enc["keys"][0]["use"] = json!("enc");
        assert!(matches!(
            go(&okta(), &enc, &signed(&k, json!({}), &claims)),
            Err(Refused::Keys { .. })
        ));
        let mut other_alg = set.clone();
        other_alg["keys"][0]["alg"] = json!("RS256");
        assert!(matches!(
            go(&okta(), &other_alg, &signed(&k, json!({}), &claims)),
            Err(Refused::Keys { .. })
        ));
        let crit = signed(&k, json!({"crit": ["exp"]}), &claims);
        assert!(why(go(&okta(), &set, &crit)).contains("crit"));
        assert!(matches!(
            go(&okta(), &set, "a.b"),
            Err(Refused::Invalid { .. })
        ));
    }

    /// `typ` by profile: generic wants `at+jwt`; Okta takes none or
    /// `at+jwt`; neither takes another kind of JWT; a list takes what it
    /// names.
    #[test]
    fn typ_is_held_to_the_issuers_profile() {
        let k = es();
        let set = keys(&k);
        for typ in ["JWT", "oauth-id-jag+jwt", "logout+jwt", "dpop+jwt"] {
            let t = signed(&k, json!({"typ": typ}), &okta_claims());
            assert!(why(go(&okta(), &set, &t)).contains("typ"), "{typ}");
        }
        assert!(
            go(
                &okta(),
                &set,
                &signed(&k, json!({"typ": "at+jwt"}), &okta_claims())
            )
            .is_ok()
        );
        assert!(
            why(go(
                &generic(),
                &set,
                &signed(&k, json!({}), &generic_claims())
            ))
            .contains("typ")
        );
        let mut listed = generic();
        listed.typ = Some(TypRule::Any(vec!["JWT".into()]));
        assert!(
            go(
                &listed,
                &set,
                &signed(&k, json!({"typ": "JWT"}), &generic_claims())
            )
            .is_ok()
        );
        assert!(go(&listed, &set, &signed(&k, json!({}), &generic_claims())).is_err());
    }

    /// `iss`, `aud`, `exp`, `nbf`, `iat` and `max_token_age`.
    #[test]
    fn issuer_audience_and_times_are_checked() {
        let k = es();
        let set = keys(&k);
        let with = |f: &dyn Fn(&mut Value)| {
            let mut c = okta_claims();
            f(&mut c);
            go(&okta(), &set, &signed(&k, json!({}), &c))
        };
        assert!(why(with(&|c| c["iss"] = json!("https://acme.okta.com"))).contains("iss"));
        assert!(why(with(&|c| c["aud"] = json!("https://elsewhere.example"))).contains("aud"));
        assert!(why(with(&|c| c["exp"] = json!(NOW - 61))).contains("expired"));
        assert!(with(&|c| c["exp"] = json!(NOW - 30)).is_ok(), "within skew");
        assert!(
            why(with(&|c| {
                c.as_object_mut().unwrap().remove("exp");
            }))
            .contains("no exp")
        );
        assert!(why(with(&|c| c["nbf"] = json!(NOW + 300))).contains("nbf"));
        assert!(why(with(&|c| c["iat"] = json!(NOW + 300))).contains("future"));
        assert!(why(with(&|c| c["iat"] = json!(NOW - 7200))).contains("max_token_age"));
    }

    /// An ID token presented as an access token is refused with and without
    /// `typ`: its `aud` is a client, it carries a `nonce` or an `at_hash`,
    /// or it lacks the profile's client and scope claims.
    #[test]
    fn an_id_token_is_no_access_token() {
        let k = es();
        let set = keys(&k);
        let id_token = json!({"iss": ISS, "aud": "0oaChat", "sub": "00u1alice",
            "iat": NOW - 10, "exp": NOW + 600, "nonce": "n", "at_hash": "h"});
        for header in [json!({}), json!({"typ": "JWT"}), json!({"typ": "at+jwt"})] {
            assert!(
                go(&okta(), &set, &signed(&k, header.clone(), &id_token)).is_err(),
                "{header}"
            );
        }
        let mut c = okta_claims();
        c["aud"] = json!([AUD, "0oaChat"]);
        assert!(why(go(&okta(), &set, &signed(&k, json!({}), &c))).contains("aud names a client"));
        let mut c = okta_claims();
        c["nonce"] = json!("n");
        assert!(why(go(&okta(), &set, &signed(&k, json!({}), &c))).contains("ID token"));
        let mut c = okta_claims();
        c.as_object_mut().unwrap().remove("scp");
        assert!(why(go(&okta(), &set, &signed(&k, json!({}), &c))).contains("scp"));
        let mut c = okta_claims();
        c.as_object_mut().unwrap().remove("cid");
        assert!(why(go(&okta(), &set, &signed(&k, json!({}), &c))).contains("cid"));
    }

    /// A client not listed, and an `azp` naming another, are refused; a
    /// `client_credentials` token never names a user — refused, or an
    /// agent with `require_user_token: false`.
    #[test]
    fn clients_are_listed_and_a_clients_own_token_is_no_user() {
        let k = es();
        let set = keys(&k);
        let mut c = okta_claims();
        c["cid"] = json!("0oaOther");
        assert!(why(go(&okta(), &set, &signed(&k, json!({}), &c))).contains("not among"));
        let mut c = okta_claims();
        c["azp"] = json!("0oaOther");
        assert!(why(go(&okta(), &set, &signed(&k, json!({}), &c))).contains("azp"));
        // Okta's client_credentials: sub is the client, no uid.
        let cc = json!({"iss": ISS, "aud": AUD, "sub": "0oaChat", "cid": "0oaChat",
            "scp": ["agentd:triage"], "iat": NOW - 10, "exp": NOW + 600});
        assert!(why(go(&okta(), &set, &signed(&k, json!({}), &cc))).contains("client alone"));
        let mut agents = okta();
        agents.require_user_token = Some(false);
        let v = go(&agents, &set, &signed(&k, json!({}), &cc)).unwrap();
        assert!(!v.user);
        assert_eq!(v.principal_id(), format!("agent:oidc:{ISS}#0oaChat"));
        // sub_profile says so.
        let mut sp = cc.clone();
        sp["sub_profile"] = json!("user");
        sp["uid"] = json!("00u1alice");
        assert!(go(&okta(), &set, &signed(&k, json!({}), &sp)).unwrap().user);
    }

    /// The tenant claim, and an `act` chain recorded within its depth and
    /// refused beyond it.
    #[test]
    fn the_tenant_and_the_act_chain() {
        let k = es();
        let set = keys(&k);
        let mut t = okta();
        t.tenant_claim = Some("tid".into());
        let mut c = okta_claims();
        assert!(why(go(&t, &set, &signed(&k, json!({}), &c))).contains("tid"));
        c["tid"] = json!("acme");
        c["act"] = json!({"sub": "agent-a", "act": {"sub": "agent-b"}});
        let v = go(&t, &set, &signed(&k, json!({}), &c)).unwrap();
        assert_eq!(v.tenant.as_deref(), Some("acme"));
        assert_eq!(v.act, vec!["agent-a", "agent-b"]);
        // One subject in two tenants is two people: their principals, and
        // so their tasks and conversations, are apart.
        assert_eq!(v.principal_id(), format!("user:oidc:{ISS}#acme/00u1alice"));
        c["tid"] = json!("globex");
        let other = go(&t, &set, &signed(&k, json!({}), &c)).unwrap();
        assert_eq!(other.subject, v.subject);
        assert_ne!(other.principal_id(), v.principal_id());
        assert_ne!(other.sid(), v.sid());
        c["act"] = json!({"sub": "a", "act": {"sub": "b", "act": {"sub": "c"}}});
        assert!(why(go(&t, &set, &signed(&k, json!({}), &c))).contains("max_chain_depth"));
    }

    /// The card declares an issuer exactly while its tokens can pass: once
    /// its key set is older than a check takes, the scheme goes with it.
    #[test]
    fn the_card_names_an_issuer_while_its_keys_check_tokens() {
        use crate::obs::log::{Comp, Level, LogCtx, Logger};
        let settings: Settings = serde_json::from_value(json!({"a2a": {
            "resource": AUD, "inbound_tokens": [{"issuer": ISS, "profile": "okta", "clients": ["0oaChat"]}]}}))
        .unwrap();
        let log = Logger::new(
            LogCtx {
                run_id: "r".into(),
                agent_id: "0".into(),
                agent_path: "0".into(),
                comp: Comp::Supervisor,
                pid: 1,
                trace_id: None,
                span_id: None,
                parent_span_id: None,
                trace_flags: None,
            },
            Level::Error,
        );
        let inbound = Inbound::build(&settings, &log).unwrap();
        assert!(inbound.schemes().is_empty(), "nothing loaded yet");
        let k = es();
        let load = |at: u64| {
            let mut st = inbound.issuers[0].state.lock().unwrap();
            st.meta = Some(Meta {
                url: format!("{ISS}/.well-known/oauth-authorization-server"),
                authorization_endpoint: Some(format!("{ISS}/v1/authorize")),
                token_endpoint: Some(format!("{ISS}/v1/token")),
                device_authorization_endpoint: None,
                jwks_uri: Some(format!("{ISS}/v1/keys")),
                pkce_s256: true,
            });
            st.jwks = Some(keys(&k));
            st.fetched_ms = at;
        };
        load(now_ms());
        assert_eq!(inbound.schemes().len(), 1);
        load(now_ms() - JWKS_TTL_MS - 1);
        assert!(inbound.schemes().is_empty(), "stale keys check nothing");
        let token = signed(&k, json!({}), &okta_claims());
        assert!(matches!(
            inbound.verify(&token, For::Listener),
            Err(Refused::Keys { .. })
        ));
    }

    /// A scope covers a skill its entry names; with no mapping every skill
    /// is covered.
    #[test]
    fn scopes_cover_the_skills_they_name() {
        assert!(skill_matches("workflow:tri*", "workflow:triage"));
        assert!(!skill_matches("workflow:tri*", "workflow:deploy"));
        assert!(skill_matches("conversation", "conversation"));
        assert!(!skill_matches("command:status", "command:admin.drain"));
    }

    // ---- invocation assertions (RFC 0058 §3) -----------------------------

    const PLATFORM: &str = "forge/invocation-token";
    const APP: &str = "ari:cloud:ecosystem::app/8db3";

    /// A platform's assertion issuer, as §3's example configures it.
    fn platform() -> InboundIssuer {
        serde_json::from_value(json!({"issuer": PLATFORM, "profile": "assertion",
            "jwks_uri": "https://keys.example.net/.well-known/jwks.json", "audiences": [APP],
            "tenant_claim": "/app/installationId", "subject_claim": "/principal",
            "require_user_token": false, "max_token_age": "5m"}))
        .unwrap()
    }

    /// A per-request assertion: no client, no scope, the tenant and the
    /// person in nested claims, a life of a minute.
    fn platform_claims() -> Value {
        json!({"iss": PLATFORM, "aud": APP, "principal": "557058:alice",
               "app": {"installationId": "inst-1", "apiBaseUrl": "https://api.example/ex/1"},
               "context": {"cloudId": "c-1"}, "iat": NOW - 5, "exp": NOW + 55, "jti": "f1"})
    }

    fn pgo(cfg: &InboundIssuer, jwks: &Value, token: &str) -> Result<Verified, Refused> {
        check(cfg, &cfg.audiences(None), jwks, token, NOW)
    }

    fn rsa() -> (RsaClientKey, Value) {
        let rsa = RsaClientKey::from_pem(include_str!("../../tests/fixtures/rsa2048-test-key.pem"))
            .unwrap()
            .with_kid("r1");
        let mut jwk = rsa.public_jwk();
        jwk["kid"] = json!("r1");
        (rsa, json!({"keys": [jwk]}))
    }

    /// An RS256 and an ES256 assertion both pass with no client and no
    /// scope: a person in a tenant, or with no person the tenant itself.
    #[test]
    fn an_assertion_names_a_person_in_a_tenant_or_the_tenant() {
        let (r, rset) = rsa();
        let v = pgo(
            &platform(),
            &rset,
            &r.sign_jwt(json!({"typ": "JWT"}), &platform_claims())
                .unwrap(),
        )
        .unwrap();
        assert!(v.assertion && v.user);
        assert_eq!(
            (v.subject.as_str(), v.tenant.as_deref(), v.client.as_str()),
            ("557058:alice", Some("inst-1"), "")
        );
        assert!(v.scopes.is_empty());
        assert_eq!(
            v.principal_id(),
            format!("user:assertion:{PLATFORM}#inst-1/557058:alice")
        );
        assert_eq!(v.typed().source, Source::Assertion);
        assert_eq!(v.typed().client, None);
        assert_eq!(v.jti.as_deref(), Some("f1"));
        // ES256, no typ, no person: the tenant is the caller.
        let k = es();
        let mut c = platform_claims();
        c.as_object_mut().unwrap().remove("principal");
        let agent = pgo(&platform(), &keys(&k), &signed(&k, json!({}), &c)).unwrap();
        assert!(!agent.user);
        assert_eq!(agent.subject, "");
        assert_eq!(
            agent.principal_id(),
            format!("agent:assertion:{PLATFORM}#inst-1")
        );
        // A fresh assertion for the same tenant is the same caller; another
        // tenant is another.
        let mut again = c.clone();
        again["jti"] = json!("f2");
        let same = pgo(&platform(), &keys(&k), &signed(&k, json!({}), &again)).unwrap();
        assert_eq!(same.sid(), agent.sid());
        assert_eq!(same.principal_id(), agent.principal_id());
        let mut other = c.clone();
        other["app"]["installationId"] = json!("inst-2");
        let other = pgo(&platform(), &keys(&k), &signed(&k, json!({}), &other)).unwrap();
        assert_ne!(other.sid(), agent.sid());
        assert_ne!(other.principal_id(), agent.principal_id());
    }

    /// §3's rules one by one, each refusing: typ, algorithms, crit, keys
    /// named in the header, iss, aud, exp, nbf, iat, the lifetime, the
    /// tenant and the person.
    #[test]
    fn every_assertion_rule_refuses() {
        let k = es();
        let set = keys(&k);
        let cfg = platform();
        let with = |f: &dyn Fn(&mut Value)| {
            let mut c = platform_claims();
            f(&mut c);
            pgo(&cfg, &set, &signed(&k, json!({}), &c))
        };
        assert!(with(&|_| {}).is_ok());
        // typ: an access token is no assertion; another kind of JWT neither.
        for typ in [
            "at+jwt",
            "application/at+jwt",
            "oauth-id-jag+jwt",
            "dpop+jwt",
        ] {
            let t = signed(&k, json!({"typ": typ}), &platform_claims());
            assert!(why(pgo(&cfg, &set, &t)).contains("assertion's"), "{typ}");
        }
        assert!(
            pgo(
                &cfg,
                &set,
                &signed(&k, json!({"typ": "JWT"}), &platform_claims())
            )
            .is_ok()
        );
        // Configured, the list decides — at+jwt included when it is listed.
        let mut listed = platform();
        listed.typ = Some(TypRule::Any(vec!["at+jwt".into()]));
        let at = signed(&k, json!({"typ": "at+jwt"}), &platform_claims());
        assert!(pgo(&listed, &set, &at).is_ok());
        assert!(pgo(&listed, &set, &signed(&k, json!({}), &platform_claims())).is_err());
        let mut none = platform();
        none.typ = Some(TypRule::None);
        let jwt = signed(&k, json!({"typ": "JWT"}), &platform_claims());
        assert!(why(pgo(&none, &set, &jwt)).contains("typ"));
        // none and HMAC, before a key is looked at.
        let body = b64::url_nopad(platform_claims().to_string().as_bytes());
        let unsigned = format!("{}.{body}.", b64::url_nopad(br#"{"alg":"none"}"#));
        assert!(why(pgo(&cfg, &set, &unsigned)).contains("alg none"));
        let hs_in = format!("{}.{body}", b64::url_nopad(br#"{"alg":"HS256"}"#));
        let mac = crate::sha::hmac_sha256(set.to_string().as_bytes(), hs_in.as_bytes());
        let hs = format!("{hs_in}.{}", b64::url_nopad(&mac));
        assert!(why(pgo(&cfg, &set, &hs)).contains("HMAC"));
        // An algorithm the issuer does not list.
        let mut rs_only = platform();
        rs_only.algs = vec!["RS256".into()];
        assert!(
            why(pgo(
                &rs_only,
                &set,
                &signed(&k, json!({}), &platform_claims())
            ))
            .contains("not among")
        );
        // crit.
        let crit = signed(&k, json!({"crit": ["exp"]}), &platform_claims());
        assert!(why(pgo(&cfg, &set, &crit)).contains("crit"));
        // A key in the header is never read; the pinned set does not verify
        // another key's signature.
        let evil = es();
        let forged = signed(
            &evil,
            json!({"jwk": evil.public_jwk(), "jku": "https://evil.example/keys"}),
            &platform_claims(),
        );
        assert!(why(pgo(&cfg, &set, &forged)).contains("does not verify"));
        // iss, byte for byte.
        assert!(why(with(&|c| c["iss"] = json!("forge/invocation-token/"))).contains("iss"));
        // aud: one of the issuer's own; a URL that is no audience of it is not.
        assert!(why(with(&|c| c["aud"] = json!("https://agentd.example"))).contains("aud"));
        assert!(with(&|c| c["aud"] = json!(["x", APP])).is_ok());
        // exp is required; past the skew it has expired.
        assert!(
            why(with(&|c| {
                c.as_object_mut().unwrap().remove("exp");
            }))
            .contains("no exp")
        );
        assert!(why(with(&|c| c["exp"] = json!(NOW - 61))).contains("expired"));
        // nbf and iat, when present.
        assert!(why(with(&|c| c["nbf"] = json!(NOW + 300))).contains("nbf"));
        assert!(with(&|c| c["nbf"] = json!(NOW - 5)).is_ok());
        assert!(why(with(&|c| c["iat"] = json!(NOW + 300))).contains("future"));
        assert!(why(with(&|c| c["iat"] = json!("yesterday"))).contains("NumericDate"));
        // The lifetime: exp − iat, or exp − now without iat, at most 5m.
        assert!(
            why(with(&|c| {
                c["iat"] = json!(NOW - 10);
                c["exp"] = json!(NOW + 300);
            }))
            .contains("max_token_age")
        );
        assert!(
            why(with(&|c| {
                c.as_object_mut().unwrap().remove("iat");
                c["exp"] = json!(NOW + 600);
            }))
            .contains("max_token_age")
        );
        assert!(
            with(&|c| {
                c.as_object_mut().unwrap().remove("iat");
            })
            .is_ok(),
            "no iat: counted from now"
        );
        // The tenant: required, a non-empty string.
        assert!(
            why(with(&|c| {
                c["app"].as_object_mut().unwrap().remove("installationId");
            }))
            .contains("tenant")
        );
        assert!(why(with(&|c| c["app"]["installationId"] = json!(7))).contains("tenant"));
        assert!(why(with(&|c| c["app"]["installationId"] = json!(""))).contains("tenant"));
        // The person: a claim that is there names someone, or is refused.
        assert!(why(with(&|c| c["principal"] = json!(""))).contains("non-empty"));
        assert!(why(with(&|c| c["principal"] = json!({"id": "x"}))).contains("non-empty"));
        assert!(!with(&|c| c["principal"] = Value::Null).unwrap().user);
        // require_user_token, the default: no person is refused.
        let mut people = platform();
        people.require_user_token = None;
        let mut c = platform_claims();
        c.as_object_mut().unwrap().remove("principal");
        assert!(why(pgo(&people, &set, &signed(&k, json!({}), &c))).contains("require_user_token"));
        assert!(pgo(&people, &set, &signed(&k, json!({}), &platform_claims())).is_ok());
    }

    /// A claim is a top-level name or an RFC 6901 pointer, `~1` and `~0`
    /// escaped — in every profile.
    #[test]
    fn claims_are_read_by_name_or_json_pointer() {
        let c = json!({"sub": "s", "a/b": {"c~d": "x"}, "org": {"id": "acme"}, "n": null});
        assert_eq!(claim_str(&c, "sub"), Some("s"));
        assert_eq!(claim_str(&c, "/sub"), Some("s"));
        assert_eq!(claim_str(&c, "/a~1b/c~0d"), Some("x"));
        assert_eq!(claim_str(&c, "/org/id"), Some("acme"));
        assert_eq!(claim_str(&c, "/org"), None, "an object is no string");
        assert!(claim_at(&c, "n").is_none(), "null is absent");
        assert!(claim_at(&c, "/missing/x").is_none());
        // An access token's tenant by pointer.
        let k = es();
        let mut t = okta();
        t.tenant_claim = Some("/org/id".into());
        let mut claims = okta_claims();
        claims["org"] = json!({"id": "acme"});
        let v = go(&t, &keys(&k), &signed(&k, json!({}), &claims)).unwrap();
        assert_eq!(v.tenant.as_deref(), Some("acme"));
        assert!(!v.assertion);
        assert_eq!(v.principal_id(), format!("user:oidc:{ISS}#acme/00u1alice"));
    }

    fn quiet_log() -> Logger {
        use crate::obs::log::{Comp, Level, LogCtx};
        Logger::new(
            LogCtx {
                run_id: "r".into(),
                agent_id: "0".into(),
                agent_path: "0".into(),
                comp: Comp::Supervisor,
                pid: 1,
                trace_id: None,
                span_id: None,
                parent_span_id: None,
                trace_flags: None,
            },
            Level::Error,
        )
    }

    /// An assertion issuer is on the card as a bearer JWT scheme once its
    /// pinned keys are loaded — never in the RFC 9728 metadata — and its
    /// tokens start a webhook only for the webhook's audience, once per
    /// `jti`.
    #[test]
    fn an_assertion_issuer_on_the_card_and_at_a_webhook() {
        let settings: Settings = serde_json::from_value(json!({"a2a": {
            "resource": AUD,
            "inbound_tokens": [
                {"issuer": ISS, "profile": "okta", "clients": ["0oaChat"]},
                {"issuer": PLATFORM, "profile": "assertion", "name": "platform",
                 "jwks_uri": "https://keys.example.net/jwks.json", "audiences": [APP],
                 "tenant_claim": "/app/installationId", "subject_claim": "/principal",
                 "require_user_token": false}]}}))
        .unwrap();
        let inbound = Inbound::build(&settings, &quiet_log()).unwrap();
        let meta = inbound.resource_metadata("agentd");
        assert_eq!(meta["authorization_servers"], json!([ISS]), "{meta}");
        assert!(inbound.has_access_issuer());
        assert!(inbound.schemes().is_empty(), "no keys yet");
        let k = es();
        {
            let mut st = inbound.issuers[1].state.lock().unwrap();
            st.jwks = Some(keys(&k));
            st.fetched_ms = now_ms();
        }
        assert_eq!(
            inbound.schemes(),
            vec![Scheme {
                name: "platform".into(),
                kind: SchemeKind::Assertion
            }]
        );
        // The listener's audience is the issuer's own.
        let now = now_ms() / 1000;
        let mut c = platform_claims();
        c["iat"] = json!(now - 5);
        c["exp"] = json!(now + 55);
        let listener = signed(&k, json!({}), &c);
        assert!(inbound.verify(&listener, For::Listener).is_ok());
        // A webhook: its own audience, a jti, once.
        let hook = For::Webhook {
            audience: "https://agentd.example/hooks/install",
            max_lifetime: Duration::from_secs(300),
        };
        assert!(why(inbound.verify(&listener, hook)).contains("aud"));
        c["aud"] = json!("https://agentd.example/hooks/install");
        let delivery = signed(&k, json!({}), &c);
        assert!(inbound.verify(&delivery, hook).is_ok());
        assert!(why(inbound.verify(&delivery, hook)).contains("presented before"));
        c.as_object_mut().unwrap().remove("jti");
        assert!(why(inbound.verify(&signed(&k, json!({}), &c), hook)).contains("jti"));
        // Every issuer an assertion issuer: no metadata at all.
        let only: Settings = serde_json::from_value(json!({"a2a": {"inbound_tokens": [
            {"issuer": PLATFORM, "profile": "assertion", "jwks_uri": "https://k.example/j",
             "audiences": [APP], "tenant_claim": "tid"}]}}))
        .unwrap();
        assert!(
            !Inbound::build(&only, &quiet_log())
                .unwrap()
                .has_access_issuer()
        );
    }
}
