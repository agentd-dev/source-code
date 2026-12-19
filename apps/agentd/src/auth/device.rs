// SPDX-License-Identifier: AGPL-3.0-only
//! Daemon-side consumption of an `auth:` provider: build the transport
//! [`RequestSigner`](crate::mcp::http::RequestSigner) for an endpoint from its
//! [`AuthSpec`] plus the cached token.
//!
//! An **interactive** (device / authorization-code) token comes from the file
//! cache written by `agentd --login`; it is held in memory and refreshed with
//! the cached refresh token when it nears expiry — so a long-lived daemon keeps
//! a live bearer without re-prompting a human. A refresh is written back to
//! the cache before it is used, the rotated refresh token with it, so a
//! restart renews from the token the server last issued; it is made under
//! the cache's lock for the target, so the processes and connections that
//! share a login renew it once; and a target the cache no longer holds —
//! logged out — is not renewed. A record names the authorization server it
//! came from — its issuer, or its token endpoint where the block names no
//! issuer — and is never used or renewed under another. A
//! **client-credentials** provider asks the token endpoint for the client's
//! own token, with the client's authentication, and holds it in memory; a
//! **static** provider resolves a `{{secret:…}}` per request. A client that
//! is agentd's Client ID Metadata Document (RFC 0052) is presented only to an
//! issuer whose metadata advertises it.
//!
//! Building a signer reads the block and the login cache and dials nothing:
//! an `issuer` is asked for its endpoints by the first request that needs
//! them. A credential the signer cannot produce — none cached, expired with no
//! refresh token, an issuer or a token endpoint that does not answer, a secret
//! that does not resolve — fails that request unsent, and the next request
//! tries again: a login made while the daemon runs is picked up then.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::auth::cache::{self, CachedCred};
use crate::auth::oauth2::{self, OAuth2Params};
use crate::auth::report;
use crate::config::AuthSpec;

/// Refresh a token this many ms before its advertised expiry.
const REFRESH_SKEW_MS: u64 = 60_000;

/// The OAuth2 request params of one `auth:` block: pinned by the block, or
/// discovered from its `issuer` — or, on an MCP server's block that names
/// neither an `issuer` nor a `token_url`, from the authorization server the
/// server's RFC 9728 metadata names — by the first request that needs them,
/// and by each one after, until discovery succeeds: so an issuer that is down
/// when the connection is built leaves its requests failing, not
/// unauthenticated, until it answers.
pub struct Endpoints {
    auth: AuthSpec,
    timeout: Duration,
    resolved: Mutex<Option<OAuth2Params>>,
    /// The authorization server a cached record must have come from: the
    /// block's `issuer`, else its `token_url`
    /// ([`OAuth2Params::authorization_server`]); `None` until RFC 9728
    /// discovery names it.
    server: Option<String>,
}

impl Endpoints {
    /// The block's endpoints, without dialing: `client_id`, and a
    /// `token_url`, an `issuer` or an MCP server to ask, are what it must
    /// name.
    pub fn new(auth: &AuthSpec, timeout: Duration) -> Result<Endpoints, String> {
        if auth.client_id.is_none() {
            return Err("auth.client_id is required for oauth2".into());
        }
        let server = auth.issuer.clone().or_else(|| auth.token_url.clone());
        if server.is_none() && auth.protected_resource.is_none() {
            return Err("auth.token_url is required (or set auth.issuer)".into());
        }
        Ok(Endpoints {
            auth: auth.clone(),
            timeout,
            resolved: Mutex::new(None),
            server,
        })
    }

    /// Endpoints already known: nothing is discovered.
    pub fn pinned(params: OAuth2Params) -> Endpoints {
        Endpoints {
            auth: AuthSpec::default(),
            timeout: Duration::ZERO,
            server: Some(params.authorization_server().to_string()),
            resolved: Mutex::new(Some(params)),
        }
    }

    /// The authorization server a token must have come from: the block's,
    /// or — discovered by the first request — the one the MCP server's RFC
    /// 9728 metadata names.
    pub fn server(&self) -> Result<String, String> {
        match &self.server {
            Some(s) => Ok(s.clone()),
            None => Ok(self.params()?.authorization_server().to_string()),
        }
    }

    /// The params, discovering them from the issuer when the block does not
    /// pin a `token_url` and no discovery has succeeded yet.
    pub fn params(&self) -> Result<OAuth2Params, String> {
        if let Some(p) = self
            .resolved
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            return Ok(p.clone());
        }
        let p = crate::auth::login::resolve_params(
            &self.auth,
            self.auth.token_url.is_none(),
            self.timeout,
        )?;
        *self.resolved.lock().unwrap_or_else(|e| e.into_inner()) = Some(p.clone());
        Ok(p)
    }
}

/// A refreshing access-token source for one login target, seeded from the
/// file cache.
pub struct TokenSource {
    endpoints: Endpoints,
    target: String,
    dir: PathBuf,
    timeout: Duration,
    cache: Mutex<Option<CachedCred>>,
    /// A refresh memory holds that the login cache does not yet: its write
    /// failed. Every request retries the write before anything else, and
    /// fails while it does, so a rotated refresh token is never used before
    /// it is kept.
    unsaved: Mutex<bool>,
    /// The instant before which the token endpoint asked for no refresh (a
    /// `429` or `503` with `Retry-After`).
    not_before: Mutex<Option<Instant>>,
    /// How many step-ups each scope set has been asked for, so a server that
    /// keeps challenging is answered a bounded number of times.
    step_ups: Mutex<std::collections::BTreeMap<String, u32>>,
}

/// The step-ups one scope set is asked for, at most, in a process's life
/// (MCP: retry "no more than a few times").
const STEP_UP_ATTEMPTS: u32 = 2;

impl TokenSource {
    /// The credential `target` names in the login cache at `dir`, refreshed
    /// through `endpoints`.
    pub fn new(endpoints: Endpoints, target: &str, dir: PathBuf, timeout: Duration) -> TokenSource {
        let seed = cache::load_file(&dir, target);
        TokenSource {
            endpoints,
            target: target.to_string(),
            dir,
            timeout,
            cache: Mutex::new(seed),
            unsaved: Mutex::new(false),
            not_before: Mutex::new(None),
            step_ups: Mutex::new(Default::default()),
        }
    }

    /// A currently-valid access token. One within [`REFRESH_SKEW_MS`] of
    /// expiry is refreshed with the refresh token the login cache holds,
    /// under the cache's lock for the target. When memory holds none that is
    /// usable the login cache is read again first, so a login made since the
    /// last call is picked up without a reload. A target the cache holds no
    /// record for — never logged in, or logged out since — fails the
    /// request: a logout reaches a running process at its next renewal.
    pub fn bearer(&self) -> Result<String, String> {
        self.keep_unsaved()?;
        if let Some(access) = self.usable(cache::now_ms()) {
            return Ok(access);
        }
        let login = format!("run `agentd --login {}`", self.target);
        match cache::load_file(&self.dir, &self.target) {
            None => return Err(format!("no cached credential — {login}")),
            Some(file) => self.same_server(&file, &login)?,
        }
        let _held = cache::lock_file(&self.dir, &self.target, self.timeout)?;
        // Another request, here or in another process, may have renewed it
        // while this one waited.
        if let Some(access) = self.usable(cache::now_ms()) {
            return Ok(access);
        }
        // The login cache's refresh token, never memory's: every refresh
        // writes its rotation back there under this lock before using it, so
        // the cache holds the newest, and one the cache no longer holds was
        // logged out of.
        let Some(file) = cache::load_file(&self.dir, &self.target) else {
            return Err(format!("no cached credential — {login}"));
        };
        self.same_server(&file, &login)?;
        let rt = file
            .refresh_token
            .ok_or_else(|| format!("cached token expired with no refresh token — {login}"))?;
        if let Some(at) = *self.not_before.lock().unwrap_or_else(|e| e.into_inner()) {
            let left = at.saturating_duration_since(Instant::now());
            if !left.is_zero() {
                return Err(format!(
                    "the token endpoint asked for no request for {}s more; the token is renewed after that",
                    left.as_secs().max(1)
                ));
            }
        }
        let params = self.endpoints.params()?;
        let toks = match oauth2::refresh(&params, &rt, self.timeout) {
            Ok(t) => t,
            Err(e) => {
                if let Some(wait) = e.retry_after {
                    *self.not_before.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(Instant::now() + wait.min(crate::net::http::RETRY_AFTER_MAX));
                }
                return Err(e.message);
            }
        };
        let mut cred = CachedCred {
            authorization_server: file.authorization_server,
            step_up: file.step_up,
            ..crate::auth::login::refreshed_cred(&toks, &rt)
        };
        // A response without `scope` was granted what the refresh asked for.
        if cred.scope.is_none() {
            cred.scope = file.scope;
        }
        let access = cred.access_token.clone();
        // Kept before it is used: a rotated refresh token memory alone held
        // would die with the process, and the one the cache still names is
        // spent. A write that fails leaves the refresh in memory, unused,
        // until a later request keeps it.
        let kept = cache::store_file(&self.dir, &self.target, &cred);
        *self.cache.lock().unwrap_or_else(|e| e.into_inner()) = Some(cred);
        if let Err(e) = kept {
            *self.unsaved.lock().unwrap_or_else(|e| e.into_inner()) = true;
            return Err(format!(
                "the renewed token could not be kept in the login cache: {e}"
            ));
        }
        Ok(access)
    }

    /// Why only a person signing in again gives this target a token, when
    /// that is so: the login cache holds no record for it, or one another
    /// authorization server issued, or one past its life with no refresh
    /// token, or the authorization server refused its refresh token
    /// (`invalid_grant`). `None` when a token is at hand, and when one is
    /// missing for a reason a later try may not meet — an issuer or a token
    /// endpoint that does not answer, a renewal the server asked to wait for.
    pub fn wants_login(&self) -> Option<String> {
        let err = self.bearer().err()?;
        // The server a record must have come from is not known yet (its
        // discovery did not answer): nothing is said about the record.
        self.endpoints.server().ok()?;
        let Some(file) = cache::load_file(&self.dir, &self.target) else {
            return Some(err);
        };
        if self.same_server(&file, "").is_err()
            || (file.refresh_token.is_none() && !file.valid_at(cache::now_ms(), REFRESH_SKEW_MS))
            || err.contains("invalid_grant")
        {
            return Some(err);
        }
        None
    }

    /// A `403 insufficient_scope` challenge asked for `wanted` (MCP's step-up
    /// authorization flow): renew the token for the union of the scopes it
    /// holds and `wanted`, and say whether the request should be sent again
    /// with the new one. Nothing is asked when the token already holds
    /// `wanted` — the server is inconsistent, and another token would not
    /// change its answer — nor more than [`STEP_UP_ATTEMPTS`] times for one
    /// union. A renewal the authorization server refuses records the union
    /// in the login cache, so the next `agentd --login` asks for it.
    pub fn step_up(&self, wanted: &[String]) -> bool {
        let held = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .or_else(|| cache::load_file(&self.dir, &self.target));
        let mut union: Vec<String> = match held.as_ref().and_then(|c| c.scope.as_deref()) {
            Some(granted) => granted.split_whitespace().map(str::to_string).collect(),
            None => self.endpoints.auth.scopes.clone(),
        };
        let before = union.len();
        for w in wanted {
            if !union.contains(w) {
                union.push(w.clone());
            }
        }
        if union.len() == before {
            return false;
        }
        let mut key: Vec<&str> = union.iter().map(String::as_str).collect();
        key.sort_unstable();
        {
            let mut asked = self.step_ups.lock().unwrap_or_else(|e| e.into_inner());
            let n = asked.entry(key.join(" ")).or_default();
            if *n >= STEP_UP_ATTEMPTS {
                return false;
            }
            *n += 1;
        }
        let Ok(_held) = cache::lock_file(&self.dir, &self.target, self.timeout) else {
            return false;
        };
        let Some(file) = cache::load_file(&self.dir, &self.target) else {
            return false;
        };
        if self.same_server(&file, "").is_err() {
            return false;
        }
        let renewed = match (&file.refresh_token, self.endpoints.params()) {
            (Some(rt), Ok(params)) => {
                oauth2::refresh_scoped(&params, rt, Some(&union), self.timeout)
                    .ok()
                    .map(|t| (t, rt.clone()))
            }
            _ => None,
        };
        let Some((toks, rt)) = renewed else {
            // The login asks for these next time.
            let mut kept = file;
            for w in &union[before..] {
                if !kept.step_up.contains(w) {
                    kept.step_up.push(w.clone());
                }
            }
            let _ = cache::store_file(&self.dir, &self.target, &kept);
            return false;
        };
        let mut cred = CachedCred {
            authorization_server: file.authorization_server,
            ..crate::auth::login::refreshed_cred(&toks, &rt)
        };
        if cred.scope.is_none() {
            cred.scope = Some(union.join(" "));
        }
        let kept = cache::store_file(&self.dir, &self.target, &cred);
        *self.cache.lock().unwrap_or_else(|e| e.into_inner()) = Some(cred);
        if kept.is_err() {
            *self.unsaved.lock().unwrap_or_else(|e| e.into_inner()) = true;
        }
        true
    }

    /// Refuse a record that did not come from the block's authorization
    /// server, or does not say where it came from: its tokens are never
    /// presented to, or renewed at, a server that did not issue them.
    fn same_server(&self, c: &CachedCred, login: &str) -> Result<(), String> {
        let want = &self.endpoints.server()?;
        match c.authorization_server.as_deref() {
            Some(from) if from == want => Ok(()),
            Some(from) => Err(format!(
                "the cached credential was issued by {from}, not by this block's authorization server ({want}) — {login}"
            )),
            None => Err(format!(
                "the cached credential does not name the authorization server that issued it, so it is not presented to {want} — {login}"
            )),
        }
    }

    /// The access token memory or the login cache holds, if it is good at
    /// `now` with [`REFRESH_SKEW_MS`] of headroom and came from the block's
    /// authorization server; a good one in the cache is adopted.
    fn usable(&self, now: u64) -> Option<String> {
        let good =
            |c: &CachedCred| c.valid_at(now, REFRESH_SKEW_MS) && self.same_server(c, "").is_ok();
        let mut held = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = held.as_ref().filter(|c| good(c)) {
            return Some(c.access_token.clone());
        }
        let file = cache::load_file(&self.dir, &self.target)?;
        if !good(&file) {
            return None;
        }
        let access = file.access_token.clone();
        *held = Some(file);
        Some(access)
    }

    /// Write a refresh memory holds unkept to the login cache, or fail. One
    /// whose target the cache no longer holds is dropped, not written: a
    /// logout made since is not undone.
    fn keep_unsaved(&self) -> Result<(), String> {
        if !*self.unsaved.lock().unwrap_or_else(|e| e.into_inner()) {
            return Ok(());
        }
        let _held = cache::lock_file(&self.dir, &self.target, self.timeout)?;
        let mut unsaved = self.unsaved.lock().unwrap_or_else(|e| e.into_inner());
        if !*unsaved {
            return Ok(());
        }
        let held = self.cache.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if cache::load_file(&self.dir, &self.target).is_none() {
            *self.cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
        } else if let Some(cred) = held {
            cache::store_file(&self.dir, &self.target, &cred).map_err(|e| {
                format!("the renewed token could not be kept in the login cache: {e}")
            })?;
        }
        *unsaved = false;
        Ok(())
    }
}

/// A transport signer that injects a refreshing `Authorization: Bearer …`.
/// A token it cannot produce fails the request unsent, naming the target and
/// the login that would fix it, rather than letting it go out without one.
pub struct BearerSigner {
    source: Arc<TokenSource>,
}
impl crate::mcp::http::RequestSigner for BearerSigner {
    fn sign(
        &self,
        _m: &str,
        _a: &str,
        _p: &str,
        _b: &[u8],
    ) -> Result<Vec<(String, String)>, String> {
        let tok = report::outcome(&self.source.target, self.source.bearer())?;
        Ok(vec![("Authorization".to_string(), format!("Bearer {tok}"))])
    }

    /// A `403` whose challenge is `insufficient_scope` with the scopes it
    /// needs: step up ([`TokenSource::step_up`]) and send again with the
    /// new token, when the authorization server gave one.
    fn on_response(&self, resp: &crate::mcp::http::AuthResponse, _authority: &str) -> bool {
        let Some(c) = resp
            .www_authenticate
            .as_deref()
            .and_then(|h| crate::mcp::http::Challenge::parse(resp.status, h))
        else {
            return false;
        };
        if resp.status != 403 || c.error.as_deref() != Some("insufficient_scope") {
            return false;
        }
        let wanted: Vec<String> = c
            .scope
            .as_deref()
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_string)
            .collect();
        !wanted.is_empty() && self.source.step_up(&wanted)
    }
}

/// The client-credentials grant behind an `auth:` block: the client's own
/// token, asked of the token endpoint — discovered from `issuer` by the first
/// request when the block does not pin it — with the client's authentication,
/// a secret or a `private_key_jwt` assertion, and held in memory until it
/// nears expiry: [`REFRESH_SKEW_MS`] before it, or halfway through a
/// lifetime shorter than twice that.
pub struct ClientCredentialsSigner {
    endpoints: Endpoints,
    target: String,
    timeout: Duration,
    /// The token held, and the instant (ms) a request asks for a new one.
    held: Mutex<Option<(String, u64)>>,
}

impl ClientCredentialsSigner {
    fn bearer(&self) -> Result<String, String> {
        if let Some((access, _)) = self
            .held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|(_, renew_at)| cache::now_ms() < *renew_at)
        {
            return Ok(access.clone());
        }
        let params = self.endpoints.params()?;
        let t = oauth2::client_credentials(&params, self.timeout)?;
        // A server that names no lifetime is asked again after five minutes.
        let lifetime = t.expires_in.map_or(300_000, |s| s.saturating_mul(1000));
        let renew_at = cache::now_ms().saturating_add(lifetime - REFRESH_SKEW_MS.min(lifetime / 2));
        *self.held.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((t.access_token.clone(), renew_at));
        Ok(t.access_token)
    }
}

impl crate::mcp::http::RequestSigner for ClientCredentialsSigner {
    fn sign(
        &self,
        _m: &str,
        _a: &str,
        _p: &str,
        _b: &[u8],
    ) -> Result<Vec<(String, String)>, String> {
        let tok = report::outcome(&self.target, self.bearer())?;
        Ok(vec![("Authorization".to_string(), format!("Bearer {tok}"))])
    }
}

/// A static-credential signer (`kind: static`): resolves a `{{secret:…}}` value
/// per request rather than once at build time, so a rotated `{{secret-file:…}}`
/// is picked up on the next call without restarting the daemon. A reference
/// that does not resolve fails the request unsent, naming the reference.
pub struct StaticSigner {
    target: String,
    header: String,
    value_template: String,
}
impl crate::mcp::http::RequestSigner for StaticSigner {
    fn sign(
        &self,
        _m: &str,
        _a: &str,
        _p: &str,
        _b: &[u8],
    ) -> Result<Vec<(String, String)>, String> {
        let env = |k: &str| std::env::var(k).ok();
        let v = report::outcome(
            &self.target,
            crate::sec::secret::resolve(&self.value_template, &env),
        )?;
        Ok(vec![(self.header.clone(), v)])
    }
}

/// Build a refreshing [`TokenSource`] for an interactive (device /
/// authorization-code) oauth2 `auth:` block, seeded from the file cache under
/// `target`. Returns `Ok(None)` for a non-oauth2 or client-credentials block,
/// since neither is a cache-backed refreshing source.
pub fn token_source_for(
    auth: &AuthSpec,
    target: &str,
    timeout: Duration,
) -> Result<Option<Arc<TokenSource>>, String> {
    if auth.kind != "oauth2" || auth.grant.as_deref() == Some("client_credentials") {
        return Ok(None);
    }
    let endpoints = Endpoints::new(auth, timeout)?;
    Ok(Some(Arc::new(TokenSource::new(
        endpoints,
        target,
        cache::default_dir(),
        timeout,
    ))))
}

/// Build the request signer for an endpoint's `auth:` block. `target` is the
/// credential-cache key (e.g. `mcp:github`), and what a failure is reported
/// under; `timeout` bounds token round-trips. An `Err` is the block itself —
/// a field its kind needs is missing — and nothing is dialed to build it.
pub fn signer_for(
    auth: &AuthSpec,
    target: &str,
    timeout: Duration,
) -> Result<Option<Arc<dyn crate::mcp::http::RequestSigner>>, String> {
    let static_signer = |header: &str, value_template: String| {
        Arc::new(StaticSigner {
            target: target.to_string(),
            header: header.to_string(),
            value_template,
        }) as Arc<dyn crate::mcp::http::RequestSigner>
    };
    match auth.kind.as_str() {
        "static" => {
            if let Some(tok) = &auth.token {
                Ok(Some(static_signer(
                    "Authorization",
                    format!("Bearer {tok}"),
                )))
            } else if let (Some(h), Some(v)) = (&auth.header, &auth.value) {
                Ok(Some(static_signer(h, v.clone())))
            } else {
                Err("auth.kind static needs `token` or `header`+`value`".into())
            }
        }
        "oauth2" => {
            let endpoints = Endpoints::new(auth, timeout)?;
            match auth.grant.as_deref() {
                Some("client_credentials") => {
                    let signs = auth
                        .client_auth
                        .as_ref()
                        .is_some_and(|c| c.method == "private_key_jwt");
                    if auth.client_secret.is_none() && !signs {
                        return Err(
                            "client_credentials needs client_secret or client_auth private_key_jwt"
                                .into(),
                        );
                    }
                    Ok(Some(Arc::new(ClientCredentialsSigner {
                        endpoints,
                        target: target.to_string(),
                        timeout,
                        held: Mutex::new(None),
                    })))
                }
                // device / authorization_code / unset → a cached, refreshing token.
                _ => {
                    let source = Arc::new(TokenSource::new(
                        endpoints,
                        target,
                        cache::default_dir(),
                        timeout,
                    ));
                    Ok(Some(Arc::new(BearerSigner { source })))
                }
            }
        }
        "aws" => Ok(Some(crate::auth::aws::SigV4Signer::from_spec(
            auth, target,
        )?)),
        "spiffe" => match auth.svid.as_deref().unwrap_or("jwt") {
            // JWT-SVID: present the SPIRE-written token as a bearer, re-read per
            // request (SPIRE rotates it) via the `{{secret-file:…}}` resolver.
            "jwt" => {
                let path = auth
                    .jwt_svid_file
                    .clone()
                    .ok_or("spiffe: `jwt_svid_file` is required for svid jwt")?;
                Ok(Some(static_signer(
                    "Authorization",
                    format!("Bearer {{{{secret-file:{path}}}}}"),
                )))
            }
            // X.509-SVID is a transport client identity (mTLS), set in
            // `mcp::from_spec` (needs `--features tls`), not a request signer.
            "x509" => Ok(None),
            other => Err(format!("spiffe: unknown svid '{other}' (want jwt|x509)")),
        },
        // WIMSE (RFC 0060 §4): the WIT and a proof of its key on every
        // request, made per request over the request as sent.
        #[cfg(feature = "wimse")]
        "wimse" => {
            let spec = auth
                .wimse
                .as_ref()
                .ok_or("auth.kind wimse: the block was not resolved against the wimse section")?;
            Ok(Some(crate::wimse::outbound::signer(spec, target)?
                as Arc<dyn crate::mcp::http::RequestSigner>))
        }
        #[cfg(not(feature = "wimse"))]
        "wimse" => Err("auth.kind wimse needs a build with --features wimse".into()),
        other => Err(format!("unknown auth.kind '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::http::RequestSigner;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::sync::atomic::{AtomicBool, Ordering};

    fn params() -> OAuth2Params {
        OAuth2Params {
            token_url: "https://as/token".into(),
            client_id: "c".into(),
            ..Default::default()
        }
    }

    /// A login good for an hour, made at [`params`]' token endpoint.
    fn live(token: &str) -> CachedCred {
        CachedCred {
            access_token: token.into(),
            expires_at_ms: cache::now_ms() + 3_600_000,
            authorization_server: Some("https://as/token".into()),
            ..Default::default()
        }
    }

    /// A token source for `target` over the login cache at `dir`.
    fn source(dir: &std::path::Path, target: &str) -> TokenSource {
        TokenSource::new(
            Endpoints::pinned(params()),
            target,
            dir.to_path_buf(),
            Duration::from_secs(5),
        )
    }

    /// An authorization server on loopback: discovery answers `503` while
    /// `down` is set, and the token endpoint issues `tok-cc`.
    fn spawn_issuer(down: Arc<AtomicBool>) -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let token_url = format!("{base}/token");
        let issuer = base.clone();
        std::thread::spawn(move || {
            for conn in l.incoming().flatten() {
                let mut r = BufReader::new(conn.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).ok();
                let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                let mut len = 0usize;
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 || h.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; len];
                r.read_exact(&mut body).ok();
                let (status, payload) = if path.starts_with("/.well-known/") {
                    if down.load(Ordering::SeqCst) {
                        ("503 Service Unavailable", String::new())
                    } else {
                        (
                            "200 OK",
                            format!(r#"{{"issuer":"{issuer}","token_endpoint":"{token_url}"}}"#),
                        )
                    }
                } else {
                    (
                        "200 OK",
                        r#"{"access_token":"tok-cc","expires_in":3600}"#.to_string(),
                    )
                };
                let mut w = conn;
                let _ = write!(
                    w,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
            }
        });
        base
    }

    #[test]
    fn spiffe_jwt_svid_is_a_rotating_bearer() {
        // A `kind: spiffe, svid: jwt` block presents the SPIRE-written JWT-SVID as
        // a bearer, re-read per request via the `{{secret-file:…}}` resolver.
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), "eyJ.jwt.svid").unwrap();
        let auth = AuthSpec {
            kind: "spiffe".into(),
            svid: Some("jwt".into()),
            jwt_svid_file: Some(f.path().to_str().unwrap().to_string()),
            ..Default::default()
        };
        let signer = signer_for(&auth, "mcp:x", Duration::from_secs(5))
            .unwrap()
            .unwrap();
        let h = signer.sign("POST", "a", "/p", b"").unwrap();
        assert_eq!(
            h,
            vec![(
                "Authorization".to_string(),
                "Bearer eyJ.jwt.svid".to_string()
            )]
        );
        // An SVID SPIRE has not written fails the request rather than sending
        // it with no bearer.
        let path = f.path().to_path_buf();
        drop(f);
        let e = signer.sign("POST", "a", "/p", b"").unwrap_err();
        assert!(
            e.starts_with("mcp:x: ") && e.contains(path.to_str().unwrap()),
            "{e}"
        );
        // x509 SVID is an mTLS identity (set in mcp::from_spec), not a signer →
        // signer_for yields no request signer.
        let x509 = AuthSpec {
            kind: "spiffe".into(),
            svid: Some("x509".into()),
            svid_file: Some("/s".into()),
            key_file: Some("/k".into()),
            ..Default::default()
        };
        assert!(
            signer_for(&x509, "mcp:x", Duration::from_secs(1))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn token_source_serves_a_valid_cached_token_without_network() {
        let dir = tempfile::tempdir().unwrap();
        cache::store_file(dir.path(), "mcp:x", &live("live")).unwrap();
        assert_eq!(source(dir.path(), "mcp:x").bearer().unwrap(), "live");
        // And the signer wraps it as an Authorization header.
        let signer = BearerSigner {
            source: Arc::new(source(dir.path(), "mcp:x")),
        };
        let h = signer.sign("POST", "a", "/p", b"").unwrap();
        assert_eq!(
            h,
            vec![("Authorization".to_string(), "Bearer live".to_string())]
        );
    }

    /// A token endpoint that answers every request `429` with
    /// `Retry-After: 30`, counting them.
    fn spawn_throttling() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/token", l.local_addr().unwrap());
        let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&n);
        std::thread::spawn(move || {
            for conn in l.incoming().flatten() {
                counted.fetch_add(1, Ordering::SeqCst);
                let mut r = BufReader::new(conn.try_clone().unwrap());
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 || h.trim().is_empty() {
                        break;
                    }
                }
                let mut w = conn;
                let _ = write!(
                    w,
                    "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
        });
        (url, n)
    }

    /// A refresh the token endpoint answers `429` with `Retry-After` says the
    /// wait, and the requests that follow fail at once, naming it, without
    /// asking the endpoint again before it is over.
    #[test]
    fn a_throttled_refresh_is_not_tried_again_before_its_retry_after() {
        let (token_url, asked) = spawn_throttling();
        let dir = tempfile::tempdir().unwrap();
        let expired = CachedCred {
            access_token: "old".into(),
            refresh_token: Some("rt".into()),
            expires_at_ms: 1,
            authorization_server: Some(token_url.clone()),
            ..Default::default()
        };
        cache::store_file(dir.path(), "mcp:x", &expired).unwrap();
        let src = TokenSource::new(
            Endpoints::pinned(OAuth2Params {
                token_url,
                client_id: "c".into(),
                ..Default::default()
            }),
            "mcp:x",
            dir.path().to_path_buf(),
            Duration::from_secs(5),
        );
        let e = src.bearer().unwrap_err();
        assert!(
            e.contains("HTTP 429") && e.contains("retry after 30s"),
            "{e}"
        );
        let e = src.bearer().unwrap_err();
        assert!(e.contains("asked for no request for"), "{e}");
        assert_eq!(asked.load(Ordering::SeqCst), 1, "not asked again");
    }

    /// A token endpoint that rotates refresh tokens — `rt-N` is answered
    /// with `at-N+1` and `rt-N+1`, good for an hour — and refuses a spent
    /// one with `invalid_grant`, after `delay`, serving requests at once. It
    /// records each refresh token presented.
    fn spawn_rotating(delay: Duration) -> (String, Arc<Mutex<Vec<String>>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/token", l.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            let current = Arc::new(Mutex::new(1u32));
            for conn in l.incoming().flatten() {
                let (log, current) = (Arc::clone(&log), Arc::clone(&current));
                std::thread::spawn(move || {
                    let mut r = BufReader::new(conn.try_clone().unwrap());
                    let mut len = 0usize;
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).unwrap_or(0) == 0 || h.trim().is_empty() {
                            break;
                        }
                        if let Some((k, v)) = h.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            len = v.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut body = vec![0u8; len];
                    r.read_exact(&mut body).ok();
                    let form = String::from_utf8_lossy(&body).into_owned();
                    let rt = form
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("refresh_token="))
                        .unwrap_or_default()
                        .to_string();
                    log.lock().unwrap().push(rt.clone());
                    std::thread::sleep(delay);
                    let mut n = current.lock().unwrap();
                    let (status, payload) = if rt == format!("rt-{n}") {
                        *n += 1;
                        (
                            "200 OK",
                            format!(
                                r#"{{"access_token":"at-{n}","refresh_token":"rt-{n}","expires_in":3600}}"#
                            ),
                        )
                    } else {
                        (
                            "400 Bad Request",
                            r#"{"error":"invalid_grant"}"#.to_string(),
                        )
                    };
                    let mut w = conn;
                    let _ = write!(
                        w,
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                });
            }
        });
        (url, seen)
    }

    /// A source for `mcp:x` over the login cache at `dir`, renewed at
    /// `token_url`; the cache is seeded with a due token and `rt-1`.
    fn due_source(dir: &std::path::Path, token_url: &str) -> TokenSource {
        let due = CachedCred {
            access_token: "at-1".into(),
            refresh_token: Some("rt-1".into()),
            expires_at_ms: 1,
            authorization_server: Some(token_url.to_string()),
            ..Default::default()
        };
        if cache::load_file(dir, "mcp:x").is_none() {
            cache::store_file(dir, "mcp:x", &due).unwrap();
        }
        TokenSource::new(
            Endpoints::pinned(OAuth2Params {
                token_url: token_url.to_string(),
                client_id: "c".into(),
                ..Default::default()
            }),
            "mcp:x",
            dir.to_path_buf(),
            Duration::from_secs(5),
        )
    }

    /// Two sources over one login — two processes of a tree, or two
    /// connections in one — that find the token due at once renew it once:
    /// the second waits on the cache's lock and takes the token the first
    /// wrote back. Each presenting `rt-1` would have had a server that
    /// rotates refuse the second, or, detecting the reuse, end the grant.
    #[test]
    fn two_sources_that_find_the_token_due_renew_it_once() {
        let (token_url, presented) = spawn_rotating(Duration::from_millis(300));
        let dir = tempfile::tempdir().unwrap();
        let sources = [
            due_source(dir.path(), &token_url),
            due_source(dir.path(), &token_url),
        ];
        let got: Vec<Result<String, String>> = std::thread::scope(|s| {
            let asks: Vec<_> = sources.iter().map(|src| s.spawn(|| src.bearer())).collect();
            asks.into_iter().map(|a| a.join().unwrap()).collect()
        });
        assert_eq!(got, [Ok("at-2".to_string()), Ok("at-2".to_string())]);
        assert_eq!(*presented.lock().unwrap(), ["rt-1"]);
        assert_eq!(
            cache::load_file(dir.path(), "mcp:x")
                .unwrap()
                .refresh_token
                .as_deref(),
            Some("rt-2")
        );
    }

    /// A logout reaches a running process at its next renewal: with its
    /// login gone from the cache, a source whose token is due fails the
    /// request, presents nothing and writes no record back, though memory
    /// still holds the refresh token it was seeded with — whether the
    /// logout came before the request or while it waited on the lock.
    #[test]
    fn a_login_removed_from_the_cache_is_not_renewed() {
        let (token_url, presented) = spawn_rotating(Duration::ZERO);
        let logged_out = "no cached credential — run `agentd --login mcp:x`";

        let dir = tempfile::tempdir().unwrap();
        let src = due_source(dir.path(), &token_url);
        assert!(
            cache::take_file(dir.path(), "mcp:x", Duration::from_secs(5))
                .unwrap()
                .is_some()
        );
        assert_eq!(src.bearer().unwrap_err(), logged_out);
        assert!(cache::load_file(dir.path(), "mcp:x").is_none());

        let dir = tempfile::tempdir().unwrap();
        let src = due_source(dir.path(), &token_url);
        let held = cache::lock_file(dir.path(), "mcp:x", Duration::from_secs(5)).unwrap();
        let e = std::thread::scope(|s| {
            let ask = s.spawn(|| src.bearer());
            std::thread::sleep(Duration::from_millis(100));
            cache::evict_file(dir.path(), "mcp:x").unwrap();
            drop(held);
            ask.join().unwrap()
        });
        assert_eq!(e.unwrap_err(), logged_out);
        assert!(cache::load_file(dir.path(), "mcp:x").is_none());
        assert!(presented.lock().unwrap().is_empty(), "nothing presented");
    }

    /// A renewal whose write-back fails is not used, and the next request
    /// keeps it before serving it — unless the login was removed from the
    /// cache meanwhile: then it is dropped, and the logout stands.
    #[test]
    fn an_unkept_renewal_is_kept_by_the_next_request_unless_logged_out() {
        for logout in [false, true] {
            let (token_url, presented) = spawn_rotating(Duration::from_millis(300));
            let root = tempfile::tempdir().unwrap();
            let dir = root.path().join("creds");
            std::fs::create_dir(&dir).unwrap();
            let src = due_source(&dir, &token_url);
            let aside = root.path().join("aside");
            let first = std::thread::scope(|s| {
                let ask = s.spawn(|| src.bearer());
                while presented.lock().unwrap().is_empty() {
                    std::thread::sleep(Duration::from_millis(5));
                }
                // A file where the cache directory was, while the refresh is
                // in flight: its write-back fails.
                std::fs::rename(&dir, &aside).unwrap();
                std::fs::write(&dir, b"").unwrap();
                ask.join().unwrap()
            });
            let e = first.unwrap_err();
            assert!(e.contains("could not be kept in the login cache"), "{e}");
            std::fs::remove_file(&dir).unwrap();
            std::fs::rename(&aside, &dir).unwrap();
            if logout {
                cache::evict_file(&dir, "mcp:x").unwrap();
                assert_eq!(
                    src.bearer().unwrap_err(),
                    "no cached credential — run `agentd --login mcp:x`"
                );
                assert!(
                    cache::load_file(&dir, "mcp:x").is_none(),
                    "not written back"
                );
            } else {
                assert_eq!(src.bearer().unwrap(), "at-2");
                let kept = cache::load_file(&dir, "mcp:x").unwrap();
                assert_eq!(kept.refresh_token.as_deref(), Some("rt-2"));
            }
            assert_eq!(*presented.lock().unwrap(), ["rt-1"]);
        }
    }

    /// No login: the request fails, naming the target and the flag that
    /// logs into it — and a login made afterwards is the next request's
    /// credential, with no rebuild.
    #[test]
    fn a_missing_login_fails_the_request_until_one_is_made() {
        let dir = tempfile::tempdir().unwrap();
        let signer = BearerSigner {
            source: Arc::new(source(dir.path(), "intelligence:dev-a")),
        };
        let e = signer.sign("POST", "a", "/p", b"").unwrap_err();
        assert_eq!(
            e,
            "intelligence:dev-a: no cached credential — run `agentd --login intelligence:dev-a`"
        );
        cache::store_file(dir.path(), "intelligence:dev-a", &live("fresh")).unwrap();
        assert_eq!(
            signer.sign("POST", "a", "/p", b"").unwrap(),
            vec![("Authorization".to_string(), "Bearer fresh".to_string())]
        );
    }

    #[test]
    fn an_expired_token_with_no_refresh_token_asks_for_login() {
        let dir = tempfile::tempdir().unwrap();
        let expired = CachedCred {
            expires_at_ms: 1,
            ..live("old")
        };
        cache::store_file(dir.path(), "mcp:x", &expired).unwrap();
        let e = source(dir.path(), "mcp:x").bearer().unwrap_err();
        assert!(
            e.contains("expired with no refresh token") && e.contains("run `agentd --login mcp:x`"),
            "{e}"
        );
    }

    /// A login is kept with the authorization server it came from — its
    /// issuer, or the token endpoint of a block that names none: under a
    /// block whose server is another it is neither presented nor renewed,
    /// and the request fails asking for a login; a record that names no
    /// server is presented nowhere.
    #[test]
    fn a_login_from_another_authorization_server_is_never_presented() {
        let dir = tempfile::tempdir().unwrap();
        let under = |issuer: Option<&str>| {
            TokenSource::new(
                Endpoints::pinned(OAuth2Params {
                    issuer: issuer.map(str::to_string),
                    ..params()
                }),
                "mcp:x",
                dir.path().to_path_buf(),
                Duration::from_secs(5),
            )
        };
        let old = CachedCred {
            authorization_server: Some("https://old.example".into()),
            ..live("from-old")
        };
        cache::store_file(dir.path(), "mcp:x", &old).unwrap();
        assert_eq!(
            under(Some("https://old.example")).bearer().unwrap(),
            "from-old"
        );
        let e = under(Some("https://new.example")).bearer().unwrap_err();
        assert!(
            e.contains("issued by https://old.example")
                && e.contains("(https://new.example)")
                && e.contains("run `agentd --login mcp:x`"),
            "{e}"
        );
        // Expired, it is not renewed at the other server either: the token
        // endpoint is never asked.
        let stale = CachedCred {
            expires_at_ms: 1,
            refresh_token: Some("rt-old".into()),
            ..old
        };
        cache::store_file(dir.path(), "mcp:x", &stale).unwrap();
        let e = under(Some("https://new.example")).bearer().unwrap_err();
        assert!(e.contains("issued by https://old.example"), "{e}");
        // A login under a block that pins only its token endpoint is kept
        // with that endpoint: the block re-pointed at an issuer does not
        // present it.
        cache::store_file(dir.path(), "mcp:x", &live("pinned")).unwrap();
        assert_eq!(under(None).bearer().unwrap(), "pinned");
        let e = under(Some("https://new.example")).bearer().unwrap_err();
        assert!(e.contains("issued by https://as/token"), "{e}");
        let unbound = CachedCred {
            authorization_server: None,
            ..live("unbound")
        };
        cache::store_file(dir.path(), "mcp:x", &unbound).unwrap();
        for issuer in [None, Some("https://new.example")] {
            let e = under(issuer).bearer().unwrap_err();
            assert!(
                e.contains("does not name the authorization server")
                    && e.contains("run `agentd --login mcp:x`"),
                "{e}"
            );
        }
    }

    /// A token endpoint for the client-credentials grant whose tokens live
    /// `expires_in` seconds: `cc-1`, `cc-2`, …, counted.
    fn spawn_cc(expires_in: u64) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/token", l.local_addr().unwrap());
        let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&n);
        std::thread::spawn(move || {
            for conn in l.incoming().flatten() {
                let mut r = BufReader::new(conn.try_clone().unwrap());
                let mut len = 0usize;
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 || h.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; len];
                r.read_exact(&mut body).ok();
                let issued = counted.fetch_add(1, Ordering::SeqCst) + 1;
                let payload =
                    format!(r#"{{"access_token":"cc-{issued}","expires_in":{expires_in}}}"#);
                let mut w = conn;
                let _ = write!(
                    w,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
            }
        });
        (url, n)
    }

    /// A client-credentials token is held until a minute before it expires,
    /// or halfway through a lifetime shorter than two minutes: one that
    /// lives a minute serves the requests that follow with no new token
    /// request, and one that lives two seconds is asked for again after one.
    #[test]
    fn a_short_lived_client_credentials_token_is_held_for_half_its_life() {
        // SAFETY: a variable no other test reads.
        unsafe { std::env::set_var("AUTH_DEV_CC_SHORT_SECRET", "cc") };
        let signer = |token_url: String| {
            signer_for(
                &AuthSpec {
                    kind: "oauth2".into(),
                    grant: Some("client_credentials".into()),
                    token_url: Some(token_url),
                    client_id: Some("c".into()),
                    client_secret: Some("{{secret:AUTH_DEV_CC_SHORT_SECRET}}".into()),
                    ..Default::default()
                },
                "mcp:cc",
                Duration::from_secs(5),
            )
            .unwrap()
            .unwrap()
        };
        let bearer =
            |s: &Arc<dyn RequestSigner>| s.sign("POST", "a", "/p", b"").unwrap()[0].1.clone();
        let (url, issued) = spawn_cc(60);
        let s = signer(url);
        assert_eq!(bearer(&s), "Bearer cc-1");
        assert_eq!(bearer(&s), "Bearer cc-1");
        assert_eq!(
            issued.load(Ordering::SeqCst),
            1,
            "held, not asked for again"
        );
        let (url, issued) = spawn_cc(2);
        let s = signer(url);
        assert_eq!(bearer(&s), "Bearer cc-1");
        assert_eq!(bearer(&s), "Bearer cc-1");
        std::thread::sleep(Duration::from_millis(1_100));
        assert_eq!(bearer(&s), "Bearer cc-2", "renewed halfway");
        assert_eq!(issued.load(Ordering::SeqCst), 2);
        unsafe { std::env::remove_var("AUTH_DEV_CC_SHORT_SECRET") };
    }

    /// Building the signer dials nothing; a request made while the issuer
    /// does not answer fails, unsent, and the next one asks it again.
    #[test]
    fn an_issuer_that_does_not_answer_fails_the_request_and_is_asked_again() {
        let down = Arc::new(AtomicBool::new(true));
        let issuer = spawn_issuer(Arc::clone(&down));
        // SAFETY: a variable no other test reads.
        unsafe { std::env::set_var("AUTH_DEV_CC_SECRET", "cc") };
        let auth = AuthSpec {
            kind: "oauth2".into(),
            grant: Some("client_credentials".into()),
            issuer: Some(issuer),
            client_id: Some("c".into()),
            client_secret: Some("{{secret:AUTH_DEV_CC_SECRET}}".into()),
            ..Default::default()
        };
        let signer = signer_for(&auth, "mcp:cc", Duration::from_secs(5))
            .unwrap()
            .unwrap();
        let e = signer.sign("POST", "a", "/p", b"").unwrap_err();
        assert!(e.starts_with("mcp:cc: ") && e.contains("discovery"), "{e}");
        down.store(false, Ordering::SeqCst);
        assert_eq!(
            signer.sign("POST", "a", "/p", b"").unwrap(),
            vec![("Authorization".to_string(), "Bearer tok-cc".to_string())]
        );
        unsafe { std::env::remove_var("AUTH_DEV_CC_SECRET") };
    }

    /// The block's own gaps are refused when the signer is built.
    /// A token endpoint that renews `rt-1` for the scope `grants` and
    /// refuses any other with `invalid_scope`, recording each form.
    fn spawn_scoped(grants: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/token", l.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                let mut r = BufReader::new(c.try_clone().unwrap());
                let mut len = 0usize;
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 || h.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; len];
                r.read_exact(&mut body).ok();
                let form = String::from_utf8_lossy(&body).into_owned();
                log.lock().unwrap().push(form.clone());
                let scope = crate::auth::browser::pct_decode(
                    form.split('&')
                        .find_map(|kv| kv.strip_prefix("scope="))
                        .unwrap_or_default(),
                );
                let (status, payload) = if scope == grants {
                    (
                        "200 OK",
                        format!(
                            r#"{{"access_token":"at-2","refresh_token":"rt-2","scope":"{grants}","expires_in":3600}}"#
                        ),
                    )
                } else {
                    (
                        "400 Bad Request",
                        r#"{"error":"invalid_scope"}"#.to_string(),
                    )
                };
                let mut w = c;
                let _ = write!(
                    w,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
            }
        });
        (url, seen)
    }

    /// A `403 insufficient_scope` naming the scopes a call needs.
    fn insufficient(scope: &str) -> crate::mcp::http::AuthResponse {
        crate::mcp::http::AuthResponse {
            status: 403,
            www_authenticate: Some(format!(
                r#"Bearer error="insufficient_scope", scope="{scope}""#
            )),
            ..Default::default()
        }
    }

    /// MCP's step-up flow: a `403 insufficient_scope` renews the token for
    /// the union of the scopes it holds and those challenged, and the
    /// request goes again with it; a challenge the token already meets, or
    /// the same union asked for past the bound, asks nothing; a renewal the
    /// server refuses keeps the union for the next `--login`.
    #[test]
    fn insufficient_scope_steps_up_to_the_union_and_no_further() {
        let (token_url, seen) = spawn_scoped("read write");
        let dir = tempfile::tempdir().unwrap();
        let held = CachedCred {
            access_token: "at-1".into(),
            refresh_token: Some("rt-1".into()),
            expires_at_ms: cache::now_ms() + 3_600_000,
            authorization_server: Some(token_url.clone()),
            scope: Some("read".into()),
            ..Default::default()
        };
        cache::store_file(dir.path(), "mcp:x", &held).unwrap();
        let source = Arc::new(TokenSource::new(
            Endpoints::pinned(OAuth2Params {
                token_url: token_url.clone(),
                client_id: "c".into(),
                ..Default::default()
            }),
            "mcp:x",
            dir.path().to_path_buf(),
            Duration::from_secs(5),
        ));
        let signer = BearerSigner {
            source: Arc::clone(&source),
        };
        assert!(
            signer.on_response(&insufficient("write"), "mcp"),
            "stepped up"
        );
        let form = seen.lock().unwrap().last().cloned().unwrap();
        assert!(form.contains("scope=read%20write"), "the union: {form}");
        assert_eq!(source.bearer().unwrap(), "at-2");
        let kept = cache::load_file(dir.path(), "mcp:x").unwrap();
        assert_eq!(kept.scope.as_deref(), Some("read write"));
        // The token holds it now: another challenge for it asks nothing.
        let asked = seen.lock().unwrap().len();
        assert!(!signer.on_response(&insufficient("write"), "mcp"));
        assert_eq!(seen.lock().unwrap().len(), asked);
        // A 401, or a 403 of another error, is not a step-up.
        let mut other = insufficient("admin");
        other.status = 401;
        assert!(!signer.on_response(&other, "mcp"));
        // A scope the server will not grant: refused, kept for the login,
        // and asked for at most twice.
        for _ in 0..3 {
            assert!(!signer.on_response(&insufficient("admin"), "mcp"));
        }
        assert_eq!(seen.lock().unwrap().len(), asked + 2, "bounded");
        let kept = cache::load_file(dir.path(), "mcp:x").unwrap();
        assert_eq!(kept.step_up, vec!["admin".to_string()]);
    }

    #[test]
    fn an_oauth2_block_without_its_endpoints_is_refused_at_build() {
        let auth = AuthSpec {
            kind: "oauth2".into(),
            client_id: Some("c".into()),
            ..Default::default()
        };
        let e = signer_for(&auth, "mcp:x", Duration::from_secs(1))
            .err()
            .expect("no token_url and no issuer");
        assert!(e.contains("token_url"), "{e}");
    }

    #[test]
    fn static_signer_resolves_a_secret_per_request() {
        // SAFETY: single-threaded test, unique var.
        unsafe { std::env::set_var("AUTH_DEV_STATIC_TOKEN", "s3cr3t") };
        let s = StaticSigner {
            target: "mcp:x".into(),
            header: "Authorization".into(),
            value_template: "Bearer {{secret:AUTH_DEV_STATIC_TOKEN}}".into(),
        };
        let h = s.sign("POST", "a", "/p", b"").unwrap();
        assert_eq!(h[0].1, "Bearer s3cr3t");
        unsafe { std::env::remove_var("AUTH_DEV_STATIC_TOKEN") };
        // Gone, the reference fails the request, named, and nothing of a
        // value rides the error.
        let e = s.sign("POST", "a", "/p", b"").unwrap_err();
        assert_eq!(
            e,
            "mcp:x: {{secret:AUTH_DEV_STATIC_TOKEN}} is not set in the environment"
        );
    }
}
