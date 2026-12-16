// SPDX-License-Identifier: AGPL-3.0-only
//! Resolving a caller's evidence to a principal, under the configured
//! `a2a.principals` and the listener's posture.
//!
//! The steps run in a fixed order, and each kind of evidence decides only for
//! itself:
//!
//! 0. a unix-socket peer (same uid, enforced at accept) is the operator;
//! 1. a presented bearer is checked — a session token against the sessions, any
//!    other against the server bearer, the `bearer_ref` rules and then, as an
//!    inbound access token, the `a2a.inbound_tokens` issuers — and one that
//!    matches nothing is a FAILED credential, never a fallback to what else
//!    the request carried;
//! 2. a verified certificate matches the `san`/`sub`/`any` rules, and is the
//!    operator only while no rule exists at all;
//! 3. an `any` rule names every remaining caller;
//! 4. on a loopback-bound listener with no mechanism, a caller that is local
//!    and is not a browser is the implicit operator;
//! 5. anybody else is unauthenticated.
//!
//! Each kind of evidence used to be folded into one "management" flag, which
//! is how a certificate that matched no rule became the operator on a listener
//! whose operator credential was its bearer: the flag was true, and the bearer
//! was never asked for.

use super::typed::{PrincipalRef, Source};
use super::{Principal, glob};
use crate::config::settings::{self, Role};
use crate::runtime::surface::auth::{ListenerAuth, listener_auth_of};
use crate::sec::secret;
use serde_json::{Value, json};

/// The prefix of every session token the listener issues. A bearer carrying it
/// is checked against the sessions and nothing else, so no configured secret
/// may start with it: [`Resolver::build`] refuses one that does.
pub const SESSION_TOKEN_PREFIX: &str = "agentd_at_";

/// A verified client certificate's identity.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CertId {
    /// The subject CN.
    pub subject: Option<String>,
    /// The SANs (a SPIFFE X.509-SVID's `spiffe://…` arrives as a URI SAN).
    pub sans: Vec<String>,
    /// The SHA-256 of its SubjectPublicKeyInfo, hex: the key a reissued
    /// certificate keeps, which a CN or a SAN does not prove.
    pub spki_sha256: Option<String>,
}

/// What the transport learned about one request.
#[derive(Debug, Clone, Default)]
pub struct Evidence {
    /// The `Authorization: Bearer` token, when one was presented.
    pub bearer: Option<String>,
    /// The verified client certificate, when the listener verifies one.
    pub cert: Option<CertId>,
    /// The peer is on this host (a loopback address).
    pub local: bool,
    /// The request carried an `Origin` header of ANY value — `null` included,
    /// which is what a `file://` page, a sandboxed iframe or a `data:` URL
    /// sends. It came from a browser.
    pub origin: bool,
    /// The unix socket peer's uid, as the kernel names it (`SO_PEERCRED`).
    pub uid: Option<u32>,
    /// The instance child whose channel the connection came through: the
    /// handle of the child this daemon handed it to at spawn.
    pub instance: Option<String>,
    /// The presented bearer as an inbound access token (RFC 0044 §5.9): the
    /// caller it names, or why it names nobody. `None` when the listener
    /// takes no inbound tokens or the bearer is no JWT.
    pub token: Option<Result<TokenId, String>>,
    /// The workload a verified WIMSE proof or Workload Identity
    /// Certificate names (RFC 0060 §5).
    pub workload: Option<Workload>,
}

/// A verified workload: its identifier, its trust domain, and the proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workload {
    pub id: String,
    pub trust_domain: String,
    /// `http-signature`, `wpt` or `mtls`.
    pub proof: String,
}

/// A caller an inbound access token names, as the listener's verifier
/// found it (RFC 0044 §5.9).
#[derive(Debug, Clone, PartialEq)]
pub struct TokenId {
    /// The issuer, one of `a2a.inbound_tokens`.
    pub issuer: String,
    /// The person, by the issuer's subject claim; for a client's own token,
    /// the client.
    pub subject: String,
    pub client: String,
    /// Whether the token names a person rather than a client alone.
    pub user: bool,
    /// `user:oidc:<iss>#<subject>` (`#<tenant>/<subject>` under a tenant
    /// claim), or `agent:oidc:<iss>#<client>`.
    pub principal: String,
    pub typed: PrincipalRef,
    /// The handle the caller's inbound session is kept under.
    pub sid: String,
}

/// Which evidence named the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// The server bearer or a `bearer_ref` rule.
    Bearer,
    /// A session token the listener issued.
    Session,
    /// A verified client certificate.
    Cert,
    /// An `any` rule, with nothing presented.
    AnyRule,
    /// A unix-socket peer of the daemon's own uid.
    Unix,
    /// The implicit operator of a loopback listener with no mechanism.
    Implicit,
    /// An instance child's own channel, handed it at spawn.
    Instance,
    /// An inbound access token from one of `a2a.inbound_tokens`.
    Token,
    /// A verified WIMSE proof or Workload Identity Certificate (RFC 0060).
    Workload,
}

/// Who a request is.
// Unboxed: one lives per request, on the stack, for as long as the request
// takes to authenticate — boxing the common answer to shrink the rare ones
// buys nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
pub enum Resolution {
    /// A principal, and the evidence that named it.
    Named(Principal, Via),
    /// Nobody. `presented` when a credential was offered and failed — the
    /// difference between "sign in" and "that sign-in is no good".
    Unauthenticated { presented: bool },
    /// A verified certificate that no rule grants a role.
    NoRole,
}

/// The answer a session store gives for a token.
#[allow(clippy::large_enum_variant)] // as for `Resolution`: per request, unboxed
#[derive(Debug, Clone, PartialEq)]
pub enum SessionCheck {
    Valid(Principal),
    Invalid,
}

/// Checks session tokens. Implemented by the listener's session store; the
/// resolver only routes `agentd_at_` bearers to it.
pub trait SessionVerifier: Send + Sync {
    fn verify(&self, token: &str) -> SessionCheck;
}

/// Resolves a request's evidence to a principal: the compiled rules and the
/// posture they were built with, as ONE value.
///
/// The posture lives here rather than beside the listener so that a reload,
/// which swaps the resolver, swaps both at once. A listener that kept its own
/// copy would pair new rules with a stale posture — a daemon given its first
/// principal by SIGHUP would still treat every local caller as the operator.
pub struct Resolver {
    rules: Vec<Compiled>,
    /// `a2a.bearer`, resolved: presenting it is the operator.
    server_bearer: Option<String>,
    posture: ListenerAuth,
}

struct Compiled {
    /// The rule's declared `id`, which names its callers when set.
    id: Option<String>,
    matcher: settings::PrincipalMatch,
    role: Role,
    grants: Vec<String>,
    rate: Option<String>,
    budget: Option<settings::Budget>,
    labels: std::collections::BTreeMap<String, String>,
    bearer_secret: Option<String>,
    /// How long a blocking send from a caller this rule names waits.
    blocking_wait: Option<std::time::Duration>,
}

impl Resolver {
    /// Build from settings, resolving the server bearer and every `bearer_ref`
    /// secret now, and computing the posture from the same section.
    ///
    /// Refused: a `bearer_ref` secret equal to `a2a.bearer` or to another
    /// rule's (one secret would mean two principals, and only the first could
    /// ever be reached), and any secret starting with the session-token
    /// prefix (it would be routed to the sessions and never match).
    pub fn build(
        a2a: &settings::A2a,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Resolver, String> {
        let server_bearer = match &a2a.bearer {
            Some(b) => {
                let s = secret::resolve(&b.0, env).map_err(|e| format!("a2a.bearer: {e}"))?;
                if s.starts_with(SESSION_TOKEN_PREFIX) {
                    return Err(format!(
                        "a2a.bearer: a secret may not start with {SESSION_TOKEN_PREFIX:?}, \
                         the prefix of the session tokens this listener issues"
                    ));
                }
                Some(s)
            }
            None => None,
        };
        let mut rules: Vec<Compiled> = Vec::new();
        for (i, p) in a2a.principals.iter().enumerate() {
            let bearer_secret = match &p.matcher.bearer_ref {
                Some(r) => {
                    let s = secret::resolve(r, env)
                        .map_err(|e| format!("a2a principal bearer_ref: {e}"))?;
                    let name = p.id.clone().unwrap_or_else(|| format!("#{i}"));
                    if s.starts_with(SESSION_TOKEN_PREFIX) {
                        return Err(format!(
                            "a2a.principals[{name}].match.bearer_ref: a secret may not start \
                             with {SESSION_TOKEN_PREFIX:?}, the prefix of the session tokens \
                             this listener issues"
                        ));
                    }
                    if server_bearer.as_deref() == Some(s.as_str()) {
                        return Err(format!(
                            "a2a.principals[{name}].match.bearer_ref: the secret is a2a.bearer's; \
                             one secret cannot mean both the operator and this rule"
                        ));
                    }
                    if rules
                        .iter()
                        .any(|c| c.bearer_secret.as_deref() == Some(s.as_str()))
                    {
                        return Err(format!(
                            "a2a.principals[{name}].match.bearer_ref: the secret is another \
                             rule's; one secret cannot mean two principals"
                        ));
                    }
                    Some(s)
                }
                None => None,
            };
            rules.push(Compiled {
                id: p.id.clone(),
                matcher: p.matcher.clone(),
                role: p.role,
                grants: p.grants.clone(),
                rate: p.quotas.as_ref().and_then(|q| q.rate.clone()),
                budget: p.quotas.as_ref().and_then(|q| q.budget.clone()),
                labels: p.labels.clone(),
                bearer_secret,
                blocking_wait: p.blocking_wait.map(|d| d.0),
            });
        }
        Ok(Resolver {
            rules,
            server_bearer,
            posture: listener_auth_of(a2a),
        })
    }

    /// The listener posture these rules were built with.
    pub fn posture(&self) -> ListenerAuth {
        self.posture
    }

    /// Resolve one request. `unix` is whether it arrived on a unix socket;
    /// `sessions` checks session tokens (none installed: every one fails).
    pub fn resolve(
        &self,
        ev: &Evidence,
        unix: bool,
        sessions: Option<&dyn SessionVerifier>,
    ) -> Resolution {
        // An instance child's channel names it by construction: only the
        // child it was handed to can open a connection through it, and
        // what arrives that way is that child, whatever it presents.
        if let Some(h) = &ev.instance {
            return Resolution::Named(Principal::instance(h), Via::Instance);
        }
        // 0. The kernel already named this peer: the daemon's own uid, or
        // root. A rule naming that uid makes it the per-person operator
        // `operator:<id>` (RFC 0044); any other admitted peer is the operator.
        if unix {
            if let Some(c) = self
                .rules
                .iter()
                .find(|c| c.matcher.uid.is_some() && c.matcher.uid == ev.uid)
                && let Some(id) = &c.id
            {
                return Resolution::Named(
                    Principal {
                        id: format!("operator:{id}"),
                        role: Role::Operator,
                        grants: vec!["*".into()],
                        rate: None,
                        budget: None,
                        labels: c.labels.clone(),
                        session: None,
                        typed: Some(PrincipalRef::local(Source::Operator, id)),
                    },
                    Via::Unix,
                );
            }
            return Resolution::Named(operator(), Via::Unix);
        }
        // A verified workload (RFC 0060 §5) is decided by the `workload`
        // rules alone: the first whose pattern admits it, and whose other
        // matchers — a certificate's fields, a bearer secret — the request
        // also meets. One no rule names has no role here: a WIT proves who
        // a workload is, not that it may call.
        if let Some(w) = &ev.workload {
            return self.workload_principal(w, ev);
        }
        // 1. A bearer decides whenever it is presented to a listener that can
        // check one. A failed bearer is a failed request: falling through to
        // the certificate or the loopback default would make "present any
        // junk" as good as presenting nothing.
        if let Some(token) = ev.bearer.as_deref() {
            if token.starts_with(SESSION_TOKEN_PREFIX) {
                return match sessions.map(|s| s.verify(token)) {
                    Some(SessionCheck::Valid(p)) => Resolution::Named(p, Via::Session),
                    _ => Resolution::Unauthenticated { presented: true },
                };
            }
            if self.posture.bearer || self.posture.issues_sessions() || self.posture.tokens {
                if let Some(server) = &self.server_bearer
                    && crate::sha::ct_eq(server.as_bytes(), token.as_bytes())
                {
                    return Resolution::Named(operator(), Via::Bearer);
                }
                for c in &self.rules {
                    if let Some(secret) = &c.bearer_secret
                        && crate::sha::ct_eq(secret.as_bytes(), token.as_bytes())
                    {
                        // A workload rule's bearer admits nobody without
                        // the workload's proof beside it.
                        if c.matcher.workload.is_some() {
                            return Resolution::Unauthenticated { presented: true };
                        }
                        // A rule that also names certificate fields admits the
                        // bearer only beside a certificate they match.
                        let cert_ok = (c.matcher.san.is_none() && c.matcher.sub.is_none())
                            || ev
                                .cert
                                .as_ref()
                                .is_some_and(|cert| c.cert_fields_match(cert));
                        if !cert_ok {
                            return Resolution::Unauthenticated { presented: true };
                        }
                        return match c.principal(ev.cert.as_ref()) {
                            Some(p) if p.role != Role::Anonymous => {
                                Resolution::Named(p, Via::Bearer)
                            }
                            _ => Resolution::Unauthenticated { presented: true },
                        };
                    }
                }
                // Last, as an inbound access token: the verifier has already
                // checked it, and a token it refused is a failed credential.
                if let Some(Ok(id)) = &ev.token {
                    return self.token_principal(id);
                }
                return Resolution::Unauthenticated { presented: true };
            }
            // A listener with no bearer mechanism has nothing to check it
            // against; it is ignored, as any unasked-for header is.
        }
        // 2. A verified certificate: the rules decide, and with none written
        // any certificate the CA signed is the operator. Once a rule exists
        // the allowlist is on, and an unmatched certificate is nobody.
        if let Some(cert) = &ev.cert {
            if self.rules.is_empty() {
                return Resolution::Named(operator(), Via::Cert);
            }
            for c in &self.rules {
                if c.matches_cert(cert)
                    && let Some(p) = c.principal(Some(cert))
                {
                    if p.role == Role::Anonymous {
                        return Resolution::NoRole;
                    }
                    return Resolution::Named(p, Via::Cert);
                }
            }
            return Resolution::NoRole;
        }
        // 3. An `any` rule names whoever is left.
        if let Some(c) = self.rules.iter().find(|c| c.matcher.any) {
            return match c.principal(None) {
                Some(p) if p.role != Role::Anonymous => Resolution::Named(p, Via::AnyRule),
                _ => Resolution::Unauthenticated { presented: false },
            };
        }
        // 4. The implicit operator: a local caller, on a loopback bind with no
        // mechanism — and never a browser. A page any site served can make
        // the operator's browser POST here, and CORS admission of its origin
        // is not trust: a browser signs in like everyone else.
        if ev.local && self.posture.implicit_operator && !ev.origin {
            return Resolution::Named(operator(), Via::Implicit);
        }
        // 5.
        Resolution::Unauthenticated { presented: false }
    }

    /// The principal a verified workload is (RFC 0060 §5): named by the
    /// first `workload` rule whose pattern admits its identifier and whose
    /// other matchers the request meets — the rule's `id`, else the
    /// identifier, under the rule's role — or nobody with a role here.
    pub fn workload_principal(&self, w: &Workload, ev: &Evidence) -> Resolution {
        if let Some(c) = self.workload_rule(w, ev) {
            let role_name = match c.role {
                Role::Anonymous => return Resolution::NoRole,
                Role::Operator => "operator",
                Role::User => "user",
                Role::Agent => "agent",
            };
            let id = match &c.id {
                Some(d) => format!("{role_name}:{d}"),
                None => format!("{role_name}:{}", w.id),
            };
            return Resolution::Named(
                Principal {
                    id,
                    role: c.role,
                    grants: c.grants.clone(),
                    rate: c.rate.clone(),
                    budget: c.budget.clone(),
                    labels: c.labels.clone(),
                    session: None,
                    typed: Some(PrincipalRef {
                        source: Source::Wimse,
                        issuer: w.trust_domain.clone(),
                        tenant: None,
                        stable_id: w.id.clone(),
                        client: None,
                    }),
                },
                Via::Workload,
            );
        }
        Resolution::NoRole
    }

    /// The rule that names workload `w`: the first whose pattern admits
    /// its identifier and whose other matchers — a certificate's fields, a
    /// bearer secret — `ev` also meets.
    fn workload_rule(&self, w: &Workload, ev: &Evidence) -> Option<&Compiled> {
        self.rules.iter().find(|c| {
            let m = &c.matcher;
            let Some(pattern) = &m.workload else {
                return false;
            };
            let cert_ok = (m.san.is_none() && m.sub.is_none() && m.spki.is_none())
                || ev
                    .cert
                    .as_ref()
                    .is_some_and(|cert| c.cert_fields_match(cert));
            let bearer_ok = c.bearer_secret.as_ref().is_none_or(|s| {
                ev.bearer
                    .as_deref()
                    .is_some_and(|b| crate::sha::ct_eq(s.as_bytes(), b.as_bytes()))
            });
            workload_matches(pattern, &w.id) && cert_ok && bearer_ok
        })
    }

    /// The principal an inbound token names (RFC 0044 §5.9): by the first
    /// rule naming its issuer whose `sub` glob admits its subject and whose
    /// role fits it — `user` for a person's token, `agent` for a client's
    /// own — or, where no rule names its issuer, a `user` (a client's own
    /// token: an `agent`) with the role's defaults. Where rules name the
    /// issuer and none admits the token, it has no role here. A client's
    /// own token is never a user, whatever a rule says. Asked of a token
    /// presented elsewhere too — a webhook's — so it names the same person.
    pub fn token_principal(&self, id: &TokenId) -> Resolution {
        let fits = |r: Role| {
            if id.user {
                r == Role::User
            } else {
                r == Role::Agent
            }
        };
        let mut named = false;
        for c in &self.rules {
            if c.matcher.token_iss.as_deref() != Some(id.issuer.as_str()) {
                continue;
            }
            named = true;
            let sub_ok = c.matcher.sub.as_ref().is_none_or(|g| glob(g, &id.subject));
            if sub_ok && fits(c.role) {
                return Resolution::Named(
                    Principal {
                        id: id.principal.clone(),
                        role: c.role,
                        grants: c.grants.clone(),
                        rate: c.rate.clone(),
                        budget: c.budget.clone(),
                        labels: c.labels.clone(),
                        session: Some(id.sid.clone()),
                        typed: Some(id.typed.clone()),
                    },
                    Via::Token,
                );
            }
        }
        if named {
            return Resolution::NoRole;
        }
        Resolution::Named(
            Principal {
                id: id.principal.clone(),
                role: if id.user { Role::User } else { Role::Agent },
                grants: Vec::new(),
                rate: None,
                budget: None,
                labels: Default::default(),
                session: Some(id.sid.clone()),
                typed: Some(id.typed.clone()),
            },
            Via::Token,
        )
    }

    /// The `blocking_wait` of the rule that named `p` from `ev` by `via`
    /// (RFC 0058 §4.2) — found as [`Self::resolve`] found it — when that
    /// rule sets one. A caller no rule named (the operator by a server
    /// bearer, a session, the implicit operator) has none.
    pub fn blocking_wait_of(
        &self,
        ev: &Evidence,
        p: &Principal,
        via: Via,
    ) -> Option<std::time::Duration> {
        let rule = match via {
            Via::Token => {
                let id = ev.token.as_ref()?.as_ref().ok()?;
                self.rules.iter().find(|c| {
                    c.matcher.token_iss.as_deref() == Some(id.issuer.as_str())
                        && c.matcher.sub.as_ref().is_none_or(|g| glob(g, &id.subject))
                        && c.role == p.role
                })
            }
            Via::Bearer => {
                let token = ev.bearer.as_deref()?;
                self.rules.iter().find(|c| {
                    c.bearer_secret
                        .as_deref()
                        .is_some_and(|s| crate::sha::ct_eq(s.as_bytes(), token.as_bytes()))
                })
            }
            Via::Cert => {
                let cert = ev.cert.as_ref()?;
                self.rules.iter().find(|c| c.matches_cert(cert))
            }
            Via::AnyRule => self.rules.iter().find(|c| c.matcher.any),
            Via::Unix => self
                .rules
                .iter()
                .find(|c| c.matcher.uid.is_some() && c.matcher.uid == ev.uid)
                .filter(|c| c.id.is_some()),
            // The rule that named it, its other matchers included.
            Via::Workload => self.workload_rule(ev.workload.as_ref()?, ev),
            Via::Session | Via::Implicit | Via::Instance => None,
        }?;
        rule.blocking_wait
    }

    /// The declared id of the rule a principal was named by, when a rule with
    /// an id named it — for the audit line, which must tell rules apart even
    /// when their callers share a role. Every operator is `operator`, so the id
    /// alone cannot say which rule named one; that is not a guess this makes.
    pub fn rule_of(&self, p: &Principal) -> Option<&str> {
        if p.is_operator() {
            return None;
        }
        self.rules.iter().find_map(|c| {
            let id = c.id.as_deref()?;
            (c.role == p.role && principal_id(c.role, Some(id), None).as_deref() == Some(&p.id))
                .then_some(id)
        })
    }

    /// A status view of the configured principals.
    pub fn status(&self) -> Value {
        json!({
            "principals": self.rules.iter().map(|c| json!({
                "id": c.id,
                "role": format!("{:?}", c.role).to_lowercase(),
                "match": matcher_desc(&c.matcher),
                "grants": c.grants,
            })).collect::<Vec<_>>(),
            "implicit_operator": self.posture.implicit_operator,
        })
    }
}

impl Compiled {
    /// Whether this rule's certificate matcher admits `cert`. `any` admits
    /// every certificate the CA signed; a rule naming none of `san`, `sub`
    /// and `spki` admits none. A rule naming several admits only a
    /// certificate all of them admit: every field a rule names must match.
    fn matches_cert(&self, cert: &CertId) -> bool {
        let m = &self.matcher;
        // A token rule's `sub` is the token's subject, never a certificate's;
        // a workload rule admits a verified WIT alone (RFC 0060).
        if m.token_iss.is_some() || m.workload.is_some() {
            return false;
        }
        if m.any {
            return true;
        }
        if m.san.is_none() && m.sub.is_none() && m.spki.is_none() {
            return false;
        }
        self.cert_fields_match(cert)
    }

    /// Whether every certificate field the rule names — `san` and `sub`,
    /// each a glob, and `spki`, the key exactly — matches `cert`. True for a
    /// rule that names none.
    fn cert_fields_match(&self, cert: &CertId) -> bool {
        let m = &self.matcher;
        if m.spki
            .as_ref()
            .is_some_and(|k| cert.spki_sha256.as_deref() != Some(k.as_str()))
        {
            return false;
        }
        let san = m.san.as_ref().is_none_or(|san| {
            cert.sans.iter().any(|s| glob(san, s))
                || cert.subject.as_deref().is_some_and(|s| glob(san, s))
        });
        let sub = m
            .sub
            .as_ref()
            .is_none_or(|sub| cert.subject.as_deref().is_some_and(|s| glob(sub, s)));
        san && sub
    }

    /// The principal this rule's caller acts as, or `None` when neither the
    /// rule nor the evidence names anybody.
    ///
    /// Evidence that names nobody, under a rule that names nobody, is not a
    /// caller this rule can own work for. Validation requires an `id` on
    /// every rule whose evidence is anonymous, so this is the backstop that
    /// keeps `user:unknown` — one principal every such caller merged into —
    /// impossible rather than merely unconfigured.
    fn principal(&self, cert: Option<&CertId>) -> Option<Principal> {
        let id = match (&self.matcher.spki, self.role, &self.id) {
            // A certificate rule that admits one key alone names one person:
            // an operator one is that person, `operator:<id>`, as a unix
            // peer's uid rule names its own (RFC 0044 §5.2).
            (Some(_), Role::Operator, Some(declared)) => format!("operator:{declared}"),
            _ => principal_id(self.role, self.id.as_deref(), cert)?,
        };
        // A bearer or an `any` rule is the rule; a certificate rule is the
        // certificate's key, or — where none was read — what named it.
        let typed = match cert {
            Some(c) if self.bearer_secret.is_none() && !self.matcher.any => {
                PrincipalRef::local(Source::X509, c.spki_sha256.as_deref().unwrap_or(&id))
            }
            _ => PrincipalRef::local(Source::Bearer, self.id.as_deref().unwrap_or(&id)),
        };
        Some(Principal {
            id,
            role: self.role,
            grants: self.grants.clone(),
            rate: self.rate.clone(),
            budget: self.budget.clone(),
            labels: self.labels.clone(),
            session: None,
            typed: Some(typed),
        })
    }
}

/// Every principal the rules name before anybody presents anything: the
/// operator, and each rule with a declared `id`, with the role, grants and
/// quotas that rule gives it — keyed by principal id.
///
/// This is what the runtime acts with for work restored or in flight when no
/// request has named its owner since the rules last changed. Without it, a
/// reload that narrowed or removed a rule left the old principal acting
/// through the model until it happened to call again (a removed one never
/// does), and a restart left even the operator unknown. What it cannot know
/// is a caller whose id comes from its evidence — a certificate's CN, a
/// device session — and those are indexed when they are seen.
///
/// Needs no secret: an id is derived from the rule, never from its bearer.
/// When two rules name the same id, the first wins, as it does in `resolve`.
pub fn declared_principals(a2a: &settings::A2a) -> std::collections::BTreeMap<String, Principal> {
    let mut out = std::collections::BTreeMap::new();
    let op = operator();
    out.insert(op.id.clone(), op);
    for p in &a2a.principals {
        let Some(id) = principal_id(p.role, p.id.as_deref(), None) else {
            continue;
        };
        // An operator rule is `operator`, already present; an anonymous one
        // names nobody the runtime could act for.
        if matches!(p.role, Role::Operator | Role::Anonymous) || out.contains_key(&id) {
            continue;
        }
        out.insert(
            id.clone(),
            Principal {
                id,
                role: p.role,
                grants: p.grants.clone(),
                rate: p.quotas.as_ref().and_then(|q| q.rate.clone()),
                budget: p.quotas.as_ref().and_then(|q| q.budget.clone()),
                labels: p.labels.clone(),
                session: None,
                typed: Some(PrincipalRef::local(
                    Source::Bearer,
                    &p.id.clone().unwrap_or_default(),
                )),
            },
        );
    }
    out
}

/// The bare operator: the unix listener's peer, the server bearer, a
/// certificate no rule names, the loopback default.
fn operator() -> Principal {
    Principal {
        id: "operator".into(),
        role: Role::Operator,
        grants: vec!["*".into()],
        rate: None,
        budget: None,
        labels: Default::default(),
        session: None,
        typed: Some(PrincipalRef::operator()),
    }
}

/// The principal id a matched rule's caller acts as.
///
/// A declared id wins: it is what the operator chose to own this caller's
/// tasks, conversations and rate bucket by. Without one, a certificate names
/// its holder — but as `cn=<CN>` or `san=<SAN>`, never bare. `=` is in neither
/// the declared-id charset nor a device-approval name's, so a certificate whose
/// CN happens to equal a declared id (`deploy-bot`) can never spell
/// `user:deploy-bot` and inherit that principal's work.
/// Whether a `workload` pattern admits the identifier `id`: its trust
/// domain whole and literal, its path by glob (identifier §7.6).
#[cfg(feature = "wimse")]
fn workload_matches(pattern: &str, id: &str) -> bool {
    use crate::wimse::identifier::{Pattern, WorkloadId};
    match (Pattern::parse(pattern), WorkloadId::parse(id)) {
        (Ok(p), Ok(id)) => p.matches(&id),
        _ => false,
    }
}

/// Without WIMSE no workload is ever verified.
#[cfg(not(feature = "wimse"))]
fn workload_matches(_pattern: &str, _id: &str) -> bool {
    false
}

fn principal_id(role: Role, declared: Option<&str>, cert: Option<&CertId>) -> Option<String> {
    let role_name = match role {
        Role::Operator => return Some("operator".into()),
        Role::Anonymous => return Some("anonymous".into()),
        Role::User => "user",
        Role::Agent => "agent",
    };
    let name = match (declared, cert) {
        (Some(d), _) => d.to_string(),
        (None, Some(c)) => match (&c.subject, c.sans.first()) {
            (Some(cn), _) => format!("cn={cn}"),
            (None, Some(san)) => format!("san={san}"),
            (None, None) => return None,
        },
        (None, None) => return None,
    };
    Some(format!("{role_name}:{name}"))
}

fn matcher_desc(m: &settings::PrincipalMatch) -> Value {
    if m.any {
        return json!({"any": true});
    }
    let mut out = serde_json::Map::new();
    if let Some(s) = &m.san {
        out.insert("san".into(), json!(s));
    }
    if let Some(s) = &m.sub {
        out.insert("sub".into(), json!(s));
    }
    if let Some(s) = &m.spki {
        out.insert("spki".into(), json!(s));
    }
    if let Some(s) = &m.token_iss {
        out.insert("token_iss".into(), json!(s));
    }
    if m.bearer_ref.is_some() {
        out.insert("bearer_ref".into(), json!("***"));
    }
    if let Some(w) = &m.workload {
        out.insert("workload".into(), json!(w));
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn a2a(doc: Value) -> settings::A2a {
        serde_json::from_value(doc).unwrap()
    }

    fn secrets(k: &str) -> Option<String> {
        Some(
            match k {
                "B" => "server-bearer",
                "OPS" => "ops-bearer",
                "PEER" => "s3cr3t",
                "DEPLOY" => "d3pl0y",
                "A" => "token-a",
                "C" => "token-c",
                "ANON" => "anon-bearer",
                _ => return None,
            }
            .to_string(),
        )
    }

    fn cert(sans: &[&str], sub: Option<&str>) -> Option<CertId> {
        Some(CertId {
            sans: sans.iter().map(|s| s.to_string()).collect(),
            subject: sub.map(str::to_string),
            ..Default::default()
        })
    }

    fn ev(bearer: Option<&str>, cert: Option<CertId>) -> Evidence {
        Evidence {
            bearer: bearer.map(str::to_string),
            cert,
            ..Default::default()
        }
    }

    fn named(r: &Resolution) -> (&str, Via) {
        match r {
            Resolution::Named(p, via) => (p.id.as_str(), *via),
            other => panic!("expected a principal, got {other:?}"),
        }
    }

    /// A session store holding one token.
    struct OneSession;
    impl SessionVerifier for OneSession {
        fn verify(&self, token: &str) -> SessionCheck {
            if token == "agentd_at_live" {
                SessionCheck::Valid(Principal {
                    id: "user:dev".into(),
                    role: Role::User,
                    ..Principal::anonymous()
                })
            } else {
                SessionCheck::Invalid
            }
        }
    }

    /// Finding 6b: a workload's `blocking_wait` is its naming rule's. Two
    /// rules admit the same workload, the first only beside a certificate
    /// SAN the request lacks: the second names it, and its wait applies —
    /// not the first's, which a pattern match alone picked.
    #[cfg(feature = "wimse")]
    #[test]
    fn a_workloads_blocking_wait_is_the_rule_that_named_it() {
        let settings = a2a(json!({
            "listen": "https://127.0.0.1:0",
            "tls": {"client_ca": "ca.pem"},
            "principals": [
                {"match": {"workload": "spiffe://td/*", "san": "gw.example"}, "role": "agent",
                 "id": "via-gw", "blocking_wait": "5s"},
                {"match": {"workload": "spiffe://td/*"}, "role": "agent", "id": "direct",
                 "blocking_wait": "9s"}
            ]
        }));
        let r = Resolver::build(&settings, &secrets).unwrap();
        let ev = Evidence {
            workload: Some(Workload {
                id: "spiffe://td/billing".into(),
                trust_domain: "td".into(),
                proof: "wpt".into(),
            }),
            ..ev(None, cert(&["other.example"], None))
        };
        let got = r.resolve(&ev, false, None);
        let (id, via) = named(&got);
        assert_eq!((id, via), ("agent:direct", Via::Workload));
        let Resolution::Named(p, _) = &got else {
            unreachable!()
        };
        assert_eq!(
            r.blocking_wait_of(&ev, p, via),
            Some(std::time::Duration::from_secs(9))
        );
    }

    /// A certificate rule naming a key admits that key alone, whatever else
    /// the certificate says, and its caller is typed by the key; an operator
    /// one is the person `operator:<id>` (RFC 0044 §5.2).
    #[test]
    fn a_rule_naming_a_key_admits_that_key_alone() {
        let key = "ab".repeat(32);
        let settings = a2a(json!({
            "listen": "https://127.0.0.1:0",
            "principals": [
                {"match": {"san": "alice@acme.example", "spki": key}, "role": "user", "id": "alice"},
                {"match": {"spki": "cd".repeat(32)}, "role": "operator", "id": "bob"}
            ]
        }));
        let r = Resolver::build(&settings, &secrets).unwrap();
        let with_key = |sans: &[&str], spki: String| CertId {
            spki_sha256: Some(spki),
            ..cert(sans, None).unwrap()
        };
        let alice = r.resolve(
            &ev(None, Some(with_key(&["alice@acme.example"], key.clone()))),
            false,
            None,
        );
        assert_eq!(named(&alice), ("user:alice", Via::Cert));
        let Resolution::Named(p, _) = &alice else {
            unreachable!()
        };
        assert_eq!(p.typed, Some(PrincipalRef::local(Source::X509, &key)));
        // The same name on another key is nobody.
        assert!(matches!(
            r.resolve(
                &ev(
                    None,
                    Some(with_key(&["alice@acme.example"], "ef".repeat(32)))
                ),
                false,
                None
            ),
            Resolution::NoRole
        ));
        let bob = r.resolve(&ev(None, Some(with_key(&[], "cd".repeat(32)))), false, None);
        assert_eq!(named(&bob), ("operator:bob", Via::Cert));
    }

    /// RFC 0058 §4.2: the rule that named a caller decides its blocking
    /// wait — a token's by its issuer, subject and role, a bearer's by its
    /// secret — and the operator, whom no rule names, has none.
    #[test]
    fn the_rule_that_named_a_caller_decides_its_blocking_wait() {
        let settings = a2a(json!({
            "listen": "https://127.0.0.1:0",
            "bearer": "{{secret:P0058_B}}",
            "inbound_tokens": [{"issuer": "forge/invocation-token", "profile": "assertion"}],
            "principals": [
                {"match": {"token_iss": "forge/invocation-token", "sub": "vip*"}, "role": "user", "blocking_wait": "5s"},
                {"match": {"token_iss": "forge/invocation-token"}, "role": "user"},
                {"match": {"token_iss": "forge/invocation-token"}, "role": "agent", "blocking_wait": "45s"},
                {"match": {"bearer_ref": "{{secret:P0058_PEER}}"}, "role": "agent", "id": "peer", "blocking_wait": "2s"}
            ]
        }));
        // Names of its own: another test may have put PEER in the
        // process-wide prompted secrets.
        let own = |k: &str| match k {
            "P0058_B" => Some("server-bearer".to_string()),
            "P0058_PEER" => Some("s3cr3t".to_string()),
            _ => None,
        };
        let r = Resolver::build(&settings, &own).unwrap();
        let token = |subject: &str, user: bool| {
            let typed = PrincipalRef {
                source: Source::Assertion,
                issuer: "forge/invocation-token".into(),
                tenant: Some("inst-1".into()),
                stable_id: subject.into(),
                client: None,
            };
            let id = TokenId {
                issuer: "forge/invocation-token".into(),
                subject: subject.into(),
                client: String::new(),
                user,
                principal: typed.display(),
                typed,
                sid: "it_x".into(),
            };
            let Resolution::Named(p, via) = r.token_principal(&id) else {
                panic!("named")
            };
            let ev = Evidence {
                bearer: Some("a.b.c".into()),
                token: Some(Ok(id)),
                ..Default::default()
            };
            r.blocking_wait_of(&ev, &p, via)
        };
        let s = std::time::Duration::from_secs;
        assert_eq!(token("vip-1", true), Some(s(5)));
        assert_eq!(token("alice", true), None, "the second rule sets none");
        assert_eq!(token("", false), Some(s(45)), "the tenant, an agent");
        let peer = ev(Some("s3cr3t"), None);
        let Resolution::Named(p, via) = r.resolve(&peer, false, None) else {
            panic!("named")
        };
        assert_eq!(r.blocking_wait_of(&peer, &p, via), Some(s(2)));
        let op = ev(Some("server-bearer"), None);
        let Resolution::Named(p, via) = r.resolve(&op, false, None) else {
            panic!("named")
        };
        assert_eq!(r.blocking_wait_of(&op, &p, via), None);
    }

    /// A unix peer of the uid a rule names is that rule's per-person operator
    /// (RFC 0044); any other admitted unix peer is the operator, as before.
    #[test]
    fn a_unix_peer_of_the_named_uid_is_the_per_person_operator() {
        let settings = a2a(json!({
            "listen": "unix:///run/agentd/a.sock",
            "principals": [{"match": {"uid": 1000}, "role": "operator", "id": "alice",
                            "idp_subject": {"iss": "https://acme.okta.com", "sub": "00u1alice"}}]
        }));
        let r = Resolver::build(&settings, &secrets).unwrap();
        let unix = |uid: u32| {
            r.resolve(
                &Evidence {
                    uid: Some(uid),
                    local: true,
                    ..Default::default()
                },
                true,
                None,
            )
        };
        let alice = unix(1000);
        assert_eq!(named(&alice), ("operator:alice", Via::Unix));
        let Resolution::Named(p, _) = &alice else {
            unreachable!()
        };
        assert!(p.is_operator());
        assert_eq!(
            p.typed,
            Some(PrincipalRef::local(Source::Operator, "alice")),
            "the typed principal names the person, never the display string"
        );
        assert_eq!(named(&unix(0)), ("operator", Via::Unix));
        // A TCP request never matches a uid rule.
        assert!(!matches!(
            r.resolve(&ev(None, None), false, None),
            Resolution::Named(ref p, _) if p.id == "operator:alice"
        ));
    }

    /// A connection through an instance child's channel is that child,
    /// whatever else it presents: a bearer the operator holds, the daemon's
    /// own uid, a loopback peer — never the operator (RFC 0036).
    #[test]
    fn an_instance_childs_channel_names_the_child_alone() {
        let settings =
            a2a(json!({"listen": "unix:///run/agentd/a.sock", "bearer": "{{secret:B}}"}));
        let r = Resolver::build(&settings, &secrets).unwrap();
        let through = r.resolve(
            &Evidence {
                instance: Some("inst-1".into()),
                bearer: Some("ops-token".into()),
                uid: Some(0),
                local: true,
                ..Default::default()
            },
            true,
            None,
        );
        let Resolution::Named(p, via) = &through else {
            panic!("named: {through:?}")
        };
        assert_eq!((p.id.as_str(), *via), ("instance:inst-1", Via::Instance));
        assert!(!p.is_operator());
        assert_eq!(p.instance_handle(), Some("inst-1"));
    }

    /// The principals known before anyone presents anything are the operator
    /// and the declared ids, each exactly as `resolve` would name it — so the
    /// runtime acting for a restored or in-flight owner acts with what a
    /// request from that owner would carry now.
    #[test]
    fn declared_principals_are_what_resolve_would_name() {
        let settings = a2a(json!({
            "listen": "https://0.0.0.0:8443",
            "url": "https://agent.example",
            "tls": {"cert": "c", "key": "k", "client_ca": "ca"},
            "principals": [
                {"match": {"san": "spiffe://corp/team/*"}, "role": "user"},
                {"id": "peer", "match": {"bearer_ref": "{{secret:PEER}}"}, "role": "agent",
                 "grants": ["workflow.run:triage*"], "labels": {"team": "ops"}},
                {"id": "ops", "match": {"san": "spiffe://corp/ops/*"}, "role": "operator"},
            ]
        }));
        let declared = declared_principals(&settings);
        assert_eq!(
            declared.keys().collect::<Vec<_>>(),
            ["agent:peer", "operator"],
            "{declared:?}"
        );
        assert!(declared["operator"].is_operator());
        let r = Resolver::build(&settings, &secrets).unwrap();
        let ev = Evidence {
            bearer: secrets("PEER"),
            ..Default::default()
        };
        match r.resolve(&ev, false, None) {
            Resolution::Named(p, _) => assert_eq!(declared["agent:peer"], p),
            other => panic!("the peer's bearer names it: {other:?}"),
        }
    }

    /// The evidence table on the listener F01 was found on: a client CA, a
    /// server bearer AND principal rules. A bearer, when presented, decides —
    /// success or failure — and the certificate is consulted only when no
    /// bearer was; an unmatched certificate is nobody, never the operator.
    #[test]
    fn a_bearer_decides_when_presented_and_a_cert_only_when_it_is_not() {
        let r = Resolver::build(
            &a2a(json!({
                "listen": "https://0.0.0.0:8443",
                "url": "https://agent.example",
                "tls": {"cert": "c", "key": "k", "client_ca": "ca"},
                "bearer": "{{secret:B}}",
                "principals": [
                    {"match": {"san": "spiffe://corp/ops/*"}, "role": "operator"},
                    {"match": {"san": "spiffe://corp/team/*"}, "role": "user", "grants": ["knowledge.*"]},
                    {"id": "peer", "match": {"bearer_ref": "{{secret:PEER}}"}, "role": "agent"},
                    {"match": {"sub": "nobody"}, "role": "anonymous"},
                ]
            })),
            &secrets,
        )
        .unwrap();
        let team = || cert(&["spiffe://corp/team/alice"], None);
        let other = || cert(&["spiffe://other/x"], None);
        let resolve = |e: Evidence| r.resolve(&e, false, Some(&OneSession));

        // The server bearer is the operator whatever certificate came with it…
        assert_eq!(
            named(&resolve(ev(Some("server-bearer"), other()))),
            ("operator", Via::Bearer)
        );
        assert_eq!(
            named(&resolve(ev(Some("server-bearer"), team()))),
            ("operator", Via::Bearer)
        );
        // …a rule's bearer is that rule…
        assert_eq!(
            named(&resolve(ev(Some("s3cr3t"), team()))),
            ("agent:peer", Via::Bearer)
        );
        // …and a bearer that matches nothing FAILS, rather than falling back
        // to the certificate it arrived with.
        assert_eq!(
            resolve(ev(Some("junk"), team())),
            Resolution::Unauthenticated { presented: true }
        );
        // A session token goes to the sessions and nowhere else.
        assert_eq!(
            named(&resolve(ev(Some("agentd_at_live"), other()))),
            ("user:dev", Via::Session)
        );
        assert_eq!(
            resolve(ev(Some("agentd_at_dead"), team())),
            Resolution::Unauthenticated { presented: true }
        );
        assert_eq!(
            r.resolve(&ev(Some("agentd_at_live"), None), false, None),
            Resolution::Unauthenticated { presented: true },
            "with no session store every session token fails"
        );
        // No bearer: the certificate decides, by the rules.
        let t = resolve(ev(None, team()));
        assert_eq!(named(&t), ("user:san=spiffe://corp/team/alice", Via::Cert));
        assert_eq!(
            named(&resolve(ev(None, cert(&["spiffe://corp/ops/root"], None)))),
            ("operator", Via::Cert)
        );
        // F01: a certificate the CA signed that matches no rule is NOT the
        // operator on a listener whose operator credential is the bearer.
        assert_eq!(resolve(ev(None, other())), Resolution::NoRole);
        // An anonymous-role rule grants no role.
        assert_eq!(
            resolve(ev(None, cert(&[], Some("nobody")))),
            Resolution::NoRole
        );
        // Nothing at all, even from loopback: this bind is not loopback.
        let local = Evidence {
            local: true,
            ..Default::default()
        };
        assert_eq!(
            resolve(local),
            Resolution::Unauthenticated { presented: false }
        );
        // And a unix peer is the operator, whatever it presents.
        assert_eq!(
            named(&r.resolve(&ev(Some("junk"), None), true, None)),
            ("operator", Via::Unix)
        );

        // With no rules at all, any verified certificate is the operator.
        let bare = Resolver::build(
            &a2a(
                json!({"listen": "https://0.0.0.0:8443", "url": "https://agent.example",
                "tls": {"cert": "c", "key": "k", "client_ca": "ca"}, "bearer": "{{secret:B}}"}),
            ),
            &secrets,
        )
        .unwrap();
        assert_eq!(
            named(&bare.resolve(&ev(None, other()), false, None)),
            ("operator", Via::Cert)
        );
        assert_eq!(
            bare.resolve(&ev(Some("junk"), other()), false, None),
            Resolution::Unauthenticated { presented: true }
        );
    }

    /// The implicit operator is a property of the BIND, and never of a
    /// browser. A same-host reverse proxy relays every request from loopback,
    /// so on a wildcard bind a loopback peer must buy nothing; and a page on
    /// any site can make a local browser POST, so a request carrying `Origin`
    /// is never the operator even on a no-auth loopback daemon.
    #[test]
    fn implicit_operator_needs_a_loopback_bind() {
        let with = |doc: Value, local: bool, origin: bool| {
            Resolver::build(&a2a(doc), &secrets).unwrap().resolve(
                &Evidence {
                    local,
                    origin,
                    ..Default::default()
                },
                false,
                None,
            )
        };
        let proxy = json!({
            "listen": "https://0.0.0.0:8443", "url": "https://agent.example",
            "tls": {"cert": "c", "key": "k"}, "bearer": "{{secret:B}}",
            "device_grant": {"enabled": true},
        });
        assert_eq!(
            with(proxy.clone(), true, false),
            Resolution::Unauthenticated { presented: false },
            "a relayed request from loopback"
        );
        assert_eq!(
            with(proxy, false, false),
            Resolution::Unauthenticated { presented: false }
        );
        let open = json!({"listen": "http://127.0.0.1:8080"});
        assert_eq!(
            named(&with(open.clone(), true, false)),
            ("operator", Via::Implicit)
        );
        assert_eq!(
            with(
                json!({"listen": "http://127.0.0.1:8080", "bearer": "{{secret:B}}"}),
                true,
                false
            ),
            Resolution::Unauthenticated { presented: false },
            "a loopback listener with a bearer asks for it"
        );
        assert_eq!(
            with(open, true, true),
            Resolution::Unauthenticated { presented: false },
            "a browser is never the implicit operator"
        );
    }

    #[test]
    fn bearer_principals_get_their_declared_distinct_ids() {
        let r = Resolver::build(
            &a2a(json!({
                "listen": "http://127.0.0.1:8080",
                "principals": [
                    {"id": "token-a", "match": {"bearer_ref": "{{secret:A}}"}, "role": "user"},
                    {"id": "token-c", "match": {"bearer_ref": "{{secret:C}}"}, "role": "user"},
                    {"id": "ops", "match": {"bearer_ref": "{{secret:OPS}}"}, "role": "operator"},
                    {"id": "gone", "match": {"bearer_ref": "{{secret:ANON}}"}, "role": "anonymous"},
                ]
            })),
            &secrets,
        )
        .unwrap();
        let a = r.resolve(&ev(Some("token-a"), None), false, None);
        let c = r.resolve(&ev(Some("token-c"), None), false, None);
        assert_eq!(named(&a), ("user:token-a", Via::Bearer));
        assert_eq!(named(&c), ("user:token-c", Via::Bearer));
        let Resolution::Named(pa, _) = &a else {
            unreachable!()
        };
        assert_eq!(r.rule_of(pa), Some("token-a"));
        let ops = r.resolve(&ev(Some("ops-bearer"), None), false, None);
        assert_eq!(named(&ops), ("operator", Via::Bearer));
        // An anonymous-role bearer rule names nobody.
        assert_eq!(
            r.resolve(&ev(Some("anon-bearer"), None), false, None),
            Resolution::Unauthenticated { presented: true }
        );
        let status = r.status();
        assert_eq!(status["principals"][0]["id"], "token-a", "{status}");
        assert_eq!(status["implicit_operator"], false);
    }

    #[test]
    fn one_secret_cannot_mean_two_principals() {
        let build = |doc: Value| Resolver::build(&a2a(doc), &secrets).map(|_| ());
        let err = build(json!({"bearer": "{{secret:A}}", "principals": [
            {"id": "a", "match": {"bearer_ref": "{{secret:A}}"}, "role": "user"}
        ]}))
        .unwrap_err();
        assert!(err.contains("a2a.bearer"), "{err}");
        let err = build(json!({"principals": [
            {"id": "a", "match": {"bearer_ref": "{{secret:A}}"}, "role": "user"},
            {"id": "b", "match": {"bearer_ref": "{{secret:A}}"}, "role": "agent"}
        ]}))
        .unwrap_err();
        assert!(err.contains("another rule"), "{err}");
        let reserved = |k: &str| (k == "X").then(|| "agentd_at_looks_like_a_session".to_string());
        let err = Resolver::build(
            &a2a(json!({"principals": [
                {"id": "a", "match": {"bearer_ref": "{{secret:X}}"}, "role": "user"}
            ]})),
            &reserved,
        )
        .map(|_| ())
        .unwrap_err();
        assert!(err.contains("agentd_at_"), "{err}");
        let err = Resolver::build(&a2a(json!({"bearer": "{{secret:X}}"})), &reserved)
            .map(|_| ())
            .unwrap_err();
        assert!(err.contains("agentd_at_"), "{err}");
        // Distinct secrets are fine.
        build(json!({"bearer": "{{secret:B}}", "principals": [
            {"id": "a", "match": {"bearer_ref": "{{secret:A}}"}, "role": "user"},
            {"id": "c", "match": {"bearer_ref": "{{secret:C}}"}, "role": "user"}
        ]}))
        .unwrap();
    }

    /// A certificate can never spell a declared principal id.
    ///
    /// The rule `{id: deploy-bot, match: {bearer_ref}}` owns everything its
    /// bearer started. A certificate whose CN — or first SAN — is `deploy-bot`,
    /// admitted by an unrelated `san` rule without an id, used to resolve to
    /// `user:deploy-bot` as well, and so read and cancelled that principal's
    /// tasks and conversations and shared its rate bucket. The `cn=`/`san=`
    /// marker keeps derived ids in a namespace no declared id can enter.
    #[test]
    fn a_certificate_id_never_collides_with_a_declared_one() {
        let r = Resolver::build(
            &a2a(json!({
                "principals": [
                    {"id": "deploy-bot", "match": {"bearer_ref": "{{secret:DEPLOY}}"}, "role": "user"},
                    {"match": {"san": "*.corp"}, "role": "user"}
                ]
            })),
            &secrets,
        )
        .unwrap();
        let declared = r.resolve(&ev(Some("d3pl0y"), None), false, None);
        assert_eq!(named(&declared).0, "user:deploy-bot");
        // CN `deploy-bot`, admitted by the san rule through a SAN it matches.
        let by_cn = r.resolve(
            &ev(None, cert(&["x.corp"], Some("deploy-bot"))),
            false,
            None,
        );
        assert_eq!(named(&by_cn).0, "user:cn=deploy-bot");
        // No CN; the first SAN is `deploy-bot` and a later one matches the rule.
        let by_san = r.resolve(
            &ev(None, cert(&["deploy-bot", "x.corp"], None)),
            false,
            None,
        );
        assert_eq!(named(&by_san).0, "user:san=deploy-bot");
        let Resolution::Named(p, _) = &by_cn else {
            unreachable!()
        };
        assert_eq!(r.rule_of(p), None, "no rule declared the certificate's id");
    }

    /// The backstop behind the validation that requires `id` on bearer_ref
    /// and any rules: a rule that names nobody, matched by evidence that names
    /// nobody, does not name anybody. Built past validation on purpose — this
    /// is the line that holds when validation is not what built the rules.
    #[test]
    fn evidence_that_names_nobody_never_becomes_user_unknown() {
        let r = Resolver::build(
            &a2a(json!({"principals": [{"match": {"any": true}, "role": "user"}]})),
            &secrets,
        )
        .unwrap();
        assert_eq!(
            r.resolve(&Evidence::default(), false, None),
            Resolution::Unauthenticated { presented: false }
        );
        // The same rule still names a certificate holder by its CN.
        let holder = r.resolve(&ev(None, cert(&[], Some("alice"))), false, None);
        assert_eq!(named(&holder), ("user:cn=alice", Via::Cert));
    }

    /// Every field a rule names must match, and `sub` is a glob as `san`
    /// is: a certificate admitted by one field alone is nobody's, and a
    /// bearer whose rule names a certificate field is admitted only beside
    /// a certificate that field matches.
    #[test]
    fn every_field_a_rule_names_must_match() {
        let r = Resolver::build(
            &a2a(json!({
                "listen": "https://0.0.0.0:8443",
                "url": "https://agent.example",
                "tls": {"cert": "c", "key": "k", "client_ca": "ca"},
                "principals": [
                    {"id": "ops", "match": {"san": "spiffe://corp/ops/*", "sub": "ops-*"}, "role": "user"},
                    {"id": "ci", "match": {"bearer_ref": "{{secret:A}}", "san": "spiffe://corp/ci"}, "role": "agent"}
                ]
            })),
            &secrets,
        )
        .unwrap();
        let at = |bearer: Option<&str>, sans: &[&str], sub: Option<&str>| {
            r.resolve(&ev(bearer, cert(sans, sub)), false, None)
        };
        assert_eq!(
            named(&at(None, &["spiffe://corp/ops/a"], Some("ops-a"))).0,
            "user:ops"
        );
        assert_eq!(
            at(None, &["spiffe://corp/ops/a"], Some("dev-a")),
            Resolution::NoRole
        );
        assert_eq!(
            at(None, &["spiffe://corp/dev/a"], Some("ops-a")),
            Resolution::NoRole
        );
        assert_eq!(
            named(&at(Some("token-a"), &["spiffe://corp/ci"], None)).0,
            "agent:ci"
        );
        let refused = Resolution::Unauthenticated { presented: true };
        assert_eq!(at(Some("token-a"), &["spiffe://corp/other"], None), refused);
        assert_eq!(r.resolve(&ev(Some("token-a"), None), false, None), refused);
    }

    #[test]
    fn glob_matches_a_single_star() {
        assert!(glob("a*c", "abc") && glob("*", "x") && !glob("a*c", "abx"));
    }
}
