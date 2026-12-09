// SPDX-License-Identifier: AGPL-3.0-only
//! **Typed principals** (RFC 0044 §5.2): who a caller is, as the tuple the
//! transport that authenticated it established — never as the display
//! string. A display string can collide: every device an operator approves
//! under one name is `user:<name>`, an operator-scope device session is
//! `operator:<name>`, and a certificate's CN can read like anybody. The tuple
//! cannot: its `source` says how the caller was authenticated, so two
//! callers that share a string are still two principals.
//!
//! Every key derived for a principal — [`PrincipalRef::grant_id`] — is a
//! SHA-256 over the tuple's fields, each length-prefixed, so a field holding
//! a separator character cannot make two tuples encode alike. The display
//! string is derived from the tuple ([`PrincipalRef::display`]) and is never
//! parsed back.

use serde::{Deserialize, Serialize};

/// How a principal was authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// An identity provider's verified token: its issuer and subject.
    Oidc,
    /// A platform's verified invocation assertion (RFC 0058 §3): its
    /// issuer, its tenant, and the person its subject claim names — empty
    /// when it names none and the tenant itself is the caller.
    Assertion,
    /// A verified client certificate: its CA and public key.
    X509,
    /// A bearer secret a principal rule names, or an `any` rule.
    Bearer,
    /// A device-grant session (RFC 0043), by the name its approver gave it.
    Device,
    /// An AAuth identity.
    Aauth,
    /// The operator: the unix listener's peer, the server bearer, a
    /// certificate no rule names, the loopback default. `stable_id` names a
    /// per-person operator, and is empty for the bare operator.
    Operator,
    /// Work nobody typed: `identity.autonomous_as`.
    Autonomous,
    /// An instance child this daemon spawned, over the channel it handed
    /// the child at spawn: `stable_id` is the child's handle.
    Instance,
    /// A verified WIMSE workload (RFC 0060): `issuer` is its trust domain,
    /// `stable_id` its Workload Identifier.
    Wimse,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Oidc => "oidc",
            Source::Assertion => "assertion",
            Source::X509 => "x509",
            Source::Bearer => "bearer",
            Source::Device => "device",
            Source::Aauth => "aauth",
            Source::Operator => "operator",
            Source::Autonomous => "autonomous",
            Source::Instance => "instance",
            Source::Wimse => "wimse",
        }
    }
}

/// The issuer every principal agentd itself authenticated is under.
pub const AGENTD: &str = "agentd";

/// An IdP identity a session proved by signing in at the IdP itself (RFC
/// 0044 §5.2): the provider, the issuer and subject its verified ID token
/// named, and when. A federated session is issued with one; a device
/// session gains one by enrolling, or by signing in for a name already
/// bound. It lives and dies with its session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdpProof {
    /// The `identity.providers` entry.
    pub idp: String,
    pub iss: String,
    pub sub: String,
    pub at_ms: u64,
}

/// A principal as the tuple its transport established.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PrincipalRef {
    pub source: Source,
    /// The identity provider's issuer (`oidc`); the client CA (`x509`);
    /// `agentd` for every principal agentd authenticated itself.
    pub issuer: String,
    /// The tenant of a multi-tenant issuer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// `oidc`: the issuer's subject; `x509`: the SHA-256 of the
    /// certificate's SubjectPublicKeyInfo, hex; `bearer`: the rule's id;
    /// `device`: the name its approver gave it; `operator`: the per-person
    /// operator's id, empty for the bare operator; `autonomous`: the actor.
    pub stable_id: String,
    /// `oidc`: the client of the token that authenticated the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
}

impl PrincipalRef {
    /// A principal agentd authenticated itself, under [`AGENTD`].
    pub fn local(source: Source, stable_id: &str) -> PrincipalRef {
        PrincipalRef {
            source,
            issuer: AGENTD.to_string(),
            tenant: None,
            stable_id: stable_id.to_string(),
            client: None,
        }
    }

    /// The bare operator: no person named.
    pub fn operator() -> PrincipalRef {
        PrincipalRef::local(Source::Operator, "")
    }

    /// Whether this is the bare operator, which names no person.
    pub fn is_bare_operator(&self) -> bool {
        self.source == Source::Operator && self.stable_id.is_empty()
    }

    /// The key of this principal's delegation grant at the identity
    /// provider `idp_iss`: `sha256(enc("grant") ‖ enc(source) ‖ enc(issuer)
    /// ‖ enc(tenant) ‖ enc(stable_id) ‖ enc(idp_iss))`, hex, where `enc` is
    /// a four-byte big-endian length then the bytes (an absent field is
    /// empty). Every cache, pool and lock a grant has is keyed by it.
    pub fn grant_id(&self, idp_iss: &str) -> String {
        let parts: [&[u8]; 6] = [
            b"grant",
            self.source.as_str().as_bytes(),
            self.issuer.as_bytes(),
            self.tenant.as_deref().unwrap_or_default().as_bytes(),
            self.stable_id.as_bytes(),
            idp_iss.as_bytes(),
        ];
        let mut enc = Vec::new();
        for p in parts {
            enc.extend_from_slice(&(p.len() as u32).to_be_bytes());
            enc.extend_from_slice(p);
        }
        crate::sha::sha256_hex(&enc)
    }

    /// The display string, derived from the tuple and never parsed back: an
    /// identity provider's principal is `user:oidc:<iss>#<sub>`, a namespace
    /// no transport matcher produces — and a multi-tenant issuer's
    /// `user:oidc:<iss>#<tenant>/<sub>`, so two tenants' people who share a
    /// subject are two principals. The tenant is written with `%` and `/`
    /// escaped, so the first `/` after `#` always ends it. A platform's
    /// assertion names `user:assertion:<iss>#<tenant>/<sub>`, or with no
    /// person the tenant itself, `agent:assertion:<iss>#<tenant>`.
    pub fn display(&self) -> String {
        let escaped = |t: &str| t.replace('%', "%25").replace('/', "%2F");
        match (self.source, &self.tenant) {
            (Source::Oidc, Some(t)) => format!(
                "user:oidc:{}#{}/{}",
                self.issuer,
                escaped(t),
                self.stable_id
            ),
            (Source::Assertion, Some(t)) if self.stable_id.is_empty() => {
                format!("agent:assertion:{}#{}", self.issuer, escaped(t))
            }
            (Source::Assertion, Some(t)) => format!(
                "user:assertion:{}#{}/{}",
                self.issuer,
                escaped(t),
                self.stable_id
            ),
            _ => self.display_untenanted(),
        }
    }

    fn display_untenanted(&self) -> String {
        match self.source {
            Source::Oidc => format!("user:oidc:{}#{}", self.issuer, self.stable_id),
            Source::Assertion if self.stable_id.is_empty() => {
                format!("agent:assertion:{}", self.issuer)
            }
            Source::Assertion => format!("user:assertion:{}#{}", self.issuer, self.stable_id),
            Source::X509 => format!("x509:{}", self.stable_id),
            Source::Bearer | Source::Device => format!("user:{}", self.stable_id),
            Source::Aauth => format!("aauth:{}", self.stable_id),
            Source::Operator if self.stable_id.is_empty() => "operator".to_string(),
            Source::Operator => format!("operator:{}", self.stable_id),
            Source::Autonomous => self.stable_id.clone(),
            Source::Instance => format!("instance:{}", self.stable_id),
            Source::Wimse => format!("workload:{}", self.stable_id),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The grant key is over the tuple, each field length-prefixed: two
    /// principals that share a display string, or whose fields would join
    /// alike, never share a key; one principal at two providers has two.
    #[test]
    fn a_grant_key_is_the_tuple_never_the_string() {
        let device = PrincipalRef::local(Source::Device, "alice");
        let rule = PrincipalRef::local(Source::Bearer, "alice");
        assert_eq!(device.display(), rule.display(), "one display string");
        let idp = "https://acme.okta.com";
        assert_ne!(device.grant_id(idp), rule.grant_id(idp));
        assert_ne!(
            device.grant_id(idp),
            device.grant_id("https://other.example")
        );
        // A separator inside a field does not move the boundary.
        let a = PrincipalRef {
            issuer: "ab".into(),
            ..PrincipalRef::local(Source::Oidc, "c")
        };
        let b = PrincipalRef {
            issuer: "a".into(),
            ..PrincipalRef::local(Source::Oidc, "bc")
        };
        assert_ne!(a.grant_id(idp), b.grant_id(idp));
        assert_eq!(a.grant_id(idp).len(), 64);
        assert_eq!(a.grant_id(idp), a.clone().grant_id(idp), "stable");
        // An IdP's principal lives where no matcher reaches.
        let o = PrincipalRef {
            issuer: "https://acme.okta.com".into(),
            ..PrincipalRef::local(Source::Oidc, "00u1alice")
        };
        assert_eq!(o.display(), "user:oidc:https://acme.okta.com#00u1alice");
        // Two tenants' people who share a subject are two principals, and
        // a tenant cannot pose as a subject's prefix.
        let tenant = |t: &str, sub: &str| PrincipalRef {
            tenant: Some(t.into()),
            ..PrincipalRef {
                issuer: "https://login.example".into(),
                ..PrincipalRef::local(Source::Oidc, sub)
            }
        };
        assert_eq!(
            tenant("acme", "00u1").display(),
            "user:oidc:https://login.example#acme/00u1"
        );
        assert_ne!(
            tenant("acme", "00u1").display(),
            tenant("globex", "00u1").display()
        );
        assert_ne!(tenant("a/b", "c").display(), tenant("a", "b/c").display());
        // A platform's assertion: a person in a tenant, or the tenant.
        let assertion = |t: &str, sub: &str| PrincipalRef {
            source: Source::Assertion,
            issuer: "forge/invocation-token".into(),
            tenant: Some(t.into()),
            stable_id: sub.into(),
            client: None,
        };
        assert_eq!(Source::Assertion.as_str(), "assertion");
        assert_eq!(
            assertion("inst/1", "u1").display(),
            "user:assertion:forge/invocation-token#inst%2F1/u1"
        );
        assert_eq!(
            assertion("inst-1", "").display(),
            "agent:assertion:forge/invocation-token#inst-1"
        );
        assert_ne!(
            assertion("a", "u").grant_id(idp),
            PrincipalRef {
                source: Source::Oidc,
                ..assertion("a", "u")
            }
            .grant_id(idp),
            "an assertion's person is not an IdP's"
        );
        assert!(PrincipalRef::operator().is_bare_operator());
        assert!(!PrincipalRef::local(Source::Operator, "alice").is_bare_operator());
        assert_eq!(
            PrincipalRef::local(Source::Operator, "alice").display(),
            "operator:alice"
        );
    }
}
