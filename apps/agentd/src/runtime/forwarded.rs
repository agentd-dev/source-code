// SPDX-License-Identifier: AGPL-3.0-only
//! A caller's forwarded credentials and claims, as the work it started
//! spends and reads them (RFC 0058 §5).
//!
//! **Spent** by an `http.endpoints` entry whose `auth` is `kind: forwarded`
//! (an MCP server's is the delegation supervisor's, `delegation`): only for
//! work an inbound caller of the `from` issuer started — the run acts
//! through that caller's inbound session — and never for work a subagent
//! asked for; only to a URL the credential's `to` matches, checked before
//! a byte is sent; only while the caller's value is good. The value is put
//! in the request's header and nowhere else: not in a log line, the step's
//! output, or the run's record.
//!
//! **Read**: the claims the issuer's `claims` selected from the caller's
//! verified token are the run's `caller.<name>`, beside `caller.principal`.

use serde_json::{Map, Value, json};

use crate::runtime::reactor::Runtime;

impl Runtime {
    /// The header `auth` (`kind: forwarded`) adds to run `run_id`'s request
    /// to `url`: the run's caller's, as [`Runtime::forwarded_header`] says.
    pub(crate) fn forwarded_for_run(
        &self,
        run_id: &str,
        auth: &crate::config::settings::Auth,
        url: &str,
    ) -> Result<(String, String), String> {
        let run = self.runs.get(run_id);
        let principal = run.and_then(|r| r.principal.as_deref());
        let session = run.and_then(|r| r.session.as_deref());
        let subagent = run.is_some_and(|r| r.subagent.is_some());
        #[cfg(all(feature = "a2a", feature = "oauth"))]
        {
            self.forwarded_header(auth, url, principal, session, subagent)
        }
        #[cfg(not(all(feature = "a2a", feature = "oauth")))]
        {
            let _ = (auth, url, principal, session, subagent);
            Err("auth.kind forwarded needs the `a2a` and `oauth` features".into())
        }
    }

    /// The listener's session store, while the listener is up.
    #[cfg(feature = "a2a")]
    pub(crate) fn inbound_sessions(&self) -> Option<&std::sync::Arc<crate::a2a::oauth::Sessions>> {
        self.a2a_serving.as_ref()?.sessions.as_ref()
    }

    /// The `caller` object of work by `principal` acting through
    /// `session`: `{principal, <claim>…}` — the claims the caller of an
    /// inbound session was verified with, while that session is kept.
    pub(crate) fn caller_of(&self, principal: Option<&str>, session: Option<&str>) -> Value {
        let mut out = Map::new();
        #[cfg(feature = "a2a")]
        if let (Some(sid), Some(sessions)) = (
            session.filter(|s| s.starts_with(crate::a2a::INBOUND_SID_PREFIX)),
            self.inbound_sessions(),
        ) && let Some(claims) = sessions.inbound_claims(principal, sid)
        {
            out.extend(claims);
        }
        #[cfg(not(feature = "a2a"))]
        let _ = session;
        out.insert("principal".into(), json!(principal));
        Value::Object(out)
    }

    /// The header `auth` (`kind: forwarded`) adds to a request to `url`
    /// made by work of `principal` acting through `session` — `subagent`
    /// when a subagent asked for it — or why none is sent: `Err` names the
    /// code (`forward_not_permitted`, `no_delegation`, `subject_expired`).
    #[cfg(all(feature = "a2a", feature = "oauth"))]
    pub(crate) fn forwarded_header(
        &self,
        auth: &crate::config::settings::Auth,
        url: &str,
        principal: Option<&str>,
        session: Option<&str>,
        subagent: bool,
    ) -> Result<(String, String), String> {
        use crate::a2a::oauth::{FORWARD_NOT_PERMITTED, NO_DELEGATION};
        let refused =
            |code: &str, why: String| format!("forwarded credential refused ({code}): {why}");
        let from = auth.from.as_deref().unwrap_or_default();
        let name = auth.credential.as_deref().unwrap_or_default();
        let issuer = crate::config::settings::inbound::issuer_named(&self.settings, from);
        let Some((issuer, f)) = issuer.and_then(|t| Some((t, t.forward.get(name)?))) else {
            return Err(refused(
                NO_DELEGATION,
                format!("a2a.inbound_tokens names no issuer {from:?} forwarding {name:?}"),
            ));
        };
        if !crate::config::settings::inbound::forward_allows(&f.to, url) {
            return Err(refused(
                FORWARD_NOT_PERMITTED,
                format!("{url} is outside {from}'s forward.{name}.to {:?}", f.to),
            ));
        }
        if subagent {
            return Err(refused(
                NO_DELEGATION,
                "work a subagent asked for spends no caller's forwarded credential".into(),
            ));
        }
        let Some(sessions) = self.inbound_sessions() else {
            return Err(refused(
                NO_DELEGATION,
                "no A2A listener holds a caller's credential".into(),
            ));
        };
        let held = sessions
            .spend_forwarded(principal, session, &issuer.issuer, name)
            .map_err(|e| refused(e.code, e.message))?;
        let header = auth
            .header
            .clone()
            .unwrap_or_else(|| "Authorization".into());
        let prefix = auth.prefix.as_deref().unwrap_or("Bearer ");
        Ok((header, format!("{prefix}{}", held.value)))
    }
}
