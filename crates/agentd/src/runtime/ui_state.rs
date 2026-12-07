// SPDX-License-Identifier: AGPL-3.0-only
//! **A thread's shared state** (RFC 0059 §4.4): the AG-UI `state` document an
//! application and the agent keep in step, held by agentd with the
//! conversation (§10 D2: agentd owns threads).
//!
//! - The caller writes it: a run's input `state` replaces it (the AG-UI
//!   door, [`Runtime::ui_state_set_by`]).
//! - A workflow writes it: the `ui.state` node `set`s it whole or `patch`es
//!   it (RFC 6902) — [`Runtime::ui_state_step`].
//! - A turn reads it, through the prompt template's `ui_state` (as data the
//!   caller supplied, never instructions).
//! - The door tells a consumer what changed: each write is a revision, and a
//!   patch's revision keeps its operations (in memory, the last
//!   [`LOG_MAX`]), so a run tells `STATE_DELTA` where the operations since
//!   its consumer's baseline are all known and `STATE_SNAPSHOT` otherwise.

use std::collections::VecDeque;

use serde_json::{Value, json};

use super::reactor::Runtime;
use crate::engine::run::StepStatus;

/// How many revisions' operations a conversation keeps for deltas.
pub(crate) const LOG_MAX: usize = 64;
/// How much of the state a prompt carries, in bytes of its JSON.
const PROMPT_MAX: usize = 16 * 1024;

/// The operations of one revision: `None` for a whole replacement, which a
/// consumer is told as a snapshot.
pub(crate) type Revision = (u64, Option<Value>);

impl Runtime {
    /// Write conversation `conv`'s state: `doc` as revision `rev + 1`, with
    /// `ops` the patch that made it (`None`: replaced whole).
    fn ui_state_write(
        &mut self,
        conv: &str,
        principal: Option<&str>,
        doc: Value,
        ops: Option<Value>,
    ) -> u64 {
        let c = self.context_for(conv, principal);
        c.ui_state = Some(doc);
        c.ui_state_rev += 1;
        let rev = c.ui_state_rev;
        c.touch();
        let log = self
            .ui_state_log
            .entry(conv.to_string())
            .or_insert_with(VecDeque::new);
        log.push_back((rev, ops));
        while log.len() > LOG_MAX {
            log.pop_front();
        }
        rev
    }

    /// The caller's state for conversation `conv` (an AG-UI run's input
    /// `state`): it replaces the document, unless it is the document already.
    #[cfg_attr(not(feature = "a2a"), allow(dead_code))]
    pub(crate) fn ui_state_set_by(
        &mut self,
        conv: &str,
        principal: Option<&str>,
        state: Value,
    ) -> u64 {
        if let Some(c) = self.contexts.get(conv)
            && c.ui_state.as_ref() == Some(&state)
        {
            return c.ui_state_rev;
        }
        self.ui_state_write(conv, principal, state, None)
    }

    /// Conversation `conv`'s state as a transport tells it: `{rev, doc, log}`,
    /// `log` the revisions whose operations are kept, oldest first.
    #[cfg_attr(not(feature = "a2a"), allow(dead_code))]
    pub(crate) fn ui_state_view(&self, conv: &str) -> Value {
        let (doc, rev) = self
            .contexts
            .get(conv)
            .map(|c| (c.ui_state.clone(), c.ui_state_rev))
            .unwrap_or((None, 0));
        let log: Vec<Value> = self
            .ui_state_log
            .get(conv)
            .into_iter()
            .flatten()
            .map(|(r, ops)| json!([r, ops]))
            .collect();
        json!({"rev": rev, "doc": doc.unwrap_or_else(|| json!({})), "log": log})
    }

    /// The conversation a run's state belongs to: the conversation of the
    /// task tracking it (the thread a caller's message started it in), else
    /// the run's own.
    fn run_conversation(&self, run_id: &str) -> Option<String> {
        let r = self.runs.get(run_id)?;
        #[cfg(feature = "a2a")]
        if let Some(c) = r
            .task
            .as_ref()
            .and_then(|t| self.tasks.get(t))
            .map(|t| t.conversation.clone())
        {
            return Some(c);
        }
        r.conversation.clone()
    }

    /// The `ui.state` step: write its run's thread's state — `set` whole, or
    /// `patch` with an RFC 6902 patch, atomically — and finish with the
    /// state as it now stands.
    pub(crate) fn ui_state_step(
        &mut self,
        run_id: &str,
        step_id: &str,
        spec: &serde_json::Map<String, Value>,
    ) {
        let out = self.ui_state_apply(run_id, spec);
        match out {
            Ok(v) => {
                self.run_log(run_id).info(
                    "ui.state.written",
                    json!({"run": run_id, "step": step_id, "rev": v["rev"]}),
                );
                self.finish_step_pub(run_id, step_id, StepStatus::Done, Some(v), None, 0)
            }
            Err(e) => self.finish_step_pub(run_id, step_id, StepStatus::Failed, None, Some(e), 0),
        }
    }

    fn ui_state_apply(
        &mut self,
        run_id: &str,
        spec: &serde_json::Map<String, Value>,
    ) -> Result<Value, String> {
        let Some(conv) = self.run_conversation(run_id) else {
            return Err(
                "ui.state: this run belongs to no conversation, so to no thread \
                        whose state it could write (start it from a message)"
                    .into(),
            );
        };
        if conv == crate::context::ROOT {
            return Err("ui.state: the root context is the agent's own, not a thread".into());
        }
        let principal = self.runs.get(run_id).and_then(|r| r.principal.clone());
        let current = self
            .contexts
            .get(&conv)
            .and_then(|c| c.ui_state.clone())
            .unwrap_or_else(|| json!({}));
        let (doc, ops) = match (spec.get("set"), spec.get("patch")) {
            (Some(v), None) => (v.clone(), None),
            (None, Some(p)) => {
                let doc = crate::jsonpatch::apply(&current, p)
                    .map_err(|e| format!("ui.state: the patch does not apply: {e}"))?;
                (doc, Some(p.clone()))
            }
            _ => return Err("ui.state: exactly one of `set` and `patch`".into()),
        };
        let rev = self.ui_state_write(&conv, principal.as_deref(), doc.clone(), ops);
        Ok(json!({"state": doc, "rev": rev}))
    }
}

/// The prompt template's `ui_state`: the document as JSON text, bounded, or
/// nothing when the thread has none (or an empty one).
pub(crate) fn prompt_value(ctx: Option<&crate::context::ContextState>) -> Value {
    let Some(doc) = ctx.and_then(|c| c.ui_state.as_ref()) else {
        return json!({"json": ""});
    };
    if doc.as_object().is_some_and(|o| o.is_empty()) {
        return json!({"json": ""});
    }
    let mut text = serde_json::to_string_pretty(doc).unwrap_or_default();
    if text.len() > PROMPT_MAX {
        let mut cut = PROMPT_MAX;
        while cut > 0 && !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push_str("\n… (cut: the state is longer than the prompt carries)");
    }
    json!({"json": text})
}

/// What a consumer whose state stands at revision `told` is told so it
/// stands at `view`'s: nothing, a delta (every revision since is a patch
/// still kept), or a snapshot.
#[cfg_attr(not(feature = "a2a"), allow(dead_code))]
pub(crate) enum Tell {
    Nothing,
    Delta(Vec<Value>),
    Snapshot(Value),
}

#[cfg_attr(not(feature = "a2a"), allow(dead_code))]
pub(crate) fn tell(view: &Value, told: u64) -> Tell {
    let rev = view["rev"].as_u64().unwrap_or(0);
    if rev <= told {
        return Tell::Nothing;
    }
    let mut ops = Vec::new();
    let mut next = told + 1;
    for e in view["log"].as_array().into_iter().flatten() {
        let r = e[0].as_u64().unwrap_or(0);
        if r < next {
            continue;
        }
        if r != next {
            break;
        }
        match e[1].as_array() {
            Some(o) => ops.extend(o.iter().cloned()),
            None => return Tell::Snapshot(view["doc"].clone()),
        }
        next += 1;
    }
    if next == rev + 1 {
        Tell::Delta(ops)
    } else {
        Tell::Snapshot(view["doc"].clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A consumer is told a delta when every revision since its own is a
    /// kept patch, and a snapshot when one was a whole replacement or has
    /// left the log.
    #[test]
    fn a_consumer_is_told_a_delta_or_a_snapshot() {
        let view = json!({"rev": 4, "doc": {"a": 3}, "log": [
            [2, null],
            [3, [{"op": "replace", "path": "/a", "value": 2}]],
            [4, [{"op": "replace", "path": "/a", "value": 3}]],
        ]});
        assert!(matches!(tell(&view, 4), Tell::Nothing));
        match tell(&view, 2) {
            Tell::Delta(ops) => assert_eq!(ops.len(), 2),
            _ => panic!("two kept patches are a delta"),
        }
        assert!(
            matches!(tell(&view, 1), Tell::Snapshot(_)),
            "a replacement since"
        );
        assert!(
            matches!(tell(&view, 0), Tell::Snapshot(_)),
            "revision 1 left the log"
        );
    }

    #[test]
    fn the_prompt_carries_the_state_as_text_bounded() {
        let mut c = crate::context::ContextState::new(crate::context::ContextKind::Conversation, 0);
        assert_eq!(prompt_value(Some(&c)), json!({"json": ""}));
        c.ui_state = Some(json!({}));
        assert_eq!(prompt_value(Some(&c)), json!({"json": ""}));
        c.ui_state = Some(json!({"plan": ["a"]}));
        assert!(
            prompt_value(Some(&c))["json"]
                .as_str()
                .unwrap()
                .contains("\"plan\"")
        );
        c.ui_state = Some(json!({"big": "x".repeat(PROMPT_MAX * 2)}));
        let t = prompt_value(Some(&c))["json"].as_str().unwrap().to_string();
        assert!(t.len() < PROMPT_MAX + 100 && t.ends_with("carries)"));
    }
}
