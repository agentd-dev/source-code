// SPDX-License-Identifier: AGPL-3.0-only
//! **Contexts**: the durable, self-compacting working memory of the root agent
//! (`context/root`) and of every A2A conversation (`context/<contextId>`). A
//! context is a versioned record of messages, a structured summary block, the
//! loaded skill set, the working **plan**, the last preflight verdict and a
//! token estimate. The runtime is its single writer and checkpoints it after
//! every turn, so nothing here needs locking and a crash loses at most the
//! turn in flight.
//!
//! The transcript representation here ([`Msg`]) is **serializable** (unlike
//! the provider wire type) and converts to [`crate::wire::intel::Message`]
//! at request time. Sub-modules: [`plan`] (the plan object), [`memory`] (the
//! durable KV), [`compact`] (compaction planning + application), [`skills`]
//! (skill catalogue/loaded set), [`tokens`] (estimates).

pub mod compact;
pub mod memory;
pub mod plan;
pub mod prompt;
pub mod skills;
pub mod tokens;

use crate::state::{Durable, Kind, now_ms};
use crate::store::StoreError;
use crate::wire::intel::{Message, ToolCall};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// The root context id: the one context that always exists, holding the root
/// agent's own working memory rather than any caller's conversation.
pub const ROOT: &str = "root";

/// One transcript entry. `ts` is wall-clock ms; tool results keep the parsed
/// JSON when the tool returned structured content (text otherwise).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum Msg {
    System {
        text: String,
        #[serde(default)]
        ts: u64,
    },
    User {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        principal: Option<String>,
        /// The id the sender gave the message (an A2A `messageId`, an AG-UI
        /// message's `id`): how a client that holds the message names it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        #[serde(default)]
        ts: u64,
    },
    Assistant {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tool_calls: Vec<ToolCall>,
        /// The model's reasoning that came before this message, as a person
        /// may read it (RFC 0059 §4.2): the summary or thinking text a
        /// provider returned, in order — never an encrypted or redacted
        /// block, which stays on the wire with the turn that made it
        /// ([`crate::wire::intel::ReasoningParts::display`]). Kept for the
        /// clients that show it; never sent back to a model.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        reasoning: Vec<String>,
        #[serde(default)]
        ts: u64,
    },
    Tool {
        id: String,
        name: String,
        content: Value,
        #[serde(default)]
        is_error: bool,
        #[serde(default)]
        ts: u64,
    },
    /// A runtime note (a run finished, a subagent reported, an instruction
    /// changed…) — rendered to the model as a system message.
    Note {
        text: String,
        #[serde(default)]
        ts: u64,
    },
}

impl Msg {
    pub fn system(text: impl Into<String>) -> Msg {
        Msg::System {
            text: text.into(),
            ts: now_ms(),
        }
    }
    pub fn user(text: impl Into<String>, principal: Option<String>) -> Msg {
        Msg::User {
            text: text.into(),
            principal,
            id: None,
            ts: now_ms(),
        }
    }
    pub fn assistant(text: Option<String>, tool_calls: Vec<ToolCall>) -> Msg {
        Msg::Assistant {
            text,
            tool_calls,
            reasoning: Vec::new(),
            ts: now_ms(),
        }
    }
    /// A user message under the id its sender gave it.
    pub fn with_id(mut self, message_id: Option<String>) -> Msg {
        if let Msg::User { id, .. } = &mut self {
            *id = message_id.filter(|i| !i.is_empty());
        }
        self
    }
    /// An assistant message with the displayable reasoning that led to it.
    pub fn with_reasoning(mut self, texts: Vec<String>) -> Msg {
        if let Msg::Assistant { reasoning, .. } = &mut self {
            *reasoning = texts;
        }
        self
    }
    pub fn tool(
        id: impl Into<String>,
        name: impl Into<String>,
        content: Value,
        is_error: bool,
    ) -> Msg {
        Msg::Tool {
            id: id.into(),
            name: name.into(),
            content,
            is_error,
            ts: now_ms(),
        }
    }
    pub fn note(text: impl Into<String>) -> Msg {
        Msg::Note {
            text: text.into(),
            ts: now_ms(),
        }
    }
    pub fn ts(&self) -> u64 {
        match self {
            Msg::System { ts, .. }
            | Msg::User { ts, .. }
            | Msg::Assistant { ts, .. }
            | Msg::Tool { ts, .. }
            | Msg::Note { ts, .. } => *ts,
        }
    }
    /// The provider wire message.
    pub fn to_wire(&self) -> Message {
        match self {
            Msg::System { text, .. } => Message::System(text.clone()),
            Msg::Note { text, .. } => Message::System(format!("[note] {text}")),
            Msg::User { text, .. } => Message::User(text.clone()),
            Msg::Assistant {
                text, tool_calls, ..
            } => Message::assistant(text.clone(), tool_calls.clone()),
            Msg::Tool {
                id,
                content,
                is_error,
                ..
            } => Message::ToolResult {
                id: id.clone(),
                content: match content {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                },
                is_error: *is_error,
            },
        }
    }
    /// A rough token estimate for this message.
    pub fn est_tokens(&self) -> u64 {
        let body = match self {
            Msg::System { text, .. } | Msg::User { text, .. } | Msg::Note { text, .. } => {
                tokens::estimate(text)
            }
            Msg::Assistant {
                text, tool_calls, ..
            } => {
                tokens::estimate(text.as_deref().unwrap_or(""))
                    + tool_calls
                        .iter()
                        .map(|c| tokens::estimate(&c.name) + tokens::estimate_value(&c.arguments))
                        .sum::<u64>()
            }
            Msg::Tool { content, .. } => tokens::estimate_value(content),
        };
        body + tokens::MESSAGE_OVERHEAD
    }
    pub fn is_user(&self) -> bool {
        matches!(self, Msg::User { .. })
    }
}

/// The structured summary block a compaction produces: what the dropped
/// messages amounted to, kept in fields so a later compaction can merge two
/// summaries instead of summarising a summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Summary {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub goals: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decisions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub facts: Vec<String>,
    /// Free-form narrative when the summarizer could not fill the fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub narrative: Option<String>,
    /// How many messages the summary stands for (cumulative).
    #[serde(default)]
    pub covers_messages: u64,
    #[serde(default)]
    pub updated: u64,
}

impl Summary {
    pub fn is_empty(&self) -> bool {
        self.goals.is_empty()
            && self.decisions.is_empty()
            && self.open.is_empty()
            && self.facts.is_empty()
            && self.narrative.as_deref().is_none_or(str::is_empty)
    }
    /// The block as the model sees it.
    pub fn render(&self) -> String {
        let mut out = String::from("Summary of earlier conversation:\n");
        let sect = |out: &mut String, title: &str, items: &[String]| {
            if !items.is_empty() {
                out.push_str(title);
                out.push('\n');
                for i in items {
                    out.push_str("- ");
                    out.push_str(i);
                    out.push('\n');
                }
            }
        };
        sect(&mut out, "Goals:", &self.goals);
        sect(&mut out, "Decisions:", &self.decisions);
        sect(&mut out, "Open items:", &self.open);
        sect(&mut out, "Facts:", &self.facts);
        if let Some(n) = &self.narrative
            && !n.is_empty()
        {
            out.push_str(n);
            out.push('\n');
        }
        out
    }
    /// Merge a newer summary over this one (lists appended + deduped, capped).
    pub fn absorb(&mut self, newer: Summary) {
        fn merge(into: &mut Vec<String>, more: Vec<String>) {
            for m in more {
                if !into.contains(&m) {
                    into.push(m);
                }
            }
            if into.len() > 32 {
                let drop = into.len() - 32;
                into.drain(0..drop);
            }
        }
        merge(&mut self.goals, newer.goals);
        merge(&mut self.decisions, newer.decisions);
        merge(&mut self.open, newer.open);
        merge(&mut self.facts, newer.facts);
        if newer.narrative.is_some() {
            self.narrative = newer.narrative;
        }
        self.covers_messages += newer.covers_messages;
        self.updated = now_ms();
    }
}

/// A loaded skill reference: the reference it was loaded by, who it is, and
/// the hash of the version that was loaded, so a skill edited on disk or
/// changed on its server is detectable rather than silently diverging from
/// what the transcript was built against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillRef {
    pub name: String,
    pub hash: String,
    /// Its identity (RFC 0051 D2): a server and `uri`, a path, or an inline
    /// name.
    pub id: skills::SkillId,
}

/// The kind of a context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ContextKind {
    #[default]
    Root,
    Conversation,
}

/// The durable context record: everything about a conversation that must
/// survive a restart.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContextState {
    #[serde(default)]
    pub kind: ContextKind,
    #[serde(default)]
    pub version: u64,
    #[serde(default)]
    pub summary: Summary,
    #[serde(default)]
    pub messages: Vec<Msg>,
    /// How many messages compaction has dropped from the front of
    /// [`Self::messages`] over the conversation's life: the position the
    /// first kept message had. With [`Self::created`] it makes a message's
    /// id ([`Self::message_id`]) the same however much is folded later.
    #[serde(default)]
    pub folded: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skills: Vec<SkillRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<plan::Plan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preflight: Option<Value>,
    #[serde(default)]
    pub est_tokens: u64,
    #[serde(default)]
    pub model_window: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    /// The `contextId` the owner addresses this conversation by, when that is
    /// not the key it is stored under: a non-operator's id is bound to a key
    /// of the runtime's own at ingress, so two callers who pick the same id
    /// hold two conversations. `None` when the key is the id. Durable, so the
    /// binding is rebuilt from the contexts at restore.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_id: Option<String>,
    /// The A2A task the conversation's current work is attached to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    /// The Companies whose content the conversation has read (RFC 0047
    /// §6.2): `company:<issuer>` origins, added when a Company call's result
    /// or a read-back carrying one reaches it, and never removed. A call to
    /// another Company from it asks the User first.
    #[serde(default, skip_serializing_if = "crate::engine::run::Carries::is_empty")]
    pub carries: crate::engine::run::Carries,
    /// The thread's shared state (RFC 0059 §4.4, AG-UI `state`): one JSON
    /// document the application and the agent keep in step. The caller's
    /// input sets it, a `ui.state` step writes it, a turn reads it as
    /// caller-supplied data. Durable with the conversation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_state: Option<Value>,
    /// The revision of [`Self::ui_state`]: one more with every write, so a
    /// transport tells a consumer only what changed since it last told it.
    #[serde(default)]
    pub ui_state_rev: u64,
    #[serde(default)]
    pub turns: u64,
    #[serde(default)]
    pub created: u64,
    #[serde(default)]
    pub updated: u64,
    /// Whether the record has changed since its last checkpoint (never stored).
    #[serde(skip)]
    pub dirty: bool,
}

impl ContextState {
    pub fn new(kind: ContextKind, model_window: u64) -> ContextState {
        ContextState {
            kind,
            version: 1,
            summary: Summary::default(),
            messages: Vec::new(),
            folded: 0,
            skills: Vec::new(),
            plan: None,
            preflight: None,
            est_tokens: 0,
            model_window,
            principal: None,
            wire_id: None,
            task: None,
            carries: Default::default(),
            ui_state: None,
            ui_state_rev: 0,
            turns: 0,
            created: now_ms(),
            updated: now_ms(),
            dirty: true,
        }
    }

    pub fn append(&mut self, msg: Msg) {
        self.est_tokens += msg.est_tokens();
        self.messages.push(msg);
        self.touch();
    }

    pub fn append_all(&mut self, msgs: impl IntoIterator<Item = Msg>) {
        for m in msgs {
            self.append(m);
        }
    }

    pub fn touch(&mut self) {
        self.updated = now_ms();
        self.dirty = true;
    }

    /// Recompute the token estimate from scratch (after compaction / restore).
    pub fn recount(&mut self) {
        self.est_tokens = self.messages.iter().map(Msg::est_tokens).sum::<u64>()
            + tokens::estimate(&self.summary.render())
            + self
                .plan
                .as_ref()
                .map(|p| tokens::estimate(&p.render()))
                .unwrap_or(0);
    }

    /// Whether the compaction threshold is crossed (`compact_at` × window).
    pub fn needs_compaction(&self, compact_at: f64) -> bool {
        self.model_window > 0 && (self.est_tokens as f64) > compact_at * (self.model_window as f64)
    }

    /// The transcript slice a turn worker receives: summary block (if any) +
    /// plan block (if any) as system messages, then the messages verbatim.
    pub fn slice(&self) -> Vec<Msg> {
        let mut out = Vec::with_capacity(self.messages.len() + 2);
        if !self.summary.is_empty() {
            out.push(Msg::system(self.summary.render()));
        }
        if let Some(p) = &self.plan {
            out.push(Msg::system(p.render()));
        }
        // The reasoning a client may read is the clients'; a model is never
        // sent it, so a worker is not handed it either.
        out.extend(self.messages.iter().map(|m| match m {
            Msg::Assistant { reasoning, .. } if !reasoning.is_empty() => {
                m.clone().with_reasoning(Vec::new())
            }
            _ => m.clone(),
        }));
        out
    }

    /// The id a client knows message `i` of [`Self::messages`] by (RFC 0059
    /// §4.2): the conversation's birth and the message's position in it
    /// since it began. Compaction drops messages only from the front and
    /// counts them ([`Self::folded`]), and nothing else moves a message, so
    /// the id a message is streamed under is the id it has in every later
    /// snapshot; a conversation forgotten and begun again under the same
    /// name has another birth, so its ids are new.
    pub fn message_id(&self, i: usize) -> String {
        format!("agentd-{:x}-{}", self.created, self.folded + i as u64)
    }

    /// The prompt slice for a turn: summary block (if any) + plan block (if
    /// any) as system messages, then the messages verbatim.
    pub fn to_wire(&self) -> Vec<Message> {
        let mut out = Vec::with_capacity(self.messages.len() + 2);
        if !self.summary.is_empty() {
            out.push(Message::System(self.summary.render()));
        }
        if let Some(p) = &self.plan {
            out.push(Message::System(p.render()));
        }
        out.extend(self.messages.iter().map(Msg::to_wire));
        out
    }

    /// The loaded skill names.
    pub fn skill_names(&self) -> BTreeSet<String> {
        self.skills.iter().map(|s| s.name.clone()).collect()
    }

    /// Record `id`'s body `hash` as loaded, under the reference `name`: a
    /// skill loaded again replaces its earlier version.
    pub fn load_skill(
        &mut self,
        name: &str,
        hash: &str,
        id: &skills::SkillId,
        max_loaded: usize,
    ) -> Result<(), String> {
        if let Some(s) = self.skills.iter_mut().find(|s| s.id == *id) {
            s.name = name.to_string();
            s.hash = hash.to_string();
            self.touch();
            return Ok(());
        }
        if self.skills.len() >= max_loaded {
            return Err(format!(
                "skills.max_loaded ({max_loaded}) reached; unload one first"
            ));
        }
        self.skills.push(SkillRef {
            name: name.to_string(),
            hash: hash.to_string(),
            id: id.clone(),
        });
        self.touch();
        Ok(())
    }

    /// The loaded skill a tool call names: the one whose identity is `id` —
    /// what the catalogue resolves `name` to now — or else the one loaded
    /// under the reference `name`, which the catalogue may have moved on from.
    pub fn loaded_skill(&self, name: &str, id: Option<&skills::SkillId>) -> Option<&SkillRef> {
        id.and_then(|id| self.skills.iter().find(|s| s.id == *id))
            .or_else(|| self.skills.iter().find(|s| s.name == name))
    }

    /// Unload the skill [`ContextState::loaded_skill`] finds.
    pub fn unload_skill(&mut self, name: &str, id: Option<&skills::SkillId>) -> bool {
        let Some(at) = id
            .and_then(|id| self.skills.iter().position(|s| s.id == *id))
            .or_else(|| self.skills.iter().position(|s| s.name == name))
        else {
            return false;
        };
        self.skills.remove(at);
        self.touch();
        true
    }

    /// Unload every skill `holds` says is no longer held, returning them.
    pub fn release_skills(&mut self, holds: impl Fn(&skills::SkillId) -> bool) -> Vec<SkillRef> {
        let (kept, gone): (Vec<SkillRef>, Vec<SkillRef>) = std::mem::take(&mut self.skills)
            .into_iter()
            .partition(|s| holds(&s.id));
        self.skills = kept;
        if !gone.is_empty() {
            self.touch();
        }
        gone
    }
}

/// The in-memory registry of contexts + their durable mirror.
pub struct Contexts {
    map: BTreeMap<String, ContextState>,
    model_window: u64,
}

impl Contexts {
    pub fn new(model_window: u64) -> Contexts {
        Contexts {
            map: BTreeMap::new(),
            model_window,
        }
    }

    /// Adopt restored context envelopes.
    pub fn restore(&mut self, envelopes: &[crate::store::Envelope]) -> Vec<String> {
        let mut lost = Vec::new();
        for env in envelopes {
            match serde_json::from_value::<ContextState>(env.state.clone()) {
                Ok(mut c) => {
                    c.dirty = false;
                    if c.model_window == 0 {
                        c.model_window = self.model_window;
                    }
                    c.recount();
                    self.map.insert(env.id.clone(), c);
                }
                Err(_) => lost.push(env.id.clone()),
            }
        }
        lost
    }

    pub fn get(&self, id: &str) -> Option<&ContextState> {
        self.map.get(id)
    }
    pub fn get_mut(&mut self, id: &str) -> Option<&mut ContextState> {
        self.map.get_mut(id)
    }
    /// Get or create the root context.
    pub fn root(&mut self) -> &mut ContextState {
        let w = self.model_window;
        self.map
            .entry(ROOT.to_string())
            .or_insert_with(|| ContextState::new(ContextKind::Root, w))
    }
    /// Get or create a conversation context.
    pub fn conversation(&mut self, id: &str, principal: Option<&str>) -> &mut ContextState {
        let w = self.model_window;
        let c = self.map.entry(id.to_string()).or_insert_with(|| {
            let mut c = ContextState::new(ContextKind::Conversation, w);
            c.principal = principal.map(str::to_string);
            c
        });
        if c.principal.is_none() && principal.is_some() {
            c.principal = principal.map(str::to_string);
        }
        c
    }
    /// The conversation `id` for a caller who must OWN it: `principal`'s own,
    /// created for it (as `wire`, its name for it) when there is none yet.
    ///
    /// The owner-checked twin of [`Contexts::conversation`], for work a
    /// caller asked for over A2A. A context somebody else owns is refused
    /// rather than joined; so is one nobody owns, which a caller could
    /// otherwise adopt, and so is the root context, which is the agent's own
    /// and no caller's conversation. An operator, who may address any
    /// conversation, uses the unchecked accessors.
    pub fn conversation_for(
        &mut self,
        id: &str,
        principal: &str,
        wire: Option<&str>,
    ) -> Result<&mut ContextState, String> {
        if id == ROOT {
            return Err(format!(
                "{ROOT:?} is the agent's own context, not a conversation"
            ));
        }
        let w = self.model_window;
        let c = self.map.entry(id.to_string()).or_insert_with(|| {
            let mut c = ContextState::new(ContextKind::Conversation, w);
            c.principal = Some(principal.to_string());
            c.wire_id = wire.filter(|w| *w != id).map(str::to_string);
            c
        });
        if c.principal.as_deref() != Some(principal) {
            return Err(format!("conversation {id:?} is not {principal}'s"));
        }
        // A context made some other way first (a delivery, a record from
        // before the namespace) learns its owner's name now, so the binding
        // outlives the tasks that are all that record it until then.
        if c.wire_id.is_none()
            && let Some(w) = wire.filter(|w| *w != id)
        {
            c.wire_id = Some(w.to_string());
            c.dirty = true;
        }
        Ok(c)
    }
    pub fn ids(&self) -> Vec<String> {
        self.map.keys().cloned().collect()
    }
    pub fn len(&self) -> usize {
        self.map.len()
    }
    /// The token estimate of the largest live context (for `agent_context_tokens`).
    pub fn max_est_tokens(&self) -> u64 {
        self.map.values().map(|c| c.est_tokens).max().unwrap_or(0)
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    pub fn remove(&mut self, id: &str) -> Option<ContextState> {
        self.map.remove(id)
    }

    /// Checkpoint every dirty context — called after each turn and after each
    /// compaction, which bounds a crash's loss to the work in flight.
    ///
    /// Returns the ids written. A clean context is skipped, so repeated calls
    /// are cheap and the write count tracks real change.
    pub fn checkpoint(&mut self, durable: &Durable) -> Result<Vec<String>, StoreError> {
        let mut written = Vec::new();
        for (id, c) in self.map.iter_mut() {
            if !c.dirty {
                continue;
            }
            crate::state::kill_point("context.before_put");
            durable.put(
                Kind::Context,
                id,
                serde_json::to_value(&*c).unwrap_or(Value::Null),
                None,
            )?;
            c.dirty = false;
            written.push(id.clone());
        }
        Ok(written)
    }

    /// A status view of the conversations.
    pub fn status(&self) -> Value {
        json!(
            self.map
                .iter()
                .map(|(id, c)| {
                    json!({
                        "id": id, "contextId": c.wire_id.as_deref().unwrap_or(id), "kind": c.kind, "version": c.version, "messages": c.messages.len(),
                        "est_tokens": c.est_tokens, "turns": c.turns, "principal": c.principal,
                        "skills": c.skills.iter().map(|s| s.name.clone()).collect::<Vec<_>>(),
                        "plan": c.plan.as_ref().map(|p| p.progress()),
                        "updated": c.updated,
                    })
                })
                .collect::<Vec<_>>()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::memory::MemoryStore;
    use std::sync::Arc;

    #[test]
    fn messages_round_trip_and_convert_to_wire() {
        let m = Msg::tool("c1", "memory.get", json!({"value": 1}), false);
        let v = serde_json::to_value(&m).unwrap();
        assert_eq!(v["role"], json!("tool"));
        let back: Msg = serde_json::from_value(v).unwrap();
        assert_eq!(back, m);
        match back.to_wire() {
            Message::ToolResult {
                id,
                content,
                is_error,
            } => {
                assert_eq!(id, "c1");
                assert_eq!(content, r#"{"value":1}"#);
                assert!(!is_error);
            }
            other => panic!("{other:?}"),
        }
        assert!(
            matches!(Msg::note("run finished").to_wire(), Message::System(s) if s.starts_with("[note]"))
        );
        assert!(Msg::user("hello world", None).est_tokens() > tokens::MESSAGE_OVERHEAD);
    }

    #[test]
    fn contexts_checkpoint_dirty_only_and_restore() {
        let mem = Arc::new(MemoryStore::new());
        let d = Durable::new(
            mem.clone(),
            "agentd",
            "i",
            crate::state::Policy::default(),
            None,
        );
        let mut cs = Contexts::new(100_000);
        cs.root().append(Msg::user("hi", None));
        cs.conversation("ctx-1", Some("user:a"))
            .append(Msg::user("q", Some("user:a".into())));
        let written = cs.checkpoint(&d).unwrap();
        assert_eq!(written, vec!["ctx-1".to_string(), "root".to_string()]);
        assert!(
            cs.checkpoint(&d).unwrap().is_empty(),
            "clean after checkpoint"
        );
        cs.get_mut("ctx-1")
            .unwrap()
            .append(Msg::assistant(Some("a".into()), vec![]));
        assert_eq!(cs.checkpoint(&d).unwrap(), vec!["ctx-1".to_string()]);
        // Restore into a fresh registry.
        let restored = d.restore().unwrap();
        let mut cs2 = Contexts::new(100_000);
        assert!(cs2.restore(restored.of(Kind::Context)).is_empty());
        assert_eq!(cs2.len(), 2);
        let c = cs2.get("ctx-1").unwrap();
        assert_eq!(c.messages.len(), 2);
        assert_eq!(c.principal.as_deref(), Some("user:a"));
        assert!(!c.dirty);
        assert!(c.est_tokens > 0);
    }

    /// The owner-checked accessor: a caller gets its own conversation, made
    /// for it under its name the first time, and never somebody else's, an
    /// unowned one, or the root.
    #[test]
    fn conversation_for_is_the_owners_alone() {
        let mut cs = Contexts::new(100_000);
        let c = cs
            .conversation_for("ctx-a", "user:a", Some("mine"))
            .expect("a new conversation is the caller's");
        c.append(Msg::user("SECRET-A-42", Some("user:a".into())));
        assert_eq!(c.principal.as_deref(), Some("user:a"));
        assert_eq!(c.wire_id.as_deref(), Some("mine"));
        assert_eq!(
            cs.status()[0]["contextId"],
            "mine",
            "listed by the owner's name"
        );
        // The owner comes back to it.
        let again = cs
            .conversation_for("ctx-a", "user:a", Some("mine"))
            .unwrap();
        assert_eq!(again.messages.len(), 1);
        // Another caller is refused, and the conversation is untouched.
        assert!(
            cs.conversation_for("ctx-a", "user:b", Some("mine"))
                .is_err()
        );
        assert_eq!(cs.get("ctx-a").unwrap().messages.len(), 1);
        assert_eq!(
            cs.get("ctx-a").unwrap().principal.as_deref(),
            Some("user:a")
        );
        // Nobody's conversation is nobody's to adopt.
        cs.conversation("orphan", None);
        assert!(cs.conversation_for("orphan", "user:b", None).is_err());
        assert!(cs.get("orphan").unwrap().principal.is_none());
        // The root context is no caller's conversation — not even before it
        // exists, when claiming it would make it that caller's.
        assert!(cs.conversation_for(ROOT, "user:b", Some(ROOT)).is_err());
        assert!(cs.get(ROOT).is_none(), "nothing was created");
        cs.root();
        assert!(cs.conversation_for(ROOT, "user:b", Some(ROOT)).is_err());
        // A key that IS the name records no second name.
        let op = cs
            .conversation_for("plain", "user:c", Some("plain"))
            .unwrap();
        assert!(op.wire_id.is_none());
        // A context its owner's first turn did not create learns the name
        // then, so the binding outlives the tasks that were all that held it.
        cs.conversation("ctx-d", Some("user:d"));
        let late = cs
            .conversation_for("ctx-d", "user:d", Some("notes"))
            .unwrap();
        assert_eq!(late.wire_id.as_deref(), Some("notes"));
        assert!(late.dirty, "and is checkpointed with it");
        let kept = cs
            .conversation_for("ctx-d", "user:d", Some("other"))
            .unwrap();
        assert_eq!(
            kept.wire_id.as_deref(),
            Some("notes"),
            "the first name stands"
        );
    }

    #[test]
    fn summary_renders_and_absorbs() {
        let mut s = Summary {
            goals: vec!["ship".into()],
            ..Default::default()
        };
        assert!(s.render().contains("Goals:\n- ship"));
        s.absorb(Summary {
            goals: vec!["ship".into(), "test".into()],
            facts: vec!["x=1".into()],
            covers_messages: 5,
            ..Default::default()
        });
        assert_eq!(s.goals, vec!["ship".to_string(), "test".to_string()]);
        assert_eq!(s.facts, vec!["x=1".to_string()]);
        assert_eq!(s.covers_messages, 5);
        assert!(!s.is_empty());
    }

    #[test]
    fn skills_load_unload_and_caps() {
        let mut c = ContextState::new(ContextKind::Conversation, 1000);
        let id = |n: &str| skills::SkillId::Server {
            server: "s".into(),
            uri: format!("skill://{n}/SKILL.md"),
        };
        c.load_skill("a", "h1", &id("a"), 2).unwrap();
        c.load_skill("b", "h2", &id("b"), 2).unwrap();
        assert!(c.load_skill("c", "h3", &id("c"), 2).is_err());
        c.load_skill("s/a", "h9", &id("a"), 2).unwrap();
        assert_eq!(c.skills[0].hash, "h9");
        assert_eq!(
            c.skills[0].name, "s/a",
            "the same skill, by another reference"
        );
        // By identity, whatever reference it was loaded under, or by that
        // reference.
        assert_eq!(c.loaded_skill("a", Some(&id("a"))).unwrap().name, "s/a");
        assert_eq!(c.loaded_skill("s/a", None).unwrap().hash, "h9");
        assert!(c.loaded_skill("a", None).is_none());
        assert!(c.unload_skill("a", Some(&id("a"))));
        assert!(c.unload_skill("b", None));
        assert!(!c.unload_skill("b", Some(&id("b"))));
        assert!(c.skill_names().is_empty());
        c.load_skill("a", "h1", &id("a"), 2).unwrap();
        c.load_skill("b", "h2", &id("b"), 2).unwrap();
        c.dirty = false;
        let gone = c.release_skills(|i| *i == id("b"));
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0].id, id("a"));
        assert_eq!(
            c.skill_names(),
            std::collections::BTreeSet::from(["b".to_string()])
        );
        assert!(c.dirty, "a released skill is saved");
    }
}
