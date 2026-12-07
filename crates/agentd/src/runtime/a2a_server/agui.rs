// SPDX-License-Identifier: AGPL-3.0-only
//! The loop's half of the AG-UI door (RFC 0059 §4): two reads the
//! transport asks while it tells a run, and nothing else. Every change an
//! AG-UI run makes — a message, an answer to a gate, a cancel — is an A2A
//! request the listener makes as the caller (`SendMessage`, `CancelTask`),
//! held to every rule an A2A caller is held to and audited as one.
//!
//! - **The thread** (`threadId` is the conversation's `contextId`, §10 D2):
//!   which of the caller's message ids agentd holds, and the gates open on
//!   it — what a run reconciles its history against and resumes.
//! - **The view**: the tasks a run follows as they stand, the turns'
//!   transcript since the run began, a routed run's steps and the subagents
//!   the work spawned — what the transport turns into events. A read, so
//!   it is not audited: a run polls it while it streams.
//!
//! Only what the caller owns is read: a task, a run, a subagent another
//! principal owns is not there.

use std::sync::mpsc::SyncSender;

use serde_json::{Value, json};

use crate::a2a::Principal;
use crate::a2a::tasks::{Link, State, Task};
use crate::context::Msg;
use crate::runtime::reactor::{PendingKind, Runtime};

/// A read the AG-UI transport asks of the loop.
#[derive(Debug)]
pub enum AguiAsk {
    /// The thread `thread`: which of `ids` agentd holds, its open gates, the
    /// calls of the application's tools it waits on — and why `tools`, the
    /// run's frontend tools, cannot be offered, when they cannot.
    Thread {
        thread: String,
        ids: Vec<String>,
        tools: Vec<Value>,
    },
    /// The tasks `tasks` on thread `thread`, what their work said since
    /// `since_ms`, and the model calls made for it since `usage_since_ms`.
    View {
        thread: String,
        tasks: Vec<String>,
        since_ms: u64,
        usage_since_ms: u64,
    },
    /// The thread's shared state (RFC 0059 §4.4): with `state`, the caller's
    /// value replaces it — a run's input `state` — and the answer is the
    /// state as it then stands, `{rev, doc, log}`.
    State {
        thread: String,
        state: Option<Value>,
    },
}

/// One read, answered on `reply`.
#[derive(Debug)]
pub struct AguiRequest {
    pub ask: AguiAsk,
    pub principal: Principal,
    pub reply: SyncSender<Value>,
}

/// Whether `t` is `principal`'s task on the thread its `contextId` names.
fn on_thread(t: &Task, principal: &Principal, thread: &str) -> bool {
    t.context_id == thread && t.principal.as_deref() == Some(principal.id.as_str())
}

/// A task's state, as the view says it.
fn state_name(s: State) -> &'static str {
    match s {
        State::Submitted => "submitted",
        State::Working => "working",
        State::InputRequired => "input_required",
        State::AuthRequired => "auth_required",
        State::Completed => "completed",
        State::Failed => "failed",
        State::Canceled => "canceled",
        State::Rejected => "rejected",
    }
}

impl Runtime {
    /// Answer one AG-UI read.
    pub(crate) fn on_agui_request(&mut self, req: AguiRequest) {
        let AguiRequest {
            ask,
            principal,
            reply,
        } = req;
        let out = match ask {
            AguiAsk::Thread { thread, ids, tools } => {
                let mut v = self.agui_thread(&principal, &thread, &ids);
                if let Some(why) = self.client_tools_refusal(&tools) {
                    v["tools_refused"] = json!(why);
                }
                v
            }
            AguiAsk::View {
                thread,
                tasks,
                since_ms,
                usage_since_ms,
            } => self.agui_view(&principal, &thread, &tasks, since_ms, usage_since_ms),
            AguiAsk::State { thread, state } => self.agui_state(&principal, &thread, state),
        };
        let _ = reply.send(out);
    }

    /// The shared state of `principal`'s thread `thread`, after the caller's
    /// `state` replaced it when there is one. Writing names the thread as
    /// sending a message to it does — its owner's, bound in its namespace —
    /// so a caller never writes another's state; a read of a thread the
    /// caller never used is the empty state.
    fn agui_state(&mut self, principal: &Principal, thread: &str, state: Option<Value>) -> Value {
        if thread == crate::context::ROOT {
            return json!({"_error": {"code": crate::a2a::errors::INVALID_PARAMS,
                "message": "the root context is the agent's own, not a thread"}});
        }
        let Some(state) = state else {
            return match self.conversation_named(principal, thread) {
                Some(key) => self.ui_state_view(&key),
                None => json!({"rev": 0, "doc": {}, "log": []}),
            };
        };
        let key = match self.resolve_context(principal, thread) {
            Ok(k) => k,
            Err(e) => return e,
        };
        if !principal.is_operator()
            && let Err(e) = self
                .contexts
                .conversation_for(&key, &principal.id, Some(thread))
        {
            return json!({"_error": {"code": crate::a2a::errors::PERMISSION_DENIED, "message": e}});
        }
        let who = (!principal.is_operator()).then_some(principal.id.as_str());
        let rev = self.ui_state_set_by(&key, who, state);
        self.log.info(
            "a2a.agui.state",
            json!({"thread": thread, "principal": principal.id, "rev": rev}),
        );
        self.ui_state_view(&key)
    }

    /// `{held: [ids], gates: [gate…]}` for `principal`'s thread `thread`.
    fn agui_thread(&self, principal: &Principal, thread: &str, ids: &[String]) -> Value {
        let mine: Vec<&Task> = self
            .tasks
            .values()
            .filter(|t| on_thread(t, principal, thread))
            .collect();
        let held: Vec<&String> = ids
            .iter()
            .filter(|id| mine.iter().any(|t| t.holds_inbound(id)))
            .collect();
        // A task that waits for the application to answer its tools' calls
        // is no gate: the run that told the calls ended a success, and the
        // next one's tool messages answer them (RFC 0059 §4.4).
        let gates: Vec<Value> = mine
            .iter()
            .filter(|t| matches!(t.state, State::InputRequired | State::AuthRequired))
            .filter(|t| !self.waits_on_client_only(t))
            .map(|t| self.agui_gate(t))
            .collect();
        let calls: Vec<Value> = mine
            .iter()
            .filter(|t| !t.state.is_terminal())
            .flat_map(|t| {
                t.client_calls.iter().filter(|c| c.answer.is_none()).map(
                    |c| json!({"task": t.id, "id": c.id, "also": c.also, "created": t.created}),
                )
            })
            .collect();
        // The thread's messages as agentd holds them, each under the id it
        // was told by: what a run declares in `MESSAGES_SNAPSHOT` when that
        // is safe (RFC 0059 §4.2).
        let messages = self
            .conversation_named(principal, thread)
            .and_then(|key| self.contexts.get(&key))
            .map(agui_messages)
            .unwrap_or_default();
        json!({"held": held, "gates": gates, "calls": calls, "messages": messages})
    }

    /// Whether `t` waits on nothing but the application's answers to its
    /// tools' calls.
    fn waits_on_client_only(&self, t: &Task) -> bool {
        t.client_calls.iter().any(|c| c.answer.is_none())
            && !self
                .pending
                .iter()
                .any(|p| matches!(&p.kind, PendingKind::Human { task, .. } if *task == t.id))
    }

    /// An open gate on `t`, as an interrupt is made of it (RFC 0059 §4.3):
    /// its kind, its question, its schema, its deadline, and whether an
    /// answer over AG-UI can take it.
    fn agui_gate(&self, t: &Task) -> Value {
        let deadline_ms = self.pending.iter().find_map(|p| match &p.kind {
            PendingKind::Human {
                task, deadline_ms, ..
            } if *task == t.id => Some(*deadline_ms),
            _ => None,
        });
        #[cfg(feature = "xaa")]
        let consent = t.consent_gate.is_some() || self.consent_on_task(&t.id).is_some();
        #[cfg(not(feature = "xaa"))]
        let consent = t.consent_gate.is_some();
        #[cfg(feature = "x402")]
        let payment = self.payment_gate_on(&t.id).is_some();
        #[cfg(not(feature = "x402"))]
        let payment = false;
        let sign_in = t.state == State::AuthRequired
            || t.mcp_sign_in.is_some()
            || t.sign_in.is_some()
            || t.sign_in_link.is_some()
            || self.mcp_sign_in_on(&t.id).is_some();
        // A policy gate's answer is a decision: `deny` is its refusal.
        let decision = t.ask_schema.as_ref().is_some_and(|s| {
            s.pointer("/properties/decision/enum")
                .and_then(Value::as_array)
                .is_some_and(|e| e.iter().any(|v| v == super::super::human::POLICY_DENY))
        });
        let reason = if consent || t.security_gate || t.company_gate.is_some() {
            "approval"
        } else if payment {
            "payment"
        } else if sign_in {
            "sign_in"
        } else {
            "input_required"
        };
        let mut g = json!({
            "task": t.id,
            "state": state_name(t.state),
            "reason": reason,
            "created": t.created,
            "consent": consent,
            "decision": decision,
            "sign_in": sign_in,
        });
        if let Some(m) = &t.message {
            g["message"] = json!(m);
        }
        if let Some(s) = &t.ask_schema {
            g["schema"] = s.clone();
        }
        if let Some(id) = &t.ask_id {
            g["ask_id"] = json!(id);
        }
        // The A2UI surface the gate is answered on (RFC 0059 §5.3): an
        // action on it, from `forwardedProps.a2uiAction`, answers it.
        if let Some(s) = &t.ask_surface {
            g["surface"] = json!(s.id);
        }
        if let Some(d) = deadline_ms.filter(|d| *d > 0) {
            g["deadline_ms"] = json!(d);
        }
        if let Some(l) = &t.sign_in_link {
            g["sign_in_link"] = l.clone();
        }
        if let Some(m) = &t.mcp_sign_in {
            g["sign_in_url"] = json!(m.url);
        }
        g
    }

    /// The tasks `ids` as they stand (those `principal` owns on `thread`),
    /// the thread's transcript since `since_ms`, the steps of the runs they
    /// track and the subagents their work spawned since then.
    fn agui_view(
        &self,
        principal: &Principal,
        thread: &str,
        ids: &[String],
        since_ms: u64,
        usage_since_ms: u64,
    ) -> Value {
        let mut tasks = Vec::new();
        let mut runs = Vec::new();
        let mut conversation: Option<String> = None;
        for id in ids {
            let Some(t) = self
                .tasks
                .get(id)
                .filter(|t| on_thread(t, principal, thread))
            else {
                tasks.push(json!({"id": id, "state": "gone"}));
                continue;
            };
            conversation.get_or_insert_with(|| t.conversation.clone());
            let mut v = json!({"id": t.id, "state": state_name(t.state)});
            if let Some(m) = &t.message {
                v["message"] = json!(m);
            }
            if let Some(r) = &t.result {
                v["result"] = r.clone();
            }
            if matches!(t.state, State::InputRequired | State::AuthRequired)
                && !self.waits_on_client_only(t)
            {
                v["gate"] = self.agui_gate(t);
            }
            // The calls of the application's tools the task's work made: the
            // open ones a run tells and leaves pending, every one a run never
            // tells again from the transcript.
            if !t.client_calls.is_empty() {
                v["client_calls"] =
                    json!(t.client_calls.iter().map(|c| json!({
                    "id": c.id, "also": c.also, "name": c.name, "arguments": c.arguments,
                    "answered": c.answer.is_some(),
                })).collect::<Vec<_>>());
            }
            // The answers to the renderer's agent-function calls, as they
            // come (RFC 0059 §5.6).
            let answers: Vec<&Value> = t
                .function_calls
                .iter()
                .filter_map(|c| c.answer.as_ref())
                .collect();
            if !answers.is_empty() {
                v["function_answers"] = json!(answers);
            }
            if let Link::Run { id: run } = &t.link {
                v["run"] = json!(run);
                if let Some(r) = self.owned_run(principal, run) {
                    let mut steps: Vec<(&String, &crate::engine::run::StepState)> = r
                        .steps
                        .iter()
                        .filter(|(_, s)| s.started.is_some())
                        .collect();
                    // In the order they ran: a step starts once those it
                    // depends on finished, so of two started in the same
                    // millisecond the one that finished first comes first.
                    steps.sort_by_key(|(id, s)| {
                        (s.started, s.finished.unwrap_or(u64::MAX), (*id).clone())
                    });
                    runs.push(json!({
                        "id": r.id,
                        "workflow": r.workflow,
                        "status": r.status.as_str(),
                        "steps": steps.iter().map(|(id, s)| json!({
                            "id": id,
                            "status": serde_json::to_value(s.status).unwrap_or(Value::Null),
                            "error": s.error,
                            "finished": s.finished,
                            "reasoning": s.reasoning,
                        })).collect::<Vec<_>>(),
                    }));
                }
            }
            tasks.push(v);
        }
        // What the turns of the thread said since the run began: the
        // agent's messages and its tools' results, in the order they were
        // kept.
        // Each carries `mid`, the id it is told by — the one it keeps in a
        // later snapshot.
        let transcript: Vec<Value> = conversation
            .as_deref()
            .and_then(|c| self.contexts.get(c))
            .map(|c| {
                c.messages
                    .iter()
                    .enumerate()
                    .filter(|(_, m)| m.ts() >= since_ms)
                    .filter(|(_, m)| matches!(m, Msg::Assistant { .. } | Msg::Tool { .. }))
                    .filter_map(|(i, m)| {
                        let mut v = serde_json::to_value(m).ok()?;
                        v["mid"] = json!(c.message_id(i));
                        Some(v)
                    })
                    .collect()
            })
            .unwrap_or_default();
        // The subagents the work spawned: from the thread's turns, or from
        // the runs the tasks track.
        let run_ids: Vec<&str> = runs.iter().filter_map(|r| r["id"].as_str()).collect();
        let subagents: Vec<Value> = self
            .subagents
            .values()
            .filter(|s| s.created >= since_ms)
            .filter(|s| s.principal.as_deref() == Some(principal.id.as_str()))
            .filter(|s| {
                let by = s.requested_by.as_ref();
                let ctx = by.and_then(|b| b["ctx"].as_str());
                let run = by.and_then(|b| b["run"].as_str());
                ctx.is_some_and(|c| Some(c) == conversation.as_deref())
                    || run.is_some_and(|r| run_ids.contains(&r))
            })
            .map(|s| {
                json!({"handle": s.handle, "status": s.status, "error": s.error,
                       "name": s.template.clone().unwrap_or_else(|| "subagent".to_string())})
            })
            .collect();
        // The A2UI surfaces the thread's work painted since then, each whole.
        let surfaces = conversation
            .as_deref()
            .map(|c| self.a2ui_view(c, since_ms))
            .unwrap_or_default();
        // The thread's shared state, with the revisions a transport tells as
        // deltas.
        let state = conversation
            .as_deref()
            .map(|c| self.ui_state_view(c))
            .unwrap_or(Value::Null);
        // The model calls made for the turns of the tasks this run follows
        // and for the runs they track since the run began — their
        // subagents' too, a subagent's subagents' through its parents. A
        // call of another run of the same thread is that run's.
        let task_ids: Vec<&str> = tasks
            .iter()
            .filter(|t| t["state"] != "gone")
            .filter_map(|t| t["id"].as_str())
            .collect();
        let usage: Vec<Value> = self
            .usage_ledger
            .since(usage_since_ms, |e| {
                e.task.as_deref().is_some_and(|t| task_ids.contains(&t))
                    || e.run.as_deref().is_some_and(|r| run_ids.contains(&r))
            })
            .into_iter()
            .map(super::super::run_usage::UsageEntry::to_value)
            .collect();
        json!({"tasks": tasks, "runs": runs, "transcript": transcript, "subagents": subagents,
               "surfaces": surfaces, "state": state, "usage": usage})
    }
}

/// A conversation's messages as AG-UI `Message`s, in order, each under the id
/// a run told it by (RFC 0059 §4.2): a user message under the id its sender
/// gave it, as the sender wrote it (without the application's `context[]`,
/// which rode beside it); a message of agentd's under
/// [`crate::context::ContextState::message_id`], its displayable reasoning
/// before it as reasoning messages under `<id>.r<n>`; a tool's result as the
/// tool message it is. Runtime notes and system messages are agentd's own and
/// no client's, so they are not among them; nor is an assistant message that
/// said nothing and called nothing, which no run tells.
pub(crate) fn agui_messages(c: &crate::context::ContextState) -> Vec<Value> {
    let mut out = Vec::new();
    for (i, m) in c.messages.iter().enumerate() {
        let mid = c.message_id(i);
        match m {
            Msg::User { text, id, .. } => {
                let shown = crate::a2a::agui::shown_user_text(text);
                out.push(
                    json!({"id": id.clone().unwrap_or(mid), "role": "user", "content": shown}),
                );
            }
            Msg::Assistant {
                text,
                tool_calls,
                reasoning,
                ..
            } => {
                for (k, r) in reasoning.iter().enumerate() {
                    out.push(json!({"id": crate::a2a::agui::reasoning_id(&mid, k), "role": "reasoning", "content": r}));
                }
                let said = text.as_deref().filter(|t| !t.trim().is_empty());
                if said.is_none() && tool_calls.is_empty() {
                    continue;
                }
                let mut a = json!({"id": mid, "role": "assistant"});
                if let Some(t) = said {
                    a["content"] = json!(t);
                }
                if !tool_calls.is_empty() {
                    a["toolCalls"] = json!(
                        tool_calls
                            .iter()
                            .map(|tc| json!({"id": tc.id, "type": "function", "function": {
                                "name": tc.name,
                                "arguments": crate::a2a::agui::arguments_text(&tc.arguments),
                            }}))
                            .collect::<Vec<_>>()
                    );
                }
                out.push(a);
            }
            Msg::Tool {
                id,
                content,
                is_error,
                ..
            } => {
                let content = match content {
                    Value::String(s) => s.clone(),
                    v => v.to_string(),
                };
                let mut t =
                    json!({"id": mid, "role": "tool", "toolCallId": id, "content": content});
                if *is_error {
                    t["error"] = t["content"].clone();
                }
                out.push(t);
            }
            Msg::System { .. } | Msg::Note { .. } => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{ContextKind, ContextState};
    use crate::wire::intel::ToolCall;

    /// The thread as a snapshot declares it: a user message under its
    /// sender's id and words, agentd's under ids that survive compaction,
    /// reasoning before what it led to, tool results as tool messages, and
    /// nothing of agentd's own notes.
    #[test]
    fn a_threads_messages_are_agui_messages_under_stable_ids() {
        let mut c = ContextState::new(ContextKind::Conversation, 1000);
        c.append(Msg::user("old", None).with_id(Some("u0".into())));
        c.append(
            Msg::user(
                format!("look\n{}\n- page: /x", crate::a2a::agui::GROUNDING_INTRO),
                None,
            )
            .with_id(Some("u1".into())),
        );
        c.append(
            Msg::assistant(
                None,
                vec![ToolCall {
                    id: "c1".into(),
                    name: "files.read".into(),
                    arguments: json!({"p": 1}),
                }],
            )
            .with_reasoning(vec!["read it".into()]),
        );
        c.append(Msg::tool("c1", "files.read", json!({"ok": false}), true));
        c.append(Msg::note("a runtime note"));
        c.append(Msg::assistant(Some("  ".into()), Vec::new()));
        c.append(Msg::assistant(Some("Done.".into()), Vec::new()));
        let all = agui_messages(&c);
        let a = c.message_id(2);
        assert_eq!(
            all,
            vec![
                json!({"id": "u0", "role": "user", "content": "old"}),
                json!({"id": "u1", "role": "user", "content": "look"}),
                json!({"id": format!("{a}.r1"), "role": "reasoning", "content": "read it"}),
                json!({"id": a, "role": "assistant", "toolCalls": [
                    {"id": "c1", "type": "function", "function": {"name": "files.read", "arguments": "{\"p\":1}"}}]}),
                json!({"id": c.message_id(3), "role": "tool", "toolCallId": "c1",
                       "content": "{\"ok\":false}", "error": "{\"ok\":false}"}),
                json!({"id": c.message_id(6), "role": "assistant", "content": "Done."}),
            ]
        );
        // Folded away, the first message is gone; the rest keep their ids.
        let req = crate::context::compact::CompactionRequest {
            version: c.version,
            fold: 1,
            system: String::new(),
            input: String::new(),
            output_schema: json!({}),
        };
        crate::context::compact::apply_compaction(&mut c, &req, &json!({})).unwrap();
        assert_eq!(agui_messages(&c), all[1..].to_vec());
    }
}
