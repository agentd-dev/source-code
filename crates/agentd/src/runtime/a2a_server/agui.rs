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
    /// The thread `thread`: which of `ids` agentd holds, and its open gates.
    Thread { thread: String, ids: Vec<String> },
    /// The tasks `tasks` on thread `thread`, and what their work said since
    /// `since_ms`.
    View {
        thread: String,
        tasks: Vec<String>,
        since_ms: u64,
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
            AguiAsk::Thread { thread, ids } => self.agui_thread(&principal, &thread, &ids),
            AguiAsk::View {
                thread,
                tasks,
                since_ms,
            } => self.agui_view(&principal, &thread, &tasks, since_ms),
        };
        let _ = reply.send(out);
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
        let gates: Vec<Value> = mine
            .iter()
            .filter(|t| matches!(t.state, State::InputRequired | State::AuthRequired))
            .map(|t| self.agui_gate(t))
            .collect();
        json!({"held": held, "gates": gates})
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
            if matches!(t.state, State::InputRequired | State::AuthRequired) {
                v["gate"] = self.agui_gate(t);
            }
            if let Link::Run { id: run } = &t.link {
                v["run"] = json!(run);
                if let Some(r) = self.owned_run(principal, run) {
                    let mut steps: Vec<(&String, &crate::engine::run::StepState)> = r
                        .steps
                        .iter()
                        .filter(|(_, s)| s.started.is_some())
                        .collect();
                    steps.sort_by_key(|(id, s)| (s.started, (*id).clone()));
                    runs.push(json!({
                        "id": r.id,
                        "workflow": r.workflow,
                        "status": r.status.as_str(),
                        "steps": steps.iter().map(|(id, s)| json!({
                            "id": id,
                            "status": serde_json::to_value(s.status).unwrap_or(Value::Null),
                            "error": s.error,
                            "finished": s.finished,
                        })).collect::<Vec<_>>(),
                    }));
                }
            }
            tasks.push(v);
        }
        // What the turns of the thread said since the run began: the
        // agent's messages and its tools' results, in the order they were
        // kept.
        let transcript: Vec<Value> = conversation
            .as_deref()
            .and_then(|c| self.contexts.get(c))
            .map(|c| {
                c.messages
                    .iter()
                    .filter(|m| m.ts() >= since_ms)
                    .filter(|m| matches!(m, Msg::Assistant { .. } | Msg::Tool { .. }))
                    .filter_map(|m| serde_json::to_value(m).ok())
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
        json!({"tasks": tasks, "runs": runs, "transcript": transcript, "subagents": subagents,
               "surfaces": surfaces})
    }
}
