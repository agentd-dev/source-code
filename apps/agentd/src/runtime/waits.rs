// SPDX-License-Identifier: AGPL-3.0-only
//! **Orchestration steps** — the integration, intelligence and control kinds:
//! `wait` (on a resource update, a CEL condition, a signal, a run, a subagent,
//! a conversation message, a deadline, or an MCP task the run detached),
//! `join` (fan-in of runs/subagents),
//! `workflow` (a child run: `sync | async | detached`, `cascade`),
//! `workflow.signal` / `workflow.wait` / `workflow.cancel`, `subagent`,
//! `human` (through the `ask_human` contract), `mcp.resource`
//! (`read | list | prompt | complete`), `a2a.delegate` (the outbound A2A
//! client),
//! the `think` presets (`classify | extract | summarize | judge | route`), and
//! step `cache` (memoized outputs by input hash). Waits suspend the step
//! durably (`StepState.wait`) and are resolved by the loop's tick.

use super::events::kinds;
use super::reactor::{PendingKind, Runtime, Target};
use super::tools::{ToolCaller, ToolOutcome};
use super::withhold::{Carries, Reader, Source};
use crate::context::ROOT;
use crate::engine::model::Step;
use crate::engine::run::StepStatus;
use crate::engine::template::Data;
use crate::obs::trace::TraceContext;
use crate::state::{Kind, now_ms};
use serde_json::{Map, Value, json};
#[cfg(feature = "a2a")]
use std::time::Duration;

/// Who sent a signal, which decides how far it reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SignalSender {
    /// The runtime itself — a workflow's `workflow.signal` step, an
    /// operator-configured webhook, a tool call made for nobody. Reaches
    /// every waiting run, every start, and `lifecycle.until_signal`.
    Runtime,
    /// A principal, over A2A or through the model driving its turn. A
    /// non-operator wakes only its own runs, fires only the starts it may
    /// run (as their owner), and never retires the instance. `session`: the
    /// RFC 0043 session it sent the signal through, which a run it starts
    /// acts through (RFC 0044 §5.12).
    Principal {
        id: String,
        operator: bool,
        session: Option<String>,
    },
}

impl SignalSender {
    /// The principal a signal is scoped to: a non-operator's id.
    fn scope(&self) -> Option<&str> {
        match self {
            SignalSender::Principal {
                id,
                operator: false,
                ..
            } => Some(id),
            _ => None,
        }
    }

    /// The sender's principal id, when it has one.
    pub(crate) fn id(&self) -> Option<&str> {
        match self {
            SignalSender::Principal { id, .. } => Some(id),
            SignalSender::Runtime => None,
        }
    }

    /// May this signal wake a run owned by `owner`?
    fn may_wake(&self, owner: Option<&str>) -> bool {
        self.scope().is_none_or(|id| owner == Some(id))
    }

    /// May this signal retire the instance as its `lifecycle.until_signal`?
    fn may_retire(&self) -> bool {
        self.scope().is_none()
    }
}

/// The conversation a message wait names to hear from any of them.
pub(crate) const ANY_CONVERSATION: &str = "*";

/// How long an `a2a.delegate` step waits for the person a peer's task asks
/// to sign in (`AUTH_REQUIRED`), beyond the step's `timeout`, when it says
/// no `auth_timeout`.
#[cfg(feature = "a2a")]
pub(crate) const PEER_AUTH_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// Whether a message on conversation `key` — called `wire` by its sender —
/// from `sender` (`None`: the runtime) wakes the message wait `w` of a run
/// owned by `owner`.
///
/// Both halves must hold. The CONVERSATION: the one the wait names, by key or
/// by name, or any for `*`; a record naming none listens to nothing, never to
/// everything. The SENDER:
/// whoever the wait's `from` names; without one, the run's own principal, an
/// operator, or the runtime itself — never another caller who merely named
/// the conversation.
pub(crate) fn message_wait_matches(
    w: &Value,
    key: &str,
    wire: &str,
    sender: Option<&crate::a2a::Principal>,
    owner: Option<&str>,
) -> bool {
    let want = w["conversation"].as_str().unwrap_or("");
    if want.is_empty() || !(want == ANY_CONVERSATION || want == key || want == wire) {
        return false;
    }
    match w.get("from").filter(|f| !f.is_null()) {
        Some(from) => match (crate::a2a::principals::Addressee::parse(from), sender) {
            (Ok(who), Some(p)) => who.matches(p),
            _ => false,
        },
        None => sender.is_none_or(|p| p.is_operator() || owner == Some(p.id.as_str())),
    }
}

/// What the person a peer's `AUTH_REQUIRED` is for reads: agentd's own
/// words, the peer's quoted and escaped as untrusted text.
#[cfg(feature = "a2a")]
fn peer_auth_text(peer: &str, text: &str) -> String {
    use crate::sec::render::quoted;
    let said = if text.trim().is_empty() {
        "it gave no reason".to_string()
    } else {
        format!(
            "its words, which agentd does not vouch for and opens nothing of: {}",
            quoted(text, 1000)
        )
    };
    format!(
        "The peer agent {} asks for a sign-in before it goes on with this work; {said}. Authorize it with that agent directly — agentd passes no credential on — and the work goes on by itself. No message here answers it.",
        quoted(peer, 128)
    )
}

/// A durable wait record kept in `StepState.wait`.
/// The message id an `idempotency:` declaration asks for — the step's derived
/// key, or the declared `value` (an application-level identity, which is
/// stronger: it also collides two different RUNS attempting the same
/// real-world operation). `None` when the step declared nothing, keeping
/// today's unique-per-send minting: a `goto` re-entry is a LOGICALLY new send,
/// and silently deduping it on a peer would lose notifications — so retry
///-safety here is opt-in, per node, like everywhere else.
#[cfg(feature = "a2a")]
fn idempotency_message_id(
    spec: &Map<String, Value>,
    run_id: &str,
    step_id: &str,
) -> Option<String> {
    let idem = spec.get("idempotency")?;
    if idem.as_bool() == Some(false) {
        return None;
    }
    Some(
        idem.get("value")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| crate::engine::run::idempotency_key(run_id, step_id)),
    )
}

pub(crate) fn wait_record(kind: &str, extra: Value, timeout_ms: Option<u64>) -> Value {
    let mut w = json!({"kind": kind, "since_ms": now_ms()});
    if let Some(t) = timeout_ms {
        w["deadline_ms"] = json!(now_ms() + t);
    }
    if let Value::Object(o) = extra {
        for (k, v) in o {
            w[k] = v;
        }
    }
    w
}

/// How many events one stream's waiters advance through per tick. Bounds the
/// single-writer loop's time on a busy stream; the anchor persists, so a
/// backlog is worked off across ticks rather than dropped.
const EVENT_SCAN: usize = 256;

/// The durable key of one event — mirrors the stream module's layout.
fn event_key(stream: &str, seq: u64) -> String {
    format!("{stream}/e{seq:020}")
}

impl Runtime {
    /// Execute one of the orchestration kinds (called from `execute_step`).
    pub(crate) fn execute_orchestration_step(
        &mut self,
        run_id: &str,
        step_id: &str,
        step: &Step,
        spec: &Map<String, Value>,
        data: &Data,
        caller: &ToolCaller,
    ) {
        match step.kind.as_str() {
            "wait" => self.step_wait(run_id, step_id, step, spec, data),
            "join" => {
                let handles: Vec<String> = spec
                    .get("handles")
                    .map(|h| match h {
                        Value::Array(a) => a
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect(),
                        Value::String(s) => vec![s.clone()],
                        _ => Vec::new(),
                    })
                    .unwrap_or_default();
                let timeout = spec
                    .get("timeout")
                    .and_then(crate::engine::model::duration_ms_opt);
                let min = spec.get("min").and_then(Value::as_u64);
                self.suspend_wait(run_id, step_id, wait_record("join", json!({"handles": handles, "min": min, "partials": spec.get("partials").and_then(Value::as_bool).unwrap_or(false)}), timeout));
            }
            "workflow" => self.step_child_workflow(run_id, step_id, spec, caller),
            "message" => self.step_message(run_id, step_id, spec),
            "workflow.signal" => {
                let name = spec
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let payload = spec.get("payload").cloned().unwrap_or(Value::Null);
                let target_run = spec.get("run").and_then(Value::as_str).map(str::to_string);
                // A workflow's own step signals as the runtime: the operator
                // wrote it, whoever the run happens to be working for — and
                // in a run a model asked for, with the model's payload.
                let carries = self.run_carries(run_id);
                let trace = self.step_trace(run_id, step_id);
                let by_model = self.runs.get(run_id).is_some_and(|r| r.by_model);
                let delivered = self.deliver_signal_from(
                    &name,
                    payload,
                    target_run.as_deref(),
                    Some(run_id),
                    &SignalSender::Runtime,
                    &carries,
                    trace.as_ref(),
                    None,
                    by_model,
                );
                self.finish_step_pub(
                    run_id,
                    step_id,
                    StepStatus::Done,
                    Some(json!({"delivered": delivered})),
                    None,
                    0,
                );
            }
            "workflow.wait" => {
                let target = spec
                    .get("run")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let timeout = spec
                    .get("timeout")
                    .and_then(crate::engine::model::duration_ms_opt);
                self.suspend_wait(
                    run_id,
                    step_id,
                    wait_record("run", json!({"run": target}), timeout),
                );
            }
            "workflow.cancel" => {
                let target = spec
                    .get("run")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let reason = spec
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("cancelled by workflow.cancel")
                    .to_string();
                if self.runs.contains_key(&target) {
                    self.cancel_run(&target, &reason);
                    self.finish_step_pub(
                        run_id,
                        step_id,
                        StepStatus::Done,
                        Some(json!({"ok": true, "run": target})),
                        None,
                        0,
                    );
                } else {
                    self.finish_step_pub(
                        run_id,
                        step_id,
                        StepStatus::Failed,
                        None,
                        Some(format!("no such run {target:?}")),
                        0,
                    );
                }
            }
            "subagent" => {
                let mut args = json!({});
                for k in [
                    "instruction",
                    "template",
                    "params",
                    "mode",
                    "tools",
                    "servers",
                    "limits",
                    "priority",
                    "context",
                    "output_contract",
                    "output_schema",
                    "skills",
                    "durable",
                ] {
                    if let Some(v) = spec.get(k) {
                        args[k] = v.clone();
                    }
                }
                let mode = args["mode"].as_str().unwrap_or("sync").to_string();
                match self.subagent_tool(caller, "subagent.run", args) {
                    ToolOutcome::Ready(v, is_error) => {
                        let err = is_error.then(|| v.to_string());
                        // async/detached: the step's output is the handle record.
                        self.finish_step_pub(
                            run_id,
                            step_id,
                            if is_error {
                                StepStatus::Failed
                            } else {
                                StepStatus::Done
                            },
                            Some(v),
                            err,
                            0,
                        );
                    }
                    ToolOutcome::Deferred(kind) => {
                        let handle = match &kind {
                            PendingKind::Subagent { handle } => handle.clone(),
                            _ => String::new(),
                        };
                        self.suspend_wait(
                            run_id,
                            step_id,
                            wait_record(
                                "subagent",
                                json!({"handle": handle, "mode": mode}),
                                step.timeout_ms,
                            ),
                        );
                        self.push_pending(super::reactor::PendingTool {
                            target: Target::Step(run_id.to_string(), step_id.to_string()),
                            name: "subagent".into(),
                            kind,
                            started_ms: now_ms(),
                        });
                    }
                    ToolOutcome::Executing => {}
                }
            }
            "human" => {
                let mut args =
                    json!({"question": spec.get("question").cloned().unwrap_or(Value::Null)});
                for k in ["schema", "to", "timeout", "ui"] {
                    if let Some(v) = spec.get(k) {
                        args[k] = v.clone();
                    }
                }
                self.human_step(run_id, step_id, step, spec, caller, args);
            }
            // A2UI (RFC 0059 §5.2): paint a surface; with `await: action`,
            // ask on it — a `human` step whose answer is the action.
            "ui" if spec.get("await").and_then(Value::as_str) == Some("action") => {
                let surface = spec
                    .get("surface")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let question = spec
                    .get("text")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("Act on {surface:?} to go on."));
                let schema = crate::a2ui::action_schema(surface);
                let mut ui = json!({"surface": surface, "await": "action"});
                for k in ["components", "data", "catalog", "send_data_model"] {
                    if let Some(v) = spec.get(k) {
                        ui[k] = v.clone();
                    }
                }
                let mut args = json!({"question": question, "schema": schema, "ui": ui});
                for k in ["to", "timeout"] {
                    if let Some(v) = spec.get(k) {
                        args[k] = v.clone();
                    }
                }
                let mut spec = spec.clone();
                spec.insert("schema".into(), args["schema"].clone());
                self.human_step(run_id, step_id, step, &spec, caller, args);
            }
            "ui" => {
                #[cfg(feature = "a2a")]
                let done = self.ui_step_paint(run_id, step_id, spec);
                #[cfg(not(feature = "a2a"))]
                let done: Result<Value, String> =
                    Err("ui: this build has no A2A listener, so no renderer".into());
                match done {
                    Ok(out) => {
                        self.finish_step_pub(run_id, step_id, StepStatus::Done, Some(out), None, 0)
                    }
                    Err(e) => {
                        self.finish_step_pub(run_id, step_id, StepStatus::Failed, None, Some(e), 0)
                    }
                }
            }
            "ui.state" => self.ui_state_step(run_id, step_id, spec),
            "mcp.resource" => self.step_mcp_resource(run_id, step_id, spec),
            #[cfg(feature = "a2a")]
            "a2a.delegate" => self.step_a2a_delegate(run_id, step_id, spec),
            #[cfg(not(feature = "a2a"))]
            "a2a.delegate" => self.finish_step_pub(
                run_id,
                step_id,
                StepStatus::Failed,
                None,
                Some("a2a.delegate requires the 'a2a' build feature".into()),
                0,
            ),
            #[cfg(feature = "a2a")]
            "a2a.send" => self.step_a2a_send(run_id, step_id, spec),
            #[cfg(not(feature = "a2a"))]
            "a2a.send" => self.finish_step_pub(
                run_id,
                step_id,
                StepStatus::Failed,
                None,
                Some("a2a.send requires the 'a2a' build feature".into()),
                0,
            ),
            // `a2a.wait` suspends on a CONVERSATION, exactly as `wait {on:
            // message}` does — same durable wait record, so the same arrival
            // hook resolves both and a restart resumes either. The spelling
            // exists because a workflow that sent with `a2a.send` reads better
            // awaiting with `a2a.wait` than with a generic `wait`.
            "a2a.wait" => {
                let timeout = spec
                    .get("timeout")
                    .and_then(crate::engine::model::duration_ms_opt);
                match self.message_wait(run_id, spec, true) {
                    Ok(rec) => {
                        self.suspend_wait(run_id, step_id, wait_record("message", rec, timeout))
                    }
                    Err(e) => self.finish_step_pub(
                        run_id,
                        step_id,
                        StepStatus::Failed,
                        None,
                        Some(format!("a2a.wait: {e}")),
                        0,
                    ),
                }
            }
            // A decision model answers the deciding kinds natively; a `decide`
            // node is always a decision (emulated on a chat model).
            "decide" => self.step_decide(run_id, step_id, step, spec, data),
            "classify" | "judge" | "route" if self.decides_natively(spec) => {
                self.step_decide(run_id, step_id, step, spec, data)
            }
            "classify" | "extract" | "summarize" | "judge" | "route" => {
                self.step_preset(run_id, step_id, step, spec, data)
            }
            other => self.finish_step_pub(
                run_id,
                step_id,
                StepStatus::Failed,
                None,
                Some(format!(
                    "step kind {other:?} is not executable in this build"
                )),
                0,
            ),
        }
    }

    /// Suspend a step with a durable wait record.
    pub(crate) fn suspend_wait(&mut self, run_id: &str, step_id: &str, wait: Value) {
        if let Some(r) = self.runs.get_mut(run_id) {
            r.suspend_step(step_id, wait);
        }
        crate::state::kill_point("wait.armed");
        self.checkpoint(false);
    }

    /// `wait {on: resource|condition|signal|run|subagent|message|event|
    /// webhook|deadline|mcp_task, …, timeout}`.
    fn step_wait(
        &mut self,
        run_id: &str,
        step_id: &str,
        step: &Step,
        spec: &Map<String, Value>,
        _data: &Data,
    ) {
        let on = spec
            .get("on")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let timeout = spec
            .get("timeout")
            .and_then(crate::engine::model::duration_ms_opt)
            .or(step.timeout_ms);
        match on.as_str() {
            "resource" => {
                let server = spec.get("server").and_then(Value::as_str).unwrap_or("").to_string();
                let uri = spec.get("uri").and_then(Value::as_str).unwrap_or("").to_string();
                // A templated name the definition check could not see.
                if self.is_company_server(&server) {
                    let e = crate::config::settings::companies::direct_use_refused(&server);
                    self.finish_step_pub(run_id, step_id, StepStatus::Failed, None, Some(format!("wait resource: {e}")), 0);
                    return;
                }
                // Subscribe (notify-then-read on the loop's notification poll).
                match self.mcp.get(&server).cloned() {
                    Some(c) => {
                        let subscribed =
                            c.subscribe_within(&uri, crate::obs::health::management_timeout());
                        crate::obs::health::tick();
                        if let Err(e) = subscribed {
                            self.finish_step_pub(run_id, step_id, StepStatus::Failed, None, Some(format!("wait resource: subscribe {uri}: {e}")), 0);
                            return;
                        }
                        self.suspend_wait(run_id, step_id, wait_record("resource", json!({"server": server, "uri": uri}), timeout));
                    }
                    // An on-use server is dialed now; its join subscribes
                    // the waits on it, this one among them.
                    None if self.want_server(&server) => {
                        self.suspend_wait(run_id, step_id, wait_record("resource", json!({"server": server, "uri": uri}), timeout));
                    }
                    None => self.finish_step_pub(run_id, step_id, StepStatus::Failed, None, Some(format!("wait resource: server {server:?} is not connected")), 0),
                }
            }
            "condition" => {
                let cond = step.field_str("condition").unwrap_or("false").to_string();
                if let Err(e) = crate::cel::compile_check(cond.trim().trim_start_matches("CEL:").trim()) {
                    self.finish_step_pub(run_id, step_id, StepStatus::Failed, None, Some(format!("wait condition: {e}")), 0);
                    return;
                }
                self.suspend_wait(run_id, step_id, wait_record("condition", json!({"condition": cond}), timeout));
            }
            "signal" => {
                let name = spec.get("signal").and_then(Value::as_str).unwrap_or("").to_string();
                self.suspend_wait(run_id, step_id, wait_record("signal", json!({"signal": name}), timeout));
            }
            "run" => {
                let target = spec.get("run").and_then(Value::as_str).unwrap_or("").to_string();
                self.suspend_wait(run_id, step_id, wait_record("run", json!({"run": target}), timeout));
            }
            "subagent" => {
                let handle = spec.get("subagent").and_then(Value::as_str).unwrap_or("").to_string();
                self.suspend_wait(run_id, step_id, wait_record("subagent", json!({"handle": handle}), timeout));
            }
            "message" => match self.message_wait(run_id, spec, false) {
                Ok(rec) => self.suspend_wait(run_id, step_id, wait_record("message", rec, timeout)),
                Err(e) => self.finish_step_pub(run_id, step_id, StepStatus::Failed, None, Some(format!("wait on: message: {e}")), 0),
            },
            // Park on the durable log. This is the one edge in the system that
            // is ordered, replayable and correlated, and until now it could
            // only START a run — so every pattern past "one run per event"
            // (sagas, absence, quorum) had to be two workflows plus hand-rolled
            // bookkeeping. The reason is narrow and specific: a `stream` start's
            // filter sees only `{event}`, and there was nowhere to match an
            // event against THIS run's inputs. `match` closes that.
            // A wait that subscribes: the subscription is made under the
            // operator's grant, owned by this step, and the wait reads the
            // stream the grant names — only its own subscription's events.
            "event" if spec.get("subscribe").is_some() => {
                #[cfg(feature = "mcp-events")]
                {
                    let sub = &spec["subscribe"];
                    let server = sub["server"].as_str().unwrap_or_default().to_string();
                    let event = sub["event"].as_str().unwrap_or_default().to_string();
                    let arguments = sub["arguments"].as_object().cloned().unwrap_or_default();
                    let owner = super::mcp_events::Owner::Wait {
                        run: run_id.to_string(),
                        step: step_id.to_string(),
                    };
                    match self.events_subscribe_runtime(&server, &event, arguments, owner) {
                        Ok(s) => {
                            let anchor = self
                                .durable
                                .manifest()
                                .streams
                                .get(&s.stream)
                                .map(|m| m.seq)
                                .unwrap_or(0);
                            let rec = json!({
                                "stream": s.stream,
                                "subject": s.subject,
                                "match": spec.get("match").and_then(Value::as_str),
                                "anchor": anchor,
                                "subscription": s.key,
                            });
                            self.suspend_wait(run_id, step_id, wait_record("event", rec, timeout));
                        }
                        Err(e) => self.finish_step_pub(run_id, step_id, StepStatus::Failed, None, Some(format!("wait subscribe: {e}")), 0),
                    }
                }
                #[cfg(not(feature = "mcp-events"))]
                self.finish_step_pub(run_id, step_id, StepStatus::Failed, None, Some("wait subscribe: MCP Events requires building with --features mcp-events".into()), 0);
            }
            "event" => {
                let Some(stream) = spec.get("stream").and_then(Value::as_str) else {
                    self.finish_step_pub(run_id, step_id, StepStatus::Failed, None, Some("wait on: event requires `stream`".into()), 0);
                    return;
                };
                if !self.settings.streams.contains_key(stream) {
                    self.finish_step_pub(run_id, step_id, StepStatus::Failed, None, Some(format!("stream {stream:?} is not declared (add it under `streams:`)")), 0);
                    return;
                }
                // Anchored at NOW, never earlier. A wait that could resolve on
                // an event predating the run would break the at-least-once
                // contract for everything downstream of it: the step would
                // "succeed" on work that happened before anyone asked, and its
                // idempotency key would cover a different world. There is
                // deliberately no `from: earliest` here — that belongs to
                // consumers, which own a durable offset.
                let anchor = self.durable.manifest().streams.get(stream).map(|m| m.seq).unwrap_or(0);
                let rec = json!({
                    "stream": stream,
                    "subject": spec.get("subject").and_then(Value::as_str),
                    "match": spec.get("match").and_then(Value::as_str),
                    "anchor": anchor,
                });
                self.suspend_wait(run_id, step_id, wait_record("event", rec, timeout));
            }
            #[cfg(feature = "a2a")]
            "webhook" => self.webhook_wait(run_id, step_id, spec, timeout),
            "deadline" | "" if timeout.is_some() => {
                self.suspend_wait(run_id, step_id, wait_record("deadline", json!({}), timeout));
            }
            // An MCP task a step of this run detached (RFC 0054). One that
            // already ended resolves the wait now: the record, not a stream,
            // holds its outcome, so nothing that happened before the wait
            // armed is missed.
            "mcp_task" => {
                let task = spec.get("task").and_then(Value::as_str).unwrap_or("").to_string();
                match self.detached_outcome(run_id, &task) {
                    Ok(Some(out)) => {
                        self.step_log(run_id, step_id).info("wait.resolved", json!({"run": run_id, "step": step_id, "status": StepStatus::Done}));
                        self.finish_step_pub(run_id, step_id, StepStatus::Done, Some(out), None, 0);
                    }
                    Ok(None) => self.suspend_wait(run_id, step_id, wait_record("mcp_task", json!({"task": task, "detached": true}), timeout)),
                    Err(e) => self.finish_step_pub(run_id, step_id, StepStatus::Failed, None, Some(format!("wait on: mcp_task: {e}")), 0),
                }
            }
            other => self.finish_step_pub(run_id, step_id, StepStatus::Failed, None, Some(format!("wait: on must be resource|condition|signal|run|subagent|message|event|webhook|deadline|mcp_task (got {other:?})")), 0),
        }
    }

    /// The durable record of a message wait (`wait {on: message}`,
    /// `a2a.wait`): the conversation it listens on, and whom it listens to.
    ///
    /// A missing `conversation` is the run's own; a run that has none fails
    /// the step rather than listening everywhere — "any conversation" is the
    /// explicit `*`. `from` is re-read here for the same reason it was checked
    /// at load: a record that could not be read back as an addressee would
    /// listen to nobody, or, worse, be taken for one that listens to anyone.
    /// `a2a.wait` must name its sender: the reply it waits for is a peer's.
    fn message_wait(
        &self,
        run_id: &str,
        spec: &Map<String, Value>,
        from_required: bool,
    ) -> Result<Value, String> {
        let conversation = spec
            .get("conversation")
            .and_then(Value::as_str)
            .filter(|c| !c.trim().is_empty())
            .map(str::to_string)
            .or_else(|| self.runs.get(run_id).and_then(|r| r.conversation.clone()))
            .ok_or("no conversation to wait on: this run has none of its own — name one, or `*` for any")?;
        let mut rec = json!({"conversation": conversation});
        match spec.get("from").filter(|f| !f.is_null()) {
            Some(from) => {
                let who = crate::a2a::principals::Addressee::parse(from)
                    .map_err(|e| format!("from: {e}"))?;
                rec["from"] = who.to_json();
            }
            None if from_required => {
                return Err(
                    "`from` is required: name the principal whose message this waits for".into(),
                );
            }
            None => {}
        }
        Ok(rec)
    }

    /// Every tick: resolve `wait {on: event}` steps against the durable log.
    ///
    /// **Inverted on purpose.** The obvious shape — each parked wait scanning
    /// its own stream every tick — costs (waiters × events) durable reads on
    /// the single-writer thread, for waits that may sit for days. A hundred
    /// parked sagas would be a hundred independent walks per tick of a log the
    /// consumer loop is already walking. So this groups waiters BY STREAM and
    /// reads each event exactly once per tick no matter how many runs are
    /// parked on it, the same way `poll_stream_starts` batches.
    ///
    /// Each waiter's anchor advances past what it scanned, so a quiet stream
    /// costs one manifest lookup and a busy one never rescans. The advance is
    /// an ordinary run mutation, so it rides the tick's checkpoint rather than
    /// forcing a write of its own.
    pub(crate) fn poll_event_waits(&mut self) {
        // One waiter: where it is parked, what it is looking for, and the
        // run-local data its `match` expression is allowed to see.
        struct Waiter {
            run: String,
            step: String,
            anchor: u64,
            subject: Option<String>,
            expr: Option<String>,
            inputs: Value,
            vars: Value,
            /// A wait that subscribed reads only its own subscription's
            /// events (`data.subscription`).
            subscription: Option<String>,
        }
        let mut by_stream: std::collections::BTreeMap<String, Vec<Waiter>> =
            std::collections::BTreeMap::new();
        for (rid, run) in &self.runs {
            if run.status.is_terminal() {
                continue;
            }
            for (sid, st) in &run.steps {
                if st.status != StepStatus::Suspended {
                    continue;
                }
                let Some(w) = &st.wait else { continue };
                if w["kind"].as_str() != Some("event") {
                    continue;
                }
                let Some(stream) = w["stream"].as_str() else {
                    continue;
                };
                by_stream
                    .entry(stream.to_string())
                    .or_default()
                    .push(Waiter {
                        run: rid.clone(),
                        step: sid.clone(),
                        anchor: w["anchor"].as_u64().unwrap_or(0),
                        subject: w["subject"].as_str().map(str::to_string),
                        expr: w["match"].as_str().map(str::to_string),
                        inputs: run.inputs.clone(),
                        vars: Value::Object(run.vars.clone()),
                        subscription: w["subscription"].as_str().map(str::to_string),
                    });
            }
        }
        if by_stream.is_empty() {
            return;
        }
        // (run, step, event) for the ones that matched, and (run, step, seq)
        // for every waiter's new anchor.
        let mut resolved: Vec<(String, String, Value)> = Vec::new();
        let mut advanced: Vec<(String, String, u64)> = Vec::new();
        for (stream, waiters) in &by_stream {
            let head = self
                .durable
                .manifest()
                .streams
                .get(stream)
                .map(|m| m.seq)
                .unwrap_or(0);
            let first = self
                .durable
                .manifest()
                .streams
                .get(stream)
                .map(|m| m.first)
                .unwrap_or(1);
            let Some(low) = waiters.iter().map(|w| w.anchor).min() else {
                continue;
            };
            if low >= head {
                continue; // nothing new on this stream since the earliest anchor
            }
            let mut pending: Vec<&Waiter> = waiters.iter().collect();
            let mut seq = low.max(first.saturating_sub(1));
            let mut scanned = 0usize;
            while seq < head && scanned < EVENT_SCAN && !pending.is_empty() {
                seq += 1;
                scanned += 1;
                // One read, shared by every waiter on this stream.
                let Some(env) = self
                    .durable
                    .get(Kind::Event, &event_key(stream, seq))
                    .ok()
                    .flatten()
                else {
                    continue; // trimmed underneath us
                };
                let event = env.state;
                let subject = event.get("subject").and_then(Value::as_str).unwrap_or("");
                pending.retain(|w| {
                    if w.anchor >= seq {
                        return true; // this waiter armed after this event
                    }
                    if let Some(pat) = &w.subject
                        && !super::streams::subject_matches(pat, subject)
                    {
                        return true;
                    }
                    if let Some(sub) = &w.subscription
                        && event["data"]["subscription"].as_str() != Some(sub.as_str())
                    {
                        return true;
                    }
                    if let Some(expr) = &w.expr {
                        // The point of the whole node: the expression sees this
                        // RUN's inputs beside the event, so "the shipment for
                        // the order this run is about" is expressible.
                        let vars: Vec<(&str, &Value)> =
                            vec![("event", &event), ("inputs", &w.inputs), ("vars", &w.vars)];
                        if crate::cel::eval_bool(
                            expr.trim().trim_start_matches("CEL:").trim(),
                            &vars,
                        ) != Ok(true)
                        {
                            return true;
                        }
                    }
                    resolved.push((w.run.clone(), w.step.clone(), event.clone()));
                    false
                });
            }
            // Everything still parked has now seen the log up to `seq`.
            for w in pending {
                if seq > w.anchor {
                    advanced.push((w.run.clone(), w.step.clone(), seq));
                }
            }
        }
        for (rid, sid, seq) in advanced {
            if let Some(w) = self
                .runs
                .get_mut(&rid)
                .and_then(|r| r.steps.get_mut(&sid))
                .and_then(|s| s.wait.as_mut())
            {
                w["anchor"] = json!(seq);
            }
        }
        for (rid, sid, event) in resolved {
            // The run keeps its trace; the span the event was produced in is
            // a link of the waiting step's.
            self.step_log(&rid, &sid).info(
                "wait.resolved",
                json!({"run": rid, "step": sid, "kind": "event",
                       "stream": event.get("stream"), "subject": event.get("subject"),
                       "link": event.get("traceparent")}),
            );
            // What the event carried, the run it wakes carries.
            let carries = super::starts::event_carries(&event);
            if !carries.is_empty() {
                self.hand_run(&rid, &carries);
            }
            self.finish_step_pub(&rid, &sid, StepStatus::Done, Some(event), None, 0);
        }
    }

    /// Every tick: resolve suspended waits (conditions, run/subagent completion,
    /// joins, deadlines, resource updates that arrived).
    pub(crate) fn poll_waits(&mut self) {
        let now = now_ms();
        let mut resolve: Vec<(String, String, StepStatus, Value, Option<String>)> = Vec::new();
        let await_data = self.await_data_view();
        for (rid, run) in &self.runs {
            if run.status.is_terminal() {
                continue;
            }
            for (sid, st) in &run.steps {
                if st.status != StepStatus::Suspended {
                    continue;
                }
                let Some(w) = &st.wait else { continue };
                let deadline = w["deadline_ms"].as_u64();
                let timed_out = deadline.is_some_and(|d| now >= d);
                match w["kind"].as_str() {
                    Some("condition") => {
                        let cond = w["condition"].as_str().unwrap_or("false").trim().trim_start_matches("CEL:").trim().to_string();
                        let vars: Vec<(&str, &Value)> = await_data.iter().map(|(k, v)| (k.as_str(), v)).collect();
                        match crate::cel::eval_bool(&cond, &vars) {
                            Ok(true) => resolve.push((rid.clone(), sid.clone(), StepStatus::Done, json!({"satisfied": true}), None)),
                            Ok(false) if timed_out => resolve.push((rid.clone(), sid.clone(), StepStatus::Timeout, json!({"satisfied": false, "timed_out": true}), Some("wait timed out".into()))),
                            Ok(false) => {}
                            Err(e) => resolve.push((rid.clone(), sid.clone(), StepStatus::Failed, Value::Null, Some(format!("wait condition: {e}")))),
                        }
                    }
                    // A run or a child waited on, and each handle a `join`
                    // collects, is read back into this run: withheld when it
                    // holds both other legs and the result may carry outside
                    // input it was not handed (`withhold`).
                    Some("run") => {
                        let target = w["run"].as_str().unwrap_or("");
                        match self.runs.get(target) {
                            Some(t) if t.status.is_terminal() => {
                                let mut out = json!({"run": target, "status": t.status, "output": t.output, "error": t.error});
                                self.withhold_record(&Reader::Run(rid.clone()), Source::Run(target), &mut out, "wait on: run");
                                resolve.push((rid.clone(), sid.clone(), StepStatus::Done, out, None))
                            }
                            None => resolve.push((rid.clone(), sid.clone(), StepStatus::Failed, Value::Null, Some(format!("wait run: no such run {target:?}")))),
                            _ if timed_out => resolve.push((rid.clone(), sid.clone(), StepStatus::Timeout, json!({"run": target, "timed_out": true}), Some("wait timed out".into()))),
                            _ => {}
                        }
                    }
                    Some("subagent") => {
                        let handle = w["handle"].as_str().unwrap_or("");
                        match self.subagents.get(handle) {
                            Some(s) if super::reactor::is_terminal_status(&s.status) => {
                                let mut out = json!({"handle": handle, "status": s.status, "result": s.result, "error": s.error});
                                let withheld = self.withhold_record(&Reader::Run(rid.clone()), Source::Child(handle), &mut out, "wait on: subagent");
                                let err = (s.status != "completed").then(|| withheld.unwrap_or_else(|| s.error.clone().unwrap_or_else(|| format!("subagent {}", s.status))));
                                resolve.push((rid.clone(), sid.clone(), if s.status == "completed" { StepStatus::Done } else { StepStatus::Failed }, out, err))
                            }
                            None if !handle.is_empty() => resolve.push((rid.clone(), sid.clone(), StepStatus::Failed, Value::Null, Some(format!("wait subagent: no such subagent {handle:?}")))),
                            _ if timed_out => resolve.push((rid.clone(), sid.clone(), StepStatus::Timeout, json!({"handle": handle, "timed_out": true}), Some("wait timed out".into()))),
                            _ => {}
                        }
                    }
                    Some("join") => {
                        let handles: Vec<String> = w["handles"].as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
                        let min = w["min"].as_u64().map(|m| m as usize).unwrap_or(handles.len());
                        let mut results = Map::new();
                        let mut done = 0usize;
                        for h in &handles {
                            if let Some(t) = self.runs.get(h) {
                                if t.status.is_terminal() {
                                    done += 1;
                                    let mut out = json!({"kind": "run", "status": t.status, "output": t.output, "error": t.error});
                                    self.withhold_record(&Reader::Run(rid.clone()), Source::Run(h), &mut out, "join");
                                    results.insert(h.clone(), out);
                                }
                            } else if let Some(s) = self.subagents.get(h) {
                                if super::reactor::is_terminal_status(&s.status) {
                                    done += 1;
                                    let mut out = json!({"kind": "subagent", "status": s.status, "result": s.result, "error": s.error});
                                    self.withhold_record(&Reader::Run(rid.clone()), Source::Child(h), &mut out, "join");
                                    results.insert(h.clone(), out);
                                }
                            } else {
                                results.insert(h.clone(), json!({"error": "unknown handle"}));
                                done += 1;
                            }
                        }
                        if done >= handles.len() || done >= min {
                            resolve.push((rid.clone(), sid.clone(), StepStatus::Done, Value::Object(results), None));
                        } else if timed_out {
                            let partials = w["partials"].as_bool().unwrap_or(false);
                            if partials {
                                resolve.push((rid.clone(), sid.clone(), StepStatus::Done, json!({"partial": true, "results": results}), None));
                            } else {
                                resolve.push((rid.clone(), sid.clone(), StepStatus::Timeout, Value::Object(results), Some("join timed out".into())));
                            }
                        }
                    }
                    Some("deadline") if timed_out => resolve.push((rid.clone(), sid.clone(), StepStatus::Done, json!({"waited_ms": now.saturating_sub(w["since_ms"].as_u64().unwrap_or(now))}), None)),
                    // A sign-in this process does not hold was a previous
                    // life's: its device code or verifier went with it.
                    #[cfg(feature = "companies")]
                    Some("company_sign_in") if !self.company_sign_ins.contains_key(w["sign_in"].as_str().unwrap_or_default()) => {
                        let company = w["company"].as_str().unwrap_or_default();
                        self.log.info("company.sign_in.failed", json!({"company": company, "reason": "interrupted", "run": rid, "step": sid}));
                        let out = crate::companies::signin::Outcome::Interrupted.result(company, None).unwrap_or_default();
                        resolve.push((rid.clone(), sid.clone(), StepStatus::Done, out, None));
                    }
                    // A confirm this process does not hold was a previous
                    // life's: whatever it reached is in the ledger, and the
                    // operation says where it is.
                    #[cfg(feature = "companies")]
                    Some("company_operation") if !self.company_operations.contains_key(w["operation"].as_str().unwrap_or_default()) => {
                        let company = w["company"].as_str().unwrap_or_default();
                        let why = format!("company {company}: agentd restarted while confirming this operation; company.operation.get reads where it is, and company.operation.confirm asks again");
                        resolve.push((rid.clone(), sid.clone(), StepStatus::Failed, Value::Null, Some(why)));
                    }
                    #[cfg(feature = "companies")]
                    Some("company_direct") if !self.company_directs.contains_key(w["direct"].as_str().unwrap_or_default()) => {
                        let company = w["company"].as_str().unwrap_or_default();
                        resolve.push((rid.clone(), sid.clone(), StepStatus::Done, json!({"company": company, "outcome": "interrupted"}), None));
                    }
                    // Absence IS the branch: an event that never arrives routes
                    // through `on_timeout` like any other deadline, which is
                    // what makes "alert fired, no recovery in ten minutes"
                    // expressible without a polling loop.
                    // A wait on a task the run detached (RFC 0054): resolved
                    // once the task ended, whatever its end. Its timeout ends
                    // the wait alone; the task stays the run's.
                    Some("mcp_task") if w["detached"] == true => match self.detached_outcome(rid, w["task"].as_str().unwrap_or("")) {
                        Ok(Some(out)) => resolve.push((rid.clone(), sid.clone(), StepStatus::Done, out, None)),
                        Ok(None) if timed_out => resolve.push((rid.clone(), sid.clone(), StepStatus::Timeout, json!({"task": w["task"], "timed_out": true}), Some("wait timed out".into()))),
                        Ok(None) => {}
                        Err(e) => resolve.push((rid.clone(), sid.clone(), StepStatus::Failed, Value::Null, Some(format!("wait on: mcp_task: {e}")))),
                    },
                    // A step's MCP task past the step's timeout: the step
                    // ends `timeout`, and the task, which nothing waits for
                    // then, is cancelled (`mcp_tasks_tick`).
                    Some("resource") | Some("signal") | Some("message") | Some("human") | Some("child_run") | Some("event") | Some("mcp_task") if timed_out => {
                        resolve.push((rid.clone(), sid.clone(), StepStatus::Timeout, json!({"timed_out": true}), Some("wait timed out".into())));
                    }
                    _ => {}
                }
            }
        }
        for (rid, sid, status, out, err) in resolve {
            self.step_log(&rid, &sid).info(
                "wait.resolved",
                json!({"run": rid, "step": sid, "status": status}),
            );
            self.finish_step_pub(&rid, &sid, status, Some(out), err, 0);
        }
    }

    /// The variables an `await`/`wait condition` sees.
    pub(crate) fn await_data_view(&self) -> Data {
        let mut d = Data::new();
        d.insert(
            "runs".into(),
            Value::Object(
                self.runs
                    .iter()
                    .map(|(k, r)| (k.clone(), json!({"status": r.status, "output": r.output})))
                    .collect(),
            ),
        );
        d.insert(
            "subagents".into(),
            Value::Object(
                self.subagents
                    .iter()
                    .map(|(k, s)| (k.clone(), json!({"status": s.status, "result": s.result})))
                    .collect(),
            ),
        );
        d.insert("now_ms".into(), json!(now_ms()));
        d.insert(
            "signals".into(),
            Value::Object(
                self.recent_signals
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            ),
        );
        d
    }

    /// Subscribe again the resources the suspended `wait on: resource` steps
    /// wait on — those whose `(server, uri)` `wanted` takes.
    ///
    /// A subscription lives on its connection, while the wait it serves is
    /// durable: a restart restores the step parked on a connection that no
    /// longer exists, and a reload or a re-dial replaces the one it was
    /// subscribed on. Either way the wait would park until its timeout, or
    /// for ever, with nothing in any log. Boot (every wait, after the
    /// restore), a reload (the servers it dialed or dropped), a re-dial after
    /// a lost session and a retry all come here, so they cannot drift apart.
    ///
    /// A wait that can never be woken fails its step, as a fresh wait does in
    /// `step_wait`: its server is gone from the config, or it does not
    /// advertise `resources.subscribe`. A server that is configured but not
    /// connected — down when the daemon came up, or its reload re-dial
    /// failed — is said at error level and its waits stay parked under their
    /// own deadlines: an outage that passes is not a reason to fail durable
    /// runs, and a reload that connects the server subscribes them. Any
    /// other failure is said at warn level and asked again on a backoff
    /// (`retry_subscribe`).
    ///
    /// Each subscribe is bounded by the management timeout and followed by a
    /// heartbeat: all but boot run on the loop.
    pub(crate) fn resubscribe_waits(&mut self, wanted: &dyn Fn(&str, &str) -> bool, reason: &str) {
        // One subscribe per resource, however many steps wait on it: a
        // connection tracks a URI once, whoever subscribed it.
        let mut waits: std::collections::BTreeMap<(String, String), Vec<(String, String)>> =
            Default::default();
        for (rid, run) in &self.runs {
            if run.status.is_terminal() {
                continue;
            }
            for (sid, st) in &run.steps {
                if st.status == StepStatus::Suspended
                    && let Some(w) = &st.wait
                    && w["kind"] == "resource"
                {
                    let server = w["server"].as_str().unwrap_or_default();
                    let uri = w["uri"].as_str().unwrap_or_default();
                    if !wanted(server, uri) {
                        continue;
                    }
                    waits
                        .entry((server.to_string(), uri.to_string()))
                        .or_default()
                        .push((rid.clone(), sid.clone()));
                }
            }
        }
        for ((server, uri), steps) in waits {
            let refused = match self.mcp.get(&server).cloned() {
                None if self.mcp_specs.contains_key(&server) => {
                    self.log.error(
                        "wait.resubscribe.fail",
                        json!({"server": server, "uri": uri, "reason": reason, "parked": steps.len(),
                               "err": format!("server {server:?} is configured but not connected; the wait stays parked until a reload connects it")}),
                    );
                    continue;
                }
                None => format!("wait resource: server {server:?} is no longer configured"),
                Some(c) => {
                    let subscribed =
                        c.subscribe_within(&uri, crate::obs::health::management_timeout());
                    crate::obs::health::tick();
                    match subscribed {
                        Ok(()) => {
                            self.log.info(
                                "wait.resubscribed",
                                json!({"server": server, "uri": uri, "reason": reason}),
                            );
                            continue;
                        }
                        Err(e @ crate::mcp::client::McpError::Capability(_)) => {
                            format!("wait resource: subscribe {uri}: {e}")
                        }
                        Err(e) => {
                            self.log.warn(
                                "wait.resubscribe.fail",
                                json!({"server": server, "uri": uri, "reason": reason, "err": e.to_string()}),
                            );
                            self.retry_subscribe(&server, &uri);
                            continue;
                        }
                    }
                }
            };
            self.log.error(
                "wait.resubscribe.fail",
                json!({"server": server, "uri": uri, "reason": reason, "err": refused, "failed": steps.len()}),
            );
            for (run, step) in steps {
                self.finish_step_pub(
                    &run,
                    &step,
                    StepStatus::Failed,
                    None,
                    Some(refused.clone()),
                    0,
                );
            }
        }
    }

    /// A resource update arrived: resolve `wait resource` steps on it.
    ///
    /// The notify-then-read runs on an executor thread, never here. This is the
    /// single-writer loop: an MCP `resources/read` is a network round trip
    /// bounded only by the server's own patience, so reading inline hands a slow
    /// (or hostile) server the whole daemon for the length of one read — no
    /// timer fires, no checkpoint lands, the drain does not progress and SIGTERM
    /// is not observed. Subscriptions are agentd's reactivity story, so this is
    /// the hot path. The thread reports back through `events_tx` exactly like
    /// `step_mcp_resource` and every other asynchronous effect, and the loop
    /// resolves the waits when that event arrives.
    pub(crate) fn on_resource_updated(&mut self, server: &str, uri: &str) {
        // Each hit carries its own deadline: the loop keeps running while we
        // read, so a `wait … timeout` may resolve the step as Timeout first, and
        // a late read must not resurrect a step the loop has already finished.
        let mut hits: Vec<(String, String, Option<u64>)> = Vec::new();
        for (rid, run) in &self.runs {
            for (sid, st) in &run.steps {
                if st.status == StepStatus::Suspended
                    && let Some(w) = &st.wait
                    && w["kind"] == "resource"
                    && w["server"] == server
                    && w["uri"] == uri
                {
                    hits.push((rid.clone(), sid.clone(), w["deadline_ms"].as_u64()));
                }
            }
        }
        if hits.is_empty() {
            return;
        }
        let Some(client) = self.mcp.get(server).cloned() else {
            return; // the server went away between the notification and here
        };
        let tx = self.events_tx.clone();
        let (srv, u) = (server.to_string(), uri.to_string());
        std::thread::Builder::new()
            .name(format!("mcp.updated:{server}"))
            .spawn(move || {
                // A failed read still resolves the wait, as the inline read did:
                // the update itself is the event, and `content: null` says the
                // follow-up read did not land. One read serves every run
                // waiting on the URI, so it is the process's.
                let content = client.read_resource(&u, None).ok().map(|r| {
                    let t = r.text();
                    serde_json::from_str::<Value>(&t).unwrap_or(Value::String(t))
                });
                for (run, step, deadline_ms) in hits {
                    if deadline_ms.is_some_and(|d| now_ms() > d) {
                        continue;
                    }
                    let _ = tx.send(super::events::Event::StepDone {
                        run,
                        step,
                        output: json!({"uri": u, "server": srv, "content": content}),
                        is_error: false,
                        error: None,
                        tokens: 0,
                    });
                }
            })
            .ok();
    }

    /// An A2A message arrived on a conversation: resolve every step suspended
    /// waiting for one. Returns the runs it woke.
    ///
    /// This is what makes the asynchronous half of an A2A conversation
    /// expressible: `wait {on: message}` and `a2a.wait` both suspend on a
    /// `{kind: message, conversation, from?}` record, and without a resolver
    /// they could only ever end by timing out — a workflow could send but
    /// never be woken by the reply.
    ///
    /// `conversation` is the key the message is kept under and `wire` the
    /// `contextId` its sender used (the same, unless the sender is a
    /// non-operator); a wait names either. Which messages wake it is
    /// [`message_wait_matches`]'s rule — the conversation AND the sender, so
    /// nobody wakes somebody else's run by naming its conversation.
    ///
    /// `trace` is the span the message was accepted in. A run it wakes keeps
    /// its own trace and records it as the `link` of its `wait.resolved`
    /// line: the reply resumed the run, it did not cause it.
    pub(crate) fn deliver_a2a_message(
        &mut self,
        conversation: &str,
        wire: &str,
        message: &Value,
        (principal, session): (Option<&str>, Option<&str>),
        carried: &super::withhold::Carries,
        trace: Option<&crate::obs::trace::TraceContext>,
    ) -> Vec<String> {
        let sender = self.acting_principal(principal);
        let mut hits: Vec<(String, String)> = Vec::new();
        for (rid, run) in &self.runs {
            for (sid, st) in &run.steps {
                if st.status == StepStatus::Suspended
                    && let Some(w) = &st.wait
                    && w["kind"] == "message"
                    && message_wait_matches(
                        w,
                        conversation,
                        wire,
                        sender.as_ref(),
                        run.principal.as_deref(),
                    )
                {
                    hits.push((rid.clone(), sid.clone()));
                }
            }
        }
        // A peer agent's message is another agent's output: the run it wakes
        // carries it (`withhold`), decided now, while who sent it is known;
        // any other sender's but an operator's taints it (RFC 0044 §5.13),
        // recorded as theirs when the session it came through proves them
        // the holder of their grant.
        let mut carries = match &sender {
            Some(p) => super::withhold::principal_carries(
                &p.id,
                Some(p.role),
                self.message_is_own(&p.id, session),
                "handed a message",
            ),
            None => super::withhold::Carries::default(),
        };
        carries.union(carried);
        let mut woken = Vec::with_capacity(hits.len());
        for (rid, sid) in hits {
            self.step_log(&rid, &sid).info(
                "wait.resolved",
                json!({"run": rid, "step": sid, "kind": "message",
                       "conversation": conversation,
                       "link": trace.map(crate::obs::trace::TraceContext::traceparent)}),
            );
            self.hand_run(&rid, &carries);
            self.finish_step_pub(
                &rid,
                &sid,
                StepStatus::Done,
                // Both names. `conversation` is the runtime's key — what every
                // address inside the instance takes (`message {to:}`,
                // `plan.get`) — so a step that answers in the same
                // conversation reaches the sender's, never a context that
                // merely shares the spelling of its name (a caller's `root`
                // is not the root). `contextId` is the conversation as its
                // sender named it: what a reply to a peer over A2A carries.
                Some(json!({
                    "conversation": conversation,
                    "contextId": wire,
                    "message": message,
                    "principal": principal,
                })),
                None,
                0,
            );
            woken.push(rid);
        }
        woken
    }

    /// The sender of a signal sent for principal `id` (`None`: the runtime).
    pub(crate) fn signal_sender(&self, id: Option<&str>) -> SignalSender {
        match self.acting_principal(id) {
            None => SignalSender::Runtime,
            Some(p) => SignalSender::Principal {
                operator: p.is_operator(),
                id: p.id,
                session: None,
            },
        }
    }

    /// Deliver a named signal: to `wait signal` steps (any run, or only the
    /// `run` named as the target), to `signal` start nodes, and into the
    /// recent-signals view. Returns how many waiting steps were woken. How far
    /// it reaches is the `sender`'s (see [`SignalSender`]).
    ///
    /// `trace` is the signal's: a run a signal start fires continues it, and
    /// a run it wakes keeps its own trace and records it as a `link` on its
    /// `signal.delivered` line — the waiting run was not caused by the sender,
    /// only resumed by it.
    #[cfg(feature = "a2a")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn deliver_signal(
        &mut self,
        name: &str,
        payload: Value,
        target_run: Option<&str>,
        from_run: Option<&str>,
        sender: &SignalSender,
        carries: &super::withhold::Carries,
        trace: Option<&crate::obs::trace::TraceContext>,
    ) -> u64 {
        self.deliver_signal_from(
            name, payload, target_run, from_run, sender, carries, trace, None, false,
        )
    }

    /// [`Runtime::deliver_signal`], for a signal a subagent's work sent: a
    /// run it starts records `subagent` (RFC 0044 P1); and for one a model
    /// asked for (`by_model`): a run it starts or wakes records that, for
    /// its payload is the model's (§5.12 I).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn deliver_signal_from(
        &mut self,
        name: &str,
        payload: Value,
        target_run: Option<&str>,
        from_run: Option<&str>,
        sender: &SignalSender,
        carries: &super::withhold::Carries,
        trace: Option<&crate::obs::trace::TraceContext>,
        subagent: Option<&str>,
        by_model: bool,
    ) -> u64 {
        let mut delivered = 0u64;
        let mut hits: Vec<(String, String)> = Vec::new();
        for (rid, run) in &self.runs {
            if let Some(t) = target_run
                && rid != t
            {
                continue;
            }
            if !sender.may_wake(run.principal.as_deref()) {
                continue;
            }
            for (sid, st) in &run.steps {
                if st.status == StepStatus::Suspended
                    && let Some(w) = &st.wait
                    && w["kind"] == "signal"
                    && w["signal"] == name
                {
                    hits.push((rid.clone(), sid.clone()));
                }
            }
        }
        for (rid, sid) in hits {
            delivered += 1;
            if let Some(t) = trace {
                self.step_log(&rid, &sid).info(
                    "signal.delivered",
                    json!({"run": rid, "step": sid, "signal": name, "link": t.traceparent()}),
                );
            }
            // The payload is the sender's text: the run carries what the
            // sender did (`withhold`), and a model's is the model's.
            self.hand_run(&rid, carries);
            if by_model && let Some(r) = self.runs.get_mut(&rid) {
                r.by_model = true;
                r.dirty = true;
            }
            self.finish_step_pub(
                &rid,
                &sid,
                StepStatus::Done,
                Some(json!({"signal": name, "payload": payload, "from": from_run})),
                None,
                0,
            );
        }
        self.recent_signals.insert(
            name.to_string(),
            json!({"payload": payload, "ts": now_ms(), "from": from_run}),
        );
        if self.recent_signals.len() > 64 {
            let first = self.recent_signals.keys().next().cloned();
            if let Some(k) = first {
                self.recent_signals.remove(&k);
            }
        }
        // Signal start nodes.
        // A run a signal starts continues the signal's trace.
        delivered += self.fire_signal_starts(
            name,
            &payload,
            target_run.is_none(),
            sender,
            carries,
            trace,
            subagent,
            by_model,
        );
        // When this signal is the configured `lifecycle.until_signal` it is the
        // retirement trigger: stop admitting, drain live runs, exit cleanly.
        // Delivery to whatever was parked on the signal happens first (above),
        // so an all-clear both completes the waiting run and retires the
        // instance. Only the runtime and the operator retire it: a grant of
        // `workflow.signal` is a grant to steer one's own runs, and must not
        // double as the power to drain everybody's.
        if self
            .settings
            .lifecycle
            .until_signal
            .as_deref()
            .is_some_and(|u| u == name)
        {
            if sender.may_retire() {
                self.log
                    .info("lifecycle.until_signal", json!({"signal": name}));
                self.begin_drain("until_signal");
            } else {
                self.log.warn(
                    "lifecycle.until_signal.refused",
                    json!({"signal": name, "principal": sender.id(),
                           "note": "only the operator or the runtime retires the instance"}),
                );
            }
        }
        delivered
    }

    /// `message` step: deliver into one of this instance's own conversations,
    /// so a run can hand work to the agent instead of only the reverse.
    ///
    /// The delivery is an ordinary inbound message event — the same one the A2A
    /// listener produces — so it takes the same three readers in the same
    /// order (a step waiting on the conversation, then a matching `a2a` start,
    /// then a turn), and inherits write-ahead durability, crash replay, the
    /// per-context lock and pressure shedding without any of them being taught
    /// about this node.
    ///
    /// `wait: reply` parks on the answer using the `message` wait that already
    /// exists; without it the step completes as soon as the delivery is durable
    /// and the turn happens on its own schedule.
    fn step_message(&mut self, run_id: &str, step_id: &str, spec: &Map<String, Value>) {
        let to = spec
            .get("to")
            .and_then(Value::as_str)
            .unwrap_or(ROOT)
            .trim();
        // `to: new` opens a fresh conversation, which is how a run gets a
        // clean transcript without borrowing the operator's.
        let ctx = if to.eq_ignore_ascii_case("new") {
            format!("run-{}", crate::state::ulid::new())
        } else if to.is_empty() {
            ROOT.to_string()
        } else {
            to.to_string()
        };
        let text = spec
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let parts = spec.get("parts").cloned();
        if text.trim().is_empty() && parts.is_none() {
            self.finish_step_pub(
                run_id,
                step_id,
                StepStatus::Failed,
                None,
                Some("message: one of text or parts is required".into()),
                0,
            );
            return;
        }
        // The hop guard. A run inherits the depth of the work that caused it,
        // so a chain that came back around to its own conversation is refused
        // HERE — before the delivery is durable — rather than being noticed
        // once the loop is already running.
        let depth = self.runs.get(run_id).map(|r| r.msg_depth).unwrap_or(0) + 1;
        let cap = self.settings.limits.message_depth();
        if depth > cap {
            self.run_log(run_id).warn(
                "message.too_deep",
                json!({"run": run_id, "step": step_id, "conversation": ctx,
                       "depth": depth, "max": cap}),
            );
            self.finish_step_pub(
                run_id,
                step_id,
                StepStatus::Failed,
                None,
                Some(format!(
                    "message refused: {depth} chained deliveries exceeds limits.max_message_depth ({cap}) — \
                     a message that causes a turn that causes this message is a loop, not a conversation"
                )),
                0,
            );
            return;
        }
        let mut payload = json!({"text": text, "context_id": ctx, "msg_depth": depth});
        if let Some(p) = parts {
            payload["parts"] = p;
        }
        // What the run read may be in the text: whatever the message reaches
        // carries the Companies (RFC 0047 §6.2), the delegated data and the
        // taint (RFC 0044 §5.13) the run holds.
        let carried = self.run_carries(run_id).kept_by_holder(true);
        if !carried.is_empty() {
            payload["carries"] = json!(carried);
        }
        let principal = self.runs.get(run_id).and_then(|r| r.principal.clone());
        let session = self.runs.get(run_id).and_then(|r| r.session.clone());
        // The turn it starts continues the run's trace, under the step's span.
        let trace = self.step_trace(run_id, step_id);
        if let Err(e) = self.accept_event_in(
            crate::runtime::events::kinds::A2A_MESSAGE,
            principal,
            session,
            payload,
            trace.as_ref(),
        ) {
            self.finish_step_pub(
                run_id,
                step_id,
                StepStatus::Failed,
                None,
                Some(format!("message: {e}")),
                0,
            );
            return;
        }
        let wants_reply = match spec.get("wait") {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => {
                let s = s.trim();
                !s.is_empty() && !s.eq_ignore_ascii_case("none") && !s.eq_ignore_ascii_case("false")
            }
            Some(Value::Object(o)) => o
                .get("for")
                .and_then(Value::as_str)
                .is_some_and(|f| f.eq_ignore_ascii_case("reply")),
            _ => false,
        };
        if !wants_reply {
            self.finish_step_pub(
                run_id,
                step_id,
                StepStatus::Done,
                Some(json!({"delivered": true, "conversation": ctx, "depth": depth})),
                None,
                0,
            );
            return;
        }
        // Park on the answer. `timeout` may sit on the node or inside `wait`,
        // and `on_timeout` routes an unanswered message the same way every
        // other suspending kind routes one.
        let timeout = spec
            .get("timeout")
            .or_else(|| spec.get("wait").and_then(|w| w.get("timeout")))
            .and_then(crate::engine::model::duration_ms_opt);
        self.suspend_wait(
            run_id,
            step_id,
            wait_record("message", json!({"conversation": ctx}), timeout),
        );
    }

    /// `workflow` step: a child run (`mode: sync|async|detached`, `cascade`).
    fn step_child_workflow(
        &mut self,
        run_id: &str,
        step_id: &str,
        spec: &Map<String, Value>,
        caller: &ToolCaller,
    ) {
        let name = spec
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mode = spec
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("sync")
            .to_string();
        let inputs = spec.get("inputs").cloned().unwrap_or(json!({}));
        let start = spec
            .get("start")
            .and_then(Value::as_str)
            .map(str::to_string);
        if let Some(pin) = spec.get("version").and_then(Value::as_str)
            && let Some(w) = self.workflows.get(&name)
            && !w.hash.starts_with(pin)
        {
            self.finish_step_pub(
                run_id,
                step_id,
                StepStatus::Failed,
                None,
                Some(format!(
                    "workflow {name:?} hash {} does not match the pinned version {pin}",
                    &w.hash[..12]
                )),
                0,
            );
            return;
        }
        let Some(w) = self.workflows.get(&name) else {
            self.finish_step_pub(
                run_id,
                step_id,
                StepStatus::Failed,
                None,
                Some(format!("no such workflow {name:?}")),
                0,
            );
            return;
        };
        let start_node = match start {
            Some(s) => s,
            None => {
                let starts = w.start_steps();
                match starts
                    .iter()
                    .find(|s| s.kind == "manual")
                    .or_else(|| starts.first())
                {
                    Some(s) => s.id.clone(),
                    None => {
                        self.finish_step_pub(
                            run_id,
                            step_id,
                            StepStatus::Failed,
                            None,
                            Some(format!("workflow {name:?} has no start node")),
                            0,
                        );
                        return;
                    }
                }
            }
        };
        let cascade = spec.get("cascade").and_then(Value::as_bool).unwrap_or(true);
        let mut payload = json!({"workflow": name, "node": start_node, "payload": {"requested_by": caller.label_pub()}, "inputs": inputs, "parent": {"run": run_id, "step": step_id, "cascade": cascade}, "conversation": self.runs.get(run_id).and_then(|r| r.conversation.clone()), "task": self.runs.get(run_id).and_then(|r| r.task.clone()), "msg_depth": self.runs.get(run_id).map(|r| r.msg_depth).unwrap_or(0), "carries": self.run_carries(run_id)});
        // A subagent's run hands that on to the runs it starts, and a run a
        // model asked for that it did.
        if let Some(h) = self.runs.get(run_id).and_then(|r| r.subagent.clone()) {
            payload["subagent"] = json!(h);
        }
        if self.runs.get(run_id).is_some_and(|r| r.by_model) {
            payload["by_model"] = json!(true);
        }
        // The child run continues the parent's trace, under the step's span.
        let trace = self.step_trace(run_id, step_id);
        match self.accept_event_in(
            kinds::WORKFLOW_RUN,
            self.runs.get(run_id).and_then(|r| r.principal.clone()),
            self.runs.get(run_id).and_then(|r| r.session.clone()),
            payload,
            trace.as_ref(),
        ) {
            Ok(_) => {}
            Err(e) => {
                self.finish_step_pub(run_id, step_id, StepStatus::Failed, None, Some(e), 0);
                return;
            }
        }
        // Process the event now so the child id is known.
        let child_id = if let Some(ev) = self.inbox_queue.pop_back() {
            let before: std::collections::BTreeSet<String> = self.runs.keys().cloned().collect();
            let done = self.on_start_event(&ev);
            if done {
                self.inbox_done(&ev.id);
            }
            self.runs.keys().find(|k| !before.contains(*k)).cloned()
        } else {
            None
        };
        let Some(child_id) = child_id else {
            // Queued (concurrency) — wait for it to appear: fall back to a run-wait
            // on the parent link. Simplest: suspend as a `child_run` wait resolved
            // when a run with our parent link finishes.
            self.suspend_wait(
                run_id,
                step_id,
                wait_record("child_run", json!({"workflow": name, "mode": mode}), None),
            );
            return;
        };
        if let Some(r) = self.runs.get_mut(run_id) {
            r.children.push(child_id.clone());
            r.touch();
        }
        match mode.as_str() {
            "sync" => self.suspend_wait(
                run_id,
                step_id,
                wait_record(
                    "run",
                    json!({"run": child_id, "child": true}),
                    spec.get("timeout")
                        .and_then(crate::engine::model::duration_ms_opt),
                ),
            ),
            _ => self.finish_step_pub(
                run_id,
                step_id,
                StepStatus::Done,
                Some(json!({"run": child_id, "workflow": name, "mode": mode})),
                None,
                0,
            ),
        }
    }

    /// `mcp.resource {server, op: read|list|prompt|complete, …}`.
    fn step_mcp_resource(&mut self, run_id: &str, step_id: &str, spec: &Map<String, Value>) {
        let server = spec
            .get("server")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let op = spec
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or("read")
            .to_string();
        // A templated name the definition check could not see.
        if self.is_company_server(&server) {
            let e = crate::config::settings::companies::direct_use_refused(&server);
            self.finish_step_pub(
                run_id,
                step_id,
                StepStatus::Failed,
                None,
                Some(format!("mcp.resource: {e}")),
                0,
            );
            return;
        }
        let Some(client) = self.mcp.get(&server).cloned() else {
            self.finish_step_pub(
                run_id,
                step_id,
                StepStatus::Failed,
                None,
                Some(format!("mcp.resource: server {server:?} is not connected")),
                0,
            );
            return;
        };
        let uri = spec
            .get("uri")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let name = spec
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let arguments = spec.get("arguments").cloned();
        let reference = spec.get("reference").cloned();
        let argument = spec.get("argument").cloned();
        let tx = self.events_tx.clone();
        let (r, s) = (run_id.to_string(), step_id.to_string());
        self.executing
            .insert(format!("{run_id}/{step_id}"), std::time::Instant::now());
        // A request of the step's, a span of its own under it; a list mints
        // one for each page it asks for. Each is exported as the CLIENT span
        // of its request.
        let trace = self.step_trace(run_id, step_id);
        let call = trace.as_ref().map(TraceContext::child);
        let meta = call.as_ref().map(|t| Value::Object(t.meta()));
        let sent: std::sync::Arc<std::sync::Mutex<Vec<(TraceContext, u128)>>> =
            std::sync::Arc::default();
        let pages: Option<crate::mcp::http::RequestMeta> = trace.map(|t| {
            let sent = std::sync::Arc::clone(&sent);
            std::sync::Arc::new(move || {
                let page = t.child();
                let meta = page.meta();
                if let Ok(mut s) = sent.lock() {
                    s.push((page, crate::obs::otel::now_unix_nanos()));
                }
                meta
            }) as crate::mcp::http::RequestMeta
        });
        std::thread::Builder::new()
            .name(format!("mcp.resource:{server}"))
            .spawn(move || {
                // What the CLIENT span of each request names.
                let (method, target) = match op.as_str() {
                    "read" => ("resources/read", uri.clone()),
                    "prompt" => ("prompts/get", name.clone()),
                    "complete" => ("completion/complete", server.clone()),
                    "list" => ("resources/list", server.clone()),
                    _ => ("resources/templates/list", server.clone()),
                };
                let start = crate::obs::otel::now_unix_nanos();
                let res: Result<Value, String> = match op.as_str() {
                    "read" => client.read_resource(&uri, meta.as_ref()).map(|r| {
                        let t = r.text();
                        json!({"uri": uri, "text": t, "json": serde_json::from_str::<Value>(&t).ok(), "contents": r.contents})
                    }).map_err(|e| e.to_string()),
                    "list" => client.list_resources(pages.as_ref()).map(|l| json!({"resources": l})).map_err(|e| e.to_string()),
                    "prompt" => client.get_prompt(&name, arguments, meta.as_ref()).map(|p| json!({"description": p.description, "messages": p.messages, "text": crate::mcp::prompt_text(&p.messages)})).map_err(|e| e.to_string()),
                    "complete" => client.complete(reference.unwrap_or(Value::Null), argument.unwrap_or(Value::Null), meta.as_ref()).map(|c| serde_json::to_value(c).unwrap_or(Value::Null)).map_err(|e| e.to_string()),
                    "templates" => client.list_resource_templates(pages.as_ref()).map(|l| json!({"templates": l})).map_err(|e| e.to_string()),
                    other => Err(format!("mcp.resource: op must be read|list|prompt|complete|templates (got {other:?})")),
                };
                let (output, is_error, error) = match res {
                    Ok(v) => (v, false, None),
                    Err(e) => (Value::Null, true, Some(e)),
                };
                // The CLIENT span of each request the step sent: one, or
                // one per page of a list, each until the next page was asked.
                let paged = std::mem::take(&mut *sent.lock().unwrap_or_else(|e| e.into_inner()));
                if paged.is_empty() {
                    crate::obs::otel::mcp_span(call.as_ref(), method, &target, &server, !is_error, start);
                } else {
                    let ends: Vec<u128> = paged.iter().skip(1).map(|(_, at)| *at).collect();
                    for (i, (page, at)) in paged.iter().enumerate() {
                        let last = i + 1 == paged.len();
                        crate::obs::otel::span(Some(page), &format!("{method} {target}"), crate::obs::otel::Kind::Client, *at)
                            .attr("mcp.method.name", method)
                            .attr("agentd.mcp.server", server.as_str())
                            .end_at(ends.get(i).copied().unwrap_or_else(crate::obs::otel::now_unix_nanos), !last || !is_error);
                    }
                }
                let _ = tx.send(super::events::Event::StepDone { run: r, step: s, output, is_error, error, tokens: 0 });
            })
            .ok();
    }

    /// Resolve a configured A2A peer into a dialable endpoint plus its client
    /// auth (bearer headers, an mTLS identity).
    ///
    /// Shared by `a2a.delegate` and `a2a.send`, which differ only in what they
    /// do once connected — everything up to the socket is identical, and it is
    /// ~140 lines of credential plumbing that must not diverge between the two.
    /// [`Runtime::a2a_peer_conn`] for callers outside this module — a stream
    /// `forward: {peer:}` resolves a peer exactly as a delegate does.
    /// A configured peer's `timeout`, else `default`.
    #[cfg(feature = "a2a")]
    pub(crate) fn peer_timeout(&self, peer: &str, default: Duration) -> Duration {
        self.settings
            .a2a
            .peers
            .iter()
            .find(|p| p.name == peer)
            .and_then(|p| p.timeout)
            .map_or(default, |d| d.0)
    }

    #[cfg(feature = "a2a")]
    pub(crate) fn a2a_peer_conn_pub(
        &self,
        peer_name: &str,
        timeout: Duration,
        what: &str,
    ) -> Result<(crate::config::A2aEndpoint, crate::mcp::a2a_client::PeerAuth), String> {
        self.a2a_peer_conn(peer_name, timeout, what)
    }

    #[cfg(feature = "a2a")]
    // `timeout` bounds only the interactive credential fetch, which lives behind
    // `oauth`; without that feature there is nothing to bound and the parameter
    // is genuinely unused. Keeping it in the signature keeps both callers
    // identical across feature sets.
    #[cfg_attr(not(feature = "oauth"), allow(unused_variables))]
    fn a2a_peer_conn(
        &self,
        peer_name: &str,
        timeout: Duration,
        what: &str,
    ) -> Result<(crate::config::A2aEndpoint, crate::mcp::a2a_client::PeerAuth), String> {
        // An instance child's parent: through the channel it was handed at
        // spawn, which names it, presenting nothing.
        if super::instances::is_parent_link(peer_name) {
            return Ok((
                crate::config::A2aEndpoint::Parent,
                crate::mcp::a2a_client::PeerAuth::default(),
            ));
        }
        let configured = self
            .settings
            .a2a
            .peers
            .iter()
            .find(|p| p.name == peer_name)
            .cloned();
        // Live instance children are dialable as peers too — by handle, or by
        // template name when that template has a single instance. A configured
        // peer wins the name, so an operator can always override the lookup.
        let peer = match configured {
            Some(p) => p,
            None => match self.instance_peer_endpoint(peer_name) {
                Some(endpoint) => crate::config::settings::A2aPeer {
                    name: peer_name.to_string(),
                    endpoint,
                    headers: std::collections::BTreeMap::new(),
                    rate: None,
                    timeout: None,
                    client_cert: None,
                    client_key: None,
                    auth: None,
                    reports_to: None,
                    title: None,
                },
                None => {
                    return Err(format!(
                        "{what}: no such peer {peer_name:?} (a2a.peers or a live instance child)"
                    ));
                }
            },
        };
        // A rated peer is paced within this process: a dry bucket refuses the
        // send, which a step's `retry:` absorbs.
        if let Some(r) = &peer.rate
            && let Err(retry) =
                crate::mcp::pace::take_rated(&format!("a2a:{}", peer.name), "a2a peer rate", r)
        {
            return Err(format!(
                "{what}: a2a peer '{}' rate exceeded ({r} paces this process); retry in ~{retry}s",
                peer.name
            ));
        }
        let spec = crate::config::A2aPeerSpec {
            name: peer.name.clone(),
            endpoint: peer.endpoint.clone(),
            headers: peer
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            client_cert: peer.client_cert.clone(),
            client_key: peer.client_key.clone(),
        };
        let endpoint = spec
            .endpoint_of()
            .map_err(|e| format!("{what}: peer endpoint: {e}"))?;
        #[allow(unused_mut)]
        let mut headers = crate::mcp::auth::resolve_headers(&spec.headers)
            .map_err(|e| format!("{what}: peer headers: {e}"))?;
        #[allow(unused_mut)]
        let mut per_request: Option<(String, crate::mcp::a2a_client::PerRequest)> = None;
        // A peer `auth:` block resolves at dial time, to a body-INDEPENDENT
        // bearer (static / oauth2 device-login / spiffe jwt) baked into the
        // static headers: the A2A SDK's client signs nothing per request, so
        // `kind: aws` (SigV4 over the body) is refused at validation, and
        // here too should one reach a dial.
        #[cfg(feature = "oauth")]
        if let Some(a) = &peer.auth {
            let aspec = self.settings.auth_spec_at(a, &peer.endpoint, false);
            if aspec.kind == "aws" {
                return Err(format!(
                    "{what}: a2a peer '{}': auth kind `aws` is not supported for A2A peers",
                    peer.name
                ));
            }
            // A peer's credential is cached under `a2a:<name>`, the target
            // `agentd --login a2a:<name>` writes.
            let target = format!("a2a:{}", peer.name);
            // A WIMSE peer gets a WPT made for each request (RFC 0060 §4):
            // the official A2A client offers no hook over the request it
            // sends, so no signature and no signed answer.
            if aspec.kind == "wimse" {
                #[cfg(feature = "wimse")]
                {
                    let spec = aspec
                        .wimse
                        .as_ref()
                        .ok_or_else(|| format!("{what}: peer auth: auth.kind wimse unresolved"))?;
                    let make = crate::wimse::outbound::per_request(spec, &target, &peer.endpoint)
                        .map_err(|e| format!("{what}: peer auth: {e}"))?;
                    per_request = Some((format!("wimse:{target}"), make));
                }
                #[cfg(not(feature = "wimse"))]
                return Err(format!(
                    "{what}: a2a peer '{}': auth kind `wimse` needs a build with --features wimse",
                    peer.name
                ));
            } else if let Some(signer) = crate::auth::device::signer_for(&aspec, &target, timeout)
                .map_err(|e| format!("{what}: peer auth: {e}"))?
            {
                // A credential it cannot produce fails this dial, unsent.
                let signed = signer
                    .sign("POST", &peer.endpoint, "/", &[])
                    .map_err(|e| format!("{what}: peer auth: {e}"))?;
                headers.extend(signed);
            }
        }
        #[allow(unused_mut)]
        let mut auth = crate::mcp::a2a_client::PeerAuth {
            headers,
            per_request,
            ..Default::default()
        };
        #[cfg(feature = "tls")]
        if let (Some(cert), Some(key)) = (&spec.client_cert, &spec.client_key) {
            let id = std::fs::read(cert)
                .and_then(|c| std::fs::read(key).map(|k| (c, k)))
                .map_err(|e| e.to_string())
                .and_then(|(c, k)| {
                    crate::net::tls::ClientIdentity::from_pem(&c, &k).map_err(|e| e.to_string())
                })
                .map_err(|e| format!("{what}: peer mtls: {e}"))?;
            auth.identity = Some(id);
        }
        Ok((endpoint, auth))
    }

    /// Before an `a2a.send` or `a2a.delegate` step that may pay sends
    /// anything (RFC 0049 §7.2): what it paid, or may have, is read first,
    /// and a step refused ends here. Whether it was.
    #[cfg(feature = "a2a")]
    fn a2a_payment_refused(
        &mut self,
        paying: bool,
        run_id: &str,
        step_id: &str,
        kind: &str,
    ) -> bool {
        if !paying {
            return false;
        }
        #[cfg(feature = "x402")]
        {
            let _ = kind;
            match self.payment_precheck(run_id, step_id) {
                Ok(()) => false,
                Err(why) => {
                    self.payment_refused_before(run_id, step_id, why);
                    true
                }
            }
        }
        #[cfg(not(feature = "x402"))]
        {
            let e = format!("{kind}: payment needs the `x402` feature");
            self.finish_step_pub(run_id, step_id, StepStatus::Failed, None, Some(e), 0);
            true
        }
    }

    /// `a2a.send {to, parts, context?, timeout?}` — notify a peer, do not wait.
    ///
    /// The step completes when the peer ACCEPTS the message, not when it has
    /// done anything about it. That is the difference from `a2a.delegate`, and
    /// it is what makes the asynchronous shape expressible: send, keep working,
    /// and pick the reply up later with `a2a.wait` on the same conversation.
    #[cfg(feature = "a2a")]
    fn step_a2a_send(&mut self, run_id: &str, step_id: &str, spec: &Map<String, Value>) {
        let peer_name = spec
            .get("to")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if let Some(op) = spec
            .get("command")
            .and_then(Value::as_str)
            .filter(|op| crate::runtime::surface::is_operator_op(op))
        {
            let op = op.to_string();
            self.step_a2a_operator(run_id, step_id, spec, &peer_name, &op);
            return;
        }
        // `command` + `args` build the typed DataPart the peer's `a2a` start
        // nodes match on; `parts` text (if any) rides along for the humans
        // reading the transcript. Without `command`, `parts` goes as before.
        let parts = match spec.get("command").and_then(Value::as_str) {
            Some(cmd) => {
                let mut env = serde_json::Map::new();
                env.insert("op".into(), json!(cmd));
                if let Some(args) = spec.get("args") {
                    match args.as_object() {
                        Some(o) => {
                            for (k, v) in o {
                                env.insert(k.clone(), v.clone());
                            }
                        }
                        None => {
                            self.finish_step_pub(
                                run_id,
                                step_id,
                                StepStatus::Failed,
                                None,
                                Some("a2a.send: args must be a mapping".into()),
                                0,
                            );
                            return;
                        }
                    }
                }
                let mut arr = vec![json!({"data": {"agentd": Value::Object(env)}})];
                if let Some(t) = spec.get("parts").and_then(Value::as_str) {
                    arr.push(json!({"text": t}));
                }
                Value::Array(arr)
            }
            None => spec.get("parts").cloned().unwrap_or(Value::Null),
        };
        // `reply: {task, id, data}` answers a peer's input request (RFC
        // 0059 §3.2): the data as the Structured Input `structured_input`
        // part tagged with the request's id, on the task that asked; any
        // `parts` text rides along for the person reading the transcript.
        let (parts, task, reply_context) = match spec.get("reply") {
            None => (parts, None, None),
            Some(Value::Object(r)) => {
                let (Some(task), Some(data)) =
                    (r.get("task").and_then(Value::as_str), r.get("data"))
                else {
                    self.finish_step_pub(
                        run_id,
                        step_id,
                        StepStatus::Failed,
                        None,
                        Some("a2a.send: reply needs task and data: reply: {task, id, data}".into()),
                        0,
                    );
                    return;
                };
                let mut arr = Vec::new();
                if let Some(t) = spec.get("parts").and_then(Value::as_str) {
                    arr.push(json!({"text": t}));
                }
                arr.push(crate::a2a::structured_input::reply_part(
                    r.get("id").and_then(Value::as_str),
                    data,
                ));
                (
                    Value::Array(arr),
                    Some(task.to_string()),
                    r.get("context").and_then(Value::as_str).map(str::to_string),
                )
            }
            Some(_) => {
                self.finish_step_pub(
                    run_id,
                    step_id,
                    StepStatus::Failed,
                    None,
                    Some("a2a.send: reply is a mapping {task, id, data}".into()),
                    0,
                );
                return;
            }
        };
        let context = spec
            .get("context")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or(reply_context);
        let timeout = spec
            .get("timeout")
            .and_then(crate::engine::model::duration_ms_opt)
            .map(Duration::from_millis)
            .unwrap_or_else(|| self.peer_timeout(&peer_name, Duration::from_secs(30)));
        let paying = spec.contains_key("payment");
        if self.a2a_payment_refused(paying, run_id, step_id, "a2a.send") {
            return;
        }
        let (endpoint, mut auth) = match self.a2a_peer_conn(&peer_name, timeout, "a2a.send") {
            Ok(v) => v,
            Err(e) => {
                self.finish_step_pub(run_id, step_id, StepStatus::Failed, None, Some(e), 0);
                return;
            }
        };
        let message_id = idempotency_message_id(spec, run_id, step_id);
        let tx = self.events_tx.clone();
        let (r, st) = (run_id.to_string(), step_id.to_string());
        self.executing
            .insert(format!("{run_id}/{step_id}"), std::time::Instant::now());
        // The hop is a span of the step's, named on every request it makes,
        // on its line and as the CLIENT span it exports: the peer's work is a
        // child of it.
        let hop = self.step_trace(run_id, step_id).map(|t| t.child());
        auth.trace = hop.clone();
        self.log.in_trace(hop.as_ref()).info(
            "a2a.send",
            json!({"run": run_id, "step": step_id, "to": peer_name}),
        );
        std::thread::Builder::new()
            .name(format!("a2a.send:{peer_name}"))
            .spawn(move || {
                let start = crate::obs::otel::now_unix_nanos();
                let deadline = std::time::Instant::now() + timeout;
                // A step that may pay offers a2a-x402, and a task that asks
                // to be paid goes to the loop (RFC 0049 §7.2).
                #[cfg(feature = "x402")]
                let answered = if paying {
                    use crate::mcp::a2a_client::Paying;
                    match crate::mcp::a2a_client::send_paying(
                        &endpoint,
                        auth,
                        &parts,
                        context.as_deref(),
                        task.as_deref(),
                        message_id.as_deref(),
                        deadline,
                    ) {
                        Paying::Answered(a) => a,
                        Paying::Asked(paid, task) => {
                            let call = super::payments::a2a::PeerTask {
                                peer: peer_name,
                                paid,
                                delegate: false,
                                timeout,
                                hop,
                            };
                            let _ = tx.send(super::events::Event::PaymentRequired(Box::new(
                                super::payments::a2a::asked(r, st, task, call),
                            )));
                            return;
                        }
                    }
                } else {
                    crate::mcp::a2a_client::send(
                        &endpoint,
                        auth,
                        &parts,
                        context.as_deref(),
                        task.as_deref(),
                        message_id.as_deref(),
                        deadline,
                    )
                };
                #[cfg(not(feature = "x402"))]
                let answered = crate::mcp::a2a_client::send(
                    &endpoint,
                    auth,
                    &parts,
                    context.as_deref(),
                    task.as_deref(),
                    message_id.as_deref(),
                    deadline,
                );
                // A task the peer answered with that asks for an answer in
                // a shape — the first ask, or a re-ask of a refused reply —
                // carries its request on the output, as a delegation's does.
                let answered = answered.map(|mut v| {
                    if let Some(r) = crate::a2a::structured_input::request_of(&v)
                        && let Some(o) = v.as_object_mut()
                    {
                        o.insert("input_request".into(), r);
                    }
                    v
                });
                let (output, is_error, error) = match answered {
                    // A peer that will not act on the message until it is
                    // paid, and a step that may not pay (RFC 0049 D2).
                    Ok(v) if crate::a2a::x402::asks(&v) => {
                        let e = crate::a2a::x402::unpaid_error(&crate::a2a::peer::task_id_of(&v));
                        (v, true, Some(e))
                    }
                    Ok(v) if paying => (json!({"result": v, "payment": null}), false, None),
                    Ok(v) => (v, false, None),
                    Err(e) => (Value::Null, true, Some(e)),
                };
                crate::obs::otel::span(
                    hop.as_ref(),
                    &format!("a2a.send {peer_name}"),
                    crate::obs::otel::Kind::Client,
                    start,
                )
                .attr("rpc.system", "jsonrpc")
                .attr("rpc.method", "SendMessage")
                .attr("agentd.a2a.peer", peer_name.as_str())
                .end(!is_error);
                let _ = tx.send(super::events::Event::StepDone {
                    run: r,
                    step: st,
                    output,
                    is_error,
                    error,
                    tokens: 0,
                });
            })
            .ok();
    }

    /// `a2a.send {to, command, args?}` where `command` is an operator op: the
    /// JSON-RPC method `agentd.operator/<command>` on the peer, under the
    /// operator extension, with `args` as its params. The step's output is
    /// the method's result — a read's document, or the Task the work
    /// started — so a workflow reads a peer's or a child's `status`, a run,
    /// a log, as the TS client and the CLIs do. The peer authorizes the call
    /// as it would any other: the credential is the one `a2a.peers` names.
    #[cfg(feature = "a2a")]
    fn step_a2a_operator(
        &mut self,
        run_id: &str,
        step_id: &str,
        spec: &Map<String, Value>,
        peer_name: &str,
        op: &str,
    ) {
        // Checked at load for a literal `command`; a rendered one lands here.
        if let Some(field) = crate::engine::model::OPERATOR_SEND_REFUSES
            .iter()
            .find(|f| spec.contains_key(**f))
        {
            self.finish_step_pub(
                run_id,
                step_id,
                StepStatus::Failed,
                None,
                Some(format!(
                    "a2a.send: {op:?} is an operator method, called with `args` alone — `{field}` belongs to a message"
                )),
                0,
            );
            return;
        }
        let params = match spec.get("args") {
            None => json!({}),
            Some(Value::Object(o)) => Value::Object(o.clone()),
            Some(_) => {
                self.finish_step_pub(
                    run_id,
                    step_id,
                    StepStatus::Failed,
                    None,
                    Some("a2a.send: args must be a mapping".into()),
                    0,
                );
                return;
            }
        };
        let timeout = spec
            .get("timeout")
            .and_then(crate::engine::model::duration_ms_opt)
            .map(Duration::from_millis)
            .unwrap_or_else(|| self.peer_timeout(peer_name, Duration::from_secs(30)));
        let (endpoint, mut auth) = match self.a2a_peer_conn(peer_name, timeout, "a2a.send") {
            Ok(v) => v,
            Err(e) => {
                self.finish_step_pub(run_id, step_id, StepStatus::Failed, None, Some(e), 0);
                return;
            }
        };
        let tx = self.events_tx.clone();
        let (r, st) = (run_id.to_string(), step_id.to_string());
        self.executing
            .insert(format!("{run_id}/{step_id}"), std::time::Instant::now());
        let hop = self.step_trace(run_id, step_id).map(|t| t.child());
        auth.trace = hop.clone();
        let method = crate::runtime::surface::operator_method(op);
        self.log.in_trace(hop.as_ref()).info(
            "a2a.send",
            json!({"run": run_id, "step": step_id, "to": peer_name, "method": method}),
        );
        let peer_name = peer_name.to_string();
        std::thread::Builder::new()
            .name(format!("a2a.send:{peer_name}"))
            .spawn(move || {
                let start = crate::obs::otel::now_unix_nanos();
                let deadline = std::time::Instant::now() + timeout;
                let answered = crate::mcp::a2a_client::call_extension(
                    &endpoint,
                    auth,
                    crate::runtime::surface::OPERATOR_EXTENSION,
                    &method,
                    params,
                    deadline,
                );
                let (output, is_error, error) = match answered {
                    Ok(v) => (v, false, None),
                    Err(e) => (Value::Null, true, Some(e)),
                };
                crate::obs::otel::span(
                    hop.as_ref(),
                    &format!("a2a.send {peer_name}"),
                    crate::obs::otel::Kind::Client,
                    start,
                )
                .attr("rpc.system", "jsonrpc")
                .attr("rpc.method", method.as_str())
                .attr("agentd.a2a.peer", peer_name.as_str())
                .end(!is_error);
                let _ = tx.send(super::events::Event::StepDone {
                    run: r,
                    step: st,
                    output,
                    is_error,
                    error,
                    tokens: 0,
                });
            })
            .ok();
    }

    /// An `a2a.delegate` step's peer task entered or left `AUTH_REQUIRED`
    /// (A2A §7.6, RFC 0044 §5.9): the step waits on a person, who signs in
    /// with the peer directly — agentd passes no credential on. The wait is
    /// the step's, in its wait record, naming the peer's task, so a restart
    /// follows that task rather than sending the objective again; the run's
    /// task — one made for the person `auth_to` names, or the run's own
    /// principal, when the run has none — moves to `AUTH_REQUIRED`, showing
    /// the peer's words quoted as untrusted text, which agentd never opens.
    /// It goes on once the peer does.
    #[cfg(feature = "a2a")]
    pub(crate) fn peer_auth(
        &mut self,
        run: &str,
        step: &str,
        peer: &str,
        wait: crate::mcp::a2a_client::PeerWait,
    ) {
        use crate::a2a::tasks::{Link, State};
        use crate::mcp::a2a_client::PeerWait;
        let live = self
            .runs
            .get(run)
            .and_then(|r| r.steps.get(step))
            .is_some_and(|st| st.status == StepStatus::Running);
        if !live {
            return;
        }
        match wait {
            PeerWait::AuthRequired { task, text } => {
                let to = self
                    .definition_for_run(run)
                    .and_then(|w| w.steps.get(step).cloned())
                    .and_then(|s| {
                        s.spec
                            .get("auth_to")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    });
                if let Some(st) = self.runs.get_mut(run).and_then(|r| r.steps.get_mut(step)) {
                    st.wait = Some(json!({"kind": "peer_auth", "peer": peer, "task": task,
                                          "to": to, "since": now_ms()}));
                }
                if let Some(r) = self.runs.get_mut(run) {
                    r.touch();
                }
                // The run's task, or one made for the person the request is
                // for: `auth_to`, else the run's principal.
                let existing = self
                    .runs
                    .get(run)
                    .and_then(|r| r.task.clone())
                    .filter(|t| self.tasks.get(t).is_some_and(|t| !t.state.is_terminal()));
                let tid = match existing {
                    Some(t) => Some(t),
                    None if self.a2a_sink.is_some() => {
                        let owner = to
                            .clone()
                            .or_else(|| self.runs.get(run).and_then(|r| r.principal.clone()))
                            .unwrap_or_else(|| "operator".to_string());
                        let principal = crate::a2a::Principal {
                            id: owner,
                            role: crate::config::settings::Role::User,
                            ..crate::a2a::Principal::anonymous()
                        };
                        let reserved = self.reserved_task_id.take();
                        let tid = self.task_create(
                            &format!("run-{run}"),
                            &principal,
                            Link::Run {
                                id: run.to_string(),
                            },
                            None,
                        );
                        self.reserved_task_id = reserved;
                        if let Some(r) = self.runs.get_mut(run) {
                            r.task = Some(tid.clone());
                            r.touch();
                        }
                        Some(tid)
                    }
                    None => None,
                };
                if let Some(tid) = &tid {
                    if let Some(t) = self.tasks.get_mut(tid) {
                        t.transition(State::AuthRequired, Some(peer_auth_text(peer, &text)));
                    }
                    self.task_persist(tid);
                    self.task_sync(tid);
                }
                self.run_log(run).info(
                    "a2a.peer.auth_required",
                    json!({"run": run, "step": step, "peer": peer, "peer_task": task,
                           "task": tid, "to": to}),
                );
            }
            PeerWait::Resumed { task } => {
                if let Some(st) = self.runs.get_mut(run).and_then(|r| r.steps.get_mut(step))
                    && st.wait.as_ref().is_some_and(|w| w["kind"] == "peer_auth")
                {
                    st.wait = None;
                }
                let tid = self.runs.get_mut(run).and_then(|r| {
                    r.touch();
                    r.task.clone()
                });
                if let Some(tid) = tid {
                    if let Some(t) = self.tasks.get_mut(&tid)
                        && t.state == State::AuthRequired
                    {
                        t.transition(State::Working, None);
                    }
                    self.task_persist(&tid);
                    self.task_sync(&tid);
                }
                self.run_log(run).info(
                    "a2a.peer.auth_required",
                    json!({"run": run, "step": step, "peer": peer, "peer_task": task,
                           "decision": "resumed"}),
                );
            }
        }
    }

    /// `a2a.delegate {peer, objective, output_contract?, timeout?}`: hand a unit
    /// of work to a peer agent over A2A and suspend until it answers.
    #[cfg(feature = "a2a")]
    fn step_a2a_delegate(&mut self, run_id: &str, step_id: &str, spec: &Map<String, Value>) {
        let peer_name = spec
            .get("peer")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let objective = spec
            .get("objective")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        // The typed form: `command` + `args` become the DataPart the peer's
        // `a2a` start matches; `objective` text (optional here) rides along.
        let command_env = match spec.get("command").and_then(Value::as_str) {
            Some(cmd) => {
                let mut env = serde_json::Map::new();
                env.insert("op".into(), json!(cmd));
                if let Some(args) = spec.get("args") {
                    match args.as_object() {
                        Some(o) => {
                            for (k, v) in o {
                                env.insert(k.clone(), v.clone());
                            }
                        }
                        None => {
                            self.finish_step_pub(
                                run_id,
                                step_id,
                                StepStatus::Failed,
                                None,
                                Some("a2a.delegate: args must be a mapping".into()),
                                0,
                            );
                            return;
                        }
                    }
                }
                Some(Value::Object(env))
            }
            None => None,
        };
        let contract = spec
            .get("output_contract")
            .and_then(Value::as_str)
            .map(str::to_string);
        let timeout = spec
            .get("timeout")
            .and_then(crate::engine::model::duration_ms_opt)
            .map(Duration::from_millis)
            .unwrap_or_else(|| self.peer_timeout(&peer_name, Duration::from_secs(120)));
        let paying = spec.contains_key("payment");
        if self.a2a_payment_refused(paying, run_id, step_id, "a2a.delegate") {
            return;
        }
        let (endpoint, mut auth) = match self.a2a_peer_conn(&peer_name, timeout, "a2a.delegate") {
            Ok(v) => v,
            Err(e) => {
                self.finish_step_pub(run_id, step_id, StepStatus::Failed, None, Some(e), 0);
                return;
            }
        };
        let message_id = idempotency_message_id(spec, run_id, step_id);
        // How long the peer's task may wait on a person's sign-in
        // (`AUTH_REQUIRED`) beyond the step's own timeout; and a task a
        // restart found waiting, which is followed rather than sent again.
        let auth_timeout = spec
            .get("auth_timeout")
            .and_then(crate::engine::model::duration_ms_opt)
            .map_or(PEER_AUTH_TIMEOUT, Duration::from_millis);
        let resume = self
            .runs
            .get(run_id)
            .and_then(|r| r.steps.get(step_id))
            .and_then(|st| st.wait.as_ref())
            .filter(|w| w["kind"] == "peer_auth" && w["peer"] == json!(peer_name))
            .and_then(|w| w["task"].as_str().map(str::to_string));
        let tx = self.events_tx.clone();
        let (r, s) = (run_id.to_string(), step_id.to_string());
        self.executing
            .insert(format!("{run_id}/{step_id}"), std::time::Instant::now());
        // One span for the whole delegation — card, send, polls — under the
        // step's, logged here and exported as its CLIENT span: the peer's
        // task is a child of it.
        let hop = self.step_trace(run_id, step_id).map(|t| t.child());
        auth.trace = hop.clone();
        self.log.in_trace(hop.as_ref()).info(
            "a2a.delegate",
            json!({"run": run_id, "step": step_id, "peer": peer_name, "resume": resume}),
        );
        std::thread::Builder::new()
            .name(format!("a2a.delegate:{peer_name}"))
            .spawn(move || {
                let start = crate::obs::otel::now_unix_nanos();
                let deadline = std::time::Instant::now() + timeout;
                let told = tx.clone();
                let (wr, ws, wp) = (r.clone(), s.clone(), peer_name.clone());
                let watch = move |wait: crate::mcp::a2a_client::PeerWait| {
                    let _ = told.send(super::events::Event::PeerAuth {
                        run: wr.clone(),
                        step: ws.clone(),
                        peer: wp.clone(),
                        wait,
                    });
                };
                let follow = crate::mcp::a2a_client::Follow {
                    watch: Some(&watch),
                    auth_timeout,
                    resume,
                };
                // A step that may pay offers a2a-x402, and a task that asks
                // to be paid goes to the loop (RFC 0049 §7.2).
                #[cfg(feature = "x402")]
                let outcome = if paying {
                    use crate::mcp::a2a_client::Paying;
                    match crate::mcp::a2a_client::delegate_paying(
                        &endpoint,
                        auth,
                        &objective,
                        command_env.as_ref(),
                        contract.as_deref(),
                        message_id.as_deref(),
                        deadline,
                        follow,
                    ) {
                        Paying::Answered(o) => o,
                        Paying::Asked(paid, task) => {
                            let call = super::payments::a2a::PeerTask {
                                peer: peer_name,
                                paid,
                                delegate: true,
                                timeout,
                                hop,
                            };
                            let _ = tx.send(super::events::Event::PaymentRequired(Box::new(
                                super::payments::a2a::asked(r, s, task, call),
                            )));
                            return;
                        }
                    }
                } else {
                    crate::mcp::a2a_client::delegate(
                        &endpoint,
                        auth,
                        &objective,
                        command_env.as_ref(),
                        contract.as_deref(),
                        message_id.as_deref(),
                        deadline,
                        follow,
                    )
                };
                #[cfg(not(feature = "x402"))]
                let outcome = crate::mcp::a2a_client::delegate(
                    &endpoint,
                    auth,
                    &objective,
                    command_env.as_ref(),
                    contract.as_deref(),
                    message_id.as_deref(),
                    deadline,
                    follow,
                );
                let (output, is_error, error) = match outcome {
                    crate::mcp::a2a_client::DelegateOutcome::Distillate(text) => {
                        let v = serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text));
                        if paying {
                            (json!({"result": v, "payment": null}), false, None)
                        } else {
                            (v, false, None)
                        }
                    }
                    crate::mcp::a2a_client::DelegateOutcome::Error(e) => {
                        (Value::Null, true, Some(e))
                    }
                    // The peer asks for an answer in a shape (RFC 0059
                    // §3.2): the step completes with the request, which a
                    // later `a2a.send {reply}` answers — or a `human` step
                    // relays to this instance's own person.
                    crate::mcp::a2a_client::DelegateOutcome::InputRequest(r) => {
                        let v = json!({"input_request": r});
                        if paying {
                            (json!({"result": v, "payment": null}), false, None)
                        } else {
                            (v, false, None)
                        }
                    }
                };
                crate::obs::otel::span(
                    hop.as_ref(),
                    &format!("a2a.delegate {peer_name}"),
                    crate::obs::otel::Kind::Client,
                    start,
                )
                .attr("rpc.system", "jsonrpc")
                .attr("agentd.a2a.peer", peer_name.as_str())
                .end(!is_error);
                let _ = tx.send(super::events::Event::StepDone {
                    run: r,
                    step: s,
                    output,
                    is_error,
                    error,
                    tokens: 0,
                });
            })
            .ok();
    }

    /// The `think` presets: sugar over `think` with a fixed prompt frame + schema.
    fn step_preset(
        &mut self,
        run_id: &str,
        step_id: &str,
        step: &Step,
        spec: &Map<String, Value>,
        data: &Data,
    ) {
        let input = spec.get("input").cloned().unwrap_or(Value::Null);
        let input_text = match &input {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let extra = spec
            .get("prompt")
            .and_then(Value::as_str)
            .map(|p| format!("\n\nAdditional guidance: {p}"))
            .unwrap_or_default();
        let (prompt, schema) = match step.kind.as_str() {
            "classify" => {
                // A list of class names, or a map of name → what it covers.
                let (classes, described): (Vec<String>, Vec<String>) = match spec.get("classes") {
                    Some(Value::Array(a)) => a
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|c| (c.to_string(), c.to_string()))
                        .unzip(),
                    Some(Value::Object(o)) => o
                        .iter()
                        .map(|(c, d)| match d.as_str() {
                            Some(d) if !d.is_empty() => (c.clone(), format!("{c} ({d})")),
                            _ => (c.clone(), c.clone()),
                        })
                        .unzip(),
                    _ => (Vec::new(), Vec::new()),
                };
                (
                    format!(
                        "Classify the input into exactly one of these classes: {}.{extra}\n\nInput:\n{input_text}\n\nReply with ONLY a JSON object {{\"class\": <one of the classes>, \"confidence\": <0..1>, \"reason\": <short>}}.",
                        described.join(", ")
                    ),
                    json!({"type": "object", "properties": {"class": {"enum": classes}, "confidence": {"type": "number"}, "reason": {"type": "string"}}, "required": ["class"]}),
                )
            }
            "extract" => {
                let schema = spec
                    .get("output_schema")
                    .cloned()
                    .unwrap_or(json!({"type": "object"}));
                (
                    format!(
                        "Extract the structured data described by this JSON Schema from the input.{extra}\n\nSchema:\n{schema}\n\nInput:\n{input_text}\n\nReply with ONLY one JSON object matching the schema."
                    ),
                    schema,
                )
            }
            "summarize" => {
                let length = spec
                    .get("length")
                    .and_then(Value::as_str)
                    .unwrap_or("a short paragraph");
                (
                    format!(
                        "Summarize the input in {length}. Keep facts, names, numbers and identifiers verbatim.{extra}\n\nInput:\n{input_text}\n\nReply with ONLY a JSON object {{\"summary\": <text>}}."
                    ),
                    json!({"type": "object", "properties": {"summary": {"type": "string"}}, "required": ["summary"]}),
                )
            }
            "judge" => {
                let rubric = spec.get("rubric").cloned().unwrap_or(Value::Null);
                // `levels:` places the input on the author's scale too.
                let levels: Vec<String> = spec
                    .get("levels")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let mut schema = json!({"type": "object", "properties": {"verdict": {"enum": ["pass", "fail"]}, "score": {"type": "number"}, "confidence": {"type": "number"}, "reasons": {"type": "array", "items": {"type": "string"}}}, "required": ["verdict"]});
                let level_ask = if levels.is_empty() {
                    String::new()
                } else {
                    schema["properties"]["level"] = json!({"enum": levels});
                    schema["required"] = json!(["verdict", "level"]);
                    format!(", \"level\": <one of {levels:?}, lowest first>")
                };
                (
                    format!(
                        "Judge the input against the rubric.{extra}\n\nRubric:\n{rubric}\n\nInput:\n{input_text}\n\nReply with ONLY a JSON object {{\"verdict\": \"pass\"|\"fail\", \"score\": <0..10>, \"confidence\": <0..1>{level_ask}, \"reasons\": [<short strings>]}}."
                    ),
                    schema,
                )
            }
            _ => {
                let choices: Vec<String> = match spec.get("choices") {
                    Some(Value::Array(a)) => a
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect(),
                    Some(Value::Object(o)) => o.keys().cloned().collect(),
                    _ => Vec::new(),
                };
                (
                    format!(
                        "Route the input to exactly one of these choices: {}.{extra}\n\nInput:\n{input_text}\n\nReply with ONLY a JSON object {{\"choice\": <one of the choices>, \"confidence\": <0..1>, \"reason\": <short>}}.",
                        choices.join(", ")
                    ),
                    json!({"type": "object", "properties": {"choice": {"enum": choices}, "confidence": {"type": "number"}, "reason": {"type": "string"}}, "required": ["choice"]}),
                )
            }
        };
        // Delegate to the think machinery with a synthesized spec. Only the
        // fields that survive the rewrite are carried: the preset OWNS the
        // prompt and the schema (that is what makes it a preset), while
        // `skills` and `model` are the author's, so they travel. Forgetting
        // `model` here is what made the tier catalogue useless on exactly the
        // cheap shaping kinds it was introduced for — the field was refused by
        // the parser, so the omission read as a deliberate limit rather than a
        // dropped line.
        let mut think = step.clone();
        think.kind = "think".into();
        let mut think_spec = Map::new();
        think_spec.insert("prompt".into(), Value::String(prompt));
        think_spec.insert("output_schema".into(), schema);
        for carried in ["skills", "model"] {
            if let Some(v) = spec.get(carried) {
                think_spec.insert(carried.into(), v.clone());
            }
        }
        // The node's own kind picks its model when it names none: a decision
        // runs on `roles.decide`, shaping text on the turn's model.
        let role = super::steps::node_role(&step.kind);
        // `confidence` on a chat model is held to the answer's own (a
        // self-report); there is no model to escalate to.
        let work = super::steps::StepWork {
            decision: None,
            sure: super::decide::node_sureness(
                spec,
                false,
                crate::subagent::protocol::OnUnsure::Fail,
                self.settings
                    .intelligence
                    .role_confidence(crate::config::settings::ModelRole::Decide),
            ),
        };
        self.step_turn_pub(run_id, step_id, &think, &think_spec, data, role, work);
    }

    /// Step `cache {key, ttl}`: a memoized output by key (memory
    /// `_cache/<hash>`), with what the run that produced it carried — which
    /// the run it is handed to takes on, as it would the step's own result
    /// (RFC 0044 §5.13).
    pub(crate) fn cache_lookup(
        &mut self,
        step: &Step,
        spec: &Map<String, Value>,
        data: &Data,
    ) -> Option<(String, Option<(Value, Carries)>)> {
        let cache = step.cache.as_ref()?;
        let key_expr = cache.get("key").and_then(Value::as_str).unwrap_or("");
        let key_material = if key_expr.is_empty() {
            Value::Object(spec.clone()).to_string()
        } else {
            match crate::engine::template::render_str(key_expr, data) {
                Ok(v) => v.to_string(),
                Err(_) => return None,
            }
        };
        let hash = crate::sha::sha256_hex(
            format!("{}:{}:{}", step.kind, step.id, key_material).as_bytes(),
        );
        let ttl_ms = cache
            .get("ttl")
            .and_then(crate::engine::model::duration_ms_opt);
        let cache_key = format!("_cache/{hash}");
        let hit = self
            .durable
            .get(Kind::Memory, &cache_key)
            .ok()
            .flatten()
            .and_then(|env| {
                let ts = env.state.get("ts").and_then(Value::as_u64).unwrap_or(0);
                let fresh = ttl_ms.is_none_or(|t| now_ms() < ts + t);
                let carries = env
                    .state
                    .get("carries")
                    .and_then(|c| serde_json::from_value::<Carries>(c.clone()).ok())
                    .unwrap_or_default();
                fresh
                    .then(|| env.state.get("value").cloned())
                    .flatten()
                    .map(|v| (v, carries))
            });
        Some((cache_key, hit))
    }

    /// Memoize `output` of a step of run `run_id` under `cache_key`, with
    /// what the run carries. A run holding a person's delegated data stores
    /// nothing: the cache is every run's, keyed by no principal, and a hit
    /// would hand their data to another run past the admission and the
    /// revocation every delegated read is held to (RFC 0044 §5.13).
    pub(crate) fn cache_store(
        &mut self,
        run_id: &str,
        step_id: &str,
        cache_key: &str,
        output: &Value,
    ) {
        let carries = self.run_carries(run_id);
        if carries.holds_delegated_data() {
            self.run_log(run_id).info(
                "step.cache.not_kept",
                json!({"run": run_id, "step": step_id,
                       "why": "the run holds delegated data"}),
            );
            return;
        }
        let mut entry = json!({"value": output, "ts": now_ms()});
        if !carries.is_empty() {
            entry["carries"] = json!(carries);
        }
        let _ = self.durable.put(Kind::Memory, cache_key, entry, None);
    }
}

#[cfg(test)]
mod signal_sender_tests {
    use super::SignalSender;

    /// `lifecycle.until_signal` retires the whole instance, so only the
    /// runtime and the operator may send it. A `workflow.signal` grant is a
    /// grant to steer one's own runs: from a user it wakes that user's runs
    /// and nothing else, and it never drains the daemon everyone shares.
    #[test]
    fn a_non_operator_signal_cannot_retire_the_instance() {
        let user = SignalSender::Principal {
            id: "user:bob".into(),
            operator: false,
            session: None,
        };
        let operator = SignalSender::Principal {
            id: "operator".into(),
            operator: true,
            session: None,
        };
        assert!(!user.may_retire(), "a user's signal does not retire");
        assert!(operator.may_retire() && SignalSender::Runtime.may_retire());

        assert!(user.may_wake(Some("user:bob")), "its own run");
        assert!(!user.may_wake(Some("user:alice")), "not another's");
        assert!(!user.may_wake(None), "not the runtime's");
        for any in [&operator, &SignalSender::Runtime] {
            assert!(any.may_wake(Some("user:alice")) && any.may_wake(None));
        }
    }
}

#[cfg(test)]
mod message_wait_tests {
    use super::{message_wait_matches, wait_record};
    use crate::a2a::Principal;
    use crate::config::settings::Role;
    use serde_json::json;

    fn who(id: &str, role: Role) -> Principal {
        Principal {
            id: id.into(),
            role,
            ..Principal::anonymous()
        }
    }

    /// A message wakes a wait only when both the conversation and the sender
    /// are the ones it waits for. Naming a run's conversation is not enough
    /// for another caller to answer it; `*` widens the conversation, never
    /// the sender; and a record that names no conversation hears nothing.
    #[test]
    fn a_message_wait_hears_its_conversation_and_its_sender() {
        let alice = who("user:alice", Role::User);
        let mallory = who("user:mallory", Role::User);
        let op = who("operator", Role::Operator);
        let peer = who("agent:peer", Role::Agent);
        let on = |conv: &str| wait_record("message", json!({"conversation": conv}), None);

        // No `from`: the run's owner, an operator, the runtime.
        let w = on("chat");
        let owner = Some("user:alice");
        assert!(message_wait_matches(
            &w,
            "ctx-1",
            "chat",
            Some(&alice),
            owner
        ));
        assert!(message_wait_matches(&w, "chat", "chat", Some(&op), owner));
        assert!(message_wait_matches(&w, "chat", "chat", None, owner));
        assert!(
            !message_wait_matches(&w, "ctx-2", "chat", Some(&mallory), owner),
            "another caller naming the conversation does not answer it"
        );
        assert!(
            !message_wait_matches(&w, "ctx-2", "chat", Some(&mallory), None),
            "nor a run nobody owns"
        );
        // The conversation, by key or by name — and only that one.
        assert!(message_wait_matches(
            &on("ctx-1"),
            "ctx-1",
            "chat",
            Some(&alice),
            owner
        ));
        assert!(!message_wait_matches(
            &w,
            "ctx-1",
            "other",
            Some(&alice),
            owner
        ));
        // `*`: any conversation, the same senders.
        assert!(message_wait_matches(
            &on("*"),
            "ctx-9",
            "x",
            Some(&alice),
            owner
        ));
        assert!(!message_wait_matches(
            &on("*"),
            "ctx-9",
            "x",
            Some(&mallory),
            owner
        ));
        // A record naming no conversation hears nothing at all.
        for empty in [json!({"kind": "message"}), on("")] {
            assert!(!message_wait_matches(
                &empty,
                "chat",
                "chat",
                Some(&op),
                owner
            ));
            assert!(!message_wait_matches(&empty, "chat", "chat", None, owner));
        }

        // `from`: exactly who it names. The runtime is nobody it could name,
        // and an operator is not waved through a wait that named a peer.
        let from = |f| {
            wait_record(
                "message",
                json!({"conversation": "conv-p", "from": f}),
                None,
            )
        };
        let w = from(json!("agent:peer"));
        assert!(message_wait_matches(
            &w,
            "ctx-3",
            "conv-p",
            Some(&peer),
            None
        ));
        assert!(!message_wait_matches(
            &w,
            "ctx-4",
            "conv-p",
            Some(&mallory),
            None
        ));
        assert!(!message_wait_matches(
            &w,
            "conv-p",
            "conv-p",
            Some(&op),
            None
        ));
        assert!(!message_wait_matches(&w, "conv-p", "conv-p", None, None));
        let by_role = from(json!({"role": "agent"}));
        assert!(message_wait_matches(
            &by_role,
            "k",
            "conv-p",
            Some(&peer),
            None
        ));
        assert!(!message_wait_matches(
            &by_role,
            "k",
            "conv-p",
            Some(&alice),
            None
        ));
        // A `from` that does not read back as an addressee hears nobody.
        assert!(!message_wait_matches(
            &from(json!(7)),
            "k",
            "conv-p",
            Some(&peer),
            None
        ));
    }
}

impl Runtime {
    /// A `human` gate as a step: `args` is the `ask_human` call it makes
    /// (`spec` the step's rendered fields, whose `schema` shapes an answer
    /// given at once and whose `schema`/`to` travel in the durable wait).
    fn human_step(
        &mut self,
        run_id: &str,
        step_id: &str,
        step: &Step,
        spec: &Map<String, Value>,
        caller: &ToolCaller,
        args: Value,
    ) {
        match self.execute_tool(caller, "ask_human", args) {
            ToolOutcome::Ready(v, is_error) => {
                // An answer the approval policy gave at once (the
                // recommended or default value) is the step's output
                // as a person's is: in the schema's shape, else text.
                let v = match (v.get("reply").and_then(Value::as_str), spec.get("schema")) {
                    (Some(reply), Some(schema)) if !is_error => {
                        super::human::shape_answer(reply, schema)
                    }
                    (Some(reply), None) if !is_error => Value::String(reply.to_string()),
                    _ => v,
                };
                let err = is_error.then(|| v.to_string());
                self.finish_step_pub(
                    run_id,
                    step_id,
                    if is_error {
                        StepStatus::Failed
                    } else {
                        StepStatus::Done
                    },
                    Some(v),
                    err,
                    0,
                );
            }
            ToolOutcome::Deferred(kind) => {
                // The gate's ENFORCEMENT travels in the durable wait
                // record, not just in the in-memory pending ask. A
                // restart rebuilds the pending from this record, so
                // anything omitted here is silently dropped on
                // restart — which for `schema` meant a gate that
                // demanded `{decision: "file"|"hold"}` would accept
                // "maybe later" after a restart, and for `to` would
                // let anyone holding the task answer a gate that
                // named a decider.
                let mut detail = json!({});
                for k in ["schema", "to"] {
                    if let Some(v) = spec.get(k).filter(|v| !v.is_null()) {
                        detail[k] = v.clone();
                    }
                }
                self.suspend_wait(
                    run_id,
                    step_id,
                    wait_record("human", detail, step.timeout_ms),
                );
                self.push_pending(super::reactor::PendingTool {
                    target: Target::Step(run_id.to_string(), step_id.to_string()),
                    name: "human".into(),
                    kind,
                    started_ms: now_ms(),
                });
            }
            ToolOutcome::Executing => {
                self.executing
                    .insert(format!("{run_id}/{step_id}"), std::time::Instant::now());
            }
        }
    }
}
