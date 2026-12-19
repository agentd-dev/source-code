// SPDX-License-Identifier: AGPL-3.0-only
//! The **run record** and the **scheduler**: a run is a durable transition
//! log over a workflow's DAG — per-step `{status, attempt,
//! started, finished, output, error}`, `vars`, the start payload, budgets and
//! the terminal outcome. The scheduler is pure: given a workflow and a run it
//! names the steps that are ready (all `depends_on` terminal, `when` true),
//! applies step outcomes (`on_error` routing, `goto` recovery edges), and
//! decides the run's terminal state (`finish` reached, failed, cancelled, or
//! stalled — no ready step and no finish).

use super::model::{OnError, Step, Workflow};
use super::template::{self, Data};
use crate::state::now_ms;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    #[default]
    Pending,
    Running,
    Done,
    Failed,
    Skipped,
    Cancelled,
    Timeout,
    /// Waiting on something durable (a timer, a gate, a signal, a budget).
    Suspended,
    /// The branch this step sits on was not taken, so it will never run — and
    /// neither will anything that depends ONLY on it.
    ///
    /// Distinct from `Skipped`, and the distinction is load-bearing. A skipped
    /// step SATISFIES its dependents: that is what lets a workflow with several
    /// start nodes fire one and still run the steps below the others, and what
    /// lets an uneven join proceed without LangGraph's `defer=True`. A pruned
    /// step must not satisfy anything, or the tail of a branch nobody chose
    /// runs anyway.
    Pruned,
}

impl StepStatus {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            StepStatus::Done
                | StepStatus::Failed
                | StepStatus::Skipped
                | StepStatus::Pruned
                | StepStatus::Cancelled
                | StepStatus::Timeout
        )
    }
    /// Counts as satisfied for dependents (`done | skipped`).
    pub fn is_satisfied(self) -> bool {
        matches!(self, StepStatus::Done | StepStatus::Skipped)
    }
}

/// One step's durable state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct StepState {
    #[serde(default)]
    pub status: StepStatus,
    #[serde(default)]
    pub attempt: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The suspension detail (`{kind, timer?, deadline_ms?, …}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<Value>,
    /// The memoization key for this attempt, held from dispatch (where the
    /// `cache {key, ttl}` miss is detected) until the terminal outcome (where
    /// the output is stored under it). It needs its own slot rather than
    /// riding `wait`: a step that suspends — `agent`, `human`, `subagent`,
    /// `foreach`, `wait` — overwrites `wait` with its suspension detail, so a
    /// key parked there would survive only for the kinds cheap enough not to
    /// need caching. Durable, because the suspension it spans can outlive the
    /// process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_key: Option<String>,
    /// The turn worker / child handle executing this step (not durable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<String>,
    /// Scheduled explicitly (an `on_error: goto` target / a `switch` case):
    /// runs even if its dependencies are not terminal.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forced: bool,
    /// The span id of the attempt in flight: a child of the run's span, and
    /// the parent of every request the step sends and every worker it
    /// spawns. Minted when the attempt begins, durable with the run so a
    /// suspended step resumes in it, and taken when the attempt's span is
    /// exported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<String>,
    /// The Company a call of this attempt was sent to, written durably
    /// before the call left: a restart that finds the step still running
    /// ends it `outcome unknown` rather than send the call again (RFC 0047
    /// §5.9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company: Option<String>,
    /// The MCP server this attempt's `mcp.tool`, `mcp.resource` or `wait`
    /// named, as rendered: a templated `server:` names one only once the
    /// attempt's spec is, and what that server answers taints the run as the
    /// step finishes (`runtime::taint`). Durable, because a wait it names
    /// can outlive the process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// The displayable reasoning an `agent` or `think` step's turn returned
    /// (RFC 0059 §4.2), in order — what an AG-UI run following the run
    /// tells inside the step. Never an encrypted or redacted block.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasoning: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    #[default]
    Pending,
    Running,
    /// Every non-terminal step is suspended (timers/gates/budget).
    Suspended,
    Paused,
    Completed,
    Failed,
    Refused,
    Cancelled,
    Stalled,
}

impl RunStatus {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            RunStatus::Completed
                | RunStatus::Failed
                | RunStatus::Refused
                | RunStatus::Cancelled
                | RunStatus::Stalled
        )
    }
    pub fn as_str(self) -> &'static str {
        match self {
            RunStatus::Pending => "pending",
            RunStatus::Running => "running",
            RunStatus::Suspended => "suspended",
            RunStatus::Paused => "paused",
            RunStatus::Completed => "completed",
            RunStatus::Failed => "failed",
            RunStatus::Refused => "refused",
            RunStatus::Cancelled => "cancelled",
            RunStatus::Stalled => "stalled",
        }
    }
}

/// Where the outside text a run or a child carries entered, and the first
/// reason, as the marker that withholds its result names it
/// (`runtime::withhold`).
///
/// Recorded on the run (and the child) itself, from what started it — its
/// definition's taint, the A2A peer whose request it was, the run, child or
/// conversation that started, spawned, signalled or steered it — and only
/// ever added to. Worked out again at read time instead, it would be judged
/// against whatever is installed then: a definition deleted or replaced, a
/// spawner's record evicted, a restart that forgot which peer asked, and the
/// result would go out whole. Durable for the same reason.
///
/// **Taint** (RFC 0044 §5.13 item 5) is the same record read for the
/// person's consent rules and the policy facts: the holder is `tainted`
/// when it holds an origin of outside text — every origin but a delegated
/// server's trusted results ([`DELEGATED`]) — or a `taint` source, outside
/// text the withholding does not follow: an `untrusted_input` tool's
/// result, a non-operator's A2A message, knowledge context, a peer's
/// answer, an outside step result, a memory entry written by tainted work.
/// It `holds_delegated_data` once a delegated server's result reached it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Carries {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub origins: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// Where outside text that is no origin above entered, and so taints
    /// the holder without being withheld from a reader.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub taint: BTreeSet<String>,
}

/// What every origin of a delegated server's results starts with: the
/// person's own data, `delegated:<server>` (RFC 0044).
pub const DELEGATED: &str = "delegated:";

/// The prefix of the session id a firing of an `act_for` workflow acts
/// through (RFC 0044 §5.12 E): not an RFC 0043 session, but the firing's
/// own authority, alive while its run is.
pub const UNATTENDED_SID_PREFIX: &str = "ua_";

/// The session a conversation turn a firing's work started by message acts
/// through: a firing's own authority stays with its run's work, and what
/// a conversation runs is no definition the person consented to. No
/// firing is ever registered under it, so the turn acts for nobody's grant.
pub const HANDED_ON_SID: &str = "ua_handed-on";

/// What a firing of an `act_for` workflow acts with (RFC 0044 §5.12 E): the
/// person, as its workflow named them; how it acts for them; and, by grant,
/// how it has asked them by CIBA — one request per firing, and one more
/// after a restart that lost the first while it waited or once approved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unattended {
    pub principal: crate::engine::model::ActForPrincipal,
    pub via: crate::config::settings::delegation::Via,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub asked: BTreeMap<String, Asked>,
}

/// How a firing has asked its person at a grant, written before each
/// request is sent (RFC 0044 §7.P3c).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Asked {
    /// Its request was sent: it waits on the person, or they approved it.
    /// A restart loses either, and the firing asks once more.
    Once,
    /// A restart lost the first, and it asked once more: a restart asks
    /// no more.
    Again,
    /// Its request was denied, ran out, or was never sent: it asks no more.
    Refused,
}

impl Carries {
    pub fn is_empty(&self) -> bool {
        self.origins.is_empty() && self.taint.is_empty()
    }

    /// Whether the holder read outside text: an origin other than a
    /// delegated server's, or a taint source.
    pub fn tainted(&self) -> bool {
        !self.taint.is_empty() || self.origins.iter().any(|o| !o.starts_with(DELEGATED))
    }

    /// Whether a delegated server's result reached the holder.
    pub fn holds_delegated_data(&self) -> bool {
        self.origins.iter().any(|o| o.starts_with(DELEGATED))
    }

    /// Every source that taints the holder, origins first.
    pub fn taint_sources(&self) -> Vec<String> {
        self.origins
            .iter()
            .filter(|o| !o.starts_with(DELEGATED))
            .chain(self.taint.iter())
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Add the taint `sources`. Whether anything was new.
    pub fn taint(&mut self, sources: impl IntoIterator<Item = String>) -> bool {
        let before = self.taint.len();
        self.taint.extend(sources);
        self.taint.len() > before
    }

    /// What a record that holds content but is never read back as a result
    /// keeps of this one — a conversation's (`companies` true: the Company
    /// origins the cross-Company rule reads), a memory entry's: the
    /// delegated origins, and every other origin as taint, so its holder is
    /// tainted and withheld from no reader for it.
    pub fn kept_by_holder(&self, companies: bool) -> Carries {
        let mut out = Carries {
            taint: self.taint.clone(),
            ..Carries::default()
        };
        for o in &self.origins {
            if o.starts_with(DELEGATED)
                || (companies && o.starts_with(crate::runtime::withhold::COMPANY_ORIGIN))
            {
                out.origins.insert(o.clone());
            } else {
                out.taint.insert(o.clone());
            }
        }
        if !out.origins.is_empty() {
            out.why = self.why.clone();
        }
        out
    }

    /// Add `origins`; the reason is kept only from the first that brought
    /// something new. Whether anything was new.
    pub fn add(
        &mut self,
        origins: impl IntoIterator<Item = String>,
        why: impl FnOnce() -> String,
    ) -> bool {
        let before = self.origins.len();
        self.origins.extend(origins);
        let grew = self.origins.len() > before;
        if grew && self.why.is_none() {
            self.why = Some(why());
        }
        grew
    }

    /// Add everything `other` carries. Whether anything was new.
    pub fn union(&mut self, other: &Carries) -> bool {
        let why = other.why.clone();
        let origins = self.add(other.origins.iter().cloned(), || {
            why.unwrap_or_else(|| "it may carry outside input".into())
        });
        self.taint(other.taint.iter().cloned()) || origins
    }
}

/// How the run started: which start node fired, what payload it carried, and
/// when. Visible to templates as `run.start`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Start {
    pub node: String,
    #[serde(default)]
    pub payload: Value,
    #[serde(default)]
    pub ts: u64,
}

/// The durable run record: the whole state of one run, and the only thing that
/// has to survive a restart for the scheduler to carry on where it stopped.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunState {
    /// Stop this run just before the named step starts (a breakpoint set with
    /// `workflow.pause {before_step}`). Durable, so it survives a restart —
    /// which is the point: the interesting bugs are the ones that need one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub break_before: Option<String>,
    pub id: String,
    pub workflow: String,
    pub workflow_hash: String,
    #[serde(default)]
    pub inputs: Value,
    #[serde(default)]
    pub status: RunStatus,
    #[serde(default)]
    pub start: Start,
    #[serde(default)]
    pub steps: BTreeMap<String, StepState>,
    #[serde(default)]
    pub vars: Map<String, Value>,
    #[serde(default)]
    pub tokens: u64,
    #[serde(default)]
    pub steps_run: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    /// The subagent whose call started this run — directly, or through the
    /// runs it started: work a subagent asked for is never done with an
    /// enrolled person's delegated grant (RFC 0044 P1, `subagents: none`),
    /// whatever principal it runs as. Durable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subagent: Option<String>,
    /// Whether a model asked for this run — a turn's or a subagent's
    /// `workflow.run` or `workflow.signal`, directly or through the runs
    /// those started: its inputs are the model's, so while the instruction
    /// is frozen it acts with no person's grant, as the turn would not (RFC
    /// 0044 §5.12 I). Durable.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_model: bool,
    /// The RFC 0043 session a signed-in person started this run through
    /// (RFC 0044 §5.12): the run's delegated calls act through it while it
    /// lives, and fail `revoked` once it has ended — revoked, expired, or
    /// lost to a restart, which ends every session. Durable, so a run that
    /// outlives its session outlives its delegated authority too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// The claims the inbound caller that started this run was verified
    /// with, as its issuer's `claims` selects them (RFC 0058 §5): what its
    /// templates read as `caller.<name>`. Context, never a credential —
    /// copied at the start, so the run reads the same values to its end,
    /// across a restart. Durable.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub caller: Map<String, Value>,
    /// What a firing of an `act_for` workflow acts with, when this run is
    /// one (RFC 0044 §5.12 E): its `session` is then the firing's own
    /// ([`UNATTENDED_SID_PREFIX`]), which every turn and child of its work
    /// acts through too, and which ends with this run. A run its work
    /// starts is a firing of its own, held to the person's consent to that
    /// run's own definition. Durable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unattended: Option<Unattended>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<Value>,
    /// Where the outside text this run carries entered ([`Carries`]).
    #[serde(default, skip_serializing_if = "Carries::is_empty")]
    pub carries: Carries,
    /// The run's trace: its start event's, so the run is one span of the trace
    /// whoever started it is in. Durable, so a run resumed after a restart, a
    /// drain, a wait, a timer or a human gate carries on in the trace it
    /// started in, and so does a step replayed after a crash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<crate::obs::trace::TraceContext>,
    /// How many `message` hops caused this run, counted from the last trigger
    /// that was not itself a delivered message. A run started by a schedule,
    /// webhook or stream is depth 0; one started by an agent that a `message`
    /// woke inherits that message's depth. `message` refuses past
    /// `limits.max_message_depth`, which is what stops
    /// message → turn → run → message from re-arming itself forever. Volume
    /// alone cannot be the test: twenty unrelated workflows greeting the
    /// operator are not a loop, and one workflow greeting itself is.
    #[serde(default)]
    pub msg_depth: u32,
    /// The logical thing this run is about (the workflow's `key:`, rendered
    /// against the trigger payload). Durable, so a restart still knows which
    /// runs are about the same entity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default)]
    pub attempt: u32,
    #[serde(default)]
    pub created: u64,
    #[serde(default)]
    pub updated: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<u64>,
    /// Durability class, resolved at creation from the workflow (default
    /// true). `false` ⇒ this run is memory-only: the checkpoint skips it and
    /// a restart forgets it — the fast path for recomputable work. Restored
    /// records (all durable by construction) default true.
    #[serde(default = "default_durable")]
    pub durable: bool,
    /// The version of each `latest` registry server this run first called
    /// (RFC 0055 §4.1), by the server's name: its later steps call that
    /// version, whatever the registry publishes meanwhile. Durable.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub registry_pins: BTreeMap<String, String>,
    #[serde(skip)]
    pub dirty: bool,
}

fn default_durable() -> bool {
    true
}

impl RunState {
    pub fn new(id: &str, wf: &Workflow, start: Start, inputs: Value) -> RunState {
        let now = now_ms();
        let mut steps = BTreeMap::new();
        for s in wf.steps.keys() {
            steps.insert(s.clone(), StepState::default());
        }
        // The fired start node is done with the payload as its output; sibling
        // start nodes are skipped.
        for s in wf.start_steps() {
            let st = steps.get_mut(&s.id).expect("present");
            if s.id == start.node {
                st.status = StepStatus::Done;
                st.output = Some(start.payload.clone());
                st.started = Some(now);
                st.finished = Some(now);
                st.attempt = 1;
            } else {
                st.status = StepStatus::Skipped;
            }
        }
        RunState {
            break_before: None,
            id: id.to_string(),
            workflow: wf.name.clone(),
            workflow_hash: wf.hash.clone(),
            inputs,
            status: RunStatus::Running,
            start,
            steps,
            vars: Map::new(),
            tokens: 0,
            steps_run: 0,
            output: None,
            error: None,
            task: None,
            principal: None,
            subagent: None,
            by_model: false,
            session: None,
            caller: Map::new(),
            unattended: None,
            conversation: None,
            children: Vec::new(),
            parent: None,
            carries: Carries::default(),
            trace: None,
            msg_depth: 0,
            key: None,
            attempt: 1,
            created: now,
            updated: now,
            finished: None,
            deadline_ms: wf.limits.deadline_ms.map(|d| now + d),
            durable: wf.durable.unwrap_or(true),
            registry_pins: BTreeMap::new(),
            dirty: true,
        }
    }

    pub fn touch(&mut self) {
        self.updated = now_ms();
        self.dirty = true;
    }

    pub fn step(&self, id: &str) -> Option<&StepState> {
        self.steps.get(id)
    }

    /// The template data view of this run: the root names `{{…}}` and CEL
    /// expressions may reference. `memory` and `env` are supplied by the
    /// caller rather than read here, because `env` must be curated and
    /// secret-free before a template can see it.
    pub fn data(&self, env: Value, memory: Value) -> Data {
        let mut d = Data::new();
        d.insert("inputs".into(), self.inputs.clone());
        d.insert(
            "run".into(),
            json!({"id": self.id, "workflow": self.workflow, "start": self.start, "principal": self.principal, "task": self.task, "attempt": self.attempt, "status": self.status}),
        );
        d.insert(
            "steps".into(),
            Value::Object(
                self.steps
                    .iter()
                    .map(|(k, s)| (k.clone(), json!({"status": s.status, "output": s.output, "error": s.error, "attempt": s.attempt})))
                    .collect(),
            ),
        );
        d.insert("vars".into(), Value::Object(self.vars.clone()));
        // Who started the run, and what its caller's verified token says
        // (RFC 0058 §5): `caller.principal`, and `caller.<claim>`.
        let mut caller = self.caller.clone();
        caller.insert("principal".into(), json!(self.principal));
        d.insert("caller".into(), Value::Object(caller));
        d.insert("env".into(), env);
        d.insert("memory".into(), memory);
        d
    }

    /// Mark a step running (attempt +1). Returns the attempt.
    pub fn begin_step(&mut self, id: &str) -> u32 {
        let attempt = {
            let st = self.steps.entry(id.to_string()).or_default();
            st.status = StepStatus::Running;
            st.attempt += 1;
            st.started = Some(now_ms());
            st.finished = None;
            st.error = None;
            // A peer's task the attempt was following when the process
            // stopped (`peer_auth`, waiting on a person's sign-in) is kept,
            // so the replayed attempt follows it rather than send the work
            // again; no other wait outlives the attempt it was made in.
            st.wait = st.wait.take().filter(|w| w["kind"] == "peer_auth");
            st.cache_key = None;
            st.company = None;
            st.server = None;
            st.span = Some(crate::obs::trace::new_span_id());
            // `forced` stays: a routed step caught running by a crash is
            // replayed as routed — past its dependencies, as the edge sent it.
            st.attempt
        };
        if !self.status.is_terminal() {
            self.status = RunStatus::Running;
        }
        self.touch();
        attempt
    }

    /// Record a step's terminal outcome.
    pub fn end_step(
        &mut self,
        id: &str,
        status: StepStatus,
        output: Option<Value>,
        error: Option<String>,
    ) {
        let st = self.steps.entry(id.to_string()).or_default();
        st.status = status;
        st.finished = Some(now_ms());
        st.output = output;
        st.error = error;
        st.wait = None;
        st.cache_key = None;
        st.worker = None;
        self.steps_run += 1;
        self.touch();
    }

    /// Record a suspension (timer/gate/budget).
    pub fn suspend_step(&mut self, id: &str, wait: Value) {
        let st = self.steps.entry(id.to_string()).or_default();
        st.status = StepStatus::Suspended;
        st.wait = Some(wait);
        self.touch();
    }

    /// Terminal transition of the run.
    pub fn finish(&mut self, status: RunStatus, output: Option<Value>, error: Option<String>) {
        self.status = status;
        self.output = output;
        self.error = error;
        self.finished = Some(now_ms());
        // Cancel every non-terminal step.
        for st in self.steps.values_mut() {
            if !st.status.is_terminal() {
                st.status = StepStatus::Cancelled;
                st.finished = Some(now_ms());
            }
        }
        self.touch();
    }

    /// Apply an `assign`/`transform` write with a reducer mode.
    pub fn write_var(&mut self, key: &str, value: Value, mode: &str) {
        let cur = self.vars.remove(key);
        let next = match (mode, cur) {
            ("append", Some(Value::Array(mut a))) => {
                match value {
                    Value::Array(more) => a.extend(more),
                    other => a.push(other),
                }
                Value::Array(a)
            }
            ("append", Some(other)) => json!([other, value]),
            ("append", None) => match value {
                Value::Array(a) => Value::Array(a),
                other => json!([other]),
            },
            ("merge", Some(Value::Object(mut o))) => {
                if let Value::Object(more) = value {
                    for (k, v) in more {
                        o.insert(k, v);
                    }
                }
                Value::Object(o)
            }
            ("union", Some(Value::Array(mut a))) => {
                if let Value::Array(more) = value {
                    for v in more {
                        if !a.contains(&v) {
                            a.push(v);
                        }
                    }
                } else if !a.contains(&value) {
                    a.push(value);
                }
                Value::Array(a)
            }
            (_, _) => value,
        };
        self.vars.insert(key.to_string(), next);
        self.touch();
    }

    /// The steps counted as terminal/pending — for status views.
    pub fn progress(&self) -> Value {
        let mut counts: BTreeMap<&str, u32> = BTreeMap::new();
        for s in self.steps.values() {
            *counts
                .entry(match s.status {
                    StepStatus::Pending => "pending",
                    StepStatus::Running => "running",
                    StepStatus::Done => "done",
                    StepStatus::Failed => "failed",
                    StepStatus::Skipped => "skipped",
                    StepStatus::Pruned => "pruned",
                    StepStatus::Cancelled => "cancelled",
                    StepStatus::Timeout => "timeout",
                    StepStatus::Suspended => "suspended",
                })
                .or_default() += 1;
        }
        json!(counts)
    }

    pub fn summary(&self) -> Value {
        json!({
            "id": self.id, "workflow": self.workflow, "status": self.status, "start": self.start.node,
            "steps": self.progress(), "tokens": self.tokens, "created": self.created, "updated": self.updated,
            "finished": self.finished, "output": self.output, "error": self.error, "task": self.task, "principal": self.principal,
            "trace_id": self.trace.as_ref().map(|t| &t.trace_id),
        })
    }
}

/// What the scheduler wants done next.
#[derive(Debug, Clone, PartialEq)]
pub enum Next {
    /// Start these steps (all deps satisfied, `when` true).
    Ready(Vec<String>),
    /// Nothing ready but work is in flight / suspended.
    Waiting,
    /// The run is stalled: no ready step, nothing in flight, no finish reached.
    Stalled,
    /// The run is terminal already.
    Terminal,
}

/// Whether a decision guard's answer (RFC 0046 §7) lets its step run: the
/// statement holds (`holds.noul` ≥ 0.5) and the answer is not marked unsure.
pub fn guard_holds(output: Option<&Value>) -> bool {
    let Some(a) = output.and_then(|o| o.get(super::model::GUARD_QUESTION)) else {
        return false;
    };
    a.get("unsure") != Some(&Value::Bool(true))
        && a.get("noul")
            .and_then(Value::as_f64)
            .is_some_and(|p| p >= 0.5)
}

/// Whether a step's CEL `when` lets it run over `data` (no `when`: yes).
pub fn when_holds(step: &Step, data: &Data) -> Result<bool, String> {
    let Some(w) = &step.when else {
        return Ok(true);
    };
    let expr = w.trim().trim_start_matches("CEL:").trim();
    let vars: Vec<(&str, &Value)> = data.iter().map(|(k, v)| (k.as_str(), v)).collect();
    crate::cel::eval_bool(expr, &vars)
}

/// Compute the ready steps. `when` guards are evaluated over `data`, and a
/// decision guard's answer read from its step; a guard that does not hold
/// prunes the step (durably) — hence `&mut RunState`.
pub fn schedule(wf: &Workflow, run: &mut RunState, data: &Data) -> Result<Next, String> {
    if run.status.is_terminal() {
        return Ok(Next::Terminal);
    }
    let mut ready = Vec::new();
    let mut in_flight = false;
    let mut changed = true;
    // Iterate to a fixpoint so a newly-skipped step lets its dependents proceed.
    while changed {
        changed = false;
        for id in wf.topo_order() {
            let step = &wf.steps[&id];
            let st = run.steps.get(&id).cloned().unwrap_or_default();
            match st.status {
                StepStatus::Running => {
                    in_flight = true;
                    continue;
                }
                StepStatus::Suspended => {
                    in_flight = true;
                    continue;
                }
                s if s.is_terminal() => continue,
                _ => {}
            }
            if ready.contains(&id) {
                continue;
            }
            // A decision guard whose step has ended — a `switch` case not
            // chosen — has nothing left to decide, and is not asked.
            if !st.forced
                && let Some(t) = &step.guarding
                && run.steps.get(t).is_some_and(|s| s.status.is_terminal())
            {
                run.end_step(&id, StepStatus::Pruned, None, None);
                changed = true;
                continue;
            }
            // A routing edge — a `switch` case, `on_error: goto`, `on_timeout`
            // — runs its target past its dependencies, never past its guard.
            if st.forced {
                // A decision guard is asked first, and again when the edge
                // re-arms a step that ran: forced in its turn, with the target
                // waiting on its answer as any dependant does.
                if let Some(g) = &step.guard {
                    let gst = run.steps.entry(g.clone()).or_default();
                    if !matches!(gst.status, StepStatus::Running | StepStatus::Suspended) {
                        gst.status = StepStatus::Pending;
                        gst.forced = true;
                    }
                    if let Some(t) = run.steps.get_mut(&id) {
                        t.forced = false;
                    }
                    run.touch();
                    changed = true;
                    continue;
                }
                if when_holds(step, data).map_err(|e| format!("step {id:?}: when: {e}"))? {
                    ready.push(id.clone());
                } else {
                    run.end_step(&id, StepStatus::Pruned, None, None);
                    changed = true;
                }
                continue;
            }
            // An `on_timeout` target is reached by ROUTING only: dep-less by
            // design (depending on the wait would also fire it on success),
            // it stays parked until the timeout forces it — and so does its
            // decision guard, which inherits its (absent) dependencies. Once
            // every step that could route to it (by `on_timeout`, by
            // `on_error: goto`, or as a `switch` case) has ended without
            // doing so, it is pruned, as a body prunes one: left parked, a
            // step depending on it could never run, and the run stalled when
            // the wait succeeded.
            let parked = step.guarding.as_deref().unwrap_or(id.as_str());
            if step.depends_on.is_empty()
                && !step.is_start()
                && wf
                    .steps
                    .values()
                    .any(|s| s.field_str("on_timeout") == Some(parked))
            {
                let ended = wf
                    .steps
                    .values()
                    .filter(|s| s.routes_to(parked))
                    .all(|s| run.steps.get(&s.id).is_some_and(|t| t.status.is_terminal()));
                let routed = run.steps.get(parked).is_some_and(|t| t.forced);
                if ended && !routed {
                    run.end_step(&id, StepStatus::Pruned, None, None);
                    changed = true;
                }
                continue;
            }
            // Transitive pruning. A step whose dependencies are ALL pruned can
            // never run, so it is pruned too and the wave carries down the dead
            // branch. One live dependency is enough to keep the step alive —
            // that is the uneven-join case, and it is why this is not simply
            // "any pruned dep prunes me".
            let pruned_deps = step
                .depends_on
                .iter()
                .filter(|d| {
                    run.steps
                        .get(*d)
                        .is_some_and(|s| s.status == StepStatus::Pruned)
                })
                .count();
            if !step.depends_on.is_empty() && pruned_deps == step.depends_on.len() {
                run.end_step(&id, StepStatus::Pruned, None, None);
                changed = true;
                continue;
            }
            // A pruned dependency is not waited on: the live paths decide.
            let deps_ok = step.depends_on.iter().all(|d| {
                run.steps
                    .get(d)
                    .is_some_and(|s| s.status.is_satisfied() || s.status == StepStatus::Pruned)
            });
            let deps_failed = step.depends_on.iter().any(|d| {
                run.steps.get(d).is_some_and(|s| {
                    matches!(
                        s.status,
                        StepStatus::Failed | StepStatus::Cancelled | StepStatus::Timeout
                    )
                })
            });
            if deps_failed {
                // A failed dependency that was not routed (on_error fail already
                // failed the run) — treat like cancelled downstream.
                continue;
            }
            if !deps_ok {
                continue;
            }
            if !when_holds(step, data).map_err(|e| format!("step {id:?}: when: {e}"))? {
                // Not taken, so nothing that depends only on it runs.
                run.end_step(&id, StepStatus::Pruned, None, None);
                changed = true;
                continue;
            }
            // A decision guard is the step's only dependency, and it has
            // answered: anything but a sure "holds" — it does not hold, it was
            // unsure, it was skipped on restore — prunes the step as a false
            // CEL guard does.
            if let Some(g) = &step.guard
                && !run
                    .steps
                    .get(g)
                    .is_some_and(|s| s.status == StepStatus::Done && guard_holds(s.output.as_ref()))
            {
                run.end_step(&id, StepStatus::Pruned, None, None);
                changed = true;
                continue;
            }
            ready.push(id.clone());
        }
    }
    if !ready.is_empty() {
        return Ok(Next::Ready(ready));
    }
    if in_flight {
        return Ok(Next::Waiting);
    }
    Ok(Next::Stalled)
}

/// Apply a failed step's `on_error` policy: returns the steps to schedule
/// next (a `goto` target) or `Err(reason)` when the run must fail.
pub fn route_failure(
    wf: &Workflow,
    run: &mut RunState,
    step: &Step,
    error: &str,
) -> Result<Vec<String>, String> {
    match &step.on_error {
        OnError::Fail => Err(format!("step {:?} failed: {error}", step.id)),
        OnError::Continue => {
            // Downstream sees the step as satisfied-with-error: mark it done
            // with an error output so `steps.<id>.error` is inspectable.
            let st = run.steps.entry(step.id.clone()).or_default();
            st.status = StepStatus::Done;
            st.error = Some(error.to_string());
            if st.output.is_none() {
                st.output = Some(json!({"error": error}));
            }
            run.touch();
            Ok(Vec::new())
        }
        OnError::Goto(target) => {
            if !wf.steps.contains_key(target) {
                return Err(format!(
                    "step {:?}: on_error goto {target:?} does not exist",
                    step.id
                ));
            }
            // The recovery target runs even if its deps are not terminal.
            let st = run.steps.entry(target.clone()).or_default();
            st.status = StepStatus::Pending;
            st.forced = true;
            run.touch();
            Ok(vec![target.clone()])
        }
    }
}

/// Whether the run's deadline passed.
pub fn deadline_passed(run: &RunState) -> bool {
    run.deadline_ms.is_some_and(|d| now_ms() >= d)
}

/// The `env` view (curated, secret-free) the templates see.
/// The idempotency key for one step of one run: stable across retries and
/// replays BY ARITHMETIC — it is derived from identity every attempt of the
/// same logical operation already shares — and distinct across runs because
/// run ids are. Hashed so the remote learns nothing: a raw `run.step` would
/// leak ULID timestamps and internal step names to every API that logs its
/// keys, which is the good instinct behind wanting keys random. Deterministic
/// derivation gets the opacity without the persistence, and without the
/// crash-window a mint-then-store scheme has to defend forever.
///
/// Anything time-based or random here would be WRONG: specs re-render on every
/// attempt, so a fresh value per attempt is precisely the duplicate-charge the
/// mechanism exists to prevent.
pub fn idempotency_key(run_id: &str, step_id: &str) -> String {
    let h = crate::sha::sha256_hex(format!("{run_id}.{step_id}").as_bytes());
    h[..32].to_string()
}

pub fn env_view(
    instance: &str,
    run_id: &str,
    instruction: Option<&str>,
    prompt: Option<&str>,
) -> Value {
    json!({
        "instance": instance,
        "run": run_id,
        "ts": now_ms(),
        "instruction": instruction,
        // The one-shot task (`--prompt`); the sugar workflow reads it.
        "prompt": prompt,
    })
}

/// Render a step's spec against the run data (every field, recursively).
pub fn render_spec(step: &Step, data: &Data) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    for (k, v) in &step.spec {
        if super::model::is_raw_field(&step.kind, k) {
            out.insert(k.clone(), v.clone());
            continue;
        }
        out.insert(
            k.clone(),
            template::render(v, data).map_err(|e| format!("step {:?}: {k}: {e}", step.id))?,
        );
    }
    Ok(out)
}

// These tests drive workflows with `CEL:` when-clauses, so the whole module
// needs the `cel` feature (a default build evaluates CEL fail-closed).
#[cfg(all(test, feature = "cel"))]
mod tests {
    use super::*;
    use crate::engine::model::parse_workflow;

    /// A routed step keeps its mark while it runs, so a crash that leaves it
    /// `running` replays it as routed — past its dependencies, as the edge
    /// sent it — rather than waiting on a dependency that failed.
    #[test]
    fn a_routed_step_keeps_its_mark_while_it_runs() {
        let w = parse_workflow(&json!({"name": "w", "steps": {
            "go": {"kind": "once"},
            "bad": {"kind": "fail", "depends_on": ["go"], "on_error": "goto:fix"},
            "fix": {"kind": "noop", "depends_on": ["bad"]},
            "f": {"kind": "finish", "depends_on": ["fix"]}
        }}))
        .unwrap();
        let mut run = RunState::new("r", &w, start_at("go"), json!({}));
        run.steps.entry("fix".into()).or_default().forced = true;
        run.begin_step("fix");
        assert!(run.steps["fix"].forced);
        let saved: RunState = serde_json::from_value(serde_json::to_value(&run).unwrap()).unwrap();
        assert!(saved.steps["fix"].forced);
    }

    /// A peer's task the step was following when the process stopped is
    /// kept into the replayed attempt, which follows it rather than send the
    /// work again; any other wait is the attempt's own and goes with it.
    #[test]
    fn a_replayed_attempt_keeps_the_peer_task_it_followed_alone() {
        let w = parse_workflow(&json!({"name": "w", "steps": {
            "go": {"kind": "once"},
            "ask": {"kind": "noop", "depends_on": ["go"]},
            "f": {"kind": "finish", "depends_on": ["ask"]}
        }}))
        .unwrap();
        let mut run = RunState::new("r", &w, start_at("go"), json!({}));
        let peer = json!({"kind": "peer_auth", "peer": "cal", "task": "pt-1"});
        run.steps.entry("ask".into()).or_default().wait = Some(peer.clone());
        let saved: RunState = serde_json::from_value(serde_json::to_value(&run).unwrap()).unwrap();
        let mut run = saved;
        run.begin_step("ask");
        assert_eq!(run.steps["ask"].wait, Some(peer));
        run.end_step("ask", StepStatus::Done, None, None);
        assert_eq!(run.steps["ask"].wait, None);
        run.steps.get_mut("ask").unwrap().wait = Some(json!({"kind": "timer", "deadline_ms": 1}));
        run.begin_step("ask");
        assert_eq!(run.steps["ask"].wait, None);
    }

    /// The whole point of the key: RETRIES of one step share it, different
    /// operations do not, and the remote learns nothing from it.
    #[test]
    fn idempotency_keys_are_stable_per_step_and_opaque() {
        let a = idempotency_key("run-01ABC", "charge");
        assert_eq!(
            a,
            idempotency_key("run-01ABC", "charge"),
            "a retry carries the SAME key"
        );
        assert_ne!(
            a,
            idempotency_key("run-01ABC", "refund"),
            "another step is another operation"
        );
        assert_ne!(
            a,
            idempotency_key("run-02XYZ", "charge"),
            "another run is another operation"
        );
        // Scoped ids make fan-out iterations distinct operations automatically.
        assert_ne!(
            idempotency_key("r", "each[0].call"),
            idempotency_key("r", "each[1].call")
        );
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()), "hex only: {a}");
        assert!(
            !a.contains("run-01ABC") && !a.contains("charge"),
            "leaks nothing"
        );
    }

    fn start_at(node: &str) -> Start {
        Start {
            node: node.into(),
            payload: json!({}),
            ts: 0,
        }
    }

    /// The branch nobody chose must not run, and neither must its TAIL — which
    /// it did before `Pruned` existed, because `Skipped` satisfies dependents.
    /// The join is why this cannot be "any pruned dep prunes me": `fin` has one
    /// pruned parent and one live one, and must still run.
    #[test]
    fn an_untaken_branch_prunes_its_tail_but_not_a_live_join() {
        let w = parse_workflow(&json!({
            "name": "w", "steps": {
                "go":  {"kind": "once"},
                "la":  {"kind": "noop", "depends_on": ["go"]},
                "ra":  {"kind": "noop", "depends_on": ["go"]},
                "la2": {"kind": "noop", "depends_on": ["la"]},
                "ra2": {"kind": "noop", "depends_on": ["ra"]},
                "fin": {"kind": "finish", "depends_on": ["la2", "ra2"], "status": "completed"}
            }
        }))
        .unwrap();
        let mut run = RunState::new("r", &w, start_at("go"), json!({}));
        run.end_step("ra", StepStatus::Pruned, None, None);
        run.end_step("la", StepStatus::Done, None, None);
        let data = run.data(env_view("i", "r", None, None), json!({}));
        let _ = schedule(&w, &mut run, &data).unwrap();
        assert_eq!(
            run.steps["ra2"].status,
            StepStatus::Pruned,
            "the dead branch's tail must be pruned, not run"
        );

        run.end_step("la2", StepStatus::Done, None, None);
        let data = run.data(env_view("i", "r", None, None), json!({}));
        match schedule(&w, &mut run, &data).unwrap() {
            Next::Ready(r) => assert!(
                r.iter().any(|s| s == "fin"),
                "a join with one pruned and one live parent must run, got {r:?}"
            ),
            other => panic!("expected fin ready, got {other:?}"),
        }
    }

    /// Sibling start nodes stay `Skipped`, which SATISFIES dependents — several
    /// triggers, one fires, the graph below still runs. Pruning must not have
    /// swallowed that distinction.
    #[test]
    fn sibling_start_nodes_still_satisfy_their_dependents() {
        let w = parse_workflow(&json!({
            "name": "w", "steps": {
                "a":    {"kind": "once"},
                "b":    {"kind": "manual"},
                "work": {"kind": "noop", "depends_on": ["a", "b"]},
                "fin":  {"kind": "finish", "depends_on": ["work"], "status": "completed"}
            }
        }))
        .unwrap();
        let mut run = RunState::new("r", &w, start_at("a"), json!({}));
        assert_eq!(run.steps["b"].status, StepStatus::Skipped);
        let data = run.data(env_view("i", "r", None, None), json!({}));
        match schedule(&w, &mut run, &data).unwrap() {
            Next::Ready(r) => assert!(
                r.iter().any(|s| s == "work"),
                "a step below several start nodes must run when one fired, got {r:?}"
            ),
            other => panic!("expected work ready, got {other:?}"),
        }
    }

    /// A decision guard (RFC 0046 §7) is read natively from its step's
    /// answer: a sure "holds" runs the step; a statement that does not hold,
    /// or an answer marked unsure, prunes it and the tail that depends on it
    /// alone — while a branch beside it runs on.
    #[test]
    fn a_decision_guard_runs_its_step_only_when_it_surely_holds() {
        let w = parse_workflow(&json!({
            "name": "w", "steps": {
                "s":      {"kind": "once"},
                "refund": {"kind": "noop", "depends_on": ["s"], "when": {"noul": "They ask for money back."}},
                "after":  {"kind": "noop", "depends_on": ["refund"]},
                "other":  {"kind": "noop", "depends_on": ["s"]},
                "fin":    {"kind": "finish", "depends_on": ["after", "other"], "status": "completed"}
            }
        }))
        .unwrap();
        let answered = |holds: Value| {
            let mut run = RunState::new("r", &w, start_at("s"), json!({}));
            let data = run.data(env_view("i", "r", None, None), json!({}));
            // The guard is asked first, beside the independent branch.
            assert_eq!(
                schedule(&w, &mut run, &data).unwrap(),
                Next::Ready(vec!["other".to_string(), "refund.when".to_string()])
            );
            run.end_step("other", StepStatus::Done, None, None);
            run.end_step(
                "refund.when",
                StepStatus::Done,
                Some(json!({"holds": holds, "model": "m", "escalated": false})),
                None,
            );
            let next = schedule(&w, &mut run, &data).unwrap();
            (run, next)
        };
        let (_, next) = answered(json!({"noul": 0.8, "confidence": 0.6}));
        assert_eq!(next, Next::Ready(vec!["refund".to_string()]));
        for holds in [
            json!({"noul": 0.2, "confidence": 0.6}),
            json!({"noul": 0.7, "confidence": 0.4, "unsure": true}),
        ] {
            let (run, next) = answered(holds.clone());
            assert_eq!(run.steps["refund"].status, StepStatus::Pruned, "{holds}");
            assert_eq!(run.steps["after"].status, StepStatus::Pruned, "{holds}");
            // `fin` has a live parent (`other`), so the run still finishes.
            assert_eq!(next, Next::Ready(vec!["fin".to_string()]), "{holds}");
        }
        assert!(guard_holds(Some(&json!({"holds": {"noul": 0.5}}))));
        assert!(!guard_holds(Some(&json!({"holds": {"noul": 0.49}}))));
        assert!(!guard_holds(Some(&json!({"error": "x"}))));
        assert!(!guard_holds(None));
    }

    fn wf() -> Workflow {
        parse_workflow(&json!({
            "name": "w", "steps": {
                "s": {"kind": "once"},
                "a": {"kind": "noop", "depends_on": ["s"]},
                "b": {"kind": "noop", "depends_on": ["s"], "when": "CEL: inputs.go == true"},
                "c": {"kind": "noop", "depends_on": ["a", "b"], "on_error": "goto:fix"},
                "fix": {"kind": "noop", "depends_on": ["c"]},
                "f": {"kind": "finish", "depends_on": ["c"], "status": "completed", "output": "{{vars.x | none}}"}
            }
        }))
        .unwrap()
    }

    #[cfg(feature = "cel")]
    #[test]
    fn scheduling_guards_failures_and_terminal_states() {
        let w = wf();
        let mut run = RunState::new(
            "r1",
            &w,
            Start {
                node: "s".into(),
                payload: json!({"p": 1}),
                ts: 0,
            },
            json!({"go": false}),
        );
        assert_eq!(run.steps["s"].status, StepStatus::Done);
        assert_eq!(run.steps["s"].output, Some(json!({"p": 1})));
        let data = run.data(env_view("i", "r1", None, None), json!({}));
        // a is ready; b's guard is false → skipped; c waits on a.
        assert_eq!(
            schedule(&w, &mut run, &data).unwrap(),
            Next::Ready(vec!["a".to_string()])
        );
        // A false guard PRUNES: "do not do this" now also means "do not do the
        // things that exist only because of this". `c` still runs below, because
        // its other parent `a` is live — pruning follows dead paths, not steps.
        assert_eq!(run.steps["b"].status, StepStatus::Pruned);
        run.begin_step("a");
        let data = run.data(env_view("i", "r1", None, None), json!({}));
        assert_eq!(schedule(&w, &mut run, &data).unwrap(), Next::Waiting);
        run.end_step("a", StepStatus::Done, Some(json!("A")), None);
        let data = run.data(env_view("i", "r1", None, None), json!({}));
        assert_eq!(
            schedule(&w, &mut run, &data).unwrap(),
            Next::Ready(vec!["c".to_string()])
        );
        // c fails → goto fix.
        run.begin_step("c");
        run.end_step("c", StepStatus::Failed, None, Some("boom".into()));
        let next = route_failure(&w, &mut run, w.step("c").unwrap(), "boom").unwrap();
        assert_eq!(next, vec!["fix".to_string()]);
        run.begin_step("fix");
        run.end_step("fix", StepStatus::Done, None, None);
        // f depends on c which FAILED (not satisfied) → nothing ready, nothing in flight → stalled.
        let data = run.data(env_view("i", "r1", None, None), json!({}));
        assert_eq!(schedule(&w, &mut run, &data).unwrap(), Next::Stalled);
        run.finish(RunStatus::Stalled, None, Some("stalled".into()));
        assert!(run.status.is_terminal());
        let data = run.data(env_view("i", "r1", None, None), json!({}));
        assert_eq!(schedule(&w, &mut run, &data).unwrap(), Next::Terminal);
        // Continue policy marks done-with-error.
        let mut run2 = RunState::new(
            "r2",
            &w,
            Start {
                node: "s".into(),
                payload: json!({}),
                ts: 0,
            },
            json!({"go": true}),
        );
        let mut c = w.step("c").unwrap().clone();
        c.on_error = OnError::Continue;
        run2.begin_step("c");
        run2.end_step("c", StepStatus::Failed, None, Some("e".into()));
        assert!(route_failure(&w, &mut run2, &c, "e").unwrap().is_empty());
        assert_eq!(run2.steps["c"].status, StepStatus::Done);
        assert_eq!(run2.steps["c"].error.as_deref(), Some("e"));
        // Fail policy errors.
        let mut a = w.step("a").unwrap().clone();
        a.on_error = OnError::Fail;
        assert!(route_failure(&w, &mut run2, &a, "e").is_err());
    }

    #[test]
    fn vars_reducers_and_serialization() {
        let w = wf();
        let mut run = RunState::new("r", &w, Start::default(), json!({}));
        run.write_var("l", json!([1]), "overwrite");
        run.write_var("l", json!(2), "append");
        run.write_var("l", json!([3, 4]), "append");
        assert_eq!(run.vars["l"], json!([1, 2, 3, 4]));
        run.write_var("l", json!([4, 5]), "union");
        assert_eq!(run.vars["l"], json!([1, 2, 3, 4, 5]));
        run.write_var("o", json!({"a": 1}), "overwrite");
        run.write_var("o", json!({"b": 2}), "merge");
        assert_eq!(run.vars["o"], json!({"a": 1, "b": 2}));
        run.write_var("o", json!(7), "overwrite");
        assert_eq!(run.vars["o"], json!(7));
        let v = serde_json::to_value(&run).unwrap();
        let back: RunState = serde_json::from_value(v).unwrap();
        assert_eq!(back.vars, run.vars);
        assert!(!back.dirty);
        assert_eq!(back.summary()["workflow"], json!("w"));
        // A rendered spec.
        let data = run.data(
            env_view("inst", "r", Some("brief"), None),
            json!({"k": "v"}),
        );
        let mut s = w.step("f").unwrap().clone();
        s.spec
            .insert("extra".into(), json!("{{env.instruction}}/{{memory.k}}"));
        let rendered = render_spec(&s, &data).unwrap();
        assert_eq!(rendered["output"], json!("none"));
        assert_eq!(rendered["extra"], json!("brief/v"));
        assert!(!deadline_passed(&run));
    }
}
