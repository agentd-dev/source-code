// SPDX-License-Identifier: AGPL-3.0-only
//! The **runtime state + event loop**: one single-threaded reactor over child
//! frames, reaped children, executor results, timers, the durable inbox and
//! signals.
//!
//! State mutation happens only here. Being the single writer is what makes the
//! rest of the runtime reasonable about: no lock ordering, no torn reads, and
//! an answer computed for one caller is computed against one consistent view.
//! Every mutation is followed by a checkpoint decision, so durable state never
//! trails the in-memory state by more than one loop turn.
//!
//! The other `runtime::*` modules add `impl Runtime` blocks for turns, tools,
//! steps and subagents; this file owns construction, the loop, lifecycle and
//! the status view.

use super::artifacts::Artifacts;
use super::children::{ChildKind, Children};
use super::events::{Event, kinds};
use super::timers::Timers;
use crate::config::settings::{RunUntil, Settings};
use crate::context::memory::Memory;
use crate::context::{Contexts, skills};
use crate::engine::{RunState, RunStatus, Workflow};
use crate::governor::Governor;
use crate::mcp::client::McpClient;
use crate::obs::log::Logger;
use crate::obs::otel::Kind as SpanKind;
use crate::obs::trace::TraceContext;
use crate::registry::Registry;
use crate::state::{Durable, InboxEvent, Kind, now_ms};
use crate::subagent::protocol::AgentMsg;
use crate::supervisor::reap::Reaped;
use crate::supervisor::tree::NodeId;
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

/// The reactor tick.
pub const TICK: Duration = Duration::from_millis(200);
/// Extra grace after the drain deadline before children are abandoned.
pub const ABANDON_GRACE: Duration = Duration::from_secs(3);

/// Who receives a deferred tool's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A child's `ToolRequest` (answered with `ToolResult`).
    Child(NodeId, u64),
    /// A workflow step (answered as the step's outcome).
    Step(String, String),
    /// A question an MCP task asked, put to a person for the step that made
    /// or detached the task (RFC 0054): the task's handle and the input key,
    /// answered back to the server with `tasks/update`.
    McpTask(String, String),
    /// A delegated server's elicitation, put to the person whose grant its
    /// connection carries (RFC 0044 T24), answered back to the connection
    /// waiting on it.
    #[cfg_attr(not(all(feature = "xaa", feature = "a2a")), allow(dead_code))]
    Elicit(String),
}

/// A deferred internal-tool request (answered when its wait resolves).
#[derive(Debug, Clone)]
pub struct PendingTool {
    pub target: Target,
    pub name: String,
    pub kind: PendingKind,
    pub started_ms: u64,
}

#[derive(Debug, Clone)]
pub enum PendingKind {
    /// A durable timer (`sleep`).
    Timer { id: String },
    /// A subagent result (`subagent.run` sync / `subagent.await`).
    Subagent { handle: String },
    /// A think child (`think` tool / `context.compact`).
    Think { child: NodeId },
    /// A run's terminal state (`workflow.run wait` / `workflow.wait`).
    Run { run: String, deadline_ms: u64 },
    /// A CEL condition polled each tick (`await`).
    Await { condition: String, deadline_ms: u64 },
    /// A human's answer (`ask_human` / the `human` node): the
    /// A2A task `task` sits in `input-required`; a `SendMessage` carrying its
    /// `taskId` resolves this with the reply text. With no interface to answer
    /// on, `task` is a synthetic ask id (no A2A task exists).
    Human {
        task: String,
        question: String,
        deadline_ms: u64,
        /// The task exists ONLY for this ask (no A2A caller/run owns it) —
        /// complete it when the answer lands.
        standalone: bool,
        /// The `auto` fallback judge is running (or already ran) for this ask.
        auto_fired: bool,
        /// The answer's declared shape (`human.schema` / `ask_human.schema`).
        ///
        /// Carried on the pending ask so the reply can be validated against it
        /// when it lands. Forwarding the schema to clients only makes them
        /// render the right form; a gate that declares it wants
        /// `{decision: "file"|"hold"}` must also refuse "maybe later", or the
        /// run proceeds on an answer it never asked for.
        schema: Option<Value>,
        /// Who must answer (`to:`). `None` ⇒ whoever holds the task, which is
        /// the ordinary case. Enforced when the answer lands, for the same
        /// reason the schema is: a gate that names a decider and then accepts
        /// anyone records something that did not happen.
        addressee: Option<crate::a2a::principals::Addressee>,
        /// Set when this gate is a `security.policies` `action: ask` verdict:
        /// the call it is holding. The answer is then a DECISION about that
        /// call, not a result for it — an approval runs it and the asker gets
        /// its real result, a refusal is an error. Without this the approver's
        /// words came back as the tool's result, and a tool that never ran
        /// read as one that had. Boxed: the call is held rarely, and the
        /// variant is carried by every pending ask.
        policy: Option<Box<PolicyCall>>,
    },
    /// A Company sign-in the User is asked to finish (`company.sign_in`,
    /// RFC 0047 §5.7): its gate and its outcome are the runtime's sign-in
    /// `id`'s.
    CompanySignIn { id: String, company: String },
    /// A confirm of a Company's operation (`company.operation.confirm`, RFC
    /// 0047 §5.8.1): its gate and its outcome are the runtime's `id`'s.
    CompanyOperation { id: String, company: String },
    /// The User asked whether to talk with a Company directly
    /// (`company.direct`, §5.8.2).
    CompanyDirect { id: String, company: String },
    /// The enrolled person is asked to approve a call (RFC 0044 §5.10): the
    /// gate `id` (`runtime::delegated`), answered only by them, never
    /// judged, denied when it times out.
    #[cfg_attr(not(feature = "xaa"), allow(dead_code))]
    Consent { id: String },
    /// A call of one of the application's own tools (RFC 0059 §4.4): call
    /// `call` of task `task`, which waits in `input-required` until the
    /// application answers it (`runtime::client_tools`).
    #[cfg_attr(not(feature = "a2a"), allow(dead_code))]
    ClientTool { task: String, call: String },
}

/// The tool call a gate holds (see [`PendingKind::Human`]): a
/// `security.policies` `action: ask` verdict's, or — with `company` — the
/// User's gate a Company call opened (RFC 0047 §5.7).
#[derive(Debug, Clone)]
pub struct PolicyCall {
    pub tool: String,
    pub args: Value,
    /// The index of the rule that asked, for every message about it.
    pub rule: usize,
    /// What the rule said an unanswered gate becomes.
    pub on_timeout: crate::config::settings::PolicyAction,
    /// Set when the gate is the configured User's, not a rule's: only the
    /// User answers it, an operator who is not the User included, and an
    /// unanswered one refuses the call.
    pub company: Option<CompanyAsk>,
    /// The gates the call passed before this one asked: an approval runs it
    /// past them and this one, and every other check again.
    pub passed: Passed,
    /// For a Company's operation tool, the `company.api` call the gate asked
    /// about: the approved call is sent only while its arguments still make
    /// that call, so a description changed during the wait cannot send
    /// another request than the one approved.
    pub judged: Option<Value>,
    /// The gate is the enrolled person's consent (RFC 0044 §5.10).
    pub consent: bool,
}

/// What a Company gate asks about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanyAsk {
    /// The company entry the call goes to.
    pub company: String,
    /// The gate's kind: `cross_company`.
    pub kind: String,
    /// The issuers of the other Companies whose content the asking work
    /// holds.
    pub from: Vec<String>,
}

/// The gates a tool call has passed: a policy gate's addressee or the User
/// approved it, so that check is not made again when it runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Passed {
    pub policy: bool,
    pub company: bool,
    /// The person approved it (RFC 0044 §5.10).
    pub consent: bool,
}

impl Passed {
    /// These, and the gate `call` holds, approved.
    pub fn and(self, call: &PolicyCall) -> Passed {
        if call.consent {
            return Passed {
                consent: true,
                ..self
            };
        }
        match call.company {
            Some(_) => Passed {
                company: true,
                ..self
            },
            None => Passed {
                policy: true,
                ..self
            },
        }
    }
}

/// A queued root/conversation turn, waiting for a worker slot and for its
/// context to be free. One context runs at most one turn at a time, so turns
/// for the same conversation queue behind each other rather than interleaving
/// into the same history.
#[derive(Debug, Clone)]
pub struct TurnJob {
    pub ctx: String,
    /// The triggering inbox event (marked done when the turn completes).
    pub event: Option<String>,
    pub principal: Option<String>,
    /// The message appended to the context before the turn (already appended
    /// when `None`).
    pub message: Option<crate::context::Msg>,
    /// Skill references to preload.
    pub skills: Vec<String>,
    /// The user text (for preflight / knowledge retrieval).
    pub text: String,
    /// Preflight ran (or was not needed).
    pub preflight_done: bool,
    /// Knowledge auto-context ran (or was not needed).
    pub knowledge_done: bool,
    /// The retrieved knowledge block (system message) for this turn.
    pub knowledge: Option<String>,
    /// The message-hop depth this turn inherits (see `RunState::msg_depth`).
    /// A message from a person is depth 0; one a `message` step delivered
    /// carries that step's depth, and anything this turn starts inherits it.
    pub msg_depth: u32,
    /// A caller asked for this turn — over the A2A listener, or through the
    /// `message.send` of a turn it drives — so it may run only in a
    /// conversation that caller owns (an operator's in any). Work the
    /// runtime itself delivers — a `message` step, the prompt, a subagent or
    /// a timer acting for nobody — is not held to that: it is the instance
    /// talking to itself.
    pub owner_checked: bool,
    /// The route preflight chose for this message — a model under
    /// `intelligence.routes` the turn runs on instead of `roles.turn`
    /// (RFC 0046 §7). `None` (no preflight, no verdict, no route) runs it on
    /// `roles.turn`. It belongs to this job alone: the conversation's next
    /// message is routed by its own preflight.
    pub route: Option<String>,
    /// The turn's trace: its inbox event's, so the turn, its preflight and
    /// its knowledge retrieval are one span of the trace that delivered the
    /// message.
    pub trace: Option<TraceContext>,
    /// The Companies whose content the message's sender held: the
    /// conversation carries them from the message on (RFC 0047 §6.2).
    pub carries: crate::engine::run::Carries,
    /// The RFC 0043 session the message came through, when it did.
    pub session: Option<String>,
}

impl TurnJob {
    pub fn new(
        ctx: String,
        event: Option<String>,
        principal: Option<String>,
        message: Option<crate::context::Msg>,
        skills: Vec<String>,
        text: String,
    ) -> TurnJob {
        TurnJob {
            ctx,
            event,
            principal,
            message,
            skills,
            text,
            preflight_done: false,
            knowledge_done: false,
            knowledge: None,
            msg_depth: 0,
            owner_checked: false,
            route: None,
            trace: None,
            carries: Default::default(),
            session: None,
        }
    }
    /// The same job, acting through the session its message came through.
    pub fn through(mut self, session: Option<String>) -> TurnJob {
        self.session = session;
        self
    }
    /// The same job, carrying a delivered message's hop depth.
    pub fn at_depth(mut self, depth: u32) -> TurnJob {
        self.msg_depth = depth;
        self
    }
    /// The same job, marked as asked for by a caller who must own its
    /// conversation (or not).
    pub fn owner_checked(mut self, checked: bool) -> TurnJob {
        self.owner_checked = checked;
        self
    }
    /// The same job, its conversation to carry `carries` from the message
    /// on.
    pub fn carrying(mut self, carries: crate::engine::run::Carries) -> TurnJob {
        self.carries = carries;
        self
    }
    /// The same job, as a span of `trace`.
    pub fn in_trace(mut self, trace: Option<TraceContext>) -> TurnJob {
        self.trace = trace;
        self
    }
}

/// A subagent registry record, persisted as `subagent/<handle>` so a child's
/// identity and result outlive both the child and this process.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SubagentRecord {
    pub handle: String,
    pub instruction: String,
    pub mode: String,
    pub status: String,
    #[serde(default)]
    pub attempt: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// An instance child's latest answer to a `subagent.send`. Kept apart
    /// from `result`, which is the child's own report (`_instance.result`:
    /// the first one wins, and a `sync` spawn waits on it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<Value>,
    /// Which send `reply` answers, by the id that send's answer named to its
    /// caller — the A2A task of a `subagent.send` command, else the tool's
    /// `message_id` — so a client matches its own send.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    /// The request `reply` makes, when the child asks for an answer in a
    /// shape (A2A Structured Input, RFC 0059 §3.2): `{task, id, schema,
    /// text}`, what `subagent.send`'s `reply` answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_request: Option<Value>,
    /// The latest sends an A2A caller made, as (`message_id`, the A2A task
    /// id its answer named): what `reply_to` is said as. A few, newest last.
    #[serde(skip)]
    pub send_ids: std::collections::VecDeque<(String, String)>,
    /// The order of the send `reply` answers, among this process's sends: a
    /// late answer to an older send never takes the place of a newer one's.
    #[serde(skip)]
    pub reply_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<Value>,
    /// The principal this subagent works for: who may steer, read or kill it.
    /// `requested_by` names WHAT spawned it — a conversation, a run, another
    /// subagent — and any of those can be gone by the time someone asks, so
    /// the owner is recorded at spawn ([`inherited_principal`]); `None` is
    /// operator-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    /// The RFC 0043 session the work that spawned it acts through, when a
    /// signed-in person's does (RFC 0044 §5.12).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// The delegated servers it declares (its `servers` that are
    /// `grant: id_jag`): under a template's `subagents: inherit` it acts
    /// with its person's grant on these, and only these (RFC 0044 §5.12 F).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegated_servers: Vec<String>,
    /// Where the outside text this child carries entered: what the one that
    /// spawned it carried, and what every run or child that steered it with
    /// `subagent.send` did (`runtime::withhold`). On the record, so a
    /// spawner's run evicted or forgotten by a restart takes nothing with it.
    #[serde(default, skip_serializing_if = "crate::engine::run::Carries::is_empty")]
    pub carries: crate::engine::run::Carries,
    #[serde(default)]
    pub tokens: u64,
    #[serde(default)]
    pub created: u64,
    #[serde(default)]
    pub updated: u64,
    /// The payload (secret-free) for restore re-spawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
    /// Instance tier: what the child was spawned with (`params`, `mode`,
    /// `durable`; params name no secret), which a reload that recomposes its
    /// template starts the next one with (`Runtime::recompose_children`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spawn_args: Option<Value>,
    /// The span that spawned this child — the step's, the turn's, the run's:
    /// what the child's trace descends from, handed down again when it is
    /// restored, and what the supervisor's lines about it carry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<TraceContext>,
    /// The template this child was instantiated from, and its tier
    /// (`flat` | `instance`). A freeform spawn carries neither.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    /// A document agent's reporting line (RFC 0056): the agent its template
    /// is nested in. A label only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reports_to: Option<String>,
    /// Instance tier: the child daemon's pid, config path, A2A socket and
    /// (epoch-ms) retire-at deadline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
    /// Instance tier: the device and inode of the log file this parent
    /// opened for the child at its last spawn (`<dir>/log`). The child owns
    /// its directory, so a read of its log (`subagent.log`, the exit cause)
    /// takes the file at that path only while it is still this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_id: Option<super::subagent_log::LogId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retire_at: Option<u64>,
    /// Instance tier: set when retirement began (SIGTERM sent); the tick
    /// escalates to SIGKILL after the drain window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retiring_since: Option<u64>,
    /// Durability class (default true). `false` ⇒ the record is memory-only:
    /// never persisted, never restore-respawned — the fast path for throwaway
    /// workers. Restored records (all persisted by construction) default true.
    #[serde(default = "record_durable_default")]
    pub durable: bool,
    #[serde(skip)]
    pub node: Option<NodeId>,
    /// `subagent.kill` closed this record while its process ran: it stays
    /// `cancelled` with the kill's reason, whatever the process reports or
    /// however it exits after. Not stored: a restart finds the record
    /// terminal.
    #[serde(skip)]
    pub killed: bool,
    #[serde(skip)]
    pub dirty: bool,
}

fn record_durable_default() -> bool {
    true
}

/// The instruction in force. `version` increments on every change, so a
/// consumer can tell a re-read from a genuinely new instruction.
#[derive(Debug, Clone)]
pub struct Instruction {
    pub text: String,
    pub source: &'static str,
    pub uri: Option<String>,
    pub server: Option<String>,
    pub version: u64,
    /// The registry version this text came from (`md.instruction/versionId`,
    /// RFC-0028 §3.3) — `None` for sources that are not a versioned registry.
    pub version_id: Option<String>,
    /// The delivered-content digest the registry attested
    /// (`md.instruction/deliveredDigest`).
    pub delivered_digest: Option<String>,
    /// The registry's id of the document (`ins_…`), when it was read from an
    /// `instruction://<id>[@ref]` uri: its `md.instruction/canonical` with
    /// the scheme taken off, as the bindings report names it
    /// ([`instruction_id_of`]), else the uri's own `<id>`.
    pub id: Option<String>,
}

/// The registry id an `instruction://<id>[@ref]` canonical or uri names: the
/// scheme and any `@ref` taken off. A value without the scheme is taken as it
/// is, as the bindings report always took a canonical.
pub(crate) fn instruction_id_of(canonical: &str) -> String {
    let id = canonical
        .strip_prefix("instruction://")
        .unwrap_or(canonical);
    id.split(['@', '?', '#']).next().unwrap_or(id).to_string()
}

impl Instruction {
    /// Where to re-read THIS instruction from: the server that served it
    /// (`mcp://<server>/<uri>`), never whichever connected server happens to
    /// answer the same uri. A bare uri fans out to every server, so once the
    /// serving registry died an unrelated server — or a mirror holding an older
    /// signed copy — would confirm freshness for it. `oci://` and a uri with no
    /// serving server recorded stay as they are; static text has none.
    ///
    /// The one derivation the freshness poll, the notification re-read and the
    /// `instruction.subscribe` tool all use.
    pub(crate) fn source_ref(&self) -> Option<String> {
        let uri = self.uri.as_deref()?;
        Some(match &self.server {
            Some(s) => format!("mcp://{s}/{uri}"),
            None => uri.to_string(),
        })
    }

    /// What the `instruction.subscribe` tool follows: the `uri` its caller
    /// named, else [`Self::source_ref`] — the serving server, not a bare uri
    /// any connected server would answer.
    pub(crate) fn subscribe_target(&self, args: &serde_json::Value) -> Option<String> {
        args.get("uri")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
            .or_else(|| self.source_ref())
    }
}

/// Counters for status/reports.
#[derive(Debug, Default, Clone)]
pub struct Counters {
    pub turns: u64,
    pub tool_calls: u64,
    pub runs_started: u64,
    pub runs_finished: u64,
    pub inbox_processed: u64,
    pub tokens_in: u64,
    pub tokens_out: u64,
}

pub struct Runtime {
    /// Resource pressure (disk headroom, cgroup memory): consulted at every
    /// ADMISSION gate — start-node firing, webhook accept, `workflow.run`,
    /// turn dispatch, subagent spawn — never on work already in flight.
    pub(crate) pressure: std::sync::Arc<super::pressure::Pressure>,
    /// The last level the tick reported, so transitions log exactly once.
    pub(crate) pressure_seen: super::pressure::Level,
    /// A step reached a terminal state since the last scheduling pass — its
    /// dependents may be ready NOW (the same-iteration re-schedule fixpoint).
    pub(crate) resched: bool,
    /// Reaps already deferred once for frame ordering (by pid) — see
    /// [`Runtime::on_reaped`].
    pub(crate) reap_deferred: std::collections::HashSet<i32>,
    /// Outbound token buckets for steps that declare `rate:`, keyed like the
    /// breaker (`workflow/unscoped-step`). In-memory on purpose: a rate is a
    /// statement about LIVE traffic, and a restart briefly refilling the burst
    /// is harmless where a durable bucket would be bookkeeping for its own
    /// sake. The paired f64 is the window seconds, for computing the wait.
    pub(crate) step_rates:
        std::collections::HashMap<String, (crate::supervisor::tree::TokenBucket, f64, u32)>,
    pub(crate) settings: Settings,
    /// The merged document the settings came from (restart-only diff base).
    pub(crate) settings_doc: Value,
    /// The invocation (for reload).
    pub(crate) args: Vec<String>,
    pub(crate) env: Vec<(String, String)>,
    /// Workflow definitions pinned by live runs after a reload (hash → definition).
    pub(crate) pinned: BTreeMap<String, std::sync::Arc<Workflow>>,
    /// Retired definitions still owning live runs (`runtime::retire`), by hash.
    pub(crate) retiring: BTreeMap<String, super::retire::Retiring>,
    /// Definition hashes whose durable pin was written this life (one write
    /// per version; see `retire::ensure_pin`).
    pub(crate) pin_written: std::collections::HashSet<String>,
    /// The last payload per signal name (for `await`/`wait condition` views).
    pub(crate) recent_signals: BTreeMap<String, Value>,
    /// Memoized `memory.<key>` references per definition content hash: the
    /// scan walks the whole definition and `run_data` runs per step.
    pub(crate) memory_keys: std::collections::HashMap<String, Vec<String>>,
    /// An `emit` appended since the last stream poll (same-iteration wake).
    pub(crate) stream_dirty: bool,
    /// Stream consumers (`workflow.node`) that are held — their offered event
    /// was refused, or could not be read — and the line that said why, so a
    /// consumer that offers the same event every pass writes it once, not
    /// once per tick. In memory: after a restart the first refusal is worth
    /// saying again.
    pub(crate) start_held: std::collections::HashMap<String, &'static str>,
    pub(crate) log: Logger,
    pub(crate) instance: String,
    pub(crate) run_id: String,
    /// Shared, so the supervisor's Company Sessions keep the User's records
    /// from the threads that open them (`companies::user_id`).
    pub(crate) durable: Arc<Durable>,
    /// The hash-chained audit log (`observability.audit.chain`), when set:
    /// every audit record is appended to it.
    pub(crate) audit_chain: Option<Arc<crate::obs::chain::Chain>>,
    pub(crate) mcp: BTreeMap<String, Arc<McpClient>>,
    /// The Personal Agent at the declared Companies (RFC 0047): `None` when
    /// none is declared.
    #[cfg(feature = "companies")]
    pub(crate) companies: Option<Arc<crate::companies::Supervisor>>,
    /// Acting for the enrolled person at delegated servers (RFC 0044).
    #[cfg(feature = "xaa")]
    pub(crate) delegation: Option<Arc<crate::delegation::Delegation>>,
    /// What both rails charged each allowance (RFC 0057): the Company
    /// operations' charges, and through the x402 ledger its payments.
    pub(crate) spending: Arc<crate::spending::Spending>,
    /// When the spending ledger was last swept.
    pub(crate) spending_swept_ms: u64,
    /// The spend policy, the wallets and the ledger (RFC 0049): `None`
    /// when no payment is configured.
    #[cfg(feature = "x402")]
    pub(crate) payments: Option<Arc<crate::payments::Payments>>,
    /// The payments waiting for the approver, by gate. In memory: a restart
    /// ends each step that waited, nothing paid.
    #[cfg(feature = "x402")]
    pub(crate) payment_gates: BTreeMap<String, super::payments::Gate>,
    /// The tasks of the gates closed lately, to refuse a late answer.
    #[cfg(feature = "x402")]
    pub(crate) payment_closed: std::collections::VecDeque<String>,
    /// When the ledger was last swept.
    #[cfg(feature = "x402")]
    pub(crate) payments_swept_ms: u64,
    /// `payment-rejected` messages still on their way to the A2A peers that
    /// asked to be paid: an idle exit waits for them, as it waits for a
    /// `forward:` push, so a job whose payment was refused does not exit
    /// before the peer is told.
    #[cfg(feature = "x402")]
    pub(crate) payment_rejections: Arc<std::sync::atomic::AtomicUsize>,
    /// The inbound-token verifier the A2A listener and the webhook surface
    /// share (RFC 0044 §5.9), when `a2a.inbound_tokens` names an issuer.
    #[cfg(all(feature = "a2a", feature = "oauth"))]
    pub(crate) inbound: Option<Arc<crate::a2a::inbound::Inbound>>,
    /// The WIMSE verifier the A2A listener and the webhook surface share
    /// (RFC 0060 §5), when `wimse:` names trust domains or an identity.
    #[cfg(feature = "wimse")]
    pub(crate) wimse: Option<Arc<crate::wimse::inbound::Verifier>>,
    /// The person's open consent gates, by id.
    #[cfg(feature = "xaa")]
    pub(crate) consents: BTreeMap<String, super::delegated::ConsentGate>,
    /// The specs of workflow steps the person approved, by `run/step`, until
    /// the step runs again (`delegated::approved_spec`). In memory: a
    /// restart asks again.
    #[cfg(feature = "xaa")]
    pub(crate) consented_steps: BTreeMap<String, serde_json::Map<String, serde_json::Value>>,
    /// The first uses the person approved of a `once_per: run_tool` rule,
    /// by `unit|tool|rule`, with when and what they are bound to
    /// (`delegated::once_key`). In memory and in the store under their
    /// unit: a restart keeps them.
    #[cfg(feature = "xaa")]
    pub(crate) consented_once: BTreeMap<String, (u64, String)>,
    /// When the store's first-use records were last swept (0: not yet).
    #[cfg(feature = "xaa")]
    pub(crate) once_swept_ms: u64,
    /// When each person's recent consent gates opened, for
    /// `identity.delegation.consent_per_minute`.
    #[cfg(feature = "xaa")]
    pub(crate) consents_asked: BTreeMap<String, std::collections::VecDeque<u64>>,
    /// Starts held until their caller signs in, by task (RFC 0044 §5.4
    /// Door 2). In memory: a restart fails the task.
    #[cfg(all(feature = "xaa", feature = "a2a"))]
    pub(crate) held_starts: BTreeMap<String, super::admission::HeldStart>,
    /// When each principal was last offered an admission sign-in.
    #[cfg(all(feature = "xaa", feature = "a2a"))]
    pub(crate) admission_offers: BTreeMap<String, Vec<u64>>,
    /// The connections waiting on a person's answer to a delegated server's
    /// elicitation, by gate.
    #[cfg(feature = "xaa")]
    pub(crate) elicits: BTreeMap<String, super::delegated::ElicitWait>,
    /// The Company sign-ins in progress, by id (`runtime::company_sign_in`).
    /// In memory: a sign-in does not outlive the process that started it.
    #[cfg(feature = "companies")]
    pub(crate) company_sign_ins: BTreeMap<String, super::company_sign_in::SignInTrack>,
    /// The confirms of Companies' operations in progress, by id
    /// (`runtime::company_operations`). In memory, like the sign-ins.
    #[cfg(feature = "companies")]
    pub(crate) company_operations: BTreeMap<String, super::company_operations::OperationTrack>,
    /// The User's Direct Conversations, asked about or relayed, by id
    /// (`runtime::company_direct`): a relay a restart finds on its task is
    /// tracked again.
    #[cfg(feature = "companies")]
    pub(crate) company_directs: BTreeMap<String, super::company_direct::DirectTrack>,
    pub(crate) mcp_specs: BTreeMap<String, crate::config::McpServerSpec>,
    /// Per server, the subscriptions an owner wants and the live connection
    /// does not hold after a failure that may pass, and when to ask again
    /// ([`Runtime::retry_subscribe`]). In memory: a restart subscribes every
    /// owner again anyway.
    pub(crate) resubscribe_retry: BTreeMap<String, super::SubscribeRetry>,
    /// MCP Events bindings (RFC 0045).
    #[cfg(feature = "mcp-events")]
    pub(crate) mcp_events: super::mcp_events::Events,
    /// The MCP tasks the supervisor follows (RFC 0050).
    pub(crate) mcp_tasks: super::mcp_tasks::Tasks,
    /// Servers down at boot, probed until they answer (`runtime::join`).
    pub(crate) joining: super::join::Joining,
    /// The sign-ins to MCP servers dialed on use, by server (RFC 0055 §4.3).
    pub(crate) mcp_sign_ins: BTreeMap<String, super::mcp_sign_in::McpSignIn>,
    /// Registry servers: as resolved, made at run time, refused (RFC 0055).
    pub(crate) registries: super::registries::State,
    /// When [`Runtime::release_unowned_subscriptions`] next looks.
    pub(crate) release_due_ms: u64,
    pub(crate) registry: Registry,
    pub(crate) contexts: Contexts,
    pub(crate) memory: Memory,
    pub(crate) artifacts: Artifacts,
    pub(crate) skills: skills::Catalogue,
    pub(crate) governor: Governor,
    /// Per-principal budgets, indexed by principal id when one is first seen.
    /// `a2a.principals[].quotas` parsed and validated for a long time without
    /// anything reading it; this is the budget's reader. (The rate is
    /// admission, and the listener applies it.)
    pub(crate) principal_budgets: BTreeMap<String, crate::config::settings::Budget>,
    /// Labels an id acts under, for `_meta` and audit.
    pub(crate) principal_labels: BTreeMap<String, BTreeMap<String, String>>,
    /// Every resolved caller as last seen, by principal id. A turn or a run
    /// carries only the id of whoever it works for, so this is how the
    /// model's tools recover that caller's role and grants. Keyed on the id
    /// alone — never on a credential or session — so one principal's several
    /// sessions are one owner, and what it owns outlives a re-login.
    pub(crate) principal_index: BTreeMap<String, crate::a2a::Principal>,
    pub(crate) workflows: BTreeMap<String, std::sync::Arc<Workflow>>,
    /// name → the source that defines it, for every workflow the
    /// configuration defines. Replaced whole by each install that succeeds,
    /// so it follows the configuration across reloads. `workflow.create`,
    /// `update` and `delete` refuse these names: the next load would put the
    /// configured definition back, and a change reported as made would be
    /// undone without a word.
    pub(crate) configured_workflows: std::collections::HashMap<String, String>,
    pub(crate) runs: BTreeMap<String, RunState>,
    pub(crate) children: Children,
    pub(crate) timers: Timers,
    pub(crate) events_rx: Receiver<Event>,
    pub(crate) events_tx: Sender<Event>,
    /// The bindings report's worker (`binding_report`).
    pub(crate) binding_reports: super::binding_report::Reports,
    pub(crate) reap_rx: Receiver<Reaped>,
    pub(crate) pending: Vec<PendingTool>,
    pub(crate) turn_queue: VecDeque<TurnJob>,
    /// Turn jobs parked while their preflight think / knowledge retrieval runs.
    pub(crate) staged_turns: BTreeMap<u64, TurnJob>,
    pub(crate) inbox_queue: VecDeque<InboxEvent>,
    pub(crate) subagents: BTreeMap<String, SubagentRecord>,
    pub(crate) instruction: Instruction,
    pub(crate) job_shape: bool,
    /// `emit … forward:` pushes still on the wire. The push runs on its own
    /// thread so a slow receiver never holds the loop, but the idle exit must
    /// still wait for it: a job-shaped instance exits the moment its run is
    /// terminal, and a process exit kills a detached thread mid-dial — the
    /// last emit's forward was lost whenever the dial was slower than the
    /// final checkpoint. Each push is bounded by its own deadline, so the
    /// wait is too.
    pub(crate) forwards_in_flight: Arc<std::sync::atomic::AtomicUsize>,
    pub(crate) exit: Option<i32>,
    pub(crate) draining: bool,
    /// The lifetime token ceiling has tripped and its policy has been applied.
    /// Latched so a ceiling every subsequent admission also trips does not
    /// re-log or re-drain.
    pub(crate) lifetime_spent: bool,
    /// Operator-held (admin.pause): intake continues; no new turns dispatch and
    /// no steps schedule until admin.resume. Reversible, unlike drain.
    pub(crate) paused: bool,
    pub(crate) drain_started: Option<Instant>,
    pub(crate) drain_reason: String,
    /// The drain had to stop work that was still running: its timeout passed,
    /// a second signal came, or an exit was asked for (`runtime::drain`).
    pub(crate) drain_forced: bool,
    /// Instance-tier children the drain asked to drain themselves, and whether
    /// its force has killed each since. One that then exits is parked for the
    /// next life rather than closed.
    pub(crate) drain_instances: BTreeMap<String, bool>,
    /// Durable instance children a restart found whose previous life's
    /// process still holds their state, each respawned once it lets go
    /// (`runtime::instances`).
    pub(crate) respawn_waits: BTreeMap<String, super::instances::RespawnWait>,
    /// Singleton instance children a reload retired because their template's
    /// composition changed, by handle, with the template each is started
    /// again from once it exits (`Runtime::recompose_children`).
    pub(crate) recomposing: BTreeMap<String, String>,
    /// The definition hash each `once` start last fired under in this
    /// process's life, by (workflow, start node): arming the same
    /// definition again — a resume, a `workflow.create` or
    /// `workflow.update` of it unchanged — does not fire it a second time,
    /// `policy: always` included; installing another definition does, even
    /// one that fired earlier (A, then B, then A fires each time)
    /// (`Runtime::arm_workflows_named`).
    pub(crate) once_fired: BTreeMap<(String, String), String>,
    /// The directory of this process's own that its non-durable instance
    /// children live in, made at the first of them and removed with the
    /// runtime (`runtime::instances`).
    pub(crate) private_instances: Option<super::instances::PrivateDir>,
    /// Where the listener serves the connections instance children open
    /// through the channels they are handed at spawn (`a2a::channel`), once
    /// it is up: a child respawned before it has its connections held. A
    /// build without a listener hands its children no channel.
    #[cfg_attr(not(feature = "a2a"), allow(dead_code))]
    pub(crate) instance_doors: std::sync::Arc<super::instances::DoorSlot>,
    /// The followers of `subagent.send` to instance children: one per child
    /// at most, [`super::instances::FOLLOWERS_MAX`] across the process.
    #[cfg(feature = "a2a")]
    pub(crate) instance_followers: super::instances::Followers,
    /// When this runtime last read its durable instance children's spend
    /// (epoch ms; `runtime::instances`).
    pub(crate) instances_metered_at: u64,
    /// What the drain stopped and left for the next life.
    pub(crate) drain_left: super::drain::Left,
    pub(crate) idle_since: Option<Instant>,
    /// The intelligence connections — the top-level one and each provider —
    /// with their credentials resolved. Models are not here: they resolve
    /// against the live settings at each call ([`Runtime::intel_config`]).
    pub(crate) intel: super::intel::Conns,
    /// The process's trace: what lines and requests that belong to no unit of
    /// work carry. Each unit has its own ([`crate::obs::trace`]).
    pub(crate) trace: TraceContext,
    pub(crate) started: Instant,
    pub(crate) seq: u64,
    /// Minted once per process, so a key made of counters that begin again
    /// in every process — turn ids, a child's request ids — is this life's
    /// alone. Not the run id, which an operator may pin across lives.
    pub(crate) process_nonce: String,
    pub(crate) counters: Counters,
    /// Why the tool call being executed was refused, when it was: the code
    /// [`Runtime::refuse_call`] set, read back where the call is answered so the
    /// worker's `tool.result` says it (`refused`). Set and taken within one
    /// synchronous dispatch.
    pub(crate) refusal: Option<&'static str>,
    /// The `once`-started run(s) whose finish decides a job's exit code.
    pub(crate) job_runs: Vec<String>,
    /// Steps executing on executor threads (`run/step` → started).
    pub(crate) executing: BTreeMap<String, Instant>,
    pub(crate) last_manifest_flush: Instant,
    /// When [`Runtime::shape_gauges`] last walked the live state.
    #[cfg(feature = "metrics")]
    pub(crate) shape_at: Option<Instant>,
    /// Unix-ms a goal LLM judge was dispatched (so overlapping checks don't spawn
    /// duplicate judges); `None` = none in flight.
    pub(crate) goal_judge_at: Option<u64>,
    /// The §7.7 freshness deadline (unix-ms): a signed instruction source's
    /// authorization must be re-read before this, or the runtime refuses NEW
    /// work. `None` = no freshness watch armed.
    pub(crate) freshness_deadline_ms: Option<u64>,
    /// True when a signed instruction source has gone STALE past its freshness
    /// deadline (§7.7 rule 2): new autonomous work is refused; live work drains.
    /// A successful re-read clears it.
    pub(crate) freshness_frozen: bool,
    /// The machinery of the document a resource instruction was last read
    /// as — what every config load folds (`cfg::load_with`); `None` when it
    /// carries none.
    pub(crate) served_machinery: Option<super::ServedMachinery>,
    /// The digest of the served machinery the running settings were loaded
    /// with; `None` when they fold none.
    pub(crate) machinery_in_force: Option<String>,
    /// The digest last acted on — a reload asked for, or `pending` said — so
    /// one version is acted on once, and a refused one is not retried on
    /// every re-read.
    pub(crate) machinery_noted: Option<String>,
    /// A staged reload the served machinery asked for, run at the loop's
    /// signal check (trigger `instruction`).
    pub(crate) machinery_reload: bool,
    /// The instruction has not been read yet: its first read applies its
    /// machinery whatever `agent.instruction.machinery` says.
    pub(crate) machinery_first_read: bool,
    /// Durable A2A tasks, keyed by task id.
    #[cfg(feature = "a2a")]
    pub(crate) tasks: BTreeMap<String, crate::a2a::Task>,
    /// Inbox-event id → the A2A task it answers (a conversation turn).
    #[cfg(feature = "a2a")]
    pub(crate) event_to_task: BTreeMap<String, String>,
    /// The A2UI surfaces agentd painted, by conversation, then surface id
    /// (RFC 0059 §5): what a later message to one is checked against.
    #[cfg(feature = "a2a")]
    pub(crate) a2ui_surfaces: std::collections::HashMap<String, crate::a2ui::Surfaces>,
    /// When each of those surfaces was last painted (or deleted), for a
    /// transport that repaints the ones a run touched.
    #[cfg(feature = "a2a")]
    pub(crate) a2ui_painted: std::collections::HashMap<String, BTreeMap<String, u64>>,
    /// The tasks with an agent-function call still unanswered (RFC 0059
    /// §5.3): what the tick holds to their deadlines.
    #[cfg(feature = "a2a")]
    pub(crate) a2ui_call_tasks: std::collections::BTreeSet<String>,
    /// The operations of each conversation's latest shared-state revisions
    /// (RFC 0059 §4.4, `runtime::ui_state`), for a transport's deltas.
    pub(crate) ui_state_log:
        std::collections::HashMap<String, std::collections::VecDeque<super::ui_state::Revision>>,
    /// When the tick last applied `store.retention.tasks` (see
    /// `Runtime::sweep_terminal_tasks`): the sweep is rate-limited, because the
    /// tick that calls it can run many scheduling passes a second.
    #[cfg(feature = "a2a")]
    pub(crate) tasks_swept: Instant,
    /// The webhook idempotency-marker sweep (see
    /// `Runtime::sweep_idem_markers`).
    #[cfg(feature = "a2a")]
    pub(crate) idem_sweep: super::webhooks::IdemSweep,
    /// Each non-operator's `contextId`s, bound to the conversations they name
    /// (see `runtime::conversations`). Rebuilt from the tasks and contexts at
    /// restore.
    #[cfg(feature = "a2a")]
    pub(crate) conv_index: super::conversations::ConversationIndex,
    /// The observation feed. `None` means the feed is off.
    #[cfg(feature = "a2a")]
    pub(crate) a2a_feed: Option<std::sync::Arc<super::a2a_server::SharedFeed>>,
    /// The id the listener reserved for the task the request being served will
    /// create. Taken by the first `task_create` of that request, and cleared
    /// after it — an id belongs to one request only.
    #[cfg(feature = "a2a")]
    pub(crate) reserved_task_id: Option<String>,
    /// The extensions the request being served activated; `NONE` between
    /// requests. A task's annotations are projected only while it holds
    /// task-annotations.
    #[cfg(feature = "a2a")]
    pub(crate) a2a_active: super::surface::Active,
    /// The span the W3C headers of the request being served named; `None`
    /// between requests. The unit of work the request starts continues it.
    #[cfg(feature = "a2a")]
    pub(crate) a2a_trace: Option<TraceContext>,
    /// The span of the request being served when its work is done within
    /// it — a command answered at once — which is the request's SERVER span.
    #[cfg(feature = "a2a")]
    pub(crate) a2a_span: Option<TraceContext>,
    /// The door the request being served came in by — `a2a`, or `agui`
    /// for the AG-UI door (RFC 0059 §4.5) — which a routed run's trigger
    /// names. `a2a` between requests.
    #[cfg(feature = "a2a")]
    pub(crate) a2a_transport: &'static str,
    /// Where a task transition is published so A2A subscribers see it.
    #[cfg(feature = "a2a")]
    pub(crate) a2a_sink: Option<std::sync::Arc<crate::a2a::ports::StreamSink>>,
    /// The live listener, its bridge (so a reload can swap rebuilt principal
    /// rules — and the posture with them — in), its CORS allowlist and the URL
    /// it is published at. Held while serving: dropping it stops the listener.
    #[cfg(feature = "a2a")]
    pub(crate) a2a_serving: Option<super::a2a_server::A2aServing>,
    /// The webhook listener's handler, so a reload can swap rebuilt routes in.
    #[cfg(feature = "a2a")]
    pub(crate) webhook_handler: Option<std::sync::Arc<super::webhooks::WebhookHandler>>,
    /// Live per-unit activity, keyed by child node id.
    pub(crate) activity: BTreeMap<u64, super::activity::Activity>,
    /// Each model call's tokens as it is made, for the work it was made for
    /// (RFC 0059 §4.2): what an AG-UI run reports as its usage.
    pub(crate) usage_ledger: super::run_usage::UsageLedger,
    /// The newest root-context reply, so a `--prompt` job can print its answer
    /// (a prompt runs as a turn, not as a `once` run with an output).
    pub(crate) last_root_reply: Option<String>,
    /// The exit code the root context's turns came to, when one did not
    /// complete: a `--prompt` job has no `once` run to read its code from.
    pub(crate) root_turn_exit: Option<i32>,
    /// Per-item marks behind the feed's section diffing (`feed_tick`): the
    /// item's fingerprint, its kind and who may see it — the last two so its
    /// departure reaches exactly the principals its updates did.
    #[cfg(feature = "a2a")]
    pub(crate) feed_marks: BTreeMap<String, (u64, &'static str, super::a2a_server::FeedVis)>,
    /// The `observability.status_values` last resolved: when, for which keys,
    /// and to what. `status` and the feed's status item both publish them, so
    /// without it a client polling `status` would be a store read per key per
    /// poll. Behind a lock only because the status view is built from `&self`.
    pub(crate) status_values_cache: std::sync::Mutex<Option<(Instant, Vec<String>, Value)>>,
    /// What a reader holding a leg less was handed whole and has not yet
    /// had written onto its own record: each run or child, and what it now
    /// carries (`withhold`). A read is answered from `&self`, so the record
    /// is written by [`Runtime::settle_read_flows`] at the next checkpoint,
    /// before it is persisted — and read through here until then, so nothing
    /// is judged without it.
    pub(crate) read_flows:
        std::sync::Mutex<Vec<(super::withhold::Reader, crate::engine::run::Carries)>>,
    /// The last section-diff pass (rate-limits `feed_tick`).
    #[cfg(feature = "a2a")]
    pub(crate) feed_last: Instant,
    /// The `wait: {on: webhook}` await-callback registry, shared with the webhook
    /// listener threads.
    #[cfg(feature = "a2a")]
    pub(crate) webhook_callbacks: super::webhooks::SharedCallbacks,
    /// Pending `respond: sync` webhook replies, keyed by the run id they await.
    #[cfg(feature = "a2a")]
    pub(crate) webhook_sync: std::collections::HashMap<
        String,
        std::sync::mpsc::SyncSender<super::webhooks::WebhookReply>,
    >,
}

impl Runtime {
    /// A fresh id (turn ids, handles).
    /// The deployment's default durability class for work (runs + subagent
    /// records): `store.durability.work: ephemeral` ⇒ false.
    pub(crate) fn work_durable_default(&self) -> bool {
        !matches!(
            self.settings.store.durability.work,
            Some(crate::config::settings::WorkDurability::Ephemeral)
        )
    }

    pub(crate) fn next_id(&mut self, prefix: &str) -> String {
        self.seq += 1;
        format!("{prefix}-{}", self.seq)
    }

    // ---- the loop ----------------------------------------------------------

    /// Run until exit. Returns the process exit code.
    pub fn run_loop(&mut self) -> i32 {
        // A slow boot is not a stall: stalls count from here, and once
        // `proc.ready` is said they do.
        crate::obs::health::loop_started();
        self.log.info("proc.ready", json!({"instance": self.instance, "job_shape": self.job_shape, "workflows": self.workflows.len(), "runs": self.runs.len(), "inbox_pending": self.inbox_queue.len()}));
        loop {
            crate::obs::health::tick();
            // Pressure transitions are logged HERE, once per change, so the
            // per-request gates can refuse silently instead of each writing its
            // own line per refusal — under real pressure that would be a log
            // flood on top of a disk that is already full.
            {
                let level = self.pressure.level();
                if level != self.pressure_seen {
                    let free = self
                        .pressure
                        .disk_free
                        .load(std::sync::atomic::Ordering::Relaxed);
                    let detail = json!({
                        "level": level.as_str(),
                        "cause": self.pressure.cause(),
                        "disk_free_bytes": if free == u64::MAX { Value::Null } else { json!(free) },
                    });
                    match level {
                        super::pressure::Level::Ok => self.log.info("pressure.cleared", detail),
                        super::pressure::Level::Warn => self.log.warn("pressure.warn", detail),
                        super::pressure::Level::Shed => self.log.warn("pressure.shed", detail),
                    }
                    self.pressure_seen = level;
                }
            }
            // 1. Child frames.
            // (child frames arrive as Event::Child on the main channel — they
            // wake the parked loop instead of waiting for the tick)
            // 2. Reaped children.
            let _ = crate::signals::take_child_exit();
            crate::supervisor::reaper::reap_and_dispatch();
            while let Ok(r) = self.reap_rx.try_recv() {
                self.on_reaped(r);
            }
            // 3. Executor / internal events.
            while let Ok(ev) = self.events_rx.try_recv() {
                self.on_event(ev);
            }
            // 3.5. Retiring workflows whose drain deadline passed.
            self.retire_tick();
            // 3.6. Webhook idempotency markers past their TTL (rate-limited).
            #[cfg(feature = "a2a")]
            self.sweep_idem_markers();
            // 3.65. Agent-function calls whose time is up.
            #[cfg(feature = "a2a")]
            self.a2ui_functions_tick();
            // 3.7. First-use approvals no unit can use any more (hourly).
            #[cfg(feature = "xaa")]
            self.sweep_once();
            // 4. Timers.
            let now = now_ms();
            for t in self.timers.fire(&self.durable, now) {
                self.on_timer(t);
            }
            // 4.9. The daemon's own events, queued by the tap since the last
            // tick, become appends — so a tripped breaker or a shed admission
            // can start a run. Done BEFORE the inbox and the start poll so
            // this tick's consumers see this tick's telemetry.
            self.drain_runtime_events();
            // 5. The inbox.
            self.process_inbox();
            // 6. Start nodes + runs (+ suspended waits).
            self.poll_starts();
            self.poll_stream_starts();
            // Joins consume the same stream, so they advance in the same pass —
            // and their window sweep runs every tick, which is what makes an
            // `on_timeout: fire_partial` escalation fire on time rather than on
            // the next event to arrive.
            self.poll_correlate_starts();
            // Runs parked on the log resolve in the same pass that advances
            // consumers, so a produce→wait hop costs a tick, not a timeout.
            self.poll_event_waits();
            self.poll_waits();
            self.schedule_runs();
            // Inline steps (assign/map/template/switch…) complete synchronously
            // inside that pass, which makes their dependents ready NOW — without
            // this fixpoint a pure data pipeline advanced ONE step per 200 ms
            // tick (measured: 200 chained assigns = 42 s; with it, milliseconds).
            // Bounded for the loop's honesty: effectful steps complete via
            // events, so only inline chains re-enter here, and `limits.run.steps`
            // already caps how long one can be.
            let mut passes = 0;
            while std::mem::take(&mut self.resched) && passes < 1024 {
                self.schedule_runs();
                passes += 1;
            }
            // 6.6. Streams appended in this iteration fire their consumers
            // NOW: a same-process produce->consume pipeline advances at
            // engine speed instead of paying the tick park per hop. Bounded
            // like the fixpoint; an emit inside a fired consumer re-enters
            // here, and `limits.run.steps` caps how deep that can go.
            let mut stream_rounds = 0;
            while std::mem::take(&mut self.stream_dirty) && stream_rounds < 64 {
                self.poll_stream_starts();
                self.poll_correlate_starts();
                // A run parked on the log is a consumer too: without this, a
                // saga whose awaited event was emitted by a step in this very
                // iteration would park until the next tick.
                self.poll_event_waits();
                self.schedule_runs();
                let mut passes = 0;
                while std::mem::take(&mut self.resched) && passes < 1024 {
                    self.schedule_runs();
                    passes += 1;
                }
                stream_rounds += 1;
            }
            // 7. Turns.
            self.dispatch_turns();
            // 8. Pending waits + MCP notifications.
            self.poll_pending();
            self.poll_mcp_sign_ins();
            #[cfg(feature = "companies")]
            self.poll_company_sign_ins();
            #[cfg(feature = "companies")]
            self.poll_company_gates();
            #[cfg(feature = "xaa")]
            self.delegation_tick();
            #[cfg(feature = "x402")]
            self.payments_tick();
            self.spending_tick();
            self.poll_mcp_notifications();
            #[cfg(feature = "mcp-events")]
            self.events_tick();
            self.mcp_tasks_tick();
            self.join_tick();
            // 9. Children maintenance.
            for (node, health) in self.children.tick() {
                self.on_unhealthy_child(node, health);
            }
            // 9a. The kill ladder of each child a `subagent.kill` stopped. A
            // drain climbs every ladder itself, its force included.
            if !self.draining {
                let signalled = self.children.drive_stops(false);
                self.log_kill_escalations(&signalled);
            }
            // 9b. Instance-tier children: ttl retirement, plus the
            // SIGTERM→SIGKILL escalation for children that ignored the drain.
            self.instances_tick();
            // 9c. The AAuth agent token every child is handed, refreshed in
            // the background before it stops being good.
            #[cfg(feature = "aauth")]
            crate::aauth::keep_fresh();
            // 10. Checkpoints + the point-in-time observability gauges.
            self.checkpoint(false);
            crate::obs::metrics::set_inbox_pending(self.inbox_queue.len() as u64);
            crate::obs::metrics::set_context_tokens(self.contexts.max_est_tokens());
            {
                let free = self
                    .pressure
                    .disk_free
                    .load(std::sync::atomic::Ordering::Relaxed);
                crate::obs::metrics::set_pressure(
                    self.pressure_seen as u64,
                    (free != u64::MAX).then_some(free),
                );
                crate::obs::metrics::set_work_backlog(
                    self.runs
                        .values()
                        .filter(|r| !r.status.is_terminal())
                        .count() as u64,
                    self.turn_queue.len() as u64,
                );
            }
            #[cfg(feature = "metrics")]
            self.shape_gauges();
            // 10.5. The observation feed's section diff: publish
            // run/conversation/subagent/child/status deltas to attached display
            // clients. A no-op unless `a2a.events.enabled`; rate-limited inside.
            #[cfg(feature = "a2a")]
            self.feed_tick();
            // 11. Signals + lifecycle.
            self.check_signals();
            if let Some(code) = self.lifecycle_step() {
                self.shutdown(code);
                return code;
            }
            // 12. Wait for the next event, bounded by the tick or the nearest
            // imminent deadline (a timer, a schedule/loop start, a pending wait)
            // so time-based work fires promptly rather than at tick granularity.
            crate::signals::drain_wakeup();
            let wait = self.next_wake().min(TICK);
            match self.events_rx.recv_timeout(wait) {
                Ok(ev) => self.on_event(ev),
                Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => {}
            }
        }
    }

    /// The point-in-time gauges that need a walk over the live state: the
    /// subagent tree's shape, the reactive backlog, and the lifetime budget.
    ///
    /// The loop comes round after every batch of events, and the walk covers
    /// the whole inbox, every run and every subagent: under a backlog that is
    /// many walks a second on the one reactor thread. Once a tick is as fine
    /// as a gauge needs.
    #[cfg(feature = "metrics")]
    fn shape_gauges(&mut self) {
        if self.shape_at.is_some_and(|t| t.elapsed() < TICK) {
            return;
        }
        self.shape_at = Some(Instant::now());
        // A subagent's depth is its requester's plus one (a turn or a step
        // is 0), and its parent is the subagent that asked, if one did.
        let mut depth = 0;
        let mut siblings: BTreeMap<Option<&str>, u64> = BTreeMap::new();
        let live: Vec<&SubagentRecord> = self
            .subagents
            .values()
            .filter(|s| !is_terminal_status(&s.status))
            .collect();
        for s in &live {
            let by = s.requested_by.as_ref();
            depth = depth.max(by.and_then(|b| b["depth"].as_u64()).unwrap_or(0) + 1);
            *siblings
                .entry(by.and_then(|b| b["subagent"].as_str()))
                .or_default() += 1;
        }
        let breadth = siblings.values().copied().max().unwrap_or(0);
        crate::obs::metrics::set_tree_shape(live.len() as u64, depth, breadth);
        let running = self
            .runs
            .values()
            .filter(|r| r.status == RunStatus::Running)
            .count();
        let turns = self
            .children
            .count_kind(|k| matches!(k, ChildKind::RootTurn { .. }));
        let lag = self
            .inbox_queue
            .iter()
            .map(|e| e.ts)
            .min()
            .map_or(0, |ts| now_ms().saturating_sub(ts));
        let resources: usize = self.mcp.values().map(|c| c.subscribed().len()).sum();
        crate::obs::metrics::set_reactive_backlog((running + turns) as u64, lag, resources as u64);
        crate::obs::metrics::set_budget_tokens_remaining(self.governor.lifetime_remaining());
    }

    fn on_event(&mut self, ev: Event) {
        match ev {
            Event::Child(node, msg) => self.on_child_frame(node, msg),
            Event::Reaped(r) => self.on_reaped(r),
            Event::StepDone {
                run,
                step,
                output,
                is_error,
                error,
                tokens,
            } => self.on_step_done(&run, &step, output, is_error, error, tokens),
            Event::ToolDone {
                node,
                req,
                result,
                is_error,
            } => self.on_tool_done(node, req, result, is_error),
            Event::KnowledgeDone { job, block } => self.on_knowledge_done(job, block),
            Event::TimerFired { id, owner, payload } => self.on_timer(crate::state::TimerRecord {
                id,
                deadline_ms: now_ms(),
                owner,
                payload,
            }),
            Event::Inbox(ev) => self.inbox_queue.push_back(ev),
            #[cfg(feature = "a2a")]
            Event::A2a(req) => self.on_a2a_request(*req),
            #[cfg(feature = "a2a")]
            Event::Agui(req) => self.on_agui_request(*req),
            #[cfg(feature = "a2a")]
            Event::Webhook(req) => self.on_webhook_request(*req),
            Event::Background { id, result } if id == super::binding_report::BACKGROUND_ID => {
                self.on_binding_report(&result)
            }
            Event::Background { id, result } if id == "goal.judge" => {
                self.charge_judge("goal", &result);
                self.on_goal_judge(&result)
            }
            Event::Background { id, result }
                if id.starts_with(super::instances::INSTANCE_REPLY) =>
            {
                let handle = id.trim_start_matches(super::instances::INSTANCE_REPLY);
                self.on_instance_reply(handle, &result);
            }
            Event::Background { id, result } if id.starts_with("human.judge:") => {
                self.charge_judge("approve", &result);
                let ask = id.trim_start_matches("human.judge:").to_string();
                self.on_human_judge(&ask, &result);
            }
            Event::SubscribeRead {
                server,
                uri,
                content,
            } => self.on_subscribe_read(&server, &uri, content),
            #[cfg(feature = "mcp-events")]
            Event::McpEvents(done) => self.on_events_done(*done),
            #[cfg(feature = "mcp-events")]
            Event::McpEventHook(d) => self.events_hook_delivery(*d),
            Event::McpReachable(r) => self.on_mcp_reachable(*r),
            Event::McpSignIn { server, step } => self.on_mcp_sign_in(&server, step),
            Event::McpTask(n) => self.on_mcp_task(*n),
            Event::Read { into, carries } => self.read_into(into, &carries),
            #[cfg(feature = "xaa")]
            Event::Delegation(n) => self.on_delegation_note(*n),
            #[cfg(feature = "a2a")]
            Event::PeerAuth {
                run,
                step,
                peer,
                wait,
            } => self.peer_auth(&run, &step, &peer, wait),
            #[cfg(all(feature = "xaa", feature = "a2a"))]
            Event::DelegationSaid { task, said } => self.delegation_said(&task, said),
            #[cfg(all(feature = "xaa", feature = "a2a"))]
            Event::AdmissionSignedIn { task, result } => self.admission_signed_in(&task, result),
            #[cfg(all(feature = "xaa", feature = "a2a"))]
            Event::ConsentSignedIn { gate, result } => self.consent_signed_in(&gate, result),
            #[cfg(all(feature = "xaa", feature = "a2a"))]
            Event::StepUpAsked(a) => {
                let a = *a;
                self.open_step_up(a.caller, a.name, a.server, a.args, a.error)
            }
            #[cfg(all(feature = "xaa", feature = "a2a"))]
            Event::StepUpDevice { gate, device } => self.step_up_device(&gate, *device),
            #[cfg(all(feature = "xaa", feature = "a2a"))]
            Event::StepUpPolled { gate, polled } => self.step_up_polled(&gate, polled),
            #[cfg(all(feature = "xaa", feature = "a2a"))]
            Event::CibaAsked(a) => self.open_ciba(*a),
            #[cfg(all(feature = "xaa", feature = "a2a"))]
            Event::Ciba { gate, progress } => self.ciba_progress(&gate, progress),
            #[cfg(all(feature = "xaa", feature = "a2a"))]
            Event::Reenrol(a) => self.open_reenrol(*a, false),
            #[cfg(feature = "companies")]
            Event::CompanySignIn { id, step } => self.on_company_sign_in(&id, step),
            #[cfg(feature = "companies")]
            Event::CompanyCallback { query } => self.on_company_callback(query),
            #[cfg(feature = "companies")]
            Event::CompanyDelivery(d) => self.on_company_delivery(*d),
            #[cfg(feature = "companies")]
            Event::CompanySignedOut {
                owed,
                company,
                by,
                outcome,
            } => self.on_company_signed_out(owed, &company, by.as_deref(), outcome),
            #[cfg(feature = "companies")]
            Event::CompanyOperation { id, step } => self.on_company_operation(&id, step),
            #[cfg(feature = "companies")]
            Event::CompanyNotice(n) => self.on_company_notice(*n),
            #[cfg(feature = "companies")]
            Event::CompanyDirect { id, step } => self.on_company_direct(&id, step),
            #[cfg(feature = "x402")]
            Event::PaymentRequired(a) => self.on_payment_required(*a),
            #[cfg(feature = "x402")]
            Event::PaymentDone(p) => self.on_payment_done(*p),
            Event::Background { .. } | Event::Tick => {}
        }
    }

    // ---- inbox -------------------------------------------------------------

    /// Accept a durable event: write it to the store first, then queue it for
    /// the loop. Write-ahead is the whole point — once acceptance is
    /// acknowledged to the outside world, a crash before the event is acted on
    /// must replay it rather than drop it.
    ///
    /// `parent` is the span of the unit of work that caused the event, when
    /// one did (see [`accept_event_store`](Self::accept_event_store)).
    pub(crate) fn accept_event(
        &mut self,
        kind: &str,
        principal: Option<String>,
        payload: Value,
        parent: Option<&TraceContext>,
    ) -> Result<String, String> {
        self.accept_event_store(kind, principal, payload, parent)
            .map(|(id, _)| id)
            .map_err(|e| format!("inbox: {e}"))
    }

    /// [`accept_event`](Self::accept_event) for work that acts through RFC
    /// 0043 session `session`: what it starts — a run, a signal, a message —
    /// acts through the same session, and ends with it.
    pub(crate) fn accept_event_in(
        &mut self,
        kind: &str,
        principal: Option<String>,
        session: Option<String>,
        payload: Value,
        parent: Option<&TraceContext>,
    ) -> Result<String, String> {
        self.accept_event_through(kind, principal, session, payload, parent)
            .map(|(id, _)| id)
            .map_err(|e| format!("inbox: {e}"))
    }

    /// [`accept_event`](Self::accept_event), with the store's refusal kept
    /// whole: a start firing has to tell a value that can never fit from a
    /// store that may come back.
    ///
    /// Every unit of work comes through here — every start kind, every A2A
    /// message, the `--prompt` — so this is where its trace is resolved, once:
    /// a span under `parent`, the unit that caused it (a run that ran a
    /// workflow, sent a signal or a message), or a new trace. It is written
    /// with the event, so a replay continues it, and the run or turn the event
    /// becomes is that span.
    pub(crate) fn accept_event_store(
        &mut self,
        kind: &str,
        principal: Option<String>,
        payload: Value,
        parent: Option<&TraceContext>,
    ) -> Result<(String, TraceContext), crate::store::StoreError> {
        self.accept_event_through(kind, principal, None, payload, parent)
    }

    /// [`accept_event_store`](Self::accept_event_store) for work a
    /// signed-in person started through RFC 0043 session `session` (RFC
    /// 0044 §5.12): beside the payload, never in it, so only the transport
    /// that authenticated the session can say which it is — and whatever
    /// the event becomes, a run or a turn, acts through it.
    pub(crate) fn accept_event_through(
        &mut self,
        kind: &str,
        principal: Option<String>,
        session: Option<String>,
        payload: Value,
        parent: Option<&TraceContext>,
    ) -> Result<(String, TraceContext), crate::store::StoreError> {
        let mut ev = InboxEvent::new(kind, principal, payload);
        ev.session = session;
        let trace = parent.map_or_else(TraceContext::mint, TraceContext::child);
        ev.trace = Some(trace.clone());
        self.durable.inbox_put(&ev)?;
        let id = ev.id.clone();
        self.log
            .in_trace(Some(&trace))
            .info("inbox.accepted", json!({"inbox_event": id, "kind": kind}));
        self.inbox_queue.push_back(ev);
        Ok((id, trace))
    }

    /// The parent of the work a process was started to do — the `--prompt`, a
    /// `once` start's run: the process trace when the process is a job, so a
    /// one-shot job is one trace, or when it continues an operator's
    /// `observability.traceparent` (its span then has the caller's as its
    /// parent), so the caller's trace reaches the work. A daemon's such unit
    /// is a trace of its own, as any other: the process trace carries every
    /// background request for the life of the process.
    pub(crate) fn boot_parent(&self) -> Option<TraceContext> {
        (self.job_now() || self.trace.parent_span_id.is_some()).then(|| self.trace.clone())
    }

    /// Run `run_id`'s trace, while the run is known.
    pub(crate) fn run_trace(&self, run_id: &str) -> Option<TraceContext> {
        self.runs.get(run_id).and_then(|r| r.trace.clone())
    }

    /// The logger for a line about run `run_id` — the run, a wait or a timer
    /// of its: the run's trace and span. The process trace for a run no
    /// longer known.
    pub(crate) fn run_log(&self, run_id: &str) -> Logger {
        self.log
            .in_trace(self.runs.get(run_id).and_then(|r| r.trace.as_ref()))
    }

    /// The span of step `step_id`'s attempt in flight, a child of run
    /// `run_id`'s: what every request the step sends and every worker it
    /// spawns is under. The run's span for a step with no attempt in flight.
    pub(crate) fn step_trace(&self, run_id: &str, step_id: &str) -> Option<TraceContext> {
        let run = self.runs.get(run_id)?;
        let t = run.trace.as_ref()?;
        Some(match run.steps.get(step_id).and_then(|s| s.span.clone()) {
            Some(span) => TraceContext {
                span_id: span,
                parent_span_id: Some(t.span_id.clone()),
                ..t.clone()
            },
            None => t.clone(),
        })
    }

    /// The logger for a line about step `step_id` of run `run_id`: its
    /// attempt's span.
    pub(crate) fn step_log(&self, run_id: &str, step_id: &str) -> Logger {
        self.log.in_trace(self.step_trace(run_id, step_id).as_ref())
    }

    /// Export the span of step `step_id`'s attempt, now that it has ended
    /// with `status`: once — the attempt gives its span up.
    pub(crate) fn end_step_span(&mut self, run_id: &str, step_id: &str, kind: &str, status: &str) {
        let trace = self.step_trace(run_id, step_id);
        let Some(st) = self
            .runs
            .get_mut(run_id)
            .and_then(|r| r.steps.get_mut(step_id))
        else {
            return;
        };
        if st.span.take().is_none() {
            return;
        }
        let started = crate::obs::otel::ms_to_nanos(st.started.unwrap_or_else(now_ms));
        crate::obs::otel::span(
            trace.as_ref(),
            &format!("step {step_id}"),
            SpanKind::Internal,
            started,
        )
        .attr("agentd.run", run_id)
        .attr("agentd.step", step_id)
        .attr("agentd.step.kind", kind)
        .attr("agentd.step.attempt", st.attempt)
        .attr("agentd.step.status", status)
        .end(status == "done");
    }

    /// Export run `run_id`'s span, now that it has ended: from its start to
    /// now, with the links its lines named, and before it the span of every
    /// step attempt the run's end cut short. A run serving a request — an
    /// A2A task's (a child run only shares its parent's task), a webhook
    /// delivery's — is the SERVER span of that request; a run a stream event
    /// started is its CONSUMER. A run an `a2a` start fired is INTERNAL: the
    /// message it was fired for is that request's SERVER span, and the run
    /// is under it.
    pub(crate) fn end_run_span(&mut self, run_id: &str) {
        let Some(run) = self.runs.get(run_id) else {
            return;
        };
        let def = self.definition_for_run(run_id);
        let open: Vec<(String, String, String)> = run
            .steps
            .iter()
            .filter(|(_, s)| s.span.is_some())
            .map(|(id, s)| {
                let kind = def
                    .as_ref()
                    .and_then(|w| w.step(id).map(|d| d.kind.clone()))
                    .unwrap_or_default();
                let status = crate::runtime::nested::StatusLabel::as_label(&s.status);
                (id.clone(), kind, status.to_string())
            })
            .collect();
        let kind = match def.as_ref().and_then(|w| w.step(&run.start.node)) {
            Some(s) if s.kind == "a2a" => SpanKind::Internal,
            _ if run.task.is_some() && run.parent.is_none() => SpanKind::Server,
            Some(s) if s.kind == "webhook" => SpanKind::Server,
            Some(s) if matches!(s.kind.as_str(), "stream" | "correlate") => SpanKind::Consumer,
            _ => SpanKind::Internal,
        };
        for (step, step_kind, status) in open {
            self.end_step_span(run_id, &step, &step_kind, &status);
        }
        let Some(run) = self.runs.get(run_id) else {
            return;
        };
        crate::obs::otel::span(
            run.trace.as_ref(),
            &format!("run {}", run.workflow),
            kind,
            crate::obs::otel::ms_to_nanos(run.created),
        )
        .attr("agentd.run", run_id)
        .attr("agentd.workflow", &run.workflow)
        .attr("agentd.start", &run.start.node)
        .attr_opt("agentd.task", run.task.as_deref())
        .attr("agentd.run.status", run.status.as_str())
        .end(run.status == crate::engine::RunStatus::Completed);
    }

    /// The logger for a line about the child at `node` — a turn worker or a
    /// subagent: the span it was spawned under.
    pub(crate) fn child_log(&self, node: NodeId) -> Logger {
        self.log
            .in_trace(self.children.get(node).and_then(|c| c.trace.as_ref()))
    }

    /// The logger for a line about subagent `handle`: the span that spawned
    /// it, kept on its record across a restart.
    pub(crate) fn subagent_log(&self, handle: &str) -> Logger {
        self.log
            .in_trace(self.subagents.get(handle).and_then(|s| s.trace.as_ref()))
    }

    /// The span an internal tool call is made from: the turn worker's or
    /// subagent's that asked, else the attempt's of the step it is. What the
    /// call starts — a run, a signal, a message, a subagent — continues it.
    pub(crate) fn caller_trace(&self, caller: &super::tools::ToolCaller) -> Option<TraceContext> {
        caller
            .node
            .and_then(|n| self.children.get(n))
            .and_then(|c| c.trace.clone())
            .or_else(|| {
                caller
                    .subagent
                    .as_deref()
                    .and_then(|h| self.subagents.get(h))
                    .and_then(|s| s.trace.clone())
            })
            .or_else(|| match (caller.run.as_deref(), caller.step.as_deref()) {
                (Some(r), Some(s)) => self.step_trace(r, s),
                (Some(r), None) => self.run_trace(r),
                _ => None,
            })
    }

    /// The span a deferred answer goes back to: the attempt's of the step
    /// that waits, or the worker's that asked.
    pub(crate) fn target_trace(&self, target: &Target) -> Option<TraceContext> {
        match target {
            Target::Step(run, step) => self.step_trace(run, step),
            Target::Child(node, _) => self.children.get(*node).and_then(|c| c.trace.clone()),
            Target::McpTask(h, _) => self.mcp_tasks.records.get(h).and_then(|r| r.trace.clone()),
            Target::Elicit(_) => None,
        }
    }

    fn process_inbox(&mut self) {
        // Drain a SNAPSHOT, never the live deque: a start event that overflows
        // its workflow's concurrency cap re-queues itself (`on_overflow: queue`,
        // the default), and the cap can only be relieved by `schedule_runs` — a
        // LATER step of this tick. Popping from the same deque the requeue
        // pushes onto re-offers the event immediately and the single-writer
        // reactor spins at 100% CPU forever: no timers, no checkpoint, no
        // SIGTERM. Requeued (and newly accepted) events land in the fresh
        // `self.inbox_queue` and are retried on the next tick instead.
        let mut batch = std::mem::take(&mut self.inbox_queue);
        while let Some(ev) = batch.pop_front() {
            if self.draining {
                // Keep it durable for the next life; stop intake — with one
                // exception: the start event of a `lifecycle.shutdown` deinit
                // workflow exists to run DURING the drain, and the drain gate
                // is waiting for it. Everything else waits for the next life.
                let deinit = ev.kind == kinds::START_FIRED
                    && ev.payload["workflow"]
                        .as_str()
                        .and_then(|n| self.workflows.get(n))
                        .is_some_and(|w| {
                            w.start_steps().iter().any(|s| {
                                s.kind == "event" && s.field_str("on") == Some("lifecycle.shutdown")
                            })
                        });
                if !deinit {
                    self.inbox_queue.push_back(ev);
                    continue;
                }
            }
            self.counters.inbox_processed += 1;
            match ev.kind.as_str() {
                kinds::START_FIRED | kinds::WORKFLOW_RUN => {
                    let done = self.on_start_event(&ev);
                    if done {
                        self.inbox_done(&ev.id);
                    }
                }
                kinds::A2A_MESSAGE => {
                    // Handled the same whether it arrived live or was replayed
                    // from the inbox after a restart.
                    self.on_a2a_message_event(&ev);
                }
                kinds::SIGNAL => {
                    let name = ev.payload["name"].as_str().unwrap_or("").to_string();
                    let payload = ev.payload.get("payload").cloned().unwrap_or(Value::Null);
                    let target = ev
                        .payload
                        .get("run")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let from = ev
                        .payload
                        .get("from")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    // Recorded with the principal the sending tool call
                    // acted for, so a replay after a restart is scoped as the
                    // live delivery would have been.
                    let sender = self.signal_sender(ev.principal.as_deref());
                    // What the sending call carried, recorded when it was
                    // accepted (`workflow.signal`).
                    let carries = ev
                        .payload
                        .get("carries")
                        .and_then(|c| {
                            serde_json::from_value::<super::withhold::Carries>(c.clone()).ok()
                        })
                        .unwrap_or_default();
                    let subagent = ev
                        .payload
                        .get("subagent")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let by_model = ev.payload.get("by_model") == Some(&Value::Bool(true));
                    let delivered = self.deliver_signal_from(
                        &name,
                        payload,
                        target.as_deref(),
                        from.as_deref(),
                        &sender,
                        &carries,
                        ev.trace.as_ref(),
                        subagent.as_deref(),
                        by_model,
                    );
                    self.log.in_trace(ev.trace.as_ref()).info(
                        "signal.received",
                        json!({"inbox_event": ev.id, "name": name, "delivered": delivered}),
                    );
                    // The signal is a span of its sender's: a run a `signal`
                    // start fires for it is its child, a run it wakes links
                    // to it.
                    crate::obs::otel::span(
                        ev.trace.as_ref(),
                        &format!("signal {name}"),
                        SpanKind::Internal,
                        crate::obs::otel::ms_to_nanos(ev.ts),
                    )
                    .attr("agentd.signal", name.as_str())
                    .attr("agentd.signal.delivered", delivered)
                    .end(true);
                    self.inbox_done(&ev.id);
                }
                other => {
                    self.log.in_trace(ev.trace.as_ref()).warn(
                        "inbox.unknown_kind",
                        json!({"inbox_event": ev.id, "kind": other}),
                    );
                    self.inbox_done(&ev.id);
                }
            }
        }
        // Whatever the drain did not consume keeps its place ahead of the
        // events requeued (or accepted) while the batch was processing.
        batch.append(&mut self.inbox_queue);
        self.inbox_queue = batch;
    }

    pub(crate) fn inbox_done(&mut self, id: &str) {
        if let Err(e) = self.durable.inbox_done(id) {
            self.log.warn(
                "inbox.done.fail",
                json!({"inbox_event": id, "err": e.to_string()}),
            );
        }
    }

    /// An A2A message event, routed to whichever reader owns it. Control-plane
    /// ops are consumed first, then a waiting step, then a start node, and only
    /// what is left becomes a conversation turn.
    ///
    /// The message is the unit of work its request started, and its span
    /// ends as it is routed: the SERVER span of that request — or, for a
    /// message the runtime delivered itself (the prompt, a `message` step),
    /// a span of the instance's. What it was routed to goes on under it — a
    /// turn's worker, a run an `a2a` start fired — or names it as a link: a
    /// run it woke, a child's report.
    fn on_a2a_message_event(&mut self, ev: &InboxEvent) {
        let routed = self.route_a2a_message(ev);
        let served = ev.payload["task"].is_string();
        let (name, kind) = if served {
            ("SendMessage", SpanKind::Server)
        } else {
            ("message", SpanKind::Internal)
        };
        crate::obs::otel::span(
            ev.trace.as_ref(),
            name,
            kind,
            crate::obs::otel::ms_to_nanos(ev.ts),
        )
        .attr_opt("a2a.task.id", ev.payload["task"].as_str())
        .attr_opt("agentd.conversation", ev.payload["context_id"].as_str())
        .attr("agentd.message.routed", routed)
        .end(true);
    }

    /// Route an A2A message event (see [`Self::on_a2a_message_event`]) and say
    /// where it went.
    fn route_a2a_message(&mut self, ev: &InboxEvent) -> &'static str {
        let ctx = ev.payload["context_id"]
            .as_str()
            .unwrap_or("default")
            .to_string();
        // The name the sender used for the conversation — the key itself for
        // an operator and a `message` step.
        let wire = ev.payload["wire_id"].as_str().unwrap_or(&ctx).to_string();
        // Only the listener writes a message ahead with the task it answers;
        // a caller's own `message.send` says it is one (`owner_checked`).
        // Either way the turn is the caller's, and held to its conversations.
        let owner_checked =
            ev.payload["task"].is_string() || ev.payload["owner_checked"] == Value::Bool(true);
        let text = ev.payload["text"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| ev.payload["parts"].to_string());
        let principal = ev.principal.clone();
        // Re-link a replayed message to its durable task (crash recovery).
        #[cfg(feature = "a2a")]
        if let Some(task_id) = ev.payload["task"].as_str() {
            self.event_to_task
                .insert(ev.id.clone(), task_id.to_string());
        }
        // `_instance.*` ops are a child reporting home. The runtime consumes
        // them BEFORE any reader, so they can never be mistaken for a wait's
        // answer, a start's request, or a conversational turn — control-plane
        // traffic must not reach a model.
        #[cfg(feature = "a2a")]
        if self.handle_instance_op(ev) {
            return "instance";
        }
        // An inbound message has three possible readers, in this order. Only one
        // takes it: a message that woke a waiting step is an ANSWER, and a
        // message that fired a workflow is a REQUEST — neither should also
        // become a conversational turn, or the agent replies to itself.
        //
        // 1. A step suspended on this conversation (`a2a.wait` / `wait {on:
        //    message}`) — the reply half of an asynchronous exchange.
        let msg = json!({"parts": ev.payload.get("parts").cloned().unwrap_or(Value::Null),
                         "text": text, "message_id": ev.payload.get("message_id").cloned()});
        // The Companies whose content the sender held (`message.send`, a
        // `message` step), its delegated data and its taint: whichever
        // reader takes the message carries them (RFC 0047 §6.2, RFC 0044
        // §5.13) — and the taint of a person's own message, recorded as
        // theirs when the session it came through proves them the holder of
        // their grant. A peer agent's text is the origin each reader records
        // of it already.
        let mut carried = super::starts::event_carries(&ev.payload).kept_by_holder(true);
        if let Some(p) = principal.as_deref() {
            carried.taint(
                self.principal_message_carries(p, ev.session.as_deref(), "handed a message")
                    .taint,
            );
        }
        let woken = self.deliver_a2a_message(
            &ctx,
            &wire,
            &msg,
            (principal.as_deref(), ev.session.as_deref()),
            &carried,
            ev.trace.as_ref(),
        );
        if !woken.is_empty() {
            self.log.in_trace(ev.trace.as_ref()).info(
                "a2a.message.delivered",
                json!({"inbox_event": ev.id, "conversation": ctx, "runs": woken}),
            );
            // The message's own task is done: it was the answer a step waited
            // for, so a blocking send settles (A2A 1.0 §3.2.2) rather than
            // waiting on work that will never be its own.
            #[cfg(feature = "a2a")]
            self.a2a_task_for_event(
                Some(&ev.id),
                crate::a2a::tasks::State::Completed,
                None,
                Some(json!({"delivered_to": woken})),
            );
            return "wait";
        }
        // 2. An `a2a` START node whose command and roles match — a peer or an
        //    operator asking for a workflow rather than a conversation.
        if self.fire_a2a_start(ev, &ctx, &carried) {
            return "start";
        }
        // 3. Otherwise it is what it looks like: something to answer.
        let skills = self.skills.references(&text);
        let depth = ev.payload["msg_depth"].as_u64().unwrap_or(0) as u32;
        self.turn_queue.push_back(
            TurnJob::new(
                ctx,
                Some(ev.id.clone()),
                principal.clone(),
                Some(
                    crate::context::Msg::user(text.clone(), principal)
                        .with_id(ev.payload["message_id"].as_str().map(str::to_string)),
                ),
                skills,
                text,
            )
            .at_depth(depth)
            .owner_checked(owner_checked)
            .carrying(carried)
            .through(turn_session(ev.session.clone()))
            .in_trace(ev.trace.clone()),
        );
        "turn"
    }

    /// Without the `a2a` feature there is no listener to deliver a message, so a
    /// replayed event simply degrades to a turn.
    #[cfg(not(feature = "a2a"))]
    fn fire_a2a_start(
        &mut self,
        _ev: &InboxEvent,
        _ctx: &str,
        _carried: &super::withhold::Carries,
    ) -> bool {
        false
    }

    /// Match an inbound A2A message against every `a2a` start node and fire the
    /// first that accepts it. Returns whether a run was started.
    ///
    /// `command` selects on the command DataPart's `op` — absent means "any
    /// message", which is how a workflow takes plain conversation as its
    /// trigger. `roles` restricts which principals may fire it, and defaults to
    /// no restriction beyond the authorization the listener already applied:
    /// the start node narrows, it never widens.
    #[cfg(feature = "a2a")]
    fn fire_a2a_start(
        &mut self,
        ev: &InboxEvent,
        ctx: &str,
        carried: &super::withhold::Carries,
    ) -> bool {
        let op = ev.payload.get("parts").and_then(|parts| {
            crate::runtime::a2a_server::command_op(&json!({"parts": parts.clone()}))
        });
        // The typed command payload, `op` removed: a workflow reads
        // `{{ steps.cmd.output.args.<field> }}` instead of parsing parts.
        let args = ev.payload.get("parts").and_then(|parts| {
            crate::runtime::a2a_server::command_data(&json!({"parts": parts.clone()})).map(
                |mut d| {
                    if let Some(o) = d.as_object_mut() {
                        o.remove("op");
                    }
                    d
                },
            )
        });
        let role = ev.payload["role"].as_str().unwrap_or("");
        // A plain message the listener routed to a `match` node (RFC 0058
        // §6) fires that node and no other. One whose node has gone since —
        // a reload between the send and the firing — fails its task: the
        // caller was promised that workflow, not a turn.
        let routed = ev.payload.get("routed").filter(|r| r.is_object());
        let fired = match routed {
            Some(route) => match crate::runtime::a2a_server::routed_node(&self.workflows, route) {
                Some((w, s)) => Some((w.name.clone(), s.id.clone(), s.spec.clone())),
                None => {
                    self.log.in_trace(ev.trace.as_ref()).warn(
                        "start.a2a.route_gone",
                        json!({"inbox_event": ev.id, "workflow": route["workflow"],
                               "node": route["node"]}),
                    );
                    self.a2a_task_for_event(
                        Some(&ev.id),
                        crate::a2a::tasks::State::Failed,
                        Some(format!(
                            "workflow {} no longer takes this message",
                            route["workflow"]
                        )),
                        None,
                    );
                    return true;
                }
            },
            None => {
                crate::runtime::a2a_server::a2a_start_node(&self.workflows, op.as_deref(), role)
                    .map(|(w, s)| (w.name.clone(), s.id.clone(), s.spec.clone()))
            }
        };
        if let Some((workflow, node, spec)) = fired {
            let payload = match routed {
                Some(route) => crate::runtime::a2a_server::routed_payload(&ev.payload, route, ctx),
                None => json!({
                "conversation": ctx,
                "principal": ev.principal,
                "role": role,
                "command": op,
                "args": args.clone().unwrap_or(Value::Null),
                // The A2A task tracking this message: carried onto the run so
                // its terminal status completes the task — which is what lets
                // a peer's `a2a.delegate {command}` BLOCK on the answer.
                "task": ev.payload.get("task").cloned().unwrap_or(Value::Null),
                "parts": ev.payload.get("parts").cloned().unwrap_or(Value::Null),
                "text": ev.payload.get("text").cloned().unwrap_or(Value::Null),
                "message_id": ev.payload.get("message_id").cloned().unwrap_or(Value::Null),
                // The message-hop depth rides through this reader too. Without
                // it a chain routed through an `a2a` start would reset to zero
                // on every hop, and the cap would never bite — the run this
                // fires can `message` again, and that is the same loop.
                "msg_depth": ev.payload.get("msg_depth").cloned().unwrap_or(json!(0)),
                }),
            };
            // `into: {stream, subject}` — APPEND the message instead of
            // firing a run (RFC 0035 §5), so a fleet peer can feed a stream
            // over mTLS (or the co-located unix-socket lane) and get the same
            // replay-after-downtime a webhook `into` gives. Authorization has
            // already happened: the principal was resolved and its `roles`
            // filter applied above, so this is the last step, not a bypass.
            if let Some(into) = spec.get("into") {
                let stream = into.get("stream").and_then(Value::as_str).unwrap_or("");
                let subject = into.get("subject").and_then(Value::as_str).unwrap_or("");
                let id = ev
                    .payload
                    .get("message_id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| crate::state::ulid::new().to_string());
                // Consumed later, after the sender's request has ended: the
                // event starts a trace of its own, which its consumers
                // continue, and links to the message's.
                let event_trace = TraceContext::mint();
                let links: Vec<String> = ev.trace.iter().map(TraceContext::traceparent).collect();
                let appended = crate::obs::otel::now_unix_nanos();
                // The event carries what the message did, for its consumers.
                match self
                    .append_carrying(
                        stream,
                        subject,
                        Some(ctx),
                        payload,
                        &id,
                        &workflow,
                        Some(carried),
                        Some(&event_trace),
                    )
                    .map_err(|e| e.to_string())
                {
                    Ok(seq) => {
                        self.log.in_trace(Some(&event_trace)).info(
                            "start.a2a.into",
                            json!({"workflow": workflow, "node": node, "conversation": ctx,
                                   "stream": stream, "subject": subject, "seq": seq,
                                   "links": links}),
                        );
                        crate::runtime::streams::append_span(&event_trace, stream, seq, appended);
                        // Appending IS the message's work: its task completes
                        // with where the message went.
                        self.a2a_task_for_event(
                            Some(&ev.id),
                            crate::a2a::tasks::State::Completed,
                            None,
                            Some(json!({"stream": stream, "subject": subject, "seq": seq})),
                        );
                    }
                    Err(e) => {
                        self.log.warn(
                            "start.a2a.into.refused",
                            json!({"workflow": workflow, "node": node, "stream": stream,
                                   "err": e}),
                        );
                        self.a2a_task_for_event(
                            Some(&ev.id),
                            crate::a2a::tasks::State::Failed,
                            Some(format!(
                                "the message could not be appended to stream {stream}: {e}"
                            )),
                            None,
                        );
                    }
                }
                return true;
            }
            let flog = self.log.in_trace(ev.trace.as_ref());
            flog.info(
                "start.a2a.fired",
                json!({"workflow": workflow, "node": node, "conversation": ctx,
                       "command": op, "role": role, "matched": routed.is_some()}),
            );
            // The run is the message's unit of work, and continues its trace;
            // it carries what the message did.
            let _ = self.fire_start_carrying(
                &workflow,
                &node,
                &spec,
                payload,
                "a2a",
                carried,
                ev.trace.as_ref(),
                ev.principal.as_deref(),
                ev.session.as_deref(),
            );
            return true;
        }
        false
    }

    // ---- children ----------------------------------------------------------

    fn on_child_frame(&mut self, node: NodeId, msg: AgentMsg) {
        if !self.children.on_frame(node, &msg) {
            return; // a late frame from a reaped child
        }
        match msg {
            AgentMsg::Ready
            | AgentMsg::Pong { .. }
            | AgentMsg::Gate { .. }
            | AgentMsg::GateClosed { .. } => {}
            // What the child counted — its model calls, their errors, its
            // loop steps — is this process's to serve on `/metrics`.
            AgentMsg::Metrics(m) => crate::obs::metrics::record_child(&m),
            // Coarse progress from the child: what this unit is doing right
            // now, for the display clients' working row.
            AgentMsg::Event { event, fields } => self.on_child_progress(node, &event, &fields),
            AgentMsg::Usage(u) => {
                self.counters.tokens_in += u.input_tokens;
                self.counters.tokens_out += u.output_tokens;
                crate::obs::metrics::record_tokens(u.input_tokens, u.output_tokens);
                // A subagent's usage is charged as it reports; turn usage is
                // settled on TurnDone against its reservation.
                if let Some(ChildKind::Subagent { handle }) =
                    self.children.get(node).map(|c| c.kind.clone())
                {
                    self.governor.charge(u, &[], now_ms());
                    self.subagent_usage_recorded(&handle, u);
                }
            }
            AgentMsg::IntelHealth { all_down, .. } => {
                if crate::signals::set_intel_all_down(all_down) {
                    self.log.warn("intel.health", json!({"all_down": all_down}));
                }
            }
            // A child's credential outcome joins this process's record, which
            // says it once for the whole tree.
            AgentMsg::Credential { target, err } => {
                crate::auth::report::heard(&target, err.as_deref())
            }
            // A token a child earned joins this process's identity, and the
            // children spawned after it are handed it.
            #[cfg(feature = "aauth")]
            AgentMsg::AAuthToken {
                authority,
                access,
                auth_token,
                principal,
            } => crate::aauth::heard_token(
                &authority,
                access.as_deref(),
                auth_token.as_deref(),
                principal.as_deref(),
            ),
            #[cfg(not(feature = "aauth"))]
            AgentMsg::AAuthToken { .. } => {}
            // A child a drain or a kill is stopping starts nothing more: its
            // wait for the answer ends on the cancel it was sent.
            AgentMsg::ToolRequest { .. } | AgentMsg::BudgetRequest { .. }
                if self.children.get(node).is_some_and(|c| c.stop.is_some()) => {}
            AgentMsg::ToolRequest { id, name, args } => self.on_tool_request(node, id, &name, args),
            AgentMsg::BudgetRequest { id, estimate } => self.on_budget_request(node, id, estimate),
            AgentMsg::TurnDone { turn } => {
                crate::obs::metrics::record_unit_end(&turn.status);
                // A turn the drain stopped ends `cancelled`: what it owed is
                // left for the next life rather than recorded.
                match self.parked_kind(node) {
                    Some(kind) if turn.status == "cancelled" => {
                        let trace = self.children.get(node).and_then(|c| c.trace.clone());
                        self.park_child(node, &kind, trace.as_ref(), Some(turn.usage))
                    }
                    _ => self.on_turn_done(node, *turn),
                }
            }
            AgentMsg::Turn { outcome } => {
                crate::obs::metrics::record_unit_end(outcome.status.as_str());
                self.on_subagent_turn(node, outcome)
            }
            AgentMsg::Result { outcome } => {
                crate::obs::metrics::record_unit_end(outcome.status.as_str());
                match self.parked_kind(node) {
                    Some(kind)
                        if outcome.status == crate::agentloop::stop::TerminalStatus::Cancelled =>
                    {
                        let trace = self.children.get(node).and_then(|c| c.trace.clone());
                        self.park_child(node, &kind, trace.as_ref(), None)
                    }
                    _ => self.on_subagent_result(node, Ok(outcome)),
                }
            }
            AgentMsg::Failed { error } => {
                let kind = self.children.get(node).map(|c| c.kind.clone());
                match kind {
                    Some(ChildKind::Subagent { .. }) => self.on_subagent_result(node, Err(error)),
                    Some(_) => self.on_turn_failed(node, error),
                    None => {}
                }
            }
        }
    }

    fn on_reaped(&mut self, r: Reaped) {
        // Frames-before-reap. A child's terminal frame rides the same event
        // queue as everything else (that is what makes its arrival WAKE the
        // loop), so a reap racing ahead of it would read as "worker exited
        // without a result". Restore the invariant by construction: join the
        // child's reader thread — bounded, its pipe has already EOF'd — so
        // every frame it ever wrote is IN the queue, then requeue the reap
        // BEHIND them. FIFO does the rest; one deferral suffices.
        if !self.reap_deferred.remove(&r.pid) && self.children.has_pid(r.pid) {
            self.children.join_reader_of(r.pid);
            self.reap_deferred.insert(r.pid);
            let _ = self.events_tx.send(Event::Reaped(r));
            return;
        }
        // An instance-tier daemon child has no control channel and no node in
        // the child table, so its exit closes the subagent record directly.
        if !self.children.has_pid(r.pid) && self.on_instance_reaped(&r) {
            return;
        }
        let Some((node, child)) = self.children.on_reaped(&r) else {
            return;
        };
        self.activity_end(node);
        let clog = self.log.in_trace(child.trace.as_ref());
        clog.info("child.exit", json!({"node": node.0, "pid": r.pid, "kind": super::children::kind_label(&child.kind), "outcome": format!("{:?}", r.outcome)}));
        // A child the drain stopped owes nothing in this life: what it was
        // doing is left for the next (`runtime::drain`), and whatever waits
        // on it is stopped with it.
        if child.parked {
            if !child.settled {
                self.park_child(node, &child.kind, child.trace.as_ref(), None);
            }
            return;
        }
        // A child that died without its terminal frame: fail its unit.
        match child.kind {
            // Ask the STEP, not the child table, whether this worker died
            // owing a result. The child table cannot answer it here: a
            // `TurnDone` settles the step but leaves the child in the table
            // until it is reaped, and `Children::on_reaped` above has already
            // removed the entry — so "is the child in the table?" reads the
            // same for a settled worker and an orphaned one. The step is
            // unambiguous: it is Running and still owned by THIS worker only
            // when no terminal frame ever landed.
            ChildKind::StepTurn {
                ref run,
                ref step,
                reservation,
            } => {
                let node_owned = node.0.to_string();
                let orphaned = self
                    .runs
                    .get(run)
                    .and_then(|st| st.step(step))
                    .is_some_and(|s| {
                        s.status == crate::engine::StepStatus::Running
                            && s.worker.as_deref() == Some(node_owned.as_str())
                    });
                if orphaned {
                    // `on_turn_failed` would route this, but it re-reads the
                    // child table too and returns early on the reaped node; the
                    // reservation it would have released is released here.
                    if let Some(res) = reservation {
                        self.governor.release(res);
                    }
                    clog.warn(
                        "turn.failed",
                        json!({"node": node.0, "kind": super::children::kind_label(&child.kind), "err": "worker exited without a result"}),
                    );
                    self.on_step_turn_done(
                        run,
                        step,
                        crate::subagent::protocol::TurnResult {
                            status: "failed".into(),
                            error: Some(format!(
                                "worker exited without a result ({:?})",
                                r.outcome
                            )),
                            ..Default::default()
                        },
                    );
                }
            }
            // A root turn and a think expose no equivalent state to test
            // here, so they ask `pending_turn_exists`, which answers from the
            // settled marker `on_turn_done` / `on_turn_failed` leave on the
            // child record rather than from the child's presence in the table.
            // Presence cannot answer it: `on_reaped` has already removed the
            // child by the time this runs, and a normally-settled worker also
            // stays in the table until it is reaped, so presence reads the same
            // for settled and orphaned workers alike.
            ChildKind::RootTurn { .. } | ChildKind::Think { .. } => {
                if self.pending_turn_exists(node) {
                    self.on_turn_failed(
                        node,
                        format!("worker exited without a result ({:?})", r.outcome),
                    );
                }
            }
            // A killed child's record is closed already, but its end is still
            // folded in once, here when it reported none. The child has left
            // the table, so the record takes the tokens it reported first.
            ChildKind::Subagent { ref handle } => {
                if let Some(s) = self.subagents.get_mut(handle)
                    && (!is_terminal_status(&s.status) || (s.killed && s.node == Some(node)))
                {
                    s.tokens = child.tokens;
                    self.on_subagent_result(
                        node,
                        Err(format!(
                            "subagent exited without a result ({:?})",
                            r.outcome
                        )),
                    );
                }
            }
        }
        // Answer any tool request that was waiting on this child (a think).
        let waiting: Vec<PendingTool> = self
            .pending
            .iter()
            .filter(|p| matches!(&p.kind, PendingKind::Think { child } if *child == node))
            .cloned()
            .collect();
        for p in waiting {
            self.pending.retain(|q| q.target != p.target);
            self.reply(
                &p.target,
                Value::String("think worker exited without a result".into()),
                true,
            );
        }
    }

    /// One line for each signal the ladder of a child `subagent.kill` stopped
    /// sent it, in the subagent's trace: a kill the child's cancel did not
    /// end. A child the drain stopped gets none.
    pub(crate) fn log_kill_escalations(&self, signalled: &[(NodeId, &'static str)]) {
        for (node, signal) in signalled {
            let Some(ChildKind::Subagent { handle }) = self.children.get(*node).map(|c| &c.kind)
            else {
                continue;
            };
            if self.subagents.get(handle).is_some_and(|s| s.killed) {
                self.subagent_log(handle).info(
                    "subagent.kill.escalated",
                    json!({"handle": handle, "signal": signal}),
                );
            }
        }
    }

    fn on_unhealthy_child(&mut self, node: NodeId, health: crate::supervisor::liveness::Health) {
        self.child_log(node).warn(
            "child.unhealthy",
            json!({"node": node.0, "health": format!("{health:?}")}),
        );
        self.children.cancel(node, &format!("{health:?}"));
        // Escalate: give it a moment, then kill.
        let started = self
            .children
            .get(node)
            .map(|c| c.started)
            .unwrap_or_else(Instant::now);
        if started.elapsed() > Duration::from_secs(1)
            && let Some(pid) = self.children.kill(node)
        {
            crate::obs::metrics::record_subagent_stuck_kill("kill");
            // The kill reaps the child itself, so the reaper never reports
            // the exit. Settled as a reap: otherwise its entry stayed in the
            // table (idle exit never came, a drain ran out its timeout) and
            // the unit it owed a result was never failed.
            let _ = self.events_tx.send(Event::Reaped(Reaped {
                pid,
                outcome: crate::supervisor::reap::WaitOutcome::Signaled(libc::SIGKILL),
            }));
        }
    }

    // ---- lifecycle ---------------------------------------------------------

    fn check_signals(&mut self) {
        if crate::signals::draining() && !self.draining {
            self.begin_drain("signal");
        }
        if crate::signals::reload_requested() {
            crate::signals::clear_reload();
            self.on_reload_requested();
        }
        if std::mem::take(&mut self.machinery_reload) {
            self.reload("instruction");
        }
    }

    /// The lifetime token ceiling is spent — decide what the INSTANCE does.
    ///
    /// Called from every admission that trips it, so it must be idempotent: a
    /// drain already under way is left alone, and the log line is emitted once.
    /// The unit that tripped it still fails; this only answers the larger
    /// question of whether the process should carry on refusing.
    pub(crate) fn apply_lifetime_exhausted(&mut self, reason: &str) {
        use crate::config::settings::LifetimeExhausted as P;
        let policy = self.settings.intelligence.budget.lifetime_exhausted;
        if self.lifetime_spent {
            return;
        }
        self.lifetime_spent = true;
        crate::obs::metrics::record_limit_exceeded("tokens_lifetime");
        self.log.warn(
            "budget.lifetime_exhausted",
            json!({"reason": reason, "policy": format!("{policy:?}").to_lowercase()}),
        );
        match policy {
            // Deliberately nothing beyond the line above: the operator asked to
            // keep the instance up, and every admission from here fails.
            P::Refuse => {}
            P::Drain => {
                self.note_root(
                    "budget.lifetime_exhausted: the lifetime token budget is spent; \
                     finishing live work and then exiting."
                        .into(),
                );
                self.begin_drain("lifetime token budget exhausted");
            }
            P::Exit => {
                self.log.error(
                    "proc.exit",
                    json!({"code": crate::exit::BUDGET, "err": reason}),
                );
                self.exit = Some(crate::exit::BUDGET);
            }
        }
    }

    pub(crate) fn begin_drain(&mut self, reason: &str) {
        if self.draining {
            return;
        }
        self.draining = true;
        self.drain_started = Some(Instant::now());
        self.drain_reason = reason.to_string();
        crate::signals::set_lame_duck(true);
        self.log.info("drain.start", json!({"reason": reason, "children": self.children.len(), "runs": self.runs.values().filter(|r| !r.status.is_terminal()).count()}));
        crate::obs::metrics::record_drain("started");
        // Tell every attached display client, so a client can stop offering
        // actions the daemon will now refuse.
        #[cfg(feature = "a2a")]
        self.feed_push(
            "lifecycle",
            super::a2a_server::FeedVis::All,
            json!({"draining": true, "reason": reason}),
        );
        // Work in flight runs on (`runtime::drain`); what has no end of its
        // own — a warm subagent, an instance-tier child, a Company
        // conversation's reader — is asked to stop.
        self.stop_endless();
        #[cfg(feature = "companies")]
        if let Some(sup) = &self.companies {
            sup.stop_readers();
        }
        // Deinitialization workflows: `event {on: lifecycle.shutdown}` starts
        // fire NOW — releasing a claimed webhook route, deregistering from a
        // service, flushing a summary — and the drain WAITS for exactly
        // those runs (bounded by drain_timeout like everything else). The
        // mirror of `once {policy: always}`, which is the init workflow.
        self.fire_event_starts("lifecycle.shutdown", &json!({"reason": reason}));
    }

    /// Non-terminal runs of workflows that declare a `lifecycle.shutdown`
    /// start — the runs drain must wait for. (Any of the workflow's runs
    /// counts: an in-flight ordinary run of a deinit-capable workflow is not
    /// distinguishable from the deinit run by the time both must finish.)
    pub(crate) fn shutdown_runs_live(&self) -> usize {
        let capable = |name: &str, hash: &str| {
            self.definition_for_run_ref(name, hash).is_some_and(|w| {
                w.start_steps()
                    .iter()
                    .any(|s| s.kind == "event" && s.field_str("on") == Some("lifecycle.shutdown"))
            })
        };
        let live = self
            .runs
            .values()
            .filter(|r| !r.status.is_terminal())
            .filter(|r| capable(&r.workflow, &r.workflow_hash))
            .count();
        // A fired-but-not-yet-created run is still in the inbox for a tick —
        // the gate must not slip through that window.
        let queued = self
            .inbox_queue
            .iter()
            .filter(|e| e.kind == super::events::kinds::START_FIRED)
            .filter(|e| {
                e.payload["workflow"]
                    .as_str()
                    .and_then(|n| self.workflows.get(n))
                    .is_some_and(|w| {
                        w.start_steps().iter().any(|s| {
                            s.kind == "event" && s.field_str("on") == Some("lifecycle.shutdown")
                        })
                    })
            })
            .count();
        live + queued
    }

    /// Decide whether to exit now. Returns the exit code when done.
    fn lifecycle_step(&mut self) -> Option<i32> {
        if self.exit.is_some() && !self.draining {
            // A `finish {exit: true}`, a policy or a store that cannot write
            // asked to exit: drain first, stopping what runs.
            self.begin_drain("exit");
        }
        if self.draining {
            return self.drain_step();
        }
        // Job shape / idle policy.
        let run_until = self.settings.lifecycle.run_until;
        let job_now = self.job_now();
        let idle_policy = match run_until {
            RunUntil::Idle => true,
            RunUntil::Drained => false,
            RunUntil::Auto => job_now,
        };
        if !idle_policy {
            return None;
        }
        let busy = self.paused // a paused instance never idle-exits underneath the operator
            || !self.children.is_empty()
            || !self.turn_queue.is_empty()
            || !self.staged_turns.is_empty()
            || !self.inbox_queue.is_empty()
            || !self.pending.is_empty()
            || !self.executing.is_empty()
            || self.runs.values().any(|r| !r.status.is_terminal())
            || !self.timers.is_empty()
            || self
                .forwards_in_flight
                .load(std::sync::atomic::Ordering::SeqCst)
                > 0
            || self
                .mcp_tasks
                .cancels
                .load(std::sync::atomic::Ordering::SeqCst)
                > 0;
        // A `subagent.send` queued or on the wire to an instance child.
        #[cfg(feature = "a2a")]
        let busy = busy || self.instance_followers.sending() > 0;
        #[cfg(feature = "x402")]
        let busy = busy
            || self
                .payment_rejections
                .load(std::sync::atomic::Ordering::SeqCst)
                > 0;
        if busy {
            self.idle_since = None;
            return None;
        }
        let since = *self.idle_since.get_or_insert_with(Instant::now);
        if since.elapsed() >= self.settings.lifecycle.idle_grace() || job_now {
            let code = self.job_exit_code();
            self.log.info(
                "lifecycle.idle_exit",
                json!({"code": code, "job_shape": self.job_shape}),
            );
            self.checkpoint(true);
            return Some(code);
        }
        None
    }

    /// Whether the instance is a job right now. `auto` re-reads the LIVE
    /// workflow set, not just the configured one: a long-lived workflow the
    /// agent defined at runtime (`workflow.create` — the self-setup shape,
    /// where a `--prompt` tells it to build its own loop/schedule/subscribe)
    /// turns the one-shot job into a daemon exactly as a configured one would
    /// have. Without this the instance idle-exits out from under the thing it
    /// was just asked to set up.
    pub(crate) fn job_now(&self) -> bool {
        self.job_shape && !self.workflows.values().any(|w| w.is_long_lived())
    }

    /// The exit code of a job-shaped instance, mapped from the `once`-started
    /// workflow's finish status. With several such runs the worst outcome
    /// wins, so a partial success is never reported as a clean exit. A daemon
    /// is not job-shaped and drains to 0.
    pub(crate) fn job_exit_code(&self) -> i32 {
        let mut code = crate::exit::SUCCESS;
        for id in &self.job_runs {
            if let Some(r) = self.runs.get(id) {
                let c = run_exit_code(r);
                if c != crate::exit::SUCCESS {
                    code = c;
                }
            }
        }
        // A job's root turn that did not complete — the answer to a
        // `--prompt` — is the job's outcome too. A daemon's turns are its
        // callers' business, not its exit code's.
        let root_turn = self.root_turn_exit.filter(|_| self.job_shape);
        if let Some(c) = root_turn {
            code = c;
        }
        if self.job_runs.is_empty() && self.job_shape && root_turn.is_none() {
            // Nothing ever ran (no workflow fired) — a configuration edge; report success.
            return crate::exit::SUCCESS;
        }
        crate::exit::apply_budget_remap(
            code,
            self.settings
                .lifecycle
                .exit_code_map
                .get(&code.to_string())
                .copied(),
        )
    }

    fn shutdown(&mut self, code: i32) {
        self.children.abandon();
        let _ = self.durable.flush(true);
        self.log.info("proc.exit", json!({"code": code, "uptime_ms": self.started.elapsed().as_millis() as u64, "turns": self.counters.turns, "tool_calls": self.counters.tool_calls, "runs": self.counters.runs_finished, "tokens_in": self.counters.tokens_in, "tokens_out": self.counters.tokens_out}));
        // The process's own span — the parent of a job's work and of what
        // belongs to no unit — ends with it, and what is still queued goes
        // out before the process does.
        let started =
            crate::obs::otel::now_unix_nanos().saturating_sub(self.started.elapsed().as_nanos());
        crate::obs::otel::span(Some(&self.trace), "agentd", SpanKind::Internal, started)
            .attr("agentd.instance", &self.instance)
            .attr("agentd.run_id", &self.run_id)
            .attr("agentd.exit_code", i64::from(code))
            .end(code == crate::exit::SUCCESS);
        crate::obs::otel::shutdown(&self.log);
    }

    /// The job's result (the once-started run's output), for stdout.
    pub fn job_output(&self) -> Option<Value> {
        self.job_runs
            .iter()
            .rev()
            .filter_map(|id| self.runs.get(id))
            .find_map(|r| r.output.clone())
            // A `--prompt` job has no `once` run to carry an output: its answer
            // is the root turn's reply.
            .or_else(|| self.last_root_reply.clone().map(Value::String))
    }

    // ---- checkpoints ---------------------------------------------------------

    /// Persist dirty runs/contexts/subagents; flush the manifest (debounced,
    /// forced at drain). A halting store error triggers an exit.
    pub(crate) fn checkpoint(&mut self, force: bool) {
        // What a reader was handed goes on its record before the record is
        // written.
        self.settle_read_flows();
        let mut failed: Option<String> = None;
        for run in self.runs.values_mut() {
            if run.dirty {
                // A non-durable run (workflow `durable: false`, or the
                // `store.durability.work: ephemeral` default) is memory-only:
                // no serialization, no write, gone after a restart.
                if !run.durable {
                    run.dirty = false;
                    continue;
                }
                crate::state::kill_point("step.before_done");
                match self.durable.put(
                    Kind::Run,
                    &run.id,
                    serde_json::to_value(&*run).unwrap_or(Value::Null),
                    Some(run.workflow_hash.clone()),
                ) {
                    Ok(_) => run.dirty = false,
                    Err(e) => failed = Some(format!("run {}: {e}", run.id)),
                }
            }
        }
        if let Err(e) = self.contexts.checkpoint(&self.durable) {
            failed = Some(format!("context: {e}"));
        }
        for s in self.subagents.values_mut() {
            if s.dirty {
                if !s.durable {
                    s.dirty = false;
                    continue;
                }
                match self.durable.put(
                    Kind::Subagent,
                    &s.handle,
                    serde_json::to_value(&*s).unwrap_or(Value::Null),
                    None,
                ) {
                    Ok(_) => s.dirty = false,
                    Err(e) => failed = Some(format!("subagent {}: {e}", s.handle)),
                }
            }
        }
        // Manifest: budget counters, debounced; unchanged counters write nothing.
        self.durable.manifest_set_budget(self.governor.to_value());
        match self.durable.flush(force) {
            Ok(_) => {}
            Err(e) => failed = Some(format!("manifest: {e}")),
        }
        if let Some(e) = failed {
            self.log.error("store.checkpoint.fail", json!({"err": e}));
            if !self.durable.is_degraded() {
                // Halt policy: refuse new intake, drain.
                self.exit = Some(crate::exit::GENERIC);
            }
        }
    }

    // ---- status ------------------------------------------------------------

    /// The `status` tool and op: the whole document, as an operator
    /// sees it. A caller who is not the operator is answered from
    /// [`Runtime::status_value_for`].
    pub(crate) fn status_value(&self) -> Value {
        let mut doc = self.status_facts();
        let full = json!({
            "run_id": self.run_id,
            "trace_id": self.trace.trace_id,
            "job_shape": self.job_shape,
            "store": {"kind": self.durable.store_kind(), "degraded": self.durable.is_degraded(), "generation": self.durable.manifest().generation},
            "workflows": self.workflows.values().map(|w| json!({"name": w.name, "hash": w.hash, "armed": w.armed, "starts": w.start_steps().iter().map(|s| s.kind.clone()).collect::<Vec<_>>()})).collect::<Vec<_>>(),
            "runs": self.runs.values().map(RunState::summary).collect::<Vec<_>>(),
            "conversations": self.conversation_views(),
            "subagents": self.subagents.values().map(|s| json!({"handle": s.handle, "mode": s.mode, "status": s.status, "tokens": s.tokens, "template": s.template, "tier": s.tier, "reports_to": s.reports_to, "pid": s.pid, "retire_at": s.retire_at})).collect::<Vec<_>>(),
            "children": self.children.status(),
            // The org chart, whole: who reports to whom, as labels.
            "org": self.settings.org_chart(),
            "timers": self.timers.status(),
            "inbox_pending": self.inbox_queue.len(),
            "budget": self.governor.status(now_ms()),
            "tools": self.registry.len(),
            "counters": self.counters_value(),
            "instruction": {"source": self.instruction.source, "uri": self.instruction.uri, "version": self.instruction.version, "version_id": self.instruction.version_id, "delivered_digest": self.instruction.delivered_digest, "bytes": self.instruction.text.len()},
            "activity": self.activity_value(),
        });
        if let (Value::Object(doc), Value::Object(full)) = (&mut doc, full) {
            doc.extend(full);
        }
        // How many `contextId`s callers have bound: memory the listener holds
        // on their behalf, so its growth is visible to the one who must bound
        // it.
        #[cfg(feature = "a2a")]
        {
            doc["conversation_bindings"] = json!(self.conv_index.len());
        }
        // What each allowance has left this period (RFC 0057 §6).
        if !self.settings.security.payments.allowances.is_empty() {
            doc["payments"] = self.allowances_value();
        }
        // This workload's WIMSE identity and the trust domains it accepts
        // (RFC 0060 §6): which identifier, until when, or why none.
        #[cfg(feature = "wimse")]
        if let Some(v) = &self.wimse {
            doc["wimse"] = v.status();
        }
        doc
    }

    /// The facts about the instance itself that every caller of `status` is
    /// told: that it is up and how, and what a client needs to talk to it —
    /// the skills, the prefix that preloads one, and the values the operator
    /// chose to publish. Nothing here is anyone's work.
    fn status_facts(&self) -> Value {
        json!({
            "instance": self.instance,
            "uptime_ms": self.started.elapsed().as_millis() as u64,
            "draining": self.draining,
            "paused": self.paused,
            "model": self.turn_model(),
            "version": crate::VERSION,
            "skills": self.skills.names(),
            "skill_prefix": self.skills.prefix,
            "values": self.status_values(),
        })
    }

    fn counters_value(&self) -> Value {
        #[allow(unused_mut)]
        let mut c = json!({"turns": self.counters.turns, "tool_calls": self.counters.tool_calls, "runs_started": self.counters.runs_started, "runs_finished": self.counters.runs_finished, "tokens_in": self.counters.tokens_in, "tokens_out": self.counters.tokens_out});
        // MCP Events bindings, by state — counts only (RFC 0045 Q9), and
        // only where a binding is declared.
        #[cfg(feature = "mcp-events")]
        if !self.mcp_events.bindings.is_empty() {
            let (active, paused, refused) = self.mcp_events.counts();
            c["mcp_event_bindings_active"] = json!(active);
            c["mcp_event_bindings_paused"] = json!(paused);
            c["mcp_event_bindings_refused"] = json!(refused);
            // And the active ones by how they are delivered: `push`,
            // `poll`, `webhook`.
            for (mode, n) in self.mcp_events.modes() {
                c[format!("mcp_event_bindings_{mode}")] = json!(n);
            }
        }
        c
    }

    /// The conversations as `status` and the feed show them, each with the
    /// `contextId` its owner addresses it by beside the `id` it is kept under
    /// (the same, unless the owner is not an operator).
    fn conversation_views(&self) -> Vec<Value> {
        self.contexts
            .status()
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    /// `observability.status_values`: the current value of each listed memory
    /// key, for a client's `memory:<key>` chrome item. A key never written, or
    /// whose TTL has run out, is left out — an empty slot reads as broken,
    /// and an expired value still showing reads as current when the workflow
    /// that kept it fresh has stopped.
    ///
    /// Resolved at most once a second: `status` is polled, and the feed asks
    /// four times a second. Straight to the store rather than through
    /// `Memory`, which caches behind `&mut` — a read for display must not be
    /// able to disturb anything.
    pub(crate) fn status_values(&self) -> Value {
        const FRESH_FOR: Duration = Duration::from_secs(1);
        let keys = &self.settings.observability.status_values;
        if keys.is_empty() {
            return json!({});
        }
        let mut cache = self
            .status_values_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // The keys are part of the cache's identity: a reload that changes
        // the list is answered for the new list at once.
        if let Some((at, cached_keys, v)) = &*cache
            && at.elapsed() < FRESH_FOR
            && cached_keys == keys
        {
            return v.clone();
        }
        let now = now_ms();
        let mut out = serde_json::Map::new();
        for key in keys {
            if let Ok(Some(env)) = self.durable.get(Kind::Memory, key)
                && let Ok(rec) = serde_json::from_value::<crate::context::memory::Record>(env.state)
                && !rec.expired(now)
            {
                out.insert(key.clone(), rec.value);
            }
        }
        let v = Value::Object(out);
        *cache = Some((Instant::now(), keys.clone(), v.clone()));
        v
    }

    /// The status document for whoever a model's tool call or a turn acts
    /// for: the principal's own view ([`Runtime::status_value_for`]) when
    /// someone asked, the whole document when the runtime itself did.
    pub(crate) fn status_for(&self, principal: Option<&str>) -> Value {
        #[cfg(feature = "a2a")]
        if let Some(p) = self.acting_principal(principal) {
            return self.status_value_for(&p);
        }
        #[cfg(not(feature = "a2a"))]
        let _ = principal;
        self.status_value()
    }

    /// The status document `principal` may read.
    ///
    /// The operator reads it all. Anyone else gets the instance's facts, the
    /// workflows it may run, and — from [`Runtime::status_items`], through
    /// the one visibility rule the feed applies — its own runs,
    /// conversations and activity. Every other principal's work, and the
    /// instance's internals (subagents, children, timers, budget, counters,
    /// the store, the instruction), stay out: `status` is granted to every
    /// named caller, so what it returns is exactly what may be shown to any
    /// of them.
    #[cfg(feature = "a2a")]
    pub(crate) fn status_value_for(&self, principal: &crate::a2a::Principal) -> Value {
        if principal.is_operator() {
            return self.status_value();
        }
        let items = self.status_items();
        let section = |kind: &str| -> Vec<Value> {
            items
                .iter()
                .filter(|i| i.kind == kind && i.vis.admits(&principal.id, false))
                .map(|i| i.data.clone())
                .collect()
        };
        let mut doc = self.status_facts();
        doc["workflows"] = json!(
            self.workflows
                .values()
                .filter(|w| Runtime::may_run(principal, w))
                .map(|w| json!({"name": w.name}))
                .collect::<Vec<_>>()
        );
        doc["runs"] = json!(section("run"));
        doc["conversations"] = json!(section("conversation"));
        doc["activity"] = json!(section("activity"));
        doc
    }

    /// Every item of the status document that belongs to somebody, tagged
    /// with who may see it: runs and conversations (their owner's), subagents
    /// and OS children (the operator's), the activity of each unit at work
    /// (its task owner's) and the slim status (the operator's).
    ///
    /// The feed's section diff and the `status` op both read these, so what
    /// a principal can watch and what it can poll come from one list with
    /// one tag per item.
    #[cfg(feature = "a2a")]
    pub(crate) fn status_items(&self) -> Vec<StatusItem> {
        use super::a2a_server::FeedVis;
        let mut items = Vec::new();
        for (id, r) in &self.runs {
            items.push(StatusItem {
                key: format!("run:{id}"),
                kind: "run",
                vis: FeedVis::Owner(r.principal.clone()),
                data: r.summary(),
            });
        }
        for c in self.conversation_views() {
            let id = c["id"].as_str().unwrap_or("").to_string();
            let owner = c["principal"].as_str().map(str::to_string);
            items.push(StatusItem {
                key: format!("conv:{id}"),
                kind: "conversation",
                vis: FeedVis::Owner(owner),
                data: c,
            });
        }
        for (h, s) in &self.subagents {
            items.push(StatusItem {
                key: format!("sub:{h}"),
                kind: "subagent",
                vis: FeedVis::Operator,
                data: json!({"handle": s.handle, "mode": s.mode, "status": s.status, "tokens": s.tokens, "error": s.error, "updated": s.updated,
                             "template": s.template, "tier": s.tier, "reports_to": s.reports_to}),
            });
        }
        for c in self.children.status().as_array().into_iter().flatten() {
            let node = c["node"].as_u64().unwrap_or(0);
            items.push(StatusItem {
                key: format!("child:{node}"),
                kind: "child",
                vis: FeedVis::Operator,
                data: c.clone(),
            });
        }
        for a in self.activity_value().as_array().into_iter().flatten() {
            let id = a["id"].as_str().unwrap_or("").to_string();
            items.push(StatusItem {
                key: format!("activity:{id}"),
                kind: "activity",
                vis: self.activity_vis(a["task"].as_str()),
                data: a.clone(),
            });
        }
        items.push(StatusItem {
            key: "status".into(),
            kind: "status",
            vis: FeedVis::Operator,
            data: json!({
                "instance": self.instance,
                "model": self.turn_model(),
                "version": crate::VERSION,
                "draining": self.draining,
                "inbox_pending": self.inbox_queue.len(),
                "counters": self.counters_value(),
                "budget": self.governor.status(now_ms()),
                "store": {"kind": self.durable.store_kind(), "degraded": self.durable.is_degraded()},
                "values": self.status_values(),
                "skill_prefix": self.skills.prefix,
            }),
        });
        items
    }

    /// The shortest time until the next time-based wake (a timer, an armed
    /// schedule/loop start, a suspended wait deadline, a budget wait). Bounded
    /// below at 5 ms so a due deadline is serviced on the next pass without a
    /// busy spin.
    fn next_wake(&self) -> Duration {
        let now = now_ms();
        let mut soonest = now + 200;
        if let Some(t) = self.timers.next_deadline() {
            soonest = soonest.min(t);
        }
        // Only the starts that can fire: the state of a workflow since removed
        // (or disarmed) stays in the manifest, and its overdue deadline, which
        // nothing will ever fire or clear, held the loop at its 5 ms floor.
        self.durable.with_manifest(|m| {
            for w in self.workflows.values().filter(|w| w.armed) {
                // `poll_starts` holds a loop's deadline while a run of its
                // workflow is live; counted here, it woke the loop every 5 ms
                // until that run ended.
                let live = || {
                    self.runs
                        .values()
                        .any(|r| r.workflow == w.name && !r.status.is_terminal())
                };
                for s in w.start_steps() {
                    if s.kind == "loop" && live() {
                        continue;
                    }
                    let Some(st) = m.starts.get(&Self::start_key(&w.name, &s.id)) else {
                        continue;
                    };
                    for k in ["next_ms", "debounce_until"] {
                        if let Some(n) = st[k].as_u64() {
                            soonest = soonest.min(n);
                        }
                    }
                }
            }
        });
        for run in self.runs.values() {
            if run.status.is_terminal() {
                continue;
            }
            for step in run.steps.values() {
                if let Some(w) = &step.wait
                    && let Some(d) = w["deadline_ms"].as_u64()
                {
                    soonest = soonest.min(d);
                }
            }
        }
        if !self.pending.is_empty() || !self.turn_queue.is_empty() {
            soonest = soonest.min(now + 50);
        }
        // An MCP task's next poll, at the interval its server asked for.
        if let Some(due) = self.mcp_tasks.next_due() {
            soonest = soonest.min(due);
        }
        Duration::from_millis(soonest.saturating_sub(now).max(5))
    }

    /// The model window (compaction threshold base): `context.model_window`
    /// when set, else inferred from the model name.
    /// The model window (compaction threshold base).
    ///
    /// `context.model_window` wins, then the active tier's declared `window`,
    /// and only then the guess from the model NAME — a substring match that is
    /// simply wrong for any provider whose naming does not happen to match.
    /// A tier that declares its window replaces the guess with a fact. With
    /// `intelligence.routes`, the smallest of the turn model's and the
    /// routes' ([`Intelligence::turn_window`]).
    ///
    /// [`Intelligence::turn_window`]: crate::config::settings::Intelligence::turn_window
    pub(crate) fn model_window(&self) -> u64 {
        self.settings
            .context
            .model_window
            .unwrap_or_else(|| self.settings.intelligence.turn_window())
    }
}

/// One item of the status document, tagged with who may see it: the unit
/// the feed diffs and the `status` op filters.
#[cfg(feature = "a2a")]
pub(crate) struct StatusItem {
    /// Stable across ticks (`run:<id>`, `conv:<id>`, …): the feed's mark key,
    /// whose part after the `:` a departure names.
    pub(crate) key: String,
    /// The feed event kind (`run`, `conversation`, …).
    pub(crate) kind: &'static str,
    pub(crate) vis: super::a2a_server::FeedVis,
    pub(crate) data: Value,
}

/// A one-line summary of a status document, counting only what the document
/// holds — so a caller shown its own runs is not told how many there are in
/// all.
pub(crate) fn status_summary(status: &Value) -> String {
    let mut parts = Vec::new();
    for (section, noun) in [
        ("runs", "runs"),
        ("subagents", "subagents"),
        ("conversations", "conversations"),
    ] {
        if let Some(a) = status[section].as_array() {
            parts.push(format!("{} {noun}", a.len()));
        }
    }
    if let Some(active) = status["budget"].get("active") {
        parts.push(format!("budget active: {active}"));
    }
    format!("Status: {}", parts.join(", "))
}

/// The session a conversation turn a message event delivered through
/// `session` acts through: a firing's own authority stays with its run's
/// work, so a turn its work started by message acts through
/// [`HANDED_ON_SID`](crate::engine::run::HANDED_ON_SID), for nobody's grant
/// (RFC 0044 §5.12 E).
pub(crate) fn turn_session(session: Option<String>) -> Option<String> {
    match session {
        Some(s) if s.starts_with(crate::engine::run::UNATTENDED_SID_PREFIX) => {
            Some(crate::engine::run::HANDED_ON_SID.to_string())
        }
        other => other,
    }
}

// ---- ownership: who may act on a run or a subagent -------------------------

/// May `principal` act on an object owned by `owner`?
///
/// An operator always may. Anyone else only on what their principal ID owns —
/// the ID and nothing else, never the credential or session that presented it,
/// so a principal keeps its runs and subagents across a re-login and a token's
/// expiry, and two sessions of one principal are one owner. An object nobody
/// owns is the operator's alone.
pub(crate) fn may_act_on(principal: &crate::a2a::Principal, owner: Option<&str>) -> bool {
    principal.is_operator() || owner == Some(principal.id.as_str())
}

/// The principal a subagent record works for: its own, else the owner of the
/// run that spawned it, else the owner of the conversation, else its parent
/// subagent's — the order in which `requested_by` narrows who asked. `None`
/// when the chain ends without anyone, which leaves the subagent to the
/// operator.
pub(crate) fn inherited_principal(
    subagents: &BTreeMap<String, SubagentRecord>,
    record: &SubagentRecord,
    run_owner: impl Fn(&str) -> Option<String>,
    ctx_owner: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let mut cur = record;
    // Each hop is a distinct record, so the chain ends within as many hops
    // as there are records — the bound only guards a cycle.
    for _ in 0..=subagents.len() {
        if let Some(p) = &cur.principal {
            return Some(p.clone());
        }
        let by = cur.requested_by.as_ref()?;
        if let Some(p) = by["run"].as_str().and_then(&run_owner) {
            return Some(p);
        }
        if let Some(p) = by["ctx"].as_str().and_then(&ctx_owner) {
            return Some(p);
        }
        cur = subagents.get(by["subagent"].as_str()?)?;
    }
    None
}

impl Runtime {
    /// The run `id`, if `principal` may act on it. Unknown and not-yours are
    /// one answer, so a caller cannot probe for other principals' run ids.
    pub(crate) fn owned_run(
        &self,
        principal: &crate::a2a::Principal,
        id: &str,
    ) -> Option<&RunState> {
        self.runs
            .get(id)
            .filter(|r| may_act_on(principal, r.principal.as_deref()))
    }

    /// The subagent `handle`, if `principal` may act on it — asked before
    /// anything that could tell "not running" or "not warm" from "not yours".
    pub(crate) fn owned_subagent(
        &self,
        principal: &crate::a2a::Principal,
        handle: &str,
    ) -> Option<&SubagentRecord> {
        self.subagents
            .get(handle)
            .filter(|s| may_act_on(principal, s.principal.as_deref()))
    }

    /// Who a model's tool call acts for, when it acts for somebody.
    ///
    /// `None` is the runtime itself: work no caller asked for (a schedule, a
    /// webhook, `identity.autonomous_as`), on whose behalf the tools check
    /// nothing, as they never did. A caller the index knows — the operator
    /// and every declared rule id from the rules in force, and any other
    /// caller seen since they last changed — is itself, with its role and
    /// grants. An id the index does NOT know — one named by its evidence
    /// alone, whose work was restored, or whose rule a reload removed —
    /// fails closed: it acts as nobody but that id, with no role, so it keeps
    /// what it owns and can reach nothing else, and is never mistaken for the
    /// operator.
    pub(crate) fn acting_principal(&self, id: Option<&str>) -> Option<crate::a2a::Principal> {
        let id = id?;
        if let Some(p) = self.principal_index.get(id) {
            return Some(p.clone());
        }
        if id == self.settings.identity.autonomous_id() {
            return None;
        }
        Some(crate::a2a::Principal {
            id: id.to_string(),
            ..crate::a2a::Principal::anonymous()
        })
    }

    /// Whether the tool call `caller` may act on subagent `handle`.
    pub(crate) fn tool_owns_subagent(
        &self,
        caller: &super::tools::ToolCaller,
        handle: &str,
    ) -> bool {
        match self.acting_principal(caller.principal.as_deref()) {
            None => true,
            Some(p) => self.owned_subagent(&p, handle).is_some(),
        }
    }

    /// The principal a new subagent `record` works for: the spawning caller's
    /// own when it has one, else whoever owns what the caller is part of.
    pub(crate) fn spawn_principal(&self, record: &SubagentRecord) -> Option<String> {
        inherited_principal(
            &self.subagents,
            record,
            |r| self.runs.get(r).and_then(|r| r.principal.clone()),
            |c| self.contexts.get(c).and_then(|c| c.principal.clone()),
        )
    }
}

/// Whether a subagent record's status is final. Every status a child's
/// result can carry is ([`TerminalStatus`](crate::agentloop::stop::TerminalStatus)),
/// a budget's end included: a child stopped on its steps, its tokens or its
/// deadline is finished, and a record left looking live held a breadth slot
/// for ever, never answered a wait, and was spawned again at the next start.
pub(crate) fn is_terminal_status(s: &str) -> bool {
    matches!(
        s,
        "completed"
            | "failed"
            | "cancelled"
            | "refused"
            | "killed"
            | "crashed"
            | "retired"
            | "exhausted_steps"
            | "exhausted_tokens"
            | "deadline"
            | "stalled"
            | "loop_detected"
    )
}

/// Map a finished run's status onto a process exit code, so a caller can tell
/// *how* a job ended without parsing its output: refusal, budget exhaustion,
/// a missed deadline and an unreachable model each get their own code, and
/// anything still unfinished reports as partial.
pub fn run_exit_code(r: &RunState) -> i32 {
    match r.status {
        RunStatus::Completed => crate::exit::SUCCESS,
        RunStatus::Refused => crate::exit::REFUSED,
        RunStatus::Stalled => crate::exit::PARTIAL,
        RunStatus::Failed => {
            let e = r.error.as_deref().unwrap_or("");
            if e.contains("exhausted") || e.contains("budget") {
                crate::exit::BUDGET
            } else if e.contains("deadline") {
                crate::exit::DEADLINE
            } else if e.contains("intel") {
                crate::exit::INTEL_UNAVAILABLE
            } else {
                crate::exit::GENERIC
            }
        }
        RunStatus::Cancelled => crate::exit::GENERIC,
        _ => crate::exit::PARTIAL,
    }
}

/// The exit code a turn's outcome maps to, read as [`run_exit_code`] reads a
/// run's. A worker that died without a result says why in its own exit code
/// (`Exited(4)` when the model could not be reached), which is kept.
pub fn turn_exit_code(status: &str, error: Option<&str>) -> i32 {
    use crate::exit;
    match status {
        "completed" => exit::SUCCESS,
        "refused" => exit::REFUSED,
        "exhausted_steps" | "exhausted_tokens" => exit::BUDGET,
        "deadline" => exit::DEADLINE,
        _ => {
            let e = error.unwrap_or("");
            let died = e
                .split_once("Exited(")
                .and_then(|(_, rest)| rest.split_once(')'))
                .and_then(|(n, _)| n.parse::<i32>().ok())
                .filter(|c| {
                    [
                        exit::INTEL_UNAVAILABLE,
                        exit::MCP_REQUIRED_DOWN,
                        exit::BUDGET,
                        exit::DEADLINE,
                    ]
                    .contains(c)
                });
            match died {
                Some(c) => c,
                None if e.contains("exhausted") || e.contains("budget") => exit::BUDGET,
                None if e.contains("deadline") => exit::DEADLINE,
                None if e.contains("intel") => exit::INTEL_UNAVAILABLE,
                None => exit::GENERIC,
            }
        }
    }
}

#[cfg(test)]
mod terminal_status_tests {
    /// Every status a child's result carries ends its record.
    #[test]
    fn every_child_outcome_is_terminal() {
        use crate::agentloop::stop::TerminalStatus::*;
        for s in [
            Completed,
            Refused,
            ExhaustedSteps,
            ExhaustedTokens,
            Deadline,
            Stalled,
            LoopDetected,
            Cancelled,
            Crashed,
        ] {
            assert!(super::is_terminal_status(s.as_str()), "{}", s.as_str());
        }
        assert!(!super::is_terminal_status("running"));
        // An outcome added to the enum belongs in the list above: this match
        // stops compiling without it.
        let _every = |s: crate::agentloop::stop::TerminalStatus| match s {
            Completed | Refused | ExhaustedSteps | ExhaustedTokens | Deadline | Stalled
            | LoopDetected | Cancelled | Crashed => (),
        };
    }
}

#[cfg(test)]
mod turn_exit_tests {
    use super::turn_exit_code;
    use crate::exit;

    #[test]
    fn a_turn_outcome_maps_to_the_exit_contract() {
        for (status, error, code) in [
            ("completed", None, exit::SUCCESS),
            ("refused", None, exit::REFUSED),
            ("exhausted_steps", None, exit::BUDGET),
            ("exhausted_tokens", None, exit::BUDGET),
            ("deadline", None, exit::DEADLINE),
            (
                "failed",
                Some("intel: connection refused"),
                exit::INTEL_UNAVAILABLE,
            ),
            (
                "failed",
                Some("worker exited without a result (Exited(4))"),
                exit::INTEL_UNAVAILABLE,
            ),
            (
                "failed",
                Some("worker exited without a result (Signaled(9))"),
                exit::GENERIC,
            ),
            ("cancelled", None, exit::GENERIC),
        ] {
            assert_eq!(turn_exit_code(status, error), code, "{status} {error:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Instruction, may_act_on, status_summary};
    use crate::a2a::Principal;
    use crate::config::settings::Role;
    use serde_json::json;

    fn principal(id: &str, role: Role, grants: &[&str], rate: Option<&str>) -> Principal {
        Principal {
            id: id.into(),
            role,
            grants: grants.iter().map(|g| (*g).to_string()).collect(),
            rate: rate.map(str::to_string),
            ..Principal::anonymous()
        }
    }

    /// Ownership is the principal ID and nothing else. The same person can
    /// arrive as two `Principal` values — a second session, a re-login after
    /// a reload changed their grants or rate — and both must own what either
    /// started; a different ID owns nothing of theirs, whatever it holds.
    /// `owned_run` and `owned_subagent` are this predicate over the record's
    /// owner, and the A2A ops answer its `false` with -32001.
    #[test]
    fn ownership_keys_on_the_principal_id() {
        let first = principal("user:alice", Role::User, &[], None);
        let again = Principal {
            labels: [("team".to_string(), "ops".to_string())].into(),
            ..principal("user:alice", Role::User, &["*"], Some("5/1s"))
        };
        for owner in [&first, &again] {
            for asker in [&first, &again] {
                assert!(
                    may_act_on(asker, Some(owner.id.as_str())),
                    "{asker:?} owns what {owner:?} started"
                );
            }
        }
        let bob = principal("user:bob", Role::User, &["*"], None);
        assert!(!may_act_on(&bob, Some("user:alice")), "not bob's");
        // Holding the owner's grants, or a role that is not operator, is no
        // ownership; the operator is the one role that acts on anything.
        let agent_alice = principal("agent:alice", Role::Agent, &["*"], None);
        assert!(!may_act_on(&agent_alice, Some("user:alice")));
        let operator = principal("operator", Role::Operator, &[], None);
        assert!(may_act_on(&operator, Some("user:alice")));
        // An object nobody owns is the operator's alone.
        assert!(may_act_on(&operator, None));
        assert!(!may_act_on(&first, None));
    }

    fn instruction(uri: Option<&str>, server: Option<&str>) -> Instruction {
        Instruction {
            text: "x".into(),
            source: "resource",
            uri: uri.map(str::to_string),
            server: server.map(str::to_string),
            version: 1,
            version_id: None,
            delivered_digest: None,
            id: None,
        }
    }

    #[test]
    fn a_served_instruction_re_reads_from_the_server_that_served_it() {
        assert_eq!(
            instruction(Some("instruction://ins_x@stable"), Some("registry")).source_ref(),
            Some("mcp://registry/instruction://ins_x@stable".to_string())
        );
        assert_eq!(
            instruction(Some("oci://h/r:t"), None).source_ref(),
            Some("oci://h/r:t".to_string())
        );
        assert_eq!(instruction(None, None).source_ref(), None);
    }

    /// `instruction.subscribe` with no uri follows the instruction where it
    /// was served; a uri the caller names is followed as named.
    #[test]
    fn subscribe_without_a_uri_follows_the_serving_server() {
        let served = instruction(Some("instruction://ins_x@stable"), Some("a"));
        assert_eq!(
            served.subscribe_target(&serde_json::json!({})),
            Some("mcp://a/instruction://ins_x@stable".to_string())
        );
        assert_eq!(
            served.subscribe_target(&serde_json::json!({"uri": "file://other"})),
            Some("file://other".to_string())
        );
        assert_eq!(
            instruction(None, None).subscribe_target(&serde_json::json!({})),
            None
        );
    }

    /// The one-line status a turn answers with counts what the asker's
    /// document holds and nothing else: a section the caller may not read is
    /// not counted as zero, it is not mentioned at all.
    #[test]
    fn a_status_summary_counts_only_the_returned_arrays() {
        let scoped = json!({"runs": [{"id": "r1"}], "conversations": [{"id": "c1"}, {"id": "c2"}]});
        assert_eq!(status_summary(&scoped), "Status: 1 runs, 2 conversations");
        let full = json!({
            "runs": [], "subagents": [{"handle": "h"}], "conversations": [],
            "budget": {"active": true},
        });
        assert_eq!(
            status_summary(&full),
            "Status: 0 runs, 1 subagents, 0 conversations, budget active: true"
        );
    }
}
