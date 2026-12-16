// SPDX-License-Identifier: AGPL-3.0-only
//! **A2A tasks**: a durable unit of work a principal started — a root-turn
//! answer, a workflow run, or a subagent — projected as an A2A `Task` (spec
//! shape, `TASK_STATE_*`). Tasks are persisted, so `GetTask` answers across a
//! restart; they stream status/artifact frames from run and turn events; and
//! cancelling one cancels the work it links to, which in turn cancels that
//! work's own children, so no orphan keeps running behind a cancelled task.

use crate::state::now_ms;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The A2A task state, kept here so the runtime does not depend on the `a2a`
/// feature-gated module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum State {
    #[default]
    Submitted,
    Working,
    InputRequired,
    /// The task waits for a person to sign in, out of band (A2A §7.6): at
    /// agentd's own link — a workflow's admission, a step-up — or at a
    /// peer's. No message answers it.
    AuthRequired,
    Completed,
    Failed,
    Canceled,
    Rejected,
}

impl State {
    pub fn wire(self) -> &'static str {
        match self {
            State::Submitted => "TASK_STATE_SUBMITTED",
            State::Working => "TASK_STATE_WORKING",
            State::InputRequired => "TASK_STATE_INPUT_REQUIRED",
            State::AuthRequired => "TASK_STATE_AUTH_REQUIRED",
            State::Completed => "TASK_STATE_COMPLETED",
            State::Failed => "TASK_STATE_FAILED",
            State::Canceled => "TASK_STATE_CANCELED",
            State::Rejected => "TASK_STATE_REJECTED",
        }
    }
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            State::Completed | State::Failed | State::Canceled | State::Rejected
        )
    }
    /// The task state a run status maps to.
    pub fn from_run(status: &str) -> State {
        match status {
            "completed" => State::Completed,
            "refused" => State::Rejected,
            "cancelled" => State::Canceled,
            "running" | "suspended" | "paused" | "pending" => State::Working,
            _ => State::Failed,
        }
    }
}

/// What a task is attached to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Link {
    Run {
        id: String,
    },
    Subagent {
        handle: String,
    },
    /// A short-lived turn answer for a conversation.
    Turn {
        ctx: String,
    },
}

/// A webhook a caller registered for this task's updates (A2A push
/// notifications). `token` is echoed back in `X-A2A-Notification-Token` (an
/// interop header the a2a-python 1.x receiver reads) so the
/// receiver can tell a real delivery from a stray POST; `auth` is a credential
/// agentd presents *to* the receiver.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PushTarget {
    pub id: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<PushAuth>,
}

/// The spec's `AuthenticationInfo`: what goes in the `Authorization` header of
/// every delivery, as `<scheme> <credentials>`.
///
/// Any scheme the caller names is honoured, not only `Bearer` — the receiver is
/// the caller's, and what it accepts is the caller's business. The scheme is
/// kept exactly as registered; both halves were checked at registration
/// ([`crate::a2a::push::from_wire`]) so neither can smuggle a second header.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PushAuth {
    pub scheme: String,
    pub credentials: String,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// The most messages a task keeps for its `history`; the oldest go first.
pub const MAX_TASK_MESSAGES: usize = 64;
/// The most bytes (serialized) those messages may hold together. A count
/// alone would let a handful of pasted documents make every task record — and
/// every `GetTask` — megabytes long.
pub const MAX_TASK_MESSAGE_BYTES: usize = 256 * 1024;

/// One entry of the conversation a task carries as the spec's `Task.history`.
///
/// Kept apart from [`Task::history`], which is the STATE transitions: this is
/// who said what. The reply is not here — it is the task's result artifact —
/// and neither is the status message that is current, which the task's
/// `status` already carries; history holds what came before it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskMessage {
    /// A caller's `Message`, in its wire form, as received — re-addressed to
    /// this task (see [`Task::record_inbound`]).
    Inbound { message: Value },
    /// A status message the agent authored: an `input-required` question, a
    /// note a gate settled with. `seq` is what names it on the wire
    /// (`<task>.status.<seq>`), while it is current and after it is superseded.
    /// `a2ui`, the A2UI messages it carried (RFC 0059 §5.3), rides in it as
    /// the `application/a2ui+json` DataPart wherever it is shown.
    Status {
        seq: u64,
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        a2ui: Option<Value>,
    },
}

impl TaskMessage {
    /// What an entry costs against [`MAX_TASK_MESSAGE_BYTES`].
    fn bytes(&self) -> usize {
        serde_json::to_vec(self).map(|v| v.len()).unwrap_or(0)
    }
}

/// The durable task record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Task {
    pub id: String,
    /// The `contextId` the task's OWNER addressed its conversation by — what
    /// the wire says, always. Two principals may use the same one and still
    /// hold two conversations (see [`Task::conversation`]).
    pub context_id: String,
    /// The conversation the runtime keeps this task's turns in: the internal
    /// key a non-operator's `contextId` was bound to at ingress
    /// (`runtime::conversations`), or the id itself for an operator, a run
    /// and the root agent. Never on the wire.
    pub conversation: String,
    #[serde(default)]
    pub state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    pub link: Link,
    /// The status message (for `input-required` and terminal explanations).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// The shape a gate's answer must take (`human.schema` / `ask_human`).
    ///
    /// Carried on the task because the QUESTION alone does not tell a client
    /// how to ask it. With the schema, "pick one of these three" renders as
    /// three options instead of a text box the person has to guess the wording
    /// for — and the answer is already the right shape when it comes back.
    ///
    /// On the wire it is the Structured Input extension's `input_schema`
    /// DataPart of the `input-required` status message (RFC 0059 §3.1).
    /// Set only through [`Task::open_ask`] and [`Task::close_ask`], which
    /// keep [`Task::ask_id`] beside it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_schema: Option<Value>,
    /// The id of the open input request: the `id` its `input_schema` part
    /// carries and a `structured_input` answer must repeat. Minted per
    /// request from [`Task::ask_seq`], so no later request on the task
    /// reuses it, and kept through every re-ask of the same request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_id: Option<String>,
    /// How many input requests the task has opened: what names the next.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ask_seq: u64,
    /// Why the last structured answer to the open request was refused, in
    /// the JSON Schema Basic output format: the re-ask's `validation_error`
    /// part. `None` on the first ask and on a re-ask that validated nothing
    /// (an answer for another request).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_errors: Option<Value>,
    /// Where the gate is announced: the `channel` of the instruction
    /// document's `::human` it was addressed to. A place a bridge routes the
    /// question to, never who may answer it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_channel: Option<String>,
    /// The A2UI surface the open request is answered on (RFC 0059 §5.2): an
    /// `action` on it, from a renderer, is the answer. Set and cleared with
    /// the request ([`Task::open_ask`], [`Task::close_ask`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_surface: Option<AskSurface>,
    /// The A2UI catalogs the renderer behind the latest caller's message
    /// supports (its `a2uiRendererCapabilities["1.0"]`): what agentd may
    /// paint for it until the next message says otherwise. Capabilities are
    /// per message (A2UI's A2A extension, "Capability scoping"), so a
    /// message that carries none empties it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub renderer: Vec<String>,
    /// The catalogs that renderer declared inline
    /// (`a2uiRendererCapabilities["1.0"].inlineCatalogs`), as sent: held
    /// for this task alone, per message as [`Task::renderer`] is, and used
    /// only where `a2ui.inline_catalogs` takes them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_catalogs: Vec<Value>,
    /// The renderer's calls for agent functions this task answers (RFC 0059
    /// §5.3), in the order they came: each a run of the function's
    /// workflow, until all are answered. Durable with the task, so a run
    /// that finishes after a restart still answers its call.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub function_calls: Vec<FunctionCall>,
    /// The application's own tools the latest caller message offered (RFC
    /// 0059 §4.4, AG-UI frontend tools): each `{name, description,
    /// parameters?}`, offered to the turn the task's work runs beside
    /// agentd's own, and run by the application. Per message, as the
    /// renderer is: a message that carries none empties it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_tools: Vec<Value>,
    /// The calls of those tools the task's work made, in call order, and
    /// what the application answered. Durable with the task: an answer that
    /// lands while no turn waits for it (a restart replays the turn) is
    /// kept until the turn calls again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_calls: Vec<ClientCall>,
    /// The A2UI messages the current status message carries (with
    /// [`Task::message`], numbered [`Task::status_seq`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub a2ui: Option<Value>,
    /// The open gate is one agentd raised itself — a `security.policies`
    /// ask, a Company's gate — never a model's `ask_human` or a workflow's
    /// `human` step (RFC 0044 §5.10 rule 5, T29): a display client shows it
    /// with a badge no question's text can earn.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub security_gate: bool,
    /// The person's consent gate the task waits on, while it is open (RFC
    /// 0044 §5.10): `{gate, kind}`, and for a sign-in gate where to sign
    /// in — what the person's display client answers it by. Never its
    /// nonce: the person reads that from `delegation.list`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_gate: Option<serde_json::Value>,
    /// Where the person signs in at their IdP for the enrolment this task
    /// is (RFC 0044 §5.4): `{idp, start_uri, expires_at}` — a single-use
    /// start link on the listener origin, which their own browser opens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in_link: Option<serde_json::Value>,
    /// The Company sign-in this task's gate is (RFC 0047 §5.7), while it is
    /// open. Durable with the task: a sign-in does not outlive the process
    /// that started it, so a restart that finds one ends it `interrupted`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<SignInGate>,
    /// The other Company gate this task is (RFC 0047 §5.8), while it is
    /// open: the User's approval of an operation, or their Direct
    /// Conversation — the question whether to join, then its relay. Durable
    /// with the task: a restart ends a question it finds open, and binds a
    /// relay again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company_gate: Option<CompanyGate>,
    /// The sign-in to an MCP server this task's gate is (RFC 0055 §4.3),
    /// while it is open: the server, and where and how its person signs in.
    /// Durable with the task: a grant does not outlive the process that
    /// started it, so a restart that finds one open closes it, and a new
    /// sign-in starts when a step waits for the server again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_sign_in: Option<McpSignInGate>,
    /// The handle of the MCP task whose question this task's gate puts
    /// (RFC 0054): a task made for the question alone. Durable with the
    /// task: an answer is not kept across a restart, so a restart that finds
    /// one open ends it, and the question is put again if the server still
    /// asks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_question: Option<String>,
    /// The command op that opened this task, when a command did (a built-in
    /// op, or a workflow's declared `a2a` command). What marks the result as
    /// the command vocabulary's data rather than an answer in prose.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// The terminal result (a distillate / output).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default)]
    pub created: u64,
    #[serde(default)]
    pub updated: u64,
    /// The transition history (state, ts).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<Value>,
    /// The conversation, oldest first, within [`MAX_TASK_MESSAGES`] and
    /// [`MAX_TASK_MESSAGE_BYTES`]. Durable with the task, so `GetTask` after a
    /// restart still shows the prompt that started it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub messages: Vec<TaskMessage>,
    /// The `seq` of the current status message (`message`); `0` before the
    /// task has had one. Counted, never reused, so an id a client has already
    /// rendered keeps naming the same text.
    #[serde(default)]
    pub status_seq: u64,
    /// Where to POST this task's updates, for a caller that would rather be
    /// told than hold a stream open. Durable with the task, so a restart keeps
    /// the promise the caller was given.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub push: Vec<PushTarget>,
    /// The span the task's work is done in: the unit of work the message that
    /// opened it became — continuing the caller's trace when its request named
    /// one — or the run or turn whose gate it is. A message that continues the
    /// task continues it, and a push about the task is a span of it. Durable
    /// with the task, so a restored task keeps it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<crate::obs::trace::TraceContext>,
    #[serde(skip)]
    pub dirty: bool,
    /// Settled, and not read back since. A blocking `SendMessage` answers
    /// with a `GetTask` the handler makes AFTER the terminal event — a second
    /// round trip — so retention spares a task so marked for a short grace
    /// rather than answer that caller "not found" for a task that completed.
    /// In memory only: after a restart no send is waiting on anything.
    #[serde(skip)]
    pub unread: bool,
}

/// The application's tools a message offers (RFC 0059 §4.4): its
/// `metadata.agui.tools`, as the AG-UI door writes them from a run's input.
pub fn client_tools_of(message: &Value) -> Vec<Value> {
    message
        .pointer("/metadata/agui/tools")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter(|t| t.is_object()).cloned().collect())
        .unwrap_or_default()
}

/// The metadata key that marks a DataPart as the application's answer to a
/// call of one of its tools: `data` is `{toolCallId, content, error?}`.
pub const TOOL_RESULT: &str = "aguiToolResult";

/// The answers to the application's tool calls `message` carries: `(call
/// id, answer)`, in order.
pub fn tool_results_of(message: &Value) -> Vec<(String, ClientAnswer)> {
    message
        .get("parts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|p| p.pointer(&format!("/metadata/{TOOL_RESULT}")) == Some(&Value::Bool(true)))
        .filter_map(|p| {
            let d = p.get("data")?;
            let id = d.get("toolCallId")?.as_str()?.to_string();
            let content = match d.get("content") {
                Some(Value::String(s)) => s.clone(),
                None | Some(Value::Null) => String::new(),
                Some(v) => v.to_string(),
            };
            let error = d.get("error").and_then(Value::as_str).map(str::to_string);
            Some((id, ClientAnswer { content, error }))
        })
        .collect()
}

/// The DataPart answering call `id` (wire form), as [`tool_results_of`]
/// reads it.
pub fn tool_result_part(id: &str, content: &str, error: Option<&str>) -> Value {
    let mut data = json!({"toolCallId": id, "content": content});
    if let Some(e) = error {
        data["error"] = json!(e);
    }
    json!({"data": data, "mediaType": "application/json", "metadata": {TOOL_RESULT: true}})
}

/// A renderer's call for an agent function ([`Task::function_calls`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FunctionCall {
    /// The `callAgentFunction` body, as it came.
    pub call: Value,
    /// The run answering it; `None` when it was answered at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    /// When it is answered with a timeout, its run cancelled.
    #[serde(default)]
    pub deadline_ms: u64,
    /// The `agentFunctionResponse` message, once there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<Value>,
}

/// A call of the application's own tool ([`Task::client_calls`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientCall {
    /// The model's id for the call: the `toolCallId` the application
    /// answers.
    pub id: String,
    /// The ids the same call took again when a replayed turn made it anew
    /// (same tool, same arguments) after a restart.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also: Vec<String>,
    pub name: String,
    /// The argument text, as the model wrote it.
    #[serde(default)]
    pub arguments: String,
    /// What the application answered, once it has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<ClientAnswer>,
    /// The answer reached the turn.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub delivered: bool,
}

impl ClientCall {
    /// Whether `id` names this call.
    pub fn is(&self, id: &str) -> bool {
        self.id == id || self.also.iter().any(|a| a == id)
    }
}

/// An application's answer to a [`ClientCall`]: its tool message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientAnswer {
    pub content: String,
    /// Set when the tool failed (or the person declined it): why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The A2UI surface a gate is answered on ([`Task::ask_surface`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskSurface {
    /// The surface's id.
    pub id: String,
    /// The answer is the whole `action` (a `ui` step's `await: action`);
    /// otherwise it is the action's `context`, held to the gate's schema (a
    /// question asked as a form, `human.ui`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub whole: bool,
}

/// A Company sign-in a task's gate is ([`Task::sign_in`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignInGate {
    /// The company entry the User is signing in at.
    pub company: String,
    /// The task exists only for the sign-in: it ends with it.
    pub standalone: bool,
}

/// A sign-in to an MCP server a task's gate is ([`Task::mcp_sign_in`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpSignInGate {
    /// The `mcp.servers` entry being signed in to.
    pub server: String,
    /// The task exists only for the sign-in: it ends with it.
    pub standalone: bool,
    /// `device` or `browser`.
    pub method: String,
    /// Where the person signs in.
    pub url: String,
    /// The code they enter or check there (device grant).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

/// A Company gate a task is ([`Task::company_gate`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompanyGate {
    /// The company entry.
    pub company: String,
    pub kind: CompanyGateKind,
    /// The task exists only for the gate: it ends with it.
    pub standalone: bool,
}

/// What a Company gate asks the User.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CompanyGateKind {
    /// To approve one revision of an operation.
    Operation { operation: String },
    /// To talk with the Company directly after `conversation`: while the
    /// User's first message is on its way, `joining` is it, so a restart
    /// sends it again under the id it was sent with; once they joined,
    /// `joined` is the Direct Conversation their messages here are relayed
    /// to.
    Direct {
        conversation: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        joining: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        joined: Option<String>,
    },
}

impl Task {
    pub fn new(id: &str, context_id: &str, principal: Option<&str>, link: Link) -> Task {
        let now = now_ms();
        Task {
            ask_schema: None,
            ask_id: None,
            ask_seq: 0,
            ask_errors: None,
            ask_channel: None,
            ask_surface: None,
            renderer: Vec::new(),
            inline_catalogs: Vec::new(),
            function_calls: Vec::new(),
            client_tools: Vec::new(),
            client_calls: Vec::new(),
            a2ui: None,
            security_gate: false,
            consent_gate: None,
            sign_in_link: None,
            sign_in: None,
            company_gate: None,
            mcp_sign_in: None,
            mcp_question: None,
            id: id.to_string(),
            context_id: context_id.to_string(),
            conversation: context_id.to_string(),
            state: State::Submitted,
            principal: principal.map(str::to_string),
            link,
            message: None,
            command: None,
            result: None,
            created: now,
            updated: now,
            history: vec![json!({"state": State::Submitted.wire(), "ts": now})],
            messages: Vec::new(),
            status_seq: 0,
            push: Vec::new(),
            trace: None,
            dirty: true,
            unread: false,
        }
    }

    /// Open an input request on the task: `schema` is the shape its answer
    /// must take, or `None` for a gate that takes words. A request with a
    /// schema gets a fresh id ([`Task::ask_id`]); the errors of the last
    /// one are gone with it.
    pub fn open_ask(&mut self, schema: Option<Value>) {
        self.ask_errors = None;
        self.ask_surface = None;
        self.ask_id = schema.as_ref().map(|_| {
            self.ask_seq += 1;
            format!("ask-{}", self.ask_seq)
        });
        self.ask_schema = schema;
        self.dirty = true;
    }

    /// Close the open input request, answered or ended.
    pub fn close_ask(&mut self) {
        self.ask_surface = None;
        self.ask_schema = None;
        self.ask_id = None;
        self.ask_errors = None;
        self.dirty = true;
    }

    /// The span the task's work is done in, set once: the first unit of work
    /// it tracks names it, and every later one continues it.
    pub fn set_trace(&mut self, trace: crate::obs::trace::TraceContext) {
        if self.trace.is_none() {
            self.trace = Some(trace);
            self.dirty = true;
        }
    }

    /// Whether `principal` may see this task at all: an operator sees every
    /// task, anyone else only the ones it started. Every read of a task —
    /// get, list, cancel, the push family — asks this one question, so "not
    /// yours" cannot mean different things on different paths.
    pub fn is_visible_to(&self, principal: &crate::a2a::Principal) -> bool {
        principal.is_operator() || self.principal.as_deref() == Some(principal.id.as_str())
    }

    /// Put the task in conversation `key`, which its owner knows as `wire`.
    ///
    /// A turn's link names the conversation too, and says it the owner's way:
    /// the link is shown to the owner, and the key is the runtime's.
    pub fn set_conversation(&mut self, key: &str, wire: &str) {
        self.conversation = key.to_string();
        self.context_id = wire.to_string();
        if let Link::Turn { ctx } = &mut self.link
            && ctx == key
        {
            *ctx = wire.to_string();
        }
        self.dirty = true;
    }

    /// Link a message's task to the run the message started: a declared
    /// command's run, which an `a2a` start node fired from the message the
    /// task tracks. From then on the task is the run's, as a `workflow.run`
    /// task is — its annotations say so, and `CancelTask` on it cancels the
    /// run. Only a turn's link is replaced: a task already tracking a run
    /// or a subagent keeps what it tracks. And only for a run its owner's
    /// (`run_principal`): a run someone else started on the task — an
    /// operator's — is not the owner's to cancel through it. Whether it
    /// changed.
    pub fn link_run(&mut self, run: &str, run_principal: Option<&str>) -> bool {
        if !matches!(self.link, Link::Turn { .. })
            || self.principal.is_none()
            || self.principal.as_deref() != run_principal
        {
            return false;
        }
        self.link = Link::Run {
            id: run.to_string(),
        };
        self.dirty = true;
        true
    }

    /// Whether a `contextId` filter names this task's conversation.
    ///
    /// An operator addresses conversations by the runtime's key — the one the
    /// `status` op lists — and may also use the id an owner sent, so either
    /// matches. Anyone else has only its own ids: its task matches the
    /// `contextId` it sent, and no internal key does, so a caller cannot
    /// reach a conversation through a name the runtime chose.
    pub fn matches_context(&self, id: &str, operator: bool) -> bool {
        self.context_id == id || (operator && self.conversation == id)
    }

    pub fn transition(&mut self, state: State, message: Option<String>) {
        if self.state == state && self.message == message {
            return;
        }
        self.state = state;
        // A NEW status text is a new message: numbered, and entered into the
        // conversation now, so it sits in history where it was said rather
        // than where it was superseded. Repeating the current text is the same
        // message, and keeps its id.
        if let Some(text) = message
            && self.message.as_deref() != Some(text.as_str())
        {
            self.status_seq += 1;
            self.push_message(TaskMessage::Status {
                seq: self.status_seq,
                text: text.clone(),
                a2ui: None,
            });
            self.message = Some(text);
            self.a2ui = None;
        }
        self.updated = now_ms();
        self.history
            .push(json!({"state": state.wire(), "ts": self.updated}));
        if self.history.len() > 64 {
            self.history.remove(0);
        }
        self.dirty = true;
    }

    /// [`Self::transition`] to `state` with a NEW status message, `text`
    /// carrying the A2UI messages `a2ui` (RFC 0059 §5.3): a status of its
    /// own even when the words repeat the last, because what it paints is
    /// new. Entered into the conversation like any status message, so a
    /// client reading the task's history later finds the surface where it
    /// was painted.
    pub fn transition_with_a2ui(&mut self, state: State, text: String, a2ui: Value) {
        self.state = state;
        self.status_seq += 1;
        self.push_message(TaskMessage::Status {
            seq: self.status_seq,
            text: text.clone(),
            a2ui: Some(a2ui.clone()),
        });
        self.message = Some(text);
        self.a2ui = Some(a2ui);
        self.updated = now_ms();
        self.history
            .push(json!({"state": state.wire(), "ts": self.updated}));
        if self.history.len() > 64 {
            self.history.remove(0);
        }
        self.dirty = true;
    }

    /// [`Self::transition`] to `state` with a status text shown while it is
    /// current and never entered into the conversation: a secret a gate
    /// shows its person — a sign-in code, which whoever holds it can complete
    /// as themselves — that the next status supersedes and no history keeps,
    /// so nothing that replays the task reads it.
    pub fn transition_unrecorded(&mut self, state: State, text: String) {
        self.state = state;
        // Its own id on the wire, so it is never taken for the status it
        // replaced, nor that one for it.
        self.status_seq += 1;
        self.message = Some(text);
        self.a2ui = None;
        self.updated = now_ms();
        self.history
            .push(json!({"state": state.wire(), "ts": self.updated}));
        if self.history.len() > 64 {
            self.history.remove(0);
        }
        self.dirty = true;
    }

    /// Enter a caller's `Message` into the conversation.
    ///
    /// Stored as the caller sent it, with three fields set to this task's: its
    /// role is `ROLE_USER` (a caller is never the agent, whatever it claimed),
    /// and its `taskId`/`contextId` name this task — a new task's message
    /// arrives without them, and history should not say it was addressed
    /// nowhere. The caller's `messageId` is kept: it is how a client finds its
    /// own prompt again.
    ///
    /// The renderer's inline catalogs are kept apart only where agentd takes
    /// them (`inline`, `a2ui.inline_catalogs`): the card says it takes none
    /// otherwise, and they are then nothing to hold. Kept, they count
    /// against the history's byte bound.
    pub fn record_inbound(&mut self, message: &Value, inline: bool) {
        let Some(o) = message.as_object() else {
            return;
        };
        let renders = crate::a2ui::renderer_catalogs(message);
        self.inline_catalogs = match renders {
            Some(_) if inline => crate::a2ui::inline_catalogs(message),
            _ => Vec::new(),
        };
        self.renderer = renders.unwrap_or_default();
        self.client_tools = client_tools_of(message);
        let mut o = o.clone();
        o.insert("role".into(), json!("ROLE_USER"));
        o.insert("taskId".into(), json!(self.id));
        o.insert("contextId".into(), json!(self.context_id));
        self.push_message(TaskMessage::Inbound {
            message: Value::Object(o),
        });
    }

    /// Whether the conversation holds a caller's message `message_id` — one
    /// the caller is sending again.
    pub fn holds_inbound(&self, message_id: &str) -> bool {
        self.messages.iter().any(
            |m| matches!(m, TaskMessage::Inbound { message } if message["messageId"] == message_id),
        )
    }

    /// Append to the conversation, dropping the oldest entries until both
    /// bounds hold again — never the one just appended. A single message over
    /// the byte bound (the listener accepts bodies well past it) stays alone:
    /// emptying the history would lose the very prompt that opened the task,
    /// and that message is already bounded by the request it arrived in.
    fn push_message(&mut self, m: TaskMessage) {
        self.messages.push(m);
        // The renderer's inline catalogs, kept beside the history, are
        // weighed with it.
        let mut total: usize = self.messages.iter().map(TaskMessage::bytes).sum::<usize>()
            + serde_json::to_vec(&self.inline_catalogs)
                .map(|v| v.len())
                .unwrap_or(0);
        while self.messages.len() > 1
            && (self.messages.len() > MAX_TASK_MESSAGES || total > MAX_TASK_MESSAGE_BYTES)
        {
            total -= self.messages.remove(0).bytes();
        }
        self.dirty = true;
    }

    pub fn set_result(&mut self, v: Value) {
        self.result = Some(v);
        self.updated = now_ms();
        self.dirty = true;
    }

    /// The A2A `Task` object — what `GetTask`, `CancelTask` and a `SendMessage`
    /// reply carry. Built from the specification's own types, so the wire
    /// spellings are not ours to get wrong; see [`crate::a2a::wire`].
    #[cfg(feature = "a2a")]
    pub fn to_a2a(&self, ann: crate::a2a::wire::Annotations) -> Value {
        crate::a2a::wire::to_wire(&crate::a2a::wire::task(self, ann))
    }

    /// The projection `ListTasks` returns: the same `Task`, cut to what the
    /// caller asked a listing to carry (see [`crate::a2a::wire::ListView`]).
    #[cfg(feature = "a2a")]
    pub fn summary(
        &self,
        view: crate::a2a::wire::ListView,
        ann: crate::a2a::wire::Annotations,
    ) -> Value {
        crate::a2a::wire::to_wire(&crate::a2a::wire::task_listed(self, view, ann))
    }
}
#[cfg(test)]
mod tests {
    /// The application's answers ride a message as tagged DataParts, read
    /// back as they were written; an untagged DataPart is no answer. Its
    /// tools ride the message's metadata, and each inbound message replaces
    /// the task's.
    #[test]
    fn tool_results_and_tools_ride_a_message() {
        use super::*;
        let m = json!({"parts": [
            {"text": "words"},
            tool_result_part("call_1", "done", None),
            tool_result_part("call_2", "", Some("declined")),
            {"data": {"toolCallId": "call_3", "content": "x"}},
        ], "metadata": {"agui": {"tools": [{"name": "show_toast", "description": "d"}, 7]}}});
        let r = tool_results_of(&m);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].0, "call_1");
        assert_eq!(r[0].1.content, "done");
        assert_eq!(r[1].1.error.as_deref(), Some("declined"));
        let mut t = Task::new("t", "c", Some("p"), Link::Turn { ctx: "c".into() });
        t.record_inbound(&m, false);
        assert_eq!(
            t.client_tools.len(),
            1,
            "a tool that is no object is not one"
        );
        t.record_inbound(&json!({"parts": [{"text": "next"}]}), false);
        assert!(t.client_tools.is_empty(), "tools are per message");
        let call = ClientCall {
            id: "a".into(),
            also: vec!["b".into()],
            name: "n".into(),
            arguments: String::new(),
            answer: None,
            delivered: false,
        };
        assert!(call.is("a") && call.is("b") && !call.is("c"));
    }

    /// A turn's task is relinked to the run its message started only when
    /// the run is its owner's; another principal's run, a task with no
    /// owner, and a task already tracking work keep their link.
    #[test]
    fn a_task_is_linked_only_to_its_owners_run() {
        let turn = || Task::new("t", "c", Some("user:alice"), Link::Turn { ctx: "c".into() });
        let mut t = turn();
        assert!(!t.link_run("r-op", Some("operator")), "another's run");
        assert!(!t.link_run("r-none", None), "a run nobody owns");
        assert_eq!(t.link, Link::Turn { ctx: "c".into() });
        assert!(t.link_run("r-1", Some("user:alice")));
        assert_eq!(t.link, Link::Run { id: "r-1".into() });
        assert!(!t.link_run("r-2", Some("user:alice")), "already a run's");
        let mut ownerless = Task::new("t2", "c", None, Link::Turn { ctx: "c".into() });
        assert!(!ownerless.link_run("r-3", None));
    }

    use super::*;

    /// The durable record's own behaviour. What it looks like on the wire is
    /// `a2a::wire`'s job, and is tested there against the spec's types.
    #[test]
    fn a_task_records_its_lifecycle_and_survives_a_round_trip() {
        let mut t = Task::new(
            "task-1",
            "ctx-1",
            Some("user:a"),
            Link::Run { id: "r1".into() },
        );
        assert_eq!(t.state, State::Submitted);
        t.transition(State::Working, None);
        t.transition(State::Working, None); // idempotent
        assert_eq!(t.history.len(), 2);
        t.set_result(json!({"answer": 42}));
        t.transition(State::Completed, Some("done".into()));
        assert!(t.state.is_terminal());
        assert_eq!(t.message.as_deref(), Some("done"));
        assert_eq!(State::from_run("refused"), State::Rejected);
        assert_eq!(State::from_run("running"), State::Working);

        let v = serde_json::to_value(&t).unwrap();
        let back: Task = serde_json::from_value(v).unwrap();
        assert_eq!(back.state, t.state);
        assert_eq!(back.history.len(), t.history.len());
        assert!(!back.dirty);
    }

    /// A status said unrecorded — a gate's sign-in code — is the task's
    /// status while current, under an id of its own, and never in its
    /// history: superseded, it is gone.
    #[test]
    fn an_unrecorded_status_is_shown_and_never_kept() {
        let mut t = Task::new("t", "c", Some("user:a"), Link::Run { id: "r".into() });
        t.transition(State::Working, Some("working on it".into()));
        t.transition_unrecorded(State::InputRequired, "enter the code WDJB-MJHT".into());
        assert_eq!(t.state, State::InputRequired);
        assert_eq!(t.message.as_deref(), Some("enter the code WDJB-MJHT"));
        let statuses = |t: &Task| -> Vec<(u64, String)> {
            t.messages
                .iter()
                .filter_map(|m| match m {
                    TaskMessage::Status { seq, text, .. } => Some((*seq, text.clone())),
                    TaskMessage::Inbound { .. } => None,
                })
                .collect()
        };
        assert_eq!(statuses(&t), [(1, "working on it".to_string())]);
        assert_eq!(t.status_seq, 2, "the code's status has an id of its own");
        t.transition(State::Working, Some("signed in".into()));
        assert_eq!(
            statuses(&t),
            [
                (1, "working on it".to_string()),
                (3, "signed in".to_string())
            ]
        );
        assert!(!format!("{t:?}").contains("WDJB-MJHT"));
    }

    /// The conversation stays within both bounds by dropping its oldest
    /// entries, and a status message keeps its number from the moment it is
    /// said: superseding it, or saying the same thing again, never renumbers
    /// what a client has already rendered.
    #[test]
    fn history_is_bounded_and_status_ids_are_stable() {
        let mut t = Task::new("t", "c", Some("user:a"), Link::Turn { ctx: "c".into() });
        let said = |n: usize| json!({"messageId": format!("m{n}"), "role": "ROLE_AGENT", "parts": [{"text": format!("hi {n}")}]});

        // An inbound message is the caller's, addressed to this task.
        t.record_inbound(&said(0), false);
        let TaskMessage::Inbound { message } = &t.messages[0] else {
            panic!("an inbound entry: {:?}", t.messages);
        };
        assert_eq!(message["role"], "ROLE_USER", "a caller is never the agent");
        assert_eq!(message["taskId"], "t");
        assert_eq!(message["contextId"], "c");
        assert_eq!(message["messageId"], "m0", "the caller's id is kept");

        // Status messages are numbered as they are said.
        t.transition(State::InputRequired, Some("Proceed?".into()));
        assert_eq!(t.status_seq, 1);
        t.transition(State::InputRequired, Some("Proceed?".into()));
        t.transition(State::Working, Some("Proceed?".into()));
        t.transition(State::Working, None);
        assert_eq!(t.status_seq, 1, "the same text is the same message");
        t.record_inbound(&said(1), false);
        t.transition(State::Working, Some("answered".into()));
        assert_eq!(t.status_seq, 2);
        let seqs: Vec<u64> = t
            .messages
            .iter()
            .filter_map(|m| match m {
                TaskMessage::Status { seq, .. } => Some(*seq),
                TaskMessage::Inbound { .. } => None,
            })
            .collect();
        assert_eq!(seqs, [1, 2], "numbered where said, never renumbered");
        assert!(
            matches!(&t.messages[1], TaskMessage::Status { seq: 1, text, .. } if text == "Proceed?"),
            "the question sits before the answer: {:?}",
            t.messages
        );

        // The count bound: the newest 64 survive.
        for n in 2..200 {
            t.record_inbound(&said(n), false);
        }
        assert_eq!(t.messages.len(), MAX_TASK_MESSAGES);
        let first = |t: &Task| match &t.messages[0] {
            TaskMessage::Inbound { message } => message["messageId"].clone(),
            other => panic!("{other:?}"),
        };
        assert_eq!(first(&t), json!(format!("m{}", 200 - MAX_TASK_MESSAGES)));

        // The byte bound: a few large messages push the oldest out while the
        // newest stays.
        let big = |n: usize| json!({"messageId": format!("big{n}"), "parts": [{"text": "x".repeat(60 * 1024)}]});
        for n in 0..6 {
            t.record_inbound(&big(n), false);
        }
        let total: usize = t.messages.iter().map(TaskMessage::bytes).sum();
        assert!(total <= MAX_TASK_MESSAGE_BYTES, "{total} bytes kept");
        assert_eq!(t.messages.len(), 4, "four 60 KiB messages fit, five do not");
        assert_eq!(first(&t), json!("big2"));

        // One message over the whole byte bound evicts everything older, and
        // is itself kept: the newest entry is never dropped.
        let huge = json!({"messageId": "huge", "parts": [{"text": "x".repeat(MAX_TASK_MESSAGE_BYTES + 1)}]});
        t.record_inbound(&huge, false);
        assert_eq!(t.messages.len(), 1, "{} kept", t.messages.len());
        assert_eq!(first(&t), json!("huge"));

        // Durable: the conversation and the numbering survive a round trip.
        let back: Task = serde_json::from_value(serde_json::to_value(&t).unwrap()).unwrap();
        assert_eq!(back.messages, t.messages);
        assert_eq!(back.status_seq, 2);
    }

    /// A renderer's inline catalogs are kept only where agentd takes them,
    /// and kept, they weigh against the history's byte bound.
    #[test]
    fn inline_catalogs_are_kept_only_when_taken_and_weigh_on_the_history() {
        use super::*;
        let catalog = json!({"catalogId": "https://app.example/c.json", "protocolVersion": "1.0",
                             "components": {"Note": {"type": "object", "description": "x".repeat(60 * 1024)}}});
        let declaring = |n: usize| {
            json!({"messageId": format!("m{n}"), "parts": [{"text": "hi"}],
                   "metadata": {"a2uiRendererCapabilities": {"1.0": {"supportedCatalogIds": [],
                       "inlineCatalogs": [catalog.clone()]}}}})
        };
        let mut off = Task::new("t", "c", Some("p"), Link::Turn { ctx: "c".into() });
        off.record_inbound(&declaring(0), false);
        assert!(off.inline_catalogs.is_empty(), "not taken, not kept");
        let mut on = Task::new("t", "c", Some("p"), Link::Turn { ctx: "c".into() });
        for n in 0..4 {
            on.record_inbound(&declaring(n), true);
        }
        assert_eq!(on.inline_catalogs.len(), 1);
        let kept: usize = on.messages.iter().map(TaskMessage::bytes).sum::<usize>()
            + serde_json::to_vec(&on.inline_catalogs).unwrap().len();
        assert!(kept <= MAX_TASK_MESSAGE_BYTES, "{kept} bytes kept");
        // Three ~60 KiB messages and the ~60 KiB catalog beside them: one
        // message fewer than the history alone would hold.
        assert_eq!(on.messages.len(), 3, "{} kept", on.messages.len());
    }

    /// A `contextId` filter: an operator matches a task by the runtime's key
    /// or by the owner's id; the owner by its own id only — the key the
    /// runtime bound it to is not a name the owner can use.
    #[test]
    fn matches_context_for_operators_and_owners() {
        let mut t = Task::new(
            "t",
            "mine",
            Some("user:a"),
            Link::Turn {
                ctx: "ctx-k".into(),
            },
        );
        assert_eq!(t.conversation, "mine", "a new task's key is its id");
        t.set_conversation("ctx-k", "mine");
        assert_eq!(t.context_id, "mine", "the wire says the owner's id");
        assert_eq!(t.conversation, "ctx-k");
        assert_eq!(
            t.link,
            Link::Turn { ctx: "mine".into() },
            "the link says it the owner's way"
        );
        // The operator: either name.
        assert!(t.matches_context("ctx-k", true));
        assert!(t.matches_context("mine", true));
        assert!(!t.matches_context("other", true));
        // The owner: its own id only.
        assert!(t.matches_context("mine", false));
        assert!(
            !t.matches_context("ctx-k", false),
            "a key is no owner's name"
        );
    }

    #[test]
    fn a_task_is_visible_to_its_owner_and_the_operator_only() {
        use crate::a2a::Principal;
        use crate::config::settings::Role;
        let who = |id: &str, role| Principal {
            id: id.into(),
            role,
            ..Principal::anonymous()
        };
        let t = Task::new("t", "c", Some("user:a"), Link::Turn { ctx: "c".into() });
        assert!(t.is_visible_to(&who("user:a", Role::User)));
        assert!(t.is_visible_to(&who("operator", Role::Operator)));
        assert!(!t.is_visible_to(&who("user:b", Role::User)));
        // An ownerless task is the operator's alone.
        let orphan = Task::new("o", "c", None, Link::Turn { ctx: "c".into() });
        assert!(!orphan.is_visible_to(&Principal::anonymous()));
        assert!(orphan.is_visible_to(&who("operator", Role::Operator)));
    }
}
