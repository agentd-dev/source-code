// SPDX-License-Identifier: AGPL-3.0-only
//! The **turn worker**: a child process (`Role::Turn`) that
//! runs ONE turn over the context slice the supervisor handed it — a root /
//! conversation turn, a bounded `agent` step, or a structured `think` — and
//! reports the transcript delta, the usage and the outcome (`TurnDone`).
//!
//! It calls the model and MCP tools itself; **internal** tools (memory, plan,
//! subagents, sleep, finish, …) are **round-tripped** to the supervisor
//! (`ToolRequest` → `ToolResult`) so state changes are made by the state
//! owner. Before each model call it may ask for budget admission
//! (`BudgetRequest` → `BudgetGrant`).
//!
//! The turn keeps tool results **structured** (`structuredContent` first,
//! text-JSON second, text last), validates a schema'd final answer and
//! re-asks on a miss, keeps a serializable transcript, estimates tokens for
//! admission, and detects call loops. The loop body is [`run_turn`], generic
//! over a [`Bridge`] so it is unit-testable in-process; [`run_turn_child`] is
//! the process entry.

use crate::context::{Msg, tokens};
use crate::intel::client::IntelClient;
use crate::jsonschema;
use crate::mcp::client::McpClient;
use crate::obs::log::Logger;
use crate::subagent::control::{Up, send_up};
use crate::subagent::protocol::{AgentMsg, SpawnPayload, TurnKind, TurnResult, TurnSpec};
use crate::subagent::replies::{Replies, Reply};
use crate::wire::intel::{Message, Request, ToolCall, Usage};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Default per-response completion cap.
pub const DEFAULT_MAX_TOKENS_PER_CALL: u32 = 4096;
/// Re-asks when a schema'd answer misses.
pub const SCHEMA_REASKS: u32 = 2;
/// The same tool call (name + args) this many times in one turn is a loop.
pub const LOOP_REPEATS: usize = 4;
/// Longest a single MCP tool call may take inside a turn.
pub const TOOL_CALL_CAP: Duration = Duration::from_secs(600);
/// How long before a call's bound its MCP task is handed over (half the
/// bound when that is shorter), so the model still has time to act on it.
pub const TASK_MARGIN: Duration = Duration::from_secs(30);

/// A budget grant as the worker sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct BudgetReply {
    pub ok: bool,
    pub wait_ms: u64,
    /// The cheaper model to continue on, on its own connection.
    pub degrade: Option<Box<crate::subagent::protocol::IntelConfig>>,
    pub reason: Option<String>,
}

/// The supervisor link: internal-tool and budget round-trips + cancellation.
pub trait Bridge {
    /// Execute an internal tool via the supervisor. `None` = no answer
    /// (cancelled / channel gone / deadline).
    fn tool_request(
        &mut self,
        name: &str,
        args: &Value,
        deadline: Instant,
    ) -> Option<(Value, bool)>;
    /// Ask for budget admission. `None` = no answer.
    fn budget_request(&mut self, estimate: u64, deadline: Instant) -> Option<BudgetReply>;
    fn cancelled(&self) -> bool;
    /// A progress event (liveness).
    fn progress(&mut self, _event: &str, _fields: Value) {}
    /// Why the supervisor refused the last [`Bridge::tool_request`], when it
    /// did: a code (`invalid_arguments`, `policy`, …), taken once.
    fn take_refused(&mut self) -> Option<String> {
        None
    }
}

/// The process bridge: frames over the control channel.
pub struct ChildBridge<'a> {
    pub up: &'a Up,
    pub replies: &'a Arc<Replies>,
    pub cancel: &'a Arc<AtomicBool>,
    /// The refusal code of the last tool reply, until `take_refused`.
    pub refused: Option<String>,
}

impl Bridge for ChildBridge<'_> {
    fn tool_request(
        &mut self,
        name: &str,
        args: &Value,
        deadline: Instant,
    ) -> Option<(Value, bool)> {
        let id = self.replies.next_id();
        send_up(
            self.up,
            &AgentMsg::ToolRequest {
                id,
                name: name.to_string(),
                args: args.clone(),
            },
        );
        self.refused = None;
        match self.replies.wait(id, deadline, self.cancel)? {
            Reply::Tool {
                result,
                is_error,
                refused,
            } => {
                self.refused = refused;
                Some((result, is_error))
            }
            Reply::Budget { .. } => None,
        }
    }
    fn budget_request(&mut self, estimate: u64, deadline: Instant) -> Option<BudgetReply> {
        let id = self.replies.next_id();
        send_up(self.up, &AgentMsg::BudgetRequest { id, estimate });
        match self.replies.wait(id, deadline, self.cancel)? {
            Reply::Budget {
                ok,
                wait_ms,
                degrade,
                reason,
            } => Some(BudgetReply {
                ok,
                wait_ms,
                degrade,
                reason,
            }),
            Reply::Tool { .. } => None,
        }
    }
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
    fn take_refused(&mut self) -> Option<String> {
        self.refused.take()
    }
    fn progress(&mut self, event: &str, fields: Value) {
        send_up(
            self.up,
            &AgentMsg::Event {
                event: event.to_string(),
                fields,
            },
        );
    }
}

/// How MCP tools are reached from the turn.
pub trait McpCaller {
    /// Call `tool` on `server` with `args` and extra `_meta`; `(content, is_error)`
    /// where content is the structured result when the server gave one.
    fn call(
        &self,
        server: &str,
        tool: &str,
        args: Value,
        meta: Value,
        timeout: Duration,
    ) -> Result<(Value, bool), String>;

    /// [`Self::call`], where a call that became an MCP task still open at
    /// `timeout` comes back as that task, for the supervisor to keep. So
    /// does one still open when `stop` says the turn no longer waits.
    fn call_or_task(
        &self,
        server: &str,
        tool: &str,
        args: Value,
        meta: Value,
        timeout: Duration,
        _stop: &dyn Fn() -> bool,
    ) -> Result<Answered, String> {
        self.call(server, tool, args, meta, timeout)
            .map(|(v, e)| Answered::Done(v, e))
    }

    /// Ask `server` to cancel the task `task_id` this caller's call made.
    fn cancel_task(&self, _server: &str, _task_id: &str) {}
}

/// What one MCP call came to inside a turn.
pub enum Answered {
    /// The tool's result, and whether it is a tool error.
    Done(Value, bool),
    /// The call became a task still running at the call's bound.
    Open(Box<crate::mcp::tasks::Tracker>),
}

/// The connected MCP clients as an [`McpCaller`].
pub struct McpClients<'a>(pub &'a [McpClient]);

impl McpClients<'_> {
    fn client(&self, server: &str) -> Result<&McpClient, String> {
        self.0
            .iter()
            .find(|c| c.name() == server)
            .ok_or_else(|| format!("mcp server {server:?} is not connected"))
    }
}

impl McpCaller for McpClients<'_> {
    fn call(
        &self,
        server: &str,
        tool: &str,
        args: Value,
        meta: Value,
        timeout: Duration,
    ) -> Result<(Value, bool), String> {
        match self.call_or_task(server, tool, args, meta, timeout, &|| false)? {
            Answered::Done(v, e) => Ok((v, e)),
            Answered::Open(t) => {
                self.cancel_task(server, &t.task.task_id);
                Err(format!(
                    "mcp server '{server}': tools/call {tool}: the task was still {} at the call's bound; tasks/cancel sent",
                    t.task.status.as_str()
                ))
            }
        }
    }

    /// A call that becomes a task is followed on this worker's connection
    /// until the call's bound or `stop`, an input request put to a person
    /// through the connection's elicitation bridge as a direct one would be
    /// (RFC 0050).
    fn call_or_task(
        &self,
        server: &str,
        tool: &str,
        args: Value,
        meta: Value,
        timeout: Duration,
        stop: &dyn Fn() -> bool,
    ) -> Result<Answered, String> {
        // Pace the call against the server's rate bucket before dialing out.
        // The registry is per-process, seeded when THIS process connected its
        // clients, so a worker only paces the calls it makes itself.
        crate::mcp::pace::take(server)?;
        let c = self.client(server)?;
        let started = Instant::now();
        let trace = meta.as_object().map(|m| {
            m.iter()
                .filter(|(k, _)| *k == "traceparent" || *k == "tracestate")
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<serde_json::Map<String, Value>>()
        });
        let task = match c
            .call_tool_called(tool, Some(args), Some(meta), Some(timeout), true)
            .map_err(|f| f.error.to_string())?
        {
            crate::mcp::wire::Called::Result(res) => {
                return Ok(Answered::Done(tool_result_value(&res), res.is_error()));
            }
            crate::mcp::wire::Called::Task(t) => t,
        };
        let tracker = crate::mcp::tasks::Tracker::new(task, crate::state::now_ms());
        // Followed until a margin before the call's bound, so a task handed
        // over leaves the model time to act on its handle.
        let margin = (timeout / 2).min(TASK_MARGIN);
        match c.follow_task(tracker, Some(started + timeout - margin), trace, stop) {
            Ok(crate::mcp::tasks::Followed::Ended(t)) => {
                match crate::mcp::client::task_outcome(
                    server,
                    &format!("tools/call {tool}"),
                    &t.task,
                ) {
                    Ok(res) => Ok(Answered::Done(tool_result_value(&res), res.is_error())),
                    Err(f) => Err(f.error.to_string()),
                }
            }
            Ok(crate::mcp::tasks::Followed::Open(t)) => Ok(Answered::Open(Box::new(t))),
            Err(lost) => Err(format!("mcp server '{server}': tools/call {tool}: {lost}")),
        }
    }

    fn cancel_task(&self, server: &str, task_id: &str) {
        if let Ok(c) = self.client(server) {
            let _ = c.cancel_task(task_id, None, crate::mcp::tasks::REQUEST_BOUND);
        }
    }
}

/// The value of an MCP tool result: `structuredContent`, else the text parsed
/// as JSON, else the text.
pub fn tool_result_value(res: &crate::mcp::wire::CallToolResult) -> Value {
    tool_result_json(res).unwrap_or_else(|| Value::String(res.text()))
}

/// An MCP tool result as JSON: its `structuredContent`, else its text parts
/// parsed as JSON. Only the text parts: a server that sends the JSON as text
/// beside a `resource_link` or an image still answers JSON, though the
/// result's text (what a model reads) notes those parts too.
pub fn tool_result_json(res: &crate::mcp::wire::CallToolResult) -> Option<Value> {
    if let Some(sc) = &res.structured_content {
        return Some(sc.clone());
    }
    let text: Vec<&str> = res
        .content
        .iter()
        .filter(|c| matches!(c.get("type").and_then(Value::as_str), Some("text") | None))
        .filter_map(|c| c.get("text").and_then(Value::as_str))
        .collect();
    serde_json::from_str::<Value>(&text.join("\n")).ok()
}

/// The knobs of one turn (from the payload).
#[derive(Debug, Clone)]
pub struct TurnLimits {
    pub max_rounds: u32,
    pub max_tokens: u64,
    pub deadline: Instant,
    pub model: String,
    /// Who answers the turn's calls, as its usage names them.
    pub providers: Providers,
}

/// The provider each model of a chain is on, as a call's usage names it
/// (RFC 0059 §4.2): the `intelligence.providers` name the model is on, else
/// the connection's configured dialect, else unknown.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Providers {
    /// The model the turn asks.
    pub primary: Option<String>,
    /// Its fallbacks, in order: (wire model, provider).
    pub fallbacks: Vec<(String, Option<String>)>,
}

impl Providers {
    /// The chain `cfg` dials.
    pub fn of(cfg: &crate::subagent::protocol::IntelConfig) -> Providers {
        let label = |c: &crate::subagent::protocol::IntelConfig| {
            c.provider.clone().or_else(|| c.dialect.clone())
        };
        Providers {
            primary: label(cfg),
            fallbacks: cfg
                .fallbacks
                .iter()
                .map(|f| (f.model.clone().unwrap_or_default(), label(f)))
                .collect(),
        }
    }

    /// The provider of the model that answered: the asked one's, or — when
    /// `fallback` names the model that answered instead — that fallback's.
    pub fn answered(&self, fallback: Option<&str>) -> Option<String> {
        match fallback {
            None => self.primary.clone(),
            Some(m) => self
                .fallbacks
                .iter()
                .find(|(f, _)| f == m)
                .and_then(|(_, p)| p.clone()),
        }
    }
}

/// Report one model call's tokens upward (`turn.usage`): the supervisor keeps
/// them for the work the turn serves (RFC 0059 §4.2). A call that reported
/// no tokens says nothing.
fn report_usage(
    bridge: &mut dyn Bridge,
    spec: &TurnSpec,
    providers: &Providers,
    model: &str,
    resp: &crate::wire::intel::Response,
) {
    if resp.usage.total() == 0 {
        return;
    }
    let served = resp.fallback.as_deref().unwrap_or(model);
    bridge.progress(
        "turn.usage",
        json!({"turn": spec.turn_id, "model": served,
               "provider": providers.answered(resp.fallback.as_deref()),
               "usage": resp.usage}),
    );
}

/// The most of a message's displayable reasoning kept with it: a long
/// thought is cut, said so, rather than grow the conversation unbounded.
const REASONING_KEPT: usize = 32 * 1024;

/// The reasoning a person may read of `resp`, within [`REASONING_KEPT`].
fn shown_reasoning(resp: &crate::wire::intel::Response) -> Vec<String> {
    let mut left = REASONING_KEPT;
    let mut out = Vec::new();
    for t in resp
        .reasoning
        .as_ref()
        .map(|r| r.display())
        .unwrap_or_default()
    {
        if left == 0 {
            break;
        }
        if t.len() <= left {
            left -= t.len();
            out.push(t);
        } else {
            let mut cut = left;
            while !t.is_char_boundary(cut) {
                cut -= 1;
            }
            out.push(format!("{}…", &t[..cut]));
            left = 0;
        }
    }
    out
}

/// Run ONE turn. Never panics; every failure is a `TurnResult` status.
pub fn run_turn(
    spec: &TurnSpec,
    limits: &TurnLimits,
    intel: &IntelClient,
    mcp: &dyn McpCaller,
    bridge: &mut dyn Bridge,
    log: &Logger,
) -> TurnResult {
    if spec.kind == TurnKind::Decide {
        return run_decision(spec, limits, intel, bridge, log);
    }
    let start = Instant::now();
    let mut result = TurnResult {
        status: "completed".into(),
        ..Default::default()
    };
    let mut messages: Vec<Message> = Vec::with_capacity(spec.messages.len() + 2);
    if !spec.system.trim().is_empty() {
        messages.push(Message::System(spec.system.clone()));
    }
    messages.extend(spec.messages.iter().map(Msg::to_wire));
    let tools = if spec.kind == TurnKind::Think {
        Vec::new()
    } else {
        spec.tools.clone()
    };
    let mut model = limits.model.clone();
    let mut providers = limits.providers.clone();
    // The client a budget degrade moved the turn to, on the degrade model's
    // own connection; `None` while the turn runs on the one it was given.
    let mut degraded: Option<IntelClient> = None;
    // The fallback that answered the last call, so a switch is logged once
    // rather than every round.
    let mut serving: Option<String> = None;
    let max_rounds = if spec.max_rounds > 0 {
        spec.max_rounds
    } else if limits.max_rounds > 0 {
        limits.max_rounds
    } else {
        u32::MAX
    };
    let max_tokens_per_call = if spec.max_tokens_per_call > 0 {
        spec.max_tokens_per_call
    } else {
        DEFAULT_MAX_TOKENS_PER_CALL
    };
    let mut reasks = 0u32;
    let mut recent_calls: Vec<String> = Vec::new();
    let mut usage_total = Usage::default();
    let mut delta: Vec<Msg> = Vec::new();
    let mut last_text: Option<String> = None;
    // The turn's span: the `invoke_agent` span, the parent of every model
    // call and tool call it makes. Its export is a no-op handle without the
    // `otel` feature / an endpoint. `Option` so `finish` (which consumes the
    // span) can be `take`n from the return-macro without a move across the
    // loop.
    let turn_span = crate::obs::trace::turn();
    let mut run_span = Some(crate::obs::otel::run_begin(
        log,
        turn_span.as_ref(),
        crate::obs::otel::now_unix_nanos(),
    ));

    log.info("turn.start", json!({"turn": spec.turn_id, "kind": spec.kind, "messages": messages.len(), "tools": tools.len()}));

    macro_rules! finish_with {
        ($status:expr) => {{
            result.status = $status.to_string();
            result.messages = delta;
            result.usage = usage_total;
            result.text = last_text.clone();
            if let Some(rs) = run_span.take() {
                rs.finish(&model, usage_total.input_tokens, usage_total.output_tokens, $status == "completed");
            }
            log.info("turn.done", json!({"turn": spec.turn_id, "status": result.status, "rounds": result.rounds, "tool_calls": result.tool_calls, "tokens_in": usage_total.input_tokens, "tokens_out": usage_total.output_tokens}));
            return result;
        }};
    }

    loop {
        if bridge.cancelled() {
            finish_with!("cancelled");
        }
        if Instant::now() >= limits.deadline {
            finish_with!("deadline");
        }
        if result.rounds >= max_rounds {
            finish_with!("exhausted_steps");
        }
        if limits.max_tokens > 0 && usage_total.total() >= limits.max_tokens {
            finish_with!("exhausted_tokens");
        }
        // Budget admission: the supervisor owns the token budget, so estimate
        // what this call will cost (prompt + tool schemas + the answer's
        // schema + the completion cap + a reasoning model's thinking room)
        // and ask before spending it.
        if spec.budget_admission {
            let estimate: u64 = messages
                .iter()
                .map(|m| tokens::estimate(&render_len(m)) + tokens::MESSAGE_OVERHEAD)
                .sum::<u64>()
                + tools
                    .iter()
                    .map(|t| tokens::estimate(&t.name) + tokens::estimate_value(&t.input_schema))
                    .sum::<u64>()
                + spec
                    .output_schema
                    .as_ref()
                    .map_or(0, tokens::estimate_value)
                + max_tokens_per_call as u64
                + degraded.as_ref().unwrap_or(intel).reasoning_budget();
            if let Err((status, error)) = admit(
                spec,
                limits,
                bridge,
                intel,
                estimate,
                &mut model,
                &mut degraded,
                &mut providers,
                log,
            ) {
                if error.is_some() {
                    result.error = error;
                }
                finish_with!(status);
            }
        }
        // The model call. Announce it first: the supervisor turns this into the
        // display clients' live activity — `thinking` from here until the
        // response lands.
        bridge.progress(
            "turn.think",
            json!({"turn": spec.turn_id, "round": result.rounds + 1}),
        );
        // A structured turn asks for its schema on every round: a format and
        // tools coexist, so the model may still call a tool, and the answer
        // it ends on is constrained where the connection allows. It is
        // validated below all the same (RFC 0046 §5.8).
        let req = Request {
            model: model.clone(),
            messages: messages.clone(),
            tools: tools.clone(),
            max_tokens: max_tokens_per_call,
            temperature: spec.temperature,
            output_schema: spec.output_schema.clone(),
            ..Default::default()
        };
        let chat_start = crate::obs::otel::now_unix_nanos();
        // The call is a span of the turn's, sent as its `traceparent` and
        // exported as its `chat` span.
        let call = turn_span
            .as_ref()
            .map(crate::obs::trace::TraceContext::child);
        let client = degraded.as_ref().unwrap_or(intel);
        let answered = match &call {
            Some(c) => client.complete_in(&req, Some(limits.deadline), c),
            None => client.complete_by(&req, limits.deadline),
        };
        let resp = match answered {
            Ok(r) => r,
            Err(e) => {
                crate::obs::otel::chat_span(call.as_ref(), &model, 0, 0, false, chat_start);
                // A call the run's deadline cut off ends the run on its
                // deadline, not as an outage of the model.
                if Instant::now() >= limits.deadline {
                    finish_with!("deadline");
                }
                result.error = Some(format!("intel: {e}"));
                finish_with!("failed");
            }
        };
        result.rounds += 1;
        crate::obs::metrics::record_loop_step();
        // The model was unavailable and its fallback answered — or it is
        // back. Said when it changes, not every round.
        if resp.fallback != serving {
            log.info(
                "turn.model_fallback",
                json!({"turn": spec.turn_id, "model": model, "served_by": resp.fallback.as_deref().unwrap_or(&model)}),
            );
            serving = resp.fallback.clone();
        }
        usage_total.input_tokens += resp.usage.input_tokens;
        usage_total.output_tokens += resp.usage.output_tokens;
        report_usage(bridge, spec, &providers, &model, &resp);
        crate::obs::otel::chat_span(
            call.as_ref(),
            resp.fallback.as_deref().unwrap_or(&model),
            resp.usage.input_tokens,
            resp.usage.output_tokens,
            true,
            chat_start,
        );
        // Carry the round's token usage upward too — the supervisor attributes
        // it to this turn's live activity (the instance counters are settled
        // separately from the terminal usage, so this never double-counts).
        bridge.progress("turn.round", json!({"turn": spec.turn_id, "round": result.rounds, "tool_calls": resp.tool_calls.len(), "tokens_in": resp.usage.input_tokens, "tokens_out": resp.usage.output_tokens}));
        log.debug("turn.round", json!({"turn": spec.turn_id, "round": result.rounds, "tokens_in": resp.usage.input_tokens, "tokens_out": resp.usage.output_tokens, "tool_calls": resp.tool_calls.len()}));

        if resp.wants_tools() {
            if let Some(t) = &resp.text
                && !t.is_empty()
            {
                last_text = Some(t.clone());
            }
            let assistant = Msg::assistant(resp.text.clone(), resp.tool_calls.clone())
                .with_reasoning(shown_reasoning(&resp));
            // The model's reasoning parts go back with this turn's next round,
            // as it wrote them (RFC 0046 §5.7) — on the wire only: the
            // transcript the supervisor keeps never holds them.
            messages.push(Message::Assistant {
                text: resp.text.clone(),
                tool_calls: resp.tool_calls.clone(),
                reasoning: resp.reasoning.clone(),
            });
            delta.push(assistant);
            // The round's calls of the application's own tools, named before
            // any is made (RFC 0059 §4.4): the first parks the turn until the
            // application answers, and it answers them all at once.
            let client: Vec<Value> = resp
                .tool_calls
                .iter()
                .filter(|tc| spec.client_tools.contains(&tc.name))
                .map(|tc| json!({"id": tc.id, "name": tc.name, "arguments": tc.arguments}))
                .collect();
            if !client.is_empty() {
                bridge.progress(
                    "turn.client_calls",
                    json!({"turn": spec.turn_id, "calls": client}),
                );
            }
            let mut finish_seen = None;
            for (i, tc) in resp.tool_calls.iter().enumerate() {
                if bridge.cancelled() {
                    seal_unanswered(&mut delta, &resp.tool_calls[i..], "cancelled");
                    finish_with!("cancelled");
                }
                result.tool_calls += 1;
                // Loop detection: the same call repeated.
                let sig = format!("{}:{}", tc.name, tc.arguments);
                recent_calls.push(sig.clone());
                if recent_calls.iter().filter(|s| **s == sig).count() >= LOOP_REPEATS {
                    result.error = Some(format!(
                        "the model repeated {} with identical arguments {LOOP_REPEATS} times",
                        tc.name
                    ));
                    seal_unanswered(&mut delta, &resp.tool_calls[i..], "loop_detected");
                    finish_with!("loop_detected");
                }
                let call_start = Instant::now();
                let tool_span_start = crate::obs::otel::now_unix_nanos();
                // The one signal that says WHAT it is doing right now — for MCP
                // tools the supervisor never sees the call otherwise (the child
                // holds its own MCP connections).
                bridge.progress(
                    "turn.tool",
                    json!({"turn": spec.turn_id, "tool": tc.name, "i": i + 1, "of": resp.tool_calls.len()}),
                );
                // The call is a span of the turn's: an MCP tool's request
                // sends it, and it is exported as the call's `execute_tool`.
                let call = turn_span
                    .as_ref()
                    .map(crate::obs::trace::TraceContext::child);
                let mut refused = None;
                let (content, is_error) = execute_call(
                    spec,
                    limits,
                    tc,
                    i,
                    call.as_ref(),
                    mcp,
                    bridge,
                    log,
                    &mut refused,
                );
                crate::obs::otel::tool_span(
                    call.as_ref(),
                    &tc.name,
                    mcp_route(spec, &tc.name).map(|(server, _)| ("tools/call", Some(server))),
                    !is_error,
                    tool_span_start,
                );
                let mut fields = json!({"turn": spec.turn_id, "tool": tc.name, "is_error": is_error, "ms": call_start.elapsed().as_millis() as u64});
                // A call the supervisor refused before anything ran says why:
                // the code always, the text the model read only with content
                // capture (it can quote the arguments).
                if let Some(why) = refused {
                    fields["refused"] = json!(why);
                }
                // What a failed call told the model, refused or not — only with
                // content capture, since it can quote the arguments.
                if is_error && log.content_capture() {
                    fields["error"] = content.clone();
                }
                log.info("tool.result", fields);
                let msg = Msg::tool(tc.id.clone(), tc.name.clone(), content, is_error);
                messages.push(msg.to_wire());
                delta.push(msg);
                if tc.name == "finish" && !is_error {
                    finish_seen = Some(tc.arguments.clone());
                }
            }
            if let Some(f) = finish_seen {
                result.finish = Some(f);
                last_text = last_text.or_else(|| {
                    result
                        .finish
                        .as_ref()
                        .and_then(|f| f.get("output"))
                        .map(|o| match o {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        })
                });
                finish_with!("completed");
            }
            continue;
        }

        // A final answer.
        let text = resp
            .text
            .clone()
            .or_else(|| last_text.clone())
            .unwrap_or_default();
        let assistant =
            Msg::assistant(Some(text.clone()), Vec::new()).with_reasoning(shown_reasoning(&resp));
        // Structured answers: parse + validate, re-ask on a miss.
        let wants_object = spec.kind == TurnKind::Think || spec.output_schema.is_some();
        if wants_object {
            match parse_json_answer(&text) {
                Ok(v) => {
                    let check = match &spec.output_schema {
                        Some(schema) => {
                            jsonschema::validate(schema, &v).map_err(|e| jsonschema::explain(&e))
                        }
                        None => Ok(()),
                    };
                    match check {
                        Ok(()) => {
                            messages.push(assistant.to_wire());
                            delta.push(assistant);
                            last_text = Some(text);
                            // A deciding node on a chat model: its answer's own
                            // `confidence` is held to the node's threshold — a
                            // self-report, the only one a chat model gives.
                            let mut v = v;
                            // A confidence outside 0..1 (a percentage, say) is
                            // no confidence: it would clear any threshold.
                            if let Some(sure) = spec.sure
                                && !v
                                    .get("confidence")
                                    .and_then(Value::as_f64)
                                    .filter(|c| (0.0..=1.0).contains(c))
                                    .is_some_and(|c| c >= sure.confidence)
                            {
                                if sure.on_unsure == crate::subagent::protocol::OnUnsure::Continue {
                                    v["unsure"] = json!(true);
                                } else {
                                    result.error = Some(format!(
                                        "unsure: the answer's confidence is under {}",
                                        sure.confidence
                                    ));
                                    result.value = Some(v);
                                    finish_with!("failed");
                                }
                            }
                            result.value = Some(v);
                            finish_with!("completed");
                        }
                        Err(e) => {
                            if reasks < SCHEMA_REASKS {
                                reasks += 1;
                                log.info("turn.reask", json!({"turn": spec.turn_id, "reason": e}));
                                messages.push(assistant.to_wire());
                                delta.push(assistant);
                                let ask = Msg::user(
                                    format!(
                                        "Your answer did not match the required schema: {e}. Reply again with ONLY one JSON object that matches the schema."
                                    ),
                                    None,
                                );
                                messages.push(ask.to_wire());
                                delta.push(ask);
                                continue;
                            }
                            result.error =
                                Some(format!("answer does not match the output schema: {e}"));
                            messages.push(assistant.to_wire());
                            delta.push(assistant);
                            last_text = Some(text);
                            finish_with!("failed");
                        }
                    }
                }
                Err(e) => {
                    if reasks < SCHEMA_REASKS {
                        reasks += 1;
                        log.info("turn.reask", json!({"turn": spec.turn_id, "reason": e}));
                        messages.push(assistant.to_wire());
                        delta.push(assistant);
                        let ask = Msg::user(format!("{e}. Reply with ONLY one JSON object."), None);
                        messages.push(ask.to_wire());
                        delta.push(ask);
                        continue;
                    }
                    result.error = Some(e);
                    delta.push(assistant);
                    last_text = Some(text);
                    finish_with!("failed");
                }
            }
        }
        delta.push(assistant);
        last_text = Some(text);
        let _ = start;
        finish_with!("completed");
    }
}

/// Ask the supervisor for budget admission for one call of `estimate`
/// tokens, waiting while it says wait. A degrade grant moves the turn to the
/// degrade model's client (`degraded`) and wire model (`model`). `Err` is the
/// status the turn ends with, and why.
#[allow(clippy::too_many_arguments)]
fn admit(
    spec: &TurnSpec,
    limits: &TurnLimits,
    bridge: &mut dyn Bridge,
    intel: &IntelClient,
    estimate: u64,
    model: &mut String,
    degraded: &mut Option<IntelClient>,
    providers: &mut Providers,
    log: &Logger,
) -> Result<(), (&'static str, Option<String>)> {
    loop {
        match bridge.budget_request(estimate, limits.deadline) {
            None => return Err(("cancelled", None)),
            Some(BudgetReply {
                ok: true,
                degrade: Some(cfg),
                ..
            }) if cfg.model.as_deref().unwrap_or_default() != model.as_str() => {
                let to = cfg.model.clone().unwrap_or_default();
                match cfg.client() {
                    Ok(mut c) => {
                        c.set_trace(intel.trace().cloned());
                        log.info(
                            "turn.model_degraded",
                            json!({"turn": spec.turn_id, "from": model, "to": to, "provider": cfg.provider}),
                        );
                        *model = to;
                        *degraded = Some(c);
                        *providers = Providers::of(&cfg);
                    }
                    // The turn goes on on the model it has: a degrade is a
                    // saving, not a reason to fail the work.
                    Err(e) => log.warn(
                        "turn.model_degrade_failed",
                        json!({"turn": spec.turn_id, "to": to, "err": e.to_string()}),
                    ),
                }
                return Ok(());
            }
            Some(BudgetReply { ok: true, .. }) => return Ok(()),
            Some(BudgetReply {
                ok: false,
                wait_ms,
                reason,
                ..
            }) => {
                if let Some(r) = reason {
                    let status = if r.contains("refus") {
                        "refused"
                    } else {
                        "exhausted_tokens"
                    };
                    return Err((status, Some(format!("budget: {r}"))));
                }
                let remaining = limits.deadline.saturating_duration_since(Instant::now());
                let wait = Duration::from_millis(wait_ms.max(50)).min(remaining);
                if wait.is_zero() {
                    return Err(("deadline", None));
                }
                log.info(
                    "turn.budget_wait",
                    json!({"turn": spec.turn_id, "wait_ms": wait.as_millis() as u64}),
                );
                std::thread::sleep(wait);
                if bridge.cancelled() {
                    return Err(("cancelled", None));
                }
            }
        }
    }
}

/// A `Decide` turn (RFC 0046 §5.5–5.6): one decision, admitted like any call,
/// answered natively or emulated by the client; an unsure answer under
/// `escalate` asked once more on the escalate model, whose answer is final;
/// under `fail` (or `escalate` with nowhere to go) the turn fails, under
/// `continue` the answer is marked. The answers — not the state, which is
/// content — are logged (`intel.decision`).
///
/// The turn is an `invoke_agent` span like any other, and each model call it
/// makes a `chat` span under it, sent as the call's `traceparent`.
fn run_decision(
    spec: &TurnSpec,
    limits: &TurnLimits,
    intel: &IntelClient,
    bridge: &mut dyn Bridge,
    log: &Logger,
) -> TurnResult {
    let turn = crate::obs::trace::turn();
    let span = crate::obs::otel::run_begin(log, turn.as_ref(), crate::obs::otel::now_unix_nanos());
    let result = decide(spec, limits, intel, bridge, log, turn.as_ref());
    span.finish(
        &limits.model,
        result.usage.input_tokens,
        result.usage.output_tokens,
        result.status == "completed",
    );
    result
}

/// The decision itself, in the turn's span `turn`.
fn decide(
    spec: &TurnSpec,
    limits: &TurnLimits,
    intel: &IntelClient,
    bridge: &mut dyn Bridge,
    log: &Logger,
    turn: Option<&crate::obs::trace::TraceContext>,
) -> TurnResult {
    use crate::subagent::protocol::OnUnsure;
    use crate::wire::decision;
    let mut result = TurnResult {
        status: "completed".into(),
        ..Default::default()
    };
    let fail = |mut result: TurnResult, why: String| {
        result.status = "failed".into();
        result.error = Some(why);
        result
    };
    // A call that failed once the run's deadline passed ends the run on its
    // deadline, whatever the call said.
    let past_deadline = |mut result: TurnResult| {
        result.status = "deadline".into();
        result.error = Some("the run's deadline passed".into());
        result
    };
    let Some(job) = spec.decision.as_deref() else {
        return fail(result, "a decide turn carries no decision".into());
    };
    let questions = job.decision.questions.len() as u32;
    let max_tokens = if spec.max_tokens_per_call > 0 {
        spec.max_tokens_per_call
    } else {
        256 + 64 * questions
    };
    let mut model = limits.model.clone();
    let mut providers = limits.providers.clone();
    let mut degraded: Option<IntelClient> = None;
    if spec.budget_admission {
        let estimate = tokens::estimate_value(&job.decision.state)
            + 64 * questions as u64
            + max_tokens as u64
            + intel.reasoning_budget();
        if let Err((status, error)) = admit(
            spec,
            limits,
            bridge,
            intel,
            estimate,
            &mut model,
            &mut degraded,
            &mut providers,
            log,
        ) {
            result.status = status.into();
            result.error = error;
            return result;
        }
    }
    if bridge.cancelled() {
        result.status = "cancelled".into();
        return result;
    }
    bridge.progress("turn.think", json!({"turn": spec.turn_id, "round": 1}));
    let ask = |client: &IntelClient, model: &str| {
        let req = Request {
            model: model.to_string(),
            max_tokens,
            temperature: None,
            decision: Some(job.decision.clone()),
            ..Default::default()
        };
        let start = crate::obs::otel::now_unix_nanos();
        let call = turn.map(crate::obs::trace::TraceContext::child);
        let answered = match &call {
            Some(c) => client.complete_in(&req, Some(limits.deadline), c),
            None => client.complete_by(&req, limits.deadline),
        };
        let (input, output) = answered
            .as_ref()
            .map_or((0, 0), |r| (r.usage.input_tokens, r.usage.output_tokens));
        crate::obs::otel::chat_span(call.as_ref(), model, input, output, answered.is_ok(), start);
        answered
    };
    let resp = match ask(degraded.as_ref().unwrap_or(intel), &model) {
        Ok(r) => r,
        Err(_) if Instant::now() >= limits.deadline => return past_deadline(result),
        Err(e) => return fail(result, format!("intel: {e}")),
    };
    result.rounds = 1;
    crate::obs::metrics::record_loop_step();
    result.usage.input_tokens += resp.usage.input_tokens;
    result.usage.output_tokens += resp.usage.output_tokens;
    report_usage(bridge, spec, &providers, &model, &resp);
    let mut served = resp.fallback.clone().unwrap_or_else(|| model.clone());
    let Some(mut answers) = resp.decision else {
        let why = crate::intel::decisions::parse_emulated(
            resp.text.as_deref().unwrap_or(""),
            &job.decision,
        )
        .err()
        .unwrap_or_else(|| "no answers".into());
        return fail(
            result,
            format!("intel: the answer is not a decision: {why}"),
        );
    };
    let mut unsure = spec
        .sure
        .map(|s| decision::unsure(&answers, s.confidence))
        .unwrap_or_default();
    let mut escalated = false;
    if !unsure.is_empty()
        && spec.sure.is_some_and(|s| s.on_unsure == OnUnsure::Escalate)
        && let Some(cfg) = &job.escalate
    {
        // The second call is a call like the first: admitted (a squeezed
        // budget may refuse it, or move it to the degrade model) and
        // cancellable.
        let mut to = cfg.model.clone().unwrap_or_default();
        let mut squeezed: Option<IntelClient> = None;
        let mut escalated_on = Providers::of(cfg);
        if spec.budget_admission {
            let estimate = tokens::estimate_value(&job.decision.state)
                + 64 * questions as u64
                + max_tokens as u64;
            if let Err((status, error)) = admit(
                spec,
                limits,
                bridge,
                intel,
                estimate,
                &mut to,
                &mut squeezed,
                &mut escalated_on,
                log,
            ) {
                result.status = status.into();
                result.error = error;
                return result;
            }
        }
        if bridge.cancelled() {
            result.status = "cancelled".into();
            return result;
        }
        log.info(
            "intel.decision.escalate",
            json!({"turn": spec.turn_id, "from": served, "to": to, "unsure": unsure}),
        );
        let again = match squeezed {
            Some(c) => ask(&c, &to),
            None => cfg.client().and_then(|mut c| {
                c.set_trace(intel.trace().cloned());
                ask(&c, &to)
            }),
        };
        match again {
            Ok(r) => {
                result.usage.input_tokens += r.usage.input_tokens;
                result.usage.output_tokens += r.usage.output_tokens;
                report_usage(bridge, spec, &escalated_on, &to, &r);
                let Some(a) = r.decision else {
                    return fail(
                        result,
                        "intel: the escalate model's answer is not a decision".into(),
                    );
                };
                answers = a;
                served = r.fallback.unwrap_or(to);
                escalated = true;
                // One hop: the escalate model's answer is final.
                unsure.clear();
            }
            Err(_) if Instant::now() >= limits.deadline => return past_deadline(result),
            Err(e) => return fail(result, format!("intel (escalate): {e}")),
        }
    }
    let shown: serde_json::Map<String, Value> = answers
        .iter()
        .map(|(id, a)| (id.clone(), a.to_output(job.decision.questions.get(id))))
        .collect();
    log.info(
        "intel.decision",
        json!({"turn": spec.turn_id, "model": served, "escalated": escalated, "answers": shown, "unsure": unsure}),
    );
    result.value = Some(decision::shaped(
        job.shape,
        &job.decision,
        &answers,
        &unsure,
        &served,
        escalated,
    ));
    if !unsure.is_empty() && spec.sure.is_none_or(|s| s.on_unsure != OnUnsure::Continue) {
        let threshold = spec.sure.map(|s| s.confidence).unwrap_or_default();
        return fail(
            result,
            format!(
                "unsure: {} answered under confidence {threshold}",
                unsure.join(", ")
            ),
        );
    }
    result
}

fn render_len(m: &Message) -> String {
    match m {
        Message::System(s) | Message::User(s) => s.clone(),
        Message::Assistant {
            text, tool_calls, ..
        } => format!(
            "{}{}",
            text.as_deref().unwrap_or(""),
            tool_calls
                .iter()
                .map(|c| c.arguments.to_string())
                .collect::<String>()
        ),
        Message::ToolResult { content, .. } => content.clone(),
    }
}

/// Answer the tool calls the turn never got to run, so the transcript delta it
/// reports is self-consistent.
///
/// Every provider dialect requires one tool result per `tool_calls` id on the
/// preceding assistant message, and the tool loop has exits that fire BETWEEN
/// pushing that assistant message and pushing its results (cancellation between
/// calls, loop detection on the offending call). The delta is appended verbatim
/// to the DURABLE context, so an unanswered id is not one lost result: every
/// later turn and every restart replays the same malformed context and the
/// provider rejects it with a fatal 400 forever — reported as a retryable
/// `intel:` failure (exit `INTEL_UNAVAILABLE`), so an external scheduler keeps
/// retrying a request agentd itself malformed. The synthetic result is an error
/// result, the same shape [`execute_call`] uses when the supervisor never
/// answers, so the model sees the call did not happen rather than a made-up
/// success.
fn seal_unanswered(delta: &mut Vec<Msg>, unanswered: &[ToolCall], status: &str) {
    for tc in unanswered {
        delta.push(Msg::tool(
            tc.id.clone(),
            tc.name.clone(),
            Value::String(format!(
                "{}: not executed — the turn ended ({status}) before this call ran",
                tc.name
            )),
            true,
        ));
    }
}

/// The MCP server and tool a call to `name` goes to: none for an internal
/// tool, which the supervisor answers.
fn mcp_route<'a>(spec: &'a TurnSpec, name: &str) -> Option<(&'a str, &'a str)> {
    if spec.internal.iter().any(|n| n == name) {
        return None;
    }
    spec.mcp_routes
        .get(name)
        .map(|(server, tool)| (server.as_str(), tool.as_str()))
}

/// Dispatch one tool call: internal (round-trip) → MCP (own call) → code.
/// An MCP tool's request is the span `call`. `refused` is set to why the
/// call was refused before anything ran, when it was: the supervisor's code
/// for an internal tool, `unknown_tool` for a name the turn was not given.
#[allow(clippy::too_many_arguments)]
fn execute_call(
    spec: &TurnSpec,
    limits: &TurnLimits,
    tc: &ToolCall,
    index: usize,
    call: Option<&crate::obs::trace::TraceContext>,
    mcp: &dyn McpCaller,
    bridge: &mut dyn Bridge,
    log: &Logger,
    refused: &mut Option<String>,
) -> (Value, bool) {
    let name = tc.name.as_str();
    log.info(
        "tool.call",
        json!({"turn": spec.turn_id, "tool": name, "id": tc.id}),
    );
    if spec.internal.iter().any(|n| n == name) {
        return match bridge.tool_request(name, &tc.arguments, limits.deadline) {
            Some(r) => {
                *refused = bridge.take_refused();
                r
            }
            None => (
                Value::String(format!(
                    "{name}: no answer from the supervisor (cancelled or deadline)"
                )),
                true,
            ),
        };
    }
    if let Some((server, tool)) = mcp_route(spec, name) {
        let remaining = limits.deadline.saturating_duration_since(Instant::now());
        let timeout = remaining.min(TOOL_CALL_CAP).max(Duration::from_millis(100));
        let mut meta = spec.tool_meta.clone().unwrap_or_else(|| json!({}));
        if !spec.idempotency_prefix.is_empty() {
            meta["agent/idempotency_key"] = json!(format!(
                "{}#{}.{}",
                spec.idempotency_prefix, spec.turn_id, index
            ));
        }
        if let (Some(m), Some(c)) = (meta.as_object_mut(), call) {
            m.extend(c.meta());
        }
        let answered = mcp.call_or_task(server, tool, tc.arguments.clone(), meta, timeout, &|| {
            bridge.cancelled()
        });
        return match answered {
            Ok(Answered::Done(v, e)) => (v, e),
            // Cancelled while its task ran: nothing will read the task.
            Ok(Answered::Open(tracker)) if bridge.cancelled() => {
                mcp.cancel_task(server, &tracker.task.task_id);
                (
                    Value::String(format!(
                        "{tool}: the turn was cancelled while its MCP task ran; tasks/cancel sent"
                    )),
                    true,
                )
            }
            Ok(Answered::Open(tracker)) => hand_over(server, tool, *tracker, call, mcp, bridge),
            Err(e) => (Value::String(format!("tool transport error: {e}")), true),
        };
    }
    if let Some(r) = crate::tools::call(name, &tc.arguments) {
        return match r {
            Ok(v) => (v, false),
            Err(e) => (Value::String(e), true),
        };
    }
    *refused = Some("unknown_tool".into());
    (Value::String(format!("error: no such tool '{name}'")), true)
}

/// How long the supervisor gets to take a task over.
const HAND_OVER_BOUND: Duration = Duration::from_secs(30);

/// A call's task still running at the call's bound: handed to the
/// supervisor, which follows it from then on, and the model told its handle
/// and the tools that follow it (RFC 0050). A task the supervisor cannot take
/// is cancelled, and the call is an error.
fn hand_over(
    server: &str,
    tool: &str,
    tracker: crate::mcp::tasks::Tracker,
    call: Option<&crate::obs::trace::TraceContext>,
    mcp: &dyn McpCaller,
    bridge: &mut dyn Bridge,
) -> (Value, bool) {
    let task = tracker.task.clone();
    let args = json!({"server": server, "tool": tool, "tracker": tracker, "trace": call});
    match bridge.tool_request(
        super::mcp_tasks::HAND_OVER,
        &args,
        Instant::now() + HAND_OVER_BOUND,
    ) {
        Some((kept, false)) => {
            let mut out = json!({"task": kept["task"], "server": server, "status": task.status.as_str(),
                                 "note": super::mcp_tasks::STILL_RUNNING});
            if let Some(m) = &task.status_message {
                out["status_message"] = json!(m);
            }
            (out, false)
        }
        refused => {
            mcp.cancel_task(server, &task.task_id);
            let why = match refused {
                Some((v, _)) => v
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| v.to_string()),
                None => "no answer from the supervisor".into(),
            };
            (
                Value::String(format!(
                    "{tool}: the call became an MCP task still running at the call's bound, which could not be kept ({why}); tasks/cancel sent"
                )),
                true,
            )
        }
    }
}

/// Parse a model's JSON answer tolerantly (fences, prose around the object).
pub fn parse_json_answer(answer: &str) -> Result<Value, String> {
    let t = answer.trim();
    if let Ok(v) = serde_json::from_str::<Value>(t) {
        return Ok(v);
    }
    let t2 = t
        .trim_start_matches("```json")
        .trim_start_matches("```")
        .trim_end_matches("```")
        .trim();
    if let Ok(v) = serde_json::from_str::<Value>(t2) {
        return Ok(v);
    }
    if let (Some(a), Some(b)) = (t.find('{'), t.rfind('}'))
        && b > a
        && let Ok(v) = serde_json::from_str::<Value>(&t[a..=b])
    {
        return Ok(v);
    }
    if let (Some(a), Some(b)) = (t.find('['), t.rfind(']'))
        && b > a
        && let Ok(v) = serde_json::from_str::<Value>(&t[a..=b])
    {
        return Ok(v);
    }
    Err(format!(
        "the answer was not valid JSON: {}",
        t.chars().take(120).collect::<String>()
    ))
}

/// The process entry for a `Role::Turn` child: run the turn, report
/// `Usage` + `TurnDone`, return the exit code.
pub fn run_turn_child(
    payload: &SpawnPayload,
    intel: &IntelClient,
    servers: &[McpClient],
    up: &Up,
    cancel: &Arc<AtomicBool>,
    replies: &Arc<Replies>,
    log: &Logger,
) -> i32 {
    let Some(spec) = payload.turn.as_deref() else {
        send_up(
            up,
            &AgentMsg::Failed {
                error: "role is turn but the payload carries no turn spec".into(),
            },
        );
        return crate::exit::USAGE;
    };
    let limits = TurnLimits {
        max_rounds: if spec.max_rounds > 0 {
            spec.max_rounds
        } else {
            payload.limits.max_steps
        },
        max_tokens: payload.limits.max_tokens,
        deadline: Instant::now() + Duration::from_millis(payload.limits.deadline_ms.max(1)),
        model: payload.intelligence.model.clone().unwrap_or_default(),
        providers: Providers::of(&payload.intelligence),
    };
    let mut bridge = ChildBridge {
        up,
        replies,
        cancel,
        refused: None,
    };
    let result = run_turn(spec, &limits, intel, &McpClients(servers), &mut bridge, log);
    let code = match result.status.as_str() {
        "completed" => crate::exit::SUCCESS,
        "failed"
            if result
                .error
                .as_deref()
                .is_some_and(|e| e.starts_with("intel:")) =>
        {
            crate::exit::INTEL_UNAVAILABLE
        }
        "failed" | "cancelled" => crate::exit::GENERIC,
        "refused" => crate::exit::REFUSED,
        "exhausted_steps" | "exhausted_tokens" => crate::exit::BUDGET,
        "deadline" => crate::exit::DEADLINE,
        _ => crate::exit::PARTIAL,
    };
    send_up(up, &AgentMsg::Usage(result.usage));
    send_up(
        up,
        &AgentMsg::TurnDone {
            turn: Box::new(result),
        },
    );
    code
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_tool_results_json_is_read_from_its_text_parts_only() {
        let res: crate::mcp::wire::CallToolResult = serde_json::from_value(serde_json::json!({
            "content": [
                {"type": "text", "text": "{\"bindingId\": \"b1\"}"},
                {"type": "resource_link", "uri": "instruction://x", "name": "x"},
            ],
        }))
        .unwrap();
        // What a model reads notes the link; the JSON is the text alone.
        assert!(res.text().contains("[resource_link content]"));
        assert_eq!(super::tool_result_json(&res).unwrap()["bindingId"], "b1");
        assert_eq!(super::tool_result_value(&res)["bindingId"], "b1");
    }
    use super::*;
    use crate::obs::log::{Comp, Level, LogCtx};
    use crate::wire::intel::ToolDef;
    use std::collections::BTreeMap;

    fn log() -> Logger {
        Logger::new(
            LogCtx {
                run_id: "t".into(),
                agent_id: "0".into(),
                agent_path: "0".into(),
                comp: Comp::Agent,
                pid: 0,
                trace_id: None,
                span_id: None,
                parent_span_id: None,
                trace_flags: None,
            },
            Level::Warn,
        )
    }

    /// Start the in-process mock LLM with a playbook file; returns the client.
    fn mock_intel(playbook: &Value) -> IntelClient {
        IntelClient::from_parts(&mock_uri(playbook), None).unwrap()
    }

    /// Start the in-process mock LLM with a playbook file; returns its URI.
    fn mock_uri(playbook: &Value) -> String {
        let dir = std::env::temp_dir();
        // pid + a process-wide counter: tests run in parallel threads, and a
        // clock-derived suffix COLLIDED under load — two tests sharing one
        // addr file each read whichever mock announced last, and one turn
        // got the other's playbook.
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = std::process::id() as u64 * 100_000
            + SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let pb = dir.join(format!("agentd-worker-pb-{n}.json"));
        std::fs::write(&pb, playbook.to_string()).unwrap();
        let addr_file = dir.join(format!("agentd-worker-mock-{n}.addr"));
        let _ = std::fs::remove_file(&addr_file);
        let af = addr_file.to_string_lossy().to_string();
        let script = format!("file:{}", pb.to_string_lossy());
        std::thread::spawn(move || crate::intel::mock::run(&af, &script));
        let deadline = Instant::now() + Duration::from_secs(5);
        while !addr_file.exists() {
            assert!(Instant::now() < deadline, "mock never announced");
            std::thread::sleep(Duration::from_millis(5));
        }
        let addr = std::fs::read_to_string(&addr_file).unwrap();
        format!("http://{}", addr.trim())
    }

    struct FakeBridge {
        calls: Vec<(String, Value)>,
        answers: BTreeMap<String, (Value, bool)>,
        budget: Vec<BudgetReply>,
        cancel: bool,
    }
    impl Bridge for FakeBridge {
        fn tool_request(&mut self, name: &str, args: &Value, _d: Instant) -> Option<(Value, bool)> {
            self.calls.push((name.to_string(), args.clone()));
            Some(
                self.answers
                    .get(name)
                    .cloned()
                    .unwrap_or((json!({"ok": true}), false)),
            )
        }
        fn budget_request(&mut self, _e: u64, _d: Instant) -> Option<BudgetReply> {
            if self.budget.is_empty() {
                Some(BudgetReply {
                    ok: true,
                    wait_ms: 0,
                    degrade: None,
                    reason: None,
                })
            } else {
                Some(self.budget.remove(0))
            }
        }
        fn cancelled(&self) -> bool {
            self.cancel
        }
    }
    struct FakeMcp;
    impl McpCaller for FakeMcp {
        fn call(
            &self,
            server: &str,
            tool: &str,
            args: Value,
            meta: Value,
            _t: Duration,
        ) -> Result<(Value, bool), String> {
            if server == "down" {
                return Err("connection refused".into());
            }
            Ok((
                json!({"server": server, "tool": tool, "args": args, "idem": meta["agent/idempotency_key"]}),
                tool == "boom",
            ))
        }
    }

    fn limits() -> TurnLimits {
        TurnLimits {
            max_rounds: 8,
            max_tokens: 0,
            deadline: Instant::now() + Duration::from_secs(20),
            model: "mock".into(),
            providers: Default::default(),
        }
    }

    fn spec(kind: TurnKind) -> TurnSpec {
        TurnSpec {
            kind,
            system: "You are a test agent.".into(),
            messages: vec![Msg::user("do the thing", None)],
            tools: vec![
                ToolDef {
                    name: "memory.set".into(),
                    description: "".into(),
                    input_schema: json!({"type": "object"}),
                },
                ToolDef {
                    name: "fs.read".into(),
                    description: "".into(),
                    input_schema: json!({"type": "object"}),
                },
                ToolDef {
                    name: "finish".into(),
                    description: "".into(),
                    input_schema: json!({"type": "object"}),
                },
            ],
            internal: vec!["memory.set".into(), "finish".into()],
            mcp_routes: [
                (
                    "fs.read".to_string(),
                    ("fs".to_string(), "read".to_string()),
                ),
                ("boom".to_string(), ("fs".to_string(), "boom".to_string())),
            ]
            .into_iter()
            .collect(),
            idempotency_prefix: "ctx/1".into(),
            turn_id: "t1".into(),
            ..Default::default()
        }
    }

    /// A bridge that keeps the progress the turn reports.
    struct Recording {
        inner: FakeBridge,
        progress: Vec<(String, Value)>,
    }
    impl Bridge for Recording {
        fn tool_request(&mut self, name: &str, args: &Value, d: Instant) -> Option<(Value, bool)> {
            self.inner.tool_request(name, args, d)
        }
        fn budget_request(&mut self, e: u64, d: Instant) -> Option<BudgetReply> {
            self.inner.budget_request(e, d)
        }
        fn cancelled(&self) -> bool {
            false
        }
        fn progress(&mut self, event: &str, fields: Value) {
            self.progress.push((event.to_string(), fields));
        }
    }

    /// A reasoning model's readable reasoning is kept with the message it
    /// led to — never its encrypted artefact — and every call's tokens are
    /// reported as it is made, under the model that answered and its
    /// provider.
    #[test]
    fn reasoning_is_kept_with_its_message_and_each_calls_usage_is_reported() {
        let intel = mock_intel(&json!({"turns": [
            {"tool_calls": [{"name": "memory.set", "arguments": {"key": "k", "value": 1}}],
             "reasoning": "store it", "usage": {"input_tokens": 40, "output_tokens": 4}},
            {"content": "done", "reasoning": "say so", "usage": {"input_tokens": 60, "output_tokens": 6}}
        ]}));
        let mut bridge = Recording {
            inner: FakeBridge {
                calls: vec![],
                answers: BTreeMap::new(),
                budget: vec![],
                cancel: false,
            },
            progress: vec![],
        };
        let mut l = limits();
        l.model = "gpt-6.1-sol".into();
        l.providers = Providers {
            primary: Some("openai-work".into()),
            fallbacks: vec![],
        };
        let r = run_turn(
            &spec(TurnKind::Turn),
            &l,
            &intel,
            &FakeMcp,
            &mut bridge,
            &log(),
        );
        assert_eq!(r.status, "completed", "{:?}", r.error);
        let shown: Vec<Vec<String>> = r
            .messages
            .iter()
            .filter_map(|m| match m {
                Msg::Assistant { reasoning, .. } => Some(reasoning.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            shown,
            [vec!["store it".to_string()], vec!["say so".to_string()]]
        );
        let kept = serde_json::to_string(&r.messages).unwrap();
        assert!(
            !kept.contains(crate::intel::mock::MOCK_ENCRYPTED_REASONING),
            "{kept}"
        );
        let usage: Vec<&Value> = bridge
            .progress
            .iter()
            .filter(|(e, _)| e == "turn.usage")
            .map(|(_, f)| f)
            .collect();
        assert_eq!(usage.len(), 2, "{:?}", bridge.progress);
        assert_eq!(usage[0]["model"], "gpt-6.1-sol");
        assert_eq!(usage[0]["provider"], "openai-work");
        assert_eq!(usage[0]["usage"]["input_tokens"], 40);
        assert_eq!(usage[1]["usage"]["output_tokens"], 6);
    }

    /// The provider a fallback answered on is that fallback's.
    #[test]
    fn the_provider_is_the_answering_links() {
        let p = Providers {
            primary: Some("a".into()),
            fallbacks: vec![("m2".into(), Some("b".into())), ("m3".into(), None)],
        };
        assert_eq!(p.answered(None).as_deref(), Some("a"));
        assert_eq!(p.answered(Some("m2")).as_deref(), Some("b"));
        assert_eq!(p.answered(Some("m3")), None);
        assert_eq!(p.answered(Some("unknown")), None);
        let cfg = crate::subagent::protocol::IntelConfig {
            dialect: Some("anthropic".into()),
            fallbacks: vec![crate::subagent::protocol::IntelConfig {
                model: Some("m2".into()),
                provider: Some("work".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(
            Providers::of(&cfg),
            Providers {
                primary: Some("anthropic".into()),
                fallbacks: vec![("m2".into(), Some("work".into()))],
            }
        );
    }

    #[test]
    fn a_turn_round_trips_internal_tools_calls_mcp_itself_and_finishes() {
        // The playbook indexes turns by the number of tool results in the
        // transcript: one round with three calls, then the final answer.
        let intel = mock_intel(&json!({"turns": [
            {"tool_calls": [{"name": "memory.set", "arguments": {"key": "k", "value": 1}}, {"name": "fs.read", "arguments": {"path": "/x"}}, {"name": "boom", "arguments": {}}]},
            {"content": "unused"},
            {"content": "unused"},
            {"content": "all done", "usage": {"prompt_tokens": 100, "completion_tokens": 20}}
        ]}));
        let mut bridge = FakeBridge {
            calls: vec![],
            answers: BTreeMap::new(),
            budget: vec![],
            cancel: false,
        };
        let r = run_turn(
            &spec(TurnKind::Turn),
            &limits(),
            &intel,
            &FakeMcp,
            &mut bridge,
            &log(),
        );
        assert_eq!(r.status, "completed", "{:?}", r.error);
        assert_eq!(r.text.as_deref(), Some("all done"));
        assert_eq!(r.rounds, 2);
        assert_eq!(r.tool_calls, 3);
        assert_eq!(
            bridge.calls,
            vec![("memory.set".to_string(), json!({"key": "k", "value": 1}))],
            "only the internal tool round-tripped"
        );
        // Delta: assistant, tool, tool, tool, assistant.
        assert_eq!(r.messages.len(), 5);
        match &r.messages[2] {
            Msg::Tool {
                name,
                content,
                is_error,
                ..
            } => {
                assert_eq!(name, "fs.read");
                assert!(!is_error);
                assert_eq!(content["server"], json!("fs"));
                assert_eq!(
                    content["idem"],
                    json!("ctx/1#t1.1"),
                    "idempotency key stamped per call"
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(&r.messages[3], Msg::Tool { is_error: true, .. }));
        assert_eq!(r.usage.input_tokens, 11 + 100);
        assert_eq!(r.usage.output_tokens, 7 + 20);
    }

    #[test]
    fn finish_ends_the_turn_and_a_think_returns_an_object_with_reasks() {
        let intel = mock_intel(&json!({"turns": [
            {"tool_calls": [{"name": "finish", "arguments": {"status": "completed", "output": {"n": 3}}}]},
            {"content": "never reached"}
        ]}));
        let mut bridge = FakeBridge {
            calls: vec![],
            answers: BTreeMap::new(),
            budget: vec![],
            cancel: false,
        };
        let r = run_turn(
            &spec(TurnKind::Agent),
            &limits(),
            &intel,
            &FakeMcp,
            &mut bridge,
            &log(),
        );
        assert_eq!(r.status, "completed");
        assert_eq!(r.finish.as_ref().unwrap()["output"]["n"], json!(3));
        assert_eq!(r.rounds, 1);
        // A think: the first answer misses the schema, the re-ask fixes it.
        let intel = mock_intel(&json!({"turns": [
            {"content": "Sure: {\"intent\": \"maybe\"}"},
            {"content": "```json\n{\"intent\": \"task\", \"needs_plan\": true}\n```"}
        ]}));
        let mut s = spec(TurnKind::Think);
        s.output_schema = Some(
            json!({"type": "object", "properties": {"intent": {"enum": ["chat", "task"]}, "needs_plan": {"type": "boolean"}}, "required": ["intent"]}),
        );
        // The mock indexes turns by tool results; a think has none, so it always
        // answers turn 0 unless a match rule catches the re-ask.
        let intel2 = mock_intel(
            &json!({"turns": [{"content": "Sure: {\"intent\": \"maybe\"}"}], "match": [{"when_contains": "did not match the required schema", "content": {"intent": "task", "needs_plan": true}}]}),
        );
        drop(intel);
        let r = run_turn(&s, &limits(), &intel2, &FakeMcp, &mut bridge, &log());
        assert_eq!(r.status, "completed", "{:?}", r.error);
        assert_eq!(r.value.as_ref().unwrap()["intent"], json!("task"));
        assert_eq!(r.rounds, 2);
        // Never valid ⇒ failed after the re-asks.
        let intel3 = mock_intel(&json!({"turns": [{"content": "not json at all"}]}));
        let r = run_turn(&s, &limits(), &intel3, &FakeMcp, &mut bridge, &log());
        assert_eq!(r.status, "failed");
        assert_eq!(r.rounds, 1 + SCHEMA_REASKS);
    }

    /// A structured turn — a think node's, preflight's, compaction's — asks
    /// for its schema natively (RFC 0046 §5.8), so a model held to it answers
    /// on the first round; a connection asked in the prompt alone is sent no
    /// format, and its answer is still parsed, validated and re-asked.
    #[test]
    fn a_structured_turn_sends_its_schema_unless_the_connection_is_prompt_only() {
        // Only a request that carries the format is answered in the shape.
        let playbook = json!({"turns": [{"content": "it is a task, I think"}], "match": [
            {"when_contains": "\"response_format\"", "content": "{\"intent\": \"task\", \"needs_plan\": false}"}
        ]});
        let mut s = spec(TurnKind::Think);
        s.output_schema = Some(json!({"type": "object", "properties": {
            "intent": {"enum": ["chat", "task"]}, "needs_plan": {"type": "boolean"}
        }, "required": ["intent", "needs_plan"]}));
        let mut bridge = FakeBridge {
            calls: vec![],
            answers: BTreeMap::new(),
            budget: vec![],
            cancel: false,
        };
        let r = run_turn(
            &s,
            &limits(),
            &mock_intel(&playbook),
            &FakeMcp,
            &mut bridge,
            &log(),
        );
        assert_eq!(r.status, "completed", "{:?}", r.error);
        assert_eq!(r.value.as_ref().unwrap()["intent"], json!("task"));
        assert_eq!(r.rounds, 1);

        let prompt_only = IntelClient::from_parts(&mock_uri(&playbook), None)
            .unwrap()
            .with_structured_prompt(true);
        let r = run_turn(&s, &limits(), &prompt_only, &FakeMcp, &mut bridge, &log());
        assert_eq!(r.status, "failed", "no format reached the mock");
        assert_eq!(r.rounds, 1 + SCHEMA_REASKS);
    }

    #[test]
    fn loops_budget_waits_and_cancel_are_bounded() {
        // The model repeats the same call forever ⇒ loop_detected.
        let intel = mock_intel(
            &json!({"turns": [{"tool_calls": [{"name": "fs.read", "arguments": {"path": "/same"}}]}]}),
        );
        let mut bridge = FakeBridge {
            calls: vec![],
            answers: BTreeMap::new(),
            budget: vec![],
            cancel: false,
        };
        let r = run_turn(
            &spec(TurnKind::Turn),
            &limits(),
            &intel,
            &FakeMcp,
            &mut bridge,
            &log(),
        );
        assert_eq!(r.status, "loop_detected");
        assert_eq!(r.tool_calls, LOOP_REPEATS as u32);
        // Round cap.
        let mut l = limits();
        l.max_rounds = 2;
        let mut s = spec(TurnKind::Turn);
        s.mcp_routes
            .insert("fs.read".into(), ("down".into(), "read".into()));
        let intel = mock_intel(&json!({"turns": [
            {"tool_calls": [{"name": "fs.read", "arguments": {"path": "/a"}}]},
            {"tool_calls": [{"name": "fs.read", "arguments": {"path": "/b"}}]},
            {"tool_calls": [{"name": "fs.read", "arguments": {"path": "/c"}}]}
        ]}));
        let r = run_turn(&s, &l, &intel, &FakeMcp, &mut bridge, &log());
        assert_eq!(r.status, "exhausted_steps");
        assert!(
            matches!(&r.messages[1], Msg::Tool { is_error: true, content, .. } if content.as_str().unwrap().contains("transport error"))
        );
        // Budget: one wait then ok with a degraded model — on its own
        // connection, which answers the turn; then a refusal.
        let intel = mock_intel(&json!({"turns": [{"content": "ok"}]}));
        let cheap = crate::subagent::protocol::IntelConfig {
            uri: mock_uri(&json!({"turns": [{"content": "from the cheap model"}]})),
            model: Some("cheap".into()),
            ..Default::default()
        };
        let mut s = spec(TurnKind::Turn);
        s.budget_admission = true;
        let mut b = FakeBridge {
            calls: vec![],
            answers: BTreeMap::new(),
            budget: vec![
                BudgetReply {
                    ok: false,
                    wait_ms: 10,
                    degrade: None,
                    reason: None,
                },
                BudgetReply {
                    ok: true,
                    wait_ms: 0,
                    degrade: Some(Box::new(cheap)),
                    reason: None,
                },
            ],
            cancel: false,
        };
        let r = run_turn(&s, &limits(), &intel, &FakeMcp, &mut b, &log());
        assert_eq!(r.status, "completed");
        assert_eq!(r.text.as_deref(), Some("from the cheap model"));
        let mut b = FakeBridge {
            calls: vec![],
            answers: BTreeMap::new(),
            budget: vec![BudgetReply {
                ok: false,
                wait_ms: 0,
                degrade: None,
                reason: Some("budget refused: window exhausted".into()),
            }],
            cancel: false,
        };
        let r = run_turn(&s, &limits(), &intel, &FakeMcp, &mut b, &log());
        assert_eq!(r.status, "refused");
        // Cancel before the first call.
        let mut b = FakeBridge {
            calls: vec![],
            answers: BTreeMap::new(),
            budget: vec![],
            cancel: true,
        };
        let r = run_turn(
            &spec(TurnKind::Turn),
            &limits(),
            &intel,
            &FakeMcp,
            &mut b,
            &log(),
        );
        assert_eq!(r.status, "cancelled");
        assert_eq!(r.rounds, 0);
        // A dead intelligence is `failed` with an intel error.
        let dead = IntelClient::from_parts("http://127.0.0.1:9", None).unwrap();
        let r = run_turn(
            &spec(TurnKind::Turn),
            &limits(),
            &dead,
            &FakeMcp,
            &mut b,
            &log(),
        );
        assert_eq!(r.status, "cancelled", "cancel wins first");
        b.cancel = false;
        let r = run_turn(
            &spec(TurnKind::Turn),
            &limits(),
            &dead,
            &FakeMcp,
            &mut b,
            &log(),
        );
        assert_eq!(r.status, "failed");
        assert!(r.error.as_deref().unwrap().starts_with("intel:"));
    }

    #[test]
    fn an_exit_inside_the_tool_loop_answers_every_call_it_persisted() {
        // Cancellation landing BETWEEN two calls of one assistant message (the
        // other early exit, loop detection, is covered end to end in
        // `wedged_context_e2e`). The delta is appended verbatim to the DURABLE
        // context, so leaving an id unanswered would malform that context for
        // every later turn and every restart — not just lose one result.
        struct CancelAfterOneCall(usize);
        impl Bridge for CancelAfterOneCall {
            fn tool_request(&mut self, _n: &str, _a: &Value, _d: Instant) -> Option<(Value, bool)> {
                self.0 += 1;
                Some((json!({"ok": true}), false))
            }
            fn budget_request(&mut self, _e: u64, _d: Instant) -> Option<BudgetReply> {
                None
            }
            fn cancelled(&self) -> bool {
                self.0 > 0
            }
        }
        // Three DISTINCT calls so loop detection does not fire first.
        let intel = mock_intel(&json!({"turns": [{"tool_calls": [
            {"name": "memory.set", "arguments": {"key": "a"}},
            {"name": "memory.set", "arguments": {"key": "b"}},
            {"name": "memory.set", "arguments": {"key": "c"}}
        ]}]}));
        let mut bridge = CancelAfterOneCall(0);
        let r = run_turn(
            &spec(TurnKind::Turn),
            &limits(),
            &intel,
            &FakeMcp,
            &mut bridge,
            &log(),
        );
        assert_eq!(r.status, "cancelled");
        // assistant + the one executed result + two sealed ones.
        assert_eq!(r.messages.len(), 4, "{:?}", r.messages);
        let answered: Vec<&str> = r
            .messages
            .iter()
            .filter_map(|m| match m {
                Msg::Tool { id, .. } => Some(id.as_str()),
                _ => None,
            })
            .collect();
        match &r.messages[0] {
            Msg::Assistant { tool_calls, .. } => {
                assert_eq!(tool_calls.len(), 3);
                for tc in tool_calls {
                    assert!(
                        answered.contains(&tc.id.as_str()),
                        "tool_call {} has no result: {:?}",
                        tc.id,
                        r.messages
                    );
                }
            }
            other => panic!("{other:?}"),
        }
        assert!(
            matches!(&r.messages[3], Msg::Tool { is_error: true, content, .. }
                if content.as_str().unwrap_or_default().contains("not executed")),
            "the sealed result says the call did not happen: {:?}",
            r.messages[3]
        );
    }

    #[test]
    fn a_turn_cancelled_while_its_task_runs_cancels_the_task_and_hands_nothing_over() {
        use std::sync::Mutex;
        // The supervisor's cancel lands while the call follows its task.
        struct Flag(Arc<AtomicBool>, Vec<String>);
        impl Bridge for Flag {
            fn tool_request(&mut self, n: &str, _a: &Value, _d: Instant) -> Option<(Value, bool)> {
                self.1.push(n.to_string());
                Some((json!({"task": "mt_kept"}), false))
            }
            fn budget_request(&mut self, _e: u64, _d: Instant) -> Option<BudgetReply> {
                None
            }
            fn cancelled(&self) -> bool {
                self.0.load(Ordering::SeqCst)
            }
        }
        struct Following {
            cancel: Arc<AtomicBool>,
            stopped: AtomicBool,
            cancels: Mutex<Vec<String>>,
        }
        impl McpCaller for Following {
            fn call(
                &self,
                _s: &str,
                _t: &str,
                _a: Value,
                _m: Value,
                _d: Duration,
            ) -> Result<(Value, bool), String> {
                unreachable!("a turn's call may become a task")
            }
            fn call_or_task(
                &self,
                _s: &str,
                _t: &str,
                _a: Value,
                _m: Value,
                _d: Duration,
                stop: &dyn Fn() -> bool,
            ) -> Result<Answered, String> {
                self.cancel.store(true, Ordering::SeqCst);
                let deadline = Instant::now() + Duration::from_secs(2);
                while !stop() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
                self.stopped.store(stop(), Ordering::SeqCst);
                let task = crate::mcp::wire::Task::read(
                    &json!({"taskId": "t-1", "status": "working", "ttlMs": null}),
                )
                .unwrap();
                Ok(Answered::Open(Box::new(crate::mcp::tasks::Tracker::new(
                    task, 0,
                ))))
            }
            fn cancel_task(&self, _s: &str, task_id: &str) {
                self.cancels.lock().unwrap().push(task_id.to_string());
            }
        }
        let intel = mock_intel(&json!({"turns": [
            {"tool_calls": [{"name": "fs.read", "arguments": {"path": "/x"}}]},
            {"content": "unused"}
        ]}));
        let cancel = Arc::new(AtomicBool::new(false));
        let mcp = Following {
            cancel: Arc::clone(&cancel),
            stopped: AtomicBool::new(false),
            cancels: Mutex::new(vec![]),
        };
        let mut bridge = Flag(cancel, vec![]);
        let r = run_turn(
            &spec(TurnKind::Turn),
            &limits(),
            &intel,
            &mcp,
            &mut bridge,
            &log(),
        );
        assert_eq!(r.status, "cancelled", "{:?}", r.error);
        assert!(
            mcp.stopped.load(Ordering::SeqCst),
            "the follow's stop is the turn's cancel"
        );
        assert_eq!(*mcp.cancels.lock().unwrap(), ["t-1"]);
        assert!(
            !bridge
                .1
                .iter()
                .any(|n| n == super::super::mcp_tasks::HAND_OVER),
            "a cancelled turn hands nothing over: {:?}",
            bridge.1
        );
    }

    #[test]
    fn json_answers_are_parsed_tolerantly() {
        assert_eq!(parse_json_answer("{\"a\":1}").unwrap(), json!({"a": 1}));
        assert_eq!(
            parse_json_answer("```json\n{\"a\":1}\n```").unwrap(),
            json!({"a": 1})
        );
        assert_eq!(
            parse_json_answer("Here: {\"a\":1}. Done.").unwrap(),
            json!({"a": 1})
        );
        assert_eq!(parse_json_answer("[1,2]").unwrap(), json!([1, 2]));
        assert!(parse_json_answer("nope").is_err());
        let res = crate::mcp::wire::CallToolResult {
            content: vec![json!({"type": "text", "text": "{\"x\": 2}"})],
            is_error: None,
            structured_content: None,
            meta: None,
        };
        assert_eq!(tool_result_value(&res), json!({"x": 2}));
        let res = crate::mcp::wire::CallToolResult {
            content: vec![json!({"type": "text", "text": "plain"})],
            is_error: None,
            structured_content: Some(json!({"s": 1})),
            meta: None,
        };
        assert_eq!(tool_result_value(&res), json!({"s": 1}));
    }
}
