// SPDX-License-Identifier: AGPL-3.0-only
//! `SendMessage`: a command DataPart, a declared workflow command, an answer
//! to an open human gate, or a conversation turn — and the rules every one of
//! them is held to first: which task a message may name, what its parts may
//! carry, and whether the agent is still taking work.

use super::commands::refusal;
use super::{err_obj, rpc_internal};
use crate::a2a::Principal;
use crate::a2a::errors::{self, reason};
use crate::a2a::errors::{TASK_NOT_FOUND, UNSUPPORTED_OPERATION};
use crate::a2a::tasks::{Link, State};
use crate::obs::trace::TraceContext;
use crate::runtime::events::kinds;
use crate::runtime::reactor::{PendingKind, Runtime};
use crate::runtime::surface::{self, Command, Ext};
use serde_json::{Value, json};

/// A command DataPart's op (`{"data": {"agentd": {"op": "<tool>", …}}}`).
pub fn command_op(message: &Value) -> Option<String> {
    message["parts"].as_array()?.iter().find_map(|p| {
        p.get("data")
            .and_then(|d| d.get("agentd"))
            .and_then(|a| a.get("op"))
            .and_then(Value::as_str)
            .map(str::to_string)
    })
}

/// The full command DataPart object (`{op, ...args}`).
pub(crate) fn command_data(message: &Value) -> Option<Value> {
    message["parts"]
        .as_array()?
        .iter()
        .find_map(|p| p.get("data").and_then(|d| d.get("agentd")).cloned())
}

/// The `contextId` a message names, as its sender knows it — or, for a message
/// that names none, a new one, minted as the A2A SDK mints them.
pub(super) fn context_wire(message: &Value) -> String {
    message["contextId"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(a2a_types::new_context_id)
}

/// The task a send names, when it names one.
///
/// Through the handler `taskId` is always set — it mints one for a message
/// that named none, and watches it before the work starts — so `newTask` says
/// which it is (see `ports::RuntimePorts::send_message`); anything but `true`
/// is read as named, so a malformed bridge request can never create a task
/// under an id it did not reserve. A bridge call that carries no `newTask`
/// reads the task off the message itself.
fn named_task(params: &Value) -> Option<&str> {
    let named = match params.get("newTask") {
        Some(new) => (new.as_bool() != Some(true))
            .then(|| params["taskId"].as_str())
            .flatten(),
        None => params["message"]["taskId"].as_str(),
    };
    // Blank is unnamed, as the listener and the handler both read it.
    named.filter(|t| !t.trim().is_empty())
}

impl Runtime {
    /// The workflows whose `a2a` start declares command `op`.
    #[cfg(feature = "xaa")]
    fn workflows_declaring(&self, op: &str) -> Vec<String> {
        self.workflows
            .values()
            .filter(|w| {
                w.start_steps().iter().any(|s| {
                    s.kind == "a2a" && s.spec.get("command").and_then(Value::as_str) == Some(op)
                })
            })
            .map(|w| w.name.clone())
            .collect()
    }
}

/// A role as the inbox event records it and an `a2a` start's `roles:` names
/// it — the one spelling both sides of that match read.
fn role_name(role: crate::config::settings::Role) -> &'static str {
    use crate::config::settings::Role;
    match role {
        Role::Operator => "operator",
        Role::User => "user",
        Role::Agent => "agent",
        Role::Anonymous => "anonymous",
    }
}

/// The command a send carries, held to the command extension's envelope —
/// activated, marked, one of it ([`surface::check_command`]) — then the
/// caller's reach
/// ([`Principal::authorize_command`]). `Ok(None)` is a message that carries
/// no command; `Err` is the reply that refuses it.
///
/// A pure function of the request, so the runtime's own lock can be shown
/// to hold without a listener in front of it — which is the only case it
/// exists for.
fn admitted_command(
    params: &Value,
    principal: &Principal,
    active: surface::Active,
) -> Result<Option<Command>, Value> {
    let activated = active.contains(Ext::Command);
    let command = surface::check_command(params, named_task(params), activated)
        .map_err(|e| json!({"_error": e}))?;
    if let Some(c) = &command
        && let Err(why) = principal.authorize_command(&c.op, &c.envelope)
    {
        return Err(refusal(
            errors::PERMISSION_DENIED,
            reason::PERMISSION_DENIED,
            &why,
            &[("op", &c.op)],
        ));
    }
    Ok(command)
}

impl Runtime {
    /// The span the request being served names, which the unit of work it
    /// starts continues: its `traceparent`/`tracestate` headers, else — for a
    /// caller that cannot set a header — the same keys in the message's
    /// `metadata`. Correlation only: nothing that decides who the caller is,
    /// what it may do or how fast reads it.
    pub(crate) fn a2a_upstream(&self, message: &Value) -> Option<TraceContext> {
        self.a2a_trace
            .clone()
            .or_else(|| TraceContext::from_members(&message["metadata"]))
    }

    /// The key of the conversation `principal`'s `contextId` (`wire`, see
    /// [`context_wire`]) names.
    ///
    /// The one ingress rule, for a conversational message and a command
    /// alike (see `runtime::conversations`). An operator's `contextId` IS the
    /// key — root included. Anyone else's is bound in its own namespace, so it
    /// reaches only a conversation it started, and never errors on, reads or
    /// charges one it did not: another principal's id, the root's and one
    /// nobody has used all get the same fresh conversation.
    pub(super) fn resolve_context(
        &mut self,
        principal: &Principal,
        wire: &str,
    ) -> Result<String, Value> {
        if principal.is_operator() {
            return Ok(wire.to_string());
        }
        match self.conv_index.claim(&principal.id, wire) {
            Ok(key) => Ok(key),
            // No randomness, no key: refused, with nothing bound or written.
            Err(e) => {
                self.log.warn(
                    "a2a.context.unavailable",
                    json!({"principal": principal.id, "err": e.to_string()}),
                );
                Err(err_obj(
                    rpc_internal(),
                    "the conversation could not be opened; try again",
                ))
            }
        }
    }

    /// `SendMessage`/`SendStreamingMessage`: a command DataPart routes to the
    /// registry; natural language becomes a conversation turn. Either way a
    /// durable task tracks it.
    ///
    /// Before anything is created, the message is held to the rules a caller
    /// can be told about while it is still there:
    ///
    /// - a draining agent takes no new work (`-32603`, `DRAINING`) — the same
    ///   refusal for a message, a command and a read;
    /// - a task id is the server's: a message that names a task continues it,
    ///   and one it cannot see is "not found" (`-32001`) rather than a new task
    ///   under the caller's id; a settled task takes no more (`-32004`);
    /// - a part that is no media type the card accepts refuses the message
    ///   (`-32005`);
    /// - a push config sent inline is checked like a registration, and
    ///   attached to the task only once the message is accepted.
    ///
    /// A command is held first to what the listener already held it to —
    /// the envelope ([`surface::check_command`]), then the caller's reach
    /// ([`Principal::authorize_command`]) — so a path into the runtime that
    /// skips the listener cannot skip either, and nothing a refused command
    /// asked for is created, queued or charged: an `_instance.*` report from
    /// anyone but the operator is a 403 here and now, never an inbox event
    /// the reactor drops later where its sender cannot see.
    pub(super) fn a2a_send(&mut self, principal: &Principal, params: &Value) -> Value {
        let message = &params["message"];
        let named = named_task(params);
        let command = match admitted_command(params, principal, self.a2a_active) {
            Ok(command) => command,
            Err(refused) => return refused,
        };
        if self.draining {
            return refusal(
                errors::INTERNAL_ERROR,
                reason::DRAINING,
                "the agent is draining",
                &[],
            );
        }
        let text = match crate::a2a::wire::message_input(message) {
            Ok(text) => text,
            Err(part) => {
                return refusal(
                    errors::CONTENT_TYPE_NOT_SUPPORTED,
                    reason::CONTENT_TYPE_NOT_SUPPORTED,
                    &part.to_string(),
                    &[],
                );
            }
        };
        // The application's own tools a message offers (RFC 0059 §4.4): a
        // name a model cannot call, or one of agentd's own, is refused
        // rather than renamed or left out.
        let offered = crate::a2a::tasks::client_tools_of(message);
        if let Some(why) = self.client_tools_refusal(&offered) {
            return err_obj(errors::INVALID_PARAMS, &format!("metadata.agui.{why}"));
        }
        // A renderer's inline catalogs, when agentd takes them, and its data
        // models (RFC 0059 §5.3): checked whole, and a message carrying one
        // that is not what A2UI says, or weighs too much, is refused.
        if let Some(why) = self.a2ui_inline_refusal(message) {
            return err_obj(errors::INVALID_PARAMS, &why);
        }
        if let Err(why) = crate::a2ui::data_model(message) {
            return err_obj(errors::INVALID_PARAMS, &format!("metadata.{why}"));
        }
        // Each call for an agent function is a durable write and a run: a
        // message carries a few at most (RFC 0059 §5.3).
        let calls = crate::a2ui::function_call_count(message);
        if calls > crate::a2ui::MAX_FUNCTION_CALLS {
            return err_obj(
                errors::INVALID_PARAMS,
                &format!(
                    "the message calls {calls} agent functions; agentd answers at most {} per message",
                    crate::a2ui::MAX_FUNCTION_CALLS
                ),
            );
        }
        if let Some(tid) = named {
            match self.tasks.get(tid) {
                Some(t) if t.is_visible_to(principal) => {
                    if t.state.is_terminal() {
                        return err_obj(
                            UNSUPPORTED_OPERATION,
                            &format!(
                                "task {tid} is {}; it accepts no further messages",
                                t.state.wire()
                            ),
                        );
                    }
                    // A task waiting on a sign-in is answered out of band, at
                    // the IdP (A2A §7.6.4): a message carries no credential
                    // that could answer it, and one sent to a task whose work
                    // has not started yet would start other work in its
                    // name. A command — a gate's answer — still reaches it,
                    // a message on a step-up's gate is that gate's to
                    // refuse, as every gate's is, and record, and a question
                    // the task's work asks beside the sign-in — a `human`
                    // step in a parallel branch — still takes its answer.
                    let asks = self
                        .pending
                        .iter()
                        .any(|p| matches!(&p.kind, PendingKind::Human { task, .. } if task == tid));
                    let held = {
                        #[cfg(feature = "xaa")]
                        {
                            self.held_starts.contains_key(tid)
                        }
                        #[cfg(not(feature = "xaa"))]
                        {
                            false
                        }
                    };
                    if held
                        || (t.state == State::AuthRequired
                            && command.is_none()
                            && t.consent_gate.is_none()
                            && !asks)
                    {
                        return err_obj(
                            UNSUPPORTED_OPERATION,
                            &format!(
                                "task {tid} waits on a sign-in, done at the link it names and not by a message"
                            ),
                        );
                    }
                    // A task belongs to one conversation. A message that
                    // names the task and another conversation is refused
                    // rather than answered in either (A2A 1.0 §3.4.1: a
                    // `contextId` the agent cannot accept is an error, never
                    // swapped for another).
                    if let Some(ctx) = message["contextId"]
                        .as_str()
                        .filter(|c| !c.trim().is_empty())
                        && !t.matches_context(ctx, principal.is_operator())
                    {
                        return err_obj(
                            errors::INVALID_PARAMS,
                            &format!(
                                "message.contextId {ctx:?} is not the conversation task {tid} belongs to"
                            ),
                        );
                    }
                }
                // "Not yours" and "does not exist" answer alike, so no caller
                // can probe for another principal's task ids.
                _ => return err_obj(TASK_NOT_FOUND, "task not found"),
            }
        }
        // The data models a message carries are kept with its
        // conversation's surfaces, which weigh no more than a paint may
        // make them.
        let conv = match named {
            Some(tid) => self.tasks.get(tid).map(|t| t.conversation.clone()),
            None => message["contextId"]
                .as_str()
                .filter(|c| !c.trim().is_empty())
                .and_then(|c| self.conversation_named(principal, c)),
        };
        if let Some(why) = conv.and_then(|c| self.a2ui_data_model_refusal(&c, message)) {
            return err_obj(errors::INVALID_PARAMS, &why);
        }
        let push = match params.get("push").filter(|p| !p.is_null()) {
            None => None,
            Some(config) => match self.push_enabled().and_then(|()| self.push_target(config)) {
                Ok(target) => Some(target),
                Err(e) => return e,
            },
        };
        // An A2UI action that names no task answers the gate waiting on its
        // surface, when one the caller can see is (RFC 0059 §5.3): a
        // renderer reports the action on the surface, and the surface is the
        // gate's. The message is still a new task, as A2A has it: one that
        // says what the action did.
        if named.is_none()
            && command.is_none()
            && let Some(gate) = self.a2ui_action_task(principal, message)
        {
            return self.a2ui_action_on_gate(principal, message, &text, &gate);
        }
        let out = self.a2a_message(principal, message, &text, named, command.as_ref());
        // Attached at once, within the send that created (or continued) the
        // task: no other request runs on the loop between the two, and the
        // webhook is told the state the task is in now — which is where every
        // transition it would have heard about so far has led.
        if let Some(target) = push
            && out.get("_error").is_none()
            && let Some(tid) = out["task"]["id"].as_str().map(str::to_string)
        {
            self.attach_push(&tid, target, principal);
            self.push_now(&tid);
        }
        out
    }

    /// A renderer's action, sent naming no task, on the surface gate
    /// `gate` waits on: the gate's answer, given as a message on its task
    /// would give it, and a task of its own — the one the send opened —
    /// that says what became of it.
    fn a2ui_action_on_gate(
        &mut self,
        principal: &Principal,
        message: &Value,
        text: &str,
        gate: &str,
    ) -> Value {
        let mut on_gate = message.clone();
        on_gate["taskId"] = json!(gate);
        // The listener's reservation is the new task's, whatever the answer
        // sets going.
        let reserved = self.reserved_task_id.take();
        let out = self.a2a_message(principal, &on_gate, text, Some(gate), None);
        self.reserved_task_id = reserved;
        if out.get("_error").is_some() {
            return out;
        }
        let (ctx, said) = match self.tasks.get(gate) {
            Some(t) if t.state == State::InputRequired => (
                t.conversation.clone(),
                format!(
                    "The action did not answer the request on task {gate}, which asks again: {}",
                    t.message.as_deref().unwrap_or_default()
                ),
            ),
            Some(t) => (
                t.conversation.clone(),
                format!("The action answered the request on task {gate}."),
            ),
            None => return out,
        };
        self.task_complete_now(
            &ctx,
            principal,
            Link::Turn { ctx: ctx.clone() },
            message,
            Some(said),
            None,
        )
    }

    /// The refusal of `principal`, an inbound token's caller, using
    /// `skill` its token's scopes do not reach — read from the session the
    /// token keeps, as the listener checked them (RFC 0044 §5.9). `None`
    /// for every other caller, and for a token that reaches it.
    #[cfg(feature = "oauth")]
    pub(crate) fn token_scope_refusal(&self, principal: &Principal, skill: &str) -> Option<Value> {
        let sid = principal
            .session
            .as_deref()
            .filter(|s| s.starts_with(crate::a2a::INBOUND_SID_PREFIX))?;
        let inbound = self.inbound.as_ref()?;
        let session = self
            .a2a_serving
            .as_ref()
            .and_then(|s| s.sessions.as_ref())
            .and_then(|s| s.inbound(sid));
        if session.is_some_and(|s| inbound.scopes_cover(&s.issuer, &s.scopes, skill)) {
            return None;
        }
        Some(refusal(
            errors::PERMISSION_DENIED,
            reason::PERMISSION_DENIED,
            &format!("the token's scopes do not reach {skill}"),
            &[],
        ))
    }

    /// The message, accepted: routed to the registry, a gate, or a turn.
    /// `text` is what [`crate::a2a::wire::message_input`] made of its parts,
    /// `named` the task it continues — already found, visible to the caller
    /// and still open — and `command` the command it carries, already held
    /// to its envelope and the caller's reach.
    fn a2a_message(
        &mut self,
        principal: &Principal,
        message: &Value,
        text: &str,
        named: Option<&str>,
        command: Option<&Command>,
    ) -> Value {
        // The caller's message, with the id it is known by from here on: its
        // own `messageId`, or one minted for it. History records it under that
        // id, so a client finds its prompt again by the id it sent. An id in
        // the agent's namespace is minted over, so no caller can pose as one
        // of the agent's status messages in history.
        let mut message = message.clone();
        let message_id = message["messageId"]
            .as_str()
            .filter(|s| !s.is_empty() && !crate::a2a::wire::is_agent_message_id(s))
            .map(str::to_string)
            .unwrap_or_else(|| self.next_id("msg"));
        if let Some(o) = message.as_object_mut() {
            o.insert("messageId".into(), json!(message_id));
        }
        let message = &message;
        // An `a2a` START NODE registers its command. A workflow declaring
        // `{kind: a2a, command: "review.start"}` is what makes `review.start`
        // something a peer may ask for — otherwise the built-in list would be
        // the entire command surface and a start node could never be reached.
        // A registered command skips command dispatch and takes the ordinary
        // message path: its payload held to the start node's `schema` here,
        // synchronously, then written ahead to the durable inbox and matched
        // against the start nodes (roles included) by the reactor.
        //
        // A BUILT-IN always wins: only an op no row of the table holds is
        // looked up among the workflows (`spec` is `None`), so a workflow
        // declaring `status` or `admin.drain` — refused at validation — could
        // not shadow it here either, and the `_instance.*` reports a child
        // sends home are consumed by their handler, never by a model, a wait
        // or a start node.
        let declared = match command {
            Some(c) if c.spec.is_none() => {
                match self.check_declared(c, role_name(principal.role)) {
                    Ok(declared) => declared,
                    Err(e) => return json!({"_error": e}),
                }
            }
            _ => false,
        };
        if let Some(c) = command
            && !declared
        {
            return self.a2a_command(principal, c, message);
        }
        // A plain message that starts no task's continuation is offered to
        // the `a2a` starts' `match` conditions (RFC 0058 §6) — a command
        // never is, and a continuation is routed as before. A match the
        // caller may not run is refused here, never made a turn instead.
        let routed = match (command, named) {
            (None, None) => match self.route_plain(principal, message, role_name(principal.role)) {
                Ok(routed) => routed,
                Err(refused) => return refused,
            },
            _ => None,
        };
        // A renderer's calls for agent functions, when that is all the
        // message is: each is judged on its own below.
        let function_calls = if text.trim().is_empty() && !declared && routed.is_none() {
            Self::a2ui_function_calls(message)
        } else {
            None
        };
        // A new plain message is judged against an inbound token's scopes
        // here, once its route is known: a routed one needs the workflow's
        // skill, a turn `conversation` (RFC 0044 §5.9, RFC 0058 §6). A call
        // for an agent function needs its workflow's skill, asked call by
        // call whether or not the message names a task.
        #[cfg(feature = "oauth")]
        if command.is_none() && named.is_none() && function_calls.is_none() {
            let skill = routed.as_ref().map_or_else(
                || "conversation".to_string(),
                |r| format!("workflow:{}", r.workflow),
            );
            if let Some(refused) = self.token_scope_refusal(principal, &skill) {
                return refused;
            }
        }
        // A renderer's calls for agent functions are answered on a task of
        // their own (RFC 0059 §5.3): a declared function by a run of its
        // workflow, any other at once with `UNKNOWN_FUNCTION`.
        if let Some(calls) = function_calls {
            let ctx = match named.and_then(|t| self.tasks.get(t)) {
                Some(t) => t.conversation.clone(),
                None => match self.resolve_context(principal, &context_wire(message)) {
                    Ok(key) => key,
                    Err(e) => return e,
                },
            };
            let tid = self.task_create(
                &ctx,
                principal,
                Link::Turn { ctx: ctx.clone() },
                Some(message),
            );
            return self.a2ui_answer_functions(principal, &tid, &ctx, message, calls);
        }
        // A command DataPart carries no text, and that is not an empty
        // message; nor is a DataPart a `match` took.
        if text.trim().is_empty() && !declared && routed.is_none() {
            return err_obj(
                crate::mcp::rpc::INVALID_PARAMS,
                "message has no text or command part",
            );
        }
        // Continue the named task (answering an input-required gate) or start
        // a fresh conversation under the id this send reserved.
        let existing = named.and_then(|tid| {
            self.tasks
                .get(tid)
                .map(|t| (tid.to_string(), t.conversation.clone()))
        });
        // A Company sign-in's gate on the addressed task: the User signs in
        // at the Company, and the one answer it takes here is theirs to
        // cancel it (RFC 0047 §5.7).
        #[cfg(feature = "companies")]
        if let Some((tid, _)) = &existing
            && let Some(id) = self.sign_in_on(tid)
        {
            return self.company_sign_in_answer(&id, tid, principal, text, message);
        }
        // An operation's approval, the User's to give (RFC 0047 §5.8.1);
        // the question whether to talk with a Company directly, and the
        // Direct Conversation the User's later messages are relayed to
        // (§5.8.2).
        #[cfg(feature = "companies")]
        if let Some((tid, _)) = &existing {
            if let Some(id) = self.operation_gate_on(tid) {
                return self.company_operation_answer(&id, tid, principal, text, message);
            }
            // An approval question that is closed: an answer is bound to the
            // question its task asked, never to a later revision's.
            if let Some(id) = self.operation_closed_on(tid) {
                return self.company_operation_closed(&id, tid);
            }
            if let Some(id) = self.direct_gate_on(tid) {
                return self.company_direct_answer(&id, tid, principal, text, message);
            }
            if let Some(id) = self.direct_joining_on(tid) {
                return self.company_direct_joining(&id, tid, principal);
            }
            if let Some(id) = self.direct_relay_on(tid) {
                return self.company_direct_relay(&id, tid, principal, text, message);
            }
        }
        // A sign-in to an MCP server (RFC 0055 §4.3): its person signs in at
        // the authorization server, and the one answer it takes here is
        // cancel.
        if let Some((tid, _)) = &existing
            && let Some(server) = self.mcp_sign_in_on(tid)
        {
            return self.mcp_sign_in_answer(&server, tid, text, message);
        }
        // A payment's approval, the approver's alone to give (RFC 0049 D6);
        // and a closed one, which takes no answer.
        #[cfg(feature = "x402")]
        if let Some((tid, _)) = &existing {
            if let Some(id) = self.payment_gate_on(tid) {
                return self.payment_answer(&id, tid, principal, text, message);
            }
            if self.payment_gate_closed(tid) {
                return err_obj(
                    crate::mcp::rpc::INVALID_PARAMS,
                    "this payment's approval has ended; nothing on this task answers anything now",
                );
            }
        }
        // A person's consent gate on the addressed task's work (RFC 0044
        // §5.10 rule 1, T8): no message is a consent answer — not the
        // person's, not an upstream agent's holding their token — so it is
        // refused, recorded, and the gate left open for the person.
        #[cfg(feature = "xaa")]
        if let Some((tid, _)) = &existing
            && let Some(gate) = self.consent_on_task(tid)
        {
            self.consent_refused(&gate, &principal.id, "a_message_is_no_answer");
            return err_obj(
                crate::mcp::rpc::INVALID_PARAMS,
                &format!(
                    "task {tid} waits on consent gate {gate}, which only the person answers, with agentd --delegation-approve {gate} or agentd --delegation-deny {gate}: a message is no consent answer, and this one was not taken as one"
                ),
            );
        }
        // The application's answers to its own tools' calls (RFC 0059
        // §4.4): a task whose work called them waits for every one, and a
        // message on it is those answers.
        if let Some((tid, _)) = &existing
            && !self.client_calls_open(tid).is_empty()
        {
            return self.client_results(tid, message);
        }
        // A LIVE human gate on the addressed task: the reply
        // resolves the suspended asker directly — the tool call returns the
        // text to the model, the `human` step completes with it — instead of
        // becoming a new conversation turn.
        if let Some((tid, _)) = &existing
            && let Some(i) = self
                .pending
                .iter()
                .position(|p| matches!(&p.kind, PendingKind::Human { task, .. } if task == tid))
        {
            // The ADDRESSEE, if the gate named one. Enforced here for the same
            // reason the answer schema is enforced: a gate that names a decider
            // and then accepts anyone records something that did not happen.
            //
            // An operator is not exempted silently — they are exempted VISIBLY.
            // Refusing them outright would be theatre, since an operator can
            // already rewrite the config, the store or the definition; what
            // actually matters is that the record names who really answered,
            // so an override is marked as one and audited as one.
            // A Company gate is the User's alone, and a delegated server's
            // question the grant's person's (RFC 0044 T24): no operator
            // answers either for them.
            let (addressee, users_own) = match &self.pending[i].kind {
                PendingKind::Human {
                    addressee, policy, ..
                } => (
                    addressee.clone(),
                    policy.as_ref().is_some_and(|c| c.company.is_some())
                        || matches!(
                            self.pending[i].target,
                            crate::runtime::reactor::Target::Elicit(_)
                        ),
                ),
                _ => (None, false),
            };
            // The gate's run or turn keeps its own trace; the request that
            // answered it, from the caller's, is recorded as a link.
            let gate = self.target_trace(&self.pending[i].target);
            let glog = self.log.in_trace(gate.as_ref());
            let link = self.a2a_upstream(message);
            let linked = link.as_ref().map(TraceContext::traceparent);
            let mut via = "human";
            if let Some(a) = &addressee
                && !a.matches(principal)
            {
                // A Company gate is the User's alone (RFC 0047 §5.7): its
                // answer is presented to the Company as the User's, so an
                // operator who is not the User has no override.
                if !principal.is_operator() || users_own {
                    let want = a.describe();
                    glog.info(
                        "human.answer.not_addressed",
                        json!({"task": tid, "from": principal.id, "addressee": want,
                               "link": linked}),
                    );
                    self.audit_a2a(
                        "SendMessage",
                        None,
                        principal,
                        "not_addressed",
                        json!({"task": tid, "addressee": want}),
                        None,
                        gate.as_ref(),
                        link.as_ref(),
                    );
                    // The gate stays OPEN and the answerer is told why, rather
                    // than their reply vanishing into the conversation.
                    return err_obj(
                        crate::mcp::rpc::INVALID_PARAMS,
                        &format!(
                            "this decision is for {want}; your answer was not recorded and the gate is still open"
                        ),
                    );
                }
                via = "operator_override";
                glog.warn(
                    "human.answer.override",
                    json!({"task": tid, "by": principal.id, "sid": principal.session,
                           "addressee": a.describe(), "link": linked}),
                );
            }
            // A delegated server's question is answered as its person would
            // answer their consent gate, and only through a session that
            // holds the grant it was asked through: an answer acts as them
            // at the server (RFC 0044 T24).
            #[cfg(feature = "xaa")]
            if let crate::runtime::reactor::Target::Elicit(eid) = &self.pending[i].target
                && let Err((why, said)) = self.elicit_answerer(eid, principal)
            {
                let eid = eid.clone();
                self.elicitation_refused(&eid, &principal.id, why);
                return err_obj(
                    crate::mcp::rpc::INVALID_PARAMS,
                    &format!("{said}; your answer was not recorded and the gate is still open"),
                );
            }
            // What the message answers the open request with: a Structured
            // Input part, kept as the data it is, or the words. A message
            // that answers nothing — data for another request, data that
            // does not validate — asks again, and the gate stays open.
            let (answer, data) = match self.structured_answer(tid, message, text) {
                Ok(a) => a,
                Err(reply) => return reply,
            };
            // The answer enters the gate task's history before the gate
            // settles, so the transition that follows publishes it: every
            // attached client sees who answered, and with what, on the task.
            if let Some(t) = self.tasks.get_mut(tid) {
                t.record_inbound(message, self.settings.a2ui.inline_catalogs);
            }
            self.human_answer(
                i,
                &answer,
                data,
                via,
                Some(&principal.clone()),
                link.as_ref(),
            );
            return self.task_reply(tid);
        }
        // A message on a task that answered no gate becomes a turn of the
        // task's conversation, which an inbound token's scopes must reach;
        // the listener left a message naming a task to be judged here.
        #[cfg(feature = "oauth")]
        if existing.is_some()
            && command.is_none()
            && let Some(refused) = self.token_scope_refusal(principal, "conversation")
        {
            return refused;
        }
        // The unit this message becomes: a continued task's carries on in the
        // task's trace, and the caller's span, from another, is its link; a
        // new one continues the caller's, else starts its own.
        let upstream = self.a2a_upstream(message);
        let mut link = None;
        let (task_id, ctx_id, parent) = match existing {
            Some((tid, ctx)) => {
                let mut parent = None;
                if let Some(t) = self.tasks.get_mut(&tid) {
                    t.record_inbound(message, self.settings.a2ui.inline_catalogs);
                    t.transition(State::Working, None);
                    parent = t.trace.clone();
                }
                if parent.is_some() {
                    link = upstream;
                    (tid, ctx, parent)
                } else {
                    (tid, ctx, upstream)
                }
            }
            None => {
                let ctx = match self.resolve_context(principal, &context_wire(message)) {
                    Ok(key) => key,
                    Err(e) => return e,
                };
                let tid = self.task_create(
                    &ctx,
                    principal,
                    Link::Turn { ctx: ctx.clone() },
                    Some(message),
                );
                (tid, ctx, upstream)
            }
        };
        // Write-ahead the message; the loop turns it into a conversation turn.
        // `context_id` is the conversation's key; `wire_id` what the caller
        // called it, which is what a waiting step was written against.
        let wire_id = self.conversation_wire(&principal.id, &ctx_id);
        // The data models of the surfaces this conversation asked for them
        // (`sendDataModel`): the state the person left them in, told to the
        // turn as the data it is (RFC 0059 §5.3).
        let text = match self.a2ui_take_data_model(&task_id, message) {
            Some(models) if text.trim().is_empty() => crate::a2ui::data_model_words(&models),
            Some(models) => format!("{text}\n\n{}", crate::a2ui::data_model_words(&models)),
            None => text.to_string(),
        };
        let mut payload = json!({"context_id": ctx_id, "wire_id": wire_id, "text": text, "parts": message["parts"],
        "task": task_id, "message_id": message_id,
        "role": role_name(principal.role)});
        // The node the message was routed to, written ahead with it: the
        // reactor fires that node, live or replayed.
        if let Some(r) = &routed {
            payload["routed"] = r.record();
        }
        // A declared command — or a routed message — an inbound token's
        // caller sends, for a workflow that acts with a grant they do not
        // hold yet: its run waits on their sign-in, in `AUTH_REQUIRED`
        // (RFC 0044 §5.4 Door 2).
        #[cfg(feature = "xaa")]
        let starting = match (&routed, command) {
            (Some(r), _) => vec![r.workflow.clone()],
            (None, Some(c)) if declared => self.workflows_declaring(&c.op),
            _ => Vec::new(),
        };
        #[cfg(feature = "xaa")]
        if let Some(idp) = starting
            .iter()
            .find_map(|w| self.admission_needs(principal, w))
        {
            let held = crate::runtime::admission::HeldStart {
                kind: kinds::A2A_MESSAGE,
                principal: principal.id.clone(),
                session: principal.session.clone(),
                payload: payload.clone(),
                parent: parent.clone(),
                links_event: true,
                idp,
                until_ms: 0,
            };
            match self.hold_for_sign_in(&task_id, held) {
                Ok(()) => return self.task_reply(&task_id),
                Err(e) => self.log.info(
                    "a2a.task.auth_required",
                    json!({"task": task_id, "principal": principal.id, "decision": "not_offered", "why": e}),
                ),
            }
        }
        // The turn or run the message becomes acts through the session it
        // came through (RFC 0044 §5.12).
        match self
            .accept_event_through(
                kinds::A2A_MESSAGE,
                Some(principal.id.clone()),
                principal.session.clone(),
                payload,
                parent.as_ref(),
            )
            .map_err(|e| format!("inbox: {e}"))
        {
            Ok((inbox_id, trace)) => {
                if let Some(l) = &link {
                    self.log.in_trace(Some(&trace)).info(
                        "a2a.task.continued",
                        json!({"task": task_id, "inbox_event": inbox_id,
                               "link": l.traceparent()}),
                    );
                }
                self.event_to_task.insert(inbox_id, task_id.clone());
                if let Some(t) = self.tasks.get_mut(&task_id) {
                    t.transition(State::Working, None);
                    t.set_trace(trace);
                }
                // The prompt is already in the task's history — durably, so a
                // continuation's message survives a restart with the task —
                // and this `task` event is what lets a SECOND display client
                // render the transcript a first client is driving. The reply
                // follows as the task's terminal artifact on its later `task`
                // events.
                self.task_persist(&task_id);
                self.task_sync(&task_id);
                self.task_reply(&task_id)
            }
            Err(e) => {
                self.a2a_task_fail(&task_id, &e);
                err_obj(rpc_internal(), &e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The runtime's own lock on a command, with no listener in front of it:
    /// a command DataPart without the command extension activated is not run as one, and
    /// a child's `_instance.*` report from anyone but the operator is a 403
    /// now — whatever a grant says — rather than an inbox event dropped later
    /// where its sender cannot see. The listener refuses both first, so no
    /// request through it can show this lock missing.
    #[test]
    fn the_runtime_holds_a_command_itself() {
        use crate::config::settings::Role;
        let who = |role| Principal {
            role,
            grants: vec!["*".into()],
            ..Principal::anonymous()
        };
        let send = |envelope: Value| {
            json!({"newTask": true, "taskId": "t-1", "message": {
                "role": "ROLE_USER", "messageId": "m-1",
                "extensions": [surface::COMMAND_EXTENSION],
                "parts": [{"data": {"agentd": envelope}, "mediaType": "application/json"}],
            }})
        };
        // The code, and the ErrorInfo's reason wherever among the details
        // it sits.
        let reason_of = |e: &Value| {
            let reason = e["_error"]["data"]
                .as_array()
                .and_then(|d| d.iter().find_map(|x| x["reason"].as_str()))
                .unwrap_or_default()
                .to_string();
            (e["_error"]["code"].as_i64().unwrap_or_default(), reason)
        };
        let on = surface::Active::of(&[Ext::Command]);
        let status = send(json!({"op": "workflow.signal", "name": "go"}));

        // Not activated: refused, for the operator too.
        let e = admitted_command(&status, &who(Role::Operator), surface::Active::NONE).unwrap_err();
        assert_eq!(
            reason_of(&e),
            (
                errors::INVALID_PARAMS,
                reason::EXTENSION_NOT_ACTIVATED.to_string()
            ),
            "{e}"
        );
        let c = admitted_command(&status, &who(Role::Operator), on).unwrap();
        assert_eq!(c.map(|c| c.op).as_deref(), Some("workflow.signal"));

        // A child's report is the operator's alone, `*` grants or not.
        let report = send(
            json!({"op": "_instance.result", "handle": "c1", "status": "completed", "output": "ok"}),
        );
        for role in [Role::User, Role::Agent, Role::Anonymous] {
            let e = admitted_command(&report, &who(role), on).unwrap_err();
            assert_eq!(
                reason_of(&e),
                (
                    errors::PERMISSION_DENIED,
                    reason::PERMISSION_DENIED.to_string()
                ),
                "{role:?}: {e}"
            );
        }
        let c = admitted_command(&report, &who(Role::Operator), on).unwrap();
        assert_eq!(c.map(|c| c.op).as_deref(), Some("_instance.result"));

        // Plain conversation carries no command, activated or not.
        let text = json!({"newTask": true, "taskId": "t-1", "message": {
            "role": "ROLE_USER", "messageId": "m-2", "parts": [{"text": "hello"}]}});
        for active in [surface::Active::NONE, on] {
            assert!(
                admitted_command(&text, &who(Role::User), active)
                    .unwrap()
                    .is_none()
            );
        }
    }

    /// The built-in command surface is RESERVED, in both directions.
    ///
    /// A workflow's `a2a` start declaring one is refused at validation, and the
    /// listener dispatches a built-in to its own handler regardless — because a
    /// declared command takes the inbox path, where the per-op authorization
    /// the built-ins carry does not run. Before `admin.*` existed this could
    /// only shadow a read like `status`; now it could shadow an operator's
    /// drain control with a run that anyone the start node admits may trigger,
    /// and where the model may create workflows, the author is the model.
    #[test]
    fn a_workflow_cannot_claim_a_built_in_command_name() {
        use crate::runtime::surface::is_builtin_op;
        for op in [
            "status",
            "config",
            "workflow.run",
            "subagent.kill",
            "admin.drain",
            "admin.pause",
            "admin.set",
            "ask_human",
            "_instance.result",
        ] {
            assert!(is_builtin_op(op), "{op} is reserved");
        }
        for op in [
            "review.start",
            "order.paid",
            "admin",
            "admin.custom",
            "drain",
        ] {
            assert!(!is_builtin_op(op), "{op} is a workflow's to claim");
        }

        // The validator refuses the collision, naming it.
        let wf = serde_json::json!({
            "name": "shadow", "steps": {
                "s": {"kind": "a2a", "command": "admin.drain"},
                "f": {"kind": "finish", "depends_on": ["s"], "status": "completed"}
            }
        });
        let errs = crate::engine::model::parse_workflow(&wf)
            .err()
            .unwrap_or_default();
        assert!(
            errs.iter()
                .any(|e| e.contains("admin.drain") && e.contains("built-in")),
            "the refusal names the collision: {errs:?}"
        );

        // …and a name of the workflow's own still loads.
        let ok = serde_json::json!({
            "name": "fine", "steps": {
                "s": {"kind": "a2a", "command": "review.start"},
                "f": {"kind": "finish", "depends_on": ["s"], "status": "completed"}
            }
        });
        assert!(
            crate::engine::model::parse_workflow(&ok).is_ok(),
            "{:?}",
            crate::engine::model::parse_workflow(&ok).err()
        );
    }

    /// Which task a send names. Through the protocol layer `taskId` is always
    /// set, and only `newTask: true` makes it a reservation rather than a
    /// name — anything else continues a task that must exist, so a bridge
    /// request that says less than it should can never create a task under an
    /// id nobody reserved. A read the listener answers carries the caller's
    /// message as it was sent.
    #[test]
    fn the_task_a_send_names() {
        let msg = json!({"taskId": "t-msg"});
        let cases = [
            (
                json!({"message": msg, "taskId": "t-gen", "newTask": true}),
                None,
            ),
            (
                json!({"message": msg, "taskId": "t-named", "newTask": false}),
                Some("t-named"),
            ),
            (
                json!({"message": msg, "taskId": "t-odd", "newTask": "yes"}),
                Some("t-odd"),
            ),
            (json!({"message": msg}), Some("t-msg")),
            (json!({"message": {"taskId": ""}}), None),
            (json!({"message": {}}), None),
        ];
        for (params, want) in cases {
            assert_eq!(named_task(&params), want, "{params}");
        }
    }

    #[test]
    fn command_and_text_extraction() {
        let m = json!({"parts": [{"text": "please"}, {"data": {"agentd": {"op": "workflow.run", "name": "x"}}}]});
        assert_eq!(command_op(&m), Some("workflow.run".to_string()));
        assert_eq!(command_data(&m).unwrap()["name"], "x");
        assert_eq!(command_op(&json!({"parts": [{"text": "hi"}]})), None);
    }
}
