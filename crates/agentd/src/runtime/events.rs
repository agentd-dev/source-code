// SPDX-License-Identifier: AGPL-3.0-only
//! The runtime's **event vocabulary**: everything the loop reacts to arrives
//! here — child frames, reaped children, executor results, timers, signals,
//! and the durable inbox events (A2A messages, start-node firings, signals).
//!
//! Inbox events are written to the store *before* they are handed to the loop,
//! so an event that has been accepted from the outside world survives a crash
//! and is replayed on restart rather than being lost between accept and act.

use crate::state::InboxEvent;
use crate::subagent::protocol::AgentMsg;
use crate::supervisor::reap::Reaped;
use crate::supervisor::tree::NodeId;
use serde_json::Value;

/// One loop event.
#[derive(Debug)]
pub enum Event {
    /// A frame from a child (turn worker / subagent).
    Child(NodeId, AgentMsg),
    /// A child exited (from the reaper).
    Reaped(Reaped),
    /// An executor thread finished a workflow step (`mcp.tool`, mapped tools…).
    StepDone {
        run: String,
        step: String,
        output: Value,
        is_error: bool,
        error: Option<String>,
        tokens: u64,
    },
    /// An executor thread finished a mapped/MCP call made on behalf of a child's
    /// tool request.
    ToolDone {
        node: NodeId,
        req: u64,
        result: Value,
        is_error: bool,
    },
    /// Knowledge auto-context retrieval finished for a staged turn.
    KnowledgeDone { job: u64, block: Option<String> },
    /// A background intelligence call finished. `id` names the caller
    /// (`goal.judge`, `human.judge:<gate>`) so the loop can route the result
    /// back to whoever asked without blocking on the call itself.
    Background { id: String, result: Value },
    /// A durable timer fired.
    TimerFired {
        id: String,
        owner: Value,
        payload: Value,
    },
    /// A durable event was accepted (already in the inbox).
    Inbox(InboxEvent),
    /// An A2A transport request awaiting a loop-computed reply. The transport
    /// thread parks on a channel until the loop answers, so every reply is
    /// computed against a single consistent view of runtime state.
    #[cfg(feature = "a2a")]
    A2a(Box<super::a2a_server::A2aRequest>),
    /// A read the AG-UI door asks while it tells a run (RFC 0059 §4).
    #[cfg(feature = "a2a")]
    Agui(Box<super::a2a_server::AguiRequest>),
    /// An inbound webhook awaiting a loop-computed reply.
    #[cfg(feature = "a2a")]
    Webhook(Box<super::webhooks::WebhookRequest>),
    /// A `subscribe` start node's notify-then-read finished off-loop.
    SubscribeRead {
        server: String,
        uri: String,
        content: Option<Value>,
    },
    /// An MCP Events request finished on the events worker pool.
    #[cfg(feature = "mcp-events")]
    McpEvents(Box<super::mcp_events::pool::Done>),
    /// A verified MCP Events webhook delivery, for the loop to keep.
    #[cfg(feature = "mcp-events")]
    McpEventHook(Box<super::mcp_events::hook::Arrival>),
    /// A probe of a server down since boot answered (`runtime::join`).
    McpReachable(Box<super::join::Reachable>),
    /// A sign-in to an MCP server dialed on use moved on (RFC 0055 §4.3):
    /// where its person signs in, or how it ended. Sent by the sign-in's own
    /// thread.
    McpSignIn {
        server: String,
        step: super::mcp_sign_in::Step,
    },
    /// An MCP task moved on: a step's call became one, a poll answered, a
    /// listen took its ids (`runtime::mcp_tasks`).
    McpTask(Box<super::mcp_tasks::Note>),
    /// A result is about to reach the context `into`, and its record gains
    /// what the result `carries`: a Company's origin, `company:<issuer>`
    /// (RFC 0047 §6.2), or a delegated server's, `delegated:<server>`, and
    /// its taint (RFC 0044 §5.13). Sent by the call's executor thread just
    /// before the result itself, so the record is written before the
    /// result is read.
    Read {
        into: super::companies::Reads,
        carries: crate::engine::run::Carries,
    },
    /// What the delegation supervisor tells the loop (RFC 0044): an audit
    /// record, a delegated server's tool catalogue.
    #[cfg(feature = "xaa")]
    Delegation(Box<crate::delegation::Note>),
    /// A step-up sign-in a consent gate asked for came back from the IdP:
    /// the gate's call is made again, or why it is not.
    #[cfg(all(feature = "xaa", feature = "a2a"))]
    ConsentSignedIn {
        gate: String,
        result: Result<(), String>,
    },
    /// A delegated call's IdP asked its person to sign in again: the loop
    /// opens a step-up gate for it.
    #[cfg(all(feature = "xaa", feature = "a2a"))]
    StepUpAsked(Box<super::stepup::StepUpAsk>),
    /// A step-up gate's device grant, as the IdP answered it or a restart
    /// unsealed it.
    #[cfg(all(feature = "xaa", feature = "a2a"))]
    StepUpDevice {
        gate: String,
        device: Box<super::stepup::DeviceWait>,
    },
    /// A poll of a step-up gate's device grant found nothing yet.
    #[cfg(all(feature = "xaa", feature = "a2a"))]
    StepUpPolled {
        gate: String,
        polled: super::stepup::Polled,
    },
    /// A `via: ciba` firing's call needs its person's approval: the loop
    /// opens a `ciba` gate for it (RFC 0044 §5.12 E).
    #[cfg(all(feature = "xaa", feature = "a2a"))]
    CibaAsked(Box<super::stepup::StepUpAsk>),
    /// A firing's CIBA request moved on.
    #[cfg(all(feature = "xaa", feature = "a2a"))]
    Ciba {
        gate: String,
        progress: super::firings::CibaProgress,
    },
    /// A workflow step's delegated call found its grant gone at a server
    /// whose `on_revoked` is `ask`: the loop decides whether it waits for
    /// the person (RFC 0044 §5.12 C).
    #[cfg(all(feature = "xaa", feature = "a2a"))]
    Reenrol(Box<super::stepup::StepUpAsk>),
    /// An `a2a.delegate` step's peer task entered or left
    /// `TASK_STATE_AUTH_REQUIRED` (A2A §7.6): it waits on a person.
    #[cfg(feature = "a2a")]
    PeerAuth {
        run: String,
        step: String,
        peer: String,
        wait: crate::mcp::a2a_client::PeerWait,
    },
    /// A delegation op's task moved on: an enrolment said where to sign in,
    /// or an op ended.
    #[cfg(all(feature = "xaa", feature = "a2a"))]
    DelegationSaid {
        task: String,
        said: crate::delegation::enrol::Said,
    },
    /// The sign-in a task's admission waited on came back (RFC 0044 §5.4
    /// Door 2): its enrolment kept, or why not.
    #[cfg(all(feature = "xaa", feature = "a2a"))]
    AdmissionSignedIn {
        task: String,
        result: Result<String, String>,
    },
    /// A Company sign-in moved on (RFC 0047 §5.7): its gate is ready to open,
    /// or it ended. Sent by the sign-in's own thread.
    #[cfg(feature = "companies")]
    CompanySignIn {
        id: String,
        step: crate::companies::signin::Step,
    },
    /// A Direct Sign-In callback reached the A2A listener: its query, for
    /// the supervisor to check.
    #[cfg(feature = "companies")]
    CompanyCallback { query: String },
    /// A Company conversation's reader has events for the stream
    /// `company.<name>` (RFC 0047 §5.5.7), and waits to be told they are
    /// appended.
    #[cfg(feature = "companies")]
    CompanyDelivery(Box<crate::companies::conversation::Delivery>),
    /// A Company sign-out finished: who is owed its outcome, and the
    /// outcome.
    #[cfg(feature = "companies")]
    CompanySignedOut {
        owed: super::company_sign_in::Owed,
        company: String,
        by: Option<String>,
        outcome: Result<Value, crate::companies::signin::SignOutError>,
    },
    /// A confirm of a Company's operation moved on (RFC 0047 §5.8.1): the
    /// User is to be asked, a standing permission approved it, the confirm
    /// was answered, or it ended. Sent by the confirm's own thread.
    #[cfg(feature = "companies")]
    CompanyOperation {
        id: String,
        step: crate::companies::operations::Step,
    },
    /// What the supervisor tells the runtime: an operation's final state, a
    /// Company's request to talk with the User.
    #[cfg(feature = "companies")]
    CompanyNotice(Box<crate::companies::Notice>),
    /// A Direct Conversation moved on (§5.8.2): the User's answer was acted
    /// on at the Company, or a relayed message failed.
    #[cfg(feature = "companies")]
    CompanyDirect {
        id: String,
        step: super::company_direct::DirectStep,
    },
    /// A step that may pay was answered with a payment request (RFC 0049):
    /// an `http` step's 402, an `mcp.tool` step's tool result, an A2A
    /// step's peer task. The loop decides whether, and from what, it pays.
    #[cfg(feature = "x402")]
    PaymentRequired(Box<super::payments::Asked>),
    /// A paid request was sent, or could not be: its outcome, for the
    /// ledger, the audit chain and the step.
    #[cfg(feature = "x402")]
    PaymentDone(Box<super::payments::Paid>),
    /// The 200 ms tick.
    Tick,
}

/// The inbox event kinds the runtime understands.
pub mod kinds {
    /// A start node fired: `{workflow, node, payload, inputs}`.
    pub const START_FIRED: &str = "start_fired";
    /// An A2A message: `{context_id, task_id?, principal, role, parts, message_id}`.
    pub const A2A_MESSAGE: &str = "a2a_message";
    /// A named signal: `{name, payload, from}`.
    pub const SIGNAL: &str = "signal";
    /// A tool-driven request to run a workflow (`workflow.run`): `{workflow, inputs, start, requested_by}`.
    pub const WORKFLOW_RUN: &str = "workflow_run";
}
