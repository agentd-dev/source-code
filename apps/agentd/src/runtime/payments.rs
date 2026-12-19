// SPDX-License-Identifier: AGPL-3.0-only
//! A paying step's x402 payment, as the runtime makes it (RFC 0049 §3): the
//! payment request read, the spend policy asked, the approver's gate, the
//! ledger record and the audit chain written before the paid call leaves,
//! and the outcome handed to the step. What is signed and how is
//! `crate::payments`'; this module decides when, on the loop.
//!
//! **Transports.** A step's call goes out as it is; when it is answered
//! with a payment request, its transport hands the loop the
//! `PaymentRequired` and the call itself, as a [`PaidCall`], in an
//! [`Asked`], through [`Runtime::pay_for`] — the one entry point: an `http`
//! step's 402 (`http_node::Request`), an `mcp.tool` step's tool result
//! ([`mcp::ToolCall`]), an `a2a.send` or `a2a.delegate` step's peer task
//! (`a2a::PeerTask`). Nothing below asks which transport it pays on.
//!
//! **The exchange.** The loop holds the request to the step and the policy
//! — the resource it names must be the call's, the definition the
//! operator's own, the request not paid already, an entry allowed — and
//! either refuses unsent, asks the approver, or pays: the ledger record
//! (`sending`) and the audit record (`authorized`) are on the disk before a
//! thread of its own signs and makes the call once more with the payment.
//! Its outcome ([`Paid`]) is recorded whatever became of the run, then
//! finishes the step if it still waits.
//!
//! **Never twice.** A step whose request has a `settled` or `unknown`
//! record is never paid again: [`Runtime::payment_precheck`] fails a
//! re-execution — a `retry:`, a replay after a crash — before anything is
//! sent. A restart reads a record still `sending` as `unknown`.
//!
//! **The approver's gate** is an A2A task of its own, owned by the approver
//! (`security.payments.approver`: `operator`, or one principal id), its text
//! agentd's, the server's words in it quoted and escaped. Only the approver
//! answers — an operator who is not the approver is refused, with no
//! override — no judge ever does, and unanswered it declines. The approval
//! covers the entry it showed, once: the policy is asked again when it
//! lands. A gate a previous life left open ends its step at the next start,
//! nothing paid.
//!
//! **Rejected.** A payment request agentd refuses, or whose approval is
//! declined or times out, is answered `payment-rejected` where the
//! transport has that word — an A2A peer's task (a2a-x402) — so the peer
//! ends the task ([`PaidCall::reject`]). Never while a payment of the
//! step's request is out, settled or of unknown outcome.

#[cfg(feature = "a2a")]
pub(crate) mod a2a;
pub(crate) mod mcp;

use serde_json::{Value, json};

use super::reactor::Runtime;
use super::tools::ToolCaller;
use crate::engine::run::StepStatus;
use crate::payments::ledger::{Record, State};
use crate::payments::policy::{Choice, StepPayment};
use crate::payments::scheme;
use crate::payments::x402::{self, Required, Settlement};
use crate::state::now_ms;

/// The wait kind of a step whose payment waits for the approver.
pub(crate) const WAIT: &str = "payment_approval";
/// How often the ledger forgets what no cap looks back at.
const SWEEP_EVERY_MS: u64 = 3600 * 1000;
/// How many closed gates' tasks are remembered, to refuse a late answer.
const CLOSED_KEPT: usize = 256;
/// The longest stretch of a server's words, or of a value a step chose, a
/// gate shows.
pub(super) const SAID_SHOWN: usize = 300;

/// A paying step's call, as its transport made it: what a payment for it is
/// held to, and how it is made once more carrying the payment. The `http`
/// step's request is one, the `mcp.tool` step's tool call and the A2A
/// steps' peer task the others.
pub(crate) trait PaidCall: Send {
    /// Whether `url`, a `PaymentRequired`'s `resource.url`, names this
    /// call's resource: a payment for another resource is never made.
    fn is_resource(&self, url: &str) -> bool;
    /// The resource as a record, a log line and the approver's gate name
    /// it: nothing the step's author would not log (an HTTP query is left
    /// out).
    fn shown(&self) -> String;
    /// How the approver reads the call — `"GET https://…"` — every value in
    /// it that the step or the server chose quoted and escaped
    /// (`sec::render::quoted`): a URL a run templated, a tool's name, a
    /// peer's task id. None of it reads as agentd's own words.
    fn describe(&self) -> String;
    /// Make the call once more, carrying `payload` — the `PaymentPayload`,
    /// which the transport puts where it carries one — and read what came
    /// back. On a thread of its own: it may take the call's timeout.
    fn send_paid(&mut self, payload: &Value, run: &str, step: &str) -> Answer;
    /// The origin host of the resource paid for, when agentd requested it
    /// itself and the payment request was held to it ([`PaidCall::is_resource`]):
    /// an `http` step's URL. `None` where the resource is the server's to
    /// name — an MCP tool, an A2A peer's task — so a document allowance's
    /// `payees` cannot be held there (`rail-cannot-enforce: payees`).
    fn resource_host(&self) -> Option<String> {
        None
    }
    /// Whether the server that asked is told that agentd will not pay: an
    /// A2A peer is, with a2a-x402's `payment-rejected`, so it ends the task
    /// that waits for the payment. HTTP and MCP have no such message: the
    /// call ends with its answer.
    fn rejects(&self) -> bool {
        false
    }
    /// Tell it, on a thread of its own; `Err` says why it was not told.
    fn reject(&mut self) -> Result<(), String> {
        Ok(())
    }
}

/// What came back from a paid call.
pub(crate) enum Answer {
    /// The server answered.
    Answered {
        /// The answer, as the step's output.
        output: Value,
        /// The settlement it carried, read; `Err` when what it carried is
        /// none.
        settlement: Option<Result<Settlement, String>>,
        /// It said, with no settlement, that it took no payment — on HTTP a
        /// 400 or a 402, over MCP its payment request again, from an A2A
        /// peer `payment-failed` or a request to be paid again — and why,
        /// in agentd's words.
        declined: Option<String>,
        /// What the step makes of the answer when it is not one it expects.
        error: Option<String>,
    },
    /// No answer, and whether the payment may have reached the server.
    Unanswered { why: String, may_have_sent: bool },
}

/// A payment request a step that may pay was answered with, for the loop.
pub struct Asked {
    pub(crate) run: String,
    pub(crate) step: String,
    /// The `PaymentRequired`, read from where its transport carries it — or
    /// why what it carries is none.
    pub(crate) required: Result<Value, String>,
    /// The answer that asked, as a step's output.
    pub(crate) first: Value,
    /// The call it answered.
    pub(crate) call: Box<dyn PaidCall>,
}

/// Named by its step alone: a call carries its credentials.
impl std::fmt::Debug for Asked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Asked({}/{})", self.run, self.step)
    }
}

/// A paid call's outcome.
pub struct Paid {
    pub(crate) run: String,
    pub(crate) step: String,
    /// The paid request: the step's idempotency key, and which payment of
    /// it this was.
    pub(crate) key: String,
    pub(crate) attempt: u32,
    pub(crate) sent: Sent,
    /// The answer to the paid call, as a step's output.
    pub(crate) response: Option<Value>,
    /// What the step makes of that answer, when it is not one it expects.
    pub(crate) judged: Option<String>,
}

impl std::fmt::Debug for Paid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Paid({}/{})", self.run, self.step)
    }
}

/// What became of a paid call.
pub(crate) enum Sent {
    Settled(Settlement),
    /// The server said it did not settle.
    Refused(Option<Settlement>, String),
    /// What landed is not known.
    Unknown(Option<Settlement>, String),
    /// Nothing left agentd.
    Unsent(String),
}

/// A payment chosen and on its way: what the approver is asked about, and
/// what is paid.
pub(crate) struct Pending {
    pub run: String,
    pub step: String,
    /// The paid request: the step's idempotency key.
    pub key: String,
    pub choice: Choice,
    pub required: Required,
    pub call: Box<dyn PaidCall>,
    pub step_payment: StepPayment,
    /// The approvals still to be asked, in order; the first is the open
    /// gate's. Every approver whose rule asks must say yes.
    pub approvals: Vec<Approval>,
    /// The approvals given, each with who gave it.
    pub approved: Vec<Approval>,
}

/// The rule that asks an approver about a payment (RFC 0057 §8): a
/// document allowance's own `approve-above` is the document's approver's;
/// the document ceiling's `approve_above` is the ceiling's; every other
/// trigger — an asset's `approve_above`, `approve: true`, outside text, a
/// model's request, and an operator allowance's own tier — is the
/// operator's (an operator allowance's approver, else
/// `security.payments.approver`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tier {
    Document,
    Ceiling,
    Operator,
}

impl Tier {
    #[cfg_attr(not(feature = "a2a"), allow(dead_code))]
    fn as_str(self) -> &'static str {
        match self {
            Tier::Document => "document",
            Tier::Ceiling => "ceiling",
            Tier::Operator => "operator",
        }
    }
}

/// One approver's approval: the tiers it answers for and why they ask;
/// once given, who gave it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Approval {
    pub approver: String,
    pub tiers: Vec<Tier>,
    pub why: Vec<(Tier, String)>,
    pub by: Option<String>,
}

/// The approvals `asks` (each tier with why it asks) need, `approver_of` the
/// approver each tier names: one per approver, in the order document,
/// ceiling, operator.
fn group_approvals(asks: &[(Tier, String)], approver_of: &dyn Fn(Tier) -> String) -> Vec<Approval> {
    let mut out: Vec<Approval> = Vec::new();
    for tier in [Tier::Document, Tier::Ceiling, Tier::Operator] {
        let why: Vec<(Tier, String)> = asks.iter().filter(|(t, _)| *t == tier).cloned().collect();
        if why.is_empty() {
            continue;
        }
        let approver = approver_of(tier);
        match out.iter_mut().find(|a| a.approver == approver) {
            Some(a) => {
                a.tiers.push(tier);
                a.why.extend(why);
            }
            None => out.push(Approval {
                approver,
                tiers: vec![tier],
                why,
                by: None,
            }),
        }
    }
    out
}

/// What of `needed` the approvals `given` do not cover: each tier needs a
/// yes from the approver it names now.
fn not_covered(needed: Vec<Approval>, given: &[Approval]) -> Vec<Approval> {
    needed
        .into_iter()
        .filter_map(|mut a| {
            let tiers: Vec<Tier> = a
                .tiers
                .iter()
                .copied()
                .filter(|t| {
                    !given
                        .iter()
                        .any(|g| g.approver == a.approver && g.tiers.contains(t))
                })
                .collect();
            if tiers.is_empty() {
                return None;
            }
            a.why.retain(|(t, _)| tiers.contains(t));
            a.tiers = tiers;
            Some(a)
        })
        .collect()
}

/// A payment waiting for the approver.
pub(crate) struct Gate {
    pub pending: Pending,
    /// The gate's task.
    pub task: String,
    pub until_ms: u64,
    pub trace: Option<crate::obs::trace::TraceContext>,
}

/// The shape the approver's answer takes.
#[cfg(feature = "a2a")]
fn answer_schema() -> Value {
    json!({
        "type": "object",
        "properties": {"decision": {"type": "string", "enum": ["approve", "decline"]}},
        "required": ["decision"],
    })
}

/// What becomes of a paid call, from what came back: settled, refused,
/// unknown or unsent (RFC 0049 D4) — the answer, and what the step makes of
/// it.
fn outcome(answer: Answer) -> (Sent, Option<Value>, Option<String>) {
    match answer {
        Answer::Unanswered {
            why,
            may_have_sent: false,
        } => (Sent::Unsent(why), None, None),
        Answer::Unanswered { why, .. } => {
            (Sent::Unknown(None, format!("no answer: {why}")), None, None)
        }
        Answer::Answered {
            output,
            settlement,
            declined,
            error,
        } => {
            let sent = match settlement {
                Some(Ok(s)) if s.pending() => {
                    let why = format!(
                        "the server says settlement is {} (transaction {})",
                        s.error_reason.as_deref().unwrap_or("not confirmed"),
                        if s.transaction.is_empty() {
                            "none"
                        } else {
                            &s.transaction
                        }
                    );
                    Sent::Unknown(Some(s), why)
                }
                Some(Ok(s)) if s.success => Sent::Settled(s),
                Some(Ok(s)) => {
                    let why = format!(
                        "the server did not settle it ({})",
                        s.error_reason.as_deref().unwrap_or("no reason given")
                    );
                    Sent::Refused(Some(s), why)
                }
                Some(Err(e)) => Sent::Unknown(None, format!("a settlement that is not one ({e})")),
                None => match declined {
                    Some(why) => Sent::Refused(None, why),
                    None => Sent::Unknown(
                        None,
                        "the server answered with no settlement, so whether it settled is not known"
                            .into(),
                    ),
                },
            };
            (sent, Some(output), error)
        }
    }
}

impl Runtime {
    /// Before a paying step sends anything: the definition is the
    /// operator's own, the policy is there, and its request was not paid
    /// already — or may have been.
    pub(crate) fn payment_precheck(&self, run_id: &str, step_id: &str) -> Result<(), String> {
        let Some(p) = &self.payments else {
            return Err("payment needs security.payments, the spend policy it pays within".into());
        };
        let wf = self
            .definition_for_run(run_id)
            .ok_or("payment: the run's definition is gone")?;
        if !wf.configured {
            return Err(crate::config::settings::payments::not_configured(
                &wf.name, step_id,
            ));
        }
        // A document's workflow pays only under one of the document's own
        // allowances, which the `spending` grant alone gives it (RFC 0057
        // §8); which one its step names is held to that when it is paid.
        if wf.document
            && !crate::config::settings::payments::document_may_pay(
                &self.settings.security.payments,
            )
        {
            return Err(crate::config::settings::payments::document_pays(&wf.name));
        }
        let key = crate::engine::run::idempotency_key(run_id, step_id);
        if let Some(r) = p.ledger().blocking(&key) {
            return Err(never_twice(r));
        }
        Ok(())
    }

    /// The caller a step of `run_id` acts as.
    fn step_caller(&self, run_id: &str, step_id: &str) -> ToolCaller {
        let r = self.runs.get(run_id);
        ToolCaller {
            run: Some(run_id.to_string()),
            step: Some(step_id.to_string()),
            req: r
                .and_then(|r| r.steps.get(step_id))
                .map_or(0, |s| u64::from(s.attempt)),
            principal: r.and_then(|r| r.principal.clone()),
            ctx: r.and_then(|r| r.conversation.clone()),
            msg_depth: r.map_or(0, |r| r.msg_depth),
            session: r.and_then(|r| r.session.clone()),
            ..Default::default()
        }
    }

    /// Whether the step still waits on what this module does for it.
    fn step_waiting(&self, run_id: &str, step_id: &str) -> bool {
        self.runs.get(run_id).is_some_and(|r| {
            !r.status.is_terminal()
                && r.steps.get(step_id).is_some_and(|s| {
                    matches!(s.status, StepStatus::Running | StepStatus::Suspended)
                })
        })
    }

    /// What every record of a payment for `call` names before it is made.
    fn payment_target(&self, run: &str, step: &str, call: &dyn PaidCall) -> Value {
        let wf = self
            .runs
            .get(run)
            .map(|r| r.workflow.clone())
            .unwrap_or_default();
        json!({"run": run, "step": step, "workflow": wf, "url": call.shown()})
    }

    /// A payment refused unsent: the step fails saying why, the chain
    /// records it, and the server that asked for `call`'s payment, when it
    /// is passed, is told ([`Runtime::reject_payment`]). A refusal agentd
    /// decided passes it; a failure of agentd's own — no random source, a
    /// ledger or an audit chain that did not keep the record — decided
    /// nothing, and does not: the step's `retry:` may pay.
    fn payment_refused(
        &mut self,
        run_id: &str,
        step_id: &str,
        first: Option<Value>,
        why: String,
        target: Value,
        call: Option<Box<dyn PaidCall>>,
    ) {
        let trace = self.step_trace(run_id, step_id);
        self.step_log(run_id, step_id).warn(
            "payment.refused",
            json!({"run": run_id, "step": step_id, "why": why, "detail": target}),
        );
        self.payment_audit("refused", target, None, trace.as_ref());
        self.executing.remove(&format!("{run_id}/{step_id}"));
        self.finish_step_pub(run_id, step_id, StepStatus::Failed, first, Some(why), 0);
        if let Some(call) = call {
            self.reject_payment(run_id, step_id, call);
        }
    }

    /// Tell the server that asked for `call`'s payment that agentd will not
    /// pay it, where its transport has a word for that ([`PaidCall::reject`]),
    /// off the loop. Never while a payment of the step's request is out,
    /// settled or of unknown outcome: the server may hold a payment agentd
    /// made, and is told nothing that says otherwise.
    fn reject_payment(&self, run: &str, step: &str, mut call: Box<dyn PaidCall>) {
        use std::sync::atomic::Ordering;
        if !call.rejects() {
            return;
        }
        let key = crate::engine::run::idempotency_key(run, step);
        if self
            .payments
            .as_ref()
            .is_some_and(|p| p.ledger().blocking(&key).is_some())
        {
            return;
        }
        let line = self.step_log(run, step);
        let detail = json!({"run": run, "step": step, "call": call.describe()});
        let (count, wake) = (
            std::sync::Arc::clone(&self.payment_rejections),
            self.events_tx.clone(),
        );
        count.fetch_add(1, Ordering::SeqCst);
        let spawned = std::thread::Builder::new()
            .name("step:pay.reject".into())
            .spawn({
                let count = std::sync::Arc::clone(&count);
                move || {
                    match call.reject() {
                        Ok(()) => line.info("payment.rejected", detail),
                        Err(e) => {
                            let mut d = detail;
                            d["error"] = json!(e);
                            line.warn("payment.rejected", d);
                        }
                    }
                    count.fetch_sub(1, Ordering::SeqCst);
                    let _ = wake.send(super::events::Event::Tick);
                }
            });
        if spawned.is_err() {
            count.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// A paying step refused before its call is made — its definition is
    /// not the operator's own, or its request was paid already, or may have
    /// been ([`Runtime::payment_precheck`]): the step fails, and the chain
    /// records it.
    pub(crate) fn payment_refused_before(&mut self, run: &str, step: &str, why: String) {
        let wf = self
            .runs
            .get(run)
            .map(|r| r.workflow.clone())
            .unwrap_or_default();
        let target = json!({"run": run, "step": step, "workflow": wf});
        self.payment_refused(run, step, None, why, target, None);
    }

    /// A payment request a paying step's transport handed the loop:
    /// [`Runtime::pay_for`].
    pub(crate) fn on_payment_required(&mut self, a: Asked) {
        let Asked {
            run,
            step,
            required,
            first,
            call,
        } = a;
        self.pay_for(&run, &step, required, call, first);
    }

    /// Pay for `required` — the `PaymentRequired` a paying step's `call`
    /// was answered with, as its transport carried it, or why what it
    /// carried is none — or refuse to. The one entry point of every
    /// transport (RFC 0049 §3): `first` is the answer that asked, the
    /// step's output when nothing is paid.
    pub(crate) fn pay_for(
        &mut self,
        run: &str,
        step: &str,
        required: Result<Value, String>,
        call: Box<dyn PaidCall>,
        mut first: Value,
    ) {
        if !self.step_waiting(run, step) {
            self.executing.remove(&format!("{run}/{step}"));
            self.reject_payment(run, step, call);
            return;
        }
        let target = self.payment_target(run, step, &*call);
        let required = match required.and_then(Required::parse) {
            Ok(r) => r,
            Err(e) => {
                let why = format!(
                    "payment refused unsent: no x402 v2 payment request ({e}), and nothing was paid"
                );
                self.payment_refused(run, step, Some(first), why, target, Some(call));
                return;
            }
        };
        first["payment_required"] = required.raw.clone();
        self.step_log(run, step).info(
            "payment.required",
            json!({"run": run, "step": step, "call": call.describe(),
                   "resource": crate::config::settings::url_locator(&required.url),
                   "accepts": required.accepts}),
        );
        // A payment for this resource, never another's (RFC 0049 D3).
        if !call.is_resource(&required.url) {
            let why = format!(
                "payment refused unsent (resource_mismatch): the server asks to be paid for {}, not for what this step called",
                crate::config::settings::url_locator(&required.url)
            );
            let mut t = target;
            t["reasons"] = json!(["resource_mismatch"]);
            self.payment_refused(run, step, Some(first), why, t, Some(call));
            return;
        }
        if let Err(why) = self.payment_precheck(run, step) {
            self.payment_refused(run, step, Some(first), why, target, Some(call));
            return;
        }
        let Some(p) = self.payments.clone() else {
            return;
        };
        let wf = self.definition_for_run(run);
        let document = wf.as_ref().is_some_and(|w| w.document);
        let field = wf
            .and_then(|wf| {
                self.runs
                    .get(run)
                    .and_then(|r| self.resolve_step(&wf, r, step))
                    .and_then(|(st, _)| st.spec.get("payment").cloned())
            })
            .unwrap_or(Value::Null);
        let step_payment = match crate::config::settings::payments::step_payment(
            &self.settings.security.payments,
            &field,
            document,
        ) {
            Ok(s) => s,
            Err(e) => {
                self.payment_refused(run, step, Some(first), e, target, Some(call));
                return;
            }
        };
        let key = crate::engine::run::idempotency_key(run, step);
        // The allowance the step draws on, as the settings say now, and
        // what counts against it (RFC 0057 §5.1).
        let now = now_ms();
        let allowance = match step_payment
            .allowance
            .as_deref()
            .map(|id| self.allowance_now(id))
        {
            None => None,
            Some(Ok(a)) => Some(a),
            Some(Err(e)) => {
                self.payment_refused(run, step, Some(first), e, target, Some(call));
                return;
            }
        };
        // A document's allowance counts against the operator's ceiling too.
        let ceiling = match self.ceiling_for(allowance.as_ref()) {
            Ok(c) => c,
            Err(e) => {
                self.payment_refused(run, step, Some(first), e, target, Some(call));
                return;
            }
        };
        let host = call.resource_host();
        let chosen = {
            let held = self.spending.hold();
            let unders = unders(
                &self.spending,
                &held,
                allowance.as_ref(),
                ceiling.as_ref(),
                host.as_deref(),
                now,
            );
            drop(held);
            let ledger = p.ledger();
            crate::payments::policy::choose(
                &p.policy,
                &step_payment,
                &required.accepts,
                &|asset, payee| ledger.spent(asset, run, payee, now),
                &unders,
            )
        };
        let choice = match chosen {
            Ok(c) => c,
            Err(passed) => {
                let reasons: Vec<Value> = passed.iter().map(|x| x.to_json()).collect();
                let why = format!(
                    "payment refused unsent: no entry the server offers is one this step and security.payments allow — {}",
                    passed
                        .iter()
                        .map(|x| format!("entry {}: {}", x.index, x.reasons.join("; ")))
                        .collect::<Vec<_>>()
                        .join(" | ")
                );
                let mut t = target;
                t["reasons"] = json!(reasons);
                self.payment_refused(run, step, Some(first), why, t, Some(call));
                return;
            }
        };
        // Who is asked, and why: every approver whose rule asks.
        let asks = self.asks(
            run,
            step,
            &p.policy,
            &choice,
            &step_payment,
            allowance.as_ref(),
            ceiling.as_ref(),
        );
        let approvals = group_approvals(&asks, &|t| {
            approver_for(t, &p.policy, allowance.as_ref(), ceiling.as_ref())
        });
        let pending = Pending {
            run: run.to_string(),
            step: step.to_string(),
            key,
            choice,
            required,
            call,
            step_payment,
            approvals,
            approved: Vec::new(),
        };
        if pending.approvals.is_empty() {
            self.pay(pending);
        } else {
            self.ask_approver(pending);
        }
    }

    /// Every rule that asks an approver about `choice`, with its tier and
    /// why (RFC 0049 §4, RFC 0057 §5.1, §8).
    #[allow(clippy::too_many_arguments)]
    fn asks(
        &self,
        run: &str,
        step: &str,
        policy: &crate::payments::policy::Policy,
        choice: &Choice,
        step_payment: &StepPayment,
        allowance: Option<&crate::spending::Allowance>,
        ceiling: Option<&crate::spending::Allowance>,
    ) -> Vec<(Tier, String)> {
        let mut ask = Vec::new();
        if choice.above_threshold
            && let Some(a) = policy.assets.get(&choice.asset)
            && let Some(t) = a.approve_above
        {
            ask.push((
                Tier::Operator,
                format!(
                    "{} is above approve_above {}",
                    a.show(choice.amount),
                    a.show(t)
                ),
            ));
        }
        if choice.allowance_above
            && let (Some(a), Some(c)) = (allowance, choice.charge)
            && let Some(t) = a.approve_above
        {
            // A document allowance's own tier is its approver's; an
            // operator allowance's, the operator's choice of approver.
            let tier = if a.document.is_some() {
                Tier::Document
            } else {
                Tier::Operator
            };
            ask.push((
                tier,
                format!(
                    "{} is above allowance {}'s approve_above {}",
                    a.show(c),
                    a.id,
                    a.show(t)
                ),
            ));
        }
        if choice.ceiling_above
            && let (Some(a), Some(c)) = (ceiling, choice.charge)
            && let Some(t) = a.approve_above
        {
            ask.push((
                Tier::Ceiling,
                format!(
                    "{} is above the document ceiling {}'s approve_above {}",
                    a.show(c),
                    a.id,
                    a.show(t)
                ),
            ));
        }
        if step_payment.approve {
            ask.push((
                Tier::Operator,
                "the step asks for approval of every payment (approve: true)".into(),
            ));
        }
        if policy.ask_when_tainted {
            let caller = self.step_caller(run, step);
            let facts = self.caller_facts(&caller);
            if facts.tainted {
                ask.push((
                    Tier::Operator,
                    format!(
                        "the run has read outside text ({})",
                        facts.sources.join("; ")
                    ),
                ));
            }
            if self.model_asked(&caller) {
                ask.push((Tier::Operator, "a model asked for this run".into()));
            }
        }
        ask
    }

    /// Reserve, record, sign and send: the ledger record and the audit
    /// record on the disk first, then a thread of its own.
    fn pay(&mut self, pending: Pending) {
        let Pending {
            run,
            step,
            key,
            mut choice,
            required,
            call,
            step_payment,
            approvals: _,
            approved,
        } = pending;
        // Who approved it: each approval with who gave it.
        let approved_by = (!approved.is_empty()).then(|| {
            approved
                .iter()
                .filter_map(|a| a.by.clone())
                .collect::<Vec<_>>()
                .join(", ")
        });
        let Some(p) = self.payments.clone() else {
            self.executing.remove(&format!("{run}/{step}"));
            return;
        };
        let target = self.payment_target(&run, &step, &*call);
        // Under an allowance, its charges are held from the check to the
        // record, so no Company confirm passes its budget beside this.
        let spending = std::sync::Arc::clone(&self.spending);
        let held = step_payment.allowance.as_ref().map(|_| spending.hold());
        // The allowance as the settings say now: a reload that lowered or
        // removed it revokes an approval given under the old limits.
        let allowance = match step_payment
            .allowance
            .as_deref()
            .map(|id| self.allowance_now(id))
        {
            None => None,
            Some(Ok(a)) => Some(a),
            Some(Err(e)) => {
                drop(held);
                let why = format!("payment refused unsent: {e}");
                self.payment_refused(&run, &step, None, why, target, Some(call));
                return;
            }
        };
        // The policy again, now: an approval does not outlast a cap another
        // payment reached while it was asked.
        let ceiling = match self.ceiling_for(allowance.as_ref()) {
            Ok(c) => c,
            Err(e) => {
                drop(held);
                let why = format!("payment refused unsent: {e}");
                self.payment_refused(&run, &step, None, why, target, Some(call));
                return;
            }
        };
        if approved_by.is_some() || allowance.is_some() {
            let now = now_ms();
            let host = call.resource_host();
            let unders = match held.as_ref() {
                Some(h) => unders(
                    &spending,
                    h,
                    allowance.as_ref(),
                    ceiling.as_ref(),
                    host.as_deref(),
                    now,
                ),
                None => Vec::new(),
            };
            let again = {
                let ledger = p.ledger();
                crate::payments::policy::choose(
                    &p.policy,
                    &step_payment,
                    std::slice::from_ref(&choice.entry),
                    &|asset, payee| ledger.spent(asset, &run, payee, now),
                    &unders,
                )
            };
            match again {
                Ok(c) => {
                    // Every tier as it is now: one a reload made ask, or
                    // whose approver it moved, needs its approver's yes
                    // before anything is paid (RFC 0057 §4.4, §8).
                    let asks = self.asks(
                        &run,
                        &step,
                        &p.policy,
                        &c,
                        &step_payment,
                        allowance.as_ref(),
                        ceiling.as_ref(),
                    );
                    let needed = not_covered(
                        group_approvals(&asks, &|t| {
                            approver_for(t, &p.policy, allowance.as_ref(), ceiling.as_ref())
                        }),
                        &approved,
                    );
                    choice.charge = c.charge;
                    choice.ceiling = c.ceiling;
                    choice.allowance_above = c.allowance_above;
                    choice.ceiling_above = c.ceiling_above;
                    choice.above_threshold = c.above_threshold;
                    if !needed.is_empty() {
                        drop(held);
                        let pending = Pending {
                            run,
                            step,
                            key,
                            choice,
                            required,
                            call,
                            step_payment,
                            approvals: needed,
                            approved,
                        };
                        self.ask_approver(pending);
                        return;
                    }
                }
                Err(passed) => {
                    drop(held);
                    let why = format!(
                        "payment refused unsent{}: {}",
                        if approved_by.is_some() {
                            " after its approval"
                        } else {
                            ""
                        },
                        passed[0].reasons.join("; ")
                    );
                    let mut t = target;
                    t["reasons"] = json!(passed.iter().map(|x| x.to_json()).collect::<Vec<_>>());
                    self.payment_refused(&run, &step, None, why, t, Some(call));
                    return;
                }
            }
        }
        // The server is told nothing: it may hold the payment made already.
        let blocking = p.ledger().blocking(&key).map(never_twice);
        if let Some(why) = blocking {
            drop(held);
            self.payment_refused(&run, &step, None, why, target, None);
            return;
        }
        // The nonce and the window are fixed here, on the loop, so the
        // record holds them before anything is signed.
        let prepared = match scheme::prepare(&choice, p.policy.max_validity, now_ms() / 1000) {
            Ok(x) => x,
            Err(e) => {
                drop(held);
                self.payment_refused(
                    &run,
                    &step,
                    None,
                    format!("payment refused unsent: {e}"),
                    target,
                    None,
                );
                return;
            }
        };
        let wf = self
            .runs
            .get(&run)
            .map(|r| r.workflow.clone())
            .unwrap_or_default();
        let attempt = p.ledger().next_attempt(&key);
        let record = Record {
            request: key.clone(),
            attempt,
            run: run.clone(),
            step: step.clone(),
            workflow: wf,
            wallet: step_payment.wallet.clone(),
            network: choice.network.clone(),
            asset: choice.asset.clone(),
            asset_id: choice.asset_id.clone(),
            payee: choice.payee.clone(),
            pay_to: choice.pay_to.to_string(),
            amount: choice.amount.to_string(),
            nonce: prepared.nonce.clone(),
            valid_before: prepared.valid_before,
            url: call.shown(),
            state: State::Sending,
            transaction: None,
            payer: None,
            error_reason: None,
            approved_by: approved_by.clone(),
            at_ms: now_ms(),
            ended_ms: None,
            allowance: choice.allowance.clone(),
            charge: choice.charge.map(|c| {
                crate::config::settings::payments::format_amount(c, crate::spending::SCALE)
            }),
            currency: allowance.as_ref().map(|a| a.currency.clone()),
            ceiling: choice.ceiling.clone(),
        };
        let mut t = record_target(&record);
        // Kept apart: a refusal reads the ledger again.
        let kept = p.ledger().put(record.clone());
        drop(held);
        if let Err(e) = kept {
            t["error"] = json!(e);
            self.payment_refused(
                &run,
                &step,
                None,
                format!("payment refused unsent: {e}"),
                t,
                None,
            );
            return;
        }
        let trace = self.step_trace(&run, &step);
        if let Err(e) = self.payment_audit_required(
            "authorized",
            t.clone(),
            approved_by.as_deref(),
            trace.as_ref(),
        ) {
            let mut unsent = record;
            unsent.state = State::Unsent;
            unsent.error_reason = Some(e.clone());
            unsent.ended_ms = Some(now_ms());
            let _ = p.ledger().put(unsent);
            self.payment_refused(
                &run,
                &step,
                None,
                format!("payment refused unsent: the audit chain did not take its record ({e})"),
                t,
                None,
            );
            return;
        }
        self.step_log(&run, &step).info(
            "payment.sent",
            json!({"run": run, "step": step, "wallet": step_payment.wallet, "network": choice.network,
                   "asset": choice.asset, "amount": choice.amount.to_string(), "payee": choice.payee,
                   "nonce": prepared.nonce, "valid_before": prepared.valid_before,
                   "attempt": attempt, "approved_by": approved_by,
                   "allowance": record.allowance, "charge": record.charge, "currency": record.currency}),
        );
        self.executing
            .insert(format!("{run}/{step}"), std::time::Instant::now());
        let tx = self.events_tx.clone();
        let wallet = step_payment.wallet;
        let mut call = call;
        std::thread::Builder::new()
            .name("step:pay".into())
            .spawn(move || {
                let (sent, response, judged) =
                    match scheme::sign(&p.wallets, &wallet, &choice, &prepared) {
                        Err(e) => (Sent::Unsent(e.to_string()), None, None),
                        Ok(signed) => {
                            let payload = x402::payload(&required.raw, &choice.entry, signed);
                            outcome(call.send_paid(&payload, &run, &step))
                        }
                    };
                let _ = tx.send(super::events::Event::PaymentDone(Box::new(Paid {
                    run,
                    step,
                    key,
                    attempt,
                    sent,
                    response,
                    judged,
                })));
            })
            .ok();
    }

    /// A paid call's outcome: the ledger, the chain, the log, then the step
    /// if it still waits.
    pub(crate) fn on_payment_done(&mut self, done: Paid) {
        let Paid {
            run,
            step,
            key,
            attempt,
            sent,
            response,
            judged,
        } = done;
        self.executing.remove(&format!("{run}/{step}"));
        let Some(p) = self.payments.clone() else {
            return;
        };
        let Some(mut record) = p.ledger().get(&key, attempt).cloned() else {
            return;
        };
        let (state, outcome, settlement, why) = match &sent {
            Sent::Settled(s) => (State::Settled, "settled", Some(s.clone()), None),
            Sent::Refused(s, why) => (State::Refused, "failed", s.clone(), Some(why.clone())),
            Sent::Unknown(s, why) => (State::Unknown, "unknown", s.clone(), Some(why.clone())),
            Sent::Unsent(why) => (State::Unsent, "unsent", None, Some(why.clone())),
        };
        record.state = state;
        record.ended_ms = Some(now_ms());
        if let Some(s) = &settlement {
            record.transaction = Some(s.transaction.clone()).filter(|t| !t.is_empty());
            record.payer = s.payer.clone();
            record.error_reason = s.error_reason.clone();
        }
        if record.error_reason.is_none() {
            record.error_reason = why.clone();
        }
        let kept = p.ledger().put(record.clone());
        let mut t = record_target(&record);
        if let Err(e) = &kept {
            t["ledger_error"] = json!(e);
        }
        let trace = self.step_trace(&run, &step);
        self.payment_audit(outcome, t, record.approved_by.as_deref(), trace.as_ref());
        let line = self.step_log(&run, &step);
        let detail = json!({"run": run, "step": step, "asset": record.asset, "amount": record.amount,
                            "payee": record.payee, "nonce": record.nonce, "transaction": record.transaction,
                            "payer": record.payer, "error_reason": record.error_reason, "why": why});
        match state {
            State::Settled => line.info("payment.settled", detail),
            State::Unknown => line.warn("payment.unknown", detail),
            _ => line.warn("payment.failed", detail),
        }
        if !self.step_waiting(&run, &step) {
            return;
        }
        let payment = json!({
            "state": state.as_str(), "wallet": record.wallet, "network": record.network,
            "asset": record.asset, "amount": record.amount, "payee": record.payee,
            "pay_to": record.pay_to, "nonce": record.nonce, "transaction": record.transaction,
            "payer": record.payer, "error_reason": record.error_reason,
        });
        let mut output = response.unwrap_or(Value::Null);
        if !output.is_object() {
            output = json!({});
        }
        output["payment"] = payment;
        let error = match &sent {
            Sent::Settled(_) => judged.map(|e| {
                format!(
                    "{e}: the payment settled ({}), and the answer is not one the step expects — the request is never paid again",
                    record.transaction.as_deref().unwrap_or("no transaction given")
                )
            }),
            Sent::Refused(_, why) => Some(format!("payment failed: {why}")),
            Sent::Unknown(_, why) => Some(format!(
                "payment outcome unknown ({why}): agentd never makes it again"
            )),
            Sent::Unsent(why) => Some(format!("payment not sent: {why}")),
        };
        let status = if error.is_some() {
            StepStatus::Failed
        } else {
            StepStatus::Done
        };
        self.finish_step_pub(&run, &step, status, Some(output), error, 0);
    }

    /// Ask the approver about `pending`, on a task of their own; refused
    /// unsent when nobody can be asked.
    /// The first of `pending.approvals` is asked; the rest, one by one, as
    /// each says yes.
    fn ask_approver(&mut self, pending: Pending) {
        let why: Vec<String> = pending
            .approvals
            .iter()
            .flat_map(|a| a.why.iter().map(|(_, w)| w.clone()))
            .collect();
        #[cfg(feature = "a2a")]
        if self.a2a_sink.is_some() {
            self.open_payment_gate(pending);
            return;
        }
        let Pending {
            run, step, call, ..
        } = pending;
        let mut t = self.payment_target(&run, &step, &*call);
        t["asked_because"] = json!(why);
        t["reasons"] = json!(["no_approver"]);
        self.payment_refused(
            &run,
            &step,
            None,
            format!(
                "payment refused unsent (no_approver): it needs the approver's approval ({}), and no A2A listener serves to ask them",
                why.join("; ")
            ),
            t,
            Some(call),
        );
    }

    /// The gate: a task owned by the approver, in `input-required`, agentd's
    /// words; the step suspended on it.
    #[cfg(feature = "a2a")]
    fn open_payment_gate(&mut self, pending: Pending) {
        use crate::a2a::tasks::{Link, State as TaskState};
        let Some(p) = self.payments.clone() else {
            return;
        };
        let Some(asked) = pending.approvals.first().cloned() else {
            return self.pay(pending);
        };
        let approver = asked.approver.clone();
        let why: Vec<String> = asked.why.iter().map(|(_, w)| w.clone()).collect();
        let tiers: Vec<&str> = asked.tiers.iter().map(|t| t.as_str()).collect();
        // A gate's id names its wait: with none, nobody can be asked.
        let id = match crate::sec::random::b64url_token(9) {
            Ok(id) => id,
            Err(e) => {
                let Pending {
                    run, step, call, ..
                } = pending;
                let mut t = self.payment_target(&run, &step, &*call);
                t["asked_because"] = json!(why);
                t["reasons"] = json!(["no_approver"]);
                self.payment_refused(
                    &run,
                    &step,
                    None,
                    format!(
                        "payment refused unsent (no_approver): it needs the approver's approval ({}), and no gate could be opened to ask them (the system's random source: {e})",
                        why.join("; ")
                    ),
                    t,
                    None,
                );
                return;
            }
        };
        let role = match approver.split_once(':').map(|(r, _)| r) {
            Some("user") => crate::config::settings::Role::User,
            Some("agent") => crate::config::settings::Role::Agent,
            _ => crate::config::settings::Role::Operator,
        };
        let owner = crate::a2a::Principal {
            id: approver.clone(),
            role,
            grants: Vec::new(),
            rate: None,
            budget: None,
            labels: Default::default(),
            session: None,
            typed: None,
        };
        // A freshly minted id, never the listener's reservation: that is
        // the task the request being served creates.
        let reserved = self.reserved_task_id.take();
        let ctx = format!("payment-{id}");
        let task = self.task_create(&ctx, &owner, Link::Turn { ctx: ctx.clone() }, None);
        self.reserved_task_id = reserved;
        let (run, step) = (pending.run.clone(), pending.step.clone());
        let wf = self
            .runs
            .get(&run)
            .map(|r| r.workflow.clone())
            .unwrap_or_default();
        let question = gate_text(
            &p.policy,
            &pending,
            p.wallets.known(&pending.step_payment.wallet),
            &wf,
            &why,
        );
        let trace = self.step_trace(&run, &step);
        if let Some(t) = self.tasks.get_mut(&task) {
            t.open_ask(Some(answer_schema()));
            t.security_gate = true;
            t.ask_channel = None;
            t.transition(TaskState::InputRequired, Some(question));
            if let Some(tr) = &trace {
                t.set_trace(tr.clone());
            }
        }
        self.task_persist(&task);
        self.task_sync(&task);
        let until_ms = now_ms() + p.policy.approval_timeout.as_millis() as u64;
        self.executing.remove(&format!("{run}/{step}"));
        self.suspend_wait(
            &run,
            &step,
            json!({"kind": WAIT, "gate": id, "task": task, "until_ms": until_ms}),
        );
        let c = &pending.choice;
        let t = json!({"run": run, "step": step, "workflow": wf, "task": task, "approver": approver,
                       "asset": c.asset, "amount": c.amount.to_string(), "payee": c.payee,
                       "network": c.network, "url": pending.call.shown(), "asked_because": why,
                       "allowance": c.allowance, "tiers": tiers,
                       "approved_by": pending.approved.iter().filter_map(|a| a.by.clone()).collect::<Vec<_>>(),
                       "charge": c.charge.map(|v| crate::config::settings::payments::format_amount(v, crate::spending::SCALE))});
        self.step_log(&run, &step).info("payment.asked", t.clone());
        self.payment_audit("asked", t, None, trace.as_ref());
        self.payment_gates.insert(
            id,
            Gate {
                pending,
                task,
                until_ms,
                trace,
            },
        );
    }

    /// The gate open on `task`, if one is.
    #[cfg(feature = "a2a")]
    pub(crate) fn payment_gate_on(&self, task: &str) -> Option<String> {
        self.payment_gates
            .iter()
            .find(|(_, g)| g.task == task)
            .map(|(id, _)| id.clone())
    }

    /// Whether `task` was a payment gate's, now closed.
    #[cfg(feature = "a2a")]
    pub(crate) fn payment_gate_closed(&self, task: &str) -> bool {
        self.payment_closed.iter().any(|t| t == task)
    }

    /// An answer on the gate `id`'s task: the approver's `approve` pays,
    /// their `decline` refuses; anyone else is refused and the gate stays.
    #[cfg(feature = "a2a")]
    pub(crate) fn payment_answer(
        &mut self,
        id: &str,
        task: &str,
        principal: &crate::a2a::Principal,
        text: &str,
        message: &Value,
    ) -> Value {
        use super::a2a_server::err_obj;
        let Some(approver) = self
            .payment_gates
            .get(id)
            .and_then(|g| g.pending.approvals.first().map(|a| a.approver.clone()))
        else {
            return err_obj(crate::mcp::rpc::INVALID_PARAMS, "this approval has ended");
        };
        let theirs = if approver == crate::config::settings::payments::OPERATOR {
            principal.is_operator()
        } else {
            principal.id == approver
        };
        let Some(g) = self.payment_gates.get(id) else {
            return err_obj(crate::mcp::rpc::INVALID_PARAMS, "this approval has ended");
        };
        let trace = g.trace.clone();
        let c = &g.pending.choice;
        let tiers: Vec<&str> = g
            .pending
            .approvals
            .first()
            .map(|a| a.tiers.iter().map(|t| t.as_str()).collect())
            .unwrap_or_default();
        let base = json!({"run": g.pending.run, "step": g.pending.step, "task": task, "approver": approver,
                          "asset": c.asset, "amount": c.amount.to_string(), "payee": c.payee,
                          "tiers": tiers});
        if !theirs {
            self.log.in_trace(trace.as_ref()).info(
                "human.answer.not_addressed",
                json!({"task": task, "from": principal.id, "addressee": approver}),
            );
            let mut t = base;
            t["by"] = json!(principal.id);
            self.payment_audit("not_addressed", t, Some(&principal.id), trace.as_ref());
            return err_obj(
                crate::mcp::rpc::INVALID_PARAMS,
                &format!(
                    "this payment's approval is for {approver}; your answer was not recorded and the gate is still open"
                ),
            );
        }
        // A Structured Input answer is its data, as JSON; a message that
        // answers nothing asks again (RFC 0059 §3.1).
        let text = &match self.structured_answer(task, message, text) {
            Ok((text, _)) => text,
            Err(reply) => return reply,
        };
        let shaped = super::human::shape_answer(text, &answer_schema());
        let decision = shaped["decision"].as_str().unwrap_or_default().to_string();
        if decision != "approve" && decision != "decline" {
            return err_obj(
                crate::mcp::rpc::INVALID_PARAMS,
                "answer approve or decline; nothing else answers a payment's approval, and the gate is still open",
            );
        }
        let Some(g) = self.payment_gates.remove(id) else {
            return err_obj(crate::mcp::rpc::INVALID_PARAMS, "this approval has ended");
        };
        if let Some(t) = self.tasks.get_mut(task) {
            t.record_inbound(message, self.settings.a2ui.inline_catalogs);
        }
        // The approver each tier this gate was opened for names as the
        // settings say now: a reload that named another, or removed the
        // allowance or the ceiling, leaves the old approver's answer
        // approving nothing (RFC 0057 §4.4, §8).
        let stale = self.stale_approval(&g.pending, &approver);
        let approved = decision == "approve" && stale.is_none();
        let note = match (&stale, approved) {
            (Some(why), _) => format!("declined: {why}; nothing was paid"),
            (None, true) => format!("approved by {}", principal.id),
            (None, false) => format!("declined by {}; nothing was paid", principal.id),
        };
        self.close_payment_task(task, crate::a2a::tasks::State::Completed, &note);
        let mut t = base;
        t["by"] = json!(principal.id);
        if let Some(sid) = &principal.session {
            t["sid"] = json!(sid);
        }
        if let Some(why) = &stale {
            t["why"] = json!(why);
        }
        let outcome = if approved { "approved" } else { "declined" };
        self.log
            .in_trace(trace.as_ref())
            .info(&format!("payment.{outcome}"), t.clone());
        self.payment_audit(outcome, t, Some(&principal.id), trace.as_ref());
        let (run, step) = (g.pending.run.clone(), g.pending.step.clone());
        if !self.step_waiting(&run, &step) {
            self.reject_payment(&run, &step, g.pending.call);
            return self.task_reply(task);
        }
        if let Some(r) = self.runs.get_mut(&run)
            && let Some(st) = r.steps.get_mut(&step)
        {
            st.status = StepStatus::Running;
            st.wait = None;
            r.touch();
        }
        if approved {
            // This approver's yes is kept with who gave it; the next
            // approver whose rule asks is asked, and only after every one
            // said yes is the payment made (RFC 0057 §8).
            let mut pending = g.pending;
            let mut given = pending.approvals.remove(0);
            given.by = Some(principal.id.clone());
            pending.approved.push(given);
            if pending.approvals.is_empty() {
                self.pay(pending);
            } else {
                self.ask_approver(pending);
            }
        } else {
            self.finish_step_pub(
                &run,
                &step,
                StepStatus::Failed,
                None,
                Some(match &stale {
                    Some(why) => format!("payment declined: {why}; nothing was paid"),
                    None => format!("payment declined by {}: nothing was paid", principal.id),
                }),
                0,
            );
            self.reject_payment(&run, &step, g.pending.call);
        }
        self.task_reply(task)
    }

    /// Close a gate's task, and remember it closed.
    fn close_payment_task(&mut self, task: &str, state: crate::a2a::tasks::State, note: &str) {
        #[cfg(feature = "a2a")]
        {
            if let Some(t) = self.tasks.get_mut(task) {
                t.close_ask();
                t.security_gate = false;
                if !t.state.is_terminal() {
                    t.transition(state, Some(note.to_string()));
                }
            }
            self.task_persist(task);
            self.task_sync(task);
        }
        #[cfg(not(feature = "a2a"))]
        let _ = (state, note);
        self.payment_closed.push_back(task.to_string());
        while self.payment_closed.len() > CLOSED_KEPT {
            self.payment_closed.pop_front();
        }
    }

    /// The per-tick pass: a gate past its deadline declines, a gate whose
    /// step went another way closes, a step a previous life left waiting
    /// on a gate ends, and the ledger forgets, hourly, what no cap needs.
    pub(crate) fn payments_tick(&mut self) {
        if self.payments.is_none() {
            return;
        }
        let now = now_ms();
        let ended: Vec<(String, bool)> = self
            .payment_gates
            .iter()
            .filter_map(|(id, g)| {
                let waiting = self.runs.get(&g.pending.run).is_some_and(|r| {
                    !r.status.is_terminal()
                        && r.steps.get(&g.pending.step).is_some_and(|s| {
                            s.status == StepStatus::Suspended
                                && s.wait.as_ref().is_some_and(|w| w["gate"] == id.as_str())
                        })
                });
                if !waiting {
                    Some((id.clone(), false))
                } else if now >= g.until_ms {
                    Some((id.clone(), true))
                } else {
                    None
                }
            })
            .collect();
        for (id, timed_out) in ended {
            let Some(g) = self.payment_gates.remove(&id) else {
                continue;
            };
            let (run, step) = (g.pending.run.clone(), g.pending.step.clone());
            let t = json!({"run": run, "step": step, "task": g.task, "asset": g.pending.choice.asset,
                           "amount": g.pending.choice.amount.to_string(), "payee": g.pending.choice.payee});
            if timed_out {
                self.close_payment_task(
                    &g.task,
                    crate::a2a::tasks::State::Failed,
                    "no answer in time: declined, and nothing was paid",
                );
                self.step_log(&run, &step).info(
                    "payment.declined",
                    json!({"run": run, "step": step, "task": g.task, "by": "on_timeout"}),
                );
                let mut a = t;
                a["by"] = json!("on_timeout");
                self.payment_audit("declined", a, None, g.trace.as_ref());
                self.finish_step_pub(
                    &run,
                    &step,
                    StepStatus::Failed,
                    None,
                    Some("payment declined: the approver did not answer in time (security.payments.approval_timeout); nothing was paid".into()),
                    0,
                );
            } else {
                self.close_payment_task(
                    &g.task,
                    crate::a2a::tasks::State::Canceled,
                    "the step that asked went another way; nothing was paid",
                );
                self.payment_audit("withdrawn", t, None, g.trace.as_ref());
            }
            self.reject_payment(&run, &step, g.pending.call);
        }
        // A gate this process does not hold was a previous life's.
        let mut interrupted = Vec::new();
        for (rid, r) in &self.runs {
            if r.status.is_terminal() {
                continue;
            }
            for (sid, st) in &r.steps {
                if st.status == StepStatus::Suspended
                    && let Some(w) = &st.wait
                    && w["kind"] == WAIT
                    && !self
                        .payment_gates
                        .contains_key(w["gate"].as_str().unwrap_or_default())
                {
                    interrupted.push((
                        rid.clone(),
                        sid.clone(),
                        w["task"].as_str().unwrap_or_default().to_string(),
                    ));
                }
            }
        }
        for (run, step, task) in interrupted {
            self.close_payment_task(
                &task,
                crate::a2a::tasks::State::Failed,
                "agentd restarted while this was asked: nothing was paid",
            );
            self.step_log(&run, &step).info(
                "payment.interrupted",
                json!({"run": run, "step": step, "task": task}),
            );
            let wf = self
                .runs
                .get(&run)
                .map(|r| r.workflow.clone())
                .unwrap_or_default();
            let trace = self.step_trace(&run, &step);
            self.payment_audit(
                "interrupted",
                json!({"run": run, "step": step, "workflow": wf, "task": task}),
                None,
                trace.as_ref(),
            );
            self.finish_step_pub(
                &run,
                &step,
                StepStatus::Failed,
                None,
                Some("payment interrupted: agentd restarted while its approval was asked, and nothing was paid; a retry asks again".into()),
                0,
            );
        }
        if now.saturating_sub(self.payments_swept_ms) >= SWEEP_EVERY_MS {
            self.payments_swept_ms = now;
            let live: Vec<String> = self
                .runs
                .iter()
                .filter(|(_, r)| !r.status.is_terminal())
                .map(|(id, _)| id.clone())
                .collect();
            let allowances = self.allowances();
            // Kept while the period of its allowance, or of the ceiling it
            // counts against too, still counts it.
            let kept = |r: &Record| {
                [&r.allowance, &r.ceiling].into_iter().any(|id| {
                    id.as_ref()
                        .and_then(|id| allowances.get(id))
                        .is_some_and(|a| a.holds(r.at_ms, now))
                })
            };
            if let Some(p) = &self.payments {
                let n = p
                    .ledger()
                    .sweep(now, &|run| live.iter().any(|l| l == run), &kept);
                if n > 0 {
                    self.log.info("payment.ledger.swept", json!({"records": n}));
                }
            }
        }
    }

    /// The payments the last life left out, made `unknown` at start
    /// ([`crate::payments::Payments::build`]): each an `unknown` record in
    /// the chain, so the chain says what became of every `authorized` one.
    pub(crate) fn payments_restored(&self, restored: Vec<Record>) {
        for r in restored {
            let trace = self.step_trace(&r.run, &r.step);
            self.payment_audit(
                "unknown",
                record_target(&r),
                r.approved_by.as_deref(),
                trace.as_ref(),
            );
        }
    }

    /// A `payment` audit record: chained, and flushed to the disk before
    /// this returns, as every payment record is.
    fn payment_audit(
        &self,
        outcome: &str,
        target: Value,
        principal: Option<&str>,
        trace: Option<&crate::obs::trace::TraceContext>,
    ) {
        self.audit(super::audit::AuditEvent {
            action: "payment",
            target,
            outcome,
            principal,
            role: None,
            request_id: None,
            sid: None,
            trace,
            link: None,
            workload: None,
        });
    }

    /// [`Self::payment_audit`] of a record the payment may not go on
    /// without: the chain's refusal is the caller's.
    fn payment_audit_required(
        &self,
        outcome: &str,
        target: Value,
        principal: Option<&str>,
        trace: Option<&crate::obs::trace::TraceContext>,
    ) -> Result<(), String> {
        self.audit_required(super::audit::AuditEvent {
            action: "payment",
            target,
            outcome,
            principal,
            role: None,
            request_id: None,
            sid: None,
            trace,
            link: None,
            workload: None,
        })
    }
}

/// The allowance a step draws on and, for a document's, the operator's
/// ceiling after it — each with what counts against it, `held` the
/// spending ledger's charges — as the policy reads them.
fn unders<'a>(
    spending: &crate::spending::Spending,
    held: &crate::spending::Charges,
    allowance: Option<&'a crate::spending::Allowance>,
    ceiling: Option<&'a crate::spending::Allowance>,
    host: Option<&'a str>,
    now_ms: u64,
) -> Vec<crate::payments::policy::Under<'a>> {
    allowance
        .into_iter()
        .chain(ceiling)
        .map(|a| crate::payments::policy::Under {
            allowance: a,
            usage: spending.usage(held, a, now_ms, None),
            now_ms,
            host,
        })
        .collect()
}

/// The approver `tier` names, as `allowance` (the step's) and `ceiling`
/// say: a document allowance's own tier is its approver's — the principal
/// the operator bound, else `security.payments.approver`; the ceiling's is
/// the ceiling's; every other trigger is the operator's, which under an
/// operator allowance is that allowance's approver (the operator chose
/// it) and otherwise `security.payments.approver`.
fn approver_for(
    tier: Tier,
    policy: &crate::payments::policy::Policy,
    allowance: Option<&crate::spending::Allowance>,
    ceiling: Option<&crate::spending::Allowance>,
) -> String {
    let named = match tier {
        Tier::Document => allowance.and_then(|a| a.approver.clone()),
        Tier::Ceiling => ceiling.and_then(|a| a.approver.clone()),
        Tier::Operator => allowance
            .filter(|a| a.document.is_none())
            .and_then(|a| a.approver.clone()),
    };
    named.unwrap_or_else(|| policy.approver.clone())
}

/// The origin host of `url`, lower-cased: what a document's allowance's
/// payees are matched against (S29 §2), for a URL agentd requested itself.
pub(crate) fn origin_host(url: &str) -> Option<String> {
    crate::net::http::Url::parse(url)
        .ok()
        .map(|u| u.host.to_ascii_lowercase())
}

impl Runtime {
    /// Why an answer from `approver` on the open gate of `pending` approves
    /// nothing: a tier the gate was opened for names another approver now,
    /// or its allowance or the ceiling is gone. `None` when it stands.
    #[cfg_attr(not(feature = "a2a"), allow(dead_code))]
    fn stale_approval(&self, pending: &Pending, approver: &str) -> Option<String> {
        let p = self.payments.as_ref()?;
        let asked = pending.approvals.first()?;
        let allowance = match pending
            .step_payment
            .allowance
            .as_deref()
            .map(|id| self.allowance_now(id))
        {
            None => None,
            Some(Ok(a)) => Some(a),
            Some(Err(e)) => return Some(e),
        };
        let ceiling = match self.ceiling_for(allowance.as_ref()) {
            Ok(c) => c,
            Err(e) => return Some(e),
        };
        asked.tiers.iter().find_map(|t| {
            let now = approver_for(*t, &p.policy, allowance.as_ref(), ceiling.as_ref());
            (now != approver).then(|| {
                let whose = match (t, &allowance, &ceiling) {
                    (Tier::Document, Some(a), _) => format!("allowance {}'s approver", a.id),
                    (Tier::Ceiling, _, Some(c)) => {
                        format!("the document ceiling {}'s approver", c.id)
                    }
                    (Tier::Operator, Some(a), _) if a.document.is_none() => {
                        format!("allowance {}'s approver", a.id)
                    }
                    _ => "the approver (security.payments.approver)".to_string(),
                };
                format!("{whose} is now {now}, not {approver}: this answer approves nothing")
            })
        })
    }

    /// The operator allowance a payment under `allowance` counts against
    /// too: `security.payments.document_ceiling`, for a document's
    /// allowance alone; `None` without one.
    fn ceiling_for(
        &self,
        allowance: Option<&crate::spending::Allowance>,
    ) -> Result<Option<crate::spending::Allowance>, String> {
        match (
            allowance.filter(|a| a.document.is_some()),
            &self.settings.security.payments.document_ceiling,
        ) {
            (Some(_), Some(id)) => self.allowance_now(id).map(Some),
            _ => Ok(None),
        }
    }
}

/// Why a request with this record is never paid again.
fn never_twice(r: &Record) -> String {
    match r.state {
        State::Settled => format!(
            "payment_made: this step's request was paid already ({} of {} to {}, transaction {}) — agentd never pays a request twice",
            r.amount,
            r.asset,
            r.payee,
            r.transaction.as_deref().unwrap_or("not given")
        ),
        _ => format!(
            "payment_unknown: this step's request was paid, or may have been, and what landed is not known ({}) — agentd never makes such a payment a second time",
            r.error_reason.as_deref().unwrap_or("no answer")
        ),
    }
}

/// What every record of a payment names.
fn record_target(r: &Record) -> Value {
    let mut v = json!({"request": r.request, "attempt": r.attempt, "run": r.run, "step": r.step,
           "workflow": r.workflow, "wallet": r.wallet, "network": r.network, "asset": r.asset,
           "asset_id": r.asset_id, "payee": r.payee, "pay_to": r.pay_to, "amount": r.amount,
           "nonce": r.nonce, "valid_before": r.valid_before, "url": r.url, "state": r.state.as_str(),
           "transaction": r.transaction, "payer": r.payer, "error_reason": r.error_reason,
           "approved_by": r.approved_by, "allowance": r.allowance, "charge": r.charge,
           "currency": r.currency,
           "tier": if r.approved_by.is_some() { "approved" } else { "auto" }});
    if let Some(c) = &r.ceiling {
        v["ceiling"] = json!(c);
    }
    v
}

/// What the approver reads: agentd's words, the server's quoted.
#[cfg(feature = "a2a")]
fn gate_text(
    policy: &crate::payments::policy::Policy,
    pending: &Pending,
    from: Option<crate::payments::scheme::Account>,
    workflow: &str,
    why: &[String],
) -> String {
    let c = &pending.choice;
    let asset = policy.assets.get(&c.asset);
    let whole = asset.map_or_else(|| c.amount.to_string(), |a| a.show(c.amount));
    let mut q = format!(
        "Pay {whole} ({} atomic units of {}) on {} to the payee {} ({}) for {}, from the wallet {}{}? The workflow {workflow:?} asks, in run {}, step {:?}. It asks you because {}.",
        c.amount,
        c.asset_id,
        c.network,
        c.payee,
        c.pay_to,
        pending.call.describe(),
        pending.step_payment.wallet,
        from.map_or_else(String::new, |a| format!(" ({a})")),
        pending.run,
        pending.step,
        why.join("; and "),
    );
    if let (Some(id), Some(charge)) = (&c.allowance, c.charge) {
        q.push_str(&format!(
            " It is paid under the allowance {id}: {} of it.",
            crate::config::settings::payments::format_amount(charge, crate::spending::SCALE)
        ));
    }
    if let Some(d) = &pending.required.description {
        q.push_str(&format!(
            " The server describes it as {}.",
            crate::sec::render::quoted(d, SAID_SHOWN)
        ));
    }
    q.push_str(" Answer approve or decline.");
    q
}
