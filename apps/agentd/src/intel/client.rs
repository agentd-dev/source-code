// SPDX-License-Identifier: AGPL-3.0-only
//! Intelligence client — endpoint *list* selection plus one round-trip.
//!
//! The transport is **HTTPS**: each `AGENTD_INTELLIGENCE` list element is an
//! `https://` URL, and plaintext `http://` is admitted only for a loopback host
//! as a dev carve-out. The wire is HTTP/1.1, with the gateway or provider
//! speaking an OpenAI-compatible `/chat/completions`. Each request opens its own
//! connection and sends `Connection: close`: model calls are seconds apart and
//! minutes long, so a connection pool would buy nothing and cost a whole class
//! of stale-socket failures.
//!
//! `--intelligence` is an ordered list — a primary plus fallbacks — and
//! `complete()` drives it through the sticky-primary failover policy
//! ([`super::failover`]) with a per-endpoint health record and circuit breaker
//! ([`super::health`]). Selection is the only layer the list adds: the
//! wire/adapter/JSON path underneath is identical either way, and with a single
//! endpoint the failover machinery is inert, so one endpoint costs nothing.

use crate::net::http::{Stream, Url};
use crate::wire::intel::{Request, Response};
use std::cell::{Cell, RefCell};
use std::fmt;
use std::time::{Duration, Instant};

use super::endpoints::EndpointList;
use super::{anthropic, bedrock, failover, openai, responses};

/// Which in-binary adapter speaks to the endpoint. OpenAI-compatible is the
/// default; OpenAI's Responses API, Anthropic Messages and Bedrock Converse
/// are the other dialects compiled in. The set stops here deliberately: any other provider is reached
/// through a gateway, which keeps provider quirks out of the binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    /// `dialect: openai` (the default): Chat Completions, except for a call
    /// the routing rule sends to the Responses API
    /// ([`super::responses::routes_to`]) — at the Responses path beside the
    /// configured Chat Completions one.
    OpenAiCompatible,
    /// `dialect: openai-chat`: Chat Completions for every model.
    OpenAiChat,
    /// `dialect: openai-responses`: the Responses API for every model.
    OpenAiResponses,
    Anthropic,
    /// Amazon Bedrock Converse — the model id rides the URL path, not the body,
    /// and auth is SigV4 (an `intelligence.auth: {kind: aws}`), not a bearer.
    Bedrock,
    /// A decision model's endpoint (RFC 0046 §5.5): it answers decisions, not
    /// conversations, at the full URL configured.
    Decisions,
}

impl Provider {
    pub(super) fn default_path(self) -> &'static str {
        match self {
            Provider::OpenAiCompatible | Provider::OpenAiChat => openai::DEFAULT_PATH,
            Provider::OpenAiResponses => responses::DEFAULT_PATH,
            Provider::Anthropic => anthropic::DEFAULT_PATH,
            Provider::Bedrock => bedrock::DEFAULT_PATH,
            Provider::Decisions => super::decisions::DEFAULT_PATH,
        }
    }

    /// Map the config `intelligence.dialect` selector to a provider. `None`/empty
    /// ⇒ the OpenAI-compatible default; an unknown value ⇒ `None` (the caller
    /// keeps the default — validation rejects it earlier at the config layer).
    pub fn from_dialect(dialect: Option<&str>) -> Option<Provider> {
        match dialect.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("openai") | Some("openai-compatible") => Some(Provider::OpenAiCompatible),
            Some("openai-chat") => Some(Provider::OpenAiChat),
            Some(responses::NAME) => Some(Provider::OpenAiResponses),
            Some("anthropic") => Some(Provider::Anthropic),
            Some("bedrock") => Some(Provider::Bedrock),
            Some("decisions") => Some(Provider::Decisions),
            Some(_) => None,
        }
    }

    /// The dialect and the request path THIS request is sent with — the one
    /// resolver of both. Bedrock puts the URI-encoded model id in the path —
    /// `/model/{modelId}/converse` — so the path is computed per request, and
    /// the signer and the wire must be handed the same dynamic target, or the
    /// signature will not cover what is sent. The default `openai` dialect
    /// asks a model the Responses API is for on `host` there
    /// ([`responses::routes_to`]), at the path beside a Chat Completions path; a path that is not one (a gateway's own route)
    /// says nothing about where Responses lives, so it stays on chat — name
    /// `dialect: openai-responses` for it. Every other dialect is fixed, at
    /// the configured or default path.
    pub(super) fn for_request(
        self,
        configured: &str,
        host: &str,
        req: &Request,
    ) -> (Provider, String) {
        match self {
            Provider::Bedrock => (self, bedrock::converse_path(&req.model)),
            Provider::OpenAiCompatible if responses::routes_to(&req.model, host) => {
                match responses::path_beside(configured) {
                    Some(path) => (Provider::OpenAiResponses, path),
                    None => (Provider::OpenAiChat, configured.to_string()),
                }
            }
            Provider::OpenAiCompatible => (Provider::OpenAiChat, configured.to_string()),
            _ => (self, configured.to_string()),
        }
    }
}

#[derive(Debug)]
pub enum IntelError {
    /// Transport / connection failure. Classed as fatal infrastructure, so a
    /// one-shot run exits 4 rather than reporting a model-level failure.
    Transport(std::io::Error),
    /// Non-2xx HTTP status from the endpoint.
    Http(u16, String),
    /// Malformed response body.
    Parse(String),
    /// A transport this build doesn't support (e.g. https without `tls`).
    Unsupported(String),
    /// Every endpoint in the list is down or broken after the bounded failover
    /// sweep. The boxed cause is the last failover-class error seen. Maps to the
    /// same fatal-infrastructure class as `Transport`, so a `once` run exits 4;
    /// a loop or reactive daemon backs off and retries rather than crashing.
    AllEndpointsDown(Option<Box<IntelError>>),
    /// The credential the connection is configured to present could not be
    /// produced — no login cached, a source that does not answer — so the
    /// request was not sent. An auth failure: the same on every endpoint, no
    /// failover, no fallback model, no backoff; the next call tries again.
    Credential(String),
}

impl fmt::Display for IntelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IntelError::Transport(e) => write!(f, "intelligence transport error: {e}"),
            IntelError::Http(code, body) => write!(f, "intelligence HTTP {code}: {body}"),
            IntelError::Parse(m) => write!(f, "{m}"),
            IntelError::Unsupported(m) => write!(f, "{m}"),
            IntelError::AllEndpointsDown(cause) => match cause {
                Some(e) => write!(f, "all intelligence endpoints down (last error: {e})"),
                None => write!(f, "all intelligence endpoints down"),
            },
            IntelError::Credential(m) => write!(f, "intelligence request not sent: {m}"),
        }
    }
}
impl std::error::Error for IntelError {}

impl From<std::io::Error> for IntelError {
    fn from(e: std::io::Error) -> Self {
        IntelError::Transport(e)
    }
}

/// A resolved intelligence client over an ordered endpoint list.
pub struct IntelClient {
    /// The endpoint list, the sticky-primary cursor, and the per-endpoint
    /// health/breaker state. Behind a `RefCell` so `complete(&self)` can advance
    /// the cursor and record health without forcing a `&mut` through every call
    /// site in the loop. This is interior mutability, not sharing: the
    /// per-subagent client is single-threaded. A hot reload replaces the whole
    /// `IntelClient` rather than mutating this list in place.
    list: RefCell<EndpointList>,
    timeout: Duration,
    /// The instant the call in progress must end by — a run's deadline — set
    /// for the length of [`Self::complete_by`]. Each attempt's timeout is cut
    /// to what is left of it, and no backoff sleeps past it.
    deadline: Cell<Option<Instant>>,
    /// The trace of the unit of work the calls serve; when set, every
    /// completion carries a `traceparent` (a span of its own under it, unless
    /// the caller names the call's span) and the unit's `tracestate`, so the
    /// model call joins the unit's trace.
    trace: Option<crate::obs::trace::TraceContext>,
    /// All-endpoints-down backoff policy. `None` — the default, used by
    /// `once`-mode — means a single sweep: all-down returns immediately and the
    /// caller maps it to exit 4. `Some(policy)`, used by loop and reactive
    /// daemons, re-runs the sweep with bounded jittered backoff so a transient
    /// host-model roll recovers without the daemon dying; it resumes the instant
    /// any endpoint half-opens healthy.
    alldown: Option<AllDownPolicy>,
    /// Edge-triggered all-down reachability reporter. The model loop runs in a
    /// CHILD process that owns this breaker state, and the supervisor has no
    /// model of its own and no live view of it — this callback is the only way
    /// the reachability reaches the supervisor. When set, `complete()` invokes
    /// it exactly ONCE per transition of the list's all-down state: on
    /// **entering** all-down (every breaker open, or the sweep exhausted) and on
    /// **recovering** (any endpoint usable again). The child turns that into an
    /// `AgentMsg::IntelHealth` sent upward. Firing on the edge rather than per
    /// call means the steady state costs one bool compare. The report carries
    /// transport and index ONLY — never a URL or credential. Nothing here
    /// touches the data path; it is a pure upward report. Defaults to `None`
    /// for a one-shot run with no supervisor listening.
    health_reporter: Option<Box<dyn Fn(IntelHealthReport)>>,
    /// Last all-down state observed by the reporter, so we only fire on a change.
    last_all_down: std::cell::Cell<bool>,
    /// The model asked when this one is unavailable, on its own connection
    /// (`intelligence.models.<n>.fallback`, RFC 0046). Asked per call rather
    /// than switched to for good: the next call tries this client first, and
    /// with its breakers open that costs no dial, while a breaker that has
    /// cooled half-opens and the primary is back the moment it answers.
    fallback: Option<Box<Fallback>>,
    /// This model's reasoning controls, when it is a reasoning model: set on
    /// every request it is asked, and on no other link's.
    reasoning: Option<crate::wire::intel::ReasoningAsk>,
    /// This model's configured temperature, sent on every request on it that
    /// names none; `None` sends none. The dialects still leave it out where
    /// the model refuses one.
    temperature: Option<f32>,
    /// Why this connection's credential could not be produced when the
    /// client was built: every call on it then fails with
    /// [`IntelError::Credential`], unsent.
    credential_error: Option<String>,
    /// The connection's `rate:` and the bucket it is kept under
    /// (`intelligence`, `intelligence:<name>`): every call waits for a token.
    rate: Option<(String, String)>,
}

/// The next link of a fallback chain: its client and the wire model it sends.
struct Fallback {
    client: IntelClient,
    model: String,
}

/// The edge-triggered intelligence-reachability report a child emits upward.
/// `active` is the bounded `(index, transport-scheme)` of the serving endpoint:
/// transport and index ONLY, never a URL, host, cid or credential, because this
/// crosses a process boundary into the supervisor's observable surface. It is
/// `None` on entering all-down, when nothing is serving.
pub struct IntelHealthReport {
    pub all_down: bool,
    pub active: Option<(usize, &'static str)>,
}

/// Bounded, jittered all-down backoff. A daemon re-arms the sweep up to
/// `max_retries` times, sleeping `base × 2^n` capped at `max` with per-attempt
/// jitter, before surfacing the terminal all-down. The bound matters: without
/// `max_retries` a permanently misconfigured endpoint would keep a daemon alive
/// and silent forever instead of failing visibly.
#[derive(Debug, Clone, Copy)]
pub struct AllDownPolicy {
    pub max_retries: u32,
    pub base: Duration,
    pub max: Duration,
}

impl Default for AllDownPolicy {
    fn default() -> AllDownPolicy {
        // 1s..30s jittered: fast enough to ride out a rolling model deploy,
        // slow enough that eight attempts do not hammer a dead provider.
        AllDownPolicy {
            max_retries: 8,
            base: Duration::from_secs(1),
            max: Duration::from_secs(30),
        }
    }
}

/// Per-endpoint dial transport, owned by [`super::endpoints`]. Intelligence is
/// **HTTPS-only**, so there is exactly one TCP shape: `tls: true` in production.
/// `tls: false` exists solely for the loopback dev/test carve-out that backs the
/// built-in mock LLM, and [`resolve`] rejects it for any non-loopback host —
/// the variant cannot be reached with a real remote address.
#[derive(Debug)]
pub enum Transport {
    Tcp { host: String, port: u16, tls: bool },
}

impl IntelClient {
    /// Build from explicit parts — the subagent path, driven by the spawn
    /// payload rather than the CLI `Config`. `uri` is the endpoint *list*, which
    /// may hold a single element. `default_token` is endpoint 1's resolved
    /// credential, used only when its own env override is unset; every later
    /// endpoint resolves its own `_<N>`-suffixed token instead of inheriting
    /// this one, so a fallback never dials with the primary's credential.
    pub fn from_parts(uri: &str, default_token: Option<String>) -> Result<IntelClient, IntelError> {
        Ok(Self::from_list(EndpointList::parse(uri, default_token)?))
    }

    /// A named provider's client: every endpoint dials with `token`, the
    /// provider's own; the environment's token overrides are the top-level
    /// connection's ([`EndpointList::parse_own`]).
    pub fn from_provider(uri: &str, token: Option<String>) -> Result<IntelClient, IntelError> {
        Ok(Self::from_list(EndpointList::parse_own(uri, token)?))
    }

    fn from_list(list: EndpointList) -> IntelClient {
        IntelClient {
            list: RefCell::new(list),
            // Generous per-call ceiling; the run deadline is the real bound.
            timeout: Duration::from_secs(120),
            deadline: Cell::new(None),
            trace: None,
            alldown: None,
            health_reporter: None,
            last_all_down: std::cell::Cell::new(false),
            fallback: None,
            reasoning: None,
            temperature: None,
            credential_error: None,
            rate: None,
        }
    }

    /// Pace every call on this client by `rate` (`<burst>/<per>`), kept in
    /// this process under `key`: a call waits for a token.
    pub fn with_rate(mut self, key: &str, rate: Option<String>) -> IntelClient {
        self.rate = rate.map(|r| (key.to_string(), r));
        self
    }

    /// Fail every call on this client, unsent, with `cause`: the credential
    /// its connection presents could not be produced. `None` leaves it be.
    pub fn with_credential_error(mut self, cause: Option<String>) -> IntelClient {
        self.credential_error = cause;
        self
    }

    /// Ask every request on this model with these reasoning controls.
    pub fn with_reasoning(
        mut self,
        reasoning: Option<crate::wire::intel::ReasoningAsk>,
    ) -> IntelClient {
        self.reasoning = reasoning;
        self
    }

    /// Send every request on this model that names no temperature with
    /// `temperature` — the model's configured one. `None` sends none.
    pub fn with_temperature(mut self, temperature: Option<f32>) -> IntelClient {
        self.temperature = temperature;
        self
    }

    /// Ask this connection's schema-bearing requests in the prompt alone
    /// (`structured_output: prompt`): no format reaches its endpoints. A
    /// fallback keeps its own connection's setting.
    pub fn with_structured_prompt(self, prompt: bool) -> IntelClient {
        if prompt {
            self.list.borrow_mut().set_structured_prompt(true);
        }
        self
    }

    /// The room a call on this model leaves for its thinking — 0 for a model
    /// that does not reason. The providers raise the output cap by it, so
    /// budget admission counts it with the completion cap.
    pub fn reasoning_budget(&self) -> u64 {
        self.reasoning.map_or(0, |r| r.budget_tokens())
    }

    /// The ceiling on one call; `None` keeps the default (120 s).
    pub fn with_timeout(mut self, timeout: Option<Duration>) -> IntelClient {
        if let Some(t) = timeout {
            self.timeout = t;
        }
        self
    }

    /// Ask `model` on `client` when this client's model is unavailable.
    /// Builder-style; a chain is built tail first.
    pub fn with_fallback(mut self, client: IntelClient, model: String) -> IntelClient {
        self.fallback = Some(Box::new(Fallback { client, model }));
        self
    }

    /// Attach the configured `intelligence.headers`, applied to every endpoint
    /// dial. Builder-style; call before use. An empty list leaves every endpoint
    /// with only the dialect's own headers.
    pub fn with_headers(self, headers: Vec<(String, String)>) -> IntelClient {
        if !headers.is_empty() {
            self.list.borrow_mut().set_extra_headers(headers);
        }
        self
    }

    /// Attach a per-request signer — AWS SigV4 — applied to every dial. The
    /// signature covers the method, host, request-target and body of the dial
    /// that is about to go out, so it is computed after the effective path is
    /// resolved rather than from the configured path. Builder-style; call before
    /// use.
    pub fn with_signer(
        self,
        signer: Option<std::sync::Arc<dyn crate::mcp::http::RequestSigner>>,
    ) -> IntelClient {
        if let Some(s) = signer {
            self.list.borrow_mut().set_signer(s);
        }
        self
    }

    /// Select the wire dialect from `intelligence.dialect`, applied to every
    /// endpoint in the list. `None` or an unrecognised value keeps the
    /// OpenAI-compatible default; config validation rejects unknown dialects
    /// earlier, so reaching here with one is not a user-visible path.
    /// Builder-style; call before use.
    pub fn with_dialect(self, dialect: Option<&str>) -> IntelClient {
        if let Some(p) = Provider::from_dialect(dialect)
            && p != Provider::OpenAiCompatible
        {
            self.list.borrow_mut().set_provider(p);
        }
        self
    }

    /// Install the edge-triggered all-down reachability reporter: the child
    /// wires this to send an `AgentMsg::IntelHealth` up to the supervisor on
    /// each all-down ENTER/EXIT transition. The callback fires only when the
    /// list's all-down state changes, never once per call, so a steady state
    /// emits nothing. It sits off the data path entirely — a client with no
    /// reporter selects and dials identically.
    pub fn set_health_reporter(&mut self, reporter: Box<dyn Fn(IntelHealthReport)>) {
        self.health_reporter = Some(reporter);
    }

    /// Stamp the trace of the unit of work these calls serve, so each
    /// completion carries a `traceparent` header and joins it.
    pub fn set_trace(&mut self, trace: Option<crate::obs::trace::TraceContext>) {
        if let Some(f) = &mut self.fallback {
            f.client.set_trace(trace.clone());
        }
        self.trace = trace;
    }

    /// Enable the all-endpoints-down backoff for a long-lived `loop` or
    /// `reactive` daemon: on all-down, re-arm the failover sweep with bounded
    /// jittered backoff instead of surfacing the terminal immediately.
    /// `once`-mode leaves this unset, so a single sweep leads to exit 4. The run
    /// deadline still bounds the total wait — backoff never extends it, so a
    /// daemon cannot outlive its deadline by retrying.
    ///
    /// With a fallback, the wait belongs to the last link: an unavailable
    /// model is handed to its fallback at once rather than retried first.
    pub fn enable_alldown_backoff(&mut self, policy: AllDownPolicy) {
        match &mut self.fallback {
            Some(f) => f.client.enable_alldown_backoff(policy),
            None => self.alldown = Some(policy),
        }
    }

    /// The number of configured endpoints; one means no fallback exists.
    pub fn endpoint_count(&self) -> usize {
        self.list.borrow().len()
    }

    /// The unit's trace, if stamped. A hot-swap or a degrade reads it to
    /// re-stamp the client it builds, so the trace survives a repoint unbroken.
    pub fn trace(&self) -> Option<&crate::obs::trace::TraceContext> {
        self.trace.as_ref()
    }

    /// Whether the all-endpoints-down backoff is enabled, which it is for a
    /// long-lived loop or reactive daemon. A hot-swap reads it so the rebuilt
    /// client preserves the daemon's resilience posture across a repoint rather
    /// than silently reverting to one-shot semantics.
    pub fn alldown_enabled(&self) -> bool {
        match &self.fallback {
            Some(f) => f.client.alldown_enabled(),
            None => self.alldown.is_some(),
        }
    }

    /// One completion round-trip, driven through the failover policy. Every
    /// error returned here feeds the exit-code path
    /// (`IntelError` → `LoopAbort::Intel` → exit 4).
    ///
    /// When all endpoints are down and the all-down backoff is enabled (loop and
    /// reactive daemons), the sweep is re-armed with bounded jittered backoff so
    /// a transient host-model roll recovers without killing the daemon;
    /// `once`-mode surfaces the terminal immediately and exits 4. A fatal auth
    /// failure (401/403) is NEVER backed off: it is a misconfiguration that
    /// retrying cannot repair, and retrying it would only delay the operator's
    /// signal.
    ///
    /// A model that is unavailable — every endpoint failed, or every breaker
    /// is open — is asked of its fallback, with the fallback's model; the
    /// response names the model that answered ([`Response::fallback`]).
    ///
    /// With a fallback, the reachability report covers the whole chain: the
    /// intelligence is down only when no model in it answered. A model whose
    /// connection is gone while its fallback serves is not an outage — and,
    /// reported as one, it held `/readyz` at 503 for as long as the model
    /// stayed gone, which is the case a fallback exists for.
    pub fn complete(&self, req: &Request) -> Result<Response, IntelError> {
        self.complete_until(req, self.deadline.get(), None)
    }

    /// [`Self::complete`], ended by `deadline` (a run's): a call in flight is
    /// cut off when the deadline passes, as the run is.
    pub fn complete_by(&self, req: &Request, deadline: Instant) -> Result<Response, IntelError> {
        self.complete_until(req, Some(deadline), None)
    }

    /// [`Self::complete_by`], sent as the span `call` — a child of the unit's,
    /// which the caller records as the call's `chat` span — so the span the
    /// provider sees as its parent is the one agentd exports.
    pub fn complete_in(
        &self,
        req: &Request,
        deadline: Option<Instant>,
        call: &crate::obs::trace::TraceContext,
    ) -> Result<Response, IntelError> {
        self.complete_until(req, deadline.or(self.deadline.get()), Some(call))
    }

    /// [`Self::complete`] for one of the supervisor's own model calls — a
    /// judge's, the goal check's: sent as a span of `unit`'s and recorded as
    /// the call's `chat` span.
    pub fn complete_recorded(
        &self,
        req: &Request,
        unit: Option<&crate::obs::trace::TraceContext>,
    ) -> Result<Response, IntelError> {
        let call = unit.map(crate::obs::trace::TraceContext::child);
        let start = crate::obs::otel::now_unix_nanos();
        let out = self.complete_until(req, self.deadline.get(), call.as_ref());
        let (input, output) = out
            .as_ref()
            .map_or((0, 0), |r| (r.usage.input_tokens, r.usage.output_tokens));
        crate::obs::otel::chat_span(call.as_ref(), &req.model, input, output, out.is_ok(), start);
        out
    }

    /// One completion, sent as the span `call`, else as a span of its own
    /// under the unit's. Every attempt it makes — a retry, a failover to
    /// another endpoint, the fallback model — sends that one span: it is one
    /// call.
    fn complete_until(
        &self,
        req: &Request,
        deadline: Option<Instant>,
        call: Option<&crate::obs::trace::TraceContext>,
    ) -> Result<Response, IntelError> {
        let minted = call
            .is_none()
            .then(|| {
                self.trace
                    .as_ref()
                    .map(crate::obs::trace::TraceContext::child)
            })
            .flatten();
        let call = call.or(minted.as_ref());
        let before = self.deadline.replace(deadline);
        let outcome = self.complete_chain(req, call);
        self.deadline.set(before);
        outcome
    }

    fn complete_chain(
        &self,
        req: &Request,
        call: Option<&crate::obs::trace::TraceContext>,
    ) -> Result<Response, IntelError> {
        let Some(f) = &self.fallback else {
            return self.complete_here(req, call);
        };
        let outcome = match self.complete_here(req, call) {
            Err(e) if unavailable(&e) => {
                let mut next = req.clone();
                next.model = f.model.clone();
                // The fallback is its own model, with its own controls.
                next.reasoning = None;
                next.temperature = None;
                f.client
                    .complete_until(&next, self.deadline.get(), call)
                    .map(|mut resp| {
                        resp.fallback.get_or_insert_with(|| f.model.clone());
                        resp
                    })
            }
            outcome => outcome,
        };
        let all_down = outcome.is_err() && self.list.borrow().all_down();
        self.report_health(all_down);
        outcome
    }

    /// Tell the supervisor of an all-down transition, and only of one, so it
    /// latches the child's reachability and the steady state pays a bool
    /// compare. Carries transport and index only — never a URL or secret.
    fn report_health(&self, all_down: bool) {
        if let Some(report) = &self.health_reporter
            && self.last_all_down.replace(all_down) != all_down
        {
            let list = self.list.borrow();
            let active = (!all_down).then(|| list.active_identity());
            report(IntelHealthReport { all_down, active });
        }
    }

    /// One completion on this client's own endpoints.
    fn complete_here(
        &self,
        req: &Request,
        call: Option<&crate::obs::trace::TraceContext>,
    ) -> Result<Response, IntelError> {
        // This model's own controls, under what the call names itself.
        let owned;
        let add_reasoning = self.reasoning.is_some() && req.reasoning.is_none();
        let add_temperature = self.temperature.is_some() && req.temperature.is_none();
        let req = if add_reasoning || add_temperature {
            let mut with = req.clone();
            if add_reasoning {
                with.reasoning = self.reasoning;
            }
            if add_temperature {
                with.temperature = self.temperature;
            }
            owned = with;
            &owned
        } else {
            req
        };
        // One model call. A no-op when metrics are not enabled.
        crate::obs::metrics::record_intel_call();
        if let Some(cause) = &self.credential_error {
            let e = IntelError::Credential(cause.clone());
            crate::obs::metrics::record_intel_error(error_reason(&e));
            return Err(e);
        }
        if let Some((key, rate)) = &self.rate {
            crate::mcp::pace::wait_rated(key, "intelligence rate", rate);
        }

        let mut attempt: u32 = 0;
        loop {
            // A run's deadline bounds every endpoint's attempt; once it has
            // passed nothing more is dialed.
            let deadline = self.deadline.get();
            failover::bounded(self.timeout, deadline)?;
            let sweep = {
                let mut list = self.list.borrow_mut();
                failover::complete_resilient(&mut list, req, self.timeout, deadline, call)
            };

            // `set_intel_up` reflects the active endpoint's reachability (in rotation).
            {
                let list = self.list.borrow();
                let all_down = list.all_down();
                let active_up = list.ep(list.active()).health.is_up();
                crate::obs::metrics::set_intel_up(active_up && !all_down);
            }
            // Upward report, per sweep, so a daemon backing off reports the
            // outage while it waits. With a fallback, the chain reports once
            // it is done ([`Self::complete`]).
            if self.fallback.is_none() {
                let all_down = self.list.borrow().all_down();
                self.report_health(all_down);
            }

            match sweep.outcome {
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    crate::obs::metrics::record_intel_error(error_reason(&e));
                    // Back off and re-arm only when all four hold: the list is
                    // all-down, a daemon backoff policy is installed, the cause
                    // is not an auth failure, and there is no fallback model to
                    // ask instead. Anything else — a fatal class, no policy, an
                    // exhausted retry budget, a fallback — surfaces to the
                    // caller now.
                    let backoff = match (&self.alldown, &e) {
                        (Some(p), IntelError::AllEndpointsDown(cause))
                            if self.fallback.is_none()
                                && !cause.as_deref().is_some_and(failover::is_auth)
                                && attempt < p.max_retries =>
                        {
                            *p
                        }
                        _ => return Err(e),
                    };
                    let delay = backoff_delay(&backoff, attempt);
                    if self
                        .deadline
                        .get()
                        .is_some_and(|d| Instant::now() + delay >= d)
                    {
                        return Err(e);
                    }
                    attempt += 1;
                    std::thread::sleep(delay);
                    // Loop: the next sweep promotes any elapsed-cooldown breaker to
                    // half-open and resumes the instant an endpoint recovers.
                }
            }
        }
    }
}

/// Whether `e` says the model cannot be reached at all — every endpoint
/// failed or is broken open, or the dial itself failed — which is when a
/// fallback model is asked. An auth failure is not unavailability: it is a
/// misconfiguration a different model would only hide.
fn unavailable(e: &IntelError) -> bool {
    match e {
        IntelError::AllEndpointsDown(cause) => !cause.as_deref().is_some_and(failover::is_auth),
        IntelError::Transport(_) => true,
        _ => false,
    }
}

/// The jittered backoff delay for all-down retry `attempt`: the exponential
/// `base × 2^attempt` capped at `max`, then ±25% jitter. Jitter keeps a fleet of
/// agents that lost the same provider from re-dialling in lockstep. The PRNG is
/// a clock-seeded splitmix64 step rather than a `rand` dependency, because the
/// crate's dependency count is a deliberate constraint and backoff jitter has no
/// cryptographic requirement.
fn backoff_delay(policy: &AllDownPolicy, attempt: u32) -> Duration {
    let shift = attempt.min(20);
    let scaled = policy.base.saturating_mul(1u32 << shift).min(policy.max);
    let ms = scaled.as_millis() as u64;
    // ±25% jitter, drawn from a clock-seeded splitmix64 step.
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ (attempt as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    // Map z → [-25%, +25%] of ms: window width is ms/2 (rounded up).
    let lo = ms.saturating_sub(ms / 4);
    let window = (ms / 2) + 1;
    Duration::from_millis(lo + z % window)
}

/// Map an [`IntelError`] to the `agentd_intel_errors_total{reason}` label
/// domain. That domain is frozen at `unreachable`, `auth`, `timeout`, `5xx` and
/// `other`: adding a label value would silently break every dashboard and alert
/// built on it, so a new error class must fold into one of these five.
fn error_reason(e: &IntelError) -> &'static str {
    match e {
        IntelError::Transport(io) => match io.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "timeout",
            _ => "unreachable",
        },
        IntelError::Http(401 | 403, _) | IntelError::Credential(_) => "auth",
        IntelError::Http(c, _) if (500..600).contains(c) => "5xx",
        IntelError::Http(_, _) => "other",
        IntelError::Parse(_) | IntelError::Unsupported(_) => "other",
        // All-down classifies by its underlying cause when present.
        IntelError::AllEndpointsDown(Some(cause)) => error_reason(cause),
        IntelError::AllEndpointsDown(None) => "unreachable",
    }
}

/// Parse one intelligence URI element into (transport, http-path, host-header).
/// Shared by [`super::endpoints`], the list parser. The transport is HTTPS-only:
/// `https://host[:port][/path]`. Plaintext `http://` is admitted ONLY for a
/// loopback host, the dev/test carve-out that lets the built-in mock LLM be
/// dialled. Everything else — `unix:`, `vsock:`, non-loopback `http://` — is
/// rejected. This function is the single chokepoint that every construction
/// path flows through (CLI config, spawn payload, hot reload), which is what
/// makes the HTTPS rule impossible to bypass by picking another entry point.
pub(super) fn resolve(
    uri: &str,
    provider: Provider,
) -> Result<(Transport, String, String), IntelError> {
    // `mock:<script>` — the offline dev endpoint: spawns the built-in mock
    // LLM in-process and dials it over loopback. Debug builds always carry it;
    // release only under `--features mock-models`, so a production binary
    // has no way to be pointed at fake intelligence.
    #[cfg(any(feature = "mock-models", debug_assertions))]
    if let Some(script) = uri.strip_prefix("mock:") {
        let addr = super::mock::inprocess(script).map_err(IntelError::Unsupported)?;
        return resolve(&format!("http://{addr}"), provider);
    }
    #[cfg(not(any(feature = "mock-models", debug_assertions)))]
    if uri.starts_with("mock:") {
        return Err(IntelError::Unsupported(
            "mock: intelligence needs a build with --features mock-models".into(),
        ));
    }
    let url = Url::parse(uri).map_err(|_| {
        IntelError::Unsupported(format!(
            "intelligence endpoint must be https://host[:port][/path] (got: {uri})"
        ))
    })?;
    let tls = url.is_tls();
    if !tls && !crate::net::http::is_loopback_host(&url.host) {
        return Err(IntelError::Unsupported(format!(
            "plaintext http:// intelligence is allowed for loopback only (dev); use https:// (got: {uri})"
        )));
    }
    let http_path = if url.path == "/" {
        provider.default_path().to_string()
    } else {
        url.path.clone()
    };
    let host_header = url.host_header();
    Ok((
        Transport::Tcp {
            host: url.host,
            port: url.port,
            tls,
        },
        http_path,
        host_header,
    ))
}

impl Transport {
    pub(super) fn connect(&self, timeout: Duration) -> Result<Box<dyn Stream>, IntelError> {
        use crate::net::http;
        match self {
            Transport::Tcp {
                host,
                port,
                tls: false,
            } => Ok(Box::new(http::connect_tcp(host, *port, timeout)?)),
            Transport::Tcp {
                host,
                port,
                tls: true,
            } => connect_tls(host, *port, timeout),
        }
    }
}

#[cfg(feature = "tls")]
fn connect_tls(host: &str, port: u16, timeout: Duration) -> Result<Box<dyn Stream>, IntelError> {
    let tcp = crate::net::http::connect_tcp(host, port, timeout)?;
    Ok(Box::new(
        // Server-authenticated TLS: the endpoint's certificate is verified, but
        // no client identity is presented. Intelligence endpoints authenticate
        // agentd by bearer token or SigV4, not by client certificate.
        crate::net::tls::connect(tcp, host, None).map_err(IntelError::Transport)?,
    ))
}

#[cfg(not(feature = "tls"))]
fn connect_tls(_host: &str, _port: u16, _timeout: Duration) -> Result<Box<dyn Stream>, IntelError> {
    Err(IntelError::Unsupported(
        "https:// intelligence requires building with --features tls".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_rejects_non_https_transports() {
        // HTTPS-only: unix: and vsock: targets are rejected at the single
        // resolve() chokepoint rather than being feature-gated away.
        for uri in ["unix:/run/intel.sock", "vsock:2:8080", "not-a-url"] {
            let err = resolve(uri, Provider::OpenAiCompatible).unwrap_err();
            assert!(
                matches!(err, IntelError::Unsupported(_)),
                "{uri} must be rejected, got: {err:?}"
            );
        }
    }

    #[test]
    fn resolve_allows_plaintext_http_for_loopback_only() {
        // The dev/test carve-out: the built-in mock LLM binds 127.0.0.1.
        for uri in [
            "http://127.0.0.1:8080",
            "http://localhost:8080",
            "http://[::1]:8080",
        ] {
            let (t, _p, _h) = resolve(uri, Provider::OpenAiCompatible).unwrap();
            assert!(matches!(t, Transport::Tcp { tls: false, .. }), "{uri}");
        }
        let err = resolve("http://intel.example:8080", Provider::OpenAiCompatible).unwrap_err();
        assert!(
            matches!(err, IntelError::Unsupported(m) if m.contains("loopback")),
            "non-loopback plaintext must be rejected"
        );
    }

    #[test]
    fn resolve_https_full_url() {
        let (t, path, host) = resolve(
            "https://api.openai.com/v1/chat/completions",
            Provider::OpenAiCompatible,
        )
        .unwrap();
        assert!(matches!(
            t,
            Transport::Tcp {
                tls: true,
                port: 443,
                ..
            }
        ));
        assert_eq!(path, "/v1/chat/completions");
        assert_eq!(host, "api.openai.com");
    }

    #[test]
    fn resolve_https_host_only_uses_default_path() {
        let (_t, path, _host) =
            resolve("https://gateway.local", Provider::OpenAiCompatible).unwrap();
        assert_eq!(path, "/v1/chat/completions");
    }

    #[test]
    fn single_endpoint_client_builds() {
        let c = IntelClient::from_parts("https://intel.example", None).unwrap();
        assert_eq!(c.endpoint_count(), 1);
    }

    #[test]
    fn comma_list_client_builds_with_all_endpoints() {
        let c = IntelClient::from_parts(
            "https://a.example,https://b.example,https://c.example",
            None,
        )
        .unwrap();
        assert_eq!(c.endpoint_count(), 3);
    }

    #[test]
    fn all_endpoints_down_maps_to_unreachable_reason() {
        // The all-down terminal classifies by its underlying cause.
        let cause = Box::new(IntelError::Http(503, "x".into()));
        assert_eq!(
            error_reason(&IntelError::AllEndpointsDown(Some(cause))),
            "5xx"
        );
        assert_eq!(
            error_reason(&IntelError::AllEndpointsDown(None)),
            "unreachable"
        );
        assert_eq!(error_reason(&IntelError::Http(401, "x".into())), "auth");
    }

    /// A credential that cannot be produced fails the call before any dial,
    /// as an auth failure: the endpoint is never reached, its breaker is not
    /// charged, and no fallback model is asked in its place.
    #[test]
    fn a_call_whose_credential_cannot_be_produced_is_not_sent() {
        struct NoCredential;
        impl crate::mcp::http::RequestSigner for NoCredential {
            fn sign(
                &self,
                _: &str,
                _: &str,
                _: &str,
                _: &[u8],
            ) -> Result<Vec<(String, String)>, String> {
                Err("intelligence: aws: AWS_ACCESS_KEY_ID is not set".into())
            }
        }
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let uri = format!("http://{}", l.local_addr().unwrap());
        let dials = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&dials);
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                drop(c);
            }
        });
        let req = Request {
            model: "m".into(),
            messages: vec![crate::wire::intel::Message::User("hi".into())],
            tools: vec![],
            max_tokens: 16,
            temperature: Some(0.0),
            decision: None,
            reasoning: None,
            output_schema: None,
        };
        let backup = IntelClient::from_parts("mock:final", None).unwrap();
        let signed = IntelClient::from_parts(&uri, None)
            .unwrap()
            .with_signer(Some(std::sync::Arc::new(NoCredential)))
            .with_fallback(backup, "m-backup".into());
        let carried = IntelClient::from_parts(&uri, None)
            .unwrap()
            .with_credential_error(Some(
                "intelligence: no cached credential — run `agentd --login intelligence`".into(),
            ));
        for (client, cause) in [
            (&signed, "AWS_ACCESS_KEY_ID is not set"),
            (&carried, "run `agentd --login intelligence`"),
        ] {
            for _ in 0..3 {
                let e = client.complete(&req).unwrap_err();
                assert!(matches!(&e, IntelError::Credential(_)), "{e:?}");
                assert!(e.to_string().contains(cause), "{e}");
                assert!(failover::is_auth(&e) && !unavailable(&e));
                assert_eq!(error_reason(&e), "auth");
            }
            assert!(!client.list.borrow().all_down(), "no breaker is charged");
        }
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(dials.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A model whose connection is gone while its fallback answers is not an
    /// outage: the chain reports all-down only when no model in it answered.
    #[test]
    fn a_fallback_that_answers_keeps_the_chain_reachable() {
        use std::cell::RefCell;
        use std::rc::Rc;
        let backup = IntelClient::from_parts("mock:final", None).unwrap();
        let mut chain = IntelClient::from_parts("http://127.0.0.1:9", None)
            .unwrap()
            .with_fallback(backup, "m-backup".into());
        let reports: Rc<RefCell<Vec<bool>>> = Rc::default();
        let seen = Rc::clone(&reports);
        chain.set_health_reporter(Box::new(move |r| seen.borrow_mut().push(r.all_down)));
        let req = Request {
            model: "m-main".into(),
            messages: vec![crate::wire::intel::Message::User("hi".into())],
            tools: vec![],
            max_tokens: 16,
            temperature: Some(0.0),
            decision: None,
            reasoning: None,
            output_schema: None,
        };
        // Past the breaker's threshold, so the dead model is broken open.
        for _ in 0..4 {
            let resp = chain.complete(&req).unwrap();
            assert_eq!(resp.fallback.as_deref(), Some("m-backup"));
        }
        assert!(
            chain.list.borrow().all_down(),
            "the dead model is broken open"
        );
        assert!(!reports.borrow().contains(&true), "{:?}", reports.borrow());
    }

    /// A model's reasoning controls are its own: its fallback is asked
    /// without them, as the model it is.
    #[test]
    fn a_fallback_is_not_asked_with_the_head_models_reasoning() {
        let play = std::env::temp_dir().join(format!(
            "agentd-client-reasoning-{}.json",
            std::process::id()
        ));
        std::fs::write(
            &play,
            r#"{"turns": [{"content": "clean"}], "match": [{"when_contains": "reasoning_effort", "content": "leaked"}]}"#,
        )
        .unwrap();
        let backup =
            IntelClient::from_parts(&format!("mock:file:{}", play.display()), None).unwrap();
        let chain = IntelClient::from_parts("http://127.0.0.1:9", None)
            .unwrap()
            .with_reasoning(Some(crate::wire::intel::ReasoningAsk {
                effort: crate::wire::intel::Effort::High,
                budget: None,
            }))
            .with_fallback(backup, "m-backup".into());
        // Budget admission counts the head's thinking room.
        assert_eq!(chain.reasoning_budget(), 24576);
        let req = Request {
            model: "m-main".into(),
            messages: vec![crate::wire::intel::Message::User("hi".into())],
            max_tokens: 16,
            ..Default::default()
        };
        let resp = chain.complete(&req).unwrap();
        assert_eq!(resp.text.as_deref(), Some("clean"));
        let _ = std::fs::remove_file(&play);
    }

    #[test]
    fn trace_header_propagates_to_endpoint_dialect() {
        // Construction does not connect; we only assert the trace id is held and
        // would be applied per endpoint (the per-endpoint dial appends it).
        let mut c = IntelClient::from_parts("https://intel.example", None).unwrap();
        assert!(c.trace.is_none());
        c.set_trace(Some(crate::obs::trace::TraceContext::mint()));
        assert!(c.trace.is_some());
    }
}
