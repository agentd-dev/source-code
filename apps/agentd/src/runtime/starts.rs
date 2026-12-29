// SPDX-License-Identifier: AGPL-3.0-only
//! **Start nodes** are a workflow's triggers: beyond `once`
//! and `manual`, the long-lived start kinds fire runs while the instance lives
//! — `loop` (re-run on completion, `interval`/`until`/`max_iterations`/
//! `backoff`), `schedule` (cron / `every` / `at`), `subscribe` (an MCP
//! resource update, notify-then-read, `debounce_ms`/`filter`/`window`),
//! `signal` (a named signal), `event` (an internal lifecycle event), and `a2a`
//! (a principal's message routed here). A `subscribe` start has no `claim` or
//! `shard`: agentd holds no lease and partitions no work — exactly-one-owner
//! across a fleet belongs to whatever the work comes FROM, because only that
//! can hand an item to somebody else when a holder dies (see
//! `docs/scaling.md`). Start-node state (last fired, iteration, missed,
//! next deadline, debounce) is durable in the manifest, so a restart resumes
//! the schedule rather than restarting it.

use super::events::kinds;
use super::reactor::Runtime;
use crate::engine::model::Step;
use crate::engine::run::RunStatus;
use crate::obs::trace::TraceContext;
use crate::state::now_ms;
use serde_json::{Map, Value, json};

/// `(workflow, node, kind, spec)` — a start node identity + its config.
type StartSpec = (String, String, String, Map<String, Value>);

/// What became of one start firing.
///
/// Most starts fire once per occurrence and have nothing to do with the
/// answer: a shed schedule is skipped and the next tick of the clock is a new
/// occurrence. A durable stream consumer is different — the event it offered
/// is still on the stream, and moving its offset past an event that never
/// became a run loses that event for good. So the outcome is returned, and
/// the consumer decides with [`Admission::consumed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    /// The start event is in the durable inbox: a run will start.
    Accepted,
    /// Resource pressure refused new work.
    Shed,
    /// A §7.7 freshness freeze refused new work.
    Frozen,
    /// The inbox write-ahead failed, so nothing durable records the firing.
    InboxFailed,
    /// The `inputs` mapping did not render against this payload. Offering
    /// the same payload again would fail the same way.
    InputsInvalid,
    /// The start event is larger than `store.max_value_bytes`, so the inbox
    /// refused it before trying the store. Like [`Self::InputsInvalid`],
    /// offering it again fails the same way.
    TooLarge,
}

impl Admission {
    /// Whether a durable consumer may move past what it offered: it fired, or
    /// it can never fire and was discarded with a line naming it. Every other
    /// outcome is temporary, and the event is offered again later.
    pub(crate) fn consumed(self) -> bool {
        matches!(
            self,
            Admission::Accepted | Admission::InputsInvalid | Admission::TooLarge
        )
    }
}

impl Runtime {
    /// The manifest key for a start node's state.
    pub(super) fn start_key(workflow: &str, node: &str) -> String {
        format!("{workflow}.{node}")
    }

    /// Read a start node's durable state.
    pub(crate) fn start_state_pub(&self, workflow: &str, node: &str) -> Value {
        self.start_state(workflow, node)
    }
    pub(crate) fn set_start_state_pub(&mut self, workflow: &str, node: &str, state: Value) {
        self.set_start_state(workflow, node, state)
    }

    fn start_state(&self, workflow: &str, node: &str) -> Value {
        let key = Self::start_key(workflow, node);
        self.durable
            .with_manifest(|m| m.starts.get(&key).cloned())
            .unwrap_or(json!({}))
    }

    /// Update a start node's durable state.
    fn set_start_state(&mut self, workflow: &str, node: &str, state: Value) {
        let key = Self::start_key(workflow, node);
        self.durable.manifest_update(|m| {
            m.starts.insert(key, state);
        });
    }

    /// Arm the long-lived start nodes at boot/restore (called by `arm_workflows`
    /// after the `once` handling). Schedules the first deadline for `loop`/
    /// `schedule` and subscribes `subscribe` resources.
    pub(crate) fn arm_long_lived_starts(&mut self) {
        // Boot's last pass over restored state before the loop starts ticking —
        // and the only one that is NOT also a hot-reload path, so the timer
        // repair (a run restored with a suspended step whose timer is gone)
        // rides here rather than re-running on every reload.
        self.repair_orphaned_timer_waits();
        let all: Vec<String> = self.workflows.keys().cloned().collect();
        self.arm_long_lived_starts_of(&all, &[]);
    }

    /// Arm the long-lived starts of the workflows named: every one at boot,
    /// and on a reload the ones it added or replaced. A reload that armed
    /// nothing left a workflow it added with a `schedule` that never fired,
    /// and a replaced one's `subscribe` unsubscribed by its retirement; an
    /// unchanged one is armed already, and arming it again would subscribe
    /// its resources twice.
    ///
    /// `keep` names the `(workflow, node)` schedules a reload replaced with
    /// the same spec: their deadline stands. Re-armed from now, an edit to an
    /// unrelated step of an `every: 24h` workflow postponed its next run by a
    /// day, one edited more often than its period never ran, and an unfired
    /// one-shot `at:` moved back on every edit.
    pub(crate) fn arm_long_lived_starts_of(&mut self, names: &[String], keep: &[(String, String)]) {
        let specs: Vec<StartSpec> = self
            .workflows
            .values()
            .filter(|w| w.armed && names.contains(&w.name))
            .flat_map(|w| {
                w.start_steps()
                    .into_iter()
                    .map(|s| (w.name.clone(), s.id.clone(), s.kind.clone(), s.spec.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();
        for (workflow, node, kind, spec) in specs {
            match kind.as_str() {
                "schedule" => {
                    let kept = keep.iter().any(|(w, n)| *w == workflow && *n == node)
                        && self.start_state(&workflow, &node)["next_ms"].is_u64();
                    if !kept {
                        self.arm_schedule(&workflow, &node, &spec);
                    }
                }
                "loop" => {
                    // A loop fires its first run immediately unless one is live.
                    let live = self
                        .runs
                        .values()
                        .any(|r| r.workflow == workflow && !r.status.is_terminal());
                    let iteration = self.start_state(&workflow, &node)["iteration"]
                        .as_u64()
                        .unwrap_or(0);
                    let max = spec.get("max_iterations").and_then(Value::as_u64);
                    if !live && max.is_none_or(|m| iteration < m) {
                        let delay = spec
                            .get("delay")
                            .and_then(Value::as_str)
                            .and_then(|d| crate::config::parse_duration(d).ok());
                        match delay {
                            Some(d) if !d.is_zero() => self.set_start_state(&workflow, &node, json!({"iteration": iteration, "next_ms": now_ms() + d.as_millis() as u64})),
                            _ => {
                                self.fire_start(&workflow, &node, &spec, json!({"iteration": iteration}), "loop");
                            }
                        }
                    }
                }
                "subscribe" => self.arm_subscribe(&workflow, &node, &spec, None),
                _ => {}
            }
        }
    }

    fn arm_schedule(&mut self, workflow: &str, node: &str, spec: &Map<String, Value>) {
        let st = self.start_state(workflow, node);
        let at_fired = st["at_fired"].as_bool().unwrap_or(false);
        let next = self.next_schedule_ms(spec, now_ms(), at_fired);
        if let Some(next) = next {
            let mut st = st;
            st["next_ms"] = json!(next);
            self.set_start_state(workflow, node, st);
            self.log.info(
                "start.schedule.armed",
                json!({"workflow": workflow, "node": node, "next_ms": next}),
            );
        } else if at_fired {
            // The one-shot `at` was consumed in an earlier process lifetime:
            // there is nothing to arm, and nothing wrong either.
            self.log.info(
                "start.schedule.done",
                json!({"workflow": workflow, "node": node, "note": "one-shot `at` already fired"}),
            );
        } else {
            self.log.warn(
                "start.schedule.invalid",
                json!({"workflow": workflow, "node": node, "note": "no cron/every"}),
            );
        }
    }

    /// The next fire time (ms) for a `schedule` start node. `at_fired` is the
    /// durable "the one-shot `at` has already gone off" flag: once set, `at` is
    /// out of the running and only a recurrence (`every`/`cron`) can arm again.
    fn next_schedule_ms(
        &self,
        spec: &Map<String, Value>,
        after_ms: u64,
        at_fired: bool,
    ) -> Option<u64> {
        if let Some(every) = spec
            .get("every")
            .and_then(Value::as_str)
            .and_then(|e| crate::config::parse_duration(e).ok())
        {
            return Some(after_ms + every.as_millis() as u64);
        }
        if let Some(at) = spec
            .get("at")
            .and_then(Value::as_str)
            .filter(|_| !at_fired)
            .and_then(|a| crate::config::parse_duration(a).ok())
        {
            // `at` (a one-shot delay) — fire once after the delay, then never
            // again: it is consumed by its own firing (see `poll_starts`).
            return Some(now_ms() + at.as_millis() as u64);
        }
        #[cfg(feature = "cron")]
        if let Some(cron) = spec.get("cron").and_then(Value::as_str) {
            return crate::triggers::timer::CronExpr::parse(cron)
                .ok()
                .and_then(|c| c.next_after(after_ms / 1000))
                .map(|s| s * 1000);
        }
        None
    }

    /// Subscribe a `subscribe` start's resource. `reason` says why it is
    /// asked again (`reload`, `session_lost`, `retry`); `None` is its first
    /// arm.
    ///
    /// Bounded by the management timeout, with a heartbeat after: a reload,
    /// a re-dial and a retry all come here from the loop. A failure that may
    /// pass is asked again on a backoff (`retry_subscribe`) — said once and
    /// left, the start never fired again.
    fn arm_subscribe(
        &mut self,
        workflow: &str,
        node: &str,
        spec: &Map<String, Value>,
        reason: Option<&str>,
    ) {
        let server = spec.get("server").and_then(Value::as_str).unwrap_or("");
        let uri = spec.get("uri").and_then(Value::as_str).unwrap_or("");
        let Some(c) = self.mcp.get(server).cloned() else {
            // An on-use server is dialed now; its join arms the starts on it.
            if self.want_server(server) {
                return;
            }
            self.log.warn(
                "start.subscribe.no_server",
                json!({"workflow": workflow, "node": node, "server": server}),
            );
            return;
        };
        let subscribed = c.subscribe_within(uri, crate::obs::health::management_timeout());
        crate::obs::health::tick();
        match subscribed {
            Ok(()) => {
                let mut armed =
                    json!({"workflow": workflow, "node": node, "server": server, "uri": uri});
                if let Some(r) = reason {
                    armed["reason"] = json!(r);
                }
                self.log.info("start.subscribe.armed", armed)
            }
            // The server offers no subscriptions: this start can never
            // fire. Said at error level and by its own name, because it is
            // a configuration that cannot work, not a server that failed.
            Err(e @ crate::mcp::client::McpError::Capability(_)) => self.log.error(
                "start.subscribe.unsupported",
                json!({"workflow": workflow, "node": node, "server": server, "uri": uri, "err": e.to_string()}),
            ),
            Err(e) => {
                self.log.warn(
                    "start.subscribe.fail",
                    json!({"workflow": workflow, "node": node, "server": server, "uri": uri, "err": e.to_string()}),
                );
                self.retry_subscribe(server, uri);
            }
        }
    }

    /// Subscribe again, on a connection a reload dialed, what an owner wants
    /// there: the `subscribe` starts of the armed workflows not in `skip`
    /// (those were just armed on it) and the resources suspended
    /// `wait on: resource` steps wait on. `servers` are the ones the reload
    /// dialed — in place of a running connection, or for the first time —
    /// and the ones it dropped, whose waits fail or stay parked by the rule
    /// boot applies. A subscription lives on its connection, so the old one
    /// took them with it — and the start that never fired again, or the wait
    /// that never resolved, said nothing.
    pub(crate) fn resubscribe_on(&mut self, servers: &[String], skip: &[String]) {
        if servers.is_empty() {
            return;
        }
        self.resubscribe_where(&|s, _| servers.iter().any(|x| x == s), skip, "reload");
    }

    /// The starts and waits half of every restore — a reload's, a re-dial's,
    /// a retry's — for the `(server, uri)` pairs `wanted` takes. The waits go
    /// through `resubscribe_waits`, the one path boot takes for a restored
    /// wait.
    pub(crate) fn resubscribe_where(
        &mut self,
        wanted: &dyn Fn(&str, &str) -> bool,
        skip: &[String],
        reason: &str,
    ) {
        let starts: Vec<StartSpec> = self
            .workflows
            .values()
            .filter(|w| w.armed && !skip.contains(&w.name))
            .flat_map(|w| {
                w.start_steps()
                    .into_iter()
                    .filter(|s| {
                        s.kind == "subscribe"
                            && wanted(
                                s.field_str("server").unwrap_or(""),
                                s.field_str("uri").unwrap_or(""),
                            )
                    })
                    .map(|s| (w.name.clone(), s.id.clone(), s.kind.clone(), s.spec.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();
        for (workflow, node, _, spec) in starts {
            self.arm_subscribe(&workflow, &node, &spec, Some(reason));
        }
        self.resubscribe_waits(wanted, reason);
    }

    /// Every tick: fire due `schedule`/`loop` starts and flush debounced
    /// `subscribe` firings.
    pub(crate) fn poll_starts(&mut self) {
        let now = now_ms();
        let due: Vec<StartSpec> = self
            .workflows
            .values()
            .filter(|w| w.armed)
            .flat_map(|w| {
                w.start_steps()
                    .into_iter()
                    .filter(|s| matches!(s.kind.as_str(), "schedule" | "loop" | "subscribe"))
                    .map(|s| (w.name.clone(), s.id.clone(), s.kind.clone(), s.spec.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();
        for (workflow, node, kind, spec) in due {
            let st = self.start_state(&workflow, &node);
            match kind.as_str() {
                "schedule" => {
                    if let Some(next) = st["next_ms"].as_u64()
                        && now >= next
                    {
                        // A one-shot `at:` is CONSUMED by this firing. The flag
                        // is durable in the start state (not an in-memory one)
                        // because a restart re-arms from that state: without it
                        // every tick past the instant would re-arm `now + at`,
                        // and a workflow the operator asked to run once at
                        // 03:00 would run continuously from 03:00 on. A `cron`
                        // alongside `at` still takes over from here — `at` is
                        // then just the first occurrence.
                        let at_fired =
                            st["at_fired"].as_bool().unwrap_or(false) || spec.contains_key("at");
                        self.fire_start(
                            &workflow,
                            &node,
                            &spec,
                            json!({"scheduled_for": next}),
                            "schedule",
                        );
                        // Arm the following occurrence (fire once, skip missed).
                        let following = self.next_schedule_ms(&spec, now, at_fired);
                        let mut st = self.start_state(&workflow, &node);
                        match following {
                            Some(n) => st["next_ms"] = json!(n),
                            None => {
                                st.as_object_mut().map(|o| o.remove("next_ms"));
                            }
                        }
                        if at_fired {
                            st["at_fired"] = json!(true);
                        }
                        st["last_fired"] = json!(now);
                        self.set_start_state(&workflow, &node, st);
                    }
                }
                "loop" => {
                    let live = self
                        .runs
                        .values()
                        .any(|r| r.workflow == workflow && !r.status.is_terminal());
                    if !live
                        && let Some(next) = st["next_ms"].as_u64()
                        && now >= next
                    {
                        // Consume the armed deadline: only on_loop_run_finished
                        // re-arms (after the `until`/`max` check).
                        let mut st2 = self.start_state(&workflow, &node);
                        st2.as_object_mut().map(|o| o.remove("next_ms"));
                        self.set_start_state(&workflow, &node, st2);
                        let iteration = st["iteration"].as_u64().unwrap_or(0);
                        let max = spec.get("max_iterations").and_then(Value::as_u64);
                        if max.is_none_or(|m| iteration < m) {
                            self.fire_start(
                                &workflow,
                                &node,
                                &spec,
                                json!({"iteration": iteration}),
                                "loop",
                            );
                        }
                    }
                }
                "subscribe" => {
                    // A debounced firing whose window elapsed.
                    if let Some(fire_at) = st["debounce_until"].as_u64()
                        && now >= fire_at
                    {
                        let mut payload = st["pending_payload"].clone();
                        // The sample ring may have grown since the payload was
                        // coalesced — deliver the ring as of NOW, not as of the
                        // update that armed the debounce.
                        if payload.get("window").is_some() {
                            payload["window"] = st["window"].clone();
                        }
                        let mut st2 = self.start_state(&workflow, &node);
                        st2.as_object_mut().map(|o| {
                            o.remove("debounce_until");
                            o.remove("pending_payload")
                        });
                        self.set_start_state(&workflow, &node, st2);
                        let server = spec.get("server").and_then(Value::as_str).unwrap_or("");
                        let carries = self.subscribe_carries(server);
                        self.fire_start_carrying(
                            &workflow,
                            &node,
                            &spec,
                            payload,
                            "subscribe",
                            &carries,
                            None,
                            None,
                            None,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    /// A `loop`/`schedule`/`event` start fires: accepts a durable start
    /// event, applying the per-start `inputs` mapping.
    pub(crate) fn fire_start(
        &mut self,
        workflow: &str,
        node: &str,
        spec: &Map<String, Value>,
        payload: Value,
        kind: &str,
    ) -> Admission {
        self.fire_start_run(workflow, node, spec, payload, kind, None, None)
            .0
    }

    /// Like [`Runtime::fire_start`], with an optional pre-generated `run_id` (so a
    /// caller — e.g. a `respond: sync` webhook — can link the run before it starts),
    /// and the trace the run continues, when the firing has one (`parent`).
    /// An accepted firing comes back with the span its run is.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn fire_start_run(
        &mut self,
        workflow: &str,
        node: &str,
        spec: &Map<String, Value>,
        payload: Value,
        kind: &str,
        run_id: Option<&str>,
        parent: Option<&TraceContext>,
    ) -> (Admission, Option<TraceContext>) {
        self.fire_start_run_as(workflow, node, spec, payload, kind, run_id, parent, None)
    }

    /// [`Runtime::fire_start_run`], for a firing the transport authenticated
    /// as a principal — a webhook a person's JWT signed (RFC 0044 §5.9): the
    /// run is theirs, acting through the inbound session the token is kept
    /// as. `None` runs as `identity.autonomous_as`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn fire_start_run_as(
        &mut self,
        workflow: &str,
        node: &str,
        spec: &Map<String, Value>,
        payload: Value,
        kind: &str,
        run_id: Option<&str>,
        parent: Option<&TraceContext>,
        authority: Option<(&str, Option<&str>)>,
    ) -> (Admission, Option<TraceContext>) {
        let (principal, session) = match authority {
            Some((p, s)) => (Some(p), s),
            None => (None, None),
        };
        self.admit_start(
            workflow,
            node,
            spec,
            payload,
            kind,
            run_id,
            None,
            None,
            parent,
            &[],
            (principal, session),
        )
    }

    /// Like [`Runtime::fire_start`], for a firing that hands the run text
    /// another run, child or peer carried (a signal), or a server answered
    /// (a `subscribe` start's read): the start records it, and the run
    /// carries it (`withhold`). The run continues `parent`, the
    /// trace of the signal that fired it. `authority` is the principal the
    /// TRANSPORT authenticated — the A2A message's sender, the signal's — and
    /// the run is theirs, acting through `session` when they sent it through
    /// one; `None` runs as `identity.autonomous_as`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn fire_start_carrying(
        &mut self,
        workflow: &str,
        node: &str,
        spec: &Map<String, Value>,
        payload: Value,
        kind: &str,
        carries: &super::withhold::Carries,
        parent: Option<&TraceContext>,
        authority: Option<&str>,
        session: Option<&str>,
    ) -> Admission {
        self.admit_start(
            workflow,
            node,
            spec,
            payload,
            kind,
            None,
            None,
            Some(carries),
            parent,
            &[],
            (authority, session),
        )
        .0
    }

    /// A durable stream consumer (`stream`, its `batch`, `correlate`) offers
    /// what it read. `origin` names it — `stream` plus the seq and event id, or
    /// the range a batch covers — and rides on every line this firing writes,
    /// because a refusal that does not say WHICH event it held is one an
    /// operator cannot match to the stream.
    ///
    /// The caller moves its offset only when the outcome is
    /// [`Admission::consumed`]; anything else is offered again on a later pass,
    /// so a refusal here is a delay, never a loss.
    ///
    /// One event's run continues the span the event was produced in. A run of
    /// several — a `batch`, a `correlate` set — has several causes and no one
    /// parent: it starts a trace of its own and names each event's span as a
    /// link on its `start.fired` line.
    pub(crate) fn fire_stream_start(
        &mut self,
        workflow: &str,
        node: &str,
        spec: &Map<String, Value>,
        payload: Value,
        kind: &str,
        origin: Value,
    ) -> Admission {
        // What the events carried, the run carries.
        let carries = event_carries(&payload);
        let (parent, links) = match payload.get("events").and_then(Value::as_array) {
            Some(events) => (
                None,
                events
                    .iter()
                    .filter_map(TraceContext::from_members)
                    .map(|t| t.traceparent())
                    .collect(),
            ),
            None => (TraceContext::from_members(&payload), Vec::new()),
        };
        self.admit_start(
            workflow,
            node,
            spec,
            payload,
            kind,
            None,
            Some(origin),
            (!carries.is_empty()).then_some(&carries),
            parent.as_ref(),
            &links,
            (None, None),
        )
        .0
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_start(
        &mut self,
        workflow: &str,
        node: &str,
        spec: &Map<String, Value>,
        payload: Value,
        kind: &str,
        run_id: Option<&str>,
        origin: Option<Value>,
        carries: Option<&super::withhold::Carries>,
        parent: Option<&TraceContext>,
        links: &[String],
        (authority, session): (Option<&str>, Option<&str>),
    ) -> (Admission, Option<TraceContext>) {
        // Every line about this firing carries the same identity, plus the
        // stream position when a consumer is offering an event.
        let fields = |extra: Value| -> Value {
            let mut f = json!({"workflow": workflow, "node": node, "kind": kind});
            for add in [origin.as_ref(), Some(&extra)].into_iter().flatten() {
                if let (Some(f), Some(add)) = (f.as_object_mut(), add.as_object()) {
                    f.extend(add.iter().map(|(k, v)| (k.clone(), v.clone())));
                }
            }
            f
        };
        // Admission gate: a fired start under pressure is SKIPPED — logged with
        // its cause, so a schedule that quietly stopped firing while the disk
        // filled is a story the log tells, not a mystery. In-flight runs keep
        // draining; that is the point of shedding here rather than dying at the
        // next checkpoint.
        let low = self
            .workflows
            .get(workflow)
            .is_some_and(|w| w.priority == crate::engine::model::Priority::Low);
        if let Some(cause) = self.pressure.refusal(low) {
            let line = fields(json!({"cause": cause}));
            return (
                self.refuse(workflow, node, origin.is_some(), Admission::Shed, line),
                None,
            );
        }
        // §7.7 revocation: a stale signed instruction source refuses NEW work
        // (live runs keep draining). The freeze clears on the next reachable
        // re-read.
        if self.freshness_frozen {
            let line = fields(json!({
                "cause": "signed instruction source is stale past its freshness deadline (§7.7)"
            }));
            return (
                self.refuse(workflow, node, origin.is_some(), Admission::Frozen, line),
                None,
            );
        }
        let inputs = match spec.get("inputs") {
            Some(mapping) => {
                let mut data = crate::engine::template::Data::new();
                data.insert("payload".into(), payload.clone());
                data.insert(
                    "env".into(),
                    json!({"instance": self.instance, "ts": now_ms()}),
                );
                match crate::engine::template::render(mapping, &data) {
                    Ok(v) => v,
                    Err(e) => {
                        // Fail closed, loudly: an inputs mapping that will not
                        // render cancels the firing rather than starting the
                        // run with silently-empty inputs, so a typo in the
                        // mapping surfaces as one line here instead of as a
                        // mystery three steps later. Offering the same event
                        // again would fail the same way for ever, so a stream
                        // consumer moves past it — this line, naming the
                        // event, is its record.
                        self.log
                            .warn("start.inputs.invalid", fields(json!({"err": e})));
                        self.start_held.remove(&Self::start_key(workflow, node));
                        return (Admission::InputsInvalid, None);
                    }
                }
            }
            None => json!({}),
        };
        let mut ev =
            json!({"workflow": workflow, "node": node, "payload": payload, "inputs": inputs});
        // The logical thing this run is ABOUT, rendered here because this is
        // the one moment the trigger payload exists and the run does not yet.
        // A key that will not render is left absent rather than guessed: a run
        // silently sharing the empty key with every other run is the opposite
        // of per-entity serialization.
        if let Some(tpl) = self.workflows.get(workflow).and_then(|w| w.key.clone()) {
            let mut data = crate::engine::template::Data::new();
            data.insert("payload".into(), ev["payload"].clone());
            data.insert("inputs".into(), ev["inputs"].clone());
            match crate::engine::template::render_str(&tpl, &data) {
                Ok(Value::String(k)) if !k.trim().is_empty() => ev["key"] = json!(k),
                Ok(other) if !other.is_null() => ev["key"] = json!(other.to_string()),
                Ok(_) => self.log.warn(
                    "start.key.empty",
                    json!({"workflow": workflow, "node": node, "template": tpl}),
                ),
                Err(e) => self.log.warn(
                    "start.key.invalid",
                    json!({"workflow": workflow, "node": node, "err": e}),
                ),
            }
        }
        // An A2A message carries its conversation and its tracking TASK; the
        // run must link to both (the task completes with the run's outcome —
        // that is what a peer's `a2a.delegate {command}` blocks on).
        // Fields the TRIGGER payload carries that belong on the run itself.
        // `msg_depth` is here because a run started by a delivered message
        // continues that chain; a trigger that carries none starts at zero.
        // `subagent` names the subagent whose signal fired it (RFC 0044 P1),
        // and `by_model` says a model's signal did (§5.12 I); a payload that
        // claims either only ever takes delegation away.
        for k in ["conversation", "task", "msg_depth", "subagent", "by_model"] {
            if let Some(v) = ev["payload"].get(k).filter(|v| !v.is_null()).cloned() {
                ev[k] = v;
            }
        }
        if let Some(rid) = run_id {
            ev["run_id"] = json!(rid);
        }
        // Beside the trigger payload, never inside it: a payload is whatever
        // the caller sent, and must not be able to say what the run carries.
        if let Some(c) = carries.filter(|c| !c.is_empty()) {
            ev["carries"] = json!(c);
        }
        // A trigger firing is work done on SOMEBODY's behalf, even when nobody
        // typed anything: a schedule, a webhook, a stream. Passing no principal
        // dropped the attribution chain at its very first hop, which made
        // "every effect names the human or the schedule that caused it" false
        // by construction. `identity.autonomous_as` names the actor instead —
        // one that shows up in the audit line, the MCP `_meta` and the budget
        // scope like any other.
        //
        // Whose the run is comes from the transport that authenticated the
        // trigger — an A2A message's sender, a signal's — passed beside the
        // payload, and from nothing else: a payload is what its sender wrote,
        // and a `principal` in it is never the run's authority.
        let acting = authority
            .map(str::to_string)
            .unwrap_or_else(|| self.settings.identity.autonomous_id().to_string());
        // The write-ahead decides whether this fired at all, so it comes before
        // `start.fired` and the start-state bookkeeping: a firing whose inbox
        // write failed did not happen, and must neither say it did nor count
        // a loop iteration it never ran.
        let trace = match self.accept_event_through(
            kinds::START_FIRED,
            Some(acting),
            session.map(str::to_string),
            ev,
            parent,
        ) {
            Ok((_, trace)) => trace,
            // A size the store refuses before it is even asked is refused the
            // same way on every offer, so holding it would wedge a stream
            // consumer behind it for ever — the `inputs_invalid` case again.
            // It is discarded, and this line, naming it, is its record.
            Err(e @ crate::store::StoreError::TooLarge { .. }) => {
                self.log.warn(
                    "start.too_large",
                    fields(json!({"err": format!("inbox: {e}")})),
                );
                self.start_held.remove(&Self::start_key(workflow, node));
                return (Admission::TooLarge, None);
            }
            Err(e) => {
                let line = fields(json!({"err": format!("inbox: {e}")}));
                return (
                    self.refuse(
                        workflow,
                        node,
                        origin.is_some(),
                        Admission::InboxFailed,
                        line,
                    ),
                    None,
                );
            }
        };
        self.start_held.remove(&Self::start_key(workflow, node));
        let fired = if links.is_empty() {
            json!({})
        } else {
            json!({"links": links})
        };
        self.log
            .in_trace(Some(&trace))
            .info("start.fired", fields(fired));
        crate::obs::metrics::record_reaction();
        let mut st = self.start_state(workflow, node);
        st["last_fired"] = json!(now_ms());
        if kind == "loop" {
            st["iteration"] = json!(st["iteration"].as_u64().unwrap_or(0) + 1);
        }
        self.set_start_state(workflow, node, st);
        (Admission::Accepted, Some(trace))
    }

    /// Log a refused firing and return its outcome.
    ///
    /// A stream consumer offers the SAME event again every pass until it is
    /// admitted, so writing the refusal each time would be a line per tick for
    /// as long as a freeze or a full disk lasts — on the very disk that may be
    /// full. It is written when a consumer starts being held, or held for a
    /// different reason; the next `start.fired` ends the hold. Every other
    /// start fires once per occurrence and logs every refusal, as before.
    fn refuse(
        &mut self,
        workflow: &str,
        node: &str,
        held: bool,
        outcome: Admission,
        line: Value,
    ) -> Admission {
        let event = match outcome {
            Admission::Shed => "start.shed",
            Admission::Frozen => "start.frozen",
            _ => "start.inbox.failed",
        };
        if held
            && self
                .start_held
                .insert(Self::start_key(workflow, node), event)
                == Some(event)
        {
            return outcome;
        }
        self.log.warn(event, line);
        outcome
    }

    /// A `loop`'s run finished: re-arm the next iteration (interval / backoff /
    /// `until`).
    pub(crate) fn on_loop_run_finished(
        &mut self,
        workflow: &str,
        node: &str,
        spec: &Map<String, Value>,
        ok: bool,
        last_output: &Value,
    ) {
        // `until` (CEL over the last outcome) stops the loop.
        if let Some(until) = spec.get("until").and_then(Value::as_str) {
            let mut data = crate::engine::template::Data::new();
            data.insert("outcome".into(), json!({"ok": ok, "output": last_output}));
            data.insert("last".into(), last_output.clone());
            let vars: Vec<(&str, &Value)> = data.iter().map(|(k, v)| (k.as_str(), v)).collect();
            if crate::cel::eval_bool(until.trim().trim_start_matches("CEL:").trim(), &vars)
                == Ok(true)
            {
                self.log.info(
                    "start.loop.stopped",
                    json!({"workflow": workflow, "node": node, "reason": "until"}),
                );
                let mut st = self.start_state(workflow, node);
                st.as_object_mut().map(|o| o.remove("next_ms"));
                self.set_start_state(workflow, node, st);
                return;
            }
        }
        let st = self.start_state(workflow, node);
        let iteration = st["iteration"].as_u64().unwrap_or(0);
        if let Some(max) = spec.get("max_iterations").and_then(Value::as_u64)
            && iteration >= max
        {
            self.log.info(
                "start.loop.stopped",
                json!({"workflow": workflow, "node": node, "reason": "max_iterations"}),
            );
            let mut st = self.start_state(workflow, node);
            st.as_object_mut().map(|o| o.remove("next_ms"));
            self.set_start_state(workflow, node, st);
            return;
        }
        // interval / backoff on failure.
        let interval = spec
            .get("interval")
            .and_then(Value::as_str)
            .and_then(|i| crate::config::parse_duration(i).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let delay = if !ok {
            spec.get("backoff")
                .and_then(|b| b.get("initial"))
                .and_then(Value::as_str)
                .and_then(|i| crate::config::parse_duration(i).ok())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(interval)
        } else {
            interval
        };
        let mut st = self.start_state(workflow, node);
        st["next_ms"] = json!(now_ms() + delay);
        self.set_start_state(workflow, node, st);
    }

    /// A subscribed resource updated: debounce/filter, then fire a run.
    pub(crate) fn on_subscribe_resource(&mut self, server: &str, uri: &str) {
        let matches: Vec<(String, String, Map<String, Value>)> = self
            .workflows
            .values()
            .filter(|w| w.armed)
            .flat_map(|w| {
                w.start_steps()
                    .into_iter()
                    .filter(|s| {
                        s.kind == "subscribe"
                            && s.field_str("server") == Some(server)
                            && s.field_str("uri") == Some(uri)
                    })
                    .map(|s| (w.name.clone(), s.id.clone(), s.spec.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();
        if matches.is_empty() {
            return;
        }
        // Notify-then-read, OFF the loop (same shape as `on_resource_updated`):
        // the read is a network round trip bounded only by the MCP server's
        // patience, and subscriptions are the reactivity hot path — an inline
        // read here handed a slow server the whole daemon per update. The read
        // thread reports back as an event; the filter/window/debounce state
        // machine below runs on the loop when it lands.
        let Some(client) = self.mcp.get(server).cloned() else {
            return; // the server went away between the notification and here
        };
        let tx = self.events_tx.clone();
        let (srv, u) = (server.to_string(), uri.to_string());
        std::thread::Builder::new()
            .name(format!("mcp.subscribe:{server}"))
            .spawn(move || {
                let content = client.read_resource(&u, None).ok().map(|r| {
                    let t = r.text();
                    serde_json::from_str::<Value>(&t).unwrap_or(Value::String(t))
                });
                let _ = tx.send(super::events::Event::SubscribeRead {
                    server: srv,
                    uri: u,
                    content,
                });
            })
            .ok();
    }

    /// The loop half of a `subscribe` update: the off-loop read landed; apply
    /// filter → window ring → debounce/fire per matching start node.
    pub(crate) fn on_subscribe_read(&mut self, server: &str, uri: &str, content: Option<Value>) {
        let matches: Vec<(String, String, Map<String, Value>)> = self
            .workflows
            .values()
            .filter(|w| w.armed)
            .flat_map(|w| {
                w.start_steps()
                    .into_iter()
                    .filter(|s| {
                        s.kind == "subscribe"
                            && s.field_str("server") == Some(server)
                            && s.field_str("uri") == Some(uri)
                    })
                    .map(|s| (w.name.clone(), s.id.clone(), s.spec.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();
        for (workflow, node, spec) in matches {
            // filter (CEL over the read).
            if let Some(filter) = spec.get("filter").and_then(Value::as_str) {
                let mut data = crate::engine::template::Data::new();
                data.insert("content".into(), content.clone().unwrap_or(Value::Null));
                let vars: Vec<(&str, &Value)> = data.iter().map(|(k, v)| (k.as_str(), v)).collect();
                if crate::cel::eval_bool(filter.trim().trim_start_matches("CEL:").trim(), &vars)
                    != Ok(true)
                {
                    continue;
                }
            }
            // `window: {samples: N}`: keep a ring of the last N read values in
            // the durable start-state, so the fired run sees the trend, not
            // just the reading that happened to fire it. The ring accrues on
            // every (filter-passing) update — including updates a debounce
            // window coalesces away, which is the point: coalescing drops
            // FIRINGS, the window keeps the SAMPLES.
            let window_n = spec
                .get("window")
                .and_then(|w| w.get("samples"))
                .and_then(Value::as_u64)
                .map(|n| n as usize);
            if let Some(n) = window_n {
                let mut st = self.start_state(&workflow, &node);
                let mut ring: Vec<Value> = st["window"].as_array().cloned().unwrap_or_default();
                ring.push(content.clone().unwrap_or(Value::Null));
                if ring.len() > n {
                    let drop = ring.len() - n;
                    ring.drain(..drop);
                }
                st["window"] = Value::Array(ring);
                self.set_start_state(&workflow, &node, st);
            }
            let mut payload = json!({"server": server, "uri": uri, "content": content});
            if window_n.is_some() {
                payload["window"] = self.start_state(&workflow, &node)["window"]
                    .as_array()
                    .cloned()
                    .map(Value::Array)
                    .unwrap_or_else(|| json!([]));
            }
            let debounce = spec.get("debounce_ms").and_then(Value::as_u64).unwrap_or(0);
            if debounce > 0 {
                // Coalesce: newest payload wins; fire when the window elapses.
                let mut st = self.start_state(&workflow, &node);
                st["debounce_until"] = json!(now_ms() + debounce);
                st["pending_payload"] = payload;
                self.set_start_state(&workflow, &node, st);
            } else {
                // The read is the server's answer, which the run starts with.
                let carries = self.subscribe_carries(server);
                self.fire_start_carrying(
                    &workflow,
                    &node,
                    &spec,
                    payload,
                    "subscribe",
                    &carries,
                    None,
                    None,
                    None,
                );
            }
        }
    }

    /// Fire `signal` start nodes for a named signal. Returns how many fired.
    ///
    /// A principal's signal starts new work on that principal's behalf, so it
    /// fires only the workflows it could have started with `workflow.run` —
    /// the same [`Runtime::may_run`] — and the runs it starts are its own.
    /// Otherwise a `workflow.signal` grant would be a way round every
    /// `workflow.run:` narrowing. A principal the index has not seen fires
    /// nothing: there are no grants to ask.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn fire_signal_starts(
        &mut self,
        name: &str,
        payload: &Value,
        _broadcast: bool,
        sender: &super::waits::SignalSender,
        carries: &super::withhold::Carries,
        trace: Option<&TraceContext>,
        subagent: Option<&str>,
        by_model: bool,
    ) -> u64 {
        let (by, may_start, session) = match sender {
            super::waits::SignalSender::Runtime => (None, None, None),
            super::waits::SignalSender::Principal {
                id,
                operator,
                session,
            } => (
                Some(id.clone()),
                (!operator).then(|| self.principal_index.get(id).cloned()),
                session.clone(),
            ),
        };
        let matches: Vec<(String, String, Map<String, Value>)> = self
            .workflows
            .values()
            .filter(|w| w.armed)
            .filter(|w| match &may_start {
                None => true,
                Some(p) => p.as_ref().is_some_and(|p| Runtime::may_run(p, w)),
            })
            .flat_map(|w| {
                w.start_steps()
                    .into_iter()
                    .filter(|s| s.kind == "signal" && s.field_str("name") == Some(name))
                    .map(|s| (w.name.clone(), s.id.clone(), s.spec.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();
        let mut fired = 0;
        for (workflow, node, spec) in matches {
            if let Some(filter) = spec.get("filter").and_then(Value::as_str) {
                let mut data = crate::engine::template::Data::new();
                data.insert("payload".into(), payload.clone());
                let vars: Vec<(&str, &Value)> = data.iter().map(|(k, v)| (k.as_str(), v)).collect();
                if crate::cel::eval_bool(filter.trim().trim_start_matches("CEL:").trim(), &vars)
                    != Ok(true)
                {
                    continue;
                }
            }
            let mut trigger = json!({"signal": name, "payload": payload});
            // `fire_start` reads the trigger's `principal` as the run's owner.
            if let Some(id) = &by {
                trigger["principal"] = json!(id);
            }
            // The subagent whose work sent it: the run is no delegated call's.
            if let Some(h) = subagent {
                trigger["subagent"] = json!(h);
            }
            // A model's signal: the run's payload is the model's.
            if by_model {
                trigger["by_model"] = json!(true);
            }
            self.fire_start_carrying(
                &workflow,
                &node,
                &spec,
                trigger,
                "signal",
                carries,
                trace,
                by.as_deref(),
                session.as_deref(),
            );
            fired += 1;
        }
        fired
    }

    /// Fire `event` start nodes for an internal lifecycle event.
    /// Push a deferred tool wait — and let the runtime NOTICE a human gate
    /// opening: `human.asked` fires as an internal event, so a workflow
    /// (`{kind: event, on: human.asked}`) can escalate it out-of-band — mail
    /// the approver, ring a phone — instead of hoping someone is watching a
    /// terminal. The payload's `channel` is where the instruction document
    /// said the gate is announced (`null` when it said nothing) — what such a
    /// workflow routes on.
    pub(crate) fn push_pending(&mut self, p: super::reactor::PendingTool) {
        if let super::reactor::PendingKind::Human {
            task,
            question,
            deadline_ms,
            ..
        } = &p.kind
        {
            // Only a `human` step's gate has one: the document declares it
            // per step (`config::humans`).
            let channel = match &p.target {
                super::reactor::Target::Step(run, step) => self.document_gate_channel(run, step),
                _ => None,
            };
            let payload = serde_json::json!({
                "task": task, "question": question, "deadline_ms": deadline_ms,
                "channel": channel,
            });
            self.fire_event_starts("human.asked", &payload);
        }
        self.pending.push(p);
    }

    pub(crate) fn fire_event_starts(&mut self, event: &str, payload: &Value) {
        let matches: Vec<(String, String, Map<String, Value>)> = self
            .workflows
            .values()
            .filter(|w| w.armed)
            .flat_map(|w| {
                w.start_steps()
                    .into_iter()
                    .filter(|s| s.kind == "event" && s.field_str("on") == Some(event))
                    .map(|s| (w.name.clone(), s.id.clone(), s.spec.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();
        for (workflow, node, spec) in matches {
            // Self-trigger suppression: a watcher on `workflow.finished` with
            // no (or a too-loose) filter must not fire on ITS OWN completions
            // — that is an infinite loop of runs, not a reaction. An event
            // about workflow W never fires W's own event start.
            if payload.get("workflow").and_then(Value::as_str) == Some(workflow.as_str()) {
                continue;
            }
            if let Some(filter) = spec.get("filter").and_then(Value::as_str) {
                let mut data = crate::engine::template::Data::new();
                data.insert("payload".into(), payload.clone());
                let vars: Vec<(&str, &Value)> = data.iter().map(|(k, v)| (k.as_str(), v)).collect();
                if crate::cel::eval_bool(filter.trim().trim_start_matches("CEL:").trim(), &vars)
                    != Ok(true)
                {
                    continue;
                }
            }
            self.fire_start(
                &workflow,
                &node,
                &spec,
                json!({"event": event, "payload": payload}),
                "event",
            );
        }
    }

    /// The start-node spec of a run's `run.start` node (for loop re-arming).
    pub(crate) fn run_start_spec(
        &self,
        run_id: &str,
    ) -> Option<(String, String, Map<String, Value>, String)> {
        let run = self.runs.get(run_id)?;
        let w = self.workflows.get(&run.workflow)?;
        let s: &Step = w.step(&run.start.node)?;
        Some((
            run.workflow.clone(),
            run.start.node.clone(),
            s.spec.clone(),
            s.kind.clone(),
        ))
    }
}

/// Whether a status is a success for `event on: workflow.finished|failed`.
pub fn run_event(status: RunStatus) -> Option<&'static str> {
    match status {
        RunStatus::Completed => Some("workflow.finished"),
        RunStatus::Failed | RunStatus::Stalled | RunStatus::Cancelled | RunStatus::Refused => {
            Some("workflow.failed")
        }
        _ => None,
    }
}

/// What the stream events a consumer offers carry (`withhold`): a single
/// event's, or every one of a batch's or a correlation's.
pub(crate) fn event_carries(payload: &Value) -> super::withhold::Carries {
    let mut c = super::withhold::Carries::default();
    let mut take = |e: &Value| {
        if let Some(x) = e
            .get("carries")
            .and_then(|v| serde_json::from_value::<super::withhold::Carries>(v.clone()).ok())
        {
            c.union(&x);
        }
    };
    take(payload);
    for e in payload
        .get("events")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        take(e);
    }
    c
}
