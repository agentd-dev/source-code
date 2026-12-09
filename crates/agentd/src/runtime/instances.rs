// SPDX-License-Identifier: AGPL-3.0-only
//! **Instance-tier children**: a template whose instruction defines machinery
//! spawns a FULL DAEMON — the same binary, `-c` a composed config — under the
//! supervisor's reaper, retired by `ttl`/`until`/`subagent.retire` through the
//! child's own graceful drain.
//!
//! The parent reaches the child as its operator, over the child's own unix
//! listener. The child reaches the parent only over the channel it is handed
//! at spawn ([`crate::a2a::channel`]) — a descriptor no path names, opened by
//! the parent alone — and arrives there as `instance:<handle>`, which may
//! send `_instance.result` and `_instance.emit` for its own handle and
//! nothing else. Its composed configuration carries no peer and no
//! credential of its parent's, so it is the operator of nothing but itself;
//! and since who it is no longer rests on its uid, it may run as a uid of
//! its own (`spawn.instance_uid`), its directory made its own.
//!
//! The composed document is structured data, never prose the child re-parses
//! into configuration. Directive extraction runs once at boot in
//! `config::templates`; params are folded in as data; and a spawn whose folded
//! params reintroduce directive machinery is refused outright. Together those
//! keep the child's own boot-time extraction from finding anything but prose,
//! so a caller cannot smuggle configuration into a child through a param.

use super::reactor::{Runtime, SubagentRecord, is_terminal_status};
use super::tools::ToolOutcome;
use crate::config::templates::{
    CompiledTemplate, Tier, compile_templates, fold_params, fold_params_value,
    params_introduced_machinery, validate_params,
};
use crate::state::now_ms;
use crate::supervisor::reap::Reaped;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Extra grace past the child's own drain window before SIGKILL.
const KILL_GRACE_MS: u64 = 5_000;

/// A restored instance child whose respawn waits for its previous life's
/// process to let its state go.
#[derive(Debug, Clone)]
pub(crate) struct RespawnWait {
    /// When the wait began, in ms since the epoch.
    pub(crate) since: u64,
    /// Who holds the child's state, as its store's lock names it.
    pub(crate) holder: String,
}

/// The peer an instance child reports home over: its parent, through the
/// channel it was handed at spawn.
pub(crate) const PARENT_PEER: &str = "parent";

/// Whether `name` is this process's parent, as an instance child holding
/// its channel names it.
#[cfg(feature = "a2a")]
pub(crate) fn is_parent_link(name: &str) -> bool {
    #[cfg(unix)]
    return name == PARENT_PEER && crate::a2a::channel::held();
    #[cfg(not(unix))]
    return {
        let _ = name;
        false
    };
}

/// Where the listener serves instance children's connections, once it is
/// up. A connection a child opens before then — a child respawned at start,
/// before the listener binds — waits for it.
#[derive(Default)]
pub(crate) struct DoorSlot {
    #[cfg(all(unix, feature = "a2a"))]
    door: std::sync::Mutex<Option<crate::a2a::serve::Door>>,
    #[cfg(all(unix, feature = "a2a"))]
    opened: std::sync::Condvar,
}

/// How long a child's connection waits for the listener to come up.
#[cfg(all(unix, feature = "a2a"))]
const DOOR_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

impl DoorSlot {
    /// The listener is up: serve through `door` from now on.
    #[cfg(all(unix, feature = "a2a"))]
    pub(crate) fn open(&self, door: crate::a2a::serve::Door) {
        *self.door.lock().unwrap_or_else(|e| e.into_inner()) = Some(door);
        self.opened.notify_all();
    }

    /// Serve `stream`, which instance child `child` opened.
    #[cfg(all(unix, feature = "a2a"))]
    fn serve(&self, stream: std::os::unix::net::UnixStream, child: &str) {
        let held = self.door.lock().unwrap_or_else(|e| e.into_inner());
        let (held, _) = self
            .opened
            .wait_timeout_while(held, DOOR_WAIT, |d| d.is_none())
            .unwrap_or_else(|e| e.into_inner());
        if let Some(door) = held.as_ref() {
            door.serve_instance(stream, child);
        }
    }
}

/// Serve the connections instance child `handle` opens through `door`, the
/// parent's end of its channel, until the child closes it: each on the
/// listener, as `instance:<handle>`.
#[cfg(all(unix, feature = "a2a"))]
fn keep_door(
    slot: std::sync::Arc<DoorSlot>,
    door: std::os::fd::OwnedFd,
    handle: String,
    log: crate::obs::log::Logger,
) {
    let named = format!("instance-door:{handle}");
    let spawned = std::thread::Builder::new().name(named).spawn(move || {
        loop {
            match crate::a2a::channel::accept(&door) {
                Ok(Some(stream)) => slot.serve(stream, &handle),
                Ok(None) => break,
                Err(e) => {
                    log.warn(
                        "instance.channel.closed",
                        json!({"handle": handle, "err": e.to_string()}),
                    );
                    break;
                }
            }
        }
    });
    if let Err(e) = spawned {
        eprintln!("agentd: no thread for an instance child's channel: {e}");
    }
}

/// Remove the copy of a key held only in memory composed into the instance
/// directory `dir` ([`crate::aauth::forget_instance_key`]), once the child it
/// was for has exited or was never started.
fn forget_instance_key(dir: &std::path::Path) {
    #[cfg(feature = "aauth")]
    crate::aauth::forget_instance_key(dir);
    #[cfg(not(feature = "aauth"))]
    let _ = dir;
}

impl Runtime {
    /// `subagent.run` with an instance-tier template: spawn a full daemon.
    pub(crate) fn instance_run(
        &mut self,
        caller: &super::tools::ToolCaller,
        tname: &str,
        args: &Value,
    ) -> ToolOutcome {
        self.instance_spawn(caller, tname, args, false)
    }

    /// [`Runtime::instance_run`], or — `replacing` — the start of a
    /// recomposed singleton in place of its retired predecessor: the same
    /// agent, composed again, which the instance ceilings (breadth, total,
    /// rate) do not count a second time. They bound new agents.
    fn instance_spawn(
        &mut self,
        caller: &super::tools::ToolCaller,
        tname: &str,
        args: &Value,
        replacing: bool,
    ) -> ToolOutcome {
        let err = |e: String| ToolOutcome::Ready(Value::String(e), true);
        // A document's agent is the one agent of its name (RFC 0056): a spawn
        // that finds it live — started on compose, or by another workflow —
        // is answered with that one, said, rather than refused. Before the
        // ceilings, which the live one already counts against. Not one that
        // is retiring: a recompose is replacing it.
        if !replacing
            && self
                .settings
                .subagents
                .templates
                .get(tname)
                .is_some_and(|t| t.singleton && t.document.is_some())
            && let Some(s) = self.subagents.values().find(|s| {
                s.template.as_deref() == Some(tname)
                    && !is_terminal_status(&s.status)
                    && s.retiring_since.is_none()
                    && s.status != "retiring"
            })
        {
            let handle = s.handle.clone();
            let socket = s.socket.clone();
            self.subagent_log(&handle).info(
                "subagent.template.already_live",
                json!({"template": tname, "handle": handle, "requested_by": caller.label()}),
            );
            return ToolOutcome::Ready(
                json!({"handle": handle, "status": "running", "tier": "instance",
                       "peer": handle, "socket": socket, "already_live": true}),
                false,
            );
        }
        // An instance child is a whole daemon, far heavier than a flat worker,
        // so it is capped under its own `limits.subagents.instances` family
        // rather than sharing the worker budget.
        let live = self
            .subagents
            .values()
            .filter(|s| s.tier.as_deref() == Some("instance") && !is_terminal_status(&s.status))
            .count() as u32;
        let il = &self.settings.limits.subagents.instances;
        let breadth = il.breadth.unwrap_or(2);
        if !replacing && live >= breadth {
            crate::obs::metrics::record_refusal("breadth");
            return err(format!(
                "subagent.run refused: {live} instance children live (limits.subagents.instances.breadth = {breadth})"
            ));
        }
        let total = il.total.unwrap_or(8) as usize;
        let lifetime = self
            .subagents
            .values()
            .filter(|s| s.tier.as_deref() == Some("instance"))
            .count();
        if !replacing && lifetime >= total {
            crate::obs::metrics::record_refusal("total");
            return err(format!(
                "subagent.run refused: {lifetime} instance children spawned (limits.subagents.instances.total = {total})"
            ));
        }
        if !replacing && !self.instance_bucket_take() {
            crate::obs::metrics::record_refusal("rate");
            return err(
                "subagent.run refused: instance spawn rate exceeded (limits.subagents.instances.rate)"
                    .into(),
            );
        }
        if self.pressure.shedding() {
            return err(format!(
                "subagent.run refused: {} pressure (shedding new work; in-flight work drains)",
                self.pressure.cause()
            ));
        }
        let compiled = match compile_templates(&self.settings) {
            Ok(c) => c,
            Err(es) => return err(format!("subagent.run: template compile: {}", es.join("; "))),
        };
        let Some(t) = compiled.get(tname) else {
            return err(format!("subagent.run: no template '{tname}'"));
        };
        if t.tier != Tier::Instance {
            return err(format!(
                "subagent.run: template '{tname}' is not an instance-tier template"
            ));
        }
        if t.spec.singleton
            && let Some(s) = self
                .subagents
                .values()
                .find(|s| s.template.as_deref() == Some(tname) && !is_terminal_status(&s.status))
        {
            return err(format!(
                "subagent.run refused: template '{tname}' is a singleton and '{}' is live (retire it first)",
                s.handle
            ));
        }
        let plan = match spawn_plan(tname, t, args) {
            Ok(p) => p,
            Err(e) => return err(e),
        };
        let (root, durable) = self.spawn_durability(t, args);
        let handle = self.next_id("inst");
        let dir = match self.instance_dir(&handle, root.filter(|_| durable)) {
            Ok(d) => d,
            Err(e) => return err(format!("subagent.run: {e}")),
        };
        let socket = match instance_socket_path(&dir, &std::env::temp_dir()) {
            Ok(s) => s,
            Err(why) => {
                self.log.warn(
                    "instance.spawn.refused",
                    json!({"template": tname, "reason": why}),
                );
                return err(format!("subagent.run refused: {why}"));
            }
        };
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return err(format!("subagent.run: create {}: {e}", dir.display()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        // The child daemon is a span of the unit that spawned it: its process
        // trace continues this one, and so does the work it starts itself.
        let trace = self
            .caller_trace(caller)
            .unwrap_or_else(|| self.trace.clone());
        let doc =
            match self.compose_checked(tname, t, &plan, &dir, &socket, durable, &handle, &trace) {
                Ok(d) => d,
                Err(e) => {
                    self.release_instance_dir(&dir, Some(&socket), false);
                    return err(e);
                }
            };
        let SpawnPlan {
            params,
            prose,
            until,
            mode,
        } = plan;
        let config_path = dir.join("config.json");
        let rendered = serde_json::to_string_pretty(&doc).unwrap_or_default();
        if let Err(e) = std::fs::write(&config_path, rendered) {
            self.release_instance_dir(&dir, Some(&socket), false);
            return err(format!(
                "subagent.run: write {}: {e}",
                config_path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600));
        }
        let retire_at = t.spec.ttl.map(|d| now_ms() + d.0.as_millis() as u64);
        let mut record = SubagentRecord {
            handle: handle.clone(),
            instruction: prose.clone(),
            mode: mode.clone(),
            status: "spawned".into(),
            attempt: 1,
            result: None,
            reply: None,
            reply_to: None,
            reply_seq: 0,
            reply_request: None,
            send_ids: Default::default(),
            error: None,
            requested_by: Some(
                json!({"caller": caller.node.map(|n| n.0), "ctx": caller.ctx, "run": caller.run, "step": caller.step, "subagent": caller.subagent, "depth": 0}),
            ),
            principal: caller.principal.clone(),
            // A daemon of its own: it acts with no one's delegated grant.
            session: None,
            delegated_servers: Vec::new(),
            // What the caller carries, the child is handed (`withhold`).
            carries: self.caller_carries(caller),
            tokens: 0,
            created: now_ms(),
            updated: now_ms(),
            payload: None,
            // What it was spawned with — params a spawn already checked name
            // no secret — so a reload that recomposes its template starts
            // the next one as this one was (`Runtime::recompose_children`).
            spawn_args: Some(json!({"params": params, "mode": mode, "durable": durable})),
            trace: Some(trace.clone()),
            template: Some(tname.to_string()),
            reports_to: t.spec.reporting_line().map(str::to_string),
            tier: Some("instance".into()),
            pid: None,
            config_path: Some(config_path.display().to_string()),
            socket: Some(socket.clone()),
            log_id: None,
            retire_at,
            retiring_since: None,
            durable,
            node: None,
            killed: false,
            dirty: true,
        };
        record.principal = self.spawn_principal(&record);
        match self.spawn_instance_process(&handle, &config_path, &dir, &t.spec.limits, &prose) {
            Ok((pid, log_id)) => {
                record.pid = Some(pid);
                record.log_id = Some(log_id);
                record.status = "running".into();
                self.log.in_trace(Some(&trace)).info(
                    "instance.spawn",
                    json!({"handle": handle, "template": tname, "pid": pid,
                           "socket": socket, "retire_at": retire_at, "until": until,
                           "singleton": t.spec.singleton,
                           "reports_to": record.reports_to,
                           // Where it lives, absolute, and the log it writes
                           // there: a viewer tails it without deriving it.
                           "dir": std::path::absolute(&dir).unwrap_or_else(|_| dir.clone()).display().to_string(),
                           "log": std::path::absolute(dir.join("log")).unwrap_or_else(|_| dir.join("log")).display().to_string()}),
                );
                self.subagents.insert(handle.clone(), record);
                self.persist_subagent(&handle);
                if mode == "sync" {
                    ToolOutcome::Deferred(super::reactor::PendingKind::Subagent { handle })
                } else {
                    ToolOutcome::Ready(
                        json!({"handle": handle, "status": "running", "tier": "instance",
                               "peer": handle, "socket": socket}),
                        false,
                    )
                }
            }
            Err(e) => {
                self.release_instance_dir(&dir, Some(&socket), false);
                record.status = "failed".into();
                record.error = Some(format!("spawn: {e}"));
                self.subagents.insert(handle.clone(), record);
                self.persist_subagent(&handle);
                err(format!("subagent.run: instance spawn failed: {e}"))
            }
        }
    }

    /// Durability class (call site > template > store.durability.work):
    /// non-durable ⇒ memory-only record, child on a memory store in this
    /// process's private directory, no restore-respawn — the throwaway
    /// war-room shape. A parent whose store does not outlive it has only
    /// non-durable children: nothing would respawn a durable one, or read
    /// its state, again. The root durable children live under, and whether
    /// this one is.
    fn spawn_durability(&self, t: &CompiledTemplate, args: &Value) -> (Option<PathBuf>, bool) {
        let root = durable_instances_root(&self.settings, &self.instance);
        let durable = root.is_some()
            && args
                .get("durable")
                .and_then(Value::as_bool)
                .or(t.spec.durable)
                .unwrap_or_else(|| self.work_durable_default());
        (root, durable)
    }

    /// The child's configuration composed ([`Runtime::compose_instance_doc`])
    /// and checked as the child will check it: a bootable config, whose own
    /// workflows compile against the tools it will have. A child that exits 2
    /// on its first breath is a refusal made here, synchronously — by a
    /// spawn, and by a recompose before it retires the child it replaces.
    #[allow(clippy::too_many_arguments)]
    fn compose_checked(
        &self,
        tname: &str,
        t: &CompiledTemplate,
        plan: &SpawnPlan,
        dir: &std::path::Path,
        socket: &str,
        durable: bool,
        handle: &str,
        trace: &crate::obs::trace::TraceContext,
    ) -> Result<Value, String> {
        let doc = self
            .compose_instance_doc(
                t,
                &plan.prose,
                &plan.params,
                dir,
                socket,
                plan.until.as_deref(),
                durable,
                handle,
                trace,
            )
            .map_err(|e| format!("subagent.run: template '{tname}': {e}"))?;
        validate_composed(&doc, &plan.prose)
            .and_then(|child| {
                let errs = child_workflow_refusals(&child, &self.registry);
                if errs.is_empty() {
                    Ok(())
                } else {
                    Err(errs.join("; "))
                }
            })
            .map_err(|e| {
                format!("subagent.run: template '{tname}' composes an invalid config: {e}")
            })?;
        Ok(doc)
    }

    /// Compose the child's settings document from four sources: the template's
    /// frozen machinery, the folded prose, the parent's inherited intelligence,
    /// MCP servers and `http.endpoints`, and the parent-owned store, listener
    /// and lifecycle.
    /// Structured data end to end — the child never re-parses prose as config.
    #[allow(clippy::too_many_arguments)]
    fn compose_instance_doc(
        &self,
        t: &CompiledTemplate,
        prose: &str,
        params: &Map<String, Value>,
        dir: &std::path::Path,
        socket: &str,
        until: Option<&str>,
        durable: bool,
        handle: &str,
        trace: &crate::obs::trace::TraceContext,
    ) -> Result<Value, String> {
        let mut doc = t.fragment.clone();
        if !doc.is_object() {
            doc = json!({});
        }
        fold_params_value(&mut doc, params);
        let agent = doc
            .as_object_mut()
            .expect("object")
            .entry("agent")
            .or_insert_with(|| json!({}));
        agent["name"] = json!(instance_child_name(&self.instance, &t.name));
        agent["instruction"] = json!(prose);
        // The channels the template's `::human`s put on its gates: the prose
        // the child reads no longer declares them, so they travel as the
        // operator's (`agent.gate_channels`), from the operator's template.
        // A workflow's name, and a channel, may name a param: folded as the
        // workflows are, so each still names its gate.
        if !t.gate_channels.is_empty() {
            let mut channels = json!(
                t.gate_channels
                    .iter()
                    .map(|(wf, steps)| (fold_params(wf, params), steps))
                    .collect::<std::collections::BTreeMap<_, _>>()
            );
            fold_params_value(&mut channels, params);
            agent["gate_channels"] = channels;
        }
        // Machinery workflows join whatever a `:::config` block declared.
        let mut wfs = t.workflows.clone();
        for w in &mut wfs {
            fold_params_value(w, params);
        }
        let list = doc
            .as_object_mut()
            .expect("object")
            .entry("workflows")
            .or_insert_with(|| json!([]));
        if let Some(a) = list.as_array_mut() {
            a.extend(wfs);
            // `mode: sync` needs the child to tell the parent when it is done,
            // so compose a REPORTER workflow out of ordinary nodes — event
            // start → switch pick → workflow.wait → typed a2a.send. It dials
            // the parent's `_instance.result` op when the declared workflow
            // first completes. Building it from existing node kinds means the
            // reporting path has no privileged machinery of its own; the op
            // itself is control plane and never reaches a model.
            if let Some(rw) = t
                .spec
                .result
                .as_ref()
                .and_then(|r| r.get("workflow"))
                .and_then(Value::as_str)
            {
                a.push(json!({
                    "name": crate::config::templates::REPORTER_WORKFLOW, "steps": {
                        "ev":   {"kind": "event", "on": "workflow.finished"},
                        "pick": {"kind": "switch", "depends_on": ["ev"],
                                 "on": "{{steps.ev.output.payload.workflow}}",
                                 "cases": {rw: "get"}, "on_no_match": "skip"},
                        "get":  {"kind": "workflow.wait", "depends_on": ["pick"],
                                 "run": "{{steps.ev.output.payload.run}}", "timeout": "30s"},
                        "send": {"kind": "a2a.send", "depends_on": ["get"], "to": PARENT_PEER,
                                 "command": "_instance.result",
                                 "args": {"handle": handle,
                                          "status": "{{steps.get.output.status}}",
                                          "output": "{{steps.get.output.output}}"},
                                 "timeout": "30s", "retry": {"max": 5, "backoff": "2s"}},
                        "f":    {"kind": "finish", "depends_on": ["send"], "status": "completed"}
                    }
                }));
            }
            // `mirror_streams`: one composed forwarder per stream — every child
            // event rides the socket into the parent's same-named stream,
            // appended there with source `instance:<handle>` so the parent can
            // tell a mirrored event from one of its own.
            for m in t.spec.mirror_streams.iter().flatten() {
                a.push(json!({
                    "name": crate::config::templates::mirror_workflow(m), "steps": {
                        "ev":   {"kind": "stream", "stream": m, "from": "new"},
                        "send": {"kind": "a2a.send", "depends_on": ["ev"], "to": PARENT_PEER,
                                 "command": "_instance.emit",
                                 "args": {"handle": handle, "stream": m,
                                          "event": "{{steps.ev.output}}"},
                                 "timeout": "30s", "retry": {"max": 5, "backoff": "2s"}},
                        "f":    {"kind": "finish", "depends_on": ["send"], "status": "completed"}
                    }
                }));
            }
        }
        // The template's own skills (`:::skill` with a body): the prose the
        // child reads no longer carries them, so they travel as the child's
        // `skills.inline` — a section no template writes (`OPERATOR_ONLY`),
        // the parent's to compose — with the names the template gave them
        // (`config::templates` checked each is one segment). A param folds
        // into the text, never into a name.
        if !t.skills.is_empty() {
            let inline: Vec<Value> = t
                .skills
                .iter()
                .map(|sk| {
                    json!({"name": sk.name,
                           "description": fold_params(&sk.description, params),
                           "when_to_use": sk.when_to_use.as_deref().map(|w| fold_params(w, params)),
                           "body": fold_params(&sk.body, params)})
                })
                .collect();
            doc["skills"] = json!({"inline": inline});
        }
        // Parent-owned composition: store, listener, lifecycle, security.
        doc["store"] = if durable {
            durable_child_store(dir)
        } else {
            json!({"kind": "memory"})
        };
        // Its listener, which the parent dials as its operator; and no peer:
        // it reaches its parent through the channel it is handed at spawn,
        // and nothing of its parent's — no listener's path, no bearer — is
        // in its configuration.
        doc["a2a"] = json!({"listen": format!("unix://{socket}")});
        let mut lifecycle = json!({});
        if let Some(u) = until {
            lifecycle["until_signal"] = json!(u);
        }
        doc["lifecycle"] = lifecycle;
        // The spawning unit's span, which the child's process trace continues
        // (`observability.traceparent` is operator-only, so no template wrote
        // one). Its environment is scrubbed, so this is the one way across.
        let observability = doc
            .as_object_mut()
            .expect("object")
            .entry("observability")
            .or_insert_with(|| json!({}));
        if let Some(o) = observability.as_object_mut() {
            o.insert("traceparent".into(), json!(trace.traceparent()));
        }
        // The child inherits the parent's egress posture and trifecta
        // override. A template cannot set either — they are `OPERATOR_ONLY`,
        // so `document_wrote_operator_config` refuses the fragment at compile
        // — because a child must never be able to grant itself a wider trust
        // budget than the parent that spawned it. A server its machinery
        // declares that is one of the parent's is composed AS the parent's —
        // its endpoint, credential, headers, tags and ceiling — narrowed by
        // what the template asked for (RFC 0055 §3.1).
        if let Some(servers) = doc
            .pointer_mut("/mcp/servers")
            .and_then(Value::as_array_mut)
        {
            crate::config::settings::adopt_operator_servers(servers, &self.settings_doc);
        }
        // The parent's `http.endpoints`, as its service catalogue was: an
        // `http` step of the child's reaches what the parent's reaches, with
        // the same credential, headers, method ceiling, pacing and timeout —
        // and under `egress: closed` nothing more. Assigned unconditionally:
        // `http` is `OPERATOR_ONLY`, so no template wrote one, and a parent
        // with none hands the child none.
        doc["http"] = json!({
            "endpoints": self
                .settings_doc
                .pointer("/http/endpoints")
                .cloned()
                .unwrap_or_else(|| json!({}))
        });
        // The template, not this process's value: an `{{instance}}` in it
        // names the child.
        if let Some(ua) = &self.settings.http.user_agent {
            doc["http"]["user_agent"] = json!(ua);
        }
        let mut security = json!({});
        if self.settings.security.allow_trifecta {
            security["allow_trifecta"] = json!(true);
        }
        if self.settings.security.egress == crate::config::settings::Egress::Closed {
            security["egress"] = json!("closed");
        }
        if let Some(ca) = &self.settings.security.tls_ca {
            security["tls_ca"] = json!(ca);
        }
        // And it signs as this agent: one identity for the tree.
        if let Some(aauth) = self.instance_identity(dir)? {
            security["aauth"] = aauth;
        }
        if security.as_object().is_some_and(|o| !o.is_empty()) {
            doc["security"] = security;
        }
        // Its own workers run as this one's do (`sec::worker`) — unless the
        // child itself runs as a uid of its own (`spawn.instance_uid`): it
        // holds no capability to drop them further, so they run as it does.
        if self.settings.spawn.instance().is_none()
            && let Some((uid, gid)) = crate::sec::worker::get()
        {
            doc["spawn"] = json!({"uid": uid, "gid": gid});
        }
        // MCP Events bindings and grants are the parent operator's alone
        // (RFC 0045 §5.11.6): a child subscribing would make subscriptions
        // the model's to create by spawning children, and a mirror would
        // start one run per child for each occurrence. The template is
        // refused one at compile; whatever composed the servers, the child
        // gets none.
        if let Some(servers) = doc
            .get_mut("mcp")
            .and_then(|m| m.get_mut("servers"))
            .and_then(Value::as_array_mut)
        {
            for srv in servers.iter_mut().filter_map(Value::as_object_mut) {
                srv.remove("events");
                srv.remove("event_grants");
            }
        }
        // Intelligence: the parent's section — its providers, models and
        // roles with it — minus its budget (the child's budget is the
        // template's grant), minus its routes (the parent's per-turn policy;
        // a child's turn model is its template's choice, and a template that
        // turns preflight off would compose a child its routes refuse), and
        // minus any INLINE token, the top-level one's or a provider's (the
        // env passthrough carries it; a secret REFERENCE rides along fine).
        let mut intel = self
            .settings_doc
            .get("intelligence")
            .cloned()
            .unwrap_or(json!({}));
        if let Some(o) = intel.as_object_mut() {
            o.remove("budget");
            o.remove("routes");
            drop_inline_token(o);
            if let Some(providers) = o.get_mut("providers").and_then(Value::as_object_mut) {
                for p in providers.values_mut().filter_map(Value::as_object_mut) {
                    drop_inline_token(p);
                }
            }
        }
        // The model the template's variants were folded for
        // (`templates::template_facts`): its own, else the spawn default.
        // It is the child's turn model whatever the parent's `roles.turn`
        // says — and said once, as `model`.
        if let Some(m) = t
            .spec
            .model
            .as_deref()
            .or(self.settings.subagents.defaults.model.as_deref())
            .filter(|m| !m.trim().is_empty())
            && let Some(o) = intel.as_object_mut()
        {
            o.insert("model".into(), json!(m));
            if let Some(roles) = o.get_mut("roles").and_then(Value::as_object_mut) {
                roles.remove("turn");
            }
        }
        if let Some(b) = &t.spec.budget {
            intel["budget"] = b.clone();
        }
        doc["intelligence"] = intel;
        Ok(doc)
    }

    /// The `security.aauth` a child in `dir` is composed: this process's AAuth
    /// identity (`aauth::instance_settings`), or none.
    fn instance_identity(&self, dir: &std::path::Path) -> Result<Option<Value>, String> {
        #[cfg(feature = "aauth")]
        {
            let enroll_token = self
                .settings
                .security
                .aauth
                .as_ref()
                .and_then(|a| a.enroll_token.as_ref())
                .map(|s| s.0.as_str());
            crate::aauth::instance_settings(dir, enroll_token)
        }
        #[cfg(not(feature = "aauth"))]
        {
            let _ = dir;
            Ok(None)
        }
    }

    /// A restored child's composed config, given this life's AAuth identity
    /// in place of the one its first life composed: the operator's
    /// `security.aauth` may have changed across the restart, and a child
    /// signs as the agent that is running.
    fn recompose_identity(&self, config: &std::path::Path) -> Result<(), String> {
        let dir = config.parent().unwrap_or(std::path::Path::new("."));
        let mut doc: Value = std::fs::read(config)
            .map_err(|e| e.to_string())
            .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
            .map_err(|e| format!("read {}: {e}", config.display()))?;
        let identity = self.instance_identity(dir)?;
        let Some(root) = doc.as_object_mut() else {
            return Err(format!("{} is not a composed config", config.display()));
        };
        let security = root.entry("security").or_insert_with(|| json!({}));
        match (identity, security.as_object_mut()) {
            (Some(aauth), Some(s)) => {
                s.insert("aauth".into(), aauth);
            }
            (None, Some(s)) => {
                s.remove("aauth");
            }
            (_, None) => return Err(format!("{}: `security` is not a map", config.display())),
        }
        if root
            .get("security")
            .and_then(Value::as_object)
            .is_some_and(|s| s.is_empty())
        {
            root.remove("security");
        }
        let rendered = serde_json::to_string_pretty(&doc).unwrap_or_default();
        std::fs::write(config, rendered).map_err(|e| format!("write {}: {e}", config.display()))
    }

    /// Spawn the child daemon `handle` ([`instance_command`], logging to
    /// `<dir>/log`) under the reaper, handed its channel to this parent
    /// when this parent serves A2A, and — under `spawn.instance_uid` — as
    /// that uid, its directory made its own first. `delivered` is the
    /// instruction prose the composed config carries, already delivered
    /// here.
    fn spawn_instance_process(
        &mut self,
        handle: &str,
        config_path: &std::path::Path,
        dir: &std::path::Path,
        limits: &Option<Value>,
        delivered: &str,
    ) -> Result<(i32, super::subagent_log::LogId), String> {
        let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let run_as = self.settings.spawn.instance();
        if let Some(ids) = run_as {
            make_own(dir, ids)?;
        }
        // A previous life of the child owned this directory: what is at
        // `log` is opened only as a regular file, never through a symlink
        // nor waited on as a FIFO. Its identity is what a read of the log
        // takes it by from here (`subagent_log::open_child_log`).
        let log_file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(dir.join("log"))
                .map_err(|e| format!("open log: {e}"))?
        };
        if !log_file
            .metadata()
            .map_err(|e| format!("open log: {e}"))?
            .file_type()
            .is_file()
        {
            return Err("open log: it is not a regular file".into());
        }
        let log_id =
            super::subagent_log::log_id_of(&log_file).map_err(|e| format!("open log: {e}"))?;
        // The channel: only where this parent serves A2A, whose router the
        // child's connections are served by.
        #[cfg(all(unix, feature = "a2a"))]
        let channel = if self.settings.a2a.listen.is_some() {
            Some(crate::a2a::channel::pair().map_err(|e| format!("instance channel: {e}"))?)
        } else {
            None
        };
        #[cfg(not(all(unix, feature = "a2a")))]
        let channel: Option<((), std::os::fd::OwnedFd)> = None;
        let mut cmd = instance_command(
            &exe,
            config_path,
            log_file,
            limits,
            delivered,
            channel.as_ref().map(|(_, child)| child),
            run_as,
        )?;
        let child =
            crate::supervisor::reaper::spawn_tracked_pid(&self.children.reap_sender(), || {
                cmd.spawn()
            })
            .map_err(|e| e.to_string())?;
        let pid = child.id() as i32;
        // The reaper owns the exit; the std handle would only race it.
        std::mem::forget(child);
        // The child holds its end now; this one's copy goes, so the parent's
        // end reads end-of-file when the child exits.
        #[cfg(all(unix, feature = "a2a"))]
        if let Some((door, child_end)) = channel {
            drop(child_end);
            keep_door(
                std::sync::Arc::clone(&self.instance_doors),
                door,
                handle.to_string(),
                self.log.clone(),
            );
        }
        #[cfg(not(all(unix, feature = "a2a")))]
        let _ = (handle, channel);
        Ok((pid, log_id))
    }

    /// The per-tick maintenance pass: `ttl` retirement and the SIGTERM→SIGKILL
    /// escalation for children that ignored the drain.
    pub(crate) fn instances_tick(&mut self) {
        self.meter_instances();
        self.respawn_waiting();
        let now = now_ms();
        let drain_ms = self.settings.lifecycle.drain_timeout().as_millis() as u64;
        let mut to_persist = Vec::new();
        let mut retire = Vec::new();
        let mut kill = Vec::new();
        for s in self.subagents.values() {
            if s.tier.as_deref() != Some("instance") || is_terminal_status(&s.status) {
                continue;
            }
            match s.retiring_since {
                None => {
                    if s.retire_at.is_some_and(|at| now >= at) {
                        retire.push((s.handle.clone(), "ttl"));
                    }
                }
                Some(since) if now >= since + drain_ms + KILL_GRACE_MS => {
                    kill.push(s.handle.clone());
                }
                Some(_) => {}
            }
        }
        for (h, why) in retire {
            self.retire_instance(&h, why);
        }
        for h in kill {
            if let Some(s) = self.subagents.get_mut(&h)
                && let Some(pid) = s.pid
            {
                self.subagent_log(&h).warn(
                    "instance.kill",
                    json!({"handle": h, "pid": pid, "note": "drain window elapsed"}),
                );
                #[cfg(unix)]
                unsafe {
                    libc::killpg(pid, libc::SIGKILL);
                }
                if let Some(s) = self.subagents.get_mut(&h) {
                    s.retiring_since = Some(now); // reset the clock; the reap closes it
                    to_persist.push(h.clone());
                }
            }
        }
        for h in to_persist {
            self.persist_subagent(&h);
        }
    }

    /// Begin graceful retirement: SIGTERM to the child's process group — the
    /// child daemon drains its own runs and exits; the reap closes the record.
    pub(crate) fn retire_instance(&mut self, handle: &str, why: &str) -> bool {
        let Some(s) = self.subagents.get_mut(handle) else {
            return false;
        };
        if s.tier.as_deref() != Some("instance") || is_terminal_status(&s.status) {
            return false;
        }
        let Some(pid) = s.pid else {
            return false;
        };
        if s.retiring_since.is_none() {
            s.retiring_since = Some(now_ms());
            s.status = "retiring".into();
            s.dirty = true;
            self.subagent_log(handle).info(
                "instance.retire",
                json!({"handle": handle, "pid": pid, "why": why}),
            );
            #[cfg(unix)]
            unsafe {
                libc::killpg(pid, libc::SIGTERM);
            }
            self.persist_subagent(handle);
        }
        true
    }

    /// A reaped pid that is not a control-channel child: an instance child
    /// exited. Close the record; the pending-poll resolves any `subagent.await`.
    pub(crate) fn on_instance_reaped(&mut self, r: &Reaped) -> bool {
        let Some(handle) = self
            .subagents
            .values()
            .find(|s| s.pid == Some(r.pid) && !is_terminal_status(&s.status))
            .map(|s| s.handle.clone())
        else {
            return false;
        };
        // What it spent since the last poll, before its record closes and
        // the poll passes it by.
        self.meter_instance(&handle);
        // One the drain asked to drain itself is left for the next life.
        if self.park_drained_instance(&handle, r) {
            self.release_reaped_instance(&handle, false);
            self.persist_subagent(&handle);
            return true;
        }
        let (status, error) = match (&r.outcome, self.subagents[&handle].retiring_since) {
            (_, Some(_)) => ("retired", None),
            (crate::supervisor::reap::WaitOutcome::Exited(0), None) => ("completed", None),
            (crate::supervisor::reap::WaitOutcome::Exited(c), None) => {
                ("failed", Some(format!("exit {c}")))
            }
            (crate::supervisor::reap::WaitOutcome::Signaled(sig), None) => {
                ("crashed", Some(format!("signal {sig}")))
            }
        };
        let failed = error.is_some();
        let cause = self
            .instance_dir_of(&handle)
            .filter(|_| failed)
            .and_then(|d| exit_cause(&d.join("log"), self.subagents[&handle].log_id));
        self.release_reaped_instance(&handle, failed);
        if let Some(s) = self.subagents.get_mut(&handle) {
            s.status = status.into();
            s.error = error;
            s.result =
                Some(json!({"tier": "instance", "socket": s.socket, "config": s.config_path}));
            s.updated = now_ms();
            s.dirty = true;
        }
        // A child that failed said why in its own log; the parent's says it
        // too, where it outlives the child's directory.
        let mut exited = json!({"handle": handle, "pid": r.pid, "status": status});
        if let Some(cause) = cause {
            exited["cause"] = Value::String(cause);
        }
        self.subagent_log(&handle).info("instance.exited", exited);
        self.persist_subagent(&handle);
        if let Some(tname) = self.recomposing.remove(&handle) {
            self.respawn_recomposed(&handle, &tname);
        }
        true
    }

    /// One line per template the instruction document defined (RFC 0056),
    /// `names` or all of them: the team as it is composed, before any of it
    /// is spawned.
    pub(crate) fn log_document_templates(
        &self,
        names: Option<&std::collections::BTreeSet<String>>,
    ) {
        let Ok(compiled) = compile_templates(&self.settings) else {
            return;
        };
        for (name, t) in &compiled {
            if t.spec.document.is_none() || names.is_some_and(|n| !n.contains(name)) {
                continue;
            }
            let servers: Vec<&str> = t
                .fragment
                .pointer("/mcp/servers")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|s| s.get("name").and_then(Value::as_str))
                .collect();
            let workflows: Vec<&str> = t
                .workflows
                .iter()
                .filter_map(|w| w.get("name").and_then(Value::as_str))
                .collect();
            let skills: Vec<&str> = t.skills.iter().map(|s| s.name.as_str()).collect();
            let origin = t.spec.document.as_ref();
            self.log.info(
                "subagent.template.composed",
                json!({"template": name, "origin": "document",
                       "line": origin.map(|o| o.line), "title": t.spec.title_label(),
                       "reports_to": t.spec.reporting_line(),
                       "tier": t.tier.as_str(), "singleton": t.spec.singleton,
                       "servers": servers.len(), "workflows": workflows.len(), "skills": skills.len(),
                       "server_names": servers, "workflow_names": workflows, "skill_names": skills}),
            );
        }
    }

    /// The org chart (`Settings::org_chart`) as one `agent.org` line, when
    /// anyone in it — this agent, a template or a peer — has a reporting
    /// line or a title: at load, and after a reload that moved it.
    pub(crate) fn log_org_chart(&self) {
        let org = self.settings.org_chart();
        let drawn = org
            .as_array()
            .into_iter()
            .flatten()
            .any(|e| !e["reports_to"].is_null() || !e["title"].is_null());
        if drawn {
            self.log.info("agent.org", json!({"org": org}));
        }
    }

    /// A reload's peers, held to their reporting lines: a peer whose
    /// `reports_to` moved is said (`a2a.peer.reports_to_changed`). The label
    /// is read from the settings, so it is applied once they are swapped in.
    pub(crate) fn follow_peer_lines(
        &self,
        old: &crate::config::settings::Settings,
        new: &crate::config::settings::Settings,
    ) {
        for p in &new.a2a.peers {
            let Some(was) = old.a2a.peers.iter().find(|o| o.name == p.name) else {
                continue;
            };
            if was.reports_to != p.reports_to {
                self.log.info(
                    "a2a.peer.reports_to_changed",
                    json!({"peer": p.name, "from": was.reports_to, "to": p.reports_to}),
                );
            }
        }
    }

    /// Under `subagents.document_agents.start: on_compose`, start the
    /// singleton of each instance-tier template the instruction document
    /// defined — `names`, or all of them — that is not live already. Each
    /// start is an ordinary spawn, under every instance ceiling: one refused
    /// is said and the others still start. Flat agents are workers a step
    /// gives a task, and are not started.
    pub(crate) fn start_document_agents(
        &mut self,
        names: Option<&std::collections::BTreeSet<String>>,
    ) {
        if self.settings.subagents.document_agents.start
            != crate::config::settings::DocumentAgentStart::OnCompose
            || self.draining
        {
            return;
        }
        let Ok(compiled) = compile_templates(&self.settings) else {
            return;
        };
        for (name, t) in &compiled {
            if t.spec.document.is_none()
                || t.tier != Tier::Instance
                || names.is_some_and(|n| !n.contains(name))
            {
                continue;
            }
            // One live already — restored, spawned by a workflow, or being
            // recomposed — is this agent's singleton: nothing to start.
            if self.subagents.values().any(|s| {
                s.template.as_deref() == Some(name.as_str()) && !is_terminal_status(&s.status)
            }) {
                continue;
            }
            let reports_to = t.spec.reporting_line().map(str::to_string);
            match self.instance_run(&super::tools::ToolCaller::default(), name, &json!({})) {
                ToolOutcome::Ready(v, false) => {
                    if v.get("already_live").is_none() {
                        self.log.info(
                            "subagent.template.started",
                            json!({"template": name, "handle": v["handle"], "reports_to": reports_to}),
                        );
                    }
                }
                ToolOutcome::Ready(e, _) => self.log.warn(
                    "subagent.template.start_refused",
                    json!({"template": name, "reports_to": reports_to, "error": e}),
                ),
                ToolOutcome::Deferred(_) | ToolOutcome::Executing => {}
            }
        }
    }

    /// A reload's live instance children, held to the templates it installed
    /// (`old` → `new`, both compiled): a child whose template is gone is
    /// retired; a singleton whose template's composition changed is retired
    /// and started again from the new one once it has exited, with what it
    /// was spawned with. A child of a template that did not change keeps
    /// running. One rule for every template, the operator's and a document's.
    pub(crate) fn recompose_children(
        &mut self,
        old: &BTreeMap<String, CompiledTemplate>,
        new: &BTreeMap<String, CompiledTemplate>,
    ) {
        // A live worker of a template — flat, in-process — is never
        // recomposed, but its record follows the template's reporting line
        // as an instance child's does.
        let workers: Vec<(String, String)> = self
            .subagents
            .values()
            .filter(|s| s.tier.as_deref() != Some("instance") && !is_terminal_status(&s.status))
            .filter_map(|s| Some((s.handle.clone(), s.template.clone()?)))
            .collect();
        for (handle, tname) in workers {
            if let Some(now) = new.get(&tname) {
                self.follow_reports_to(&handle, &tname, now);
            }
        }
        let live: Vec<(String, String)> = self
            .subagents
            .values()
            .filter(|s| s.tier.as_deref() == Some("instance") && !is_terminal_status(&s.status))
            .filter_map(|s| Some((s.handle.clone(), s.template.clone()?)))
            .collect();
        for (handle, tname) in live {
            let Some(was) = old.get(&tname) else {
                continue;
            };
            match new.get(&tname) {
                None => {
                    if self.retire_instance(&handle, "its template was removed") {
                        self.subagent_log(&handle).info(
                            "subagent.template.retired",
                            json!({"template": tname, "handle": handle, "why": "removed"}),
                        );
                    }
                }
                // No longer a singleton instance child: nothing composes the
                // one it was, so it is retired and not started again.
                Some(now)
                    if was.spec.singleton
                        && !now.same_composition(was)
                        && (now.tier != Tier::Instance || !now.spec.singleton) =>
                {
                    let why = if now.tier != Tier::Instance {
                        "its template is no longer an instance child"
                    } else {
                        "its template is no longer a singleton"
                    };
                    if self.retire_instance(&handle, why) {
                        self.subagent_log(&handle).info(
                            "subagent.template.retired",
                            json!({"template": tname, "handle": handle, "why": why}),
                        );
                    }
                }
                Some(now) if was.spec.singleton && !now.same_composition(was) => {
                    // What can refuse the new composition is asked before the
                    // old child goes: one that cannot start keeps it.
                    if let Err(why) = self.recompose_refusal(&handle, &tname, now) {
                        self.subagent_log(&handle).warn(
                            "subagent.template.recompose_refused",
                            json!({"template": tname, "handle": handle, "why": why,
                                   "note": "the running child keeps its composition"}),
                        );
                        self.follow_reports_to(&handle, &tname, now);
                        continue;
                    }
                    if self.retire_instance(&handle, "its template was recomposed") {
                        self.recomposing.insert(handle.clone(), tname.clone());
                        self.subagent_log(&handle).info(
                            "subagent.template.recomposed",
                            json!({"template": tname, "handle": handle, "why": "changed",
                                   "note": "the child is retired, and started again from the new composition once it exits"}),
                        );
                    }
                }
                // Its composition stands, and the child keeps running; where
                // it stands in the document may have moved.
                Some(now) => self.follow_reports_to(&handle, &tname, now),
            }
        }
    }

    /// The live child `handle` of template `tname` keeps running, and its
    /// record follows the reporting line `now` gives it — the operator's
    /// `reports_to`, else the document's: an agent moved to another manager
    /// is not recomposed (its text is its own, and a reporting line is a
    /// label), so this is where its `reports_to` changes. Said, and seen in the feed's
    /// `subagent` item, which carries the record's `reports_to`.
    fn follow_reports_to(&mut self, handle: &str, tname: &str, now: &CompiledTemplate) {
        let to = now.spec.reporting_line().map(str::to_string);
        let Some(s) = self.subagents.get_mut(handle) else {
            return;
        };
        if s.reports_to == to {
            return;
        }
        let from = std::mem::replace(&mut s.reports_to, to.clone());
        s.updated = now_ms();
        s.dirty = true;
        self.persist_subagent(handle);
        self.subagent_log(handle).info(
            "subagent.template.reports_to_changed",
            json!({"template": tname, "handle": handle, "from": from, "to": to}),
        );
    }

    /// Why the live child `handle` could not be started again from the new
    /// composition `now` of template `tname`, asked before it is retired:
    /// everything its respawn checks — pressure that sheds new work, params
    /// it was spawned with that the new template refuses, and the new
    /// configuration composed and checked as the child will check it, its
    /// own workflows compiled. The instance ceilings are not asked: a
    /// respawn replaces its predecessor.
    fn recompose_refusal(
        &self,
        handle: &str,
        tname: &str,
        now: &CompiledTemplate,
    ) -> Result<(), String> {
        if self.pressure.shedding() {
            return Err(format!(
                "{} pressure (shedding new work)",
                self.pressure.cause()
            ));
        }
        let Some(rec) = self.subagents.get(handle) else {
            return Ok(());
        };
        // What `respawn_recomposed` starts the next one with.
        let mut args = rec.spawn_args.clone().unwrap_or_else(|| json!({}));
        args["mode"] = json!("detached");
        let plan = spawn_plan(tname, now, &args)?;
        let (_, durable) = self.spawn_durability(now, &args);
        // Composed in the live child's own directory, where nothing is
        // written but the identity it already holds: the check starts
        // nothing and leaves nothing behind.
        let (Some(dir), Some(socket)) = (self.instance_dir_of(handle), rec.socket.as_deref())
        else {
            return Ok(());
        };
        self.compose_checked(
            tname,
            now,
            &plan,
            &dir,
            socket,
            durable,
            handle,
            &self.trace,
        )
        .map(|_| ())
    }

    /// Start a recomposed singleton again: the template `tname`, as it is
    /// now, with what the retired child `was` was spawned with, for the
    /// principal it worked for and carrying what it carried. Detached: no
    /// call waits on it.
    fn respawn_recomposed(&mut self, was: &str, tname: &str) {
        if self.draining {
            return;
        }
        let Some(rec) = self.subagents.get(was) else {
            return;
        };
        let mut args = rec.spawn_args.clone().unwrap_or_else(|| json!({}));
        args["mode"] = json!("detached");
        let caller = super::tools::ToolCaller {
            principal: rec.principal.clone(),
            ..Default::default()
        };
        let carries = rec.carries.clone();
        // A reload in between may have made it something else: start it
        // again only as the singleton instance child it was.
        let still = compile_templates(&self.settings)
            .ok()
            .and_then(|c| {
                c.get(tname)
                    .map(|t| t.tier == Tier::Instance && t.spec.singleton)
            })
            .unwrap_or(false);
        if !still {
            self.subagent_log(was).info(
                "subagent.template.retired",
                json!({"template": tname, "handle": was,
                       "why": "its template is no longer a singleton instance child"}),
            );
            return;
        }
        match self.instance_spawn(&caller, tname, &args, true) {
            ToolOutcome::Ready(v, false) => {
                let handle = v["handle"].as_str().unwrap_or_default().to_string();
                if let Some(s) = self.subagents.get_mut(&handle) {
                    s.carries = carries;
                    s.dirty = true;
                }
                self.persist_subagent(&handle);
                self.subagent_log(&handle).info(
                    "subagent.template.respawned",
                    json!({"template": tname, "handle": handle, "was": was}),
                );
            }
            ToolOutcome::Ready(e, _) => self.subagent_log(was).warn(
                "subagent.template.respawn_failed",
                json!({"template": tname, "was": was, "error": e}),
            ),
            ToolOutcome::Deferred(_) | ToolOutcome::Executing => {}
        }
    }

    /// The directory the child `handle` was composed in, from its record.
    fn instance_dir_of(&self, handle: &str) -> Option<PathBuf> {
        let config = self.subagents.get(handle)?.config_path.as_deref()?;
        std::path::Path::new(config).parent().map(PathBuf::from)
    }

    /// [`Runtime::release_instance_dir`] for the reaped child `handle`: the
    /// child has read its key, and a respawn is composed it again. A
    /// non-durable child's directory goes with it, unless it `failed`: its log
    /// says why, so the directory stays until this process exits.
    fn release_reaped_instance(&self, handle: &str, failed: bool) {
        if let Some(dir) = self.instance_dir_of(handle) {
            let socket = self.subagents.get(handle).and_then(|s| s.socket.as_deref());
            self.release_instance_dir(&dir, socket, failed);
        }
    }

    /// Restore-time respawn: live instance records whose composed config still
    /// exists come back. The record's handle is the child's identity and its
    /// state is durable, so the respawned daemon picks up where the previous
    /// one stopped. PDEATHSIG takes a child down with its parent, but as a
    /// drain: a child of a parent that died or idle-exited may still be
    /// draining, holding its state, when the next life starts. That one is
    /// respawned once it lets go ([`Runtime::respawn_waiting`]).
    pub(crate) fn respawn_restored_instances(&mut self) {
        let candidates: Vec<(String, String)> = self
            .subagents
            .values()
            .filter(|s| s.tier.as_deref() == Some("instance") && !is_terminal_status(&s.status))
            .filter_map(|s| s.config_path.clone().map(|c| (s.handle.clone(), c)))
            .collect();
        for (handle, config) in candidates {
            // What it spent after the last poll of the previous life, whether
            // or not it comes back.
            self.meter_instance(&handle);
            self.respawn_instance(&handle, &config);
        }
    }

    /// Start the restored child `handle` again from its composed `config`,
    /// or, while its previous life's process still holds its state, wait for
    /// that one to exit.
    fn respawn_instance(&mut self, handle: &str, config: &str) {
        let waited_since = self.respawn_waits.remove(handle).map(|w| w.since);
        let path = PathBuf::from(config);
        let Some(dir) = path.parent().map(|p| p.to_path_buf()) else {
            return;
        };
        // The respawned child is told it was delivered exactly as the
        // first one was, from the composed config it is about to read —
        // the one copy of that prose the child's digest check compares,
        // so no other record of it can drift from what the child sees.
        let Some(delivered) = delivered_prose_of(&path) else {
            if let Some(s) = self.subagents.get_mut(handle) {
                s.status = "failed".into();
                s.error = Some("config lost across restart".into());
            }
            self.persist_subagent(handle);
            return;
        };
        // A child started on state its previous life still holds fails at
        // its store's lock: it waits, and its directory is left as it is
        // until then.
        if let Some(holder) = crate::store::file::lock_holder(&child_state_root(&dir)) {
            self.wait_for_respawn(handle, holder, waited_since);
            return;
        }
        // It signs as this life's agent.
        if let Err(e) = self.recompose_identity(&path) {
            forget_instance_key(&dir);
            if let Some(s) = self.subagents.get_mut(handle) {
                s.status = "failed".into();
                s.error = Some(format!("respawn: {e}"));
            }
            self.persist_subagent(handle);
            return;
        }
        match self.spawn_instance_process(handle, &path, &dir, &None, &delivered) {
            Ok((pid, log_id)) => {
                if let Some(s) = self.subagents.get_mut(handle) {
                    s.pid = Some(pid);
                    s.log_id = Some(log_id);
                    s.status = "running".into();
                    s.attempt += 1;
                    s.retiring_since = None;
                }
                crate::obs::metrics::record_subagent_restart("restored");
                let mut ev = json!({"handle": handle, "pid": pid});
                if let Some(since) = waited_since {
                    ev["waited_ms"] = json!(now_ms().saturating_sub(since));
                }
                self.subagent_log(handle).info("instance.respawn", ev);
                self.persist_subagent(handle);
            }
            Err(e) => {
                forget_instance_key(&dir);
                if let Some(s) = self.subagents.get_mut(handle) {
                    s.status = "failed".into();
                    s.error = Some(format!("respawn: {e}"));
                }
                self.persist_subagent(handle);
            }
        }
    }

    /// Hold the respawn of `handle` until `holder`, its previous life's
    /// process, lets its state go; waiting `since` an earlier tick, else from
    /// now. The record's pid was that process's, which this life neither
    /// reaps nor signals, so it goes.
    fn wait_for_respawn(&mut self, handle: &str, holder: String, since: Option<u64>) {
        if let Some(s) = self.subagents.get_mut(handle) {
            s.pid = None;
        }
        if since.is_none() {
            self.subagent_log(handle).info(
                "instance.respawn_wait",
                json!({"handle": handle, "holder": holder,
                       "within_ms": self.respawn_window_ms(),
                       "note": "its previous life still holds its state; it is respawned once that one exits"}),
            );
        }
        let since = since.unwrap_or_else(now_ms);
        self.respawn_waits
            .insert(handle.to_string(), RespawnWait { since, holder });
    }

    /// How long a restored child's respawn waits for its previous life: the
    /// window this parent gives a child to drain before it kills one.
    fn respawn_window_ms(&self) -> u64 {
        self.settings.lifecycle.drain_timeout().as_millis() as u64 + KILL_GRACE_MS
    }

    /// Each tick: the respawns waiting on a previous life's child go ahead
    /// once it has let its state go. One still held past the drain window is
    /// given up, its record `failed` with the holder named. A drain starts
    /// none of them; their records stay for the next life.
    fn respawn_waiting(&mut self) {
        if self.draining || self.respawn_waits.is_empty() {
            return;
        }
        let now = now_ms();
        let window = self.respawn_window_ms();
        let waiting: Vec<(String, u64)> = self
            .respawn_waits
            .iter()
            .map(|(h, w)| (h.clone(), w.since))
            .collect();
        for (handle, since) in waiting {
            let Some(config) = self
                .subagents
                .get(&handle)
                .filter(|s| !is_terminal_status(&s.status))
                .and_then(|s| s.config_path.clone())
            else {
                self.respawn_waits.remove(&handle);
                continue;
            };
            let state = PathBuf::from(&config)
                .parent()
                .map(child_state_root)
                .unwrap_or_default();
            match crate::store::file::lock_holder(&state) {
                None => self.respawn_instance(&handle, &config),
                Some(holder) if now >= since + window => {
                    self.respawn_waits.remove(&handle);
                    let waited = now.saturating_sub(since);
                    if let Some(s) = self.subagents.get_mut(&handle) {
                        s.status = "failed".into();
                        s.error = Some(format!(
                            "respawn: its state is still locked by {holder} {waited} ms after \
                             this restart; the previous life's child did not exit"
                        ));
                        s.updated = now;
                        s.dirty = true;
                    }
                    // The record first: what the event reports is on it.
                    self.persist_subagent(&handle);
                    self.subagent_log(&handle).warn(
                        "instance.respawn_failed",
                        json!({"handle": handle, "holder": holder, "waited_ms": waited}),
                    );
                }
                Some(holder) => {
                    if let Some(w) = self.respawn_waits.get_mut(&handle) {
                        w.holder = holder;
                    }
                }
            }
        }
    }

    /// `subagent.send` to an instance child: the message rides A2A over the
    /// child's unix socket and lands in its conversation surface. With
    /// `reply` (`{task, id, data}`, from the child's `input_request`) it is
    /// the A2A Structured Input answer, sent on the child's task (RFC 0059
    /// §3.2): the request's gate there takes it, validated against its
    /// schema.
    /// Fire-and-forget from the reactor's view (a thread does the dial). The
    /// send is a span of `trace`, the sending unit's — else of the span the
    /// child was spawned in — so the turn it becomes in the child continues
    /// the sender's trace.
    pub(crate) fn instance_send(
        &mut self,
        handle: &str,
        message: &str,
        reply: Option<&Value>,
        trace: Option<&crate::obs::trace::TraceContext>,
    ) -> ToolOutcome {
        let err = |e: String| ToolOutcome::Ready(Value::String(e), true);
        let Some(s) = self.subagents.get(handle) else {
            return err(format!("no such subagent {handle:?}"));
        };
        if is_terminal_status(&s.status) {
            return err(format!("instance {handle:?} is not running ({})", s.status));
        }
        if let Some(w) = self.respawn_waits.get(handle) {
            return err(format!(
                "instance {handle:?} is not running yet: its respawn waits for {} to exit",
                w.holder
            ));
        }
        let Some(sock) = s.socket.clone() else {
            return err(format!("instance {handle:?} has no A2A socket"));
        };
        #[cfg(feature = "a2a")]
        {
            let endpoint = match crate::config::A2aEndpoint::parse(&format!("unix://{sock}")) {
                Ok(e) => e,
                Err(e) => return err(format!("instance {handle:?}: {e}")),
            };
            let mut parts = Vec::new();
            if !message.trim().is_empty() {
                parts.push(json!({"text": message}));
            }
            let mut task = None;
            if let Some(r) = reply {
                let (Some(t), Some(id)) = (r["task"].as_str(), r["id"].as_str()) else {
                    return err(
                        "subagent.send: reply is {task, id, data}, from the child's input_request"
                            .into(),
                    );
                };
                parts.push(crate::a2a::structured_input::reply_part(
                    Some(id),
                    &r["data"],
                ));
                task = Some(t.to_string());
            }
            let parts = Value::Array(parts);
            let hop = trace
                .cloned()
                .or_else(|| s.trace.clone())
                .map(|t| t.child());
            let log = self.log.in_trace(hop.as_ref());
            let message_id = crate::mcp::a2a_client::mint_message_id();
            let out = Outgoing {
                seq: SEND_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1,
                message_id: message_id.clone(),
                parts,
                task,
                endpoint,
                hop,
                log,
                counted: None,
            };
            // One follower per child carries its sends and reads the answer
            // to the newest; past the cap a send still goes, unfollowed.
            let mut answer = json!({"ok": true, "handle": handle, "delivery": "async", "message_id": message_id});
            if let Some(id) = reply.and_then(|r| r["id"].as_str()) {
                answer["replied_to_request"] = json!(id);
            }
            match self.instance_followers.admit(handle, out) {
                Admit::Joined => {}
                Admit::Started => {
                    let followers = self.instance_followers.clone();
                    let (h, tx) = (handle.to_string(), self.events_tx.clone());
                    let spawned = std::thread::Builder::new()
                        .name(format!("inst.follow:{handle}"))
                        .spawn(move || follow_child(&followers, &h, &tx));
                    if spawned.is_err() {
                        // No thread: the slot it would have drained goes too.
                        self.instance_followers.abandon(handle);
                        return err(format!(
                            "instance {handle:?}: no thread to send the message on"
                        ));
                    }
                }
                Admit::Full(out) => {
                    let h = handle.to_string();
                    std::thread::Builder::new()
                        .name(format!("inst.send:{handle}"))
                        .spawn(move || {
                            let _ = send_one(&h, &out);
                        })
                        .ok();
                    answer["followed"] = json!(false);
                    answer["note"] = json!(format!(
                        "sent, but its answer is not read back: {} children's answers are being read already, the most at once",
                        self.instance_followers.max
                    ));
                }
            }
            ToolOutcome::Ready(answer, false)
        }
        #[cfg(not(feature = "a2a"))]
        {
            let _ = (message, reply, &sock, trace);
            err(format!(
                "instance {handle:?}: subagent.send to an instance child needs --features a2a"
            ))
        }
    }

    /// The `subagent.send` to `handle` that went as `message_id` was
    /// answered to its A2A caller as the task `task_id`: its reply is said
    /// as answering `task_id` (`reply_to`), the id that caller holds.
    #[cfg(feature = "a2a")]
    pub(crate) fn name_instance_send(&mut self, handle: &str, message_id: &str, task_id: &str) {
        /// How many sends' names a child keeps: the follower reads the
        /// answer to the newest alone.
        const KEPT: usize = 16;
        let Some(s) = self.subagents.get_mut(handle) else {
            return;
        };
        s.send_ids
            .push_back((message_id.to_string(), task_id.to_string()));
        while s.send_ids.len() > KEPT {
            s.send_ids.pop_front();
        }
        // A reply that landed before the answer was named is renamed.
        if s.reply_to.as_deref() == Some(message_id) {
            s.reply_to = Some(task_id.to_string());
            s.dirty = true;
        }
    }

    /// An instance child answered a `subagent.send` ([`INSTANCE_REPLY`]):
    /// its answer is the record's `reply`, which `subagent.status` reads and
    /// whose arrival moves the feed's `updated`. Not its `result`: that is the
    /// child's own report, the first of which a `sync` spawn waits on, and an
    /// answer landing there first would take its place. A child that did not
    /// answer leaves the reply as it was, and the log says why.
    ///
    /// Replies are kept in send order: `reply_to` names the send (its
    /// `message_id`) the kept reply answers, and an answer to a send older
    /// than that one's — a slow turn overtaken by a later send's — is not
    /// kept in its place.
    pub(crate) fn on_instance_reply(&mut self, handle: &str, reply: &Value) {
        let Some(s) = self.subagents.get(handle) else {
            return;
        };
        if s.killed || is_terminal_status(&s.status) {
            return;
        }
        let seq = reply["seq"].as_u64().unwrap_or(0);
        let message_id = reply["message_id"].as_str().map(str::to_string);
        let kept_seq = s.reply_seq;
        let log = self.subagent_log(handle);
        match reply["text"].as_str() {
            Some(_) if seq <= kept_seq => log.info(
                "subagent.turn",
                json!({"handle": handle, "status": "completed", "tier": "instance",
                       "message_id": message_id, "kept": false,
                       "why": "a later send's reply is kept already"}),
            ),
            Some(text) => {
                if let Some(s) = self.subagents.get_mut(handle) {
                    s.reply = Some(super::subagents::distill(&Value::String(text.to_string())));
                    // The answer in a shape the child asks for, beside its
                    // words: what a `subagent.send` `reply` answers.
                    s.reply_request = reply
                        .get("input_request")
                        .filter(|r| r.is_object())
                        .cloned();
                    // Said as the id the send's caller was answered with.
                    s.reply_to = message_id.as_ref().map(|m| {
                        s.send_ids
                            .iter()
                            .find(|(sent, _)| sent == m)
                            .map_or_else(|| m.clone(), |(_, task)| task.clone())
                    });
                    s.reply_seq = seq;
                    s.updated = now_ms();
                    s.dirty = true;
                }
                log.info(
                    "subagent.turn",
                    json!({"handle": handle, "status": "completed", "tier": "instance",
                           "message_id": message_id}),
                );
            }
            None => log.warn(
                "subagent.turn",
                json!({"handle": handle, "status": "failed", "tier": "instance",
                       "err": reply["error"]}),
            ),
        }
    }

    /// The A2A peer view of live instance children: the handle is the peer
    /// name, and a `singleton: true` template's name is an alias for its one
    /// live child. Consulted by `a2a_peer_conn` only after the configured
    /// peers, so a configured peer name always wins over a child's.
    #[cfg(feature = "a2a")]
    pub(crate) fn instance_peer_endpoint(&self, name: &str) -> Option<String> {
        self.subagents
            .values()
            .filter(|s| s.tier.as_deref() == Some("instance") && !is_terminal_status(&s.status))
            // Its socket is still its previous life's until it is respawned.
            .filter(|s| !self.respawn_waits.contains_key(&s.handle))
            .find(|s| {
                s.handle == name
                    || (s.template.as_deref() == Some(name)
                        && self
                            .settings
                            .subagents
                            .templates
                            .get(name)
                            .is_some_and(|t| t.singleton))
            })
            .and_then(|s| s.socket.as_ref().map(|sock| format!("unix://{sock}")))
    }

    /// Consume a child's `_instance.*` report, sent to this instance as the
    /// command op it is. `Ok` is the text of the task that records it.
    ///
    /// The listener and `a2a_send` have both refused a non-operator by now;
    /// this is asked all the same, because consuming a report takes the
    /// [`Admitted`] only [`admit`] hands out — so no path to a child's
    /// result, present or future, can get there without the question.
    #[cfg(feature = "a2a")]
    pub(crate) fn instance_op(
        &mut self,
        principal: &crate::a2a::Principal,
        op: InstanceOp,
        args: &Value,
    ) -> Result<String, String> {
        let admitted = admit_caller(principal, op).map_err(|refused| {
            self.log.warn(
                refused.event,
                json!({"op": op.name(), "principal": principal.id, "note": refused.note}),
            );
            format!(
                "{} is a child's report: the child's own, or the operator's",
                op.name()
            )
        })?;
        let report = self.a2a_trace.clone();
        self.consume_instance_op(admitted, args, report.as_ref())
    }

    /// An `_instance.*` report that reached the durable inbox. Returns true
    /// when the event was one — consumed either way, because a malformed
    /// report is control-plane plumbing and must never reach a model, a wait
    /// or a start node.
    #[cfg(feature = "a2a")]
    pub(crate) fn handle_instance_op(&mut self, ev: &crate::state::InboxEvent) -> bool {
        match inbox_report(ev) {
            None => false,
            Some(Ok((admitted, args))) => {
                let op = admitted.op();
                if let Err(e) = self.consume_instance_op(admitted, &args, ev.trace.as_ref()) {
                    self.log
                        .warn("instance.op.fail", json!({"op": op.name(), "err": e}));
                }
                true
            }
            Some(Err(InboxRefusal::NotOperator(op, refused))) => {
                self.log.warn(
                    refused.event,
                    json!({"op": op, "role": ev.payload["role"], "note": refused.note}),
                );
                true
            }
            Some(Err(InboxRefusal::Unknown(op))) => {
                self.log.warn("instance.op.unknown", json!({"op": op}));
                true
            }
        }
    }

    /// Consume a child's report. Its lines are in the trace of the unit that
    /// spawned the child, and name the report's own span — the child's
    /// request, continued — as their `link`.
    #[cfg(feature = "a2a")]
    fn consume_instance_op(
        &mut self,
        admitted: Admitted,
        args: &Value,
        report: Option<&crate::obs::trace::TraceContext>,
    ) -> Result<String, String> {
        let op = admitted.op();
        let link = report.map(crate::obs::trace::TraceContext::traceparent);
        let handle = args["handle"].as_str().unwrap_or("").to_string();
        // A child reports for itself: its channel named it, and no other
        // handle is its to report for.
        if let Some(own) = admitted.child()
            && own != handle
        {
            self.log.warn(
                "instance.op.refused",
                json!({"op": op.name(), "principal": format!("instance:{own}"), "handle": handle,
                       "note": "a child reports for its own handle alone"}),
            );
            return Err(format!(
                "instance:{own} reports for itself alone, and this report is {handle:?}'s"
            ));
        }
        let live = self.subagents.get(&handle).is_some_and(|s| {
            s.tier.as_deref() == Some("instance") && !is_terminal_status(&s.status)
        });
        if !live {
            self.log.warn(
                "instance.op.orphan",
                json!({"op": op.name(), "handle": handle, "note": "no live instance child by that handle"}),
            );
            return Err(format!("no live instance child {handle:?}"));
        }
        // A child's report is the work of the unit that spawned it.
        let ilog = self.subagent_log(&handle);
        match op {
            InstanceOp::Result => {
                if let Some(s) = self.subagents.get_mut(&handle) {
                    // First completion wins: a child may report more than once
                    // (a retry, a second run), and the handle's result must
                    // stay the answer the parent already observed.
                    if s.result.is_none() {
                        s.result = Some(json!({
                            "status": args.get("status").cloned().unwrap_or(Value::Null),
                            "output": args.get("output").cloned().unwrap_or(Value::Null),
                        }));
                        s.updated = now_ms();
                        s.dirty = true;
                        ilog.info("instance.result", json!({"handle": handle, "link": link}));
                        self.persist_subagent(&handle);
                    }
                }
                Ok(format!("result from {handle} recorded"))
            }
            InstanceOp::Emit => {
                let stream = args["stream"].as_str().unwrap_or("").to_string();
                // Only into a stream the child's template mirrors. That list
                // is the producer set the stream-taint check judges at load
                // (`config::taint`); a report into any other stream would put
                // a child's text where the check saw nothing outside feeding.
                let mirrored = self
                    .subagents
                    .get(&handle)
                    .and_then(|r| r.template.as_deref())
                    .and_then(|t| self.settings.subagents.templates.get(t))
                    .is_some_and(|t| t.mirror_streams.iter().flatten().any(|m| *m == stream));
                if !mirrored {
                    ilog.warn(
                        "instance.mirror.fail",
                        json!({"handle": handle, "stream": stream,
                               "err": "not one of the template's mirror_streams"}),
                    );
                    return Err(format!(
                        "stream {stream:?} is not one of instance child {handle:?}'s mirror_streams"
                    ));
                }
                let event = args.get("event").cloned().unwrap_or(Value::Null);
                let subject = event["subject"].as_str().unwrap_or("").to_string();
                let correlation = event["correlation"].as_str().map(str::to_string);
                let data = event.get("data").cloned().unwrap_or(Value::Null);
                let id = format!("{handle}/{}", event["id"].as_str().unwrap_or("?"));
                let source = format!("instance:{handle}");
                // The mirrored copy keeps the span the child's event was
                // produced in, so a consumer here continues the child's trace.
                let produced = crate::obs::trace::TraceContext::from_members(&event);
                match self.append_event(
                    &stream,
                    &subject,
                    correlation.as_deref(),
                    data,
                    &id,
                    &source,
                    produced.as_ref(),
                ) {
                    Ok(seq) => {
                        self.stream_dirty = true;
                        ilog.info(
                            "instance.mirror",
                            json!({"handle": handle, "stream": stream, "seq": seq, "link": link}),
                        );
                        Ok(format!("event mirrored into {stream} at {seq}"))
                    }
                    Err(e) => {
                        ilog.warn(
                            "instance.mirror.fail",
                            json!({"handle": handle, "stream": stream, "err": e}),
                        );
                        Err(e)
                    }
                }
            }
        }
    }

    /// Budget metering for instance children: a DURABLE child's manifest
    /// carries its governor counters, so read the lifetime total every few
    /// seconds and charge the DELTA against the parent's windows. Charging the
    /// delta rather than the total is what keeps repeated polls from
    /// double-billing, and it makes a spawned desk draw down its sponsor's
    /// budget instead of spending off the books. A non-durable child has no
    /// manifest, so its usage is invisible by construction.
    ///
    /// The polls are this runtime's own: another runtime in the process (an
    /// embedder's, a test's) keeps its own clock.
    fn meter_instances(&mut self) {
        let now = now_ms();
        if now.saturating_sub(self.instances_metered_at) < METER_EVERY_MS {
            return;
        }
        self.instances_metered_at = now;
        let live: Vec<String> = self
            .subagents
            .values()
            .filter(|s| s.tier.as_deref() == Some("instance") && !is_terminal_status(&s.status))
            .map(|s| s.handle.clone())
            .collect();
        for handle in live {
            self.meter_instance(&handle);
        }
    }

    /// Charge the parent for what the durable instance child `handle` spent
    /// since it was last charged: its manifest's lifetime total less the
    /// `tokens` on its record, which is what has been charged so far and is
    /// kept with the record, so a restarted parent charges on from it. Called
    /// by the poll, and once more as the child is reaped or found again at a
    /// restart, so a child that ends between two polls is not let off what
    /// it spent since the last.
    fn meter_instance(&mut self, handle: &str) {
        let Some(s) = self
            .subagents
            .get(handle)
            .filter(|s| s.tier.as_deref() == Some("instance") && s.durable)
        else {
            return;
        };
        let charged = s.tokens;
        let Some(manifest) = s
            .config_path
            .as_deref()
            .and_then(|c| std::path::Path::new(c).parent())
            .zip(s.template.as_deref())
            .and_then(|(dir, t)| child_manifest_path(dir, &instance_child_name(&self.instance, t)))
        else {
            return;
        };
        let Some(total) = read_child_lifetime_tokens(&manifest) else {
            return;
        };
        let delta = total.saturating_sub(charged);
        if delta == 0 {
            return;
        }
        // A budget counts tokens in and out alike (`Usage::total`), so the
        // delta is charged as one figure.
        self.governor.charge(
            crate::wire::intel::Usage {
                input_tokens: delta,
                output_tokens: 0,
                ..Default::default()
            },
            &[],
            now_ms(),
        );
        if let Some(s) = self.subagents.get_mut(handle) {
            s.tokens = total;
            s.dirty = true;
        }
        self.subagent_log(handle).info(
            "instance.metered",
            json!({"handle": handle, "delta_tokens": delta, "total_tokens": total}),
        );
        self.persist_subagent(handle);
    }

    fn instance_bucket_take(&mut self) -> bool {
        static BUCKET: std::sync::Mutex<Option<crate::supervisor::tree::TokenBucket>> =
            std::sync::Mutex::new(None);
        let mut g = BUCKET.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_none() {
            let rate = self
                .settings
                .limits
                .subagents
                .instances
                .rate
                .clone()
                .unwrap_or_else(|| "4/1h".into());
            let (burst, per_s) = crate::supervisor::tree::parse_rate(&rate).unwrap_or((4, 3600.0));
            *g = Some(crate::supervisor::tree::TokenBucket::new(
                burst,
                f64::from(burst) / per_s,
            ));
        }
        g.as_mut().map(|b| b.try_take()).unwrap_or(true)
    }

    /// The directory the child `handle` is composed in: its `config.json`,
    /// `log`, `a2a.sock` and, when durable, its own file store in `state/`. A
    /// durable child's is under `root`, this parent's
    /// [`durable_instances_root`], where the parent finds it again in its next
    /// life. A non-durable child's (no `root`) is in this process's private
    /// directory, so no other parent ever reads it and none of it outlives
    /// this process.
    fn instance_dir(&mut self, handle: &str, root: Option<PathBuf>) -> Result<PathBuf, String> {
        match root {
            Some(root) => Ok(root.join(handle)),
            None => self.private_instances_dir().map(|d| d.join(handle)),
        }
    }

    /// This process's private directory for its non-durable instance
    /// children, made at the first of them: `agentd-<process nonce>` under
    /// this user's runtime directory ([`user_runtime_dir`]), else the system
    /// temp directory, mode 0700. A directory already at that path is refused
    /// rather than used, so it holds no other process's children; it is
    /// removed when the runtime ends.
    fn private_instances_dir(&mut self) -> Result<PathBuf, String> {
        if let Some(d) = &self.private_instances {
            return Ok(d.0.clone());
        }
        // Under `spawn.instance_uid` the children's uid must reach the
        // directory: it is under the system temporary directory, which
        // every uid may enter, and others may pass through it but not list
        // it. Each child's own directory inside is made the child's.
        let other_uid = self.settings.spawn.instance().is_some();
        let base = if other_uid {
            std::env::temp_dir()
        } else {
            user_runtime_dir(std::env::var_os("XDG_RUNTIME_DIR")).unwrap_or_else(std::env::temp_dir)
        };
        let dir = base.join(format!("agentd-{}", self.process_nonce));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, if other_uid { 0o711 } else { 0o700 });
        builder
            .create(&dir)
            .map_err(|e| format!("create {}: {e}", dir.display()))?;
        self.private_instances = Some(PrivateDir(dir.clone()));
        Ok(dir)
    }

    /// Let go of the directory `dir` a child was composed in, once the child
    /// has exited or was never started: the key copy it was composed is
    /// removed ([`forget_instance_key`]), and so are a non-durable child's
    /// `socket` and, unless asked to `keep` it, its whole directory, since
    /// nothing reads them again. A kept one goes with this process's private
    /// directory.
    fn release_instance_dir(&self, dir: &std::path::Path, socket: Option<&str>, keep: bool) {
        forget_instance_key(dir);
        if self
            .private_instances
            .as_ref()
            .is_some_and(|p| dir.starts_with(&p.0))
        {
            if let Some(s) = socket {
                let _ = std::fs::remove_file(s);
            }
            if !keep {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    fn persist_subagent(&mut self, handle: &str) {
        if let Some(s) = self.subagents.get(handle)
            && s.durable
        {
            let _ = self.durable.put(
                crate::state::Kind::Subagent,
                handle,
                serde_json::to_value(s).unwrap_or(Value::Null),
                None,
            );
        }
        if let Some(s) = self.subagents.get_mut(handle) {
            s.dirty = false;
        }
    }
}

/// The instance daemon's command: same binary, `--config <path>`, its
/// environment the allow-list (`sec::harden`: the baseline, the variables
/// the composed file's secret references and `aws` credentials read, the
/// intelligence family's config aliases for credentials, the operator's
/// `spawn.env_passthrough` — the composed file is the child's whole config),
/// own process group, template rlimits, stdout and stderr to `log_file` —
/// and no other descriptor the process holds, however the process was
/// started.
///
/// `delivered` is the instruction prose the composed config carries, which
/// this parent already delivered: its digest rides beside the child marker so
/// the child uses that text as written instead of delivering it again.
fn instance_command(
    exe: &std::path::Path,
    config_path: &std::path::Path,
    log_file: std::fs::File,
    limits: &Option<Value>,
    delivered: &str,
    channel: Option<&std::os::fd::OwnedFd>,
    run_as: Option<(u32, u32)>,
) -> Result<std::process::Command, String> {
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--config")
        .arg(config_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(
            log_file.try_clone().map_err(|e| e.to_string())?,
        ))
        .stderr(std::process::Stdio::from(log_file));
    let composed: Value = std::fs::read(config_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let mut wanted = crate::sec::harden::wanted_by(&composed);
    for (k, _) in std::env::vars() {
        let alias = k.starts_with(crate::config::paths::ENV_PREFIX);
        // The intelligence credentials ride the environment (a composed file
        // never holds an inline one); which model the child runs is in its
        // composed file, said once, so the parent's choice of it in the
        // environment would contradict the template's.
        let choice = k.ends_with("_INTELLIGENCE_MODEL")
            || k.contains("_INTELLIGENCE_MODELS_")
            || k.contains("_INTELLIGENCE_ROLES");
        if alias && k.contains("INTELLIGENCE") && !choice {
            wanted.insert(k);
        }
    }
    cmd.env(crate::supervisor::reap::INSTANCE_CHILD_ENV, "1");
    cmd.env(
        crate::supervisor::reap::PARENT_PID_ENV,
        std::process::id().to_string(),
    );
    cmd.env(
        crate::supervisor::reap::INSTANCE_DELIVERED_ENV,
        instruction_md::digest(delivered.as_bytes()),
    );
    let (memory_bytes, cpu_seconds) = parse_instance_rlimits(limits)?;
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(move || {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if let Some(b) = memory_bytes {
                    let lim = libc::rlimit {
                        rlim_cur: b,
                        rlim_max: b,
                    };
                    if libc::setrlimit(libc::RLIMIT_AS, &lim) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                if let Some(c) = cpu_seconds {
                    let lim = libc::rlimit {
                        rlim_cur: c,
                        rlim_max: c + 5,
                    };
                    if libc::setrlimit(libc::RLIMIT_CPU, &lim) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
    }
    // An instance is handed its log and its channel to this parent, and
    // nothing else: every descriptor from 3 up is marked, and the channel
    // then placed at its number unmarked.
    crate::signals::pass_only_stdio(&mut cmd);
    #[cfg(unix)]
    if let Some(end) = channel {
        crate::a2a::channel::hand_to(&mut cmd, end);
    }
    #[cfg(not(unix))]
    let _ = channel;
    // An instance is a supervisor of its own, and is handed none of this
    // one's supervisor-only secrets, nor any variable outside the
    // allow-list — and, where this configuration holds a supervisor-only
    // key, it opens neither the vault nor a key file. Its own directory —
    // its config, log, socket and store, under this store's root when it is
    // durable — stays its own.
    crate::sec::harden::confine(&mut cmd, &wanted);
    // Under `spawn.instance_uid` it starts as that uid, holding no
    // capability, before it enters its Landlock domain.
    if let Some(ids) = run_as {
        crate::sec::worker::start_instance_as(&mut cmd, ids);
    }
    let own: Vec<std::path::PathBuf> = config_path
        .parent()
        .map(|d| d.to_path_buf())
        .into_iter()
        .collect();
    crate::sec::landlock::confine_beside(&mut cmd, &own).map_err(|e| e.to_string())?;
    Ok(cmd)
}

/// Make the instance directory `dir` — its config, its log, a key copy, and
/// whatever a respawned child left in it — the instance uid's (`ids`), after
/// checking that uid can reach it: every directory above it must let the
/// uid pass. A durable child's directory is under this store's root, which
/// the operator makes passable for the instance uid (`docs/subagents.md`);
/// agentd changes the owner of nothing outside the directory it made.
fn make_own(dir: &std::path::Path, (uid, gid): (u32, u32)) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    for a in dir.ancestors().skip(1) {
        let Ok(m) = std::fs::metadata(a) else {
            continue;
        };
        let passes =
            m.uid() == uid || m.mode() & 0o001 != 0 || (m.gid() == gid && m.mode() & 0o010 != 0);
        if !passes {
            return Err(format!(
                "spawn.instance_uid {uid} cannot reach {}: {} is not passable for it (o+x) — make the path to the instance directories passable for the instance uid",
                dir.display(),
                a.display()
            ));
        }
    }
    fn walk(p: &std::path::Path, uid: u32, gid: u32) -> Result<(), String> {
        std::os::unix::fs::lchown(p, Some(uid), Some(gid))
            .map_err(|e| format!("make {} the instance uid's: {e}", p.display()))?;
        let is_dir = std::fs::symlink_metadata(p)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false);
        if is_dir {
            for e in std::fs::read_dir(p)
                .map_err(|e| format!("read {}: {e}", p.display()))?
                .flatten()
            {
                walk(&e.path(), uid, gid)?;
            }
        }
        Ok(())
    }
    walk(dir, uid, gid)
}

/// Whether `v` spells a secret reference anywhere.
fn names_a_secret(v: &Value) -> bool {
    match v {
        Value::String(s) => crate::sec::secret::has_secret_ref(s),
        Value::Array(a) => a.iter().any(names_a_secret),
        Value::Object(o) => o.values().any(names_a_secret),
        _ => false,
    }
}

/// Instance rlimits: `{memory, cpu}` only (compile enforced it; parse here).
fn parse_instance_rlimits(limits: &Option<Value>) -> Result<(Option<u64>, Option<u64>), String> {
    let Some(l) = limits else {
        return Ok((None, None));
    };
    let memory = match l.get("memory").and_then(Value::as_str) {
        None => None,
        Some(m) => Some(
            crate::runtime::pressure::parse_bytes(m).map_err(|e| format!("limits.memory: {e}"))?,
        ),
    };
    let cpu = match l.get("cpu").and_then(Value::as_str) {
        None => None,
        Some(c) => Some(
            crate::config::parse_duration(c)
                .map_err(|e| format!("limits.cpu: {e}"))?
                .as_secs()
                .max(1),
        ),
    };
    Ok((memory, cpu))
}

/// How often the parent reads its durable instance children's spend.
const METER_EVERY_MS: u64 = 5_000;

/// The name a child composed from the template `template` runs under: its
/// `agent.name`, and so the instance segment of every key its store writes.
fn instance_child_name(parent: &str, template: &str) -> String {
    format!("{parent}/{template}")
}

/// The store a durable child is composed with: a file store in `state/` in
/// its directory `dir`, under the default prefix.
fn durable_child_store(dir: &std::path::Path) -> Value {
    json!({"kind": "file", "file": {"path": child_state_root(dir).display().to_string()}})
}

/// The root of the file store a durable child composed in `dir` runs on.
fn child_state_root(dir: &std::path::Path) -> PathBuf {
    dir.join("state")
}

/// The file a durable child's manifest is in: its key, under the store the
/// child is composed with ([`durable_child_store`]) and the name it runs
/// under (`name`, [`instance_child_name`]), where the file store puts that
/// key ([`crate::store::file::key_path`]). The name is composed, so it is
/// two segments of the key, and two directories.
fn child_manifest_path(dir: &std::path::Path, name: &str) -> Option<PathBuf> {
    let store: crate::config::settings::Store =
        serde_json::from_value(durable_child_store(dir)).ok()?;
    let key = crate::store::key(
        store.prefix(),
        name,
        crate::state::Kind::Manifest.as_str(),
        crate::state::MANIFEST_ID,
    );
    crate::store::file::key_path(&crate::config::settings::file_store_root(&store), &key).ok()
}

/// Read a child's lifetime token total from its manifest at `manifest`
/// ([`child_manifest_path`]). The manifest's `budget` is the child
/// governor's `to_value()`: the `instance` scope's `lifetime_used`.
fn read_child_lifetime_tokens(manifest: &std::path::Path) -> Option<u64> {
    let text = std::fs::read_to_string(manifest).ok()?;
    serde_json::from_str::<Value>(&text)
        .ok()?
        .pointer("/state/budget/instance/lifetime_used")
        .and_then(Value::as_u64)
}

/// The [`super::events::Event::Background`] id prefix an instance child's
/// reply to `subagent.send` comes back to the loop under, its handle after.
pub(crate) const INSTANCE_REPLY: &str = "instance.reply:";

/// How long a `subagent.send` to an instance child waits for its reply: a
/// turn of the child's, which may call tools and models.
#[cfg(feature = "a2a")]
const INSTANCE_REPLY_WAIT: std::time::Duration = std::time::Duration::from_secs(600);

/// The most instance children whose `subagent.send` answers are read back
/// at once, one follower thread each, across this process.
#[cfg(feature = "a2a")]
pub(crate) const FOLLOWERS_MAX: usize = 32;

/// How long a follower waits before its first look at a sent task, and the
/// longest it waits between looks: the wait doubles from the first to that.
#[cfg(feature = "a2a")]
const FOLLOW_FIRST: std::time::Duration = std::time::Duration::from_millis(500);
#[cfg(feature = "a2a")]
const FOLLOW_MAX: std::time::Duration = std::time::Duration::from_secs(5);

/// The order of this process's sends to instance children: what a reply
/// is kept by ([`Runtime::on_instance_reply`]).
#[cfg(feature = "a2a")]
static SEND_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// One `subagent.send` to an instance child, on its way.
#[cfg(feature = "a2a")]
pub(crate) struct Outgoing {
    /// Its place in [`SEND_SEQ`].
    pub seq: u64,
    /// The A2A `messageId` it goes with, which the send's answer names.
    pub message_id: String,
    pub parts: Value,
    /// The child's task the send continues: an answer to its input
    /// request.
    pub task: Option<String>,
    pub endpoint: crate::config::A2aEndpoint,
    /// The span the send is, which the child's turn continues.
    pub hop: Option<crate::obs::trace::TraceContext>,
    pub log: crate::obs::log::Logger,
    /// Counted in [`Followers::sending`] from when it is admitted until it
    /// is dropped: sent, failed, or abandoned with its slot.
    pub counted: Option<Sending>,
}

/// How a send was taken by [`Followers::admit`].
#[cfg(feature = "a2a")]
pub(crate) enum Admit {
    /// The child had no follower: one is to be started for it, with this
    /// send first.
    Started,
    /// The child's follower takes it, next.
    Joined,
    /// No follower for it: [`FOLLOWERS_MAX`] children have one already.
    /// The send is handed back, to go unfollowed.
    Full(Box<Outgoing>),
}

/// What a follower does next ([`Followers::next`]).
#[cfg(feature = "a2a")]
enum Next {
    Send(Box<Outgoing>),
    /// Look at the task it follows again.
    Look,
    /// Nothing to send, nothing followed: it has gone.
    Done,
}

/// What waits to be sent to each child that has a follower.
#[cfg(feature = "a2a")]
type Slots = std::collections::HashMap<String, std::collections::VecDeque<Box<Outgoing>>>;

/// The followers of `subagent.send` to instance children: at most one per
/// child, at most `max` across the process. A child's follower sends its
/// messages in order and reads the answer to the newest one; a send to a
/// child that has a follower is handed to it, never another thread.
#[cfg(feature = "a2a")]
#[derive(Clone)]
pub(crate) struct Followers {
    inner: std::sync::Arc<(std::sync::Mutex<Slots>, std::sync::Condvar)>,
    /// Sends taken and not yet answered or failed — queued or on the wire.
    /// While any is, the process is not idle: a job's last `subagent.send`
    /// was lost when the job exited before its follower had sent it.
    sending: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    pub max: usize,
}

/// One send counted in [`Followers::sending`] until it is dropped, however
/// the send ends.
#[cfg(feature = "a2a")]
pub(crate) struct Sending(std::sync::Arc<std::sync::atomic::AtomicUsize>);

#[cfg(feature = "a2a")]
impl Drop for Sending {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(feature = "a2a")]
impl Followers {
    pub(crate) fn new(max: usize) -> Followers {
        Followers {
            inner: Default::default(),
            sending: Default::default(),
            max,
        }
    }

    /// How many sends are queued or on the wire.
    pub(crate) fn sending(&self) -> usize {
        self.sending.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn slots(&self) -> std::sync::MutexGuard<'_, Slots> {
        self.inner.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Take `out`, a send to `child`.
    pub(crate) fn admit(&self, child: &str, mut out: Outgoing) -> Admit {
        self.sending
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        out.counted = Some(Sending(std::sync::Arc::clone(&self.sending)));
        let mut slots = self.slots();
        if let Some(outbox) = slots.get_mut(child) {
            outbox.push_back(Box::new(out));
            self.inner.1.notify_all();
            return Admit::Joined;
        }
        if slots.len() >= self.max {
            return Admit::Full(Box::new(out));
        }
        slots.insert(
            child.to_string(),
            std::collections::VecDeque::from([Box::new(out)]),
        );
        Admit::Started
    }

    /// The follower of `child` that was to be started was not: its slot,
    /// and what waits in it, go.
    pub(crate) fn abandon(&self, child: &str) {
        self.slots().remove(child);
    }

    /// How many children have a follower.
    #[cfg(test)]
    pub(crate) fn live(&self) -> usize {
        self.slots().len()
    }

    /// What `child`'s follower does next: send what waits, else — while it
    /// follows a task (`look_in`) — look at it again once that long has
    /// passed, or sooner should a send come; with nothing to follow, it
    /// leaves, and its slot goes in the same breath, so a send after that
    /// starts a follower anew.
    fn next(&self, child: &str, look_in: Option<std::time::Duration>) -> Next {
        let mut slots = self.slots();
        let until = look_in.map(|d| std::time::Instant::now() + d);
        loop {
            match slots.get_mut(child).and_then(|o| o.pop_front()) {
                Some(out) => return Next::Send(out),
                None => {
                    let Some(until) = until else {
                        slots.remove(child);
                        return Next::Done;
                    };
                    let now = std::time::Instant::now();
                    if now >= until {
                        return Next::Look;
                    }
                    slots = self
                        .inner
                        .1
                        .wait_timeout(slots, until - now)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
            }
        }
    }
}

/// Send `out` to the child `handle`, as its CLIENT span: the child's
/// answer to the `SendMessage`, or why there is none (logged).
#[cfg(feature = "a2a")]
fn send_one(handle: &str, out: &Outgoing) -> Option<Value> {
    let start = crate::obs::otel::now_unix_nanos();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let auth = crate::mcp::a2a_client::PeerAuth {
        trace: out.hop.clone(),
        ..Default::default()
    };
    let sent = crate::mcp::a2a_client::send(
        &out.endpoint,
        auth,
        &out.parts,
        None,
        out.task.as_deref(),
        Some(&out.message_id),
        deadline,
    );
    // The send is the CLIENT span the child's task continues.
    crate::obs::otel::span(
        out.hop.as_ref(),
        &format!("instance.send {handle}"),
        crate::obs::otel::Kind::Client,
        start,
    )
    .attr("rpc.system", "jsonrpc")
    .attr("rpc.method", "SendMessage")
    .attr("agentd.instance.handle", handle)
    .end(sent.is_ok());
    match sent {
        Ok(reply) => {
            out.log.info(
                "instance.send",
                json!({"handle": handle, "message_id": out.message_id}),
            );
            Some(reply)
        }
        Err(e) => {
            out.log.warn(
                "instance.send",
                json!({"handle": handle, "message_id": out.message_id, "err": e}),
            );
            None
        }
    }
}

/// The task a follower reads for the answer to one send.
#[cfg(feature = "a2a")]
struct Following {
    seq: u64,
    message_id: String,
    task: Box<crate::mcp::a2a_client::SentTask>,
    until: std::time::Instant,
    every: std::time::Duration,
}

/// The follower of the instance child `handle`: it sends what is handed to
/// it ([`Followers::admit`]) in order, and reads the answer to the newest
/// send — a newer send's task takes the place of the one it read — looking
/// at the task after [`FOLLOW_FIRST`], then at twice the wait each time up
/// to [`FOLLOW_MAX`], for at most [`INSTANCE_REPLY_WAIT`]. Each answer goes
/// to the loop as the [`INSTANCE_REPLY`] of the child, with the send it
/// answers. It ends once nothing is left to send or follow.
#[cfg(feature = "a2a")]
fn follow_child(
    followers: &Followers,
    handle: &str,
    tx: &std::sync::mpsc::Sender<super::events::Event>,
) {
    use crate::mcp::a2a_client::{DelegateOutcome, Sent};
    let answer = |seq: u64, message_id: &str, outcome: DelegateOutcome| {
        let mut result = match outcome {
            DelegateOutcome::Distillate(text) => json!({"text": text}),
            DelegateOutcome::Error(e) => json!({"error": e}),
            // The child asks for an answer in a shape: its words, and the
            // request whose schema the answer must match.
            DelegateOutcome::InputRequest(r) => json!({"text": r["text"], "input_request": r}),
        };
        result["seq"] = json!(seq);
        result["message_id"] = json!(message_id);
        let _ = tx.send(super::events::Event::Background {
            id: format!("{INSTANCE_REPLY}{handle}"),
            result,
        });
    };
    let mut following: Option<Following> = None;
    loop {
        let look_in = following.as_ref().map(|f| {
            f.every
                .min(f.until.saturating_duration_since(std::time::Instant::now()))
        });
        match followers.next(handle, look_in) {
            Next::Done => return,
            Next::Send(out) => {
                let Some(reply) = send_one(handle, &out) else {
                    continue;
                };
                let auth = crate::mcp::a2a_client::PeerAuth {
                    trace: out.hop.clone(),
                    ..Default::default()
                };
                match crate::mcp::a2a_client::settle_sent(&out.endpoint, auth, &reply) {
                    Sent::Answered(outcome) => answer(out.seq, &out.message_id, outcome),
                    Sent::Running(task) => {
                        following = Some(Following {
                            seq: out.seq,
                            message_id: out.message_id,
                            task,
                            until: std::time::Instant::now() + INSTANCE_REPLY_WAIT,
                            every: FOLLOW_FIRST,
                        });
                    }
                }
            }
            Next::Look => {
                let Some(f) = following.as_mut() else {
                    continue;
                };
                let outcome = if std::time::Instant::now() >= f.until {
                    Some(f.task.still_running())
                } else {
                    f.task.look(f.until)
                };
                match outcome {
                    Some(outcome) => {
                        answer(f.seq, &f.message_id, outcome);
                        following = None;
                    }
                    None => f.every = (f.every * 2).min(FOLLOW_MAX),
                }
            }
        }
    }
}

/// How much of a failed child's log [`exit_cause`] reads, from its end.
const EXIT_CAUSE_TAIL: u64 = 16 * 1024;

/// What a child that failed logged it failed of: the `err` of the last
/// `proc.exit` in its `log` — while that is the file this parent opened for
/// it, `expect` ([`super::subagent_log::open_child_log`]): the directory is
/// the child's, and so is whatever it left at `log`.
fn exit_cause(log: &std::path::Path, expect: Option<super::subagent_log::LogId>) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = super::subagent_log::open_child_log(log, expect).ok()?;
    let len = f.metadata().ok()?.len();
    f.seek(SeekFrom::Start(len.saturating_sub(EXIT_CAUSE_TAIL)))
        .ok()?;
    let mut tail = Vec::new();
    f.take(EXIT_CAUSE_TAIL).read_to_end(&mut tail).ok()?;
    String::from_utf8_lossy(&tail)
        .lines()
        .rev()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["event"] == "proc.exit")
        .and_then(|v| v.get("err")?.as_str().map(str::to_string))
}

/// The child's unix-socket path: `a2a.sock` in its directory `dir`, or,
/// where the child's listener could not bind that
/// ([`crate::a2a::socket::fits`]), a name in the temp directory `tmp` derived
/// from `dir` — that is its parent's and its handle's alone, and the same in
/// each of a durable parent's lives. `Err` when neither fits.
fn instance_socket_path(dir: &std::path::Path, tmp: &std::path::Path) -> Result<String, String> {
    use crate::a2a::socket::fits;
    let own = dir.join("a2a.sock");
    if fits(&own) {
        return Ok(own.display().to_string());
    }
    let id = crate::sha::sha256_hex(dir.as_os_str().as_encoded_bytes());
    let fallback = tmp.join(format!("agentd-{}.sock", &id[..16]));
    if fits(&fallback) {
        return Ok(fallback.display().to_string());
    }
    Err(format!(
        "no socket path for the child is short enough to bind: {} and {} are both too long; a shorter TMPDIR makes room",
        own.display(),
        fallback.display()
    ))
}

/// Where a durable parent keeps its instance children, one directory per
/// handle — `<state>/subagents/<store>/<prefix>/<instance>` — or `None` when
/// its store does not outlive its process (`memory`, `none`).
///
/// A durable parent is the state its store keeps under `<prefix>/<instance>`
/// ([`crate::store::key`]), so the same daemon finds its children here in
/// every life and no other daemon is handed them; `<store>` says which store
/// that state is in. A file store's directory is under the store's own root,
/// which one daemon holds at a time, so it is `file`. An mcp or http store is
/// a fleet's, so its parent's children are under the default state
/// directory, and `<store>` is the kind and a digest of the store's address:
/// two parents of one name and prefix on two stores are two daemons.
fn durable_instances_root(
    settings: &crate::config::settings::Settings,
    instance: &str,
) -> Option<PathBuf> {
    use crate::config::settings::{Store, StoreKind, file_store_root};
    let store = &settings.store;
    let fleet = |kind: &str, address: &str| {
        let id = crate::sha::sha256_hex(address.as_bytes());
        (
            file_store_root(&Store::default()),
            format!("{kind}-{}", &id[..12]),
        )
    };
    let (base, which) = match store.kind {
        StoreKind::Memory | StoreKind::None => return None,
        StoreKind::File => (file_store_root(store), "file".to_string()),
        StoreKind::Mcp => {
            let server = store.mcp.as_ref().map_or("", |m| m.server.as_str());
            let address = settings
                .mcp
                .servers
                .iter()
                .find(|s| s.name == server)
                .map_or(server, |s| s.endpoint.as_str());
            fleet("mcp", address)
        }
        StoreKind::Http => fleet(
            "http",
            store.http.as_ref().map_or("", |h| h.base_url.as_str()),
        ),
    };
    let segment = crate::store::file::encode;
    Some(
        base.join("subagents")
            .join(which)
            .join(segment(store.prefix()))
            .join(segment(instance)),
    )
}

/// `$XDG_RUNTIME_DIR` (`var`) when it is what the XDG base directory
/// specification says it is: a directory this process's user owns that no
/// other user can use (mode 0700). One this user was handed by another —
/// `sudo -E` keeps root's `/run/user/0` — or any other directory is not.
fn user_runtime_dir(var: Option<std::ffi::OsString>) -> Option<PathBuf> {
    let dir = PathBuf::from(var?);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(&dir).ok()?;
        let me = unsafe { libc::geteuid() };
        (m.is_dir() && m.uid() == me && m.mode() & 0o077 == 0).then_some(dir)
    }
    #[cfg(not(unix))]
    {
        dir.is_dir().then_some(dir)
    }
}

/// A directory of this process's own for its non-durable instance children
/// ([`Runtime::private_instances_dir`]), removed with everything in it when
/// the runtime that made it ends.
pub(crate) struct PrivateDir(PathBuf);

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The delivered prose a composed config file carries, as the child's loader
/// reads it — `agent.instruction` is the one string its `${VAR}`
/// substitution leaves alone, so the file's text is the child's text; `None`
/// when the file is gone or is not a composed config.
fn delivered_prose_of(config: &std::path::Path) -> Option<String> {
    let doc: Value = serde_json::from_slice(&std::fs::read(config).ok()?).ok()?;
    Some(doc.get("agent")?.get("instruction")?.as_str()?.to_string())
}

/// Boot the composed document through the same typing + resolution +
/// validation a config file gets. Errors are the aggregate report. `prose`
/// is the instruction the composed document carries, delivered here: it is
/// checked as the child will read it, not delivered a second time. The
/// child's settings, once they validate.
fn validate_composed(
    doc: &Value,
    prose: &str,
) -> Result<crate::config::settings::Settings, String> {
    let mut settings =
        crate::config::settings::Settings::from_delivered_document(doc.clone(), "template", prose)
            .map_err(|e| e.to_string())?;
    let res = crate::config::settings::resolve_companies(&mut settings);
    crate::config::settings::registries::complete(&mut settings);
    let loaded = crate::config::settings::Loaded {
        settings,
        doc: doc.clone(),
        file_doc: doc.clone(),
        files: Vec::new(),
        warnings: Vec::new(),
        trace: Default::default(),
    };
    let diags = crate::config::settings::validate(&loaded);
    let mut errs = res;
    errs.extend(diags.errors);
    if errs.is_empty() {
        Ok(loaded.settings)
    } else {
        Err(errs.join("; "))
    }
}

/// What a spawn of a template starts the child with, checked: its params,
/// the prose they fold into, its `until` signal and its mode.
struct SpawnPlan {
    params: Map<String, Value>,
    prose: String,
    until: Option<String>,
    mode: String,
}

/// The [`SpawnPlan`] of template `tname` (`t`) spawned with `args`, or the
/// spawn's refusal: params the template refuses, params that introduce
/// machinery or name a secret, a mode the template cannot run in.
fn spawn_plan(tname: &str, t: &CompiledTemplate, args: &Value) -> Result<SpawnPlan, String> {
    let params = validate_params(&t.spec.params, args.get("params").unwrap_or(&Value::Null))
        .map_err(|e| format!("subagent.run: template '{tname}': {e}"))?;
    let prose = fold_params(&t.cleaned, &params);
    if params_introduced_machinery(&t.cleaned, &prose) {
        return Err(format!(
            "subagent.run refused: params for template '{tname}' introduced directive machinery"
        ));
    }
    // A param is data, and names no credential: folded into the child's
    // configuration, a secret reference would have the child resolve it,
    // and be started with the variable it names (`sec::harden`), at its
    // caller's choice.
    if params.values().any(names_a_secret) {
        return Err(format!(
            "subagent.run refused: a param for template '{tname}' names a secret ({{{{secret:…}}}} or {{{{secret-file:…}}}}); a param is data, and names no credential"
        ));
    }
    let until = t
        .spec
        .until
        .as_ref()
        .map(|u| fold_params(u, &params))
        .filter(|u| !u.trim().is_empty());
    // `mode: sync` resolves the spawn when the child's declared result
    // workflow first completes — the composed reporter dials home.
    // `detached` returns as soon as the daemon is up.
    let mode = args
        .get("mode")
        .and_then(Value::as_str)
        .or(t.spec.mode.as_deref())
        .unwrap_or("detached")
        .to_string();
    match mode.as_str() {
        "detached" => {}
        "sync" if t.spec.result.is_some() => {}
        "sync" => {
            return Err(format!(
                "subagent.run: template '{tname}' has no `result: {{workflow}}` — mode: sync needs one"
            ));
        }
        other => {
            return Err(format!(
                "subagent.run: instance children support mode detached|sync (got '{other}')"
            ));
        }
    }
    Ok(SpawnPlan {
        params,
        prose,
        until,
        mode,
    })
}

/// What the composed child `child`'s own workflows name that its load would
/// refuse: a `tool` step's tool that its registry does not hold or does not
/// grant to workflows — the child's load check (`Runtime::reference_errors`),
/// made here against the registry it will build. Its MCP servers' tools are
/// the ones this parent has from the same servers; while the child composes
/// a server this parent has no tools from, a name that is not built in may
/// be that server's, and is the child's to judge.
fn child_workflow_refusals(
    child: &crate::config::settings::Settings,
    parent: &crate::registry::Registry,
) -> Vec<String> {
    let mut unknown = false;
    let servers: Vec<crate::registry::ServerTools> = child
        .mcp
        .servers
        .iter()
        .filter_map(|s| {
            let known = parent.built_from().iter().find(|b| b.name == s.name);
            unknown |= known.is_none();
            known.cloned()
        })
        .collect();
    let registry = match crate::registry::Registry::build(child, &servers) {
        Ok(r) => r,
        Err(errs) => return errs,
    };
    let mut errs = Vec::new();
    for w in child.workflows.iter().filter(|w| w.get("steps").is_some()) {
        let mut w = w.clone();
        crate::config::settings::substitute_config_vars(&mut w, &child.vars, "workflow", &mut errs);
        let w = match crate::engine::model::parse_workflow(&w) {
            Ok(w) => w,
            Err(e) => {
                errs.extend(e);
                continue;
            }
        };
        for s in w.steps.values().filter(|s| s.kind == "tool") {
            if let Some(n) = s.field_str("name")
                && !unknown
                && !registry.allowed(&crate::registry::Caller::Workflow, n)
            {
                errs.push(format!(
                    "workflow {:?} step {:?}: tool {n:?} is unknown, disabled or not granted to workflows",
                    w.name, s.id
                ));
            }
        }
    }
    errs
}

/// The `_instance.*` ops a child sends home.
#[cfg(feature = "a2a")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstanceOp {
    /// A `mode: sync` child's first result.
    Result,
    /// One event of a `mirror_streams` stream.
    Emit,
}

#[cfg(feature = "a2a")]
impl InstanceOp {
    pub(crate) fn of(op: &str) -> Option<InstanceOp> {
        match op {
            "_instance.result" => Some(InstanceOp::Result),
            "_instance.emit" => Some(InstanceOp::Emit),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            InstanceOp::Result => "_instance.result",
            InstanceOp::Emit => "_instance.emit",
        }
    }
}

/// Who may send a child's report, as a pure function of the caller's role and
/// the report: the one rule every path that consumes one asks, and the only
/// source of the [`Admitted`] that consuming takes.
#[cfg(feature = "a2a")]
mod admission {
    use super::InstanceOp;
    use crate::config::settings::Role;

    /// A report [`admit`] let through, and — sent by a child itself — the
    /// handle it may be for. Its fields are private to this module, so
    /// nothing outside it can make one: a consumer that takes an `Admitted`
    /// cannot be reached without asking.
    #[derive(Debug, PartialEq)]
    pub(crate) struct Admitted(InstanceOp, Option<String>);

    impl Admitted {
        pub(crate) fn op(&self) -> InstanceOp {
            self.0
        }

        /// The child that sent it, when a child did: its report is for its
        /// own handle alone.
        pub(crate) fn child(&self) -> Option<&str> {
            self.1.as_deref()
        }
    }

    /// Why a report was refused: the log event it is recorded under, and
    /// what the line says.
    #[derive(Debug, PartialEq)]
    pub(crate) struct Refused {
        pub(crate) event: &'static str,
        pub(crate) note: &'static str,
    }

    /// Only the child itself — through the channel it was handed at spawn,
    /// which names it `instance:<handle>` — and the operator speak for a
    /// child: an `agent` or a user that could write a child's result could
    /// decide what the parent believes its own subagent answered. `child` is
    /// the handle of the child the caller is, when it is one.
    pub(crate) fn admit(
        role: Role,
        child: Option<&str>,
        op: InstanceOp,
    ) -> Result<Admitted, Refused> {
        if let Some(h) = child {
            return Ok(Admitted(op, Some(h.to_string())));
        }
        if role == Role::Operator {
            Ok(Admitted(op, None))
        } else {
            Err(Refused {
                event: "instance.op.refused",
                note: "only the child itself, through its channel, or the operator speaks for a child",
            })
        }
    }

    /// [`admit`], asked of the caller a request resolved to — its own role
    /// and its own channel, never one the asker picks. A request's path asks
    /// this; only the inbox, which holds a role and an id, asks `admit`
    /// directly.
    pub(crate) fn admit_caller(
        principal: &crate::a2a::Principal,
        op: InstanceOp,
    ) -> Result<Admitted, Refused> {
        admit(principal.role, principal.instance_handle(), op)
    }
}
#[cfg(feature = "a2a")]
use admission::{Admitted, Refused, admit, admit_caller};

/// Why an `_instance.*` report in the inbox is consumed without effect.
#[cfg(feature = "a2a")]
#[derive(Debug, PartialEq)]
enum InboxRefusal {
    /// The caller it arrived from was not the operator.
    NotOperator(String, Refused),
    /// No such report.
    Unknown(String),
}

/// Read an inbox event as a child's report: `None` when it is not one (it is
/// ordinary traffic for the readers after this), else the report — or why it
/// is refused. Separate from the consuming so the refusal is testable without
/// a runtime.
#[cfg(feature = "a2a")]
fn inbox_report(ev: &crate::state::InboxEvent) -> Option<Result<(Admitted, Value), InboxRefusal>> {
    use crate::config::settings::Role;
    let message = json!({"parts": ev.payload.get("parts").cloned().unwrap_or(Value::Null)});
    let op = super::a2a_server::command_op(&message)?;
    if !op.starts_with("_instance.") {
        return None;
    }
    // A role the event does not name is nobody's, and refused as one; the
    // child is the one the transport named the event's sender, never one
    // its payload names.
    let role: Role = serde_json::from_value(ev.payload["role"].clone()).unwrap_or(Role::Anonymous);
    let child = ev
        .principal
        .as_deref()
        .and_then(|p| p.strip_prefix("instance:"));
    let Some(kind) = InstanceOp::of(&op) else {
        // Asked of the role first all the same, so a non-operator is told
        // it may not report rather than which reports exist.
        return Some(Err(match admit(role, child, InstanceOp::Result) {
            Err(refused) => InboxRefusal::NotOperator(op, refused),
            Ok(_) => InboxRefusal::Unknown(op),
        }));
    };
    let admitted = match admit(role, child, kind) {
        Ok(admitted) => admitted,
        Err(refused) => return Some(Err(InboxRefusal::NotOperator(op, refused))),
    };
    let args = super::a2a_server::command_data(&message).unwrap_or_else(|| json!({}));
    Some(Ok((admitted, args)))
}

/// Remove a connection's `token` when it is an inline value rather than a
/// secret reference: a composed child document is a file on disk.
fn drop_inline_token(conn: &mut serde_json::Map<String, Value>) {
    if let Some(tok) = conn.get("token").and_then(Value::as_str)
        && !crate::sec::secret::has_secret_ref(tok)
    {
        conn.remove("token");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The composed config's prose reaches the child's loader byte for byte,
    /// a `${VAR}` and a `$$` it quotes included — the digest the parent marks
    /// the child with is of that prose, so an expanded copy would be
    /// delivered a second time — and a respawn reads back the same prose.
    #[test]
    fn a_composed_instruction_survives_the_childs_env_substitution() {
        let prose = "Quote `${HOME}` and `$${HOME}`, $$ and $5 as written.\n";
        let doc = json!({"agent": {"name": "p/t", "instruction": prose},
                         "store": {"kind": "memory"}});
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(&path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        let (l, _) = crate::config::settings::load(
            &["--config".to_string(), path.display().to_string()],
            &[("HOME".into(), "/elsewhere".into())],
        )
        .unwrap();
        assert_eq!(l.settings.agent.instruction.as_deref(), Some(prose));
        assert_eq!(delivered_prose_of(&path).as_deref(), Some(prose));
        assert_eq!(delivered_prose_of(&dir.path().join("gone.json")), None);
    }

    /// A send to an instance child, the `seq`th, for the followers' tests.
    #[cfg(feature = "a2a")]
    fn outgoing(seq: u64) -> Outgoing {
        use crate::obs::log::{Comp, Level, LogCtx, Logger};
        Outgoing {
            seq,
            message_id: format!("m{seq}"),
            parts: json!([{"text": "hi"}]),
            task: None,
            endpoint: crate::config::A2aEndpoint::parse("unix:///nonexistent/a2a.sock").unwrap(),
            hop: None,
            log: Logger::new(
                LogCtx {
                    run_id: "r".into(),
                    agent_id: "0".into(),
                    agent_path: "0".into(),
                    comp: Comp::Supervisor,
                    pid: 1,
                    trace_id: None,
                    span_id: None,
                    parent_span_id: None,
                    trace_flags: None,
                },
                Level::Error,
            ),
            counted: None,
        }
    }

    /// A send counts as in flight from when it is taken until it is gone —
    /// sent, failed or abandoned with its slot — so a job does not exit
    /// with a `subagent.send` still unsent.
    #[cfg(feature = "a2a")]
    #[test]
    fn a_send_is_in_flight_until_it_is_gone() {
        let f = Followers::new(1);
        assert!(matches!(f.admit("a", outgoing(1)), Admit::Started));
        assert!(matches!(f.admit("a", outgoing(2)), Admit::Joined));
        let Admit::Full(unfollowed) = f.admit("b", outgoing(3)) else {
            panic!("past the cap")
        };
        assert_eq!(f.sending(), 3);
        drop(unfollowed);
        assert_eq!(f.sending(), 2);
        let Next::Send(first) = f.next("a", None) else {
            panic!("send 1")
        };
        assert_eq!(f.sending(), 2, "taken off the queue, not yet sent");
        drop(first);
        assert_eq!(f.sending(), 1);
        f.abandon("a");
        assert_eq!(f.sending(), 0, "what waited went with its slot");
    }

    /// Any number of sends to one child are carried by one follower, in
    /// the order they were made; once it has nothing to send or follow it
    /// leaves, and the child's next send starts one anew.
    #[cfg(feature = "a2a")]
    #[test]
    fn sends_to_one_child_share_one_follower() {
        let f = Followers::new(FOLLOWERS_MAX);
        assert!(matches!(f.admit("c", outgoing(1)), Admit::Started));
        for n in 2..=20 {
            assert!(
                matches!(f.admit("c", outgoing(n)), Admit::Joined),
                "send {n}"
            );
        }
        assert_eq!(f.live(), 1);
        for n in 1..=20 {
            match f.next("c", None) {
                Next::Send(o) => assert_eq!(o.seq, n),
                _ => panic!("send {n} is not next"),
            }
        }
        assert!(matches!(f.next("c", None), Next::Done));
        assert_eq!(f.live(), 0);
        assert!(matches!(f.admit("c", outgoing(21)), Admit::Started));
    }

    /// No more than `max` children have a follower at once: a send to
    /// another child past that is handed back, to go unfollowed, while a
    /// child that has one still takes its sends.
    #[cfg(feature = "a2a")]
    #[test]
    fn followers_are_capped_across_children() {
        let f = Followers::new(2);
        assert!(matches!(f.admit("a", outgoing(1)), Admit::Started));
        assert!(matches!(f.admit("b", outgoing(2)), Admit::Started));
        match f.admit("c", outgoing(3)) {
            Admit::Full(o) => assert_eq!(o.seq, 3, "the send is handed back"),
            _ => panic!("a third child got a follower past the cap"),
        }
        assert!(matches!(f.admit("a", outgoing(4)), Admit::Joined));
        assert_eq!(f.live(), 2);
        // One leaves: the next child may have one.
        while let Next::Send(_) = f.next("a", None) {}
        assert!(matches!(f.admit("c", outgoing(5)), Admit::Started));
    }

    /// A follower waiting to look at its task again wakes for a new send
    /// rather than sleeping its wait out.
    #[cfg(feature = "a2a")]
    #[test]
    fn a_new_send_wakes_its_follower() {
        let f = Followers::new(FOLLOWERS_MAX);
        assert!(matches!(f.admit("c", outgoing(1)), Admit::Started));
        assert!(matches!(f.next("c", None), Next::Send(_)));
        let g = f.clone();
        let started = std::time::Instant::now();
        let waiter = std::thread::spawn(
            move || matches!(g.next("c", Some(std::time::Duration::from_secs(30))), Next::Send(o) if o.seq == 2),
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(matches!(f.admit("c", outgoing(2)), Admit::Joined));
        assert!(waiter.join().unwrap(), "the follower took the new send");
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        // With nothing sent, it looks again once its wait is out.
        assert!(matches!(
            f.next("c", Some(std::time::Duration::from_millis(20))),
            Next::Look
        ));
    }

    /// Only the operator speaks for a child, from one pure rule that every
    /// consumer asks: `admit` refuses each report for an agent, a user and a
    /// caller nobody named — as `instance.op.refused` — and admits it for the
    /// operator. Consuming a report takes the `Admitted` only `admit` makes,
    /// so `instance_op` cannot consume one without asking, whatever the
    /// listener and `a2a_send` refused before it.
    #[cfg(feature = "a2a")]
    #[test]
    fn only_the_operator_speaks_for_a_child() {
        use crate::config::settings::Role;
        for op in [InstanceOp::Result, InstanceOp::Emit] {
            assert_eq!(admit(Role::Operator, None, op).map(|a| a.op()), Ok(op));
            for role in [Role::Agent, Role::User, Role::Anonymous] {
                let refused = admit(role, None, op).expect_err("refused");
                assert_eq!(refused.event, "instance.op.refused", "{role:?} {op:?}");
            }
            // The child itself, through its channel: admitted, for its own
            // handle alone.
            let child = admit(Role::Agent, Some("inst-1"), op).expect("the child");
            assert_eq!(child.child(), Some("inst-1"));
            assert_eq!(admit(Role::Operator, None, op).unwrap().child(), None);
        }
        // …and the inbox path asks it: a report that reached the inbox from
        // anyone but the operator is consumed as a refusal, never as the
        // child's result.
        let report = |role: &str, op: &str| {
            crate::state::InboxEvent::new(
                "message",
                None,
                json!({
                    "role": role,
                    "parts": [{"data": {"agentd": {"op": op, "handle": "c1", "status": "completed"}}}],
                }),
            )
        };
        let refused = |op: &str| match inbox_report(&report("agent", op)) {
            Some(Err(InboxRefusal::NotOperator(o, r))) => (o, r.event),
            other => panic!("{op}: {other:?}"),
        };
        for role in ["agent", "user", "anonymous", "nonsense"] {
            match inbox_report(&report(role, "_instance.result")) {
                Some(Err(InboxRefusal::NotOperator(op, r))) => {
                    assert_eq!(
                        (op.as_str(), r.event),
                        ("_instance.result", "instance.op.refused")
                    );
                }
                other => panic!("{role}: {other:?}"),
            }
        }
        // An op that is no report is refused for its sender first.
        assert_eq!(
            refused("_instance.nope"),
            ("_instance.nope".to_string(), "instance.op.refused")
        );
        let Some(Ok((admitted, args))) = inbox_report(&report("operator", "_instance.result"))
        else {
            panic!("the operator's report is read");
        };
        assert_eq!(
            (admitted.op(), args["handle"].as_str()),
            (InstanceOp::Result, Some("c1"))
        );
        assert!(matches!(
            inbox_report(&report("operator", "_instance.nope")),
            Some(Err(InboxRefusal::Unknown(op))) if op == "_instance.nope"
        ));
        // Ordinary traffic is not a report at all.
        assert!(inbox_report(&report("agent", "review.start")).is_none());

        // A request asks it of the principal it resolved to, whatever its
        // grants: only the operator is admitted.
        let who = |role| crate::a2a::Principal {
            role,
            grants: vec!["*".into()],
            ..crate::a2a::Principal::anonymous()
        };
        for op in [InstanceOp::Result, InstanceOp::Emit] {
            assert_eq!(
                admit_caller(&who(Role::Operator), op).map(|a| a.op()),
                Ok(op)
            );
            for role in [Role::Agent, Role::User, Role::Anonymous] {
                let refused = admit_caller(&who(role), op).expect_err("refused");
                assert_eq!(refused.event, "instance.op.refused", "{role:?} {op:?}");
            }
        }

        // And `instance_op` asks exactly that. End to end the listener and
        // `a2a_send` refuse a non-operator first, so no request can show the
        // question missing, and a runtime cannot be built in a unit test;
        // `Admitted` stops a consumer that skips the question from compiling,
        // and this pins the one it must ask: the caller's, once, with no
        // other admission — of a role of its own choosing — beside it.
        let src = include_str!("instances.rs");
        let body = src
            .split("pub(crate) fn instance_op(")
            .nth(1)
            .and_then(|rest| rest.split("pub(crate) fn handle_instance_op(").next())
            .expect("instance_op");
        assert!(
            body.contains("admit_caller(principal, op)"),
            "instance_op must admit the caller it was given"
        );
        assert_eq!(
            (
                body.matches("admit_caller(").count(),
                body.matches("admit(").count()
            ),
            (1, 0),
            "instance_op must admit nothing but its caller: {body}"
        );
    }

    /// The reports this handler consumes are exactly the members the op table
    /// publishes under `$defs.reserved`: a report added on one side only would
    /// be served without a schema, or published and never served.
    #[cfg(feature = "a2a")]
    #[test]
    fn the_published_reports_are_the_consumed_ones() {
        use crate::runtime::surface::INSTANCE_OPS;
        let published: Vec<&str> = INSTANCE_OPS.iter().map(|m| m.name).collect();
        let consumed: Vec<&str> = [InstanceOp::Result, InstanceOp::Emit]
            .iter()
            .map(|op| op.name())
            .collect();
        assert_eq!(published, consumed);
        for name in published {
            assert_eq!(InstanceOp::of(name).map(InstanceOp::name), Some(name));
        }
    }

    /// A socket the child's listener could not bind in its directory falls
    /// back to the temp directory under a name of the child's directory:
    /// each parent's `inst-1` gets one of its own, the same one in every life
    /// of a durable parent, and the name stays short. What decides is the
    /// address the listener stages the bind at, not the socket's own path;
    /// and a spawn with no path that fits is refused.
    #[test]
    fn a_long_socket_path_falls_back_to_a_name_of_its_parents_own() {
        use crate::a2a::socket::{fits, staged};
        let tmp = std::path::Path::new("/tmp");
        let deep = |parent: &str| {
            std::path::PathBuf::from(format!("/{}/{parent}/inst-1", "d".repeat(100)))
        };
        let at = |dir: &std::path::Path| instance_socket_path(dir, tmp).unwrap();
        let (a, b) = (at(&deep("a")), at(&deep("b")));
        assert_ne!(a, b, "two parents' inst-1 share a socket");
        assert_eq!(
            a,
            at(&deep("a")),
            "a durable child's socket moves between its parent's lives"
        );
        let path = std::path::Path::new(&a);
        assert_eq!(path.parent(), Some(tmp), "{a}");
        let name = path.file_name().unwrap().to_string_lossy();
        assert!(!name.contains("inst-1"), "{name}");
        assert_eq!(name.len(), "agentd-.sock".len() + 16, "{name}");
        // One that fits stays in the child's directory.
        assert_eq!(at(std::path::Path::new("/s/inst-1")), "/s/inst-1/a2a.sock");
        // Where `a2a.sock` itself is short enough but the address the child
        // binds it at is not, the socket falls back too.
        let edge = |len: usize| std::path::PathBuf::from(format!("/{}", "e".repeat(len - 1)));
        let deepest = (1..200)
            .take_while(|&n| fits(&edge(n).join("a2a.sock")))
            .last()
            .unwrap();
        assert_eq!(
            at(&edge(deepest)),
            format!("{}/a2a.sock", edge(deepest).display())
        );
        let over = edge(deepest + 1);
        assert!(over.join("a2a.sock").as_os_str().len() < 100, "{over:?}");
        assert!(
            staged(&over.join("a2a.sock"), 4_194_304).as_os_str().len() >= 108,
            "a seven-digit pid could not bind it"
        );
        assert_eq!(std::path::Path::new(&at(&over)).parent(), Some(tmp));
        // A temp directory too deep for the fallback either is refused.
        let tmp_deep = std::path::PathBuf::from(format!("/{}", "t".repeat(90)));
        let e = instance_socket_path(&deep("a"), &tmp_deep).expect_err("refused");
        assert!(e.contains("TMPDIR"), "{e}");
    }

    /// The runtime directory is this user's own only when the XDG
    /// specification's rule holds: a directory the user owns, mode 0700. One
    /// another user owns, one others can enter, and a file are not.
    #[cfg(unix)]
    #[test]
    fn only_a_runtime_dir_of_this_users_own_is_used() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("run");
        std::fs::create_dir(&dir).unwrap();
        let of = |p: &std::path::Path| user_runtime_dir(Some(p.as_os_str().to_owned()));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(of(&dir), Some(dir.clone()));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(of(&dir), None, "a runtime directory others can enter");
        assert_eq!(of(std::path::Path::new("/proc")), None);
        let file = root.path().join("file");
        std::fs::write(&file, "").unwrap();
        assert_eq!(of(&file), None);
        assert_eq!(of(&root.path().join("gone")), None);
        assert_eq!(user_runtime_dir(None), None);
        // Root can hand a directory to another user and see it refused.
        if unsafe { libc::geteuid() } == 0 {
            let theirs = root.path().join("theirs");
            std::fs::create_dir(&theirs).unwrap();
            std::fs::set_permissions(&theirs, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::os::unix::fs::chown(&theirs, Some(4_000_000), None).unwrap();
            assert_eq!(of(&theirs), None, "another user's runtime directory");
        }
    }

    /// A failed child's cause is the `err` of the last `proc.exit` its log
    /// has, however much it logged before it; a log without one has none.
    #[test]
    fn a_failed_childs_cause_is_its_last_exit_error() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        let mut text = String::new();
        text.push_str(r#"{"event":"proc.exit","err":"an earlier life"}"#);
        text.push('\n');
        for i in 0..2_000 {
            text.push_str(&format!("{{\"event\":\"tick\",\"n\":{i}}}\n"));
        }
        text.push_str("not json\n");
        text.push_str(r#"{"event":"proc.exit","code":2,"err":"a2a bind: too long"}"#);
        text.push_str("\nthread 'main' panicked\n");
        std::fs::write(&log, &text).unwrap();
        let id = |p: &std::path::Path| {
            Some(super::super::subagent_log::log_id_of(&std::fs::File::open(p).unwrap()).unwrap())
        };
        assert_eq!(
            exit_cause(&log, id(&log)).as_deref(),
            Some("a2a bind: too long")
        );
        std::fs::write(&log, r#"{"event":"proc.exit","code":0}"#).unwrap();
        assert_eq!(exit_cause(&log, id(&log)), None);
        assert_eq!(exit_cause(&dir.path().join("gone"), id(&log)), None);
    }

    /// The exit cause is read by the rule `subagent.log` reads by: a
    /// symlink, a FIFO or another file the child put at its log's path is
    /// not read — the FIFO without blocking the loop on its open.
    #[test]
    fn a_failed_childs_cause_is_read_from_its_own_log_alone() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        std::fs::write(&log, "{\"event\":\"proc.exit\",\"err\":\"its own\"}\n").unwrap();
        let spawned = Some(
            super::super::subagent_log::log_id_of(&std::fs::File::open(&log).unwrap()).unwrap(),
        );
        let other = dir.path().join("parent-only");
        std::fs::write(
            &other,
            "{\"event\":\"proc.exit\",\"err\":\"the parent's\"}\n",
        )
        .unwrap();
        std::fs::rename(&log, dir.path().join("kept")).unwrap();
        std::os::unix::fs::symlink(&other, &log).unwrap();
        assert_eq!(exit_cause(&log, spawned), None, "a symlink is followed");
        std::fs::remove_file(&log).unwrap();
        std::fs::copy(&other, &log).unwrap();
        assert_eq!(exit_cause(&log, spawned), None, "another file is read");
        std::fs::remove_file(&log).unwrap();
        let c = std::ffi::CString::new(log.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let at = log.clone();
        std::thread::spawn(move || {
            let _ = tx.send(exit_cause(&at, spawned));
        });
        let read = rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("reading a FIFO's exit cause blocked");
        assert_eq!(read, None);
        std::fs::remove_file(&log).unwrap();
        std::fs::rename(dir.path().join("kept"), &log).unwrap();
        assert_eq!(exit_cause(&log, spawned).as_deref(), Some("its own"));
    }

    /// A durable parent's children are kept under the identity its state is
    /// kept under — its file store's root, or the default state directory
    /// and the fleet store's address — with its prefix and instance name,
    /// each one path segment. A parent whose store does not outlive it has
    /// no such place.
    #[test]
    fn a_durable_parents_children_are_kept_under_its_own_identity() {
        let root = |store: Value| {
            let doc = json!({
                "agent": {"instruction": "x"},
                "store": store,
                "mcp": {"servers": [
                    {"name": "a", "endpoint": "https://a.example/mcp"},
                    {"name": "b", "endpoint": "https://b.example/mcp"},
                ]},
            });
            let s = crate::config::settings::Settings::from_document(doc, "t").unwrap();
            durable_instances_root(&s, "desk/room")
        };
        assert_eq!(
            root(json!({"kind": "file", "file": {"path": "/var/lib/agentd"}})),
            Some(std::path::PathBuf::from(
                "/var/lib/agentd/subagents/file/agentd/desk%2Froom"
            ))
        );
        assert_eq!(
            root(json!({"kind": "file", "prefix": "acme/x", "file": {"path": "/s"}})),
            Some(std::path::PathBuf::from(
                "/s/subagents/file/acme%2Fx/desk%2Froom"
            ))
        );
        let mcp = |server: &str| root(json!({"kind": "mcp", "mcp": {"server": server}})).unwrap();
        let http = root(json!({"kind": "http", "http": {"base_url": "https://a.example/mcp"}}));
        let defaulted = crate::config::settings::file_store_root(&Default::default());
        for fleet in [mcp("a"), mcp("b"), http.clone().unwrap()] {
            assert!(fleet.starts_with(defaulted.join("subagents")), "{fleet:?}");
            assert!(fleet.ends_with("agentd/desk%2Froom"), "{fleet:?}");
        }
        assert_eq!(mcp("a"), mcp("a"));
        assert_ne!(
            mcp("a"),
            mcp("b"),
            "two fleet stores share a parent's children"
        );
        assert_ne!(Some(mcp("a")), http, "an mcp and an http store share them");
        for kind in ["memory", "none"] {
            assert_eq!(root(json!({"kind": kind})), None, "{kind}");
        }
    }

    /// The parent finds the manifest a durable child's own store writes: the
    /// child runs on the store it is composed with, under its composed name,
    /// and flushes its manifest as every instance does.
    #[test]
    fn a_child_manifest_yields_its_lifetime_tokens() {
        let dir = std::env::temp_dir().join(format!("agentd-meter-{}", std::process::id()));
        let name = instance_child_name("parent", "room");
        {
            let store: crate::config::settings::Store =
                serde_json::from_value(durable_child_store(&dir)).unwrap();
            let opened = crate::store::open(&store, &|_: &str| None)
                .unwrap()
                .unwrap();
            let child = crate::state::Durable::new(
                opened,
                store.prefix(),
                &name,
                crate::state::Policy::default(),
                None,
            );
            child.manifest_update(|m| {
                m.budget =
                    json!({"instance": {"windows": [], "lifetime_used": 4242}, "scopes": {}});
            });
            child.flush(true).unwrap();
        }
        let manifest = child_manifest_path(&dir, &name).unwrap();
        assert!(
            manifest.ends_with("state/agentd/parent/room/manifest/agent.json"),
            "{manifest:?}"
        );
        assert_eq!(read_child_lifetime_tokens(&manifest), Some(4242));
        assert_eq!(
            read_child_lifetime_tokens(&child_manifest_path(&dir, "parent/other").unwrap()),
            None
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An embedder starts instances from its own binary, in a process the
    /// agentd binary's start-up marking never ran in: a descriptor the host
    /// left inheritable reaches a plain spawn, and not the instance.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_instance_holds_no_descriptor_the_host_left_open() {
        use crate::signals::stray_fd::{StrayPipe, cleanup, lister, listing, lock, run};
        let _g = lock();
        let stray = StrayPipe::open();
        let exe = lister("instance");
        let plain = listing(&mut std::process::Command::new(&exe));
        assert!(stray.held_in(&plain), "a plain spawn inherits it: {plain}");
        let log = exe.with_file_name("log");
        let file = std::fs::File::create(&log).unwrap();
        let mut cmd = instance_command(
            &exe,
            std::path::Path::new("unused.yaml"),
            file,
            &None,
            "",
            None,
            None,
        )
        .expect("the command builds");
        assert!(run(&mut cmd).status.success());
        let fds = std::fs::read_to_string(&log).unwrap();
        cleanup(&exe);
        assert!(fds.contains("-> /dev/null"), "the listing ran: {fds}");
        assert!(!stray.held_in(&fds), "the instance holds the stray: {fds}");
    }

    /// The child's check for a parent that died during the spawn compares with
    /// the pid written here; without it the check is off.
    #[test]
    fn an_instance_is_told_which_process_spawned_it() {
        let log = std::fs::File::open("/dev/null").unwrap();
        let cmd = instance_command(
            std::path::Path::new("agentd"),
            std::path::Path::new("unused.yaml"),
            log,
            &None,
            "",
            None,
            None,
        )
        .expect("the command builds");
        let mark = cmd
            .get_envs()
            .find(|(k, _)| *k == crate::supervisor::reap::PARENT_PID_ENV)
            .and_then(|(_, v)| v);
        let me = std::process::id().to_string();
        assert_eq!(mark, Some(std::ffi::OsStr::new(&me)));
    }
}
