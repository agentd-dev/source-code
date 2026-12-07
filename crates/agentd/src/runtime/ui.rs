// SPDX-License-Identifier: AGPL-3.0-only
//! A2UI surfaces as the runtime paints them (RFC 0059 §5.2–§5.3).
//!
//! A surface is painted on an A2A task — the turn's, the run's, a gate's —
//! as a new status message carrying the `application/a2ui+json` DataPart,
//! and only for a renderer the task's latest caller message advertised
//! (its `a2uiRendererCapabilities`, per message). The same task feeds both
//! doors: an A2A client reads the part off the status message, the AG-UI
//! door turns the surface into an `ACTIVITY_SNAPSHOT`.
//!
//! What agentd painted is kept per conversation ([`crate::a2ui::Surfaces`]):
//! a later message to a surface is checked against the tree it lands on.
//! It lives in memory: after a restart a surface is painted anew, and a gate
//! a restart rebuilds is still answered by an action on it — the task keeps
//! which surface it waits on.
//!
//! Three producers: the model's `ui.render` tool, offered only to a turn
//! whose caller advertised a renderer; the workflow `ui` node; and a gate's
//! `ui:` (a `human` step's or `ask_human`'s question as a form, a `ui`
//! step's `await: action`). An action comes back on the gate that waits on
//! its surface, else as the conversation's next user message.

use serde_json::{Value, json};

use super::reactor::Runtime;
use super::tools::{ToolCaller, ToolOutcome};
use crate::a2ui;
#[cfg(feature = "a2a")]
use crate::a2ui::Problem;
use crate::wire::intel::ToolDef;

/// The internal tool's name.
pub const UI_RENDER: &str = "ui.render";

/// The most surfaces one conversation holds at once: past it, a new one
/// waits for an old one's `deleteSurface`.
#[cfg(feature = "a2a")]
const MAX_SURFACES: usize = 64;

/// A surface a gate is asked on (`human.ui`, `ask_human`'s `ui`, a `ui`
/// step's `await: action`): its id, the messages that paint it (already
/// checked against its catalog), and whether the answer is the whole
/// action or its `context`.
#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "a2a"), allow(dead_code))]
pub(crate) struct GateUi {
    pub surface: String,
    pub catalog: String,
    pub messages: Vec<Value>,
    pub whole: bool,
}

/// The one message that paints a surface from a template: a `createSurface`
/// with its components and data model inline.
pub(crate) fn surface_messages(
    surface: &str,
    catalog: &str,
    components: &Value,
    data: Option<&Value>,
) -> Vec<Value> {
    let mut c = json!({"surfaceId": surface, "catalogId": catalog, "components": components});
    if let Some(d) = data.filter(|d| !d.is_null()) {
        c["dataModel"] = d.clone();
    }
    vec![json!({"version": a2ui::VERSION, "createSurface": c})]
}

/// A `ui` value (`human.ui`, `ask_human`'s `ui`, a `ui` node's own fields)
/// read into the surface it paints: `{surface, components, data?,
/// catalog?}`, checked against its catalog (the basic catalog unless it
/// names another agentd holds). `Err` says what is wrong in A2UI's terms.
pub(crate) fn gate_ui(v: &Value, catalogs: &a2ui::Catalogs, whole: bool) -> Result<GateUi, String> {
    let surface = v["surface"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or("ui.surface must name the surface (a string)")?;
    let catalog = v["catalog"].as_str().unwrap_or(a2ui::BASIC_CATALOG_ID);
    if catalogs.get(catalog).is_none() {
        return Err(format!(
            "ui.catalog {catalog:?} is not a catalog agentd holds ({})",
            catalogs.ids().join(", ")
        ));
    }
    if !v["components"].is_array() {
        return Err("ui.components must be a list of A2UI components".into());
    }
    if let Some(d) = v.get("data").filter(|d| !d.is_null() && !d.is_object()) {
        return Err(format!(
            "ui.data must be an object (the surface's data model), got {d}"
        ));
    }
    let messages = surface_messages(surface, catalog, &v["components"], v.get("data"));
    let mut scratch = a2ui::Surfaces::new();
    a2ui::check(catalogs, &[catalog.to_string()], &messages, &mut scratch)
        .map_err(|e| format!("ui: {}", a2ui::explain(&e)))?;
    Ok(GateUi {
        surface: surface.to_string(),
        catalog: catalog.to_string(),
        messages,
        whole,
    })
}

impl Runtime {
    /// Fit `ui.render` into a turn's tool plan: offered only when the turn's
    /// task `task` has a renderer that takes a catalog agentd holds, its
    /// description then naming those catalogs' components and
    /// instructions; otherwise taken out of the plan.
    pub(crate) fn fit_ui_render(
        &self,
        task: Option<&str>,
        tools: &mut Vec<ToolDef>,
        internal: &mut Vec<String>,
    ) {
        if !tools.iter().any(|t| t.name == UI_RENDER) {
            return;
        }
        #[cfg(feature = "a2a")]
        let offered = task.map(|t| self.a2ui_offered(t)).unwrap_or_default();
        #[cfg(not(feature = "a2a"))]
        let offered: Vec<String> = {
            let _ = task;
            Vec::new()
        };
        if offered.is_empty() {
            tools.retain(|t| t.name != UI_RENDER);
            internal.retain(|n| n != UI_RENDER);
            return;
        }
        let catalogs = &self.settings.a2ui.loaded;
        let cats: Vec<&a2ui::Catalog> = offered.iter().filter_map(|c| catalogs.get(c)).collect();
        for t in tools.iter_mut().filter(|t| t.name == UI_RENDER) {
            t.description = a2ui::tool_description(&cats);
            t.input_schema = a2ui::tool_input_schema();
        }
    }
}

#[cfg(not(feature = "a2a"))]
impl Runtime {
    /// `ui.render` in a build without A2A: no renderer can be reached.
    pub(crate) fn ui_render_tool(&mut self, _caller: &ToolCaller, _args: Value) -> ToolOutcome {
        ToolOutcome::Ready(
            Value::String("ui.render: this build has no A2A listener, so no renderer".into()),
            true,
        )
    }
}

#[cfg(feature = "a2a")]
impl Runtime {
    /// The A2A task the work `caller` belongs to: the task behind the
    /// asking turn, or the one tracking the asking run.
    pub(crate) fn caller_task(&self, caller: &ToolCaller) -> Option<String> {
        use super::children::ChildKind;
        if let Some(node) = caller.node {
            match self.children.get(node).map(|c| &c.kind) {
                Some(ChildKind::RootTurn {
                    event: Some(ev), ..
                }) => self.event_to_task.get(ev).cloned(),
                Some(ChildKind::StepTurn { run, .. }) => {
                    self.runs.get(run).and_then(|r| r.task.clone())
                }
                _ => None,
            }
        } else if let Some(run) = &caller.run {
            self.runs.get(run).and_then(|r| r.task.clone())
        } else {
            None
        }
    }

    /// The catalogs task `tid`'s renderer takes that agentd holds, in the
    /// renderer's order.
    pub(crate) fn a2ui_offered(&self, tid: &str) -> Vec<String> {
        self.tasks
            .get(tid)
            .map(|t| self.settings.a2ui.loaded.offered(&t.renderer))
            .unwrap_or_default()
    }

    /// Check `messages` for task `tid`'s renderer against the surfaces its
    /// conversation holds, and keep them there.
    fn a2ui_commit(&mut self, tid: &str, messages: &[Value]) -> Result<(), Vec<Problem>> {
        let offered = self.a2ui_offered(tid);
        let conv = self
            .tasks
            .get(tid)
            .map(|t| t.conversation.clone())
            .unwrap_or_default();
        let catalogs = self.settings.a2ui.loaded.clone();
        let known = self.a2ui_surfaces.entry(conv.clone()).or_default();
        let mut next = known.clone();
        a2ui::check(&catalogs, &offered, messages, &mut next)?;
        if next.len() > MAX_SURFACES && next.len() > known.len() {
            let added = next.keys().find(|k| !known.contains_key(*k)).cloned();
            return Err(vec![Problem {
                code: a2ui::VALIDATION_FAILED,
                surface_id: added.unwrap_or_default(),
                path: String::new(),
                message: format!(
                    "this conversation holds {MAX_SURFACES} surfaces: deleteSurface one first"
                ),
            }]);
        }
        *known = next;
        let now = crate::state::now_ms();
        let painted = self.a2ui_painted.entry(conv).or_default();
        for m in messages {
            if let Some((_, Some(sid))) = a2ui::kind_of(m) {
                painted.insert(sid.to_string(), now);
            }
        }
        Ok(())
    }

    /// Paint `messages` on task `tid`: checked and kept, then said as a new
    /// status message with `text`, the task's state unchanged.
    pub(crate) fn a2ui_paint(
        &mut self,
        tid: &str,
        messages: Vec<Value>,
        text: String,
    ) -> Result<(), Vec<Problem>> {
        self.a2ui_commit(tid, &messages)?;
        if let Some(t) = self.tasks.get_mut(tid) {
            let state = t.state;
            t.transition_with_a2ui(state, text, Value::Array(messages));
        }
        self.task_persist(tid);
        self.task_sync(tid);
        Ok(())
    }

    /// The messages that paint `ui` on gate task `tid` — `None` when its
    /// renderer takes none of `ui`'s catalog, the gate then asked in words
    /// and Structured Input alone. A surface the conversation already holds
    /// is deleted first: the gate paints it anew.
    pub(crate) fn a2ui_gate_paint(&mut self, tid: &str, ui: &GateUi) -> Option<Value> {
        if !self.a2ui_offered(tid).contains(&ui.catalog) {
            return None;
        }
        let conv = self.tasks.get(tid)?.conversation.clone();
        let mut messages = Vec::new();
        if self
            .a2ui_surfaces
            .get(&conv)
            .is_some_and(|s| s.contains_key(&ui.surface))
        {
            messages.push(
                json!({"version": a2ui::VERSION, "deleteSurface": {"surfaceId": ui.surface}}),
            );
        }
        messages.extend(ui.messages.iter().cloned());
        match self.a2ui_commit(tid, &messages) {
            Ok(()) => Some(Value::Array(messages)),
            Err(e) => {
                self.log.warn(
                    "a2ui.refused",
                    json!({"task": tid, "surface": ui.surface, "errors": a2ui::problems_json(&e)}),
                );
                None
            }
        }
    }

    /// The `ui.render` tool: the model's messages, checked for the turn's
    /// renderer and painted on its task. A refusal is the A2UI errors, for
    /// the model to correct and call again.
    pub(crate) fn ui_render_tool(&mut self, caller: &ToolCaller, args: Value) -> ToolOutcome {
        let Some(tid) = self.caller_task(caller) else {
            return ToolOutcome::Ready(
                Value::String("ui.render: this work answers no caller, so no renderer".into()),
                true,
            );
        };
        if self.a2ui_offered(&tid).is_empty() {
            return ToolOutcome::Ready(
                Value::String(
                    "ui.render: the caller's renderer takes no A2UI catalog this agent holds; answer in words".into(),
                ),
                true,
            );
        }
        let messages: Vec<Value> = args["messages"].as_array().cloned().unwrap_or_default();
        let text = args["text"]
            .as_str()
            .filter(|t| !t.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| painted_text(&messages));
        match self.a2ui_paint(&tid, messages.clone(), text) {
            Ok(()) => {
                let surfaces: Vec<&str> = messages
                    .iter()
                    .filter_map(|m| a2ui::kind_of(m).and_then(|(_, s)| s))
                    .collect();
                self.log.info(
                    "a2ui.painted",
                    json!({"task": tid, "by": "ui.render", "surfaces": surfaces}),
                );
                ToolOutcome::Ready(json!({"painted": true, "surfaces": surfaces}), false)
            }
            Err(e) => {
                self.log.info(
                    "a2ui.refused",
                    json!({"task": tid, "by": "ui.render", "errors": a2ui::problems_json(&e)}),
                );
                ToolOutcome::Ready(
                    json!({"painted": false, "errors": a2ui::problems_json(&e),
                           "hint": "fix these and call ui.render again"}),
                    true,
                )
            }
        }
    }

    /// The task waiting on the surface an action in `message` names, among
    /// those `principal` can see in the conversation the message names:
    /// where an action that names no task is the answer to.
    pub(crate) fn a2ui_action_task(
        &self,
        principal: &crate::a2a::Principal,
        message: &Value,
    ) -> Option<String> {
        let action = a2ui::action_of(message)?;
        let surface = action["surfaceId"].as_str()?;
        let ctx = message["contextId"].as_str().filter(|c| !c.is_empty());
        self.tasks
            .values()
            .filter(|t| t.state == crate::a2a::tasks::State::InputRequired)
            .filter(|t| t.ask_surface.as_ref().is_some_and(|s| s.id == surface))
            .filter(|t| t.is_visible_to(principal))
            .filter(|t| ctx.is_none_or(|c| t.matches_context(c, principal.is_operator())))
            .max_by_key(|t| t.updated)
            .map(|t| t.id.clone())
    }

    /// The surfaces painted in conversation `conv` since `since_ms`, each as
    /// it stands — `{id, at, operations}`, `operations` empty once deleted —
    /// for a transport that repaints a surface whole.
    pub(crate) fn a2ui_view(&self, conv: &str, since_ms: u64) -> Vec<Value> {
        let held = self.a2ui_surfaces.get(conv);
        self.a2ui_painted
            .get(conv)
            .into_iter()
            .flatten()
            .filter(|(_, at)| **at >= since_ms)
            .map(|(sid, at)| {
                let ops: Vec<Value> = held
                    .and_then(|h| h.get(sid))
                    .map(|s| vec![s.snapshot()])
                    .unwrap_or_default();
                json!({"id": sid, "at": at, "operations": ops})
            })
            .collect()
    }

    /// A `ui` step: paint the surface its template describes on the run's
    /// task, or — with `await: action` — ask on it, the step waiting like a
    /// `human` step until an action on the surface answers.
    pub(crate) fn ui_step_paint(
        &mut self,
        run_id: &str,
        step_id: &str,
        spec: &serde_json::Map<String, Value>,
    ) -> Result<Value, String> {
        let ui = gate_ui(
            &Value::Object(spec.clone()),
            &self.settings.a2ui.loaded,
            false,
        )?;
        let task = self.runs.get(run_id).and_then(|r| r.task.clone());
        let text = spec
            .get("text")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| painted_text(&ui.messages));
        let Some(tid) = task.filter(|t| self.a2ui_offered(t).contains(&ui.catalog)) else {
            self.run_log(run_id).info(
                "a2ui.unpainted",
                json!({"run": run_id, "step": step_id, "surface": ui.surface,
                       "why": "no caller with a renderer that takes the catalog"}),
            );
            return Ok(json!({"surface": ui.surface, "painted": false}));
        };
        let conv = self
            .tasks
            .get(&tid)
            .map(|t| t.conversation.clone())
            .unwrap_or_default();
        let mut messages = Vec::new();
        if self
            .a2ui_surfaces
            .get(&conv)
            .is_some_and(|s| s.contains_key(&ui.surface))
        {
            messages.push(
                json!({"version": a2ui::VERSION, "deleteSurface": {"surfaceId": ui.surface}}),
            );
        }
        messages.extend(ui.messages);
        self.a2ui_paint(&tid, messages, text)
            .map_err(|e| format!("ui: {}", a2ui::explain(&e)))?;
        self.run_log(run_id).info(
            "a2ui.painted",
            json!({"run": run_id, "step": step_id, "task": tid, "surface": ui.surface}),
        );
        Ok(json!({"surface": ui.surface, "painted": true, "task": tid}))
    }

    /// A renderer's calls for agent functions in `message`, answered: agentd
    /// defines none, so each is `UNKNOWN_FUNCTION` (RFC 0059 §5.3). `None`
    /// when the message makes none.
    pub(crate) fn a2ui_function_answers(message: &Value) -> Option<Vec<Value>> {
        let answers: Vec<Value> = a2ui::inbound(message)
            .into_iter()
            .flatten()
            .filter_map(|m| m.get("callAgentFunction").map(a2ui::unknown_function))
            .collect();
        (!answers.is_empty()).then_some(answers)
    }
}

/// The words a surface is shown with when nobody gave any.
#[cfg(feature = "a2a")]
fn painted_text(messages: &[Value]) -> String {
    let ids: Vec<&str> = messages
        .iter()
        .filter_map(|m| a2ui::kind_of(m).and_then(|(_, s)| s))
        .collect();
    match ids.first() {
        Some(id) => format!("Showing {id}."),
        None => "Showing a surface.".to_string(),
    }
}
