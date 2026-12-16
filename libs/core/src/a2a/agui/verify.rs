// SPDX-License-Identifier: AGPL-3.0-only
//! **The order an AG-UI 1.0 stream must keep**, as a check over one.
//!
//! The schema says what each event looks like; it cannot say in what order
//! events may come. This is that half — the specification's lifecycle,
//! streaming, step and subagent rules, the chunked form expanded as a
//! consumer must expand it — so a test can hold every stream agentd writes
//! to it, and hold it against the specification's own conformance streams
//! to show it rejects what they reject and accepts what they accept.
//!
//! [`check`] answers the first violation, naming the event's index. An event
//! of a type this version does not describe is passed over, as a consumer
//! drops it; whether each event is well formed is [`check_schema`]'s
//! question, against the vendored schema.

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};

/// Who produced an item: the parent agent (`None`) or a subagent invocation.
type Owner = Option<String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Before,
    Active,
    Finished,
    Errored,
}

/// One owner's open chunk streams.
#[derive(Debug, Default, Clone)]
struct Lane {
    /// `(messageId, role)`.
    text: Option<(String, String)>,
    /// `(toolCallId, toolCallName, parentMessageId)`.
    tool: Option<(String, String, Option<String>)>,
    reasoning: Option<String>,
}

#[derive(Debug, Default)]
struct Run {
    run_id: String,
    thread_id: String,
    text: HashMap<String, Owner>,
    tools: HashMap<String, Owner>,
    reasoning: HashMap<String, Owner>,
    spans: HashSet<String>,
    steps: HashSet<(Owner, String)>,
    active: HashSet<String>,
    finished: HashSet<String>,
    attributed: HashSet<String>,
    lanes: HashMap<Owner, Lane>,
    /// Every tool call the run started, in order, and those it answered with
    /// `TOOL_CALL_RESULT`: what `pendingToolCallIds` must agree with.
    calls: Vec<String>,
    results: HashSet<String>,
}

impl Run {
    /// End every chunk stream in `lane`: its synthesized `*_END`s.
    fn close_lane(&mut self, lane: &Owner) {
        if let Some(l) = self.lanes.remove(lane) {
            if let Some((id, _)) = l.text {
                self.text.remove(&id);
            }
            if let Some((id, _, _)) = l.tool {
                self.tools.remove(&id);
            }
            if let Some(id) = l.reasoning {
                self.reasoning.remove(&id);
            }
        }
    }

    fn close_all_lanes(&mut self) {
        let lanes: Vec<Owner> = self.lanes.keys().cloned().collect();
        for l in lanes {
            self.close_lane(&l);
        }
    }

    /// The lane a chunk of `kind` continues when it names neither an id nor
    /// an owner: the parent's open stream of the kind, else the sole one.
    fn resolve_lane(&self, has: impl Fn(&Lane) -> bool) -> Result<Option<Owner>, String> {
        if self.lanes.get(&None).is_some_and(&has) {
            return Ok(Some(None));
        }
        let open: Vec<&Owner> = self
            .lanes
            .iter()
            .filter(|(_, l)| has(l))
            .map(|(o, _)| o)
            .collect();
        match open.len() {
            0 => Ok(None),
            1 => Ok(Some(open[0].clone())),
            _ => Err("a continuation chunk names no owner and several lanes hold open streams of its kind: it is ambiguous".into()),
        }
    }
}

fn s<'a>(e: &'a Value, k: &str) -> Option<&'a str> {
    e.get(k).and_then(Value::as_str)
}

/// Check `events`, a whole stream, against the specification's ordering
/// rules. `Err` names the first violation and the index it is at.
pub fn check(events: &[Value]) -> Result<(), String> {
    let mut phase = Phase::Before;
    let mut run = Run::default();
    for (i, e) in events.iter().enumerate() {
        step(e, &mut phase, &mut run).map_err(|why| format!("event {i}: {why}"))?;
    }
    Ok(())
}

/// Whether `events` ends with a closed run (finished or failed): a stream
/// that stops short of a terminal event is a truncated run.
pub fn terminated(events: &[Value]) -> bool {
    events
        .last()
        .and_then(|e| s(e, "type"))
        .is_some_and(|t| t == "RUN_FINISHED" || t == "RUN_ERROR")
}

fn step(e: &Value, phase: &mut Phase, run: &mut Run) -> Result<(), String> {
    let t = s(e, "type").ok_or("an event without a type")?;
    let owner: Owner = s(e, "subagentRunId").map(str::to_string);

    // The run lifecycle.
    match t {
        "RUN_STARTED" => {
            if *phase == Phase::Active {
                return Err("Cannot send 'RUN_STARTED' while a run is still active".into());
            }
            *run = Run {
                run_id: s(e, "runId").unwrap_or_default().to_string(),
                thread_id: s(e, "threadId").unwrap_or_default().to_string(),
                ..Run::default()
            };
            *phase = Phase::Active;
            return Ok(());
        }
        "RUN_ERROR" => {
            if *phase == Phase::Errored {
                return Err("nothing but RUN_STARTED may follow RUN_ERROR".into());
            }
            *phase = Phase::Errored;
            return Ok(());
        }
        _ => {}
    }
    match phase {
        Phase::Before => return Err("First event must be 'RUN_STARTED' (or 'RUN_ERROR')".into()),
        Phase::Finished => {
            return Err(format!(
                "The run has already finished with 'RUN_FINISHED': {t} may not follow it"
            ));
        }
        Phase::Errored => {
            return Err(format!(
                "the run ended with RUN_ERROR: {t} may not follow it"
            ));
        }
        Phase::Active => {}
    }
    if t == "RUN_FINISHED" {
        run.close_all_lanes();
        let open = |what: &str, ids: Vec<String>| -> Result<(), String> {
            if ids.is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "Cannot send 'RUN_FINISHED' while {what} are still active: {}",
                    ids.join(", ")
                ))
            }
        };
        open("text messages", run.text.keys().cloned().collect())?;
        open("tool calls", run.tools.keys().cloned().collect())?;
        open(
            "reasoning messages",
            run.reasoning.keys().cloned().collect(),
        )?;
        open("reasoning spans", run.spans.iter().cloned().collect())?;
        open("steps", run.steps.iter().map(|(_, n)| n.clone()).collect())?;
        open("subagents", run.active.iter().cloned().collect())?;
        if s(e, "runId") != Some(run.run_id.as_str()) {
            return Err(format!(
                "RUN_FINISHED runId {:?} does not match its RUN_STARTED's {:?}",
                s(e, "runId"),
                run.run_id
            ));
        }
        if s(e, "threadId") != Some(run.thread_id.as_str()) {
            return Err("RUN_FINISHED threadId does not match its RUN_STARTED's".into());
        }
        // A success that names the calls it left pending names exactly the
        // calls the run started and answered no result of, in call order.
        if let Some(pending) = e
            .pointer("/outcome/pendingToolCallIds")
            .and_then(Value::as_array)
            .filter(|p| !p.is_empty())
        {
            let named: Vec<&str> = pending.iter().filter_map(Value::as_str).collect();
            let left: Vec<&str> = run
                .calls
                .iter()
                .filter(|c| !run.results.contains(*c))
                .map(String::as_str)
                .collect();
            if named != left {
                return Err(format!(
                    "pendingToolCallIds {named:?} is not the run's unanswered calls {left:?}"
                ));
            }
        }
        *phase = Phase::Finished;
        return Ok(());
    }

    // Attribution: a tag names an invocation announced and still active, or
    // one never announced (grouping without a lifecycle is allowed).
    if let Some(o) = &owner
        && !t.starts_with("SUBAGENT_")
    {
        if run.finished.contains(o) {
            return Err(format!(
                "{t} is attributed to subagent {o:?}, which has finished"
            ));
        }
        if !run.active.contains(o) {
            run.attributed.insert(o.clone());
        }
    }

    // Chunk streams end when another event of their lane arrives.
    let closes_lane = matches!(
        t,
        "TEXT_MESSAGE_START"
            | "TEXT_MESSAGE_CONTENT"
            | "TEXT_MESSAGE_END"
            | "TOOL_CALL_START"
            | "TOOL_CALL_ARGS"
            | "TOOL_CALL_END"
            | "TOOL_CALL_RESULT"
            | "STEP_STARTED"
            | "STEP_FINISHED"
            | "STATE_SNAPSHOT"
            | "STATE_DELTA"
            | "CUSTOM"
            | "REASONING_START"
            | "REASONING_END"
            | "REASONING_MESSAGE_START"
            | "REASONING_MESSAGE_CONTENT"
            | "REASONING_MESSAGE_END"
    );
    if closes_lane {
        run.close_lane(&owner);
    }
    if t == "MESSAGES_SNAPSHOT" {
        run.close_all_lanes();
    }

    match t {
        "TEXT_MESSAGE_START" => open_item(&mut run.text, e, "messageId", &owner, "text message"),
        "TEXT_MESSAGE_CONTENT" => continue_item(&run.text, e, "messageId", &owner, "text message"),
        "TEXT_MESSAGE_END" => close_item(&mut run.text, e, "messageId", &owner, "text message"),
        "TOOL_CALL_START" => {
            if let Some(id) = s(e, "toolCallId")
                && !run.calls.iter().any(|c| c == id)
            {
                run.calls.push(id.to_string());
            }
            open_item(&mut run.tools, e, "toolCallId", &owner, "tool call")
        }
        "TOOL_CALL_RESULT" => {
            if let Some(id) = s(e, "toolCallId") {
                run.results.insert(id.to_string());
            }
            Ok(())
        }
        "TOOL_CALL_ARGS" => continue_item(&run.tools, e, "toolCallId", &owner, "tool call"),
        "TOOL_CALL_END" => close_item(&mut run.tools, e, "toolCallId", &owner, "tool call"),
        "REASONING_MESSAGE_START" => open_item(
            &mut run.reasoning,
            e,
            "messageId",
            &owner,
            "reasoning message",
        ),
        "REASONING_MESSAGE_CONTENT" => {
            continue_item(&run.reasoning, e, "messageId", &owner, "reasoning message")
        }
        "REASONING_MESSAGE_END" => close_item(
            &mut run.reasoning,
            e,
            "messageId",
            &owner,
            "reasoning message",
        ),
        "REASONING_START" => {
            let id = s(e, "messageId").unwrap_or_default().to_string();
            if !run.spans.insert(id.clone()) {
                return Err(format!("reasoning {id:?} is already open"));
            }
            Ok(())
        }
        "REASONING_END" => {
            let id = s(e, "messageId").unwrap_or_default();
            if !run.spans.remove(id) {
                return Err(format!("No active reasoning found with ID '{id}'"));
            }
            Ok(())
        }
        "STEP_STARTED" => {
            let name = s(e, "stepName").unwrap_or_default().to_string();
            if !run.steps.insert((owner.clone(), name.clone())) {
                return Err(format!("step '{name}' is already active"));
            }
            Ok(())
        }
        "STEP_FINISHED" => {
            let name = s(e, "stepName").unwrap_or_default().to_string();
            if !run.steps.remove(&(owner.clone(), name.clone())) {
                return Err(format!(
                    "Cannot send 'STEP_FINISHED' for step '{name}' that was not started"
                ));
            }
            Ok(())
        }
        "SUBAGENT_STARTED" => {
            let id = s(e, "subagentRunId").ok_or("SUBAGENT_STARTED without its subagentRunId")?;
            if run.active.contains(id) {
                return Err(format!("subagent {id:?} is already active"));
            }
            if run.finished.contains(id) {
                return Err(format!(
                    "subagent {id:?} already finished in this run: an id is never reused"
                ));
            }
            if run.attributed.contains(id) {
                return Err(format!(
                    "subagent {id:?} is announced after events attributed to it"
                ));
            }
            if let Some(p) = s(e, "parentSubagentRunId")
                && !run.active.contains(p)
                && !run.finished.contains(p)
            {
                return Err(format!(
                    "subagent {id:?} names parent {p:?}, never announced"
                ));
            }
            run.active.insert(id.to_string());
            Ok(())
        }
        "SUBAGENT_FINISHED" | "SUBAGENT_ERROR" => {
            let id = s(e, "subagentRunId").ok_or("a subagent event without its subagentRunId")?;
            if !run.active.remove(id) {
                return Err(format!(
                    "Cannot finish subagent '{id}' that was not started"
                ));
            }
            run.finished.insert(id.to_string());
            run.close_lane(&Some(id.to_string()));
            Ok(())
        }
        "TEXT_MESSAGE_CHUNK" => text_chunk(e, &owner, run),
        "TOOL_CALL_CHUNK" => tool_chunk(e, &owner, run),
        "REASONING_MESSAGE_CHUNK" => reasoning_chunk(e, &owner, run),
        // Standalone events, and types this version does not describe.
        _ => Ok(()),
    }
}

fn open_item(
    open: &mut HashMap<String, Owner>,
    e: &Value,
    key: &str,
    owner: &Owner,
    what: &str,
) -> Result<(), String> {
    let id = s(e, key).unwrap_or_default().to_string();
    if open.contains_key(&id) {
        return Err(format!("{what} '{id}' is already active"));
    }
    open.insert(id, owner.clone());
    Ok(())
}

fn continue_item(
    open: &HashMap<String, Owner>,
    e: &Value,
    key: &str,
    owner: &Owner,
    what: &str,
) -> Result<(), String> {
    let id = s(e, key).unwrap_or_default();
    match open.get(id) {
        None => Err(format!("No active {what} found with ID '{id}'")),
        Some(o) if owner.is_some() && owner != o => Err(format!(
            "the subagentRunId {owner:?} of this {what} event does not match its opener's {o:?}"
        )),
        Some(_) => Ok(()),
    }
}

fn close_item(
    open: &mut HashMap<String, Owner>,
    e: &Value,
    key: &str,
    owner: &Owner,
    what: &str,
) -> Result<(), String> {
    continue_item(open, e, key, owner, what)?;
    open.remove(s(e, key).unwrap_or_default());
    Ok(())
}

/// The lane a chunk belongs to: its own tag; else, carrying an id, the
/// parent's; else the one stream of its kind it can only continue.
fn chunk_lane(
    owner: &Owner,
    id: Option<&str>,
    run: &Run,
    has: impl Fn(&Lane) -> bool,
) -> Result<Option<Owner>, String> {
    if owner.is_some() || id.is_some() {
        return Ok(Some(owner.clone()));
    }
    run.resolve_lane(has)
}

fn text_chunk(e: &Value, owner: &Owner, run: &mut Run) -> Result<(), String> {
    let id = s(e, "messageId");
    let lane = chunk_lane(owner, id, run, |l| l.text.is_some())?;
    let role = s(e, "role");
    let current = lane
        .as_ref()
        .and_then(|l| run.lanes.get(l))
        .and_then(|l| l.text.clone());
    match (current, id) {
        (Some((open, established)), Some(id)) if open == id => {
            conflict("role", role, Some(established.as_str()))
        }
        (Some((open, established)), None) => {
            let _ = open;
            conflict("role", role, Some(established.as_str()))
        }
        (other, Some(id)) => {
            let lane = lane.unwrap_or_default();
            if other.is_some() {
                // A different id opens a new item; the previous one closes.
                if let Some((prev, _)) = run.lanes.get_mut(&lane).and_then(|l| l.text.take()) {
                    run.text.remove(&prev);
                }
            }
            if run.text.contains_key(id) {
                return Err(format!(
                    "a TEXT_MESSAGE_CHUNK for '{id}', a message already open: the two spellings do not mix"
                ));
            }
            run.text.insert(id.to_string(), lane.clone());
            run.lanes.entry(lane).or_default().text =
                Some((id.to_string(), role.unwrap_or("assistant").to_string()));
            Ok(())
        }
        (None, None) => Err("First TEXT_MESSAGE_CHUNK must have a messageId".into()),
    }
}

fn tool_chunk(e: &Value, owner: &Owner, run: &mut Run) -> Result<(), String> {
    let id = s(e, "toolCallId");
    let lane = chunk_lane(owner, id, run, |l| l.tool.is_some())?;
    let name = s(e, "toolCallName");
    let parent = s(e, "parentMessageId");
    let current = lane
        .as_ref()
        .and_then(|l| run.lanes.get(l))
        .and_then(|l| l.tool.clone());
    match (current, id) {
        (Some((open, n, p)), Some(id)) if open == id => {
            conflict("toolCallName", name, Some(n.as_str()))?;
            conflict("parentMessageId", parent, p.as_deref())
        }
        (Some((_, n, p)), None) => {
            conflict("toolCallName", name, Some(n.as_str()))?;
            conflict("parentMessageId", parent, p.as_deref())
        }
        (other, Some(id)) => {
            let Some(name) = name else {
                return Err("First TOOL_CALL_CHUNK must have a toolCallName".into());
            };
            let lane = lane.unwrap_or_default();
            if other.is_some()
                && let Some((prev, _, _)) = run.lanes.get_mut(&lane).and_then(|l| l.tool.take())
            {
                run.tools.remove(&prev);
            }
            if run.tools.contains_key(id) {
                return Err(format!(
                    "a TOOL_CALL_CHUNK for '{id}', a call already open: the two spellings do not mix"
                ));
            }
            run.tools.insert(id.to_string(), lane.clone());
            run.lanes.entry(lane).or_default().tool =
                Some((id.to_string(), name.to_string(), parent.map(str::to_string)));
            Ok(())
        }
        (None, None) => Err("First TOOL_CALL_CHUNK must have a toolCallId".into()),
    }
}

fn reasoning_chunk(e: &Value, owner: &Owner, run: &mut Run) -> Result<(), String> {
    let id = s(e, "messageId");
    let lane = chunk_lane(owner, id, run, |l| l.reasoning.is_some())?;
    let current = lane
        .as_ref()
        .and_then(|l| run.lanes.get(l))
        .and_then(|l| l.reasoning.clone());
    match (current, id) {
        (Some(open), Some(id)) if open == id => Ok(()),
        (Some(_), None) => Ok(()),
        (other, Some(id)) => {
            let lane = lane.unwrap_or_default();
            if other.is_some()
                && let Some(prev) = run.lanes.get_mut(&lane).and_then(|l| l.reasoning.take())
            {
                run.reasoning.remove(&prev);
            }
            if run.reasoning.contains_key(id) {
                return Err(format!(
                    "a REASONING_MESSAGE_CHUNK for '{id}', a message already open: the two spellings do not mix"
                ));
            }
            run.reasoning.insert(id.to_string(), lane.clone());
            run.lanes.entry(lane).or_default().reasoning = Some(id.to_string());
            Ok(())
        }
        (None, None) => Err("First REASONING_MESSAGE_CHUNK must have a messageId".into()),
    }
}

/// A continuation chunk may repeat a field its opener established, only
/// with the same value — an absent role having established `assistant`.
fn conflict(field: &str, got: Option<&str>, established: Option<&str>) -> Result<(), String> {
    match got {
        Some(g) if Some(g) != established => Err(format!(
            "the chunk's {field} {g:?} does not match the open stream's {field} {established:?}"
        )),
        _ => Ok(()),
    }
}

// ---- the schema half -----------------------------------------------------------

/// The AG-UI schema made checkable by [`crate::jsonschema`], which has no
/// `unevaluatedProperties`: every definition that closes itself that way —
/// over the properties its `allOf` members declare — gets the same closure
/// as `additionalProperties: false` over the union of those properties.
/// Nothing else changes, so a document valid against one is valid against
/// the other.
pub fn closed_schema(schema: &Value) -> Value {
    let mut out = schema.clone();
    let defs = schema
        .get("$defs")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    fn names(defs: &Map<String, Value>, node: &Value, into: &mut Vec<String>, depth: u8) {
        if depth > 8 {
            return;
        }
        if let Some(p) = node.get("properties").and_then(Value::as_object) {
            into.extend(p.keys().cloned());
        }
        if let Some(r) = node.get("$ref").and_then(Value::as_str)
            && let Some(name) = r.strip_prefix("#/$defs/")
            && let Some(target) = defs.get(name)
        {
            names(defs, target, into, depth + 1);
        }
        if let Some(all) = node.get("allOf").and_then(Value::as_array) {
            for a in all {
                names(defs, a, into, depth + 1);
            }
        }
    }
    if let Some(out_defs) = out.get_mut("$defs").and_then(Value::as_object_mut) {
        for (name, def) in out_defs.iter_mut() {
            let Some(o) = def.as_object_mut() else {
                continue;
            };
            if o.remove("unevaluatedProperties") != Some(Value::Bool(false)) {
                continue;
            }
            let mut all = Vec::new();
            names(&defs, &defs[name], &mut all, 0);
            let props = o
                .entry("properties")
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(p) = props.as_object_mut() {
                for n in all {
                    p.entry(n).or_insert(Value::Bool(true));
                }
            }
            o.insert("additionalProperties".into(), Value::Bool(false));
        }
    }
    out
}

/// Validate one event against `closed`, a [`closed_schema`] of the AG-UI
/// schema (whose root is the `Event` union).
pub fn check_schema(closed: &Value, event: &Value) -> Result<(), Vec<String>> {
    crate::jsonschema::validate(closed, event)
}

/// Validate `value` against the definition `name` of `closed`.
pub fn check_def(closed: &Value, name: &str, value: &Value) -> Result<(), Vec<String>> {
    let mut at = closed.clone();
    if let Some(o) = at.as_object_mut() {
        o.insert("$ref".into(), Value::String(format!("#/$defs/{name}")));
    }
    crate::jsonschema::validate(&at, value)
}

/// The shared state a consumer holds after `events`, starting from
/// `baseline` — the run input's `state`, or `{}` — as the snapshot–delta
/// pattern has it: a `STATE_SNAPSHOT` replaces it, a `STATE_DELTA` is an RFC
/// 6902 patch applied atomically to it. `Err` names the first delta that does
/// not apply: a producer that sends one has lost its consumer's baseline.
pub fn replay_state(baseline: &Value, events: &[Value]) -> Result<Value, String> {
    let mut state = baseline.clone();
    for (i, e) in events.iter().enumerate() {
        match s(e, "type") {
            Some("STATE_SNAPSHOT") => state = e.get("snapshot").cloned().unwrap_or(Value::Null),
            Some("STATE_DELTA") => {
                state = crate::jsonpatch::apply(&state, e.get("delta").unwrap_or(&Value::Null))
                    .map_err(|why| format!("event {i}: the delta does not apply: {why}"))?;
            }
            _ => {}
        }
    }
    Ok(state)
}
