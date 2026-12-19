// SPDX-License-Identifier: AGPL-3.0-only
//! The **workflow model**: a named DAG of steps beginning at start nodes,
//! parsed from a JSON or YAML document and validated for acyclicity,
//! reachability, `finish` reachability, dependency existence, schema
//! well-formedness, CEL compilation and the caps.
//!
//! Field checking is strict per kind: a field the kind does not declare is a
//! validation error, not something to ignore. A misspelled key is the failure
//! mode that hurts most here — the workflow parses, runs, and quietly does not
//! do the thing that key was meant to configure — so an unknown field must be
//! refused where someone is still looking at it.
//!
//! The node catalogue is one table ([`KINDS`]); the validator, the executor
//! and `--workflow-schema` all read it, so a kind cannot be documented without
//! being validated or exposed without being described.

use crate::jsonschema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Structural caps, enforced at validation so a pathological document is
/// refused when it is submitted rather than after it has been scheduled.
pub const MAX_STEPS: usize = 512;
pub const MAX_NESTING: usize = 4;
pub const MAX_BATCH_PARALLEL: u64 = 8;
/// Lanes a `foreach`/`batch` uses when the definition does not say.
///
/// Four: concurrent enough to be worth writing `foreach` for rather than a
/// loop, and low enough not to stampede an MCP server that never asked for the
/// traffic. A definition that knows better sets its own, up to
/// [`MAX_BATCH_PARALLEL`].
pub const DEFAULT_FAN_OUT: u64 = 4;
pub const MAX_ITERATIONS: u64 = 10_000;
pub const MAX_ID_LEN: usize = 64;

/// The node kinds that DECIDE (RFC 0046 §6): they run on `roles.decide`
/// when they name no model, and they are the only ones a decision model may
/// serve — every other intelligence node writes.
pub const DECIDING_KINDS: &[&str] = &["decide", "classify", "route", "judge"];

/// The suffix of a decision guard's step id (RFC 0046 §7): `when: {noul, …}`
/// on step `refund` becomes the `decide` step `refund.when`. An author's id
/// never holds a `.`, so the two cannot collide in one step map.
pub const GUARD_SUFFIX: &str = ".when";

/// The one question a decision guard asks: does its statement hold?
pub const GUARD_QUESTION: &str = "holds";

/// A dependency-less step's decision guard decides about the run's inputs
/// unless it names its own `state` …
const RUN_INPUTS: &str = "{{ inputs }}";
/// … and, inside a `foreach` or `batch` body, about the element the body runs
/// for: the run's inputs are the same for every element, so a guard asking
/// about them would answer the same for each one.
const BODY_ITEM: &str = "{{ item | null }}";

/// A step kind's metadata.
#[derive(Debug, Clone, Copy)]
pub struct KindInfo {
    pub name: &'static str,
    /// A start node (a trigger).
    pub start: bool,
    /// Kind-specific fields (besides the cross-cutting ones).
    pub fields: &'static [&'static str],
    /// Required kind-specific fields.
    pub required: &'static [&'static str],
    /// Executable in this build. A kind marked `false` still parses and
    /// validates structurally, but validation then refuses the document, so a
    /// definition can never reach the scheduler naming a kind nothing runs.
    pub implemented: bool,
    /// Has a nested body sub-DAG (`body: {steps: …}`) / branches.
    pub nested: bool,
}

/// Validate an `into: {stream, subject}` binding — the shared shape by which an
/// edge (a `webhook` request, an `a2a` message) APPENDS to a stream instead of
/// firing a run (RFC 0035 §5).
///
/// One definition for both node kinds: two copies of "what `into` accepts"
/// would drift the way the long-lived-start lists did.
fn check_into(spec: &Map<String, Value>, at: &str, errs: &mut Vec<String>) {
    let Some(into) = spec.get("into") else {
        return;
    };
    // Both addressing fields travel together for the same reason `emit`'s do:
    // a stream without a subject has nowhere to land, a subject without a
    // stream names nothing.
    let ok = into.as_object().is_some_and(|o| {
        o.keys().all(|k| k == "stream" || k == "subject")
            && o.get("stream")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            && o.get("subject")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
    });
    if !ok {
        errs.push(format!(
            "{at}: into takes {{stream: <name>, subject: <subject>}}"
        ));
    }
}

/// `match` on an `a2a` start (RFC 0058 §6): a CEL condition over a plain
/// message, which starts the workflow when it holds.
///
/// It compiles here, so a bad expression — or any expression on a build
/// without the `cel` feature, as every CEL field — is a load-time refusal.
/// A command picks its node by `command` and never reaches `match`, so both
/// on one node would be a node nothing fires: refused. `schema` types a
/// command's payload, which a plain message carries none of; its shape is
/// the condition's to check.
fn check_a2a_match(spec: &Map<String, Value>, at: &str, errs: &mut Vec<String>) {
    let Some(m) = spec.get("match") else {
        return;
    };
    let Some(expr) = m.as_str() else {
        errs.push(format!(
            "{at}: match is a CEL condition (a string) over message, text, data, metadata and caller"
        ));
        return;
    };
    if let Err(e) = crate::cel::compile_check(expr.trim().trim_start_matches("CEL:").trim()) {
        errs.push(format!("{at}: match: {e}"));
    }
    if spec.contains_key("command") {
        errs.push(format!(
            "{at}: `match` and `command` exclude each other — a command picks its node by \
             `command` and never reaches `match`, which takes plain messages"
        ));
    }
    if spec.contains_key("schema") {
        errs.push(format!(
            "{at}: `schema` types a command's payload, and a `match` node takes plain \
             messages, which carry none — check the message's shape in the condition"
        ));
    }
}

/// Validate `detach` and `input` on an `mcp.tool` or `tool` step (RFC
/// 0054): what the step does when its call becomes an MCP task.
///
/// Both are taken as written. `detach` decides whether the step waits at all,
/// which a template would decide only at run time; `input` is read when the
/// task asks its question, long after the step rendered. A detached step's
/// output names a task its run owns, so a `cache` that handed it to a later
/// run would hand over a task that run does not own.
fn check_task_fields(
    spec: &Map<String, Value>,
    o: &Map<String, Value>,
    at: &str,
    errs: &mut Vec<String>,
) {
    if let Some(d) = spec.get("detach") {
        if !d.is_boolean() {
            errs.push(format!(
                "{at}: detach is true or false, written out: it decides whether the step waits for its MCP task"
            ));
        }
        if d.as_bool() == Some(true) && o.get("cache").is_some_and(|c| !c.is_null()) {
            errs.push(format!(
                "{at}: `detach` cannot be combined with `cache`: a detached step's output names a task its own run owns"
            ));
        }
    }
    let Some(input) = spec.get("input") else {
        return;
    };
    let Some(m) = input.as_object() else {
        errs.push(format!(
            "{at}: input takes {{to?, timeout?}}: who answers the MCP task's question, and for how long"
        ));
        return;
    };
    for key in m.keys() {
        if key != "to" && key != "timeout" {
            errs.push(format!(
                "{at}: unknown field {key:?} in input (allowed: to, timeout)"
            ));
        }
    }
    if crate::engine::template::is_templated(input) {
        errs.push(format!(
            "{at}: input is taken as written: the MCP task asks its question after the step rendered"
        ));
        return;
    }
    // The addressee forms a `human` gate takes, held to the same rule.
    if let Some(v) = m.get("to")
        && let Err(e) = crate::a2a::principals::Addressee::parse(v).and_then(|a| a.check_gate())
    {
        errs.push(format!("{at}: input.to: {e}"));
    }
    if let Some(t) = m.get("timeout")
        && let Err(e) = duration_ms(t)
    {
        errs.push(format!("{at}: input.timeout: {e}"));
    }
}

const fn k(
    name: &'static str,
    start: bool,
    fields: &'static [&'static str],
    required: &'static [&'static str],
    implemented: bool,
    nested: bool,
) -> KindInfo {
    KindInfo {
        name,
        start,
        fields,
        required,
        implemented,
        nested,
    }
}

/// The node catalogue: every step kind, its start-node status, the fields it
/// accepts, the fields it requires, whether this build executes it, and
/// whether it carries a nested sub-DAG. This table is the single source the
/// validator, the schema generator and the executor all consult.
pub const KINDS: &[KindInfo] = &[
    // ---- start nodes ----
    k("once", true, &["policy", "inputs"], &[], true, false),
    k("manual", true, &["inputs"], &[], true, false),
    k(
        "loop",
        true,
        &[
            "interval",
            "delay",
            "until",
            "max_iterations",
            "backoff",
            "inputs",
        ],
        &[],
        true,
        false,
    ),
    k(
        "schedule",
        true,
        &["cron", "every", "at", "inputs"],
        &[],
        true,
        false,
    ),
    k(
        "subscribe",
        true,
        &["server", "uri", "debounce_ms", "filter", "window", "inputs"],
        &["server", "uri"],
        true,
        false,
    ),
    k(
        "stream",
        true,
        &[
            "stream", "subject", "filter", "from", "rate", "batch", "inputs",
        ],
        &["stream"],
        true,
        false,
    ),
    k(
        "correlate",
        true,
        &[
            "stream",
            "on",
            "by",
            "window",
            "on_incomplete",
            "filter",
            "max_pending",
            "inputs",
        ],
        &["stream", "on"],
        true,
        false,
    ),
    k(
        "signal",
        true,
        &["name", "filter", "inputs"],
        &["name"],
        true,
        false,
    ),
    k(
        "event",
        true,
        &["on", "filter", "inputs"],
        &["on"],
        true,
        false,
    ),
    k(
        "a2a",
        true,
        &["command", "match", "roles", "inputs", "schema", "into"],
        &[],
        true,
        false,
    ),
    k(
        "webhook",
        true,
        &[
            "path",
            "methods",
            "auth",
            "parallelism",
            "on_overflow",
            "rate",
            "idempotency",
            "respond",
            "filter",
            "inputs",
            "signal",
            "into",
        ],
        &["path"],
        true,
        false,
    ),
    // ---- control ----
    k(
        "switch",
        false,
        &["on", "cases", "default", "on_no_match"],
        &["on", "cases"],
        true,
        false,
    ),
    k(
        "parallel",
        false,
        &["branches", "on_error", "min_success"],
        &["branches"],
        true,
        true,
    ),
    k(
        "foreach",
        false,
        &["over", "body", "batch", "collect", "on_error", "as"],
        &["over", "body"],
        true,
        true,
    ),
    k(
        "batch",
        false,
        &[
            "over", "body", "by", "size", "parallel", "rate", "collect", "on_error",
        ],
        &["over", "body"],
        true,
        true,
    ),
    k(
        "iterate",
        false,
        &["body", "while", "until", "max_iterations", "collect"],
        &["body"],
        true,
        true,
    ),
    k(
        "race",
        false,
        &["branches", "timeout"],
        &["branches"],
        true,
        true,
    ),
    k(
        "join",
        false,
        &["handles", "timeout", "min", "partials"],
        &["handles"],
        true,
        false,
    ),
    k("subgraph", false, &["body"], &["body"], true, true),
    k(
        "workflow",
        false,
        &["name", "inputs", "mode", "start", "version", "cascade"],
        &["name"],
        true,
        false,
    ),
    k(
        "wait",
        false,
        &[
            "on",
            "server",
            "registry",
            "version",
            "uri",
            "condition",
            "signal",
            "run",
            "subagent",
            "conversation",
            "from",
            "webhook",
            "stream",
            "subject",
            "subscribe",
            "match",
            "task",
            "timeout",
            "on_timeout",
        ],
        &["on"],
        true,
        false,
    ),
    k("sleep", false, &["duration"], &["duration"], true, false),
    k(
        "assert",
        false,
        &["condition", "message"],
        &["condition"],
        true,
        false,
    ),
    k("fail", false, &["message", "code"], &[], true, false),
    k("noop", false, &[], &[], true, false),
    k("checkpoint", false, &["name"], &[], true, false),
    k(
        "finish",
        false,
        &["status", "output", "reason"],
        &[],
        true,
        false,
    ),
    // ---- data ----
    k(
        "assign",
        false,
        &["value", "writes", "mode"],
        &["value"],
        true,
        false,
    ),
    k(
        "transform",
        false,
        &["value", "writes", "mode"],
        &["value"],
        true,
        false,
    ),
    k(
        "map",
        false,
        &["over", "expr", "as"],
        &["over", "expr"],
        true,
        false,
    ),
    k(
        "filter",
        false,
        &["over", "expr", "as"],
        &["over", "expr"],
        true,
        false,
    ),
    k(
        "reduce",
        false,
        &["over", "expr", "initial", "as", "acc"],
        &["over", "expr"],
        true,
        false,
    ),
    k(
        "sort",
        false,
        &["over", "by", "order"],
        &["over"],
        true,
        false,
    ),
    k("dedupe", false, &["over", "by"], &["over"], true, false),
    k(
        "chunk",
        false,
        &["value", "by", "size", "overlap"],
        &["value", "size"],
        true,
        false,
    ),
    k("template", false, &["text", "value"], &[], true, false),
    k("parse", false, &["text", "format"], &["text"], true, false),
    k(
        "validate",
        false,
        &["value", "schema"],
        &["value", "schema"],
        true,
        false,
    ),
    k("memory.get", false, &["key"], &["key"], true, false),
    k(
        "memory.set",
        false,
        &["key", "value", "ttl"],
        &["key", "value"],
        true,
        false,
    ),
    k("memory.list", false, &["prefix", "limit"], &[], true, false),
    k(
        "memory.push",
        false,
        &["key", "value"],
        &["key", "value"],
        true,
        false,
    ),
    k("memory.shift", false, &["key"], &["key"], true, false),
    k("memory.pop", false, &["key"], &["key"], true, false),
    k("memory.delete", false, &["key"], &["key"], true, false),
    k(
        "artifact.create",
        false,
        &["name", "mime", "content", "from_step", "sensitive"],
        &["name"],
        true,
        false,
    ),
    k("artifact.get", false, &["id"], &["id"], true, false),
    k("artifact.delete", false, &["id"], &["id"], true, false),
    k(
        "knowledge.search",
        false,
        &["query", "top_k", "filters"],
        &["query"],
        true,
        false,
    ),
    k("knowledge.get", false, &["id", "uri"], &[], true, false),
    k(
        "search.query",
        false,
        &["query", "kind", "limit", "freshness"],
        &["query"],
        true,
        false,
    ),
    k(
        "search.fetch",
        false,
        &["url", "max_bytes"],
        &["url"],
        true,
        false,
    ),
    // ---- integration ----
    // `detach` finishes the step once its call becomes an MCP task, which
    // the run then owns; `input` puts the task's question to a person
    // (RFC 0054); `payment` lets it pay for the call (RFC 0049).
    k(
        "mcp.tool",
        false,
        &[
            "server",
            "registry",
            "version",
            "tool",
            "args",
            "idempotency",
            "breaker",
            "rate",
            "detach",
            "input",
            "payment",
        ],
        &["server", "tool"],
        true,
        false,
    ),
    k(
        "mcp.resource",
        false,
        &[
            "server",
            "registry",
            "version",
            "op",
            "uri",
            "name",
            "arguments",
            "reference",
            "argument",
        ],
        &["server", "op"],
        true,
        false,
    ),
    k(
        "tool",
        false,
        &["name", "args", "detach", "input"],
        &["name"],
        true,
        false,
    ),
    k(
        "http",
        false,
        &[
            "method",
            "url",
            "endpoint",
            "headers",
            "query",
            "body",
            "json",
            "timeout",
            "expect",
            "allow_private",
            "sign",
            "idempotency",
            "breaker",
            "rate",
            "auth",
            "payment",
        ],
        &["url"],
        true,
        false,
    ),
    k(
        "a2a.send",
        false,
        &[
            "to",
            "parts",
            "command",
            "args",
            "reply",
            "context",
            "timeout",
            "idempotency",
            "breaker",
            "rate",
            "payment",
        ],
        &["to"],
        true,
        false,
    ),
    k(
        "a2a.delegate",
        false,
        &[
            "peer",
            "objective",
            "command",
            "args",
            "output_contract",
            "timeout",
            "idempotency",
            "breaker",
            "rate",
            "auth_to",
            "auth_timeout",
            "payment",
        ],
        &["peer"],
        true,
        false,
    ),
    k(
        "a2a.wait",
        false,
        &["conversation", "from", "timeout"],
        &["from"],
        true,
        false,
    ),
    // Deliver into one of THIS instance's own conversations, so a run can hand
    // work to the agent rather than only the other way round. `wait: reply`
    // parks the step on the answer; without it the step is fire-and-forget and
    // the turn happens on its own schedule.
    k(
        "message",
        false,
        &["to", "text", "parts", "wait", "timeout", "on_timeout"],
        &["to"],
        true,
        false,
    ),
    k(
        "workflow.signal",
        false,
        &["name", "payload", "run"],
        &["name"],
        true,
        false,
    ),
    k(
        "workflow.wait",
        false,
        &["run", "timeout"],
        &["run"],
        true,
        false,
    ),
    k(
        "workflow.cancel",
        false,
        &["run", "reason"],
        &["run"],
        true,
        false,
    ),
    k(
        "emit",
        false,
        &[
            "note",
            "audit",
            "value",
            "stream",
            "subject",
            "data",
            "correlation",
            "forward",
        ],
        &[],
        true,
        false,
    ),
    // ---- intelligence & agents ----
    k(
        "think",
        false,
        &[
            "prompt",
            "output_schema",
            "reads",
            "check",
            "retries",
            "skills",
            "system",
            "model",
            "effort",
        ],
        &["prompt"],
        true,
        false,
    ),
    k(
        "classify",
        false,
        &[
            "input",
            "classes",
            "prompt",
            "skills",
            "model",
            "confidence",
            "on_unsure",
        ],
        &["input", "classes"],
        true,
        false,
    ),
    k(
        "extract",
        false,
        &["input", "output_schema", "prompt", "skills", "model"],
        &["input", "output_schema"],
        true,
        false,
    ),
    k(
        "summarize",
        false,
        &["input", "length", "prompt", "skills", "model"],
        &["input"],
        true,
        false,
    ),
    k(
        "judge",
        false,
        &[
            "input",
            "rubric",
            "levels",
            "prompt",
            "skills",
            "model",
            "confidence",
            "on_unsure",
        ],
        &["input", "rubric"],
        true,
        false,
    ),
    k(
        "route",
        false,
        &[
            "input",
            "choices",
            "prompt",
            "skills",
            "model",
            "confidence",
            "on_unsure",
        ],
        &["input", "choices"],
        true,
        false,
    ),
    // Several typed questions about one state, one call (RFC 0046 §6): on a
    // decision model natively, on a chat model emulated.
    k(
        "decide",
        false,
        &["state", "questions", "model", "confidence", "on_unsure"],
        &["state", "questions"],
        true,
        false,
    ),
    k(
        "agent",
        false,
        &[
            "instruction",
            "output_contract",
            "output_schema",
            "tools",
            "servers",
            "limits",
            "context",
            "skills",
            "system",
            "model",
            "effort",
        ],
        &["instruction"],
        true,
        false,
    ),
    // `template`/`params` instantiate a declared `subagents.templates` entry:
    // the step names a template and supplies its parameters rather than
    // spelling out the whole child, so one reviewed definition backs every
    // child that uses it.
    k(
        "subagent",
        false,
        &[
            "instruction",
            "template",
            "params",
            "mode",
            "tools",
            "servers",
            "limits",
            "priority",
            "context",
            "output_contract",
            "output_schema",
            "skills",
            "durable",
        ],
        &[],
        true,
        false,
    ),
    k(
        "human",
        false,
        &["question", "schema", "to", "timeout", "reply_uri", "ui"],
        &["question"],
        true,
        false,
    ),
    // An A2UI surface (RFC 0059 §5.2): painted on the run's task for a
    // caller whose renderer takes its catalog; with `await: action` the
    // step waits, as a `human` step does, for an action on it.
    k(
        "ui",
        false,
        &[
            "surface",
            "catalog",
            "components",
            "data",
            "text",
            "await",
            "send_data_model",
            "to",
            "timeout",
        ],
        &["surface", "components"],
        true,
        false,
    ),
    // A thread's shared state (RFC 0059 §4.4): `set` it whole or `patch` it
    // (RFC 6902); an AG-UI consumer is told the change.
    k("ui.state", false, &["set", "patch"], &[], true, false),
];

/// Cross-cutting fields every step may carry, whatever its kind. Field
/// checking is the union of these and the kind's own list, so a name that
/// appears in neither is refused.
pub const COMMON_FIELDS: &[&str] = &[
    "kind",
    "depends_on",
    "when",
    "retry",
    "timeout",
    "on_error",
    "idempotent",
    "on_replay",
    "output_schema",
    "cache",
    "budget",
    "skills",
    "otel",
    "description",
];

/// Step kinds that are PURE data transforms: no external effect, no durable
/// write of their own, fully deterministic over the run's data. The
/// checkpoint-before-effect rule exists to stop a crash from losing or
/// repeating an effect, and these steps have none — a crash simply replays
/// them from the last checkpoint and reaches the same values. So the scheduler
/// skips the checkpoint for them, and an inline chain batches into its tick's
/// single checkpoint instead of paying a serialize-and-write per step, which
/// measures at roughly 40% of such a chain's cycles.
pub fn pure_data_kind(kind: &str) -> bool {
    matches!(
        kind,
        "assign"
            | "map"
            | "filter"
            | "reduce"
            | "sort"
            | "dedupe"
            | "chunk"
            | "parse"
            | "switch"
            | "noop"
            | "assert"
            | "validate"
    )
}

pub fn kind_info(name: &str) -> Option<&'static KindInfo> {
    KINDS.iter().find(|k| k.name == name)
}

/// The kinds implemented by this build's engine.
pub fn implemented_kinds() -> Vec<&'static str> {
    KINDS
        .iter()
        .filter(|k| k.implemented)
        .map(|k| k.name)
        .collect()
}

/// `on_error` policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OnError {
    #[default]
    Fail,
    Continue,
    Goto(String),
}

impl OnError {
    fn parse(v: &Value) -> Result<OnError, String> {
        match v.as_str() {
            Some("fail") => Ok(OnError::Fail),
            Some("continue") => Ok(OnError::Continue),
            Some(s) if s.starts_with("goto:") => {
                let t = s["goto:".len()..].trim();
                if t.is_empty() {
                    Err("on_error goto: needs a step id".into())
                } else {
                    Ok(OnError::Goto(t.to_string()))
                }
            }
            _ => Err("on_error must be fail | continue | goto:<step>".into()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OnReplay {
    #[default]
    Retry,
    Skip,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Retry {
    #[serde(default)]
    pub max: u32,
    /// Backoff between attempts (ms), doubling; 0 = none.
    #[serde(default)]
    pub backoff_ms: u64,
}

/// A nested sub-DAG: the body of `foreach`/`batch`/`iterate`/`subgraph`, or one
/// branch of `parallel`/`race`. Body steps depend only on siblings; steps with
/// no dependencies are the entry points; steps nothing depends on are the
/// **sinks** whose outputs form the body's result (one sink ⇒ its output; many
/// ⇒ an object keyed by step id).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Body {
    pub steps: BTreeMap<String, Step>,
}

impl Body {
    /// Deterministic dependency order.
    pub fn topo_order(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut done: BTreeSet<String> = BTreeSet::new();
        let mut progress = true;
        while progress && out.len() < self.steps.len() {
            progress = false;
            for (id, s) in &self.steps {
                if !done.contains(id) && s.depends_on.iter().all(|d| done.contains(d)) {
                    done.insert(id.clone());
                    out.push(id.clone());
                    progress = true;
                }
            }
        }
        out
    }
    /// Steps nothing else depends on.
    pub fn sinks(&self) -> Vec<String> {
        self.steps
            .keys()
            .filter(|id| {
                !self
                    .steps
                    .values()
                    .any(|s| s.depends_on.iter().any(|d| d == *id))
            })
            .cloned()
            .collect()
    }
}

/// One step (the cross-cutting fields typed; kind fields in `spec`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Step {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// A CEL guard: the step runs only when it is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<String>,
    /// A decision guard (RFC 0046 §7): the id of the `decide` step,
    /// `<id>.when`, that asks whether this step should run. The step depends
    /// on it alone and runs only when its answer holds surely; otherwise it
    /// is pruned, as a false CEL guard prunes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<String>,
    /// On that `decide` step: the step it guards. An unsure answer is
    /// escalated where the model names an `escalate` model and otherwise
    /// handed on marked, for the guarded step to be pruned by. Doubt never
    /// fails the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guarding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry: Option<Retry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub on_error: OnError,
    #[serde(default)]
    pub idempotent: bool,
    #[serde(default)]
    pub on_replay: OnReplay,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skills: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The kind-specific fields, verbatim.
    #[serde(default)]
    pub spec: Map<String, Value>,
    /// The parsed nested body (`foreach`/`batch`/`iterate`/`subgraph`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Body>,
    /// The parsed branches (`parallel`/`race`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub branches: BTreeMap<String, Body>,
}

impl Step {
    pub fn info(&self) -> Option<&'static KindInfo> {
        kind_info(&self.kind)
    }
    pub fn is_start(&self) -> bool {
        self.info().is_some_and(|k| k.start)
    }
    /// A kind-specific field.
    pub fn field(&self, name: &str) -> Option<&Value> {
        self.spec.get(name)
    }
    pub fn field_str(&self, name: &str) -> Option<&str> {
        self.spec.get(name).and_then(Value::as_str)
    }
    /// Whether one of this step's routing edges can run `target`: its
    /// `on_timeout`, its `on_error: goto`, or — a `switch` — a case or the
    /// default naming it.
    pub fn routes_to(&self, target: &str) -> bool {
        self.field_str("on_timeout") == Some(target)
            || matches!(&self.on_error, OnError::Goto(t) if t == target)
            || (self.kind == "switch"
                && (self.field_str("default") == Some(target)
                    || self
                        .spec
                        .get("cases")
                        .and_then(Value::as_object)
                        .is_some_and(|c| c.values().any(|v| v.as_str() == Some(target)))))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OnOverflow {
    #[default]
    Queue,
    Drop,
    Replace,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Concurrency {
    pub max_runs: u32,
    pub on_overflow: OnOverflow,
    /// What `max_runs` counts: every run of this workflow (`workflow`, the
    /// default and today's behaviour), or every run ABOUT THE SAME THING
    /// (`key`, using the workflow's `key:` template).
    ///
    /// The distinction is the difference between a queue and a lock. With
    /// `scope: workflow`, `max_runs: 1` serialises every customer behind one
    /// run, so per-entity ordering means one workflow definition per entity.
    /// With `scope: key` each entity is serialised against itself and the
    /// entities run in parallel.
    #[serde(default)]
    pub scope: ConcurrencyScope,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConcurrencyScope {
    #[default]
    Workflow,
    Key,
}

impl Default for Concurrency {
    fn default() -> Self {
        Concurrency {
            max_runs: 4,
            on_overflow: OnOverflow::Queue,
            scope: ConcurrencyScope::Workflow,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct WorkflowLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<Value>,
}

/// A workflow's tool registration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct WorkflowTool {
    /// The tool name callers see. Must not shadow an internal contract.
    pub name: String,
    /// `sync` parks the caller on the run and returns its output; `async`
    /// returns a handle immediately.
    #[serde(default)]
    pub mode: WorkflowToolMode,
    /// Who may call it, defaulting to root and workflows.
    #[serde(default)]
    pub grant: WorkflowToolGrant,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkflowToolMode {
    #[default]
    Sync,
    Async,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowToolGrant {
    pub root: bool,
    pub workflows: bool,
    pub subagents: bool,
    pub user: bool,
    pub agent: bool,
}

impl Default for WorkflowToolGrant {
    fn default() -> Self {
        // The same default an internal `workflow`-family contract gets: the
        // operator and the graphs, not the children or the network. Handing a
        // procedure to a subagent is a narrowing an operator opts into.
        WorkflowToolGrant {
            root: true,
            workflows: true,
            subagents: false,
            user: false,
            agent: false,
        }
    }
}

/// One declared run variable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct StateDecl {
    /// A JSON Schema the written value must satisfy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<Value>,
    /// How concurrent writes combine: `overwrite | append | merge | union`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reducer: Option<String>,
}

/// A parsed, validated workflow.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Workflow {
    pub name: String,
    /// Scheduling weight under contention. `low` admissions shed one pressure
    /// level EARLIER (at `warn`, not just `shed`),
    /// and ready steps of higher-priority runs are scheduled first each tick.
    /// It is a tiebreak under scarcity, not a reservation.
    #[serde(default)]
    pub priority: Priority,
    /// Retirement policy for live runs (`unload: {policy, timeout}`).
    #[serde(default)]
    pub unload: Unload,
    /// Durability class: `Some(false)` ⇒ runs of this workflow are memory-only
    /// (no checkpoints, gone after a restart — the fast path for recomputable
    /// work); `Some(true)` ⇒ durable even under `store.durability.work:
    /// ephemeral`. `None` in a freshly parsed document; the loader resolves it
    /// against the store's default before the definition is armed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durable: Option<bool>,
    /// Declared run variables: `{key: {type, reducer}}`.
    ///
    /// Optional, and the point is to make concurrent writes a DECLARED policy
    /// instead of a heuristic. Without it the parser can only guess from the
    /// modes two racing writers happen to use; with it, the workflow states
    /// what a key is and how writes to it combine, and disagreement is a config
    /// error rather than a value that depends on completion order.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub state: BTreeMap<String, StateDecl>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default = "default_true")]
    pub armed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inputs_schema: Option<Value>,
    #[serde(default)]
    pub concurrency: Concurrency,
    /// The logical thing a run is ABOUT, rendered from the trigger payload
    /// (`"{{payload.account_id}}"`).
    ///
    /// Everything else in the runtime is keyed — breakers, rate buckets, start
    /// state, webhook dedup, step idempotency — but the run itself had no
    /// logical name, only an id. That is why per-entity serialization was not
    /// expressible: `max_runs` could count runs but not runs *about the same
    /// account*.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Register this workflow in the tool registry as a first-class contract.
    ///
    /// The shapes already match: a workflow carries a description, an input
    /// schema, an output schema and a definition hash, which is exactly a tool
    /// contract. What it adds over an MCP tool is everything the engine
    /// already has — a "tool call" that takes thirty minutes, survives a
    /// restart, and has retry, breaker, idempotency and a human gate INSIDE
    /// it. And it is strictly better for the trifecta fold: a subagent handed
    /// `billing.refund` spends its legs on one reviewed procedure instead of a
    /// whole server's tool surface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<WorkflowTool>,
    #[serde(default)]
    pub limits: WorkflowLimits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outputs_schema: Option<Value>,
    pub steps: BTreeMap<String, Step>,
    /// SHA-256 of the canonical definition. A run pins the hash it started
    /// against, so a redefinition never changes the shape of work already in
    /// flight, and `workflow.list` can show whether two instances agree.
    pub hash: String,
    /// The definition as given (canonical JSON), for `workflow.list`/hash.
    pub definition: Value,
    /// The channel each gate of THIS definition is announced on, by step path
    /// (`config::humans`). Never parsed from a definition: the runtime sets it
    /// only on a definition it loaded from the configuration, from the
    /// instruction document's `::human`s. `workflow.create` and
    /// `workflow.update` cannot write under a configured name, and a
    /// definition they wrote under any other — or the store restored —
    /// carries none, so a run of it announces nothing.
    #[serde(skip)]
    pub gate_channels: BTreeMap<String, String>,
    /// Whether an instruction document defined this definition (RFC 0042):
    /// a call its runs make is `document_sourced` (RFC 0044 §5.12 I). Set,
    /// like `gate_channels`, only on a definition loaded from the
    /// configuration.
    #[serde(skip)]
    pub document: bool,
    /// Whether the configuration defined this definition — the operator's
    /// file or the instruction document — rather than `workflow.create`,
    /// `workflow.update` or the store. Set only at load.
    #[serde(skip)]
    pub configured: bool,
    /// Where the configuration declared this definition among its others,
    /// from 0. Set, like `configured`, only at load; `None` for one created
    /// at runtime. A plain A2A message is offered to the `a2a` starts'
    /// `match` conditions in this order (RFC 0058 §6) — the definitions are
    /// kept by name, which would otherwise decide it by spelling.
    #[serde(skip)]
    pub declared: Option<usize>,
    /// The person this workflow's `schedule`, `loop` and `once` firings act
    /// for with nobody there (RFC 0044 M4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act_for: Option<ActFor>,
}

fn default_true() -> bool {
    true
}

/// What happens to a workflow's LIVE runs when its definition goes away —
/// removed from the config, replaced by another version, or `workflow.delete`d.
/// Whatever the policy, withdrawing a definition always disarms its starts,
/// unsubscribes its MCP resources, stops admitting new runs, and pins the
/// definition each surviving run started against, so a run's shape never
/// changes underneath it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnloadPolicy {
    /// Let live runs finish (bounded by `timeout`, then cancel). The default:
    /// work that was admitted deserves to complete.
    #[default]
    Drain,
    /// Cancel live runs now.
    Cancel,
    /// Pin and forget: live runs finish whenever they finish.
    Detach,
}

impl UnloadPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            UnloadPolicy::Drain => "drain",
            UnloadPolicy::Cancel => "cancel",
            UnloadPolicy::Detach => "detach",
        }
    }
}

/// The `unload:` declaration (`{policy, timeout}`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Unload {
    #[serde(default)]
    pub policy: UnloadPolicy,
    /// Drain bound in ms; `None` = unbounded (detach-like drain).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// Contention priority — for workflows and subagent spawns. Ordering matters:
/// higher is more important.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    Low,
    #[default]
    Normal,
    High,
}

impl Priority {
    pub fn as_str(self) -> &'static str {
        match self {
            Priority::Low => "low",
            Priority::Normal => "normal",
            Priority::High => "high",
        }
    }
    /// Parse from a spec value; `None` field = `Normal`, junk = `Err`.
    pub fn from_spec(v: Option<&Value>) -> Result<Priority, String> {
        match v.and_then(Value::as_str) {
            None if v.is_none() => Ok(Priority::Normal),
            Some("low") => Ok(Priority::Low),
            Some("normal") => Ok(Priority::Normal),
            Some("high") => Ok(Priority::High),
            other => Err(format!(
                "priority must be low|normal|high, got {:?}",
                other
                    .map(str::to_string)
                    .unwrap_or_else(|| v.map(|x| x.to_string()).unwrap_or_default())
            )),
        }
    }
    /// The niceness delta OS-level allocation uses (`setpriority`): `low`
    /// yields CPU (+10), `high` asks for more (−5, granted only with
    /// CAP_SYS_NICE), `normal` inherits.
    pub fn nice(self) -> Option<i32> {
        match self {
            Priority::Low => Some(10),
            Priority::Normal => None,
            Priority::High => Some(-5),
        }
    }
}

impl Workflow {
    pub fn start_steps(&self) -> Vec<&Step> {
        self.steps.values().filter(|s| s.is_start()).collect()
    }
    /// The start node `workflow.run` uses by default: `manual`, else the first.
    pub fn default_start(&self) -> Option<&Step> {
        let starts = self.start_steps();
        starts
            .iter()
            .find(|s| s.kind == "manual")
            .or_else(|| starts.first())
            .copied()
    }
    /// Whether the default start admits a caller of `role`. Only an `a2a`
    /// start declares `roles:`, and one that declares none admits everyone —
    /// the same filter the reactor applies when a message fires that start.
    pub fn default_start_admits(&self, role: &str) -> bool {
        self.default_start()
            .and_then(|s| s.spec.get("roles"))
            .and_then(Value::as_array)
            .is_none_or(|roles| roles.is_empty() || roles.iter().any(|r| r.as_str() == Some(role)))
    }
    pub fn step(&self, id: &str) -> Option<&Step> {
        self.steps.get(id)
    }
    /// The steps that depend on `id`.
    pub fn dependents(&self, id: &str) -> Vec<&Step> {
        self.steps
            .values()
            .filter(|s| s.depends_on.iter().any(|d| d == id))
            .collect()
    }
    /// Whether any start node makes this workflow long-lived: one that keeps
    /// firing — a timer, a schedule, a subscription, an inbound signal, event,
    /// A2A message or stream — rather than running once and finishing.
    ///
    /// This decides daemon shape. An instance holding a long-lived workflow
    /// must not idle-exit, because the workflow's whole purpose is to still be
    /// there when its trigger arrives.
    pub fn is_long_lived(&self) -> bool {
        self.start_steps()
            .iter()
            .any(|s| is_long_lived_start(&s.kind))
    }
    /// The step ids in a deterministic topological order (deps first).
    pub fn topo_order(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut done: BTreeSet<String> = BTreeSet::new();
        let mut progress = true;
        while progress && out.len() < self.steps.len() {
            progress = false;
            for (id, s) in &self.steps {
                if done.contains(id) {
                    continue;
                }
                if s.depends_on.iter().all(|d| done.contains(d)) {
                    done.insert(id.clone());
                    out.push(id.clone());
                    progress = true;
                }
            }
        }
        out
    }
}

/// A JSON value's shape, for a diagnostic that says what was written.
fn json_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "a list",
        Value::Object(_) => "an object",
    }
}

/// The top-level fields a workflow document may carry. The parser and the
/// JSON Schema both read this list, so an editor can never flag a field the
/// loader accepts (or complete one it refuses) — they drifted apart once.
pub const TOP: &[&str] = &[
    "name",
    "description",
    "armed",
    "inputs",
    "concurrency",
    "limits",
    "outputs",
    "state",
    "steps",
    "file",
    "uri",
    "priority",
    "unload",
    "durable",
    "key",
    "tool",
    "act_for",
];

/// A workflow's `act_for` (RFC 0044 M4): the person its `schedule`, `loop`
/// and `once` firings act for with nobody there, and how — each firing
/// approved by them on their own device (`ciba`), or with their grant and
/// nobody asked (`standing`). Only the operator's own configuration
/// declares one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActFor {
    pub principal: ActForPrincipal,
    pub via: crate::config::settings::delegation::Via,
}

/// The typed principal an `act_for` names, never a display string: a
/// subject at an IdP (`source: oidc`, `issuer`, `sub`), or a pinned
/// per-person operator or certificate principal by its rule's `id`
/// (`source: operator | x509`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActForPrincipal {
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

/// The starts an `act_for` workflow may have (RFC 0044 §5.12 E): a clock,
/// its own loop and the operator's `once` fire as the person, and a
/// `manual` start runs as whoever asked for the run, never as them. Anyone
/// who can fire any other — a webhook, a stream, a signal, a message, an
/// event — could make the person's phone buzz at every firing, and drive an
/// approved run with a payload of their own (T18).
pub const ACT_FOR_STARTS: &[&str] = &["schedule", "loop", "once", "manual"];

/// A workflow's `act_for`, parsed: `None`, said in `errs`, when it is not
/// one — one naming an RFC 0043 device principal by its own code, since
/// such a principal delegates only through a live session and a firing
/// has none.
fn parse_act_for(v: &Value, name: &str, errs: &mut Vec<String>) -> Option<ActFor> {
    let at = format!("workflow {name:?}: act_for");
    if v.pointer("/principal/source").and_then(Value::as_str) == Some("device") {
        errs.push(format!("{at} names a device principal (act_for_device_principal): a device principal delegates only through a live session, and an unattended run has none — the person signs in through a2a.login, and act_for names their oidc principal"));
        return None;
    }
    let Some(o) = v.as_object() else {
        errs.push(format!("{at} is {{principal, via}}"));
        return None;
    };
    let before = errs.len();
    for k in o
        .keys()
        .filter(|k| !matches!(k.as_str(), "principal" | "via"))
    {
        errs.push(format!("{at}: unknown field {k:?}"));
    }
    let via = o
        .get("via")
        .and_then(Value::as_str)
        .and_then(crate::config::settings::delegation::Via::parse);
    if via.is_none() {
        errs.push(format!("{at}.via: ciba or standing"));
    }
    let p = o.get("principal").and_then(Value::as_object);
    let field = |k: &str| {
        p.and_then(|p| p.get(k))
            .and_then(Value::as_str)
            .map(str::to_string)
            .filter(|v| !v.trim().is_empty())
    };
    let principal = ActForPrincipal {
        source: field("source").unwrap_or_default(),
        issuer: field("issuer"),
        sub: field("sub"),
        id: field("id"),
    };
    for k in p.into_iter().flat_map(|p| p.keys()) {
        if !matches!(k.as_str(), "source" | "issuer" | "sub" | "id") {
            errs.push(format!("{at}.principal: unknown field {k:?}"));
        }
    }
    match principal.source.as_str() {
        "oidc" => {
            if principal.issuer.is_none() || principal.sub.is_none() || principal.id.is_some() {
                errs.push(format!(
                    "{at}.principal: an oidc principal is its issuer and sub"
                ));
            }
        }
        "operator" | "x509" => {
            if principal.id.is_none() || principal.issuer.is_some() || principal.sub.is_some() {
                errs.push(format!(
                    "{at}.principal: an {} principal is the id of the a2a.principals rule that pins it",
                    principal.source
                ));
            }
        }
        _ => errs.push(format!("{at}.principal.source: oidc, operator or x509")),
    }
    match (errs.len() == before, via) {
        (true, Some(via)) => Some(ActFor { principal, via }),
        _ => None,
    }
}

/// The start kinds that do NOT keep an instance alive. `once` fires when armed
/// and `manual` only on an explicit `workflow.run`; when either finishes there
/// is nothing left waiting, so a job-shaped instance may exit.
///
/// Expressed as the EXCEPTIONS rather than as a list of long-lived kinds,
/// because the exceptions are the stable half: every trigger added since has
/// been something that waits (a stream, a webhook), and a new one is far more
/// likely to belong in the long-lived set than out of it. A list of inclusions
/// silently misclassifies whatever is added next; a list of exclusions makes
/// the new kind long-lived by default, which is the safe direction — the cost
/// of a wrong "keeps running" is a process that idles, and the cost of a wrong
/// "may exit" is a listener that dies under its own traffic.
pub const ONE_SHOT_STARTS: &[&str] = &["once", "manual"];

/// Every start kind, derived from [`KINDS`] so it cannot drift from the table
/// the parser uses.
pub fn start_kinds() -> Vec<&'static str> {
    KINDS.iter().filter(|k| k.start).map(|k| k.name).collect()
}

/// Whether a start kind keeps the instance alive.
///
/// THE authority. Three hand-maintained copies of this judgement used to exist
/// — the workflow method, `config::settings::LONG_LIVED_STARTS`, and the
/// capabilities manifest's own list — and all three disagreed: one had `stream`
/// and not `webhook`, one the reverse, one neither. A webhook-only instance
/// under the default `run_until: auto` therefore reported ready and immediately
/// idle-exited out from under its own listener.
pub fn is_long_lived_start(kind: &str) -> bool {
    KINDS.iter().any(|k| k.start && k.name == kind) && !ONE_SHOT_STARTS.contains(&kind)
}

/// What a `wait` listens on (`on`): an MCP resource, a CEL condition, a
/// signal, a run, a subagent, a conversation's message, a stream's event, a
/// callback route, a deadline, or an MCP task the run detached (RFC 0054).
pub const WAIT_ON: &[&str] = &[
    "resource",
    "condition",
    "signal",
    "run",
    "subagent",
    "message",
    "event",
    "webhook",
    "deadline",
    "mcp_task",
];

/// The events an `event` start fires on — what the runtime raises.
pub const START_EVENTS: &[&str] = &[
    "workflow.finished",
    "workflow.failed",
    "human.asked",
    "human.answered",
    "lifecycle.shutdown",
];

/// Parse + validate a workflow document. Errors name every problem.
pub fn parse_workflow(doc: &Value) -> Result<Workflow, Vec<String>> {
    let mut errs = Vec::new();
    let Some(obj) = doc.as_object() else {
        return Err(vec!["a workflow must be an object".into()]);
    };
    for key in obj.keys() {
        if !TOP.contains(&key.as_str()) {
            errs.push(format!("unknown workflow field {key:?}"));
        }
    }
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if !valid_id(&name) {
        errs.push(format!(
            "workflow name {name:?} must match [a-zA-Z_][a-zA-Z0-9_-]{{0,63}}"
        ));
    }
    let armed = obj.get("armed").and_then(Value::as_bool).unwrap_or(true);
    let priority = match Priority::from_spec(obj.get("priority")) {
        Ok(p) => p,
        Err(e) => {
            errs.push(format!("workflow {name:?}: {e}"));
            Priority::Normal
        }
    };
    let unload = match obj.get("unload") {
        None => Unload::default(),
        Some(u) => {
            let policy = match u.get("policy").and_then(Value::as_str) {
                None | Some("drain") => UnloadPolicy::Drain,
                Some("cancel") => UnloadPolicy::Cancel,
                Some("detach") => UnloadPolicy::Detach,
                Some(o) => {
                    errs.push(format!(
                        "workflow {name:?}: unload.policy {o:?} must be drain|cancel|detach"
                    ));
                    UnloadPolicy::Drain
                }
            };
            let timeout_ms = match u.get("timeout") {
                None => None,
                Some(t) => match t.as_str().map(crate::config::parse_duration) {
                    Some(Ok(d)) => Some(d.as_millis() as u64),
                    _ => {
                        errs.push(format!(
                            "workflow {name:?}: unload.timeout must be a duration (\"60s\")"
                        ));
                        None
                    }
                },
            };
            if let Some(o) = u.as_object()
                && o.keys()
                    .any(|k| !matches!(k.as_str(), "policy" | "timeout"))
            {
                errs.push(format!(
                    "workflow {name:?}: unload takes {{policy, timeout}}"
                ));
            }
            Unload { policy, timeout_ms }
        }
    };
    let inputs_schema = match obj.get("inputs") {
        None => None,
        Some(v) => {
            let schema = v.get("schema").cloned().or_else(|| {
                v.as_object()
                    .filter(|m| m.contains_key("type") || m.contains_key("properties"))
                    .map(|_| v.clone())
            });
            match schema {
                Some(s) => {
                    if let Err(e) = jsonschema::check_schema(&s) {
                        errs.push(format!(
                            "workflow {name:?}: inputs.schema: {}",
                            e.join("; ")
                        ));
                    }
                    Some(s)
                }
                None => {
                    errs.push(format!("workflow {name:?}: inputs must be {{schema: …}}"));
                    None
                }
            }
        }
    };
    let outputs_schema = obj.get("outputs").and_then(|v| v.get("schema").cloned());
    if let Some(s) = &outputs_schema
        && let Err(e) = jsonschema::check_schema(s)
    {
        errs.push(format!(
            "workflow {name:?}: outputs.schema: {}",
            e.join("; ")
        ));
    }
    let concurrency = match obj.get("concurrency") {
        None => Concurrency::default(),
        Some(v) => Concurrency {
            max_runs: v
                .get("max_runs")
                .and_then(Value::as_u64)
                .unwrap_or(4)
                .clamp(1, 1024) as u32,
            on_overflow: match v.get("on_overflow").and_then(Value::as_str) {
                None | Some("queue") => OnOverflow::Queue,
                Some("drop") => OnOverflow::Drop,
                Some("replace") => OnOverflow::Replace,
                Some(o) => {
                    errs.push(format!("workflow {name:?}: concurrency.on_overflow {o:?} must be queue|drop|replace"));
                    OnOverflow::Queue
                }
            },
            scope: match v.get("scope").and_then(Value::as_str) {
                None | Some("workflow") => ConcurrencyScope::Workflow,
                Some("key") => ConcurrencyScope::Key,
                Some(o) => {
                    errs.push(format!(
                        "workflow {name:?}: concurrency.scope {o:?} must be workflow|key"
                    ));
                    ConcurrencyScope::Workflow
                }
            },
        },
    };
    // `scope: key` without a `key:` template would silently collapse every run
    // into one bucket — the opposite of what the operator asked for, and
    // invisible until two entities collided in production.
    let key = obj
        .get("key")
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|k| !k.trim().is_empty());
    let tool = match obj.get("tool") {
        None => None,
        Some(v) => {
            let tname = v
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if tname.is_empty() {
                errs.push(format!("workflow {name:?}: tool.name is required"));
            } else if crate::registry::internal::contracts()
                .iter()
                .any(|c| c.name == tname)
            {
                // Shadowing an internal contract would silently reroute
                // `memory.get` (or `finish`) to a workflow, which is the sort
                // of surprise a fail-closed runtime exists to prevent.
                errs.push(format!(
                    "workflow {name:?}: tool.name {tname:?} shadows an internal contract"
                ));
            }
            let mode = match v.get("mode").and_then(Value::as_str) {
                None | Some("sync") => WorkflowToolMode::Sync,
                Some("async") => WorkflowToolMode::Async,
                Some(o) => {
                    errs.push(format!(
                        "workflow {name:?}: tool.mode {o:?} must be sync|async"
                    ));
                    WorkflowToolMode::Sync
                }
            };
            let g = v.get("grant");
            let flag = |k: &str, dflt: bool| {
                g.and_then(|g| g.get(k))
                    .and_then(Value::as_bool)
                    .unwrap_or(dflt)
            };
            let dflt = WorkflowToolGrant::default();
            Some(WorkflowTool {
                name: tname,
                mode,
                grant: WorkflowToolGrant {
                    root: flag("root", dflt.root),
                    workflows: flag("workflows", dflt.workflows),
                    subagents: flag("subagents", dflt.subagents),
                    user: flag("user", dflt.user),
                    agent: flag("agent", dflt.agent),
                },
            })
        }
    };
    if concurrency.scope == ConcurrencyScope::Key && key.is_none() {
        errs.push(format!(
            "workflow {name:?}: concurrency.scope: key needs a `key:` template naming what a run is about"
        ));
    }
    let limits = match obj.get("limits") {
        None => WorkflowLimits::default(),
        Some(v) => WorkflowLimits {
            steps: v.get("steps").and_then(Value::as_u64).map(|x| x as u32),
            tokens: v.get("tokens").and_then(Value::as_u64),
            deadline_ms: match v.get("deadline") {
                None => None,
                Some(d) => match duration_ms(d) {
                    Ok(ms) => Some(ms),
                    Err(e) => {
                        errs.push(format!("workflow {name:?}: limits.deadline: {e}"));
                        None
                    }
                },
            },
            budget: v.get("budget").cloned(),
        },
    };
    // Steps.
    let mut steps: BTreeMap<String, Step> = BTreeMap::new();
    match obj.get("steps").and_then(Value::as_object) {
        None => errs.push(format!(
            "workflow {name:?}: `steps` (an object of steps) is required"
        )),
        Some(map) => {
            if map.len() > MAX_STEPS {
                errs.push(format!(
                    "workflow {name:?}: {} steps exceed the cap of {MAX_STEPS}",
                    map.len()
                ));
            }
            for (id, sv) in map {
                if let Some((step, guard)) = parse_step(&name, id, sv, 0, RUN_INPUTS, &mut errs) {
                    if let Some(g) = guard {
                        steps.insert(g.id.clone(), g);
                    }
                    steps.insert(id.clone(), step);
                }
            }
        }
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    // `state` declarations: each key names a schema and/or a reducer.
    let mut state: BTreeMap<String, StateDecl> = BTreeMap::new();
    if let Some(decls) = obj.get("state") {
        match decls.as_object() {
            None => errs.push("state must be an object of {key: {schema, reducer}}".into()),
            Some(map) => {
                for (key, decl) in map {
                    let Some(d) = decl.as_object() else {
                        errs.push(format!("state {key:?}: must be an object"));
                        continue;
                    };
                    for f in d.keys() {
                        if !matches!(f.as_str(), "schema" | "reducer") {
                            errs.push(format!(
                                "state {key:?}: unknown field {f:?} (allowed: schema, reducer)"
                            ));
                        }
                    }
                    let schema = d.get("schema").cloned();
                    if let Some(sc) = &schema
                        && let Err(e) = jsonschema::check_schema(sc)
                    {
                        errs.push(format!("state {key:?}: schema: {}", e.join("; ")));
                    }
                    let reducer = d.get("reducer").and_then(Value::as_str).map(str::to_string);
                    if let Some(r) = &reducer
                        && !matches!(r.as_str(), "overwrite" | "append" | "merge" | "union")
                    {
                        errs.push(format!(
                            "state {key:?}: reducer {r:?} must be overwrite|append|merge|union"
                        ));
                    }
                    state.insert(key.clone(), StateDecl { schema, reducer });
                }
            }
        }
    }
    let durable = match obj.get("durable") {
        None => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(other) => {
            errs.push(format!("workflow durable must be a boolean (got {other})"));
            None
        }
    };
    let act_for = obj
        .get("act_for")
        .and_then(|a| parse_act_for(a, &name, &mut errs));
    if obj.get("act_for").is_some() {
        for s in steps.values().filter(|s| s.is_start()) {
            if !ACT_FOR_STARTS.contains(&s.kind.as_str()) {
                errs.push(format!(
                    "workflow {name:?}: act_for beside a {} start (act_for_trigger_not_allowed): only its schedule, loop and once firings act for the person — anyone who can fire a {} start could make their phone buzz at every firing, and drive an approved run with a payload of their own",
                    s.kind, s.kind
                ));
            }
        }
        for r in inbound_routes(doc) {
            errs.push(format!(
                "workflow {name:?}: act_for beside {} at step {:?} (act_for_trigger_not_allowed): a route on the webhook listener would hand a run acting for the person whatever its caller sends",
                r.what, r.step
            ));
        }
    }
    let mut wf = Workflow {
        act_for,
        state,
        name,
        priority,
        unload,
        durable,
        description: obj
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_string),
        armed,
        inputs_schema,
        concurrency,
        key,
        tool,
        limits,
        outputs_schema,
        steps,
        hash: String::new(),
        definition: doc.clone(),
        gate_channels: BTreeMap::new(),
        document: false,
        configured: false,
        declared: None,
    };
    validate_graph(&wf, &mut errs);
    check_step_paths(&wf, &mut errs);
    if !errs.is_empty() {
        return Err(errs);
    }
    wf.hash = crate::sha::sha256_hex(canonical(doc).as_bytes());
    Ok(wf)
}

/// A template path to a step the workflow does not have rendered nothing,
/// or failed the step reading it, only when that step ran: a misspelt id is
/// refused here, where it is a typo. A path may name any step at any depth —
/// a body reads its own steps as well as the run's — so it is checked
/// against all of them.
fn check_step_paths(wf: &Workflow, errs: &mut Vec<String>) {
    fn ids(steps: &BTreeMap<String, Step>, out: &mut BTreeSet<String>) {
        for (id, s) in steps {
            out.insert(id.clone());
            if let Some(b) = &s.body {
                ids(&b.steps, out);
            }
            for b in s.branches.values() {
                ids(&b.steps, out);
            }
        }
    }
    fn check(
        wf: &str,
        steps: &BTreeMap<String, Step>,
        known: &BTreeSet<String>,
        errs: &mut Vec<String>,
    ) {
        for (id, s) in steps {
            // A container's own fields only: its body's steps are checked
            // as themselves below, not a second time under its id.
            let mut own = s.spec.clone();
            own.remove("body");
            own.remove("branches");
            for r in super::template::referenced_steps(&Value::Object(own)) {
                if !known.contains(&r) {
                    let e = format!(
                        "workflow {wf:?} step {id:?}: a template names step {r:?}, which the workflow does not have"
                    );
                    if !errs.contains(&e) {
                        errs.push(e);
                    }
                }
            }
            if let Some(b) = &s.body {
                check(wf, &b.steps, known, errs);
            }
            for b in s.branches.values() {
                check(wf, &b.steps, known, errs);
            }
        }
    }
    let mut known = BTreeSet::new();
    ids(&wf.steps, &mut known);
    check(&wf.name, &wf.steps, &known, errs);
}

/// The webhook paths agentd serves for itself: a `wait {on: webhook}`
/// callback without a fixed path is armed at `/hooks/_cb/<token>`. A
/// configured route is matched before those callbacks, so one under this
/// prefix could answer a callback meant for a suspended run — the prefix is
/// refused in every workflow, wherever it comes from.
pub const RESERVED_HOOK_PREFIX: &str = "/hooks/_";

/// Refuse a webhook route under [`RESERVED_HOOK_PREFIX`].
fn check_hook_path(path: Option<&Value>, at: &str, errs: &mut Vec<String>) {
    if let Some(p) = path.and_then(Value::as_str)
        && p.starts_with(RESERVED_HOOK_PREFIX)
    {
        errs.push(format!(
            "{at} {p:?} is under {RESERVED_HOOK_PREFIX:?}, which agentd reserves for its own \
             routes (the `wait {{on: webhook}}` callbacks) — choose a path outside it"
        ));
    }
}

/// A step that opens an inbound HTTP route on the webhook listener.
#[derive(Debug, Clone, PartialEq)]
pub struct InboundRoute<'a> {
    /// The step's id, behind the ids of the steps whose bodies it sits in
    /// (`fan/each/w`) — how a refusal names it.
    pub step: String,
    /// What opens the route, in the words a refusal uses.
    pub what: &'static str,
    /// The `auth` the route is armed with, where the listener reads it: a
    /// start carries it at the top level, a wait under `webhook.auth`
    /// (`runtime::webhooks::webhook_wait`).
    pub auth: Option<&'a Value>,
    /// The route's own fields (`path`, `methods`), where the listener reads
    /// them: the start itself, or a wait's `webhook` block.
    pub route: Option<&'a Value>,
}

/// What a step of `kind` opens on the webhook listener, in the words a
/// refusal uses — `on` is a `wait`'s. The one judgement [`inbound_routes`]
/// walks a raw definition with, and the stream-taint check walks a parsed one
/// with (`config::taint`: what such a route hands a run came from outside).
pub fn route_opener(kind: &str, on: Option<&str>) -> Option<&'static str> {
    match (kind, on) {
        ("webhook", _) => Some("a `webhook` start"),
        ("wait", Some("webhook")) => Some("a `wait {on: webhook}`"),
        _ => None,
    }
}

/// Every step of a raw workflow definition that opens an inbound route on the
/// webhook listener: a `webhook` start serves its path to every request, and a
/// `wait {on: webhook}` serves its `webhook.path` (or one it mints) until the
/// first verified call. Bodies and branches are walked, because a wait inside a
/// `foreach` arms the same route as one at the top.
///
/// THE list. Every judgement of "does this workflow open a route" reads it —
/// the listener and auth checks at load, a served document's boundary (a
/// document opens one only under the `interface` grant), the instance child's
/// refusal (a child has no listener) and the run manifest's route listing; the
/// stream-taint check reads the same [`route_opener`] over a parsed
/// definition — so a new inbound shape is added once, and no check can see a
/// route another misses. An `a2a` start is not in
/// it: it answers on the A2A listener, whose callers and their roles are the
/// operator's (`a2a.principals`), where a webhook route brings its own path and
/// its own `auth`.
pub fn inbound_routes(def: &Value) -> Vec<InboundRoute<'_>> {
    fn walk<'a>(steps: &'a Value, prefix: &str, out: &mut Vec<InboundRoute<'a>>) {
        let Some(steps) = steps.as_object() else {
            return;
        };
        for (id, st) in steps {
            let step = format!("{prefix}{id}");
            let kind = st.get("kind").and_then(Value::as_str).unwrap_or("");
            if let Some(what) = route_opener(kind, st.get("on").and_then(Value::as_str)) {
                // A start is its own route; a wait carries its route under
                // `webhook`.
                let route = if kind == "webhook" {
                    Some(st)
                } else {
                    st.get("webhook")
                };
                out.push(InboundRoute {
                    step: step.clone(),
                    what,
                    auth: route.and_then(|r| r.get("auth")),
                    route,
                });
            }
            if let Some(body) = st.get("body").and_then(|b| b.get("steps")) {
                walk(body, &format!("{step}/"), out);
            }
            for (b, bv) in st
                .get("branches")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                if let Some(body) = bv.get("steps") {
                    walk(body, &format!("{step}/{b}/"), out);
                }
            }
        }
    }
    let mut out = Vec::new();
    if let Some(steps) = def.get("steps") {
        walk(steps, "", &mut out);
    }
    out
}

/// Parse one step. A decision guard on it comes back as a second step, the
/// `decide` step that asks it, for the caller to place beside it.
/// `entry_state` is what that guard decides about when the step has no
/// dependencies and the guard names no `state`.
fn parse_step(
    wf: &str,
    id: &str,
    sv: &Value,
    depth: usize,
    entry_state: &str,
    errs: &mut Vec<String>,
) -> Option<(Step, Option<Step>)> {
    let at = format!("workflow {wf:?} step {id:?}");
    if !valid_id(id) {
        errs.push(format!(
            "{at}: id must match [a-zA-Z_][a-zA-Z0-9_-]{{0,63}}"
        ));
    }
    let Some(o) = sv.as_object() else {
        errs.push(format!("{at}: must be an object"));
        return None;
    };
    let kind = match o.get("kind").and_then(Value::as_str) {
        Some(k) => k.to_string(),
        None => {
            errs.push(format!("{at}: `kind` is required"));
            return None;
        }
    };
    let Some(info) = kind_info(&kind) else {
        errs.push(format!(
            "{at}: unknown kind {kind:?} (run `agentd --workflow-schema` for the kind catalogue)"
        ));
        return None;
    };
    // Strict fields.
    let mut spec = Map::new();
    for (key, v) in o {
        // A field the KIND declares wins over the cross-cutting list, and the
        // order matters, because `output_schema` is both. The required check
        // below looks only in `spec`, so treating it as a common field would
        // make `extract` — which declares and requires it — impossible to
        // satisfy; and the presets that merely accept it (`think`, `classify`,
        // `judge`, `route`, `summarize`) read it from `spec` at dispatch, so
        // they would silently get no schema to shape the model's answer. The
        // cross-cutting reading, which validates a step's OUTPUT, takes its
        // copy from `o` directly, so both readings still see the field.
        if info.fields.contains(&key.as_str()) {
            spec.insert(key.clone(), v.clone());
        } else if COMMON_FIELDS.contains(&key.as_str()) {
            continue;
        } else {
            errs.push(format!(
                "{at}: unknown field {key:?} for kind {kind:?} (allowed: {})",
                info.fields.join(", ")
            ));
        }
    }
    for req in info.required {
        if !spec.contains_key(*req) {
            errs.push(format!("{at}: kind {kind:?} requires field {req:?}"));
        }
    }
    // A step naming a registry server (RFC 0055 §4.2) calls it by the name
    // every step naming it shares.
    if matches!(kind.as_str(), "mcp.tool" | "mcp.resource" | "wait")
        && let Err(e) = crate::config::settings::registries::rewrite_step(&kind, &mut spec)
    {
        errs.push(format!("{at}: {e}"));
    }
    if !info.implemented {
        errs.push(format!(
            "{at}: kind {kind:?} is not available in this build; implemented kinds: {}",
            implemented_kinds().join(", ")
        ));
    }
    // Nested bodies / branches: parsed into typed sub-DAGs and validated.
    let mut body: Option<Body> = None;
    let mut branches: BTreeMap<String, Body> = BTreeMap::new();
    if info.nested {
        if depth + 1 > MAX_NESTING {
            errs.push(format!("{at}: nesting exceeds {MAX_NESTING}"));
        }
        let inner_entry = if matches!(kind.as_str(), "foreach" | "batch") {
            BODY_ITEM
        } else {
            RUN_INPUTS
        };
        if matches!(kind.as_str(), "parallel" | "race") {
            match spec.get("branches").and_then(Value::as_object) {
                Some(bm) if !bm.is_empty() => {
                    for (bname, bv) in bm {
                        if !valid_id(bname) {
                            errs.push(format!("{at}: branch name {bname:?} must match [a-zA-Z_][a-zA-Z0-9_-]{{0,63}}"));
                        }
                        if let Some(b) = parse_body(
                            &format!("{wf}/{id}/{bname}"),
                            bv,
                            depth + 1,
                            inner_entry,
                            errs,
                        ) {
                            branches.insert(bname.clone(), b);
                        }
                    }
                }
                _ => errs.push(format!(
                    "{at}: branches must be a non-empty object of {{steps: {{…}}}} bodies"
                )),
            }
        } else {
            match spec.get("body") {
                Some(bv) => {
                    body = parse_body(&format!("{wf}/{id}"), bv, depth + 1, inner_entry, errs)
                }
                None => errs.push(format!("{at}: body is required")),
            }
        }
    }
    let depends_on: Vec<String> = match o.get("depends_on") {
        None => Vec::new(),
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        Some(_) => {
            errs.push(format!("{at}: depends_on must be a list of step ids"));
            Vec::new()
        }
    };
    if info.start && !depends_on.is_empty() {
        errs.push(format!("{at}: a start node cannot depend on other steps"));
    }
    // `when` is a CEL expression, or a decision (RFC 0046 §7) that becomes a
    // `decide` step of its own, which this step then depends on alone — its
    // own dependencies stay upstream, through the guard. Any other shape is
    // refused: an object here was once read as no guard at all, and the step
    // ran unguarded.
    let mut guard_step: Option<Step> = None;
    let when = match o.get("when") {
        None => None,
        Some(Value::String(w)) => {
            let expr = w.trim().trim_start_matches("CEL:").trim();
            if let Err(e) = crate::cel::compile_check(expr) {
                errs.push(format!("{at}: when: {e}"));
            }
            Some(w.clone())
        }
        // A start node is the trigger: nothing runs before it to ask.
        Some(Value::Object(_)) if info.start => {
            errs.push(format!(
                "{at}: a start node cannot carry a decision guard — it is the trigger; \
                 guard the step after it"
            ));
            None
        }
        Some(Value::Object(g)) => {
            guard_step = parse_guard(&at, id, g, &depends_on, entry_state, errs);
            None
        }
        Some(_) => {
            errs.push(format!(
                "{at}: when is a CEL expression, or a decision guard \
                 {{noul, state?, confidence?, model?}}"
            ));
            None
        }
    };
    // A subgraph's body step `s` is `<id>.s` in the run (an element's or a
    // branch's is `<id>[i].s` or `<id>{b}.s`), so a subgraph's body step named
    // `when` would share its run record with this step's guard.
    if guard_step.is_some()
        && kind == "subgraph"
        && body.as_ref().is_some_and(|b| b.steps.contains_key("when"))
    {
        errs.push(format!(
            "{at}: a body step named `when` would share the run record `{id}{GUARD_SUFFIX}` \
             with this step's decision guard — rename it"
        ));
    }
    let guard = guard_step.as_ref().map(|g| g.id.clone());
    let depends_on = match &guard {
        Some(g) => vec![g.clone()],
        None => depends_on,
    };
    let retry = o.get("retry").map(|r| Retry {
        max: r.get("max").and_then(Value::as_u64).unwrap_or(0).min(20) as u32,
        backoff_ms: match r.get("backoff") {
            None => 0,
            Some(b) => duration_ms(b).unwrap_or_else(|e| {
                errs.push(format!("{at}: retry.backoff: {e}"));
                0
            }),
        },
    });
    let timeout_ms = match o.get("timeout") {
        None => None,
        Some(t) => match duration_ms(t) {
            Ok(ms) => Some(ms),
            Err(e) => {
                errs.push(format!("{at}: timeout: {e}"));
                None
            }
        },
    };
    let on_error = match o.get("on_error") {
        None => OnError::Fail,
        Some(v) => OnError::parse(v).unwrap_or_else(|e| {
            errs.push(format!("{at}: {e}"));
            OnError::Fail
        }),
    };
    let on_replay = match o.get("on_replay").and_then(Value::as_str) {
        None | Some("retry") => OnReplay::Retry,
        Some("skip") => OnReplay::Skip,
        Some("fail") => OnReplay::Fail,
        Some(x) => {
            errs.push(format!("{at}: on_replay {x:?} must be retry|skip|fail"));
            OnReplay::Retry
        }
    };
    let output_schema = o.get("output_schema").cloned();
    if let Some(s) = &output_schema
        && let Err(e) = jsonschema::check_schema(s)
    {
        errs.push(format!("{at}: output_schema: {}", e.join("; ")));
    }
    // A step's `skills:` are references (RFC 0051 D2), each a non-empty
    // string; an entry of any other shape was dropped without a word. Which
    // skill a reference names is the catalogue's to say, at startup.
    if let Some(sk) = o.get("skills")
        && !sk.as_array().is_some_and(|a| {
            a.iter()
                .all(|r| r.as_str().is_some_and(|r| !r.trim().is_empty()))
        })
    {
        errs.push(format!(
            "{at}: skills is a list of skill references: <name>, <origin>/<name> or <origin>/<path>"
        ));
    }
    // `auth: {kind: company, company: <entry>, account?: <label>}` makes an
    // `http` step a call of a Company's API (RFC 0047 §5.5.8) in the User's
    // account the label names (§9, P5b): the credential, the hosts and the
    // `Idempotency-Key` are agentd's, so a step names none of its own.
    if kind == "http"
        && let Some(auth) = spec.get("auth")
    {
        let ok = auth.as_object().is_some_and(|o| {
            o.get("kind").and_then(Value::as_str) == Some("company")
                && o.get("company").is_some_and(Value::is_string)
                && o.get("account").is_none_or(Value::is_string)
                && o.keys()
                    .all(|k| k == "kind" || k == "company" || k == "account")
        });
        if !ok {
            errs.push(format!(
                "{at}: http auth takes {{kind: company, company: <entry>, account: <label>}}, account optional"
            ));
        }
        for field in ["sign", "allow_private", "idempotency", "body"] {
            if spec.get(field).is_some() {
                errs.push(format!(
                    "{at}: `{field}` does not apply to an http step that calls a Company's API (auth kind company): agentd sends its credential, its JSON body and its Idempotency-Key, to the company entry's hosts"
                ));
            }
        }
        if spec.get("headers").is_some() {
            errs.push(format!(
                "{at}: `headers` does not apply to an http step that calls a Company's API (auth kind company): the operation's description says what it takes"
            ));
        }
    }
    // `payment: {wallet, max, approve?}` lets a step pay for its call with
    // x402, within the spend policy (RFC 0049 D2, §7): an `http` step's
    // request, an `mcp.tool` step's call, an `a2a.send` or `a2a.delegate`
    // step's peer task — the kinds `config::settings::payments::PAYING_KINDS`
    // names, each listing it above. Literal: a template in it would let run
    // data raise what the step may spend. The wallet and the assets are the
    // policy's to name, at load.
    if let Some(p) = spec.get("payment") {
        let max_ok = |m: &Value| match m {
            Value::String(s) => !s.trim().is_empty(),
            Value::Array(a) => {
                !a.is_empty()
                    && a.iter()
                        .all(|x| x.as_str().is_some_and(|s| !s.trim().is_empty()))
            }
            _ => false,
        };
        // Under an allowance (RFC 0057 §5.1) the wallet and `max` may be
        // left to it.
        let ok = p.as_object().is_some_and(|o| {
            let allowance = o.get("allowance");
            allowance.is_none_or(|a| a.as_str().is_some_and(|a| !a.is_empty()))
                && match o.get("wallet") {
                    Some(w) => w.as_str().is_some_and(|w| !w.is_empty()),
                    None => allowance.is_some(),
                }
                && match o.get("max") {
                    Some(m) => max_ok(m),
                    None => allowance.is_some(),
                }
                && o.get("approve").is_none_or(Value::is_boolean)
                && o.keys()
                    .all(|k| matches!(k.as_str(), "wallet" | "max" | "approve" | "allowance"))
        });
        if !ok {
            errs.push(format!(
                "{at}: {kind} payment takes {{wallet: <name>, max: \"<amount> <asset>\" or a list of them, approve: true|false, allowance: <id>}} — wallet and max may be left out under an allowance"
            ));
        }
        if p.to_string().contains("{{") {
            errs.push(format!(
                "{at}: {kind} payment is literal — a template in it would let run data decide what the step may spend"
            ));
        }
        if kind == "http" && spec.get("auth").is_some() {
            errs.push(format!(
                "{at}: http payment does not apply to an http step that calls a Company's API (auth kind company)"
            ));
        }
        // A paying call is never made an MCP task (RFC 0049 §7.1): there is
        // no task to detach, and no task's question to put to anyone.
        for f in ["detach", "input"] {
            if kind == "mcp.tool" && spec.get(f).is_some() {
                errs.push(format!(
                    "{at}: mcp.tool payment does not go with `{f}` — a paying call is never made an MCP task"
                ));
            }
        }
    }
    // `idempotency` shapes. Validated per kind because the transports differ:
    // HTTP names WHERE the key travels (a header or a query parameter), the
    // others only ever override its VALUE. `true` means "the default derived
    // key", which for `mcp.tool` is already automatic.
    if let Some(idem) = spec.get("idempotency") {
        match kind.as_str() {
            "http" => {
                let ok = idem.as_object().is_some_and(|o| {
                    let hdr = o.get("header").map(|v| v.is_string());
                    let qry = o.get("query").map(|v| v.is_string());
                    let val = o.get("value").is_none_or(|v| v.is_string());
                    let known = o
                        .keys()
                        .all(|k| matches!(k.as_str(), "header" | "query" | "value"));
                    known && val && matches!((hdr, qry), (Some(true), None) | (None, Some(true)))
                });
                if !ok {
                    errs.push(format!(
                        "{at}: http idempotency takes {{header: NAME}} or {{query: NAME}} \
                         (exactly one), with an optional string value"
                    ));
                }
            }
            "mcp.tool" | "a2a.send" | "a2a.delegate" => {
                let ok = idem.is_boolean()
                    || idem.as_object().is_some_and(|o| {
                        o.keys().all(|k| k == "value")
                            && o.get("value").is_none_or(|v| v.is_string())
                    });
                if !ok {
                    errs.push(format!(
                        "{at}: idempotency takes true or {{value: \"…\"}} on this kind"
                    ));
                }
            }
            _ => {}
        }
    }
    // `breaker` — retry's cross-run sibling on the same remote-effect kinds.
    // Both fields are REQUIRED: a breaker with no threshold or no cooldown is
    // not a default anyone chose, it is a typo.
    if let Some(b) = spec.get("breaker") {
        if !matches!(
            kind.as_str(),
            "http" | "mcp.tool" | "a2a.send" | "a2a.delegate"
        ) {
            errs.push(format!(
                "{at}: breaker applies to remote-effect kinds (http, mcp.tool, a2a.send, a2a.delegate)"
            ));
        } else {
            let ok = b.as_object().is_some_and(|o| {
                o.keys()
                    .all(|k| matches!(k.as_str(), "failures" | "cooldown"))
                    && o.get("failures")
                        .and_then(Value::as_u64)
                        .is_some_and(|n| n >= 1)
                    && o.get("cooldown")
                        .and_then(Value::as_str)
                        .is_some_and(|d| crate::config::parse_duration(d).is_ok())
            });
            if !ok {
                errs.push(format!(
                    "{at}: breaker takes {{failures: N>=1, cooldown: \"60s\"}}"
                ));
            }
        }
    }
    // `rate` — outbound throttling on the same family: the step WAITS for a
    // token rather than failing, so a fan-out cannot overrun a quota. Same
    // spelling as every other rate in the config.
    if let Some(r) = spec.get("rate")
        && matches!(
            kind.as_str(),
            "http" | "mcp.tool" | "a2a.send" | "a2a.delegate"
        )
    {
        let ok = r
            .as_str()
            .is_some_and(|r| crate::supervisor::tree::parse_rate(r).is_ok());
        if !ok {
            errs.push(format!(
                "{at}: rate must be \"<burst>/<per>s\" (e.g. \"10/1s\")"
            ));
        }
    }
    // `confidence` and `on_unsure` (RFC 0046 §5.6) on the kinds that decide.
    if DECIDING_KINDS.contains(&kind.as_str()) {
        if let Some(c) = spec.get("confidence")
            && !c.as_f64().is_some_and(|c| (0.0..=1.0).contains(&c))
        {
            errs.push(format!("{at}: confidence is a number from 0 to 1"));
        }
        if let Some(u) = spec.get("on_unsure")
            && !matches!(u.as_str(), Some("escalate" | "fail" | "continue"))
        {
            errs.push(format!("{at}: on_unsure is escalate, fail or continue"));
        }
        if spec.get("on_unsure").is_some() && spec.get("confidence").is_none() {
            errs.push(format!(
                "{at}: on_unsure says what an answer under `confidence` does; set confidence"
            ));
        }
    }
    if kind == "judge"
        && let Some(l) = spec.get("levels")
        && !l
            .as_array()
            .is_some_and(|a| a.len() >= 2 && a.len() <= 32 && a.iter().all(Value::is_string))
    {
        errs.push(format!(
            "{at}: levels is a list of 2 to 32 level names, lowest first"
        ));
    }
    // Kind-specific sanity.
    match kind.as_str() {
        // `rate: "<burst>/<per>s"` — arrival throttling, the same spelling as
        // `a2a.principals[].quotas.rate`. Checked here so a typo surfaces with
        // the other definition errors, not as a startup refusal.
        "webhook" => {
            check_hook_path(spec.get("path"), &format!("{at}: path"), errs);
            if let Some(r) = spec.get("rate") {
                let ok = r.as_str().is_some_and(|r| {
                    r.split_once('/').is_some_and(|(b, p)| {
                        let per = p.trim();
                        let per = per
                            .strip_suffix('s')
                            .or_else(|| per.strip_suffix("sec"))
                            .unwrap_or(per);
                        b.trim().parse::<u32>().is_ok_and(|b| b > 0)
                            && per.trim().parse::<f64>().is_ok_and(|s| s > 0.0)
                    })
                });
                if !ok {
                    errs.push(format!(
                        "{at}: rate must be \"<burst>/<per>s\" (e.g. \"20/1s\")"
                    ));
                }
            }
            check_into(&spec, &at, errs);
            // `respond: sync` waits for a RUN's result, and `into` fires no
            // run. Refused rather than silently ignored: a caller expecting a
            // synchronous answer would otherwise get an append receipt and
            // never learn the difference.
            if spec.get("into").is_some()
                && spec.get("respond").and_then(Value::as_str) == Some("sync")
            {
                errs.push(format!(
                    "{at}: `respond: sync` cannot be combined with `into` — an appended \
                     event fires no run to wait for"
                ));
            }
        }
        // The A2A start takes the same `into:` binding as `webhook`.
        "a2a" => {
            check_into(&spec, &at, errs);
            check_a2a_match(&spec, &at, errs);
            // …and may not claim a name the built-in command surface owns —
            // the `_instance.` family and the reserved names included. A
            // declared command takes the inbox path, which does not run the
            // per-op authorization the built-ins carry — so a workflow
            // claiming `admin.drain` would shadow an operator's control with a
            // run that anyone its `roles:` admits could trigger. Refused here,
            // at load AND at `workflow.create`, because both reach this
            // validation.
            if let Some(cmd) = spec.get("command").and_then(Value::as_str) {
                use crate::runtime::surface::is_builtin_op;
                if is_builtin_op(cmd) {
                    errs.push(format!(
                        "{at}: command {cmd:?} is a built-in operation and cannot be \
                         declared by a workflow — pick a name of your own"
                    ));
                }
            }
        }
        // The typed A2A form: `command` carries the op, `args` its payload.
        "a2a.delegate" => {
            if spec.get("objective").is_none() && spec.get("command").is_none() {
                errs.push(format!(
                    "{at}: needs `objective` (prose) or `command` (typed)"
                ));
            }
            if spec.get("args").is_some() && spec.get("command").is_none() {
                errs.push(format!("{at}: `args` needs `command`"));
            }
            // An operator method answers at once; there is no task to
            // delegate and follow.
            if let Some(cmd) = spec.get("command").and_then(Value::as_str)
                && crate::runtime::surface::is_operator_op(cmd)
            {
                errs.push(format!(
                    "{at}: {cmd:?} is an operator method, which answers at once — call it with a2a.send"
                ));
            }
            // Whom a peer's `AUTH_REQUIRED` is shown to when the run has no
            // task of its own: one principal, who owns the task it is shown
            // on — never a pattern nobody owns.
            if let Some(to) = spec.get("auth_to")
                && !to
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty() && !s.contains('*'))
            {
                errs.push(format!(
                    "{at}: `auth_to` names one principal id (no glob): the person shown the peer's sign-in request"
                ));
            }
            if let Some(t) = spec.get("auth_timeout")
                && duration_ms_opt(t).is_none_or(|ms| ms == 0 || ms > 24 * 60 * 60 * 1000)
            {
                errs.push(format!(
                    "{at}: `auth_timeout` is a duration between 1ms and 24h: how long the step waits for a sign-in the peer asks for"
                ));
            }
        }
        "a2a.send" => {
            if spec.get("args").is_some() && spec.get("command").is_none() {
                errs.push(format!("{at}: `args` needs `command`"));
            }
            // An answer to a peer's input request (RFC 0059 §3.2): the
            // task it continues and the data, with the request's id. It is
            // a message of its own, never a command.
            if let Some(reply) = spec.get("reply") {
                if spec.contains_key("command") {
                    errs.push(format!(
                        "{at}: `reply` answers a peer's input request and `command` starts work: a send is one or the other"
                    ));
                }
                match reply {
                    Value::Object(r) => {
                        for need in ["task", "data"] {
                            if !r.contains_key(need) {
                                errs.push(format!(
                                    "{at}: `reply` needs `{need}`: reply: {{task, id, data}}, from the peer's input_request"
                                ));
                            }
                        }
                        if let Some(k) = r
                            .keys()
                            .find(|k| !["task", "id", "data", "context"].contains(&k.as_str()))
                        {
                            errs.push(format!(
                                "{at}: `reply` takes task, id, data and context, not `{k}`"
                            ));
                        }
                    }
                    // A whole `${…}` expression may render to the mapping.
                    Value::String(s) if s.contains("${") || s.contains("{{") => {}
                    _ => errs.push(format!(
                        "{at}: `reply` is a mapping {{task, id, data}}: the peer's input_request and the answer"
                    )),
                }
            }
            // An operator op is a method call, not a message: it carries its
            // `args` and nothing a message would.
            if let Some(cmd) = spec.get("command").and_then(Value::as_str)
                && crate::runtime::surface::is_operator_op(cmd)
            {
                for field in OPERATOR_SEND_REFUSES {
                    if spec.contains_key(*field) {
                        errs.push(format!(
                            "{at}: {cmd:?} is an operator method, called with `args` alone — \
                             `{field}` belongs to a message"
                        ));
                    }
                }
            }
        }
        // WHO a message wait listens to. A conversation id is the sender's to
        // choose, so the conversation alone would let anyone who names it
        // answer the wait; `from` says whose answer it is, in the addressee
        // syntax a `human` gate uses. `a2a.wait` must say (the table requires
        // it): the reply it waits for is a peer's, and no default names a
        // peer. A malformed one is a load error, not a wait that hears no one.
        "a2a.wait" | "wait" => {
            // What a wait listens on decides what it opens and what it reads:
            // a route on the webhook listener, a stream, another run's
            // result. Every load-time judgement of those — the route list
            // ([`inbound_routes`]) and its grants, the stream-taint check —
            // reads the definition as written, so an `on` rendered at
            // dispatch would open or read what none of them saw.
            if kind == "wait"
                && let Some(on) = spec.get("on").and_then(Value::as_str)
                && on.contains("{{")
            {
                errs.push(format!(
                    "{at}: `on` is fixed by the definition — it decides what the wait opens \
                     or reads, which is checked at load — so it cannot be templated"
                ));
            } else if kind == "wait"
                && let Some(on) = spec.get("on").and_then(Value::as_str)
            {
                if !WAIT_ON.contains(&on) {
                    errs.push(format!(
                        "{at}: wait.on {on:?} is none of {}",
                        WAIT_ON.join(", ")
                    ));
                }
                // An MCP task the run detached (RFC 0054), named by the
                // handle its detaching step output.
                match (on == "mcp_task", spec.get("task")) {
                    (true, None) => errs.push(format!(
                        "{at}: `wait {{on: mcp_task}}` needs `task`: the handle a detaching step outputs (steps.<id>.output.task.id)"
                    )),
                    (true, Some(t)) if !t.is_string() => errs.push(format!(
                        "{at}: task is the handle a detaching step outputs, a string"
                    )),
                    (false, Some(_)) => {
                        errs.push(format!("{at}: `task` belongs to `wait {{on: mcp_task}}`"))
                    }
                    _ => {}
                }
            }
            // A wait that subscribes (RFC 0045 §5.15): the server and the
            // event type are the definition's, since they decide which
            // operator grant the subscription is made under — only the
            // arguments render at dispatch — and the grant names the stream.
            if kind == "wait"
                && let Some(sub) = spec.get("subscribe")
            {
                if spec.get("on").and_then(Value::as_str) != Some("event") {
                    errs.push(format!("{at}: `subscribe` belongs to `wait {{on: event}}`"));
                }
                if spec.get("stream").is_some() || spec.get("subject").is_some() {
                    errs.push(format!(
                        "{at}: a wait that subscribes reads the stream its grant names — drop `stream` and `subject`"
                    ));
                }
                for field in ["server", "event"] {
                    match sub.get(field).and_then(Value::as_str) {
                        Some(v) if v.contains("{{") => errs.push(format!(
                            "{at}: subscribe.{field} is fixed by the definition — it decides the operator grant, checked at load — so it cannot be templated"
                        )),
                        Some(v) if !v.trim().is_empty() => {}
                        _ => errs.push(format!("{at}: subscribe.{field} is required")),
                    }
                }
                if sub.get("arguments").is_some_and(|a| !a.is_object()) {
                    errs.push(format!("{at}: subscribe.arguments must be an object"));
                }
            }
            if spec.get("on").and_then(Value::as_str) == Some("webhook") {
                check_hook_path(
                    spec.get("webhook").and_then(|w| w.get("path")),
                    &format!("{at}: webhook.path"),
                    errs,
                );
            }
            if let Some(v) = spec.get("from") {
                if kind == "wait" && spec.get("on").and_then(Value::as_str) != Some("message") {
                    errs.push(format!("{at}: `from` belongs to `wait {{on: message}}`"));
                }
                if let Err(e) = crate::a2a::principals::Addressee::parse(v) {
                    errs.push(format!("{at}: {kind}.from: {e}"));
                }
            }
        }
        // A subagent step needs exactly one definition — freeform prose or a
        // declared template, never both, never neither. Both would leave the
        // child's grant ambiguous; neither leaves nothing to run.
        "subagent" => {
            match (spec.get("instruction").is_some(), spec.get("template").is_some()) {
                (false, false) => errs.push(format!(
                    "{at}: needs `instruction` (freeform) or `template` (a subagents.templates entry)"
                )),
                (true, true) => errs.push(format!(
                    "{at}: `instruction` and `template` are mutually exclusive"
                )),
                _ => {}
            }
            if spec.get("params").is_some() && spec.get("template").is_none() {
                errs.push(format!("{at}: `params` needs `template`"));
            }
            for k in ["tools", "servers"] {
                if spec.get(k).is_some() && spec.get("template").is_some() {
                    errs.push(format!(
                        "{at}: `{k}` may not be combined with `template` — the template defines the grant"
                    ));
                }
            }
        }
        // `emit` publishes to a stream when `stream:` is present. The two
        // addressing fields travel together or not at all: a stream without a
        // subject has nowhere to land, and a subject without a stream names a
        // destination that does not exist.
        "emit" => {
            if spec.get("stream").is_some() != spec.get("subject").is_some() {
                errs.push(format!(
                    "{at}: a stream emit needs both `stream` and `subject`"
                ));
            }
            // `forward: {webhook: URL}` pushes the appended event outward. It
            // is a notification ON an append, so it only means anything on a
            // stream emit — silently ignoring it on a `note`/`metric` emit
            // would leave an operator believing something was being delivered.
            if let Some(f) = spec.get("forward") {
                if spec.get("stream").is_none() {
                    errs.push(format!(
                        "{at}: `forward` needs `stream` — it pushes the appended event, and a \
                         non-stream emit appends nothing"
                    ));
                }
                // Exactly one destination. Both at once is not a richer
                // fan-out, it is two half-configured ones — and silently
                // picking the first would make the other look delivered.
                let has_webhook = f.get("webhook").is_some();
                let has_peer = f.get("peer").is_some();
                let ok = f.as_object().is_some_and(|o| {
                    o.keys()
                        .all(|k| k == "webhook" || k == "peer" || k == "allow_private")
                        && has_webhook != has_peer
                        && o.get("webhook").is_none_or(|u| {
                            u.as_str().is_some_and(|u| {
                                u.starts_with("http://") || u.starts_with("https://")
                            })
                        })
                        && o.get("peer")
                            .is_none_or(|p| p.as_str().is_some_and(|p| !p.is_empty()))
                        && o.get("allow_private").is_none_or(Value::is_boolean)
                });
                if !ok {
                    errs.push(format!(
                        "{at}: forward takes {{webhook: <http(s) URL>, allow_private?: bool}} \
                         or {{peer: <a2a.peers name>}} — one destination, not both"
                    ));
                }
            }
        }
        // `stream` consumer: `from` picks the initial offset once, at arm.
        "stream" => {
            if let Some(f) = spec.get("from")
                && !matches!(f.as_str(), Some("new") | Some("earliest"))
            {
                errs.push(format!("{at}: from must be \"new\" or \"earliest\""));
            }
            // `batch: {size: N, window: <dur>}` — one run per BATCH of events
            // instead of one per event. `size` is capped for the same reason
            // `subscribe`'s window is: the partial batch rides the durable
            // start-state, so an unbounded one converts a fast stream into
            // disk pressure. `window` bounds the latency of a batch that never
            // fills — without it a quiet stream holds events indefinitely.
            if let Some(b) = spec.get("batch") {
                let ok = b.as_object().is_some_and(|o| {
                    o.keys().all(|k| k == "size" || k == "window")
                        && o.get("size")
                            .and_then(Value::as_u64)
                            .is_some_and(|n| (2..=1000).contains(&n))
                        && o.get("window").is_none_or(|w| {
                            w.as_str()
                                .is_some_and(|d| crate::config::parse_duration(d).is_ok())
                        })
                });
                if !ok {
                    errs.push(format!(
                        "{at}: batch takes {{size: 2..=1000, window?: <duration>}}"
                    ));
                }
            }
            if spec.get("batch").is_some() && spec.get("rate").is_some() {
                errs.push(format!(
                    "{at}: `batch` and `rate` both pace consumption and compose confusingly — \
                     `rate` paces one run per event, `batch` makes one run per group; pick one"
                ));
            }
        }
        // `correlate` joins events that share a correlation value. Every knob
        // here is refused rather than defaulted when it is nonsense, because a
        // join that silently never fires is the hardest kind of workflow bug to
        // see: nothing errors, a run simply never happens.
        "correlate" => {
            match spec.get("on").and_then(Value::as_array) {
                Some(subjects) if subjects.len() >= 2 => {
                    if !subjects.iter().all(|v| v.is_string()) {
                        errs.push(format!("{at}: `on` must be a list of subject patterns"));
                    }
                }
                Some(_) => errs.push(format!(
                    "{at}: `on` needs at least two subjects — joining one subject with \
                     itself is a `stream` start"
                )),
                None => errs.push(format!("{at}: `on` must be a list of subject patterns")),
            }
            // Spelled `on_incomplete`, not the RFC's original `on_timeout`:
            // that field already means "jump to THIS step" everywhere else and
            // is validated as a step id, so reusing it here would make one
            // field name mean two different things depending on the node kind.
            if let Some(t) = spec.get("on_incomplete").and_then(Value::as_str)
                && !matches!(t, "fire_partial" | "discard")
            {
                errs.push(format!(
                    "{at}: on_incomplete must be \"fire_partial\" or \"discard\""
                ));
            }
            // A window is mandatory: without one, a half-collected join is kept
            // for ever, and `pending` is durable state. There is no sensible
            // default, because the right window is a property of the domain.
            match spec.get("window") {
                Some(w) => {
                    if w.as_str()
                        .is_none_or(|d| crate::config::parse_duration(d).is_err())
                    {
                        errs.push(format!(
                            "{at}: window must be a duration (e.g. \"24h\") — it bounds how long \
                             a half-collected join is kept"
                        ));
                    }
                }
                None => errs.push(format!(
                    "{at}: `window` is required — it bounds how long a half-collected join is \
                     kept in durable state"
                )),
            }
            if let Some(n) = spec.get("max_pending")
                && n.as_u64().is_none_or(|n| !(1..=100_000).contains(&n))
            {
                errs.push(format!("{at}: max_pending takes 1..=100000"));
            }
        }
        // A schedule is refused here when it could never fire, because the
        // runtime drops what it cannot read: `every`/`at` that are not
        // durations, a `cron` that does not parse or that this build cannot
        // read, or no clock at all, would validate and then arm nothing — a
        // run that simply never happens. `at` is a delay, so the wall-clock
        // `"02:00Z"` a reader might write is one of these. `every` is read
        // before the other two and keeps the schedule for ever, so beside
        // either it leaves that one accepted and ignored; `at` beside `cron`
        // is meant — it is the first occurrence, then `cron` takes over.
        "schedule" => {
            let clocks: Vec<&str> = ["cron", "every", "at"]
                .into_iter()
                .filter(|f| spec.contains_key(*f))
                .collect();
            if clocks.is_empty() {
                errs.push(format!(
                    "{at}: a schedule needs `cron`, `every` or `at` — without one it never fires"
                ));
            } else if clocks.len() > 1 && clocks.contains(&"every") {
                errs.push(format!(
                    "{at}: `every` takes no {} beside it — `every` is the whole schedule, \
                     so the other would never be read",
                    clocks.join(" and ")
                ));
            }
            for (field, shape) in [
                ("every", "a duration (e.g. \"1h\")"),
                (
                    "at",
                    "a duration (e.g. \"2h\") — a one-shot delay, not a wall-clock time",
                ),
            ] {
                if spec.get(field).is_some_and(|v| {
                    v.as_str()
                        .is_none_or(|d| crate::config::parse_duration(d).is_err())
                }) {
                    errs.push(format!("{at}: {field} must be {shape}"));
                }
            }
            if let Some(c) = spec.get("cron") {
                #[cfg(feature = "cron")]
                if let Err(e) = c
                    .as_str()
                    .ok_or_else(|| "must be a string".to_string())
                    .and_then(crate::triggers::timer::CronExpr::parse)
                {
                    errs.push(format!("{at}: cron: {e}"));
                }
                #[cfg(not(feature = "cron"))]
                {
                    let _ = c;
                    errs.push(format!(
                        "{at}: cron schedules require the 'cron' build feature"
                    ));
                }
            }
        }
        // `window: {samples: N}` — deliver the last N read values as an array
        // (the trend, not just the latest reading — the hardware-stream shape).
        // N is capped because the ring rides the durable start-state: every
        // sample is checkpointed, so an unbounded window would convert a fast
        // sensor into disk pressure. Past 256, aggregate at the source.
        "subscribe" => {
            if let Some(w) = spec.get("window") {
                let ok = w.as_object().is_some_and(|o| {
                    o.keys().all(|k| k == "samples")
                        && o.get("samples")
                            .and_then(Value::as_u64)
                            .is_some_and(|n| (1..=256).contains(&n))
                });
                if !ok {
                    errs.push(format!("{at}: window takes {{samples: 1..=256}}"));
                }
            }
        }
        // A `switch` routes to ONE step id per case, as a string. A list reads
        // naturally — `cases: {select: [prepare]}` — and is exactly wrong: the
        // executor asks for a string, gets an array, finds no target, falls to
        // `default`, finds an array there too, and fails the run at the moment
        // the branch is taken. That is a silent trap for whoever writes the
        // config and a confusing one for whoever debugs it, so it is refused
        // here, where the message can say what to write instead.
        // An `event` start fires on what the runtime raises, by exact name;
        // any other name would load and never fire.
        "event" => {
            if let Some(on) = spec.get("on").and_then(Value::as_str)
                && !START_EVENTS.contains(&on)
            {
                errs.push(format!(
                    "{at}: on {on:?} is no event the runtime raises (one of: {})",
                    START_EVENTS.join(", ")
                ));
            }
        }
        "switch" => {
            if let Some(cases) = spec.get("cases").and_then(Value::as_object) {
                for (case, target) in cases {
                    if !target.is_string() {
                        errs.push(format!(
                            "{at}: switch case {case:?} must name ONE step as a string \
                             (got {}); write `{case}: some_step`, not a list",
                            json_kind(target)
                        ));
                    }
                }
            }
            if let Some(m) = spec.get("on_no_match")
                && !matches!(m.as_str(), Some("skip") | Some("fail"))
            {
                errs.push(format!("{at}: on_no_match must be \"skip\" or \"fail\""));
            }
            if let Some(d) = spec.get("default")
                && !d.is_string()
            {
                errs.push(format!(
                    "{at}: switch default must name ONE step as a string (got {}); \
                     write `default: some_step`, not a list",
                    json_kind(d)
                ));
            }
        }
        // `collect.mode` and `assign.mode` reach `write_var`, which falls through
        // to overwrite on anything it does not recognise — so `mode: appned`
        // silently overwrote instead of appending. The set is closed; check it
        // where the typo is still a config error.
        "foreach" | "batch" | "iterate" | "parallel" | "race" | "subgraph"
            if spec.contains_key("collect") =>
        {
            if let Some(m) = spec
                .get("collect")
                .and_then(|c| c.get("mode"))
                .and_then(Value::as_str)
                && !matches!(m, "overwrite" | "append" | "merge" | "union")
            {
                errs.push(format!(
                    "{at}: collect.mode {m:?} must be overwrite|append|merge|union"
                ));
            }
        }
        // `human.to` names WHO must answer, and is enforced when the reply
        // lands. `reply_uri` is still refused: routing a reply to a URI is a
        // different thing entirely and nothing implements it, and a field that
        // silently does nothing is worse than one that does not exist.
        "human" => {
            if spec.contains_key("reply_uri") {
                errs.push(format!(
                    "{at}: human.reply_uri is not implemented — a gate is answered over A2A; \
                     use `to` to name who must answer (see docs/node-registry.md)"
                ));
            }
            // A malformed addressee is a load error rather than a gate that
            // looks routed and is not.
            // One that names someone who could never see the gate's task is
            // refused here too — at load AND at `workflow.create`/`update`,
            // which both reach this validation. A templated `to` is only known
            // when the step runs, and `ask_human` holds it to the same rule.
            // An instruction document's `<name>` arrives here already
            // addressed — to the human's principal, or to `operator` — by
            // `config::humans`; its channel never enters the definition.
            if let Some(v) = spec.get("to") {
                match crate::a2a::principals::Addressee::parse(v) {
                    Err(e) => errs.push(format!("{at}: human.to: {e}")),
                    // Every form `render` rewrites — a `CEL:` string, or a
                    // placeholder anywhere in the object form — not only a
                    // templated string: `{role: operator, id: "{{ inputs.who }}"}`
                    // may well render to an operator.
                    Ok(_) if crate::engine::template::is_templated(v) => {}
                    Ok(a) => {
                        if let Err(e) = a.check_gate() {
                            errs.push(format!("{at}: human.to: {e}"));
                        }
                    }
                }
            }
            // The question as an A2UI form (RFC 0059 §5.2): checked here
            // when nothing in it waits for the run's values.
            if let Some(ui) = spec.get("ui") {
                if !ui.is_object() {
                    errs.push(format!(
                        "{at}: human.ui is {{surface, components, data?, catalog?, send_data_model?}}"
                    ));
                } else {
                    check_static_ui(ui, &at, "human.ui", errs);
                }
            }
        }
        "ui" => {
            if let Some(a) = spec.get("await")
                && a.as_str() != Some("action")
            {
                errs.push(format!(
                    "{at}: ui.await is \"action\" (wait for an action on the surface), or absent"
                ));
            }
            if let Some(v) = spec.get("to") {
                match crate::a2a::principals::Addressee::parse(v) {
                    Err(e) => errs.push(format!("{at}: ui.to: {e}")),
                    Ok(_) if crate::engine::template::is_templated(v) => {}
                    Ok(a) => {
                        if let Err(e) = a.check_gate() {
                            errs.push(format!("{at}: ui.to: {e}"));
                        }
                    }
                }
            }
            check_static_ui(&Value::Object(spec.clone()), &at, "ui", errs);
        }
        "ui.state" => match (spec.get("set"), spec.get("patch")) {
            (Some(_), None) => {}
            (None, Some(p)) => {
                // A patch the run's values write is checked as it applies.
                if !crate::engine::template::is_templated(p)
                    && let Err(e) = crate::jsonpatch::check(p)
                {
                    errs.push(format!("{at}: ui.state.patch: {e}"));
                }
            }
            _ => errs.push(format!(
                "{at}: ui.state takes exactly one of `set` (the whole state) and `patch` (an RFC 6902 patch)"
            )),
        },
        "mcp.tool" | "tool" => check_task_fields(&spec, o, &at, errs),
        "finish" => {
            if let Some(st) = spec.get("status").and_then(Value::as_str)
                && !matches!(st, "completed" | "failed" | "refused" | "cancelled")
            {
                errs.push(format!(
                    "{at}: finish.status must be completed|failed|refused|cancelled"
                ));
            }
        }
        "sleep" => {
            if let Some(d) = spec.get("duration")
                && let Err(e) = duration_ms(d)
            {
                errs.push(format!("{at}: sleep.duration: {e}"));
            }
        }
        "assert" => {
            if let Some(c) = spec.get("condition").and_then(Value::as_str)
                && let Err(e) =
                    crate::cel::compile_check(c.trim().trim_start_matches("CEL:").trim())
            {
                errs.push(format!("{at}: assert.condition: {e}"));
            }
        }
        "decide" => {
            if let Some(q) = spec.get("questions")
                && let Err(e) = crate::wire::decision::Decision::parse_questions(q)
            {
                errs.push(format!("{at}: {e}"));
            }
        }
        "think" | "agent" => {
            if let Some(e) = spec.get("effort")
                && !e
                    .as_str()
                    .is_some_and(|e| crate::wire::intel::Effort::parse(e).is_some())
            {
                errs.push(format!("{at}: effort is low, medium or high"));
            }
            if let Some(s) = spec.get("output_schema")
                && let Err(e) = jsonschema::check_schema(s)
            {
                errs.push(format!("{at}: output_schema: {}", e.join("; ")));
            }
        }
        "validate" => {
            if let Some(s) = spec.get("schema")
                && let Err(e) = jsonschema::check_schema(s)
            {
                errs.push(format!("{at}: schema: {}", e.join("; ")));
            }
        }
        "assign" | "transform" => {
            if let Some(m) = spec.get("mode").and_then(Value::as_str)
                && !matches!(m, "overwrite" | "append" | "merge" | "union")
            {
                errs.push(format!("{at}: mode must be overwrite|append|merge|union"));
            }
        }
        _ => {}
    }
    // Any `CEL:` valued field compiles.
    for (key, v) in &spec {
        if let Some(s) = v.as_str()
            && let Some(expr) = s.trim().strip_prefix("CEL:")
            && let Err(e) = crate::cel::compile_check(expr.trim())
        {
            errs.push(format!("{at}: {key}: {e}"));
        }
    }
    let step = Step {
        id: id.to_string(),
        kind,
        depends_on,
        when,
        guard,
        guarding: None,
        retry,
        timeout_ms,
        on_error,
        idempotent: o
            .get("idempotent")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        on_replay,
        output_schema,
        cache: o.get("cache").cloned(),
        budget: o.get("budget").and_then(Value::as_u64),
        skills: o
            .get("skills")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default(),
        description: o
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_string),
        spec,
        body,
        branches,
    };
    Some((step, guard_step))
}

/// A decision guard, `when: {noul, state?, confidence?, model?}` (RFC 0046
/// §7), as the `decide` step that asks it: `<id>.when`, with the guarded
/// step's dependencies, its state (by default the dependencies' outputs by
/// step id, or `entry_state` when there are none) and one question,
/// [`GUARD_QUESTION`]. Its model goes through the deciding kinds' checks
/// like any `decide` step's, since that is what it is.
fn parse_guard(
    at: &str,
    id: &str,
    g: &Map<String, Value>,
    depends_on: &[String],
    entry_state: &str,
    errs: &mut Vec<String>,
) -> Option<Step> {
    let before = errs.len();
    for k in g.keys() {
        if !matches!(k.as_str(), "noul" | "state" | "confidence" | "model") {
            errs.push(format!(
                "{at}: when: unknown field {k:?} (a decision guard takes noul, state, \
                 confidence, model)"
            ));
        }
    }
    let statement = g
        .get("noul")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    if statement.is_none() {
        errs.push(format!(
            "{at}: when.noul: the statement the step runs on when it holds (a non-empty string)"
        ));
    }
    if let Some(c) = g.get("confidence")
        && !c.as_f64().is_some_and(|c| (0.0..=1.0).contains(&c))
    {
        errs.push(format!("{at}: when.confidence is a number from 0 to 1"));
    }
    if let Some(m) = g.get("model")
        && !m.as_str().is_some_and(|m| !m.trim().is_empty())
    {
        errs.push(format!("{at}: when.model names a declared model"));
    }
    if let Some(expr) = g
        .get("state")
        .and_then(Value::as_str)
        .and_then(|s| s.trim().strip_prefix("CEL:"))
        && let Err(e) = crate::cel::compile_check(expr.trim())
    {
        errs.push(format!("{at}: when.state: {e}"));
    }
    if errs.len() > before {
        return None;
    }
    // A pruned dependency (an uneven join) has no output; the guard still
    // decides on what the live ones produced.
    let state = g.get("state").cloned().unwrap_or_else(|| {
        if depends_on.is_empty() {
            Value::String(entry_state.to_string())
        } else {
            Value::Object(
                depends_on
                    .iter()
                    .map(|d| {
                        (
                            d.clone(),
                            Value::String(format!("{{{{ steps.{d}.output | null }}}}")),
                        )
                    })
                    .collect(),
            )
        }
    });
    let mut spec = Map::new();
    spec.insert("state".into(), state);
    spec.insert(
        "questions".into(),
        json!({ GUARD_QUESTION: { "noul": statement } }),
    );
    for k in ["confidence", "model"] {
        if let Some(v) = g.get(k) {
            spec.insert(k.into(), v.clone());
        }
    }
    Some(Step {
        id: format!("{id}{GUARD_SUFFIX}"),
        kind: "decide".into(),
        depends_on: depends_on.to_vec(),
        when: None,
        guard: None,
        guarding: Some(id.to_string()),
        retry: None,
        timeout_ms: None,
        on_error: OnError::Fail,
        idempotent: false,
        on_replay: OnReplay::default(),
        output_schema: None,
        cache: None,
        budget: None,
        skills: Vec::new(),
        description: Some(format!("the decision guard of {id:?}")),
        spec,
        body: None,
        branches: BTreeMap::new(),
    })
}

/// Parse + validate a nested body `{steps: {…}}`. `entry_state` is what a
/// decision guard on a step with no dependencies decides about.
fn parse_body(
    at: &str,
    bv: &Value,
    depth: usize,
    entry_state: &str,
    errs: &mut Vec<String>,
) -> Option<Body> {
    let Some(bs) = bv.get("steps").and_then(Value::as_object) else {
        errs.push(format!("{at}: body must be {{steps: {{…}}}}"));
        return None;
    };
    if bs.is_empty() {
        errs.push(format!("{at}: body has no steps"));
        return None;
    }
    let mut steps = BTreeMap::new();
    for (bid, sv) in bs {
        if let Some((step, guard)) = parse_step(at, bid, sv, depth, entry_state, errs) {
            if step.is_start() {
                errs.push(format!(
                    "{at} step {bid:?}: a start node cannot be inside a body"
                ));
            }
            if step.kind == "finish" {
                errs.push(format!("{at} step {bid:?}: `finish` cannot be inside a body (a body's sinks are its result)"));
            }
            if let Some(g) = guard {
                steps.insert(g.id.clone(), g);
            }
            steps.insert(bid.clone(), step);
        }
    }
    let body = Body { steps };
    for s in body.steps.values() {
        for d in &s.depends_on {
            if !body.steps.contains_key(d) {
                errs.push(format!(
                    "{at} step {:?}: depends_on names {d:?}, which is not a sibling in the body",
                    s.id
                ));
            }
        }
        if let OnError::Goto(t) = &s.on_error
            && !body.steps.contains_key(t)
        {
            errs.push(format!(
                "{at} step {:?}: on_error goto {t:?} is not a sibling in the body",
                s.id
            ));
        }
    }
    if body.topo_order().len() != body.steps.len() {
        errs.push(format!("{at}: cycle inside the body"));
    }
    Some(body)
}

/// Graph-level validation of declared state: a check that needs the whole DAG,
/// because it is about steps that can run *concurrently*.
///
/// Two steps that can run in the same wave, both writing one var with modes
/// that disagree, is a silent last-write-wins race: which value survives
/// depends on completion order, which is not a thing the author controls.
///
/// `append`/`merge` are reducers — several writers combining is the point.
/// `overwrite` is not: two overwriters, or an overwriter racing a reducer, is
/// the shape with no defensible answer, so it is refused where it is still a
/// config error rather than an intermittent wrong number.
fn validate_declared_state(wf: &Workflow, errs: &mut Vec<String>) {
    for s in wf.steps.values() {
        if !matches!(s.kind.as_str(), "assign" | "transform") {
            continue;
        }
        let key = s
            .spec
            .get("writes")
            .and_then(Value::as_str)
            .unwrap_or(s.id.as_str());
        let Some(decl) = wf.state.get(key) else {
            continue;
        };
        // A declared reducer is the policy for that key; a step that writes it
        // with a different mode is contradicting the declaration, which is the
        // kind of disagreement that should not survive to runtime.
        if let Some(want) = &decl.reducer {
            let mode = s
                .spec
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("overwrite");
            if mode != want {
                errs.push(format!(
                    "workflow {:?} step {:?}: writes {key:?} with mode {mode:?}, but state \
                     declares reducer {want:?}",
                    wf.name, s.id
                ));
            }
        }
    }
}

fn validate_concurrent_writes(wf: &Workflow, errs: &mut Vec<String>) {
    use std::collections::BTreeMap;
    let mut writers: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    for s in wf.steps.values() {
        if !matches!(s.kind.as_str(), "assign" | "transform") {
            continue;
        }
        let key = s
            .spec
            .get("writes")
            .and_then(Value::as_str)
            .unwrap_or(s.id.as_str());
        let mode = s
            .spec
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("overwrite");
        writers.entry(key).or_default().push((s.id.as_str(), mode));
    }
    for (key, ws) in writers {
        if ws.len() < 2 {
            continue;
        }
        // Ordered pairs cannot race; only steps with no path between them can.
        for (i, (a, ma)) in ws.iter().enumerate() {
            for (b, mb) in ws.iter().skip(i + 1) {
                if reachable(wf, a, b) || reachable(wf, b, a) {
                    continue;
                }
                // Nor can two arms of the same switch: exactly one is taken, so
                // they are mutually EXCLUSIVE rather than concurrent. Ordering
                // is expressed by the routing edge here, not by `depends_on`,
                // which is why the reachability walk above cannot see it.
                if exclusive_by_switch(wf, a, b) {
                    continue;
                }
                // A declared reducer settles it: the workflow has stated how
                // writes to this key combine, which is exactly the policy the
                // heuristic below is guessing at.
                if wf
                    .state
                    .get(key)
                    .and_then(|d| d.reducer.as_deref())
                    .is_some()
                {
                    continue;
                }
                // append/merge/union are reducers — several writers combining
                // is the point. Only an overwriter has no defensible answer.
                if *ma == "overwrite" || *mb == "overwrite" {
                    errs.push(format!(
                        "workflow {:?}: steps {a:?} and {b:?} can run concurrently and both \
                         write {key:?} (modes {ma}/{mb}) — the surviving value would depend on \
                         completion order; order them with depends_on, or use append/merge",
                        wf.name
                    ));
                }
            }
        }
    }
}

/// Whether two steps are arms of one `switch` — at most one of them ever runs.
fn exclusive_by_switch(wf: &Workflow, a: &str, b: &str) -> bool {
    for s in wf.steps.values() {
        if s.kind != "switch" {
            continue;
        }
        let mut arms: Vec<&str> = s
            .spec
            .get("cases")
            .and_then(Value::as_object)
            .map(|c| c.values().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if let Some(d) = s.spec.get("default").and_then(Value::as_str) {
            arms.push(d);
        }
        // Either arm may be the step itself or an ancestor of it: a whole
        // branch hangs below one target.
        let on_arm = |x: &str| arms.iter().any(|arm| *arm == x || reachable(wf, arm, x));
        if on_arm(a) && on_arm(b) {
            return true;
        }
    }
    false
}

/// Whether `to` is reachable from `from` along `depends_on` edges.
fn reachable(wf: &Workflow, from: &str, to: &str) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    let mut stack = vec![to];
    // Walk UP from `to`: it is reachable from `from` if `from` is an ancestor.
    while let Some(cur) = stack.pop() {
        if cur == from {
            return true;
        }
        if !seen.insert(cur.to_string()) {
            continue;
        }
        if let Some(s) = wf.steps.get(cur) {
            for d in &s.depends_on {
                stack.push(d.as_str());
            }
        }
    }
    false
}

/// A `human` gate inside a body that can run several copies at once.
///
/// Only ONE gate can be live per run today: the second suspended `human` has no
/// task of its own to be answered through, so it waits for a reply that can
/// never be addressed to it. Inside `foreach`/`parallel`/`batch`/`race` that is
/// not a rare shape, it is the normal one — a gate per item. Refused at load
/// until each gate carries its own identity, because failing at validation is
/// much kinder than hanging at item two.
fn validate_human_in_concurrent_bodies(wf: &Workflow, errs: &mut Vec<String>) {
    fn walk(wf_name: &str, owner: &str, body: &Body, errs: &mut Vec<String>) {
        for s in body.steps.values() {
            if s.kind == "human" || (s.kind == "ui" && s.field_str("await") == Some("action")) {
                errs.push(format!(
                    "workflow {wf_name:?} step {:?}: a `human` gate inside {owner:?} is not \
                     supported — only one gate can be live per run, so a second item would \
                     wait forever. Gate before or after the fan-out instead.",
                    s.id
                ));
            }
            for nested in s.body.iter().chain(s.branches.values()) {
                walk(wf_name, owner, nested, errs);
            }
        }
    }
    for s in wf.steps.values() {
        if !matches!(s.kind.as_str(), "foreach" | "batch" | "parallel" | "race") {
            continue;
        }
        for body in s.body.iter().chain(s.branches.values()) {
            walk(&wf.name, &s.id, body, errs);
        }
    }
}

/// A surface a step paints (`ui`, or `human.ui`), checked at load against
/// its catalog when nothing in it is a template — a run's values decide
/// the rest, checked when it paints. Only the basic catalog is known here:
/// an operator's catalog is checked at run time.
fn check_static_ui(ui: &Value, at: &str, what: &str, errs: &mut Vec<String>) {
    for k in ["surface", "catalog", "text"] {
        if let Some(v) = ui.get(k)
            && !v.is_string()
        {
            errs.push(format!("{at}: {what}.{k} must be a string"));
        }
    }
    if ui
        .get("components")
        .is_some_and(|c| !c.is_array() && !c.is_string())
    {
        errs.push(format!(
            "{at}: {what}.components is a list of A2UI components"
        ));
        return;
    }
    let catalog = ui["catalog"]
        .as_str()
        .unwrap_or(crate::a2ui::BASIC_CATALOG_ID);
    // A call of a function the basic catalog does not define may be an
    // agent function (`a2ui.functions`), which only the configuration's copy
    // of the catalog declares: such a surface is checked when it paints.
    if catalog != crate::a2ui::BASIC_CATALOG_ID
        || crate::a2ui::calls_undeclared_function(ui)
        || ["surface", "catalog", "components", "data"]
            .iter()
            .any(|k| {
                ui.get(*k)
                    .is_some_and(crate::engine::template::is_templated)
            })
    {
        return;
    }
    if let Err(e) = crate::runtime::ui::gate_ui(ui, &crate::a2ui::Catalogs::basic(), false) {
        errs.push(format!("{at}: {what}: {e}"));
    }
}

fn validate_graph(wf: &Workflow, errs: &mut Vec<String>) {
    validate_human_in_concurrent_bodies(wf, errs);
    validate_declared_state(wf, errs);
    validate_concurrent_writes(wf, errs);
    let name = &wf.name;
    let starts: Vec<&Step> = wf.start_steps();
    if starts.is_empty() {
        errs.push(format!("workflow {name:?}: at least one start node is required (once|manual|loop|schedule|subscribe|signal|event|stream|correlate|a2a|webhook)"));
    }
    // Dependencies + goto targets exist.
    for s in wf.steps.values() {
        for d in &s.depends_on {
            if !wf.steps.contains_key(d) {
                errs.push(format!(
                    "workflow {name:?} step {:?}: depends_on names unknown step {d:?}",
                    s.id
                ));
            }
            if d == &s.id {
                errs.push(format!(
                    "workflow {name:?} step {:?}: depends on itself",
                    s.id
                ));
            }
        }
        if let OnError::Goto(t) = &s.on_error
            && !wf.steps.contains_key(t)
        {
            errs.push(format!(
                "workflow {name:?} step {:?}: on_error goto names unknown step {t:?}",
                s.id
            ));
        }
        if let Some(t) = s.field_str("on_timeout")
            && !wf.steps.contains_key(t)
        {
            errs.push(format!(
                "workflow {name:?} step {:?}: on_timeout names unknown step {t:?}",
                s.id
            ));
        }
    }
    // An `on_timeout` target is reached by ROUTING, not by a dependency —
    // it must not depend on the wait (a satisfied wait would then fire it
    // too), so it is exempt from the unreachable-root rule and seeds
    // reachability off the step that routes to it.
    let timeout_targets: BTreeSet<String> = wf
        .steps
        .values()
        .filter_map(|s| s.field_str("on_timeout").map(str::to_string))
        .collect();
    // A non-start step with no dependencies is an unreachable root — but for
    // an `on_timeout` target and its decision guard, which inherits the
    // target's (absent) dependencies.
    for s in wf.steps.values() {
        let routed = timeout_targets.contains(&s.id)
            || s.guarding
                .as_ref()
                .is_some_and(|t| timeout_targets.contains(t));
        if !s.is_start() && s.depends_on.is_empty() && !routed {
            errs.push(format!("workflow {name:?} step {:?}: a non-start step must depend on something (unreachable root)", s.id));
        }
    }
    // Acyclic (Kahn) + reachability from a start node.
    let order = wf.topo_order();
    if order.len() != wf.steps.len() {
        let stuck: Vec<&String> = wf.steps.keys().filter(|k| !order.contains(k)).collect();
        errs.push(format!("workflow {name:?}: cycle among steps {stuck:?}"));
    }
    let mut reachable: BTreeSet<String> = starts.iter().map(|s| s.id.clone()).collect();
    let mut changed = true;
    while changed {
        changed = false;
        for s in wf.steps.values() {
            if !reachable.contains(&s.id)
                && !s.depends_on.is_empty()
                && s.depends_on.iter().any(|d| reachable.contains(d))
            {
                reachable.insert(s.id.clone());
                changed = true;
            }
            // Routing edges reach too, and a reached step's decision guard
            // with it (the edge asks the guard first).
            if reachable.contains(&s.id)
                && let Some(t) = s.field_str("on_timeout")
                && !reachable.contains(t)
            {
                reachable.insert(t.to_string());
                changed = true;
            }
            if reachable.contains(&s.id)
                && let Some(g) = &s.guard
                && !reachable.contains(g)
            {
                reachable.insert(g.clone());
                changed = true;
            }
        }
    }
    for s in wf.steps.values() {
        if !reachable.contains(&s.id) {
            errs.push(format!(
                "workflow {name:?} step {:?}: not reachable from any start node",
                s.id
            ));
        }
    }
    // A workflow whose every start APPENDS (`into:`) never produces a run, so
    // requiring a `finish` would require a step that cannot execute. Such a
    // workflow is a route declaration, not a graph — and demanding dead code
    // in it would also mislead the next reader into thinking a run happens.
    let all_starts_append = {
        let starts: Vec<&Step> = wf.steps.values().filter(|s| s.is_start()).collect();
        !starts.is_empty() && starts.iter().all(|s| s.spec.get("into").is_some())
    };
    if !all_starts_append && !wf.steps.values().any(|s| s.kind == "finish") {
        errs.push(format!("workflow {name:?}: a `finish` step is required"));
    }
}

/// `[a-zA-Z_][a-zA-Z0-9_-]{0,63}`.
pub fn valid_id(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    s.len() <= MAX_ID_LEN && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Fields never rendered as templates before execution (expressions the step
/// evaluates itself, and nested definitions).
pub const RAW_FIELDS: &[(&str, &str)] = &[
    ("assert", "condition"),
    ("validate", "schema"),
    ("map", "expr"),
    ("filter", "expr"),
    ("reduce", "expr"),
    ("iterate", "while"),
    ("iterate", "until"),
    ("iterate", "body"),
    ("foreach", "body"),
    ("batch", "body"),
    ("subgraph", "body"),
    ("parallel", "branches"),
    ("race", "branches"),
    ("subscribe", "filter"),
    ("signal", "filter"),
    ("event", "filter"),
    ("wait", "condition"),
    // Held raw for the same reason as `condition`: it is evaluated later,
    // against each candidate event, so rendering it at dispatch would resolve
    // `event` before any event exists.
    ("wait", "match"),
    // Evaluated against each plain message the listener is sent (RFC 0058
    // §6), never rendered against a run.
    ("a2a", "match"),
    ("think", "check"),
    ("switch", "cases"),
    ("await", "condition"),
];

pub fn is_raw_field(kind: &str, field: &str) -> bool {
    RAW_FIELDS.iter().any(|(k, f)| *k == kind && *f == field)
}

/// What an `a2a.send` that calls an operator method may not carry: each is
/// part of a message (`parts`, `context`), a message's id (`idempotency`) or
/// a paid send (`payment`), and an operator method is none of those.
pub(crate) const OPERATOR_SEND_REFUSES: &[&str] = &["parts", "context", "idempotency", "payment"];

/// `Some(ms)` for a duration field, `None` when absent/invalid.
pub fn duration_ms_opt(v: &Value) -> Option<u64> {
    duration_ms(v).ok()
}

/// A duration field: `"30s"`, `"5m"`, bare seconds, or ms as `{"ms": n}`.
pub fn duration_ms(v: &Value) -> Result<u64, String> {
    match v {
        Value::Number(n) => n
            .as_u64()
            .map(|s| s * 1000)
            .ok_or_else(|| "duration must be a non-negative number of seconds".into()),
        Value::String(s) => crate::config::parse_duration(s).map(|d| d.as_millis() as u64),
        Value::Object(o) => o
            .get("ms")
            .and_then(Value::as_u64)
            .ok_or_else(|| "duration object must be {ms: n}".into()),
        _ => Err("duration must be a string like 30s or a number of seconds".into()),
    }
}

/// Canonical JSON (sorted keys — serde_json's Map is a BTreeMap here) for hashing.
pub fn canonical(v: &Value) -> String {
    v.to_string()
}

/// The workflow JSON Schema, as `--workflow-schema` prints it. Generated from
/// [`KINDS`] rather than written by hand, so the schema and the validator can
/// never disagree about which fields a kind accepts.
pub fn workflow_schema() -> Value {
    let kinds: Vec<&str> = KINDS.iter().map(|k| k.name).collect();
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        // Served at this URL, beside the config schema.
        "$id": "https://agentd.dev/schema/workflow.json",
        "title": "agentd workflow",
        "type": "object",
        "required": ["name", "steps"],
        "properties": {
            "name": {"type": "string", "pattern": "^[a-zA-Z_][a-zA-Z0-9_-]{0,63}$"},
            "description": {"type": "string"},
            "armed": {"type": "boolean", "default": true},
            "durable": {"type": "boolean", "description": "false = runs are memory-only (no checkpoints, gone after a restart) — the fast path for recomputable work; absent = the store.durability.work default (durable)"},
            "priority": {"enum": ["low", "normal", "high"], "description": "contention weight: `low` sheds one pressure level earlier and is scheduled last; a tiebreak under scarcity, not a reservation"},
            "unload": {"type": "object", "additionalProperties": false, "description": "what happens to LIVE runs when this definition is retired (removed, replaced or deleted)", "properties": {
                "policy": {"enum": ["drain", "cancel", "detach"], "description": "drain (default) lets them finish"},
                "timeout": {"type": "string", "description": "how long a drain may take"}}},
            "file": {"type": "string", "description": "load the document from a path on disk instead of inline"},
            "uri": {"type": "string", "description": "load the document from an MCP resource instead of inline"},
            "inputs": {"type": "object", "properties": {"schema": {"type": "object"}}},
            "outputs": {"type": "object", "properties": {"schema": {"type": "object"}}},
            "state": {"type": "object", "additionalProperties": {"type": "object",
                "additionalProperties": false,
                "properties": {
                    "schema": {"type": "object", "description": "a JSON Schema every write to this key must satisfy"},
                    "reducer": {"enum": ["overwrite", "append", "merge", "union"],
                                "description": "how concurrent writes to this key combine; declaring it makes concurrency a policy rather than a race"}}},
                "description": "declared run variables — {key: {schema, reducer}}"},
            "concurrency": {"type": "object", "properties": {"max_runs": {"type": "integer", "minimum": 1}, "on_overflow": {"enum": ["queue", "drop", "replace"]}, "scope": {"enum": ["workflow", "key"], "description": "what max_runs counts: every run of this workflow (default), or every run about the same `key` — the difference between a queue and a per-entity lock"}}},
            "key": {"type": "string", "description": "the logical thing a run is ABOUT, rendered from the trigger payload (e.g. \"{{payload.account_id}}\"); required by concurrency.scope: key"},
            "act_for": {"type": "object", "additionalProperties": false, "required": ["principal", "via"], "description": "the person this workflow's schedule, loop and once firings act for with nobody there (RFC 0044 M4): each firing approved by them on their own device (ciba), or with their grant and nobody asked (standing) — as their identity.delegation template allows. Only the operator's own configuration declares it; beside any other start, or a webhook wait, it is refused (act_for_trigger_not_allowed), and a device principal is refused as act_for_device_principal", "properties": {
                "principal": {"type": "object", "additionalProperties": false, "description": "the typed principal, never a display string: an oidc subject (issuer, sub), or a pinned operator or x509 principal by its a2a.principals rule's id", "properties": {
                    "source": {"enum": ["oidc", "x509", "operator"]},
                    "issuer": {"type": "string"},
                    "sub": {"type": "string"},
                    "id": {"type": "string"}}},
                "via": {"enum": ["ciba", "standing"]}}},
            "tool": {"type": "object", "required": ["name"], "additionalProperties": false, "description": "register this workflow as a first-class tool — a callable procedure with retry, breaker, idempotency and a human gate INSIDE one apparent call. Startup config only; tags are DERIVED from what the steps reach.", "properties": {
                "name": {"type": "string", "description": "the tool name callers see; may not shadow an internal contract"},
                "mode": {"enum": ["sync", "async"], "description": "sync parks the caller on the run and returns its output; async returns a handle"},
                "grant": {"type": "object", "additionalProperties": false, "properties": {
                    "root": {"type": "boolean"}, "workflows": {"type": "boolean"}, "subagents": {"type": "boolean"},
                    "user": {"type": "boolean"}, "agent": {"type": "boolean"}}}}},
            "limits": {"type": "object", "properties": {"steps": {"type": "integer"}, "tokens": {"type": "integer"}, "deadline": {"type": "string"}, "budget": {"type": "object"}}},
            "steps": {"type": "object", "additionalProperties": {"$ref": "#/$defs/step"}, "minProperties": 1}
        },
        "$defs": {
            "step": {
                "type": "object",
                "required": ["kind"],
                "properties": {
                    "kind": {"enum": kinds},
                    "depends_on": {"type": "array", "items": {"type": "string"}},
                    "when": {"anyOf": [
                        {"type": "string", "description": "a CEL guard: the step runs only when it is true"},
                        {"type": "object", "additionalProperties": false, "required": ["noul"],
                         "description": "a decision guard (asked as the decide step `<id>.when`): the step runs only when the statement holds, surely; otherwise it is pruned",
                         "properties": {
                            "noul": {"type": "string", "minLength": 1, "description": "the statement the step runs on when it holds"},
                            "state": {"description": "what is decided about (a value or template); default: the outputs of depends_on by step id, or the inputs (a foreach/batch element in its body)"},
                            "confidence": {"type": "number", "minimum": 0, "maximum": 1, "description": "the least confidence the guard holds at; default roles.decide's"},
                            "model": {"type": "string", "description": "the model that decides; default roles.decide"}}}]},
                    "retry": {"type": "object", "properties": {"max": {"type": "integer"}, "backoff": {"type": "string"}}},
                    "timeout": {"type": "string"},
                    "on_error": {"type": "string"},
                    "idempotent": {"type": "boolean"},
                    "on_replay": {"enum": ["retry", "skip", "fail"]},
                    "output_schema": {"type": "object"},
                    "cache": {"type": "object"},
                    "budget": {"type": "integer"},
                    "skills": {"type": "array", "items": {"type": "string"}},
                    "otel": {"type": "object"},
                    "description": {"type": "string"}
                }
            },
            "kinds": KINDS.iter().map(|k| (k.name.to_string(), json!({"start": k.start, "fields": k.fields, "required": k.required, "implemented": k.implemented}))).collect::<BTreeMap<_, _>>()
        }
    })
}

#[cfg(test)]
mod tests {
    /// An `a2a.send` whose `command` is an operator op calls the method with
    /// `args` alone, and `a2a.delegate` does not take one: an operator
    /// method answers at once, with no task to follow.
    /// `ui.state` takes exactly one of `set` and `patch`, and a patch with no
    /// template is held to RFC 6902's shape at load.
    #[test]
    fn a_ui_state_step_sets_or_patches() {
        use serde_json::json;
        let def = |step: &serde_json::Value| {
            json!({"name": "w", "steps": {"s": {"kind": "manual"}, "p": step,
                   "f": {"kind": "finish", "depends_on": ["p"]}}})
        };
        for step in [
            json!({"kind": "ui.state", "set": {"a": 1}, "depends_on": ["s"]}),
            json!({"kind": "ui.state", "patch": [{"op": "add", "path": "/a", "value": 1}], "depends_on": ["s"]}),
            json!({"kind": "ui.state", "patch": [{"op": "add", "path": "/a", "value": "{{ steps.s.output }}"}], "depends_on": ["s"]}),
            json!({"kind": "ui.state", "patch": "{{ steps.s.output.patch }}", "depends_on": ["s"]}),
        ] {
            assert!(parse_workflow(&def(&step)).is_ok(), "{step}");
        }
        for (step, says) in [
            (
                json!({"kind": "ui.state", "depends_on": ["s"]}),
                "exactly one of `set`",
            ),
            (
                json!({"kind": "ui.state", "set": {}, "patch": [], "depends_on": ["s"]}),
                "exactly one of `set`",
            ),
            (
                json!({"kind": "ui.state", "patch": [{"op": "merge", "path": "/a"}], "depends_on": ["s"]}),
                "ui.state.patch: /0: op \"merge\"",
            ),
            (
                json!({"kind": "ui.state", "patch": {"op": "add"}, "depends_on": ["s"]}),
                "an array of operations",
            ),
        ] {
            let e = parse_workflow(&def(&step)).unwrap_err().join("\n");
            assert!(e.contains(says), "{step}: {e}");
        }
    }

    #[test]
    fn an_operator_command_is_called_by_a2a_send_with_args_alone() {
        use serde_json::json;
        let def = |step: &serde_json::Value| {
            json!({"name": "w", "steps": {"s": {"kind": "manual"}, "p": step,
                   "f": {"kind": "finish", "depends_on": ["p"]}}})
        };
        for step in [
            json!({"kind": "a2a.send", "to": "child", "command": "status", "depends_on": ["s"]}),
            json!({"kind": "a2a.send", "to": "child", "command": "run.get",
                   "args": {"run": "r1"}, "timeout": "5s", "depends_on": ["s"]}),
        ] {
            assert!(parse_workflow(&def(&step)).is_ok(), "{step}");
        }
        for (step, says) in [
            (
                json!({"kind": "a2a.send", "to": "child", "command": "status", "parts": "hi", "depends_on": ["s"]}),
                "`parts` belongs to a message",
            ),
            (
                json!({"kind": "a2a.send", "to": "child", "command": "status", "idempotency": true, "depends_on": ["s"]}),
                "`idempotency` belongs to a message",
            ),
            (
                json!({"kind": "a2a.delegate", "peer": "child", "command": "status", "depends_on": ["s"]}),
                "call it with a2a.send",
            ),
        ] {
            let e = parse_workflow(&def(&step)).unwrap_err().join("\n");
            assert!(e.contains(says), "{step}: {e}");
        }
    }

    /// `payment` is a field of the kinds that pay (RFC 0049 §7): an MCP
    /// tool's call and an A2A peer's task as an HTTP request, literal, and a
    /// paying MCP call is never detached nor its task asked about.
    #[test]
    fn payment_is_a_field_of_the_kinds_that_pay() {
        use serde_json::json;
        let def = |step: &serde_json::Value| {
            json!({"name": "w", "steps": {"s": {"kind": "manual"}, "p": step,
                   "f": {"kind": "finish", "depends_on": ["p"]}}})
        };
        let pay = json!({"wallet": "ops", "max": "0.05 usdc"});
        for step in [
            json!({"kind": "mcp.tool", "server": "m", "tool": "t", "payment": pay, "depends_on": ["s"]}),
            json!({"kind": "a2a.send", "to": "p", "payment": pay, "depends_on": ["s"]}),
            json!({"kind": "a2a.delegate", "peer": "p", "objective": "o", "payment": pay, "depends_on": ["s"]}),
        ] {
            assert!(parse_workflow(&def(&step)).is_ok(), "{step}");
        }
        for (step, says) in [
            (
                json!({"kind": "mcp.tool", "server": "m", "tool": "t", "detach": true, "payment": pay, "depends_on": ["s"]}),
                "does not go with `detach`",
            ),
            (
                json!({"kind": "mcp.tool", "server": "m", "tool": "t", "input": {"to": "operator"}, "payment": pay, "depends_on": ["s"]}),
                "does not go with `input`",
            ),
            (
                json!({"kind": "a2a.send", "to": "p", "payment": {"wallet": "ops", "max": "{{ inputs.max }}"}, "depends_on": ["s"]}),
                "a2a.send payment is literal",
            ),
            (
                json!({"kind": "a2a.delegate", "peer": "p", "objective": "o", "payment": {"wallet": "ops"}, "depends_on": ["s"]}),
                "a2a.delegate payment takes",
            ),
            (
                json!({"kind": "mcp.resource", "server": "m", "op": "list", "payment": pay, "depends_on": ["s"]}),
                "payment",
            ),
        ] {
            let errs = parse_workflow(&def(&step)).unwrap_err();
            assert!(errs.iter().any(|e| e.contains(says)), "{step}: {errs:?}");
        }
    }

    /// `output_schema` is both a cross-cutting step field and a field several
    /// kinds declare for themselves. The kind's reading must win. `extract`
    /// REQUIRES it and the required-field check reads `spec`, so if the
    /// common-field skip took precedence `extract` could never validate — a
    /// documented, "implemented" node impossible to use. The presets that
    /// merely accept it read it from `spec` at dispatch, so they would be
    /// handed no schema at all and would fail silently rather than loudly.
    #[test]
    fn a_kind_that_declares_output_schema_receives_it() {
        let doc = serde_json::json!({
            "name": "w",
            "steps": {
                "go": {"kind": "manual"},
                "e":  {"kind": "extract", "depends_on": ["go"], "input": "x",
                       "output_schema": {"type": "object"}},
                "t":  {"kind": "think", "depends_on": ["e"], "prompt": "p",
                       "output_schema": {"type": "object"}},
                "fin": {"kind": "finish", "depends_on": ["t"], "status": "completed"}
            }
        });
        let wf = parse_workflow(&doc)
            .unwrap_or_else(|e| panic!("extract must validate with an output_schema: {e:?}"));
        // And the kind actually RECEIVES it, which is what the executor reads.
        for id in ["e", "t"] {
            let step = wf.steps.get(id).unwrap_or_else(|| panic!("step {id}"));
            assert!(
                step.field("output_schema").is_some(),
                "{id}: the kind's own output_schema must reach the node spec"
            );
        }
    }

    use super::*;

    fn wf(doc: Value) -> Result<Workflow, Vec<String>> {
        parse_workflow(&doc)
    }

    /// An `event` start names an event the runtime raises; any other name
    /// loaded and never fired.
    #[test]
    fn an_event_start_names_an_event_the_runtime_raises() {
        let with = |on: &str| {
            wf(serde_json::json!({
                "name": "w",
                "steps": {
                    "e": {"kind": "event", "on": on},
                    "fin": {"kind": "finish", "depends_on": ["e"]}
                }
            }))
        };
        for on in START_EVENTS {
            assert!(with(on).is_ok(), "{on}: {:?}", with(on));
        }
        let e = with("config.reloaded").unwrap_err().join("; ");
        assert!(e.contains("is no event the runtime raises"), "{e}");
    }

    /// A template path names a step the workflow has — at any depth — or the
    /// workflow is refused, instead of the path rendering nothing at run time.
    #[test]
    fn a_template_path_names_a_step_the_workflow_has() {
        let with = |output: &str| {
            wf(serde_json::json!({
                "name": "w",
                "steps": {
                    "go": {"kind": "manual"},
                    "mood": {"kind": "assign", "depends_on": ["go"], "value": "calm"},
                    "each": {"kind": "foreach", "depends_on": ["mood"], "over": "{{ inputs.xs }}",
                             "body": {"steps": {"inner": {"kind": "assign", "value": "{{ steps.mood.output }}"}}}},
                    "fin": {"kind": "finish", "depends_on": ["each"], "output": output}
                }
            }))
        };
        for ok in [
            "{{ steps.mood.output }}",
            "{{ /steps/inner/status }}",
            "{{ steps.mood.error | ok }}",
        ] {
            assert!(with(ok).is_ok(), "{ok}: {:?}", with(ok));
        }
        let e = with("{{ steps.moood.output }}").unwrap_err().join("; ");
        assert!(e.contains("names step \"moood\""), "{e}");
    }

    /// `min_success` is a `parallel`'s: how many branches must succeed. A
    /// race keeps its first finisher, so the field is refused there rather
    /// than accepted to do nothing.
    #[test]
    fn min_success_is_a_parallels() {
        let with = |kind: &str| {
            wf(serde_json::json!({
                "name": "w",
                "steps": {
                    "go": {"kind": "manual"},
                    "p": {"kind": kind, "depends_on": ["go"], "min_success": 1,
                          "branches": {"a": {"steps": {"x": {"kind": "assign", "value": 1}}}}},
                    "fin": {"kind": "finish", "depends_on": ["p"]}
                }
            }))
        };
        assert!(with("parallel").is_ok(), "{:?}", with("parallel"));
        let e = with("race").unwrap_err().join("; ");
        assert!(e.contains("unknown field \"min_success\""), "{e}");
    }

    /// A message wait says whose message it waits for. `a2a.wait` must — a
    /// peer's reply has no default sender — and `wait {on: message}` may; a
    /// `from` that is not an addressee, or on a wait for something other than
    /// a message, is refused at load rather than armed to hear nobody.
    #[test]
    fn a_message_wait_names_its_sender() {
        let with = |step: Value| {
            wf(serde_json::json!({
                "name": "w",
                "steps": {
                    "go": {"kind": "once"},
                    "w": step,
                    "fin": {"kind": "finish", "depends_on": ["w"], "status": "completed"}
                }
            }))
        };
        let refused = |step: Value, needle: &str| {
            let errs = with(step.clone()).err().unwrap_or_default();
            assert!(
                errs.iter().any(|e| e.contains(needle)),
                "{step} should be refused naming {needle:?}: {errs:?}"
            );
        };
        refused(
            serde_json::json!({"kind": "a2a.wait", "depends_on": ["go"], "conversation": "c"}),
            "requires field \"from\"",
        );
        refused(
            serde_json::json!({"kind": "a2a.wait", "depends_on": ["go"], "from": {"role": "anonymous"}}),
            "a2a.wait.from",
        );
        refused(
            serde_json::json!({"kind": "wait", "depends_on": ["go"], "on": "signal", "signal": "s", "from": "agent:x"}),
            "belongs to `wait {on: message}`",
        );
        refused(
            serde_json::json!({"kind": "wait", "depends_on": ["go"], "on": "message", "from": ""}),
            "wait.from",
        );
        for ok in [
            serde_json::json!({"kind": "a2a.wait", "depends_on": ["go"], "conversation": "c", "from": "agent:peer"}),
            serde_json::json!({"kind": "a2a.wait", "depends_on": ["go"], "from": {"role": "agent", "labels": {"team": "ops"}}}),
            serde_json::json!({"kind": "wait", "depends_on": ["go"], "on": "message", "conversation": "*"}),
            serde_json::json!({"kind": "wait", "depends_on": ["go"], "on": "message", "from": "user:*"}),
        ] {
            assert!(
                with(ok.clone()).is_ok(),
                "{ok}: {:?}",
                with(ok.clone()).err()
            );
        }
    }

    /// What a wait listens on is fixed by the definition: rendered at
    /// dispatch, `on: "{{inputs.mode}}"` would open a webhook route, or read a
    /// stream or a run, that the route list and the stream-taint check —
    /// both reading the definition as written — never saw. Nested too: a
    /// wait in a body is the same wait.
    #[test]
    fn a_wait_cannot_template_what_it_listens_on() {
        let with = |steps: Value| {
            wf(serde_json::json!({"name": "w", "steps": steps}))
                .err()
                .unwrap_or_default()
        };
        let wait = serde_json::json!({"kind": "wait", "on": "{{inputs.mode}}",
                                      "webhook": {"path": "/in/sneak"}});
        let mut top = wait.clone();
        top["depends_on"] = serde_json::json!(["go"]);
        let errs = with(serde_json::json!({"go": {"kind": "once"}, "w": top}));
        assert!(
            errs.iter()
                .any(|e| e.contains("`on` is fixed by the definition")),
            "{errs:?}"
        );
        let errs = with(serde_json::json!({
            "go": {"kind": "once"},
            "each": {"kind": "foreach", "depends_on": ["go"], "over": "{{inputs.xs}}",
                     "body": {"steps": {"w": wait}}}
        }));
        assert!(
            errs.iter()
                .any(|e| e.contains("`on` is fixed by the definition")),
            "{errs:?}"
        );
        // A literal `on` loads, and a switch's `on` is still a value.
        assert!(
            with(serde_json::json!({
                "go": {"kind": "once"},
                "w": {"kind": "wait", "depends_on": ["go"], "on": "signal", "signal": "s"},
                "r": {"kind": "switch", "depends_on": ["w"], "on": "{{steps.w.output.x}}",
                      "cases": {"a": "fin"}, "default": "fin"},
                "fin": {"kind": "finish", "depends_on": ["r"], "status": "completed"}
            }))
            .is_empty()
        );
    }

    /// `match` on an `a2a` start (RFC 0058 §6) is a CEL condition, compiled
    /// at load: a bad one, one that is no string, one beside `command` (a
    /// command never reaches `match`) or beside `schema` (a plain message
    /// carries no command payload to type) is refused there. Without the
    /// `cel` feature every `match` is refused, naming the feature, as every
    /// CEL field is.
    #[test]
    fn an_a2a_match_is_a_cel_condition_checked_at_load() {
        let with_start = |start: Value| {
            wf(json!({"name": "w", "steps": {
                "s": start,
                "f": {"kind": "finish", "depends_on": ["s"], "status": "completed"}}}))
        };
        let refused = |start: Value, needle: &str| {
            let e = with_start(start.clone()).unwrap_err();
            assert!(
                e.iter().any(|m| m.contains(needle)),
                "{start}: want {needle:?} in {e:?}"
            );
        };
        let good = json!({"kind": "a2a", "match": "data.invocationType == \"ISSUE_ASSIGNMENT\"",
                          "roles": ["agent"], "inputs": {"issue": "{{ payload.data.issue }}"}});
        #[cfg(feature = "cel")]
        {
            let w = with_start(good.clone()).unwrap_or_else(|e| panic!("{e:?}"));
            assert!(w.steps["s"].spec.contains_key("match"));
            assert!(
                with_start(json!({"kind": "a2a", "match": "CEL: text.contains(\"go\")"})).is_ok()
            );
            refused(json!({"kind": "a2a", "match": "data.(("}), "match:");
        }
        #[cfg(not(feature = "cel"))]
        refused(good, crate::cel::FEATURE_MSG);
        refused(
            json!({"kind": "a2a", "match": true}),
            "match is a CEL condition",
        );
        refused(
            json!({"kind": "a2a", "match": "true", "command": "x.go"}),
            "`match` and `command` exclude each other",
        );
        refused(
            json!({"kind": "a2a", "match": "true", "schema": {"type": "object"}}),
            "`schema` types a command's payload",
        );
        // The condition is held raw, never rendered as a template.
        assert!(is_raw_field("a2a", "match"));
    }

    /// `workflow.run` starts a workflow at its default start, so that start's
    /// `roles:` decide who may run it — the same filter a message firing the
    /// start meets. Only an `a2a` start carries roles, and one that lists
    /// none (or lists an empty set) admits everyone.
    #[test]
    fn the_default_start_admits_the_roles_it_names() {
        let with_start = |start: Value| {
            wf(json!({"name": "w", "steps": {
                "s": start,
                "f": {"kind": "finish", "depends_on": ["s"], "status": "completed"}}}))
            .unwrap()
        };
        let manual = with_start(json!({"kind": "manual"}));
        let gated = with_start(json!({"kind": "a2a", "command": "x", "roles": ["operator"]}));
        let open = with_start(json!({"kind": "a2a", "command": "x"}));
        let empty = with_start(json!({"kind": "a2a", "command": "x", "roles": []}));
        for role in ["operator", "user", "agent"] {
            assert!(manual.default_start_admits(role), "manual admits {role}");
            assert!(open.default_start_admits(role), "no roles admits {role}");
            assert!(
                empty.default_start_admits(role),
                "empty roles admits {role}"
            );
        }
        assert!(gated.default_start_admits("operator"));
        assert!(!gated.default_start_admits("user"));
        assert!(!gated.default_start_admits("agent"));
    }

    /// The schema and the parser must accept the SAME workflow fields.
    ///
    /// They had drifted: `priority`, `unload`, `file` and `uri` were accepted
    /// by the parser and absent from the schema. That was invisible while the
    /// schema was advisory, and becomes a red squiggle in an editor the moment
    /// the config schema folds this one in with `additionalProperties: false`
    /// — a valid document reported as invalid is worse than no schema at all.
    #[test]
    fn the_workflow_schema_accepts_exactly_what_the_parser_does() {
        let schema = workflow_schema();
        let declared: std::collections::BTreeSet<&str> = schema["properties"]
            .as_object()
            .expect("properties")
            .keys()
            .map(String::as_str)
            .collect();
        let parsed: std::collections::BTreeSet<&str> = TOP.iter().copied().collect();
        assert_eq!(
            parsed.difference(&declared).collect::<Vec<_>>(),
            Vec::<&&str>::new(),
            "the parser accepts fields the schema does not declare — an editor would flag valid documents"
        );
        assert_eq!(
            declared.difference(&parsed).collect::<Vec<_>>(),
            Vec::<&&str>::new(),
            "the schema declares fields the parser refuses — completion would suggest fields that fail at load"
        );
    }

    /// A decision guard (RFC 0046 §7) becomes a `decide` step of its own,
    /// `<id>.when`, with the guarded step's dependencies; the guarded step
    /// then depends on it alone. An object `when` used to be read as no guard
    /// at all — the step ran unguarded — so the rewiring is the fix too.
    #[test]
    fn a_decision_guard_becomes_a_decide_step_its_step_depends_on() {
        let w = wf(json!({"name": "w", "steps": {
            "s": {"kind": "once"},
            "triage": {"kind": "noop", "depends_on": ["s"]},
            "lookup": {"kind": "noop", "depends_on": ["s"]},
            "refund": {"kind": "noop", "depends_on": ["triage", "lookup"], "when": {
                "noul": "The customer asks for money back.", "confidence": 0.8, "model": "jev"}},
            "quick": {"kind": "noop", "depends_on": ["s"], "when": {
                "noul": "It is urgent.", "state": "{{ inputs.ticket }}"}},
            "f": {"kind": "finish", "depends_on": ["refund", "quick"]}
        }}))
        .unwrap();
        let refund = w.step("refund").unwrap();
        assert_eq!(refund.depends_on, vec!["refund.when"]);
        assert_eq!(refund.guard.as_deref(), Some("refund.when"));
        assert!(refund.when.is_none());
        let g = w.step("refund.when").unwrap();
        assert_eq!(g.kind, "decide");
        assert_eq!(g.guarding.as_deref(), Some("refund"));
        assert_eq!(g.depends_on, vec!["triage", "lookup"]);
        assert_eq!(
            g.spec["questions"],
            json!({"holds": {"noul": "The customer asks for money back."}})
        );
        // By default it decides about what its step's dependencies produced.
        assert_eq!(
            g.spec["state"],
            json!({"triage": "{{ steps.triage.output | null }}", "lookup": "{{ steps.lookup.output | null }}"})
        );
        assert_eq!(g.spec["confidence"], json!(0.8));
        assert_eq!(g.spec["model"], "jev");
        // Its own state when it names one, and no threshold or model it was
        // not given (those are `roles.decide`'s).
        let q = w.step("quick.when").unwrap();
        assert_eq!(q.spec["state"], "{{ inputs.ticket }}");
        assert!(q.spec.get("confidence").is_none() && q.spec.get("model").is_none());
        // In a body: a dependency-less step's guard decides about its
        // element in a `foreach`, the run's inputs elsewhere — and a nested
        // step's own guard sits beside it, among the steps it runs with.
        let w = wf(json!({"name": "w", "steps": {
            "s": {"kind": "once"},
            "each": {"kind": "foreach", "depends_on": ["s"], "over": [1, 2], "body": {"steps": {
                "x": {"kind": "noop", "when": {"noul": "It is odd."}}}}},
            "sub": {"kind": "subgraph", "depends_on": ["s"], "when": {"noul": "Worth doing."},
                    "body": {"steps": {"y": {"kind": "noop", "when": {"noul": "Worth it."}}}}},
            "f": {"kind": "finish", "depends_on": ["each", "sub"]}
        }}))
        .unwrap();
        let each = w.step("each").unwrap().body.as_ref().unwrap();
        assert_eq!(each.steps["x"].depends_on, vec!["x.when"]);
        assert!(each.steps["x.when"].depends_on.is_empty());
        assert_eq!(each.steps["x.when"].spec["state"], "{{ item | null }}");
        // The guarded step is still the body's result.
        assert_eq!(each.sinks(), vec!["x"]);
        let sub = w.step("sub").unwrap();
        assert_eq!(sub.depends_on, vec!["sub.when"]);
        assert_eq!(w.step("sub.when").unwrap().depends_on, vec!["s"]);
        let body = &sub.body.as_ref().unwrap().steps;
        assert_eq!(body["y.when"].spec["state"], "{{ inputs }}");
    }

    /// A guard that cannot be honoured is refused at load, with the step it
    /// sits on: an unknown field, an empty statement, a threshold outside
    /// 0..1, a guard on a trigger, on a step a routing edge forces past its
    /// dependencies, or one whose run record a subgraph's body step `when`
    /// would share.
    #[test]
    fn a_decision_guard_that_cannot_be_honoured_is_refused_at_load() {
        let refused = |steps: Value| {
            wf(json!({"name": "w", "steps": steps}))
                .unwrap_err()
                .join("\n")
        };
        let guarded = |when: Value| {
            refused(json!({
                "s": {"kind": "once"},
                "g": {"kind": "noop", "depends_on": ["s"], "when": when},
                "f": {"kind": "finish", "depends_on": ["g"]}
            }))
        };
        for (when, why) in [
            (
                json!({"noul": "x", "because": "y"}),
                "when: unknown field \"because\"",
            ),
            (json!({"noul": "  "}), "when.noul"),
            (json!({"state": "{{ inputs }}"}), "when.noul"),
            (
                json!({"noul": "x", "confidence": 1.5}),
                "when.confidence is a number from 0 to 1",
            ),
            (
                json!({"noul": "x", "confidence": "high"}),
                "when.confidence is a number from 0 to 1",
            ),
            (json!({"noul": "x", "model": 3}), "when.model"),
            (json!(true), "when is a CEL expression, or a decision guard"),
        ] {
            let e = guarded(when.clone());
            assert!(
                e.contains(&format!("workflow \"w\" step \"g\": {why}")),
                "{when}: {e}"
            );
        }
        let e = refused(json!({
            "s": {"kind": "once", "when": {"noul": "x"}},
            "f": {"kind": "finish", "depends_on": ["s"]}
        }));
        assert!(
            e.contains("a start node cannot carry a decision guard"),
            "{e}"
        );
        // A routing edge — a `switch` case or default, `on_error: goto`,
        // `on_timeout` — may target a guarded step: the edge asks the guard
        // first. An `on_timeout` target's guard inherits its (absent)
        // dependencies, and is neither an unreachable root nor unreached.
        for router in [
            json!({"kind": "switch", "depends_on": ["s"], "on": "a", "cases": {"a": "g"}}),
            json!({"kind": "switch", "depends_on": ["s"], "on": "a", "cases": {}, "default": "g"}),
            json!({"kind": "noop", "depends_on": ["s"], "on_error": "goto:g"}),
        ] {
            wf(json!({"name": "w", "steps": {
                "s": {"kind": "once"},
                "r": router,
                "g": {"kind": "noop", "depends_on": ["r"], "when": {"noul": "x"}},
                "f": {"kind": "finish", "depends_on": ["g"]}
            }}))
            .unwrap();
        }
        let w = wf(json!({"name": "w", "steps": {
            "s": {"kind": "once"},
            "ask": {"kind": "wait", "depends_on": ["s"], "on": "signal", "signal": "x", "timeout": "1s", "on_timeout": "late"},
            "late": {"kind": "noop", "when": {"noul": "x"}},
            "f": {"kind": "finish", "depends_on": ["ask"]}
        }}))
        .unwrap();
        assert!(w.steps["late.when"].depends_on.is_empty());
        wf(json!({"name": "w", "steps": {
            "s": {"kind": "once"},
            "sub": {"kind": "subgraph", "depends_on": ["s"], "body": {"steps": {
                "r": {"kind": "switch", "on": "a", "cases": {"a": "g"}},
                "g": {"kind": "noop", "depends_on": ["r"], "when": {"noul": "x"}}}}},
            "f": {"kind": "finish", "depends_on": ["sub"]}
        }}))
        .unwrap();
        let e = refused(json!({
            "s": {"kind": "once"},
            "sub": {"kind": "subgraph", "depends_on": ["s"], "when": {"noul": "x"},
                    "body": {"steps": {"when": {"kind": "noop"}}}},
            "f": {"kind": "finish", "depends_on": ["sub"]}
        }));
        assert!(e.contains("would share the run record `sub.when`"), "{e}");
        // A body step named `when` is fine where nothing shares its record.
        wf(json!({"name": "w", "steps": {
            "s": {"kind": "once"},
            "sub": {"kind": "subgraph", "depends_on": ["s"], "body": {"steps": {"when": {"kind": "noop"}}}},
            "each": {"kind": "foreach", "depends_on": ["s"], "over": [1], "when": {"noul": "x"},
                     "body": {"steps": {"when": {"kind": "noop"}}}},
            "f": {"kind": "finish", "depends_on": ["sub", "each"]}
        }}))
        .unwrap();
    }

    /// `detach` and `input` (RFC 0054) are taken as written and checked at
    /// load: a template would decide at run time whether the step waits, or
    /// who answers a question asked long after the step rendered.
    #[test]
    fn a_steps_task_fields_are_checked_at_load() {
        let call = |kind: &str, extra: Value| {
            let mut step = match kind {
                "tool" => json!({"kind": "tool", "name": "mock.job", "depends_on": ["s"]}),
                _ => json!({"kind": "mcp.tool", "server": "m", "tool": "job", "depends_on": ["s"]}),
            };
            if let (Some(o), Value::Object(e)) = (step.as_object_mut(), extra) {
                o.extend(e);
            }
            wf(json!({"name": "w", "steps": {
                "s": {"kind": "manual"},
                "c": step,
                "f": {"kind": "finish", "depends_on": ["c"]}}}))
        };
        for kind in ["mcp.tool", "tool"] {
            for ok in [
                json!({"detach": true}),
                json!({"detach": false, "cache": {"ttl": "1h"}}),
                json!({"input": {}}),
                json!({"input": {"to": "operator", "timeout": "2h"}}),
                json!({"detach": true, "input": {"to": {"role": "operator", "labels": {"team": "ops"}}, "timeout": 600}}),
            ] {
                assert!(
                    call(kind, ok.clone()).is_ok(),
                    "{kind} {ok}: {:?}",
                    call(kind, ok.clone())
                );
            }
            for (bad, said) in [
                (json!({"detach": "yes"}), "detach is true or false"),
                (
                    json!({"detach": "{{ inputs.bg }}"}),
                    "detach is true or false",
                ),
                (
                    json!({"detach": true, "cache": {}}),
                    "cannot be combined with `cache`",
                ),
                (json!({"input": "operator"}), "input takes {to?, timeout?}"),
                (
                    json!({"input": {"to": "operator", "channel": "ops"}}),
                    "unknown field \"channel\" in input",
                ),
                (
                    json!({"input": {"to": "{{ inputs.who }}"}}),
                    "input is taken as written",
                ),
                (json!({"input": {"to": {"role": "user"}}}), "input.to"),
                (json!({"input": {"to": "nobody at all"}}), "input.to"),
                (json!({"input": {"timeout": "soon"}}), "input.timeout"),
            ] {
                let e = call(kind, bad.clone()).unwrap_err().join("; ");
                assert!(e.contains(said), "{kind} {bad}: {e}");
            }
        }
        // Only the two calling kinds take them.
        let e = wf(json!({"name": "w", "steps": {
            "s": {"kind": "manual"},
            "h": {"kind": "http", "url": "https://x.example", "detach": true, "depends_on": ["s"]},
            "f": {"kind": "finish", "depends_on": ["h"]}}}))
        .unwrap_err()
        .join("; ");
        assert!(e.contains("unknown field \"detach\""), "{e}");
    }

    /// What a wait listens on is one of its forms, checked at load; an MCP
    /// task's wait names the task, and only that wait takes `task`.
    #[test]
    fn a_waits_form_and_its_task_are_checked_at_load() {
        let wait = |extra: Value| {
            let mut w = json!({"kind": "wait", "depends_on": ["s"], "timeout": "1h"});
            if let (Some(o), Value::Object(e)) = (w.as_object_mut(), extra) {
                o.extend(e);
            }
            wf(json!({"name": "w", "steps": {
                "s": {"kind": "manual"},
                "w": w,
                "f": {"kind": "finish", "depends_on": ["w"]}}}))
        };
        assert!(
            wait(json!({"on": "mcp_task", "task": "{{ steps.s.output.requested_by }}"})).is_ok()
        );
        assert!(wait(json!({"on": "mcp_task", "task": "mt_0123456789abcdef"})).is_ok());
        for on in WAIT_ON.iter().filter(|o| **o != "mcp_task") {
            let e = wait(json!({"on": on, "task": "mt_0123456789abcdef"}))
                .unwrap_err()
                .join("; ");
            assert!(
                e.contains("`task` belongs to `wait {on: mcp_task}`"),
                "{on}: {e}"
            );
        }
        for (bad, said) in [
            (json!({"on": "mcp_task"}), "needs `task`"),
            (json!({"on": "mcp_task", "task": 7}), "task is the handle"),
            (
                json!({"on": "mcp-task", "task": "mt_0123456789abcdef"}),
                "wait.on \"mcp-task\" is none of",
            ),
            (json!({"on": "tasks"}), "wait.on \"tasks\" is none of"),
        ] {
            let e = wait(bad.clone()).unwrap_err().join("; ");
            assert!(e.contains(said), "{bad}: {e}");
        }
    }

    /// A step's `skills:` are references, each a non-empty string; an entry
    /// of another shape was dropped without a word. The qualified forms are
    /// references like any other.
    #[test]
    fn a_steps_skills_are_references() {
        let skills = |v: Value| {
            wf(json!({"name": "w", "steps": {
                "s": {"kind": "manual"},
                "t": {"kind": "think", "prompt": "p", "skills": v, "depends_on": ["s"]},
                "f": {"kind": "finish", "depends_on": ["t"]}}}))
        };
        let ok = skills(json!([
            "deploy",
            "local/deploy",
            "playbooks/deploy",
            "playbooks/ops/deploy"
        ]))
        .unwrap();
        assert_eq!(
            ok.step("t").unwrap().skills,
            [
                "deploy",
                "local/deploy",
                "playbooks/deploy",
                "playbooks/ops/deploy"
            ]
        );
        for bad in [
            json!("deploy"),
            json!([7]),
            json!([""]),
            json!(["  "]),
            json!([{"name": "deploy"}]),
        ] {
            let e = skills(bad.clone()).unwrap_err().join("; ");
            assert!(
                e.contains("skills is a list of skill references"),
                "{bad}: {e}"
            );
        }
    }

    /// `human.to` names who must answer and is enforced when the reply lands,
    /// so a malformed one is a LOAD error: a gate that looks routed and is not
    /// is exactly the failure the field exists to prevent. `reply_uri` stays
    /// refused — nothing implements it.
    #[test]
    fn a_human_gates_addressee_is_checked_at_load() {
        let gate = |to: Value| {
            wf(json!({"name": "w", "steps": {
                "s": {"kind": "manual"},
                "g": {"kind": "human", "question": "ok?", "to": to, "depends_on": ["s"]},
                "f": {"kind": "finish", "depends_on": ["g"]}}}))
        };
        assert!(gate(json!({"role": "operator"})).is_ok());
        assert!(gate(json!({"role": "operator", "labels": {"team": "finance"}})).is_ok());
        assert!(gate(json!("operator")).is_ok());
        // Known only when the step runs; `ask_human` holds it then — in every
        // form `render` rewrites, not only a templated string.
        for templated in [
            json!("{{ inputs.who }}"),
            json!({"id": "{{ inputs.who }}"}),
            json!({"role": "operator", "id": "{{ inputs.who }}"}),
            json!({"role": "operator", "labels": {"team": "{{ inputs.team }}"}}),
        ] {
            assert!(gate(templated.clone()).is_ok(), "{templated}");
        }
        // A `CEL:` addressee is held like any templated one — where CEL is
        // compiled in. Without it every `CEL:` field is refused at load, naming
        // the feature, rather than loading a gate nothing can address.
        #[cfg(feature = "cel")]
        assert!(gate(json!("CEL: inputs.who")).is_ok());
        #[cfg(not(feature = "cel"))]
        {
            let e = gate(json!("CEL: inputs.who")).unwrap_err();
            assert!(
                e.iter()
                    .any(|m| m.contains("to:") && m.contains(crate::cel::FEATURE_MSG)),
                "a `CEL:` addressee without the cel feature should name it, got {e:?}"
            );
        }
        // Anyone but an operator could never see the gate's task.
        for (bad, named) in [
            (json!("*@finance.example"), "*@finance.example"),
            (
                json!({"role": "user", "labels": {"team": "finance"}}),
                "role user",
            ),
        ] {
            let e = gate(bad.clone()).unwrap_err();
            assert!(
                e.iter().any(|m| m.contains("human.to")
                    && m.contains(named)
                    && m.contains("could never see the task")),
                "{bad} should be refused at load, got {e:?}"
            );
        }
        // Names nobody / names everybody / a typo that would widen it.
        for bad in [
            json!(""),
            json!({}),
            json!({"role": "anonymous"}),
            json!({"role": "auditor"}),
            json!({"rolle": "user"}),
            json!(7),
        ] {
            let e = gate(bad.clone()).unwrap_err();
            assert!(
                e.iter().any(|m| m.contains("human.to")),
                "{bad} should be refused at load, got {e:?}"
            );
        }
        // `reply_uri` is a different thing and nothing implements it.
        let e = wf(json!({"name": "w", "steps": {
            "s": {"kind": "manual"},
            "g": {"kind": "human", "question": "ok?", "reply_uri": "https://x", "depends_on": ["s"]},
            "f": {"kind": "finish", "depends_on": ["g"]}}}))
        .unwrap_err();
        assert!(e.iter().any(|m| m.contains("reply_uri")), "{e:?}");
    }

    #[test]
    fn workflow_priority_parses_and_rejects_junk() {
        let w = wf(json!({"name": "w", "priority": "low", "steps": {
            "s": {"kind": "once"}, "f": {"kind": "finish", "depends_on": ["s"]}}}))
        .unwrap();
        assert_eq!(w.priority, Priority::Low);
        let w = wf(json!({"name": "w", "steps": {
            "s": {"kind": "once"}, "f": {"kind": "finish", "depends_on": ["s"]}}}))
        .unwrap();
        assert_eq!(w.priority, Priority::Normal, "default");
        let e = wf(json!({"name": "w", "priority": "urgent", "steps": {
            "s": {"kind": "once"}, "f": {"kind": "finish", "depends_on": ["s"]}}}))
        .unwrap_err();
        assert!(e.iter().any(|m| m.contains("low|normal|high")), "{e:?}");
        // Priority orders: High > Normal > Low (schedule sort relies on it).
        assert!(Priority::High > Priority::Normal && Priority::Normal > Priority::Low);
    }

    #[test]
    fn breaker_validates_shape_and_kind_family() {
        let ok = wf(json!({"name": "w", "steps": {
            "s": {"kind": "once"},
            "c": {"kind": "http", "depends_on": ["s"], "url": "https://api.example",
                  "breaker": {"failures": 5, "cooldown": "60s"}},
            "f": {"kind": "finish", "depends_on": ["c"]},
        }}));
        assert!(ok.is_ok(), "{ok:?}");
        for bad in [
            json!({"failures": 0, "cooldown": "60s"}),
            json!({"failures": 5}),
            json!({"cooldown": "60s"}),
            json!({"failures": 5, "cooldown": "sometimes"}),
            json!({"failures": 5, "cooldown": "60s", "extra": 1}),
        ] {
            let e = wf(json!({"name": "w", "steps": {
                "s": {"kind": "once"},
                "c": {"kind": "http", "depends_on": ["s"], "url": "https://x", "breaker": bad},
                "f": {"kind": "finish", "depends_on": ["c"]},
            }}))
            .unwrap_err();
            assert!(e.iter().any(|m| m.contains("breaker takes")), "{e:?}");
        }
        // A breaker on a LOCAL kind is a category error, refused loudly.
        let e = wf(json!({"name": "w", "steps": {
            "s": {"kind": "once"},
            "a": {"kind": "assign", "depends_on": ["s"], "value": 1,
                  "breaker": {"failures": 5, "cooldown": "60s"}},
            "f": {"kind": "finish", "depends_on": ["a"]},
        }}))
        .unwrap_err();
        assert!(
            e.iter()
                .any(|m| m.contains("unknown field") || m.contains("remote-effect")),
            "{e:?}"
        );
    }

    #[test]
    fn webhook_rate_and_subscribe_window_validate_their_shapes() {
        // Well-formed: both parse.
        let ok = wf(json!({"name": "w", "steps": {
            "h": {"kind": "webhook", "path": "/x", "rate": "20/1s"},
            "s": {"kind": "subscribe", "server": "m", "uri": "u://v", "window": {"samples": 64}},
            "f": {"kind": "finish", "depends_on": ["h", "s"]},
        }}));
        assert!(ok.is_ok(), "{ok:?}");
        // A malformed rate is a definition error, not a startup surprise.
        for bad in ["fast", "0/1s", "5/0s", "5"] {
            let e = wf(json!({"name": "w", "steps": {
                "h": {"kind": "webhook", "path": "/x", "rate": bad},
                "f": {"kind": "finish", "depends_on": ["h"]},
            }}))
            .unwrap_err();
            assert!(
                e.iter().any(|m| m.contains("rate must be")),
                "rate {bad:?}: {e:?}"
            );
        }
        // window: bounded, object-shaped, samples-only.
        for bad in [
            json!(64),
            json!({"samples": 0}),
            json!({"samples": 300}),
            json!({"samples": 4, "mean": true}),
        ] {
            let e = wf(json!({"name": "w", "steps": {
                "s": {"kind": "subscribe", "server": "m", "uri": "u://v", "window": bad},
                "f": {"kind": "finish", "depends_on": ["s"]},
            }}))
            .unwrap_err();
            assert!(
                e.iter().any(|m| m.contains("window takes")),
                "window {bad:?}: {e:?}"
            );
        }
    }

    #[test]
    fn the_sugar_workflow_parses_hashes_and_orders() {
        let w = wf(json!({
            "name": "main",
            "steps": {
                "start": {"kind": "once"},
                "work": {"kind": "agent", "depends_on": ["start"], "instruction": "{{env.instruction}}"},
                "done": {"kind": "finish", "depends_on": ["work"], "status": "completed", "output": "{{steps.work.output}}"}
            }
        }))
        .unwrap();
        assert_eq!(w.start_steps().len(), 1);
        assert_eq!(w.topo_order(), vec!["start", "work", "done"]);
        assert_eq!(w.hash.len(), 64);
        assert!(!w.is_long_lived());
        assert!(w.armed);
        assert_eq!(
            w.step("work").unwrap().field_str("instruction"),
            Some("{{env.instruction}}")
        );
        // Same definition, same hash; a changed one differs.
        let w2 = wf(w.definition.clone()).unwrap();
        assert_eq!(w2.hash, w.hash);
        let mut d = w.definition.clone();
        d["steps"]["work"]["instruction"] = json!("other");
        assert_ne!(wf(d).unwrap().hash, w.hash);
    }

    /// Every start kind is classified, and the classification is DERIVED — so a
    /// new trigger cannot be added to the table and silently forgotten here.
    ///
    /// The three previously hand-maintained copies disagreed: the workflow
    /// method had `stream` and not `webhook`, `LONG_LIVED_STARTS` had `webhook`
    /// and not `stream`, and the capabilities manifest had neither. A
    /// webhook-only instance under the default `run_until: auto` reported ready
    /// and idle-exited out from under its own listener.
    #[test]
    fn every_start_kind_is_classified_and_only_once_manual_are_short() {
        let starts = start_kinds();
        assert_eq!(starts.len(), 11, "start kinds: {starts:?}");
        for k in &starts {
            assert_eq!(
                is_long_lived_start(k),
                !ONE_SHOT_STARTS.contains(k),
                "{k} classified inconsistently"
            );
        }
        // The two regressions, named so a revert is loud.
        assert!(is_long_lived_start("webhook"), "a listener keeps us alive");
        assert!(is_long_lived_start("stream"), "a consumer keeps us alive");
        // A join polls a stream and sweeps its own window every tick, so it
        // keeps the daemon alive exactly as its `stream` sibling does.
        assert!(is_long_lived_start("correlate"), "a join keeps us alive");
        assert!(!is_long_lived_start("once"));
        assert!(!is_long_lived_start("manual"));
        // A step kind is not a start kind, however plausible it sounds.
        assert!(!is_long_lived_start("wait"));
        assert!(!is_long_lived_start("nonsense"));
    }

    /// The start fields that parsed and did nothing — `schedule.tz` most
    /// dangerously, a cron the operator believed local running in UTC — are
    /// not in the catalogue, so a document naming one meets the same refusal
    /// as any misspelling: the error for each reads exactly as the error for a
    /// made-up field does, with nothing that knows the name it once had.
    #[test]
    fn fields_nothing_reads_are_unknown_like_any_other() {
        let refusal = |kind: &str, base: Value, field: &str| -> String {
            let mut start = base;
            start["kind"] = json!(kind);
            start[field] = json!(true);
            let e = wf(json!({"name": "w", "steps": {
                "s": start,
                "a": {"kind": "noop", "depends_on": ["s"]}
            }}))
            .unwrap_err();
            let mut hits: Vec<String> = e
                .into_iter()
                .filter(|m| m.contains(&format!("{field:?}")))
                .collect();
            assert_eq!(hits.len(), 1, "{kind}.{field}: {hits:?}");
            hits.remove(0)
        };
        for (kind, base, fields) in [
            (
                "schedule",
                json!({"every": "1h"}),
                &["tz", "jitter", "catch_up"][..],
            ),
            (
                "subscribe",
                json!({"server": "s", "uri": "x://y"}),
                &["coalesce", "deliver", "on_no_listener"][..],
            ),
            ("signal", json!({"name": "go"}), &["deliver"][..]),
        ] {
            let generic = refusal(kind, base.clone(), "zz_made_up");
            for field in fields {
                assert_eq!(
                    refusal(kind, base.clone(), field),
                    generic.replace("zz_made_up", field),
                    "{kind}.{field} is refused by the generic unknown-field check"
                );
            }
        }
    }

    /// An `act_for` (RFC 0044 M4) names a typed principal and a `via`, and
    /// sits only beside starts nobody outside can fire: a schedule, a loop,
    /// the operator's `once`, and `manual`, which runs as whoever asked. A
    /// webhook, a stream, a signal, a message or an event start beside one,
    /// or a webhook wait, is refused as `act_for_trigger_not_allowed`; a
    /// device principal as `act_for_device_principal`.
    #[test]
    fn act_for_sits_beside_starts_nobody_outside_can_fire() {
        let alice = json!({"principal": {"source": "operator", "id": "alice"}, "via": "ciba"});
        let with = |start: Value, act_for: &Value| {
            wf(json!({"name": "w", "act_for": act_for, "steps": {
                "s": start,
                "f": {"kind": "finish", "depends_on": ["s"]}
            }}))
        };
        for start in [
            json!({"kind": "schedule", "every": "1h"}),
            json!({"kind": "loop"}),
            json!({"kind": "once"}),
            json!({"kind": "manual"}),
        ] {
            let w = with(start.clone(), &alice).unwrap_or_else(|e| panic!("{start}: {e:?}"));
            let a = w.act_for.expect("parsed");
            assert_eq!(a.principal.id.as_deref(), Some("alice"));
            assert_eq!(a.via, crate::config::settings::delegation::Via::Ciba);
        }
        for start in [
            json!({"kind": "webhook", "path": "/h", "auth": {"none": true}}),
            json!({"kind": "signal", "name": "go"}),
            json!({"kind": "a2a"}),
            json!({"kind": "event", "on": "workflow.finished"}),
            json!({"kind": "stream", "stream": "s"}),
        ] {
            let e = with(start.clone(), &alice).unwrap_err();
            assert!(
                e.iter().any(|m| m.contains("act_for_trigger_not_allowed")),
                "{start}: {e:?}"
            );
        }
        let e = wf(json!({"name": "w", "act_for": alice, "steps": {
            "s": {"kind": "schedule", "every": "1h"},
            "h": {"kind": "wait", "depends_on": ["s"], "on": "webhook", "webhook": {"auth": {"none": true}}},
            "f": {"kind": "finish", "depends_on": ["h"]}
        }}))
        .unwrap_err();
        assert!(
            e.iter().any(|m| m.contains("act_for_trigger_not_allowed")),
            "a webhook wait: {e:?}"
        );
        let schedule = json!({"kind": "schedule", "every": "1h"});
        for (act_for, says) in [
            (
                json!({"principal": {"source": "device", "name": "laptop"}}),
                "act_for_device_principal",
            ),
            (
                json!({"principal": {"source": "oidc", "sub": "00u1"}, "via": "ciba"}),
                "an oidc principal is its issuer and sub",
            ),
            (
                json!({"principal": {"source": "operator"}, "via": "standing"}),
                "the id of the a2a.principals rule",
            ),
            (
                json!({"principal": {"source": "operator", "id": "alice"}, "via": "always"}),
                "via: ciba or standing",
            ),
            (
                json!({"principal": {"source": "operator", "id": "alice", "name": "x"}, "via": "ciba"}),
                "unknown field \"name\"",
            ),
        ] {
            let e = with(schedule.clone(), &act_for).unwrap_err();
            assert!(e.iter().any(|m| m.contains(says)), "{act_for}: {e:?}");
        }
        let oidc = json!({"principal": {"source": "oidc", "issuer": "https://idp.example", "sub": "00u1"},
                          "via": "standing"});
        assert!(with(schedule, &oidc).is_ok());
    }

    /// A schedule that could never fire is refused at load, naming why: the
    /// runtime drops a clock it cannot read, so each of these would otherwise
    /// validate and arm nothing.
    #[test]
    fn a_schedule_that_could_never_fire_is_refused() {
        let check = |clock: Value| {
            let mut start = clock;
            start["kind"] = json!("schedule");
            wf(json!({"name": "w", "steps": {
                "s": start,
                "f": {"kind": "finish", "depends_on": ["s"]}
            }}))
        };
        for ok in [
            json!({"every": "1h"}),
            json!({"at": "2h"}),
            json!({"at": "0s"}),
        ] {
            let r = check(ok.clone());
            assert!(r.is_ok(), "{ok}: {:?}", r.err());
        }
        for (bad, says) in [
            (json!({}), "needs `cron`, `every` or `at`"),
            (json!({"at": "02:00Z"}), "at must be a duration"),
            (json!({"at": 7200}), "at must be a duration"),
            (json!({"every": "banana"}), "every must be a duration"),
            (json!({"every": "1h", "at": "2h"}), "`every` takes no"),
        ] {
            let e = check(bad.clone()).unwrap_err();
            assert!(e.iter().any(|m| m.contains(says)), "{bad}: {e:?}");
        }
        // `cron` is read only where the feature compiles the parser in;
        // elsewhere it is refused naming the feature, not armed to never fire.
        #[cfg(feature = "cron")]
        {
            assert!(check(json!({"cron": "0 2 * * *"})).is_ok());
            assert!(check(json!({"cron": "0 2 * * *", "at": "1m"})).is_ok());
            for (bad, says) in [
                (
                    json!({"cron": "02:00"}),
                    "cron: cron needs exactly 5 fields",
                ),
                (
                    json!({"cron": "0 2 * * *", "every": "1h"}),
                    "`every` takes no",
                ),
            ] {
                let e = check(bad.clone()).unwrap_err();
                assert!(e.iter().any(|m| m.contains(says)), "{bad}: {e:?}");
            }
        }
        #[cfg(not(feature = "cron"))]
        {
            let e = check(json!({"cron": "0 2 * * *"})).unwrap_err();
            assert!(
                e.iter()
                    .any(|m| m.contains("require the 'cron' build feature")),
                "{e:?}"
            );
        }
    }

    // Asserts a `when: CEL parse` diagnostic, so it needs the `cel` feature.
    #[cfg(feature = "cel")]
    #[test]
    fn validation_catches_the_parse_and_graph_level_failures() {
        // Parse-level failures (reported together, before graph checks).
        let e = wf(json!({"name": "bad name", "start": "x", "steps": {
            "a": {"kind": "agent", "instruction": "x"},
            "b": {"kind": "tool", "name": "memory.get", "depends_on": ["a"], "bogus": 1},
            "c": {"kind": "foreach", "over": "{{x}}", "body": {"steps": {"i": {"kind": "noop", "depends_on": ["q"]}, "bad id": {"kind": "noop"}}}, "depends_on": ["b"]},
            "d": {"kind": "nope", "depends_on": ["a"]},
            "e": {"kind": "sleep", "duration": "5 parsecs", "depends_on": ["a"], "when": "CEL: 1 +"},
            "s": {"kind": "once", "depends_on": ["a"]}
        }}))
        .unwrap_err();
        let joined = e.join("\n");
        for needle in [
            "workflow name \"bad name\"",
            "unknown workflow field \"start\"",
            "unknown field \"bogus\"",
            "unknown kind \"nope\"",
            "sleep.duration",
            "when: CEL parse",
            "a start node cannot depend on other steps",
            "step \"bad id\": id must match",
        ] {
            assert!(joined.contains(needle), "missing {needle:?} in:\n{joined}");
        }
        // Graph-level failures.
        let e = wf(json!({"name": "g", "steps": {
            "s": {"kind": "once"},
            "b": {"kind": "noop", "depends_on": ["s", "zz"]},
            "e": {"kind": "sleep", "duration": "1s", "depends_on": ["s"], "on_error": "goto:nowhere"},
            "loop1": {"kind": "noop", "depends_on": ["loop2"]},
            "loop2": {"kind": "noop", "depends_on": ["loop1"]},
            "f": {"kind": "finish", "depends_on": ["b"]}
        }}))
        .unwrap_err();
        let joined = e.join("\n");
        for needle in [
            "depends_on names unknown step \"zz\"",
            "on_error goto names unknown step \"nowhere\"",
            "cycle among steps",
            "not reachable from any start node",
        ] {
            assert!(joined.contains(needle), "missing {needle:?} in:\n{joined}");
        }
        // Structural: no start, unreachable, cycle, no finish.
        let e = wf(json!({"name": "w", "steps": {
            "a": {"kind": "noop"},
            "b": {"kind": "noop", "depends_on": ["c"]},
            "c": {"kind": "noop", "depends_on": ["b"]}
        }}))
        .unwrap_err();
        let joined = e.join("\n");
        assert!(joined.contains("at least one start node"), "{joined}");
        assert!(joined.contains("unreachable root"), "{joined}");
        assert!(joined.contains("cycle among steps"), "{joined}");
        assert!(joined.contains("`finish` step is required"), "{joined}");
        // A workflow document carries no version: `version`, like the
        // `start`/`nodes` of no current shape, is a field nobody defines.
        for field in ["version", "start", "nodes"] {
            let mut doc = json!({"name": "w", "steps": {"s": {"kind": "once"}, "f": {"kind": "finish", "depends_on": ["s"]}}});
            doc[field] = json!(3);
            let e = wf(doc).unwrap_err();
            assert!(
                e.iter()
                    .any(|m| m == &format!("unknown workflow field {field:?}")),
                "{field}: {e:?}"
            );
        }
        // Happy path with every implemented kind referenced.
        let ok = wf(json!({"name": "w", "inputs": {"schema": {"type": "object"}}, "concurrency": {"max_runs": 2, "on_overflow": "drop"}, "limits": {"deadline": "10m", "steps": 50}, "steps": {
            "s": {"kind": "manual"},
            "t": {"kind": "mcp.tool", "server": "fs", "tool": "read", "args": {"path": "/x"}, "depends_on": ["s"], "retry": {"max": 2, "backoff": "1s"}, "timeout": "30s", "on_error": "continue"},
            "v": {"kind": "assign", "value": {"a": 1}, "writes": "x", "depends_on": ["t"], "when": "CEL: true"},
            "th": {"kind": "think", "prompt": "p", "output_schema": {"type": "object"}, "depends_on": ["v"]},
            "z": {"kind": "sleep", "duration": "1s", "depends_on": ["th"]},
            "f": {"kind": "finish", "depends_on": ["z"], "status": "completed", "output": "{{vars.x}}"}
        }}))
        .unwrap();
        assert_eq!(ok.concurrency.on_overflow, OnOverflow::Drop);
        assert_eq!(ok.limits.deadline_ms, Some(600_000));
        assert_eq!(
            ok.step("t").unwrap().retry.as_ref().unwrap().backoff_ms,
            1000
        );
        assert_eq!(ok.step("t").unwrap().on_error, OnError::Continue);
        assert_eq!(ok.step("t").unwrap().timeout_ms, Some(30_000));
        assert!(implemented_kinds().contains(&"agent"));
        assert!(workflow_schema()["$defs"]["kinds"]["a2a.send"]["implemented"] == json!(true));
        assert!(workflow_schema()["$defs"]["kinds"]["foreach"]["implemented"] == json!(true));
    }
}
