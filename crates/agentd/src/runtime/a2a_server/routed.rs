// SPDX-License-Identifier: AGPL-3.0-only
//! Routed messages (RFC 0058 §6): a core A2A message — one that carries no
//! command of agentd's — starts a workflow when an `a2a` start node's
//! `match` condition holds for it.
//!
//! The listener decides, on the loop, while the caller is still there: the
//! plain message is offered to the `match` nodes in declaration order, the
//! first whose condition holds is the route, and the caller's grants decide
//! whether it may take it — a match the principal may not run is refused
//! (`PERMISSION_DENIED`), never handed to the model instead. The route is
//! written ahead with the message, so the reactor fires exactly the node
//! chosen here, live or replayed after a restart, and the run it starts IS
//! the message's task, as a declared command's run is.

use super::commands::refusal;
use crate::a2a::Principal;
use crate::a2a::errors::{self, reason};
use crate::engine::model::{Step, Workflow};
use crate::runtime::reactor::Runtime;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Where a plain message goes: the node whose `match` held, and the start
/// node's output — what the condition read.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Route {
    pub workflow: String,
    pub node: String,
    pub input: Value,
}

impl Route {
    /// The route as the message's inbox event records it.
    pub(super) fn record(&self) -> Value {
        json!({"workflow": self.workflow, "node": self.node, "input": self.input})
    }
}

/// What a `match` condition reads of `message`, from `principal`, and what
/// the run it starts is handed: the message as the SDK parsed it (ProtoJSON),
/// its text parts joined by a newline, its first DataPart's object, its
/// metadata, and who sent it — its principal, its labels, and the `claims`
/// its issuer selected from its verified token (RFC 0058 §5).
pub(super) fn match_input(
    message: &Value,
    principal: &Principal,
    claims: &Map<String, Value>,
    transport: &str,
) -> Value {
    let parts = message["parts"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let text = parts
        .iter()
        .filter_map(|p| p.get("text").and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join("\n");
    let data = parts
        .iter()
        .find_map(|p| p.get("data"))
        .filter(|d| d.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let metadata = message
        .get("metadata")
        .filter(|m| m.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let mut caller = claims.clone();
    caller.insert("principal".into(), json!(principal.id));
    caller.insert("labels".into(), json!(principal.labels));
    // A verified WIMSE caller (RFC 0060 §6): which workload asked.
    if let Some((workload, trust_domain)) = principal.workload() {
        caller.insert("workload".into(), json!(workload));
        caller.insert("trust_domain".into(), json!(trust_domain));
    }
    json!({
        "message": message,
        "text": text,
        "data": data,
        "metadata": metadata,
        "caller": caller,
        "transport": transport,
    })
}

/// The `match` nodes, in the order a plain message is offered to them: the
/// workflows as the configuration declared them — then any created at
/// runtime, by name — and within one workflow its start nodes by id. A
/// paused workflow is offered nothing.
fn match_nodes(workflows: &BTreeMap<String, Arc<Workflow>>) -> Vec<(&Workflow, &Step)> {
    let mut ws: Vec<&Workflow> = workflows
        .values()
        .map(Arc::as_ref)
        .filter(|w| w.armed)
        .collect();
    // Stable, over a map ordered by name: undeclared ones keep that order.
    ws.sort_by_key(|w| w.declared.unwrap_or(usize::MAX));
    ws.into_iter()
        .flat_map(|w| {
            w.start_steps()
                .into_iter()
                .filter(|s| s.kind == "a2a" && s.spec.contains_key("match"))
                .map(move |s| (w, s))
        })
        .collect()
}

/// Whether a start's `roles` admit a caller of `role` — none, or an empty
/// list, admits everyone.
fn roles_admit(spec: &Map<String, Value>, role: &str) -> bool {
    spec.get("roles")
        .and_then(Value::as_array)
        .is_none_or(|roles| roles.is_empty() || roles.iter().any(|r| r.as_str() == Some(role)))
}

/// The condition of a `match` node, as it compiled at load.
fn condition(spec: &Map<String, Value>) -> &str {
    spec.get("match")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .trim_start_matches("CEL:")
        .trim()
}

/// The node a routed message's event names, while it is still one: a
/// definition replaced between the send and the firing that dropped the node
/// (or its `match`) answers `None`.
pub(crate) fn routed_node<'a>(
    workflows: &'a BTreeMap<String, Arc<Workflow>>,
    route: &Value,
) -> Option<(&'a Workflow, &'a Step)> {
    let w = workflows.get(route["workflow"].as_str()?)?;
    let s = w.steps.get(route["node"].as_str()?)?;
    (s.kind == "a2a" && s.spec.contains_key("match")).then_some((w.as_ref(), s))
}

/// The routed run's trigger payload: what the condition read, plus the
/// conversation and the task the run carries on (the task completes with
/// the run), and the message-hop depth.
pub(crate) fn routed_payload(event: &Value, route: &Value, ctx: &str) -> Value {
    let mut payload = route["input"].clone();
    if let Some(o) = payload.as_object_mut() {
        o.insert("conversation".into(), json!(ctx));
        o.insert(
            "task".into(),
            event.get("task").cloned().unwrap_or(Value::Null),
        );
        o.insert(
            "msg_depth".into(),
            event.get("msg_depth").cloned().unwrap_or(json!(0)),
        );
    }
    payload
}

impl Runtime {
    /// Route a plain message from `principal` (of `role`): the first `match`
    /// node whose roles admit the caller and whose condition holds. `Ok(None)`
    /// is no match — the message is a conversation turn, as before. A match
    /// the caller's grants do not let it run is `Err`, the refusal: never a
    /// turn instead, which would hand a request meant for deterministic work
    /// to the model.
    ///
    /// A condition that fails to evaluate — a field the message does not
    /// have, a value of the wrong type — is logged and counts as no match
    /// for that node alone.
    pub(super) fn route_plain(
        &self,
        principal: &Principal,
        message: &Value,
        role: &str,
    ) -> Result<Option<Route>, Value> {
        let nodes = match_nodes(&self.workflows);
        if nodes.is_empty() {
            return Ok(None);
        }
        let claims = match self.caller_of(Some(&principal.id), principal.session.as_deref()) {
            Value::Object(mut c) => {
                c.remove("principal");
                c
            }
            _ => Map::new(),
        };
        let input = match_input(message, principal, &claims, self.a2a_transport);
        let vars: Vec<(&str, &Value)> =
            ["message", "text", "data", "metadata", "caller", "transport"]
                .into_iter()
                .map(|k| (k, &input[k]))
                .collect();
        for (w, s) in nodes {
            if !roles_admit(&s.spec, role) {
                continue;
            }
            match crate::cel::eval_bool(condition(&s.spec), &vars) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(e) => {
                    self.log.warn(
                        "a2a.match.error",
                        json!({"workflow": w.name, "node": s.id, "principal": principal.id,
                               "err": e}),
                    );
                    continue;
                }
            }
            if !principal.may_run_workflow(&w.name) {
                self.log.info(
                    "a2a.match.refused",
                    json!({"workflow": w.name, "node": s.id, "principal": principal.id}),
                );
                return Err(refusal(
                    errors::PERMISSION_DENIED,
                    reason::PERMISSION_DENIED,
                    &format!(
                        "the message matches workflow {:?}, which is not granted to {}",
                        w.name, principal.id
                    ),
                    &[("workflow", &w.name)],
                ));
            }
            self.log.info(
                "a2a.match.routed",
                json!({"workflow": w.name, "node": s.id, "principal": principal.id}),
            );
            return Ok(Some(Route {
                workflow: w.name.clone(),
                node: s.id.clone(),
                input,
            }));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A `match` node loads only where CEL is compiled in.
    #[cfg(feature = "cel")]
    fn wf(name: &str, declared: Option<usize>, steps: Value) -> (String, Arc<Workflow>) {
        let mut w =
            crate::engine::model::parse_workflow(&json!({"name": name, "steps": steps})).unwrap();
        w.declared = declared;
        (name.to_string(), Arc::new(w))
    }

    #[cfg(feature = "cel")]
    fn start(spec: Value) -> Value {
        json!({"s": spec, "f": {"kind": "finish", "depends_on": ["s"], "status": "completed"}})
    }

    /// What the condition reads: the message as it came, its text parts
    /// joined, its FIRST DataPart's object, its metadata, and the caller —
    /// with `{}` standing in for what the message lacks, so a condition never
    /// meets a null where it expects a map.
    #[test]
    fn the_condition_reads_the_message_its_parts_and_the_caller() {
        let mut who = Principal::anonymous();
        who.id = "agent:jira".into();
        who.labels.insert("team".into(), "platform".into());
        let m = json!({"messageId": "m1", "parts": [
            {"text": "one"},
            {"data": {"invocationType": "ISSUE_ASSIGNMENT", "issue": {"key": "P-1"}}},
            {"text": "two"},
            {"data": {"second": true}},
        ], "metadata": {"tenant": "t1"}});
        let got = match_input(&m, &who, &Map::new(), "a2a");
        assert_eq!(got["message"], m);
        assert_eq!(got["text"], "one\ntwo");
        assert_eq!(got["data"]["invocationType"], "ISSUE_ASSIGNMENT");
        assert!(got["data"].get("second").is_none());
        assert_eq!(got["metadata"], json!({"tenant": "t1"}));
        assert_eq!(
            got["caller"],
            json!({"principal": "agent:jira", "labels": {"team": "platform"}})
        );
        // The claims its issuer selected sit beside them (RFC 0058 §5).
        let mut claims = Map::new();
        claims.insert("api_base".into(), json!("https://api.example/ex/1"));
        let with = match_input(&m, &who, &claims, "a2a");
        assert_eq!(
            with["caller"],
            json!({"principal": "agent:jira", "labels": {"team": "platform"},
                   "api_base": "https://api.example/ex/1"})
        );

        let bare = match_input(
            &json!({"parts": [{"text": "hi"}]}),
            &who,
            &Map::new(),
            "agui",
        );
        assert_eq!(bare["data"], json!({}));
        // The door it came in by (RFC 0059 §4.5).
        assert_eq!(got["transport"], "a2a");
        assert_eq!(bare["transport"], "agui");
        assert_eq!(bare["metadata"], json!({}));
        // A first DataPart that is no object is no object to read.
        let list = match_input(
            &json!({"parts": [{"data": [1, 2]}]}),
            &who,
            &Map::new(),
            "a2a",
        );
        assert_eq!(list["data"], json!({}));
    }

    /// Declaration order decides, not spelling: the configuration's order,
    /// then workflows created at runtime by name; a paused workflow and a
    /// node without `match` are offered nothing.
    #[test]
    #[cfg(feature = "cel")]
    fn match_nodes_come_in_declaration_order() {
        let m = |c: &str| start(json!({"kind": "a2a", "match": c}));
        let mut ws = BTreeMap::new();
        for (name, declared, steps) in [
            ("alpha", Some(2), m("true")),
            ("zulu", Some(0), m("true")),
            ("mike", Some(1), m("true")),
            ("bravo", None, m("true")),
            ("able", None, m("true")),
            (
                "cmd",
                Some(3),
                start(json!({"kind": "a2a", "command": "x.go"})),
            ),
            ("any", Some(4), start(json!({"kind": "a2a"}))),
        ] {
            let (k, w) = wf(name, declared, steps);
            ws.insert(k, w);
        }
        let (k, mut paused) = wf("paused", Some(5), m("true"));
        Arc::make_mut(&mut paused).armed = false;
        ws.insert(k, paused);
        let order: Vec<&str> = match_nodes(&ws)
            .into_iter()
            .map(|(w, _)| w.name.as_str())
            .collect();
        assert_eq!(order, ["zulu", "mike", "alpha", "able", "bravo"]);
    }

    /// A routed message's event names its node; a definition that has since
    /// dropped the node, or its `match`, routes nowhere.
    #[test]
    #[cfg(feature = "cel")]
    fn a_route_names_a_match_node_that_still_is_one() {
        let mut ws = BTreeMap::new();
        let (k, w) = wf("w", Some(0), start(json!({"kind": "a2a", "match": "true"})));
        ws.insert(k, w);
        let route = json!({"workflow": "w", "node": "s", "input": {}});
        assert!(routed_node(&ws, &route).is_some());
        assert!(routed_node(&ws, &json!({"workflow": "w", "node": "f"})).is_none());
        assert!(routed_node(&ws, &json!({"workflow": "gone", "node": "s"})).is_none());
        let (k, w) = wf(
            "w",
            Some(0),
            start(json!({"kind": "a2a", "command": "x.go"})),
        );
        ws.insert(k, w);
        assert!(routed_node(&ws, &route).is_none());

        let payload = routed_payload(
            &json!({"task": "t-1", "msg_depth": 2}),
            &json!({"input": {"text": "hi", "data": {}}}),
            "ctx",
        );
        assert_eq!(
            payload,
            json!({"text": "hi", "data": {}, "conversation": "ctx", "task": "t-1", "msg_depth": 2})
        );
    }
}
