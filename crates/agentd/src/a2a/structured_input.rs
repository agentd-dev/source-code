// SPDX-License-Identifier: AGPL-3.0-only
//! **A2A Structured Input** (RFC 0059 §3): a gate's answer schema, and the
//! answer, as tagged DataParts.
//!
//! The extension is the A2A project's (spec 1.0.0, experimental), at
//! [`STRUCTURED_INPUT_EXTENSION`]. Three part types, each a DataPart whose
//! `metadata[<uri>]` names its role:
//!
//! - `input_schema` (agent → client): the JSON Schema an `input-required`
//!   status asks its answer in, `mediaType: application/schema+json`, with
//!   the request's `id`. One per status message.
//! - `validation_error` (agent → client): why the last answer was refused,
//!   in the JSON Schema Basic output format.
//! - `structured_input` (client → agent): the answer, with the `id` of the
//!   request it answers.
//!
//! This module is both halves of the wire: the parts a server writes and
//! the answer it reads ([`read_answer`]), and what a client reads off a
//! peer's task ([`request_of`]) and sends back ([`reply_part`]).

use std::collections::HashMap;

use a2a_types::Part;
use serde_json::{Value, json};

pub use crate::runtime::surface::STRUCTURED_INPUT_EXTENSION;

/// The media type an `input_schema` part carries, so a client that does not
/// know the extension still sees a schema.
pub const SCHEMA_MEDIA_TYPE: &str = "application/schema+json";

/// The part types (`metadata[<uri>].type`).
pub const INPUT_SCHEMA: &str = "input_schema";
pub const VALIDATION_ERROR: &str = "validation_error";
pub const STRUCTURED_INPUT: &str = "structured_input";

/// `{<uri>: {"type": kind, "id"?: id}}`, a part's metadata.
fn tag(kind: &str, id: Option<&str>) -> HashMap<String, Value> {
    let mut inner = json!({ "type": kind });
    if let Some(id) = id {
        inner["id"] = json!(id);
    }
    HashMap::from([(STRUCTURED_INPUT_EXTENSION.to_string(), inner)])
}

/// The `input_schema` part of request `id`, asking for `schema`.
pub fn input_schema_part(schema: &Value, id: &str) -> Part {
    let mut p = Part::data(schema.clone()).with_media_type(SCHEMA_MEDIA_TYPE);
    p.metadata = Some(tag(INPUT_SCHEMA, Some(id)));
    p
}

/// The `validation_error` part: `errors` is a Basic output unit.
pub fn validation_error_part(errors: &Value) -> Part {
    let mut p = Part::data(errors.clone()).with_media_type("application/json");
    p.metadata = Some(tag(VALIDATION_ERROR, None));
    p
}

/// The `structured_input` part answering request `id` with `data`, as the
/// raw part JSON a send's `parts` takes.
pub fn reply_part(id: Option<&str>, data: &Value) -> Value {
    let mut meta = json!({ "type": STRUCTURED_INPUT });
    if let Some(id) = id {
        meta["id"] = json!(id);
    }
    json!({
        "data": data,
        "metadata": { STRUCTURED_INPUT_EXTENSION: meta },
    })
}

/// The extension's role and id on a part's metadata, if it has them.
fn role_of(meta: Option<&Value>) -> Option<(String, Option<String>)> {
    let m = meta?.get(STRUCTURED_INPUT_EXTENSION)?;
    let kind = m.get("type")?.as_str()?.to_string();
    let id = m.get("id").and_then(Value::as_str).map(str::to_string);
    Some((kind, id))
}

/// What a message says to an open input request (spec §6–§7).
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    /// No structured answer: its words answer, as a text answer always has
    /// (parsed, then validated by the gate).
    Words(String),
    /// Data that validates against the request's schema: the answer.
    Data(Value),
    /// Not an answer: the request is asked again, saying `why` in a text
    /// part, and with `errors` (a Basic output unit) as its
    /// `validation_error` part when data was validated and failed.
    Reask { why: String, errors: Option<Value> },
}

/// Read `message` (wire form) as the answer to the open request `id`,
/// whose answer must validate against `schema`.
///
/// - A `structured_input` part is the answer, and nothing else in the
///   message is. Two are refused, and so is one whose `id` names another
///   request — that one is not validated, so it carries no
///   `validation_error` (spec §6.3, §7). One without an `id` is matched by
///   the schema alone.
/// - Without one, exactly one untagged DataPart that validates is the
///   answer (§6.4). One that does not is context: the words answer if there
///   are any, else the request is asked again with the part's errors.
/// - With no DataPart at all, the words answer.
///
/// agentd's own command envelope (`data.agentd`) is a command, never an
/// answer, and the extension's agent-side parts a client echoes back are
/// neither.
pub fn read_answer(message: &Value, id: Option<&str>, schema: &Value) -> Answer {
    let parts = message.get("parts").and_then(Value::as_array);
    let mut words: Vec<String> = Vec::new();
    let mut tagged: Vec<(Option<String>, Value)> = Vec::new();
    let mut untagged: Vec<Value> = Vec::new();
    for p in parts.into_iter().flatten() {
        if let Some(t) = p.get("text").and_then(Value::as_str) {
            words.push(t.to_string());
            continue;
        }
        let Some(data) = p.get("data") else { continue };
        // An A2UI part is what a renderer reports, read beside the request
        // by the gate that waits on a surface, never an answer here.
        if crate::a2ui::is_part(p) {
            continue;
        }
        let data = crate::a2a::sdk_gaps::whole_numbers(data.clone());
        if data.get("agentd").is_some() {
            continue;
        }
        match role_of(p.get("metadata")) {
            Some((kind, pid)) if kind == STRUCTURED_INPUT => tagged.push((pid, data)),
            Some(_) => {}
            None => untagged.push(data),
        }
    }
    let words = words.join("\n");
    let invalid = |errs: Vec<crate::jsonschema::Miss>| crate::jsonschema::basic_output(&errs);
    match tagged.len() {
        0 => {}
        1 => {
            let (pid, data) = tagged.remove(0);
            if let (Some(pid), Some(want)) = (pid.as_deref(), id)
                && pid != want
            {
                return Answer::Reask {
                    why: format!(
                        "that structured_input answers request {pid:?}; the open request is {want:?}"
                    ),
                    errors: None,
                };
            }
            return match crate::jsonschema::validate_detailed(schema, &data) {
                Ok(()) => Answer::Data(data),
                Err(errs) => Answer::Reask {
                    why: "the answer does not match the requested schema".into(),
                    errors: Some(invalid(errs)),
                },
            };
        }
        n => {
            return Answer::Reask {
                why: format!("a message answers with one structured_input part, and this had {n}"),
                errors: None,
            };
        }
    }
    match untagged.len() {
        0 => Answer::Words(words),
        1 => match crate::jsonschema::validate_detailed(schema, &untagged[0]) {
            Ok(()) => Answer::Data(untagged.remove(0)),
            Err(_) if !words.trim().is_empty() => Answer::Words(words),
            Err(errs) => Answer::Reask {
                why: "the data does not match the requested schema".into(),
                errors: Some(invalid(errs)),
            },
        },
        _ if !words.trim().is_empty() => Answer::Words(words),
        n => Answer::Reask {
            why: format!("{n} data parts and no structured_input part: tag the one that answers"),
            errors: None,
        },
    }
}

/// The parts of an `input-required` status message for request `id`: the
/// question, the schema, and — on a re-ask after a refused answer — the
/// errors.
pub fn status_parts(text: &str, schema: &Value, id: &str, errors: Option<&Value>) -> Vec<Part> {
    let mut parts = vec![Part::text(text), input_schema_part(schema, id)];
    if let Some(errs) = errors {
        parts.push(validation_error_part(errs));
    }
    parts
}

/// A peer's open input request, read off its task (a `SendMessage` or
/// `GetTask` result, wire form): `{task, context, id, schema, text,
/// errors?}` while the task is `input-required` with an `input_schema` part
/// in its status message. `text` is the message's words; `errors` the
/// `validation_error` part's Basic output, when the last answer was
/// refused.
///
/// Read from the raw JSON: the typed reader blanks every document and every
/// metadata object (see [`crate::a2a::peer`]), and these are both.
pub fn request_of(reply: &Value) -> Option<Value> {
    let task = reply.get("task").unwrap_or(reply);
    if task.pointer("/status/state").and_then(Value::as_str) != Some("TASK_STATE_INPUT_REQUIRED") {
        return None;
    }
    let parts = task.pointer("/status/message/parts")?.as_array()?;
    let mut out = json!({
        "task": task.get("id").cloned().unwrap_or(Value::Null),
        "context": task.get("contextId").cloned().unwrap_or(Value::Null),
    });
    let mut words: Vec<&str> = Vec::new();
    let mut found = false;
    for p in parts {
        if let Some(t) = p.get("text").and_then(Value::as_str) {
            words.push(t);
            continue;
        }
        match role_of(p.get("metadata")) {
            Some((kind, id)) if kind == INPUT_SCHEMA && !found => {
                found = true;
                out["id"] = id.map_or(Value::Null, Value::String);
                out["schema"] = crate::a2a::sdk_gaps::whole_numbers(
                    p.get("data").cloned().unwrap_or(Value::Null),
                );
            }
            Some((kind, _)) if kind == VALIDATION_ERROR => {
                out["errors"] = p.get("data").cloned().unwrap_or(Value::Null);
            }
            _ => {}
        }
    }
    if !found {
        return None;
    }
    out["text"] = json!(words.join("\n"));
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const URI: &str = STRUCTURED_INPUT_EXTENSION;

    fn schema() -> Value {
        json!({
            "type": "object",
            "properties": {"status": {"type": "string"}, "approver": {"type": "string"}},
            "required": ["status", "approver"]
        })
    }

    fn msg(parts: Value) -> Value {
        json!({"role": "ROLE_USER", "messageId": "m-1", "parts": parts})
    }

    #[test]
    fn a_tagged_answer_with_the_open_id_is_the_answer() {
        let data = json!({"status": "approved", "approver": "alice"});
        let m = msg(json!([
            {"text": "approved"},
            {"data": data, "metadata": {URI: {"type": "structured_input", "id": "ask-1"}}}
        ]));
        assert_eq!(
            read_answer(&m, Some("ask-1"), &schema()),
            Answer::Data(data)
        );
    }

    #[test]
    fn a_tagged_answer_without_an_id_is_matched_by_the_schema() {
        let data = json!({"status": "approved", "approver": "alice"});
        let m = msg(json!([{"data": data, "metadata": {URI: {"type": "structured_input"}}}]));
        assert_eq!(
            read_answer(&m, Some("ask-1"), &schema()),
            Answer::Data(data)
        );
    }

    #[test]
    fn a_wrong_id_is_asked_again_without_a_validation_error() {
        // Valid data, but for another request: not validated, not used.
        let m = msg(json!([{
            "data": {"status": "approved", "approver": "alice"},
            "metadata": {URI: {"type": "structured_input", "id": "ask-0"}}
        }]));
        match read_answer(&m, Some("ask-1"), &schema()) {
            Answer::Reask { why, errors } => {
                assert!(why.contains("ask-0") && why.contains("ask-1"), "{why}");
                assert_eq!(errors, None);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_invalid_tagged_answer_carries_basic_output_and_the_words_do_not_answer() {
        let m = msg(json!([
            {"text": "approved"},
            {"data": {"status": "approved"}, "metadata": {URI: {"type": "structured_input", "id": "ask-1"}}}
        ]));
        match read_answer(&m, Some("ask-1"), &schema()) {
            Answer::Reask {
                errors: Some(e), ..
            } => assert_eq!(
                e,
                json!({"valid": false, "errors": [{
                    "keywordLocation": "/required",
                    "instanceLocation": "",
                    "error": "missing required property \"approver\""
                }]})
            ),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn two_tagged_answers_are_refused() {
        let part = json!({"data": {"status": "a", "approver": "b"},
                          "metadata": {URI: {"type": "structured_input"}}});
        let m = msg(json!([part.clone(), part]));
        assert!(matches!(
            read_answer(&m, None, &schema()),
            Answer::Reask { errors: None, .. }
        ));
    }

    #[test]
    fn untagged_data_answers_only_when_it_validates() {
        let good = json!({"status": "approved", "approver": "alice"});
        let m = msg(json!([{"data": good}]));
        assert_eq!(
            read_answer(&m, Some("ask-1"), &schema()),
            Answer::Data(good)
        );
        // Invalid and alone: asked again, its errors attached (§6.4 MAY).
        let m = msg(json!([{"data": {"status": "approved"}}]));
        assert!(matches!(
            read_answer(&m, Some("ask-1"), &schema()),
            Answer::Reask {
                errors: Some(_),
                ..
            }
        ));
        // Invalid beside words: context, and the words answer.
        let m = msg(json!([{"text": "approve"}, {"data": {"x": 1}}]));
        assert_eq!(
            read_answer(&m, Some("ask-1"), &schema()),
            Answer::Words("approve".into())
        );
        // No data at all: the words, as ever.
        let m = msg(json!([{"text": "yes"}]));
        assert_eq!(
            read_answer(&m, None, &schema()),
            Answer::Words("yes".into())
        );
        // A command envelope is no answer.
        let m = msg(json!([{"text": "go"}, {"data": {"agentd": {"op": "status"}}}]));
        assert_eq!(read_answer(&m, None, &schema()), Answer::Words("go".into()));
    }

    #[test]
    fn a_peers_request_is_read_off_its_task() {
        let task = json!({"task": {
            "id": "t-9", "contextId": "c-9",
            "status": {"state": "TASK_STATE_INPUT_REQUIRED", "message": {
                "role": "ROLE_AGENT", "messageId": "t-9.status.2",
                "parts": [
                    {"text": "Who approves?"},
                    {"data": schema(), "mediaType": SCHEMA_MEDIA_TYPE,
                     "metadata": {URI: {"type": "input_schema", "id": "ask-1"}}},
                    {"data": {"valid": false, "errors": []},
                     "metadata": {URI: {"type": "validation_error"}}}
                ]
            }}
        }});
        let r = request_of(&task).expect("a request");
        assert_eq!(r["task"], "t-9");
        assert_eq!(r["context"], "c-9");
        assert_eq!(r["id"], "ask-1");
        assert_eq!(r["schema"], schema());
        assert_eq!(r["text"], "Who approves?");
        assert_eq!(r["errors"]["valid"], false);
        // Working, or input-required with words alone: no request.
        let mut working = task.clone();
        working["task"]["status"]["state"] = json!("TASK_STATE_WORKING");
        assert_eq!(request_of(&working), None);
        let mut words = task;
        words["task"]["status"]["message"]["parts"] = json!([{"text": "say anything"}]);
        assert_eq!(request_of(&words), None);
    }

    #[test]
    fn the_server_parts_are_tagged_as_the_spec_writes_them() {
        let parts = status_parts("Who?", &schema(), "ask-3", Some(&json!({"valid": false})));
        assert_eq!(parts.len(), 3);
        let wire: Vec<Value> = parts
            .iter()
            .map(|p| serde_json::to_value(p).unwrap())
            .collect();
        assert_eq!(wire[1]["mediaType"], SCHEMA_MEDIA_TYPE);
        assert_eq!(
            wire[1]["metadata"][URI],
            json!({"type": "input_schema", "id": "ask-3"})
        );
        assert_eq!(
            wire[2]["metadata"][URI],
            json!({"type": "validation_error"})
        );
        assert_eq!(
            reply_part(Some("ask-3"), &json!({"a": 1}))["metadata"][URI],
            json!({"type": "structured_input", "id": "ask-3"})
        );
    }
}
