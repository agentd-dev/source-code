// SPDX-License-Identifier: AGPL-3.0-only
//! **JSON Patch** (RFC 6902) over JSON Pointer (RFC 6901), dependency-free:
//! what a `ui.state` step's `patch` is, and what the AG-UI door sends a
//! consumer as `STATE_DELTA` (RFC 0059 §4.4).
//!
//! [`check`] holds a patch to its shape — an array of operations, each with
//! the members its `op` requires, of the types RFC 6902 gives them, a `move`
//! never into its own child — and [`apply`] applies one atomically: on any
//! failure the document is left as it was and the error names the operation
//! (`/2: …`). A member an operation does not define is ignored (RFC 6902
//! §4), as AG-UI asks.

use serde_json::{Map, Value};

/// The operations RFC 6902 defines.
pub const OPS: &[&str] = &["add", "remove", "replace", "move", "copy", "test"];

/// A JSON Pointer's reference tokens: `""` is the whole document; anything
/// else starts with `/`, and `~1`/`~0` stand for `/` and `~`.
pub fn tokens(pointer: &str) -> Result<Vec<String>, String> {
    if pointer.is_empty() {
        return Ok(Vec::new());
    }
    let Some(rest) = pointer.strip_prefix('/') else {
        return Err(format!(
            "{pointer:?} is not a JSON Pointer (it must start with \"/\")"
        ));
    };
    rest.split('/')
        .map(|t| {
            let mut out = String::with_capacity(t.len());
            let mut chars = t.chars();
            while let Some(c) = chars.next() {
                if c != '~' {
                    out.push(c);
                    continue;
                }
                match chars.next() {
                    Some('0') => out.push('~'),
                    Some('1') => out.push('/'),
                    _ => return Err(format!("{pointer:?}: \"~\" is \"~0\" or \"~1\"")),
                }
            }
            Ok(out)
        })
        .collect()
}

/// `patch`'s shape, before anything applies it: an array of operations, each
/// naming an `op` RFC 6902 defines, with its members.
pub fn check(patch: &Value) -> Result<(), String> {
    let Some(ops) = patch.as_array() else {
        return Err("a JSON Patch is an array of operations".into());
    };
    for (i, op) in ops.iter().enumerate() {
        check_op(op).map_err(|e| format!("/{i}: {e}"))?;
    }
    Ok(())
}

fn check_op(op: &Value) -> Result<(), String> {
    let Some(o) = op.as_object() else {
        return Err("an operation is an object".into());
    };
    let name = o
        .get("op")
        .and_then(Value::as_str)
        .ok_or("\"op\" is required, a string")?;
    if !OPS.contains(&name) {
        return Err(format!(
            "op {name:?} is not one RFC 6902 defines ({})",
            OPS.join(", ")
        ));
    }
    let path = o
        .get("path")
        .and_then(Value::as_str)
        .ok_or("\"path\" is required, a JSON Pointer")?;
    tokens(path)?;
    if matches!(name, "add" | "replace" | "test") && !o.contains_key("value") {
        return Err(format!("{name} needs \"value\""));
    }
    if matches!(name, "move" | "copy") {
        let from = o
            .get("from")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{name} needs \"from\", a JSON Pointer"))?;
        tokens(from)?;
        // RFC 6902 §4.4: a location cannot be moved into one of its children.
        if name == "move" && path.starts_with(from) && path[from.len()..].starts_with('/') {
            return Err(format!("move from {from:?} into its own child {path:?}"));
        }
    }
    Ok(())
}

/// `doc` with `patch` applied, or why it does not apply — and then `doc` is
/// untouched: application is atomic.
pub fn apply(doc: &Value, patch: &Value) -> Result<Value, String> {
    check(patch)?;
    let mut out = doc.clone();
    for (i, op) in patch.as_array().into_iter().flatten().enumerate() {
        apply_op(&mut out, op).map_err(|e| format!("/{i}: {e}"))?;
    }
    Ok(out)
}

fn apply_op(doc: &mut Value, op: &Value) -> Result<(), String> {
    let name = op["op"].as_str().unwrap_or_default();
    let path = op["path"].as_str().unwrap_or_default();
    match name {
        "add" => add(doc, path, op["value"].clone()),
        "remove" => remove(doc, path).map(|_| ()),
        "replace" => {
            let at = get_mut(doc, path)?;
            *at = op["value"].clone();
            Ok(())
        }
        "move" => {
            let from = op["from"].as_str().unwrap_or_default();
            if from == path {
                return get_mut(doc, from).map(|_| ());
            }
            let v = remove(doc, from)?;
            add(doc, path, v)
        }
        "copy" => {
            let from = op["from"].as_str().unwrap_or_default();
            let v = get_mut(doc, from)?.clone();
            add(doc, path, v)
        }
        "test" => {
            let at = get_mut(doc, path)?;
            if *at == op["value"] {
                Ok(())
            } else {
                Err(format!("test failed: {path:?} is {at}"))
            }
        }
        other => Err(format!("op {other:?} is not one RFC 6902 defines")),
    }
}

/// The value at `pointer`, which must exist.
fn get_mut<'a>(doc: &'a mut Value, pointer: &str) -> Result<&'a mut Value, String> {
    let mut cur = doc;
    for t in tokens(pointer)? {
        cur = match cur {
            Value::Object(o) => o
                .get_mut(&t)
                .ok_or_else(|| format!("{pointer:?}: no member {t:?}"))?,
            Value::Array(a) => {
                let i = index(&t, a.len(), false).map_err(|e| format!("{pointer:?}: {e}"))?;
                &mut a[i]
            }
            _ => {
                return Err(format!(
                    "{pointer:?}: {t:?} is inside a value that is not a container"
                ));
            }
        };
    }
    Ok(cur)
}

/// An array index token: digits without a leading zero, below `len` (or at
/// most `len`, or `-`, when `appending`).
fn index(t: &str, len: usize, appending: bool) -> Result<usize, String> {
    if appending && t == "-" {
        return Ok(len);
    }
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) || (t.len() > 1 && t.starts_with('0'))
    {
        return Err(format!("{t:?} is not an array index"));
    }
    let i: usize = t
        .parse()
        .map_err(|_| format!("{t:?} is not an array index"))?;
    let bound = if appending {
        len
    } else {
        len.saturating_sub(1)
    };
    if i > bound || (!appending && len == 0) {
        return Err(format!("index {i} is out of bounds (length {len})"));
    }
    Ok(i)
}

/// Split `pointer` into its parent and last token; `None` for the root.
fn parent_of(pointer: &str) -> Result<Option<(String, String)>, String> {
    let mut ts = tokens(pointer)?;
    let Some(last) = ts.pop() else {
        return Ok(None);
    };
    let parent: String = ts
        .iter()
        .map(|t| format!("/{}", t.replace('~', "~0").replace('/', "~1")))
        .collect();
    Ok(Some((parent, last)))
}

fn add(doc: &mut Value, pointer: &str, value: Value) -> Result<(), String> {
    let Some((parent, last)) = parent_of(pointer)? else {
        *doc = value;
        return Ok(());
    };
    match get_mut(doc, &parent)? {
        Value::Object(o) => {
            o.insert(last, value);
            Ok(())
        }
        Value::Array(a) => {
            let i = index(&last, a.len(), true).map_err(|e| format!("{pointer:?}: {e}"))?;
            a.insert(i, value);
            Ok(())
        }
        _ => Err(format!("{pointer:?}: its parent is not a container")),
    }
}

fn remove(doc: &mut Value, pointer: &str) -> Result<Value, String> {
    let Some((parent, last)) = parent_of(pointer)? else {
        // Removing the whole document leaves nothing; RFC 6902 does not
        // define it, and a state is never absent.
        return Err("the whole document cannot be removed".into());
    };
    match get_mut(doc, &parent)? {
        Value::Object(o) => o
            .remove(&last)
            .ok_or_else(|| format!("{pointer:?}: no member {last:?}")),
        Value::Array(a) => {
            let i = index(&last, a.len(), false).map_err(|e| format!("{pointer:?}: {e}"))?;
            Ok(a.remove(i))
        }
        _ => Err(format!("{pointer:?}: its parent is not a container")),
    }
}

/// The patch that turns `from` into `to`: a single whole-document `replace`
/// when they differ, else nothing. A delta a consumer can always apply,
/// for a change no finer patch was recorded for.
pub fn replace_whole(from: &Value, to: &Value) -> Vec<Value> {
    if from == to {
        return Vec::new();
    }
    let mut op = Map::new();
    op.insert("op".into(), Value::String("replace".into()));
    op.insert("path".into(), Value::String(String::new()));
    op.insert("value".into(), to.clone());
    vec![Value::Object(op)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// RFC 6902 Appendix A, the examples that apply.
    #[test]
    fn the_rfc_examples() {
        let cases = [
            (
                json!({"foo": "bar"}),
                json!([{"op": "add", "path": "/baz", "value": "qux"}]),
                json!({"baz": "qux", "foo": "bar"}),
            ),
            (
                json!({"foo": ["bar", "baz"]}),
                json!([{"op": "add", "path": "/foo/1", "value": "qux"}]),
                json!({"foo": ["bar", "qux", "baz"]}),
            ),
            (
                json!({"baz": "qux", "foo": "bar"}),
                json!([{"op": "remove", "path": "/baz"}]),
                json!({"foo": "bar"}),
            ),
            (
                json!({"foo": ["bar", "qux", "baz"]}),
                json!([{"op": "remove", "path": "/foo/1"}]),
                json!({"foo": ["bar", "baz"]}),
            ),
            (
                json!({"baz": "qux", "foo": "bar"}),
                json!([{"op": "replace", "path": "/baz", "value": "boo"}]),
                json!({"baz": "boo", "foo": "bar"}),
            ),
            (
                json!({"foo": {"bar": "baz", "waldo": "fred"}, "qux": {"corge": "grault"}}),
                json!([{"op": "move", "from": "/foo/waldo", "path": "/qux/thud"}]),
                json!({"foo": {"bar": "baz"}, "qux": {"corge": "grault", "thud": "fred"}}),
            ),
            (
                json!({"foo": ["all", "grass", "cows", "eat"]}),
                json!([{"op": "move", "from": "/foo/1", "path": "/foo/3"}]),
                json!({"foo": ["all", "cows", "eat", "grass"]}),
            ),
            (
                json!({"baz": "qux", "foo": ["a", 2, "c"]}),
                json!([{"op": "test", "path": "/baz", "value": "qux"}, {"op": "test", "path": "/foo/1", "value": 2}]),
                json!({"baz": "qux", "foo": ["a", 2, "c"]}),
            ),
            (
                json!({"foo": "bar"}),
                json!([{"op": "add", "path": "/child", "value": {"grandchild": {}}}]),
                json!({"foo": "bar", "child": {"grandchild": {}}}),
            ),
            (
                json!({"foo": "bar"}),
                json!([{"op": "add", "path": "/baz", "value": "qux", "xyz": 123}]),
                json!({"foo": "bar", "baz": "qux"}),
            ),
            (
                json!({"/": 9, "~1": 10}),
                json!([{"op": "test", "path": "/~01", "value": 10}]),
                json!({"/": 9, "~1": 10}),
            ),
            (
                json!({"foo": ["bar"]}),
                json!([{"op": "add", "path": "/foo/-", "value": ["abc", "def"]}]),
                json!({"foo": ["bar", ["abc", "def"]]}),
            ),
            (
                json!({"a": 1}),
                json!([{"op": "copy", "from": "/a", "path": "/b"}]),
                json!({"a": 1, "b": 1}),
            ),
            (
                json!({"a": 1}),
                json!([{"op": "replace", "path": "", "value": [1]}]),
                json!([1]),
            ),
        ];
        for (doc, patch, want) in cases {
            assert_eq!(apply(&doc, &patch).unwrap(), want, "{patch}");
        }
    }

    /// A patch that does not apply leaves the document as it was, and says
    /// which operation failed and why.
    #[test]
    fn a_failure_is_atomic_and_named() {
        let doc = json!({"foo": "bar"});
        for (patch, says) in [
            (
                json!([{"op": "add", "path": "/a", "value": 1}, {"op": "add", "path": "/baz/bat", "value": "qux"}]),
                "/1:",
            ),
            (
                json!([{"op": "test", "path": "/foo", "value": "x"}]),
                "test failed",
            ),
            (json!([{"op": "remove", "path": "/nope"}]), "no member"),
            (
                json!([{"op": "add", "path": "/foo/01", "value": 1}]),
                "container",
            ),
            (
                json!([{"op": "move", "from": "/foo", "path": "/foo/x"}]),
                "own child",
            ),
            (json!([{"op": "invent", "path": "/x"}]), "RFC 6902"),
            (
                json!([{"op": "add", "path": "x", "value": 1}]),
                "JSON Pointer",
            ),
            (json!([{"op": "add", "path": "/x"}]), "value"),
            (json!({"op": "add"}), "array"),
        ] {
            let e = apply(&doc, &patch).unwrap_err();
            assert!(e.contains(says), "{patch}: {e}");
        }
        let arr = json!([1, 2]);
        assert!(apply(&arr, &json!([{"op": "add", "path": "/3", "value": 0}])).is_err());
        assert!(apply(&arr, &json!([{"op": "remove", "path": "/2"}])).is_err());
        assert_eq!(
            apply(&arr, &json!([{"op": "add", "path": "/2", "value": 3}])).unwrap(),
            json!([1, 2, 3])
        );
    }

    #[test]
    fn a_whole_replacement_is_nothing_when_nothing_changed() {
        assert!(replace_whole(&json!({"a": 1}), &json!({"a": 1})).is_empty());
        let p = Value::Array(replace_whole(&json!({}), &json!({"a": 1})));
        assert_eq!(apply(&json!({}), &p).unwrap(), json!({"a": 1}));
    }
}
