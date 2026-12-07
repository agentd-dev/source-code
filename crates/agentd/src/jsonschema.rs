// SPDX-License-Identifier: AGPL-3.0-only
//! A dependency-free **JSON Schema subset validator** (draft 2020-12 vocabulary,
//! the parts tool contracts and workflow schemas actually use): `type` (single
//! or list, `integer` distinct from `number`), `properties`, `required`,
//! `additionalProperties` (bool or schema), `patternProperties` (literal-prefix
//! and `^…$` anchored-literal patterns only — no regex engine), `enum`, `const`,
//! `items` (schema), `prefixItems`, `minItems`/`maxItems`, `uniqueItems`,
//! `minimum`/`maximum`/`exclusiveMinimum`/`exclusiveMaximum`, `multipleOf`,
//! `minLength`/`maxLength`, `minProperties`/`maxProperties`, `allOf`/`anyOf`/
//! `oneOf`/`not`, `if`/`then`/`else`, `propertyNames`,
//! `unevaluatedProperties` (bool or schema, over the properties every
//! in-place applicator that held evaluated), `$ref` to `#/$defs/<name>` /
//! `#/definitions/<name>` / `#` (root), boolean schemas, `nullable` (OpenAPI
//! sugar), `default` (ignored), `format`/`pattern`/`description`/`title`/
//! `examples`/`$schema`/`$id`/`$comment` (accepted, not enforced — `pattern`
//! is checked only for the same literal shapes as `patternProperties`).
//!
//! [`validate_with`] takes a [`Resolver`] for what this subset leaves out:
//! a `$ref` to another document (`message.schema.json`), and a matcher for
//! each regex `pattern`. A schema set published as several files, with
//! patterns in it, is validated that way; the caller supplies the files and
//! a hand-written check per pattern.
//!
//! Errors are collected (not fail-fast) and name the JSON pointer of the
//! offending value, so a model or an author sees every miss at once.

use serde_json::{Map, Value};

/// Validate `value` against `schema`. `Ok(())` or every violation, each as
/// `"<pointer>: <message>"` (`<pointer>` is `/a/0/b`, or `/` for the root).
pub fn validate(schema: &Value, value: &Value) -> Result<(), Vec<String>> {
    run(
        Cx {
            root: schema,
            resolver: None,
        },
        value,
    )
}

/// What [`validate_with`] adds to [`validate`]: the documents a `$ref` may
/// name besides the schema itself, and a matcher for each regex `pattern`,
/// which this validator has no engine to run.
pub trait Resolver {
    /// The schema document an external `$ref` names — `message.schema.json`
    /// in `{"$ref": "message.schema.json"}` or
    /// `{"$ref": "message.schema.json#/$defs/id"}` — if the caller has it.
    fn document(&self, uri: &str) -> Option<&Value>;

    /// Whether `s` matches the regex `pattern`; `None` when the caller has no
    /// check for that pattern.
    fn pattern(&self, pattern: &str, s: &str) -> Option<bool>;

    /// Whether `s` is a valid `format` value; `None` (the default) when the
    /// caller does not assert that format, which then passes, as the
    /// specification's annotation-only default says.
    fn format(&self, _format: &str, _s: &str) -> Option<bool> {
        None
    }
}

/// [`validate`], with `resolver` for references to other documents and for
/// regex patterns. A reference into another document is walked in that
/// document, so its own `#/…` references resolve against it. Every regex
/// `pattern` is held to the resolver's check, and one it has no check for
/// is a violation: a caller who supplies a resolver says it enforces the
/// patterns, and a pattern skipped silently would pass anything.
pub fn validate_with(
    schema: &Value,
    value: &Value,
    resolver: &dyn Resolver,
) -> Result<(), Vec<String>> {
    run(
        Cx {
            root: schema,
            resolver: Some(resolver),
        },
        value,
    )
}

/// One violation in the JSON Schema **Basic** output format (2019-09 §12.4):
/// where in the schema the failing keyword is (`keywordLocation`, a JSON
/// pointer through every `$ref` and applicator walked to reach it), where in
/// the instance the failing value is (`instanceLocation`, `""` for the root),
/// and what is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Miss {
    pub keyword_location: String,
    pub instance_location: String,
    pub error: String,
}

impl Miss {
    fn new(keyword_location: String, instance_location: &str, error: String) -> Miss {
        Miss {
            keyword_location,
            instance_location: instance_location.to_string(),
            error,
        }
    }

    /// The one-line rendering [`validate`] reports: `"<pointer>: <message>"`.
    pub fn line(&self) -> String {
        format!("{}: {}", ptr(&self.instance_location), self.error)
    }
}

fn render(errs: &[Miss]) -> Vec<String> {
    errs.iter().map(Miss::line).collect()
}

/// [`validate`], each violation kept whole as a [`Miss`] rather than
/// rendered to a line.
pub fn validate_detailed(schema: &Value, value: &Value) -> Result<(), Vec<Miss>> {
    let cx = Cx {
        root: schema,
        resolver: None,
    };
    let mut errs = Vec::new();
    let mut depth = 0u32;
    walk(cx, cx.root, value, "", "", &mut errs, &mut depth);
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

/// [`validate_with`], each violation kept whole as a [`Miss`].
pub fn validate_detailed_with(
    schema: &Value,
    value: &Value,
    resolver: &dyn Resolver,
) -> Result<(), Vec<Miss>> {
    let cx = Cx {
        root: schema,
        resolver: Some(resolver),
    };
    let mut errs = Vec::new();
    let mut depth = 0u32;
    walk(cx, cx.root, value, "", "", &mut errs, &mut depth);
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

/// Violations as the JSON Schema Basic output unit:
/// `{"valid": false, "errors": [{keywordLocation, instanceLocation, error}]}`.
pub fn basic_output(errs: &[Miss]) -> Value {
    let errors: Vec<Value> = errs
        .iter()
        .map(|m| {
            serde_json::json!({
                "keywordLocation": m.keyword_location,
                "instanceLocation": m.instance_location,
                "error": m.error,
            })
        })
        .collect();
    serde_json::json!({"valid": false, "errors": errors})
}

fn run(cx: Cx<'_>, value: &Value) -> Result<(), Vec<String>> {
    let mut errs = Vec::new();
    let mut depth = 0u32;
    walk(cx, cx.root, value, "", "", &mut errs, &mut depth);
    if errs.is_empty() {
        Ok(())
    } else {
        Err(render(&errs))
    }
}

/// Where a walk is: the document its local `#…` references are read from,
/// and the caller's [`Resolver`], if any.
#[derive(Clone, Copy)]
struct Cx<'a> {
    root: &'a Value,
    resolver: Option<&'a dyn Resolver>,
}

impl<'a> Cx<'a> {
    /// The schema `r` names, and where to walk it: a local reference stays
    /// in this document, and one into another document moves there.
    fn resolve(self, r: &str) -> Option<(Cx<'a>, &'a Value)> {
        let doc = r.split('#').next().unwrap_or_default();
        let cx = if doc.is_empty() {
            self
        } else {
            Cx {
                root: self.resolver?.document(doc)?,
                ..self
            }
        };
        let local = &r[doc.len()..];
        resolve_ref(cx.root, if local.is_empty() { "#" } else { local }).map(|t| (cx, t))
    }
}

/// One-line rendering of a validation failure (for tool errors / logs).
pub fn explain(errs: &[String]) -> String {
    errs.join("; ")
}

/// Whether `schema` is a well-formed schema for this validator: an object or
/// a boolean, with known-typed keywords. Unknown keywords are allowed (JSON
/// Schema is open); wrong-typed known keywords are reported.
pub fn check_schema(schema: &Value) -> Result<(), Vec<String>> {
    let mut errs = Vec::new();
    check_schema_at(schema, "", &mut errs, 0);
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

const MAX_DEPTH: u32 = 160;

fn ptr(path: &str) -> &str {
    if path.is_empty() { "/" } else { path }
}

/// The properties of an object instance a schema evaluated (2020-12
/// §11.3): what `unevaluatedProperties` reads.
type Seen = std::collections::HashSet<String>;

/// Walk `value` against `schema`, recording every violation in `errs`, and
/// answer the properties this schema and its in-place applicators evaluated:
/// `properties`, `patternProperties`, `additionalProperties`, a nested
/// `unevaluatedProperties`, through `$ref`, `allOf`, the `anyOf`/`oneOf`
/// branches that held (the one a discriminator picked) and `if` with the
/// branch it chose.
fn walk(
    cx: Cx<'_>,
    schema: &Value,
    value: &Value,
    path: &str,
    kp: &str,
    errs: &mut Vec<Miss>,
    depth: &mut u32,
) -> Seen {
    if *depth > MAX_DEPTH {
        errs.push(Miss::new(
            kp.to_string(),
            path,
            format!("schema nesting exceeds {MAX_DEPTH}"),
        ));
        return Seen::new();
    }
    *depth += 1;
    let seen = walk_inner(cx, schema, value, path, kp, errs, depth);
    *depth -= 1;
    seen
}

/// Whether branch `b` cannot hold for `value` because a property `value`
/// has differs from the `const` the branch gives it (on the branch, behind
/// its `$ref`, or in an `allOf` member): settled without walking the
/// branch, which for a `oneOf` over a catalog's functions or components is
/// the difference between one walk and one per member, at every level of
/// nesting.
fn const_mismatch(cx: Cx<'_>, b: &Value, value: &Value, depth: u32) -> bool {
    let (Some(o), Value::Object(v)) = (b.as_object(), value) else {
        return false;
    };
    if depth > 8 {
        return false;
    }
    if let Some(Value::Object(props)) = o.get("properties")
        && props.iter().any(|(k, p)| {
            p.get("const")
                .is_some_and(|c| v.get(k).is_some_and(|x| x != c))
        })
    {
        return true;
    }
    if let Some(Value::String(r)) = o.get("$ref")
        && let Some((at, t)) = cx.resolve(r)
        && const_mismatch(at, t, value, depth + 1)
    {
        return true;
    }
    o.get("allOf")
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|m| const_mismatch(cx, m, value, depth + 1)))
}

/// The branches of `anyOf`/`oneOf` `subs` worth walking for `value`: all
/// of them, less those a `const` already rules out — unless that rules out
/// every one, when all are walked so the errors still explain the miss.
fn candidates(cx: Cx<'_>, subs: &[Value], value: &Value) -> Vec<usize> {
    let c: Vec<usize> = (0..subs.len())
        .filter(|i| !const_mismatch(cx, &subs[*i], value, 0))
        .collect();
    if c.is_empty() {
        (0..subs.len()).collect()
    } else {
        c
    }
}

fn walk_inner(
    cx: Cx<'_>,
    schema: &Value,
    value: &Value,
    path: &str,
    kp: &str,
    errs: &mut Vec<Miss>,
    depth: &mut u32,
) -> Seen {
    let mut seen = Seen::new();
    let s = match schema {
        Value::Bool(true) => return seen,
        Value::Bool(false) => {
            errs.push(Miss::new(
                kp.to_string(),
                path,
                "no value is allowed here".to_string(),
            ));
            return seen;
        }
        Value::Object(s) => s,
        _ => {
            errs.push(Miss::new(
                kp.to_string(),
                path,
                "invalid schema (not an object or boolean)".to_string(),
            ));
            return seen;
        }
    };
    // $ref (draft 2020-12: siblings apply too).
    if let Some(Value::String(r)) = s.get("$ref") {
        match cx.resolve(r) {
            Some((at, target)) => seen.extend(walk(
                at,
                target,
                value,
                path,
                &format!("{kp}/$ref"),
                errs,
                depth,
            )),
            None => errs.push(Miss::new(
                format!("{kp}/$ref"),
                path,
                format!("unresolvable $ref {r:?}"),
            )),
        }
    }
    // nullable sugar.
    if value.is_null() && s.get("nullable") == Some(&Value::Bool(true)) {
        return seen;
    }
    // type
    if let Some(t) = s.get("type") {
        let ok = match t {
            Value::String(t) => type_matches(t, value),
            Value::Array(ts) => ts
                .iter()
                .any(|t| t.as_str().is_some_and(|t| type_matches(t, value))),
            _ => true,
        };
        if !ok {
            errs.push(Miss::new(
                format!("{kp}/type"),
                path,
                format!("expected type {}, got {}", render_type(t), type_name(value)),
            ));
            // A type miss makes most other keywords moot; keep going only for
            // combinators so `anyOf` failures still explain themselves.
        }
    }
    // enum / const
    if let Some(Value::Array(e)) = s.get("enum")
        && !e.iter().any(|x| x == value)
    {
        errs.push(Miss::new(
            format!("{kp}/enum"),
            path,
            format!(
                "value is not one of the allowed values ({})",
                short(&Value::Array(e.clone()))
            ),
        ));
    }
    if let Some(c) = s.get("const")
        && c != value
    {
        errs.push(Miss::new(
            format!("{kp}/const"),
            path,
            format!("value must equal {}", short(c)),
        ));
    }
    // Per-type keywords.
    match value {
        Value::Object(obj) => seen.extend(object_keywords(cx, s, obj, path, kp, errs, depth)),
        Value::Array(arr) => array_keywords(cx, s, arr, path, kp, errs, depth),
        Value::String(st) => string_keywords(cx, s, st, path, kp, errs),
        Value::Number(n) => number_keywords(s, n, path, kp, errs),
        _ => {}
    }
    // Combinators.
    if let Some(Value::Array(all)) = s.get("allOf") {
        for (i, sub) in all.iter().enumerate() {
            seen.extend(walk(
                cx,
                sub,
                value,
                path,
                &format!("{kp}/allOf/{i}"),
                errs,
                depth,
            ));
        }
    }
    if let Some(Value::Array(any)) = s.get("anyOf") {
        let mut best: Option<Vec<Miss>> = None;
        let mut matched = false;
        for i in candidates(cx, any, value) {
            let mut e = Vec::new();
            let got = walk(
                cx,
                &any[i],
                value,
                path,
                &format!("{kp}/anyOf/{i}"),
                &mut e,
                depth,
            );
            if e.is_empty() {
                matched = true;
                seen.extend(got);
            } else if !matched && best.as_ref().is_none_or(|b| e.len() < b.len()) {
                best = Some(e);
            }
        }
        if !matched {
            errs.push(Miss::new(
                format!("{kp}/anyOf"),
                path,
                format!(
                    "matches none of anyOf ({})",
                    best.map(|b| render(&b).join("; ")).unwrap_or_default()
                ),
            ));
        }
    }
    // A discriminated `oneOf` (OpenAPI's `discriminator`, which A2UI's
    // catalogs carry) is walked down the one branch whose `const` the
    // value's tag names, so a miss is that branch's own errors rather than
    // the nearest of every branch's.
    let picked = s
        .get("discriminator")
        .and_then(|d| d.get("propertyName"))
        .and_then(Value::as_str)
        .zip(s.get("oneOf").and_then(Value::as_array))
        .and_then(|(prop, one)| Some((prop, one, value.get(prop)?)));
    let mut discriminated = false;
    if let Some((prop, one, tag)) = picked {
        let consts: Vec<(usize, Option<Value>)> = one
            .iter()
            .enumerate()
            .map(|(i, b)| (i, branch_const(cx, b, prop, 0)))
            .collect();
        let hits: Vec<usize> = consts
            .iter()
            .filter(|(_, c)| c.as_ref() == Some(tag))
            .map(|(i, _)| *i)
            .collect();
        match hits.as_slice() {
            [i] => {
                // The branch's annotations stand even when it fails: the
                // `oneOf` fails with it, and its own errors say why, not
                // its properties read back as unknown.
                seen.extend(walk(
                    cx,
                    &one[*i],
                    value,
                    path,
                    &format!("{kp}/oneOf/{i}"),
                    errs,
                    depth,
                ));
                discriminated = true;
            }
            [] => {
                let known: Vec<String> = consts
                    .iter()
                    .filter_map(|(_, c)| c.as_ref().map(short))
                    .collect();
                errs.push(Miss::new(
                    format!("{kp}/discriminator"),
                    path,
                    format!("{prop} {} is not one of {}", short(tag), known.join(", ")),
                ));
                discriminated = true;
            }
            _ => {}
        }
    }
    if let Some(Value::Array(one)) = s.get("oneOf").filter(|_| !discriminated) {
        let mut n = 0;
        let mut best: Option<Vec<Miss>> = None;
        let mut held = Seen::new();
        for i in candidates(cx, one, value) {
            let mut e = Vec::new();
            let got = walk(
                cx,
                &one[i],
                value,
                path,
                &format!("{kp}/oneOf/{i}"),
                &mut e,
                depth,
            );
            if e.is_empty() {
                n += 1;
                held.extend(got);
            } else if best.as_ref().is_none_or(|b| e.len() < b.len()) {
                best = Some(e);
            }
        }
        if n == 1 {
            seen.extend(held);
        } else {
            errs.push(Miss::new(
                format!("{kp}/oneOf"),
                path,
                format!(
                    "must match exactly one of oneOf (matched {n}{})",
                    if n == 0 {
                        format!(
                            "; {}",
                            best.map(|b| render(&b).join("; ")).unwrap_or_default()
                        )
                    } else {
                        String::new()
                    }
                ),
            ));
        }
    }
    if let Some(not) = s.get("not") {
        let mut e = Vec::new();
        walk(cx, not, value, path, &format!("{kp}/not"), &mut e, depth);
        if e.is_empty() {
            errs.push(Miss::new(
                format!("{kp}/not"),
                path,
                "must not match the `not` schema".to_string(),
            ));
        }
    }
    if let Some(cond) = s.get("if") {
        let mut e = Vec::new();
        let got = walk(cx, cond, value, path, &format!("{kp}/if"), &mut e, depth);
        let key = if e.is_empty() {
            seen.extend(got);
            "then"
        } else {
            "else"
        };
        if let Some(b) = s.get(key) {
            seen.extend(walk(
                cx,
                b,
                value,
                path,
                &format!("{kp}/{key}"),
                errs,
                depth,
            ));
        }
    }
    if let (Some(un), Value::Object(obj)) = (s.get("unevaluatedProperties"), value) {
        for (k, v) in obj.iter().filter(|(k, _)| !seen.contains(k.as_str())) {
            match un {
                Value::Bool(false) => errs.push(Miss::new(
                    format!("{kp}/unevaluatedProperties"),
                    path,
                    format!("unknown property {k:?}"),
                )),
                sub @ Value::Object(_) => {
                    walk(
                        cx,
                        sub,
                        v,
                        &format!("{path}/{}", escape(k)),
                        &format!("{kp}/unevaluatedProperties"),
                        errs,
                        depth,
                    );
                }
                _ => {}
            }
        }
        // Everything is evaluated now, for a schema this one sits in.
        seen.extend(obj.keys().cloned());
    }
    seen
}

/// The `const` a `oneOf` branch gives property `prop`: on the branch, behind
/// its `$ref`, or in one of its `allOf` members.
fn branch_const(cx: Cx<'_>, b: &Value, prop: &str, depth: u32) -> Option<Value> {
    if depth > 8 {
        return None;
    }
    let o = b.as_object()?;
    if let Some(c) = o
        .get("properties")
        .and_then(|p| p.get(prop))
        .and_then(|p| p.get("const"))
    {
        return Some(c.clone());
    }
    if let Some(Value::String(r)) = o.get("$ref")
        && let Some((at, t)) = cx.resolve(r)
        && let Some(c) = branch_const(at, t, prop, depth + 1)
    {
        return Some(c);
    }
    o.get("allOf")?
        .as_array()?
        .iter()
        .find_map(|m| branch_const(cx, m, prop, depth + 1))
}

/// Whether property name `k` matches the `patternProperties` pattern
/// `pat`: a literal shape here, any other through the resolver's check —
/// one it has no check for is a violation, as for `pattern`. Without a
/// resolver a regex pattern is not enforced, and matches.
fn property_pattern_matches(
    cx: Cx<'_>,
    pat: &str,
    k: &str,
    kp: &str,
    path: &str,
    errs: &mut Vec<Miss>,
) -> bool {
    if is_literal_pattern(pat) {
        return literal_pattern_matches(pat, k);
    }
    match cx.resolver.map(|r| r.pattern(pat, k)) {
        None => true,
        Some(Some(m)) => m,
        Some(None) => {
            errs.push(Miss::new(
                kp.to_string(),
                path,
                format!("no check for pattern {pat:?}"),
            ));
            false
        }
    }
}

fn object_keywords(
    cx: Cx<'_>,
    s: &Map<String, Value>,
    obj: &Map<String, Value>,
    path: &str,
    kp: &str,
    errs: &mut Vec<Miss>,
    depth: &mut u32,
) -> Seen {
    let mut seen = Seen::new();
    if let Some(Value::Array(req)) = s.get("required") {
        for r in req {
            if let Some(r) = r.as_str()
                && !obj.contains_key(r)
            {
                errs.push(Miss::new(
                    format!("{kp}/required"),
                    path,
                    format!("missing required property {r:?}"),
                ));
            }
        }
    }
    let props = s.get("properties").and_then(Value::as_object);
    let pattern_props = s.get("patternProperties").and_then(Value::as_object);
    let additional = s.get("additionalProperties");
    for (k, v) in obj {
        let child = format!("{path}/{}", escape(k));
        let mut covered = false;
        if let Some(sub) = props.and_then(|p| p.get(k)) {
            covered = true;
            seen.insert(k.clone());
            walk(
                cx,
                sub,
                v,
                &child,
                &format!("{kp}/properties/{}", escape(k)),
                errs,
                depth,
            );
        }
        if let Some(pp) = pattern_props {
            for (pat, sub) in pp {
                if property_pattern_matches(
                    cx,
                    pat,
                    k,
                    &format!("{kp}/patternProperties"),
                    path,
                    errs,
                ) {
                    covered = true;
                    seen.insert(k.clone());
                    walk(
                        cx,
                        sub,
                        v,
                        &child,
                        &format!("{kp}/patternProperties/{}", escape(pat)),
                        errs,
                        depth,
                    );
                }
            }
        }
        if !covered {
            if additional.is_some() {
                seen.insert(k.clone());
            }
            match additional {
                Some(Value::Bool(false)) => errs.push(Miss::new(
                    format!("{kp}/additionalProperties"),
                    path,
                    format!("unknown property {k:?}"),
                )),
                Some(sub @ Value::Object(_)) => {
                    walk(
                        cx,
                        sub,
                        v,
                        &child,
                        &format!("{kp}/additionalProperties"),
                        errs,
                        depth,
                    );
                }
                _ => {}
            }
        }
    }
    if let Some(names) = s.get("propertyNames") {
        for k in obj.keys() {
            walk(
                cx,
                names,
                &Value::String(k.clone()),
                &format!("{path}/{}", escape(k)),
                &format!("{kp}/propertyNames"),
                errs,
                depth,
            );
        }
    }
    if let Some(n) = s.get("minProperties").and_then(Value::as_u64)
        && (obj.len() as u64) < n
    {
        errs.push(Miss::new(
            format!("{kp}/minProperties"),
            path,
            format!("at least {n} properties required"),
        ));
    }
    if let Some(n) = s.get("maxProperties").and_then(Value::as_u64)
        && (obj.len() as u64) > n
    {
        errs.push(Miss::new(
            format!("{kp}/maxProperties"),
            path,
            format!("at most {n} properties allowed"),
        ));
    }
    if let Some(Value::Object(deps)) = s.get("dependentRequired") {
        for (k, needs) in deps {
            if obj.contains_key(k)
                && let Some(needs) = needs.as_array()
            {
                for n in needs.iter().filter_map(Value::as_str) {
                    if !obj.contains_key(n) {
                        errs.push(Miss::new(
                            format!("{kp}/dependentRequired"),
                            path,
                            format!("property {k:?} requires {n:?}"),
                        ));
                    }
                }
            }
        }
    }
    seen
}

fn array_keywords(
    cx: Cx<'_>,
    s: &Map<String, Value>,
    arr: &[Value],
    path: &str,
    kp: &str,
    errs: &mut Vec<Miss>,
    depth: &mut u32,
) {
    let prefix = s.get("prefixItems").and_then(Value::as_array);
    let items = s.get("items");
    for (i, v) in arr.iter().enumerate() {
        let child = format!("{path}/{i}");
        if let Some(p) = prefix.and_then(|p| p.get(i)) {
            walk(
                cx,
                p,
                v,
                &child,
                &format!("{kp}/prefixItems/{i}"),
                errs,
                depth,
            );
            continue;
        }
        match items {
            Some(Value::Bool(false)) if prefix.is_some() => {
                errs.push(Miss::new(
                    format!("{kp}/items"),
                    &child,
                    "no additional items allowed".to_string(),
                ));
            }
            Some(sub @ (Value::Object(_) | Value::Bool(_))) => {
                walk(cx, sub, v, &child, &format!("{kp}/items"), errs, depth);
            }
            _ => {}
        }
    }
    if let Some(n) = s.get("minItems").and_then(Value::as_u64)
        && (arr.len() as u64) < n
    {
        errs.push(Miss::new(
            format!("{kp}/minItems"),
            path,
            format!("at least {n} items required"),
        ));
    }
    if let Some(n) = s.get("maxItems").and_then(Value::as_u64)
        && (arr.len() as u64) > n
    {
        errs.push(Miss::new(
            format!("{kp}/maxItems"),
            path,
            format!("at most {n} items allowed"),
        ));
    }
    if s.get("uniqueItems") == Some(&Value::Bool(true)) {
        for i in 0..arr.len() {
            if arr[i + 1..].contains(&arr[i]) {
                errs.push(Miss::new(
                    format!("{kp}/uniqueItems"),
                    path,
                    format!("items must be unique (duplicate at {i})"),
                ));
                break;
            }
        }
    }
    if let Some(c) = s.get("contains") {
        let any = arr.iter().any(|v| {
            let mut e = Vec::new();
            walk(cx, c, v, path, &format!("{kp}/contains"), &mut e, depth);
            e.is_empty()
        });
        if !any {
            errs.push(Miss::new(
                format!("{kp}/contains"),
                path,
                "no item matches `contains`".to_string(),
            ));
        }
    }
}

fn string_keywords(
    cx: Cx<'_>,
    s: &Map<String, Value>,
    st: &str,
    path: &str,
    kp: &str,
    errs: &mut Vec<Miss>,
) {
    let len = st.chars().count() as u64;
    if let Some(n) = s.get("minLength").and_then(Value::as_u64)
        && len < n
    {
        errs.push(Miss::new(
            format!("{kp}/minLength"),
            path,
            format!("at least {n} characters required"),
        ));
    }
    if let Some(n) = s.get("maxLength").and_then(Value::as_u64)
        && len > n
    {
        errs.push(Miss::new(
            format!("{kp}/maxLength"),
            path,
            format!("at most {n} characters allowed"),
        ));
    }
    if let Some(Value::String(p)) = s.get("pattern") {
        let matched = if is_literal_pattern(p) {
            Some(literal_pattern_matches(p, st))
        } else {
            match cx.resolver {
                Some(r) => r.pattern(p, st),
                None => Some(true),
            }
        };
        match matched {
            Some(true) => {}
            Some(false) => errs.push(Miss::new(
                format!("{kp}/pattern"),
                path,
                format!("does not match pattern {p:?}"),
            )),
            None => errs.push(Miss::new(
                format!("{kp}/pattern"),
                path,
                format!("no check for pattern {p:?}"),
            )),
        }
    }
    if let Some(Value::String(f)) = s.get("format")
        && cx.resolver.and_then(|r| r.format(f, st)) == Some(false)
    {
        errs.push(Miss::new(
            format!("{kp}/format"),
            path,
            format!("is not a valid {f}"),
        ));
    }
}

fn number_keywords(
    s: &Map<String, Value>,
    n: &serde_json::Number,
    path: &str,
    kp: &str,
    errs: &mut Vec<Miss>,
) {
    let Some(x) = n.as_f64() else { return };
    let num = |k: &str| s.get(k).and_then(Value::as_f64);
    if let Some(m) = num("minimum")
        && x < m
    {
        errs.push(Miss::new(
            format!("{kp}/minimum"),
            path,
            format!("must be >= {m}"),
        ));
    }
    if let Some(m) = num("maximum")
        && x > m
    {
        errs.push(Miss::new(
            format!("{kp}/maximum"),
            path,
            format!("must be <= {m}"),
        ));
    }
    if let Some(m) = num("exclusiveMinimum")
        && x <= m
    {
        errs.push(Miss::new(
            format!("{kp}/exclusiveMinimum"),
            path,
            format!("must be > {m}"),
        ));
    }
    if let Some(m) = num("exclusiveMaximum")
        && x >= m
    {
        errs.push(Miss::new(
            format!("{kp}/exclusiveMaximum"),
            path,
            format!("must be < {m}"),
        ));
    }
    if let Some(m) = num("multipleOf")
        && m > 0.0
    {
        let q = x / m;
        if (q - q.round()).abs() > 1e-9 {
            errs.push(Miss::new(
                format!("{kp}/multipleOf"),
                path,
                format!("must be a multiple of {m}"),
            ));
        }
    }
}

fn type_matches(t: &str, v: &Value) -> bool {
    match t {
        "null" => v.is_null(),
        "boolean" => v.is_boolean(),
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "number" => v.is_number(),
        "integer" => {
            v.as_i64().is_some()
                || v.as_u64().is_some()
                || v.as_f64().is_some_and(|f| f.fract() == 0.0)
        }
        _ => true, // unknown type names are not enforced
    }
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn render_type(t: &Value) -> String {
    match t {
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("|"),
        _ => "?".into(),
    }
}

fn short(v: &Value) -> String {
    let s = v.to_string();
    if s.len() > 80 {
        let mut cut = 77;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}…", &s[..cut])
    } else {
        s
    }
}

fn escape(k: &str) -> String {
    k.replace('~', "~0").replace('/', "~1")
}

/// Resolve `#`, `#/$defs/x`, `#/definitions/x`, or any `#/a/b` pointer.
fn resolve_ref<'a>(root: &'a Value, r: &str) -> Option<&'a Value> {
    let rest = r.strip_prefix('#')?;
    if rest.is_empty() {
        return Some(root);
    }
    let mut cur = root;
    for seg in rest.trim_start_matches('/').split('/') {
        let seg = seg.replace("~1", "/").replace("~0", "~");
        cur = match cur {
            Value::Object(m) => m.get(&seg)?,
            Value::Array(a) => a.get(seg.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

/// The pattern shapes we can honour without a regex engine: an anchored
/// literal (`^foo$`), an anchored literal prefix (`^foo`), an anchored literal
/// suffix (`foo$`), a bare literal (substring), and `^.*$`/`.*` (anything). A
/// pattern with any other metacharacter is not enforced (`is_literal_pattern`
/// says so; `check_schema` warns).
fn is_literal_pattern(p: &str) -> bool {
    let core = p.trim_start_matches('^').trim_end_matches('$');
    core == ".*" || !core.chars().any(|c| ".*+?()[]{}|\\".contains(c))
}

fn literal_pattern_matches(p: &str, s: &str) -> bool {
    if !is_literal_pattern(p) {
        return true; // not enforceable ⇒ permissive
    }
    let anchored_start = p.starts_with('^');
    let anchored_end = p.ends_with('$');
    let core = p.trim_start_matches('^').trim_end_matches('$');
    if core == ".*" {
        return true;
    }
    match (anchored_start, anchored_end) {
        (true, true) => s == core,
        (true, false) => s.starts_with(core),
        (false, true) => s.ends_with(core),
        (false, false) => s.contains(core),
    }
}

fn check_schema_at(schema: &Value, path: &str, errs: &mut Vec<String>, depth: u32) {
    if depth > MAX_DEPTH {
        errs.push(format!("{}: schema nesting exceeds {MAX_DEPTH}", ptr(path)));
        return;
    }
    let s = match schema {
        Value::Bool(_) => return,
        Value::Object(s) => s,
        _ => {
            errs.push(format!(
                "{}: a schema must be an object or a boolean",
                ptr(path)
            ));
            return;
        }
    };
    let sub = |k: &str, v: &Value, errs: &mut Vec<String>| {
        check_schema_at(v, &format!("{path}/{k}"), errs, depth + 1)
    };
    for (k, v) in s {
        match k.as_str() {
            "type" => {
                let ok = match v {
                    Value::String(t) => KNOWN_TYPES.contains(&t.as_str()),
                    Value::Array(a) => a
                        .iter()
                        .all(|t| t.as_str().is_some_and(|t| KNOWN_TYPES.contains(&t))),
                    _ => false,
                };
                if !ok {
                    errs.push(format!(
                        "{}/type: must be a known type name or a list of them",
                        ptr(path)
                    ));
                }
            }
            "properties" | "patternProperties" | "$defs" | "definitions" => match v {
                Value::Object(m) => {
                    for (name, sv) in m {
                        check_schema_at(
                            sv,
                            &format!("{path}/{k}/{}", escape(name)),
                            errs,
                            depth + 1,
                        );
                    }
                }
                _ => errs.push(format!("{}/{k}: must be an object of schemas", ptr(path))),
            },
            "items" | "additionalProperties" | "not" | "if" | "then" | "else" | "contains" => {
                sub(k, v, errs)
            }
            "prefixItems" | "allOf" | "anyOf" | "oneOf" => match v {
                Value::Array(a) => {
                    for (i, sv) in a.iter().enumerate() {
                        check_schema_at(sv, &format!("{path}/{k}/{i}"), errs, depth + 1);
                    }
                }
                _ => errs.push(format!("{}/{k}: must be an array of schemas", ptr(path))),
            },
            "required" => {
                if !v.as_array().is_some_and(|a| a.iter().all(Value::is_string)) {
                    errs.push(format!(
                        "{}/required: must be an array of property names",
                        ptr(path)
                    ));
                }
            }
            "enum" => {
                if !v.is_array() {
                    errs.push(format!("{}/enum: must be an array", ptr(path)));
                }
            }
            "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum" | "multipleOf" => {
                if !v.is_number() {
                    errs.push(format!("{}/{k}: must be a number", ptr(path)));
                }
            }
            "minLength" | "maxLength" | "minItems" | "maxItems" | "minProperties"
            | "maxProperties" => {
                if v.as_u64().is_none() {
                    errs.push(format!("{}/{k}: must be a non-negative integer", ptr(path)));
                }
            }
            "pattern" => {
                if let Some(p) = v.as_str() {
                    if !is_literal_pattern(p) {
                        errs.push(format!(
                            "{}/pattern: {p:?} uses regex features this validator does not enforce (literal, ^prefix, suffix$, ^exact$ only)",
                            ptr(path)
                        ));
                    }
                } else {
                    errs.push(format!("{}/pattern: must be a string", ptr(path)));
                }
            }
            "$ref" if !v.as_str().is_some_and(|r| r.starts_with('#')) => {
                errs.push(format!(
                    "{}/$ref: only local references (`#/...`) are supported",
                    ptr(path)
                ));
            }
            _ => {}
        }
    }
}

const KNOWN_TYPES: &[&str] = &[
    "null", "boolean", "object", "array", "string", "number", "integer",
];

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ok(s: &Value, v: &Value) {
        if let Err(e) = validate(s, v) {
            panic!("expected valid, got {e:?}");
        }
    }
    fn bad(s: &Value, v: &Value) -> Vec<String> {
        validate(s, v).expect_err("expected invalid")
    }

    #[test]
    fn types_required_and_additional_properties() {
        let s = json!({
            "type": "object",
            "properties": {
                "name": {"type": "string", "minLength": 1},
                "n": {"type": "integer", "minimum": 0},
                "tags": {"type": "array", "items": {"type": "string"}, "uniqueItems": true},
                "mode": {"enum": ["a", "b"]},
                "x": {"type": ["number", "null"]}
            },
            "required": ["name"],
            "additionalProperties": false
        });
        ok(
            &s,
            &json!({"name": "k", "n": 3, "tags": ["a", "b"], "mode": "a", "x": null}),
        );
        ok(&s, &json!({"name": "k", "n": 3.0}));
        let e = bad(
            &s,
            &json!({"n": -1.5, "tags": ["a", "a"], "mode": "z", "extra": 1, "x": "s"}),
        );
        let joined = e.join("\n");
        assert!(
            joined.contains("/: missing required property \"name\""),
            "{joined}"
        );
        assert!(joined.contains("/n: expected type integer"), "{joined}");
        assert!(joined.contains("/n: must be >= 0"), "{joined}");
        assert!(joined.contains("/tags: items must be unique"), "{joined}");
        assert!(
            joined.contains("/mode: value is not one of the allowed values"),
            "{joined}"
        );
        assert!(joined.contains("/: unknown property \"extra\""), "{joined}");
        assert!(
            joined.contains("/x: expected type number|null, got string"),
            "{joined}"
        );
        // Boolean schemas.
        ok(&json!(true), &json!(42));
        assert!(!bad(&json!(false), &json!(42)).is_empty());
        // Non-object with properties keyword is fine (keyword applies to objects only).
        ok(
            &json!({"properties": {"a": {"type": "string"}}}),
            &json!("str"),
        );
    }

    #[test]
    fn combinators_refs_and_conditionals() {
        let s = json!({
            "$defs": {"pos": {"type": "integer", "exclusiveMinimum": 0}},
            "type": "object",
            "properties": {
                "id": {"$ref": "#/$defs/pos"},
                "kind": {"type": "string"},
                "v": {"oneOf": [{"type": "string"}, {"type": "integer"}]},
                "w": {"anyOf": [{"type": "string", "maxLength": 2}, {"type": "boolean"}]},
                "z": {"not": {"const": 0}},
                "self": {"$ref": "#"}
            },
            "if": {"properties": {"kind": {"const": "a"}}, "required": ["kind"]},
            "then": {"required": ["v"]},
            "else": {"required": ["w"]}
        });
        ok(&s, &json!({"id": 1, "kind": "a", "v": "x", "z": 1}));
        ok(
            &s,
            &json!({"id": 2, "kind": "b", "w": true, "self": {"id": 3, "w": "ab"}}),
        );
        let e = bad(
            &s,
            &json!({"id": 0, "kind": "a", "w": "abc", "z": 0, "self": {"id": -1, "kind": "a"}}),
        );
        let joined = e.join("\n");
        assert!(joined.contains("/id: must be > 0"), "{joined}");
        assert!(
            joined.contains("/: missing required property \"v\""),
            "{joined}"
        );
        assert!(joined.contains("/z: must not match"), "{joined}");
        assert!(joined.contains("/self/id: must be > 0"), "{joined}");
        assert!(
            joined.contains("/self: missing required property \"v\""),
            "{joined}"
        );
        let e = bad(&s, &json!({"id": 1, "kind": "b", "w": "abc"}));
        assert!(e.join("\n").contains("/w: matches none of anyOf"), "{e:?}");
        let e = bad(&s, &json!({"id": 1, "kind": "b", "w": "a", "v": 1.5}));
        assert!(
            e.join("\n")
                .contains("/v: must match exactly one of oneOf (matched 0"),
            "{e:?}"
        );
        assert!(bad(&json!({"$ref": "#/$defs/nope"}), &json!(1))[0].contains("unresolvable $ref"));
    }

    #[test]
    fn arrays_strings_numbers_and_patterns() {
        let s = json!({
            "type": "array",
            "prefixItems": [{"type": "string"}, {"type": "number"}],
            "items": {"type": "boolean"},
            "minItems": 2, "maxItems": 4,
            "contains": {"const": true}
        });
        ok(&s, &json!(["a", 1, true]));
        let e = bad(&s, &json!(["a", "b", 1, false, true]));
        let joined = e.join("\n");
        assert!(joined.contains("/1: expected type number"), "{joined}");
        assert!(joined.contains("/2: expected type boolean"), "{joined}");
        assert!(joined.contains("/: at most 4 items"), "{joined}");
        assert!(
            bad(&s, &json!(["a", 1, false]))
                .join("")
                .contains("contains")
        );
        let s = json!({"type": "string", "pattern": "^agentd/", "maxLength": 12});
        ok(&s, &json!("agentd/x"));
        assert!(bad(&s, &json!("other/x"))[0].contains("pattern"));
        assert!(bad(&s, &json!("agentd/toolongvalue"))[0].contains("at most 12"));
        // Complex regex patterns are not enforced (permissive) but flagged by check_schema.
        ok(&json!({"pattern": "^[a-z]+$"}), &json!("123"));
        assert!(
            check_schema(&json!({"pattern": "^[a-z]+$"})).unwrap_err()[0]
                .contains("regex features")
        );
        let s = json!({"type": "number", "multipleOf": 0.5, "maximum": 10, "exclusiveMaximum": 10});
        ok(&s, &json!(9.5));
        let e = bad(&s, &json!(10));
        assert!(e.iter().any(|m| m.contains("must be < 10")), "{e:?}");
        assert!(bad(&s, &json!(9.3))[0].contains("multiple of 0.5"));
        // patternProperties with a literal prefix.
        let s = json!({"type": "object", "patternProperties": {"^x-": {"type": "string"}}, "additionalProperties": false});
        ok(&s, &json!({"x-team": "ops"}));
        assert!(bad(&s, &json!({"x-team": 1}))[0].contains("/x-team: expected type string"));
        assert!(bad(&s, &json!({"team": "ops"}))[0].contains("unknown property"));
        // dependentRequired
        let s = json!({"type": "object", "dependentRequired": {"a": ["b"]}});
        ok(&s, &json!({"a": 1, "b": 2}));
        assert!(bad(&s, &json!({"a": 1}))[0].contains("requires \"b\""));
        // integer accepts 3.0
        ok(&json!({"type": "integer"}), &json!(3.0));
        assert!(!bad(&json!({"type": "integer"}), &json!(3.5)).is_empty());
    }

    #[test]
    fn schema_well_formedness() {
        assert!(check_schema(&json!({"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"]})).is_ok());
        let e = check_schema(&json!({"type": "strng", "properties": [], "required": "a", "items": 3, "minLength": -1, "$ref": "http://x"}))
            .unwrap_err();
        let joined = e.join("\n");
        assert!(joined.contains("/type: must be a known type"), "{joined}");
        assert!(
            joined.contains("/properties: must be an object"),
            "{joined}"
        );
        assert!(joined.contains("/required: must be an array"), "{joined}");
        assert!(
            joined.contains("/items: a schema must be an object or a boolean"),
            "{joined}"
        );
        assert!(
            joined.contains("/minLength: must be a non-negative integer"),
            "{joined}"
        );
        assert!(joined.contains("/$ref: only local references"), "{joined}");
        assert!(check_schema(&json!(true)).is_ok());
    }

    /// Two documents and one hand-written pattern check, as a schema set
    /// published in several files is validated.
    struct Two {
        message: Value,
    }

    impl Resolver for Two {
        fn document(&self, uri: &str) -> Option<&Value> {
            (uri == "message.schema.json").then_some(&self.message)
        }
        fn pattern(&self, pattern: &str, s: &str) -> Option<bool> {
            (pattern == "^[a-z]+$")
                .then(|| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase()))
        }
    }

    /// A reference into another document is walked there, so that
    /// document's own `#/$defs/…` resolves against it rather than against
    /// the schema that referred to it; a regex pattern is held to the
    /// resolver's check, and one it has no check for is a violation.
    #[test]
    fn references_to_other_documents_and_patterns_go_through_the_resolver() {
        let two = Two {
            message: json!({
                "type": "object",
                "required": ["id"],
                "properties": {"id": {"$ref": "#/$defs/id"}},
                "$defs": {"id": {"type": "string", "pattern": "^[a-z]+$"}}
            }),
        };
        let event = json!({
            "type": "object",
            "properties": {
                "message": {"$ref": "message.schema.json"},
                "id": {"$ref": "message.schema.json#/$defs/id"},
                "other": {"type": "string", "pattern": "^[0-9]+$"}
            },
            "$defs": {"id": {"type": "integer"}}
        });
        assert!(validate_with(&event, &json!({"message": {"id": "abc"}, "id": "x"}), &two).is_ok());
        let e = validate_with(&event, &json!({"message": {"id": "ABC"}}), &two).unwrap_err();
        assert_eq!(e, ["/message/id: does not match pattern \"^[a-z]+$\""]);
        let e = validate_with(&event, &json!({"message": {}, "id": "A"}), &two).unwrap_err();
        assert!(
            e.iter()
                .any(|m| m == "/message: missing required property \"id\""),
            "{e:?}"
        );
        assert!(
            e.iter().any(|m| m.starts_with("/id: does not match")),
            "{e:?}"
        );
        let e = validate_with(&event, &json!({"other": "12"}), &two).unwrap_err();
        assert_eq!(e, ["/other: no check for pattern \"^[0-9]+$\""]);
        // Without a resolver the other document is not there, and a regex
        // pattern is not enforced.
        let e = validate(&event, &json!({"message": {"id": "abc"}})).unwrap_err();
        assert!(
            e[0].contains("unresolvable $ref \"message.schema.json\""),
            "{e:?}"
        );
        assert!(validate(&event, &json!({"other": "x"})).is_ok());
        let e = validate_with(&json!({"$ref": "nope.schema.json"}), &json!(1), &two).unwrap_err();
        assert!(e[0].contains("unresolvable $ref"), "{e:?}");
    }

    /// `unevaluatedProperties` sees what every in-place applicator that held
    /// evaluated — `allOf`, the matching `oneOf` branch, `$ref` — and no more;
    /// `propertyNames` holds each key; a regex `patternProperties` and a
    /// `format` go through the resolver.
    #[test]
    fn unevaluated_properties_property_names_and_formats() {
        let s = json!({
            "$defs": {"common": {"properties": {"id": {"type": "string"}}, "required": ["id"]}},
            "allOf": [
                {"$ref": "#/$defs/common"},
                {"oneOf": [
                    {"properties": {"kind": {"const": "a"}, "x": {"type": "number"}}, "required": ["kind"]},
                    {"properties": {"kind": {"const": "b"}, "y": {"type": "string"}}, "required": ["kind"]}
                ]}
            ],
            "unevaluatedProperties": false
        });
        ok(&s, &json!({"id": "1", "kind": "a", "x": 1}));
        ok(&s, &json!({"id": "1", "kind": "b", "y": "s"}));
        // `y` belongs to the branch that did not match.
        let e = bad(&s, &json!({"id": "1", "kind": "a", "y": "s"}));
        assert_eq!(e, ["/: unknown property \"y\""]);
        let e = bad(&s, &json!({"id": "1", "kind": "a", "z": 1}));
        assert_eq!(e, ["/: unknown property \"z\""]);
        // A nested unevaluatedProperties evaluates everything below it.
        let open =
            json!({"allOf": [{"unevaluatedProperties": true}], "unevaluatedProperties": false});
        ok(&open, &json!({"q": 1}));
        let names = json!({"propertyNames": {"not": {"pattern": "^@"}}});
        ok(&names, &json!({"a": 1}));
        let e = bad(&names, &json!({"@a": 1}));
        assert!(e[0].starts_with("/@a: must not match"), "{e:?}");

        struct Rx;
        impl Resolver for Rx {
            fn document(&self, _: &str) -> Option<&Value> {
                None
            }
            fn pattern(&self, p: &str, s: &str) -> Option<bool> {
                (p == "^[a-z][a-z0-9]*$").then(|| {
                    s.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                        && s.chars()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                })
            }
            fn format(&self, f: &str, s: &str) -> Option<bool> {
                (f == "uri").then(|| s.contains(':'))
            }
        }
        let pp = json!({
            "patternProperties": {"^[a-z][a-z0-9]*$": {"type": "integer"}},
            "additionalProperties": false,
            "properties": {"Url": {"type": "string", "format": "uri"}}
        });
        assert!(validate_with(&pp, &json!({"a1": 1, "Url": "https://x"}), &Rx).is_ok());
        let e = validate_with(&pp, &json!({"A": 1}), &Rx).unwrap_err();
        assert_eq!(e, ["/: unknown property \"A\""]);
        let e = validate_with(&pp, &json!({"a": "s", "Url": "nope"}), &Rx).unwrap_err();
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(e.iter().any(|m| m == "/Url: is not a valid uri"), "{e:?}");
        // No resolver: the regex pattern and the format are not enforced.
        assert!(validate(&pp, &json!({"A": 1})).is_ok());
        assert!(validate(&json!({"format": "uri"}), &json!("nope")).is_ok());
        let unchecked = json!({"patternProperties": {"^x+$": {}}, "additionalProperties": false});
        let e = validate_with(&unchecked, &json!({"xx": 1}), &Rx).unwrap_err();
        assert!(
            e.iter().any(|m| m.contains("no check for pattern")),
            "{e:?}"
        );
    }

    #[test]
    fn basic_output_names_the_keyword_and_the_instance() {
        let s = json!({
            "$defs": {"who": {"type": "string", "minLength": 2}},
            "type": "object",
            "properties": {
                "status": {"enum": ["approved", "rejected"]},
                "approver": {"$ref": "#/$defs/who"},
                "tags": {"type": "array", "items": {"type": "string"}}
            },
            "required": ["status", "approver"],
            "anyOf": [{"required": ["ticket"]}, {"required": ["note"]}]
        });
        let e = validate_detailed(
            &s,
            &json!({"status": "maybe", "approver": "a", "tags": [1]}),
        )
        .unwrap_err();
        let has = |k: &str, i: &str| {
            e.iter()
                .any(|m| m.keyword_location == k && m.instance_location == i)
        };
        assert!(has("/properties/status/enum", "/status"), "{e:?}");
        assert!(
            has("/properties/approver/$ref/minLength", "/approver"),
            "{e:?}"
        );
        assert!(has("/properties/tags/items/type", "/tags/0"), "{e:?}");
        assert!(has("/anyOf", ""), "{e:?}");
        let e = validate_detailed(&s, &json!({"status": "approved", "note": 1})).unwrap_err();
        assert_eq!(e.len(), 1, "{e:?}");
        let out = basic_output(&e);
        assert_eq!(
            out,
            json!({"valid": false, "errors": [{
                "keywordLocation": "/required",
                "instanceLocation": "",
                "error": "missing required property \"approver\""
            }]})
        );
        // The line rendering is what it always was.
        assert_eq!(e[0].line(), "/: missing required property \"approver\"");
        assert!(
            validate_detailed(
                &s,
                &json!({"status": "approved", "approver": "al", "note": "x"})
            )
            .is_ok()
        );
    }
}
