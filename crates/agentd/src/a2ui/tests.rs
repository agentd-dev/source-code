// SPDX-License-Identifier: AGPL-3.0-only
//! A2UI validation, proven on the specification's own schema test cases
//! (`tests/a2ui/vendor/cases`), then the checks a schema cannot make, the
//! refusals agentd adds, and the renderer's side of the wire.

use super::*;
use crate::jsonschema::validate_with;

fn vendor(rel: &str) -> String {
    format!("{}/tests/a2ui/vendor/{rel}", env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(vendor(rel)).expect(rel)).expect(rel)
}

/// Every case of every suite the specification ships, run as its
/// `run_tests.py` runs it: the suite's schema, with `catalog.json` bound to
/// the basic catalog or the suite's own.
#[test]
fn the_specification_schema_test_cases_pass() {
    let d = docs();
    let mut ran = 0;
    let mut failed = Vec::new();
    let mut names: Vec<_> = std::fs::read_dir(vendor("cases"))
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().to_string()))
        .filter(|n| n.ends_with(".json") && n != "testing_catalog.json")
        .collect();
    names.sort();
    for name in names {
        let suite = read(&format!("cases/{name}"));
        let schema = match suite["schema"].as_str().unwrap_or("agent_to_renderer.json") {
            "agent_to_renderer.json" => &d.agent_to_renderer,
            "renderer_to_agent.json" => &d.renderer_to_agent,
            "catalog_definition.json" => &d.catalog_definition,
            "agent_capabilities.json" => &d.agent_capabilities,
            other => panic!("{name}: unknown schema {other}"),
        };
        let catalog = match suite["catalog"].as_str() {
            Some(c) => read(&format!("cases/{c}")),
            None => basic_catalog().doc.clone(),
        };
        for t in suite["tests"].as_array().unwrap() {
            ran += 1;
            let got = validate_with(schema, &t["data"], &Resolve { catalog: &catalog });
            if got.is_ok() != t["valid"].as_bool().unwrap() {
                failed.push(format!(
                    "{name}: {} (want valid={}, got {got:?})",
                    t["description"], t["valid"]
                ));
            }
        }
    }
    assert!(ran > 150, "ran {ran} cases");
    assert!(
        failed.is_empty(),
        "{} of {ran} failed:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

/// The contact form the specification walks through: its messages, one
/// per line, paint a surface agentd accepts.
#[test]
fn the_specification_contact_form_is_a_surface_agentd_sends() {
    let text = std::fs::read_to_string(vendor("cases/contact_form_example.jsonl")).unwrap();
    let msgs: Vec<Value> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let (last, paint) = msgs.split_last().unwrap();
    assert!(last.get("deleteSurface").is_some());
    let mut known = Surfaces::new();
    let cats = Catalogs::basic();
    check(&cats, &[BASIC_CATALOG_ID.into()], paint, &mut known)
        .unwrap_or_else(|e| panic!("{}", explain(&e)));
    let s = known.values().next().expect("one surface").clone();
    assert!(s.components.contains_key("root"));
    // Its snapshot is one createSurface that holds against the schema too.
    let snap = s.snapshot();
    let mut fresh = Surfaces::new();
    check(&cats, &[BASIC_CATALOG_ID.into()], &[snap], &mut fresh)
        .unwrap_or_else(|e| panic!("{}", explain(&e)));
    assert_eq!(fresh, known);
    check(
        &cats,
        &[BASIC_CATALOG_ID.into()],
        std::slice::from_ref(last),
        &mut known,
    )
    .unwrap();
    assert!(known.is_empty());
}

fn basic() -> Vec<String> {
    vec![BASIC_CATALOG_ID.to_string()]
}

fn create(sid: &str, components: Value) -> Value {
    json!({"version": "1.0", "createSurface": {"surfaceId": sid, "catalogId": BASIC_CATALOG_ID, "components": components}})
}

fn form() -> Value {
    create(
        "order",
        json!([
            {"id": "root", "component": "Column", "children": ["qty", "send"]},
            {"id": "qty", "component": "TextField", "label": "Quantity", "value": {"@path": "/qty"}},
            {"id": "send", "component": "Button", "child": "send_t",
             "action": {"event": {"name": "submit", "context": {"qty": {"@path": "/qty"}}}}},
            {"id": "send_t", "component": "Text", "text": "Order"}
        ]),
    )
}

#[test]
fn a_form_passes_and_lands_on_the_surfaces_held() {
    let mut known = Surfaces::new();
    check(&Catalogs::basic(), &basic(), &[form()], &mut known).unwrap();
    assert_eq!(known["order"].components.len(), 4);
    assert_eq!(known["order"].catalog, BASIC_CATALOG_ID);
    // An update to it lands on the tree; a data update on the model.
    let up = json!({"version": "1.0", "updateComponents": {"surfaceId": "order", "components": [
        {"id": "send_t", "component": "Text", "text": "Place order"}]}});
    let data = json!({"version": "1.0", "updateDataModel": {"surfaceId": "order", "path": "/qty", "value": 2}});
    check(&Catalogs::basic(), &basic(), &[up, data], &mut known).unwrap();
    assert_eq!(known["order"].components["send_t"]["text"], "Place order");
    assert_eq!(known["order"].data, json!({"qty": 2}));
    let del = json!({"version": "1.0", "deleteSurface": {"surfaceId": "order"}});
    check(&Catalogs::basic(), &basic(), &[del], &mut known).unwrap();
    assert!(known.is_empty());
}

fn problems(msgs: &[Value]) -> Vec<Problem> {
    let mut known = Surfaces::new();
    let e = check(&Catalogs::basic(), &basic(), msgs, &mut known).unwrap_err();
    assert!(known.is_empty(), "nothing applies when anything fails");
    e
}

#[test]
fn the_schema_misses_are_a2ui_errors_with_their_path() {
    // A Button without its action: the Button's own miss, not the nearest
    // of every component's.
    let e = problems(&[create(
        "s",
        json!([{"id": "root", "component": "Button", "child": "t"},
               {"id": "t", "component": "Text", "text": "x"}]),
    )]);
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(e[0].code, VALIDATION_FAILED);
    assert_eq!(e[0].surface_id, "s");
    assert_eq!(e[0].path, "/0/createSurface/components/0");
    assert!(e[0].message.contains("\"action\""), "{e:?}");
    assert_eq!(
        e[0].to_json(),
        json!({"code": "VALIDATION_FAILED", "surfaceId": "s", "path": "/0/createSurface/components/0", "message": e[0].message})
    );
    // A component the catalog does not define.
    let e = problems(&[create(
        "s",
        json!([{"id": "root", "component": "Carousel"}]),
    )]);
    assert!(e[0].message.contains("\"Carousel\" is not one of"), "{e:?}");
    // A property no component has.
    let e = problems(&[create(
        "s",
        json!([{"id": "root", "component": "Text", "text": "x", "colour": "red"}]),
    )]);
    assert!(
        e[0].message.contains("unknown property \"colour\""),
        "{e:?}"
    );
    // Not a message at all; the wrong version.
    let e = problems(&[json!({"version": "1.0", "paint": {}})]);
    assert!(e[0].message.contains("createSurface"), "{e:?}");
    let e = problems(&[
        json!({"version": "0.9", "createSurface": {"surfaceId": "s", "catalogId": BASIC_CATALOG_ID}}),
    ]);
    assert_eq!(e[0].path, "/0/version", "{e:?}");
}

#[test]
fn the_structure_a_schema_cannot_check_is_checked() {
    // No root.
    let e = problems(&[create(
        "s",
        json!([{"id": "a", "component": "Text", "text": "x"}]),
    )]);
    assert!(e[0].message.contains("\"root\""), "{e:?}");
    // A child that is not there; a template that is not there.
    let e = problems(&[create(
        "s",
        json!([{"id": "root", "component": "Column", "children": ["a", "ghost"]},
               {"id": "a", "component": "List", "children": {"componentId": "tpl", "path": "/items"}}]),
    )]);
    let paths: Vec<&str> = e.iter().map(|p| p.path.as_str()).collect();
    assert!(paths.contains(&"/components/root/children/1"), "{e:?}");
    assert!(
        paths.contains(&"/components/a/children/componentId"),
        "{e:?}"
    );
    // The same id twice in one list.
    let e = problems(&[create(
        "s",
        json!([{"id": "root", "component": "Text", "text": "x"},
               {"id": "root", "component": "Text", "text": "y"}]),
    )]);
    assert!(e[0].message.contains("appears twice"), "{e:?}");
    // A cycle.
    let e = problems(&[create(
        "s",
        json!([{"id": "root", "component": "Card", "child": "a"},
               {"id": "a", "component": "Card", "child": "root"}]),
    )]);
    assert!(e[0].message.contains("contains itself"), "{e:?}");
    // A tab's child is a reference too.
    let e = problems(&[create(
        "s",
        json!([{"id": "root", "component": "Tabs", "tabs": [{"title": "One", "child": "nope"}]}]),
    )]);
    assert_eq!(e[0].path, "/components/root/tabs/0/child", "{e:?}");
}

#[test]
fn surfaces_are_created_once_and_updated_only_once_created() {
    let mut known = Surfaces::new();
    let cats = Catalogs::basic();
    check(&cats, &basic(), &[form()], &mut known).unwrap();
    let e = check(&cats, &basic(), &[form()], &mut known).unwrap_err();
    assert!(e[0].message.contains("already exists"), "{e:?}");
    let e = check(
        &cats,
        &basic(),
        &[json!({"version": "1.0", "updateComponents": {"surfaceId": "other", "components": [{"id": "root", "component": "Text", "text": "x"}]}})],
        &mut known,
    )
    .unwrap_err();
    assert!(e[0].message.contains("createSurface it first"), "{e:?}");
    // A catalog the renderer did not offer; a surface with none.
    let e = check(&cats, &[], &[form()], &mut Surfaces::new()).unwrap_err();
    assert!(
        e[0].message.contains("not one this renderer takes"),
        "{e:?}"
    );
    let e = check(
        &cats,
        &basic(),
        &[json!({"version": "1.0", "createSurface": {"surfaceId": "x"}})],
        &mut Surfaces::new(),
    )
    .unwrap_err();
    assert!(e[0].message.contains("set catalogId"), "{e:?}");
}

#[test]
fn agentd_refuses_urls_a_renderer_should_not_open() {
    let open = |url: &str| {
        create(
            "s",
            json!([{"id": "root", "component": "Button", "child": "t",
                    "action": {"functionCall": {"@call": "openUrl", "args": {"url": url}}}},
                   {"id": "t", "component": "Text", "text": "Go"}]),
        )
    };
    let mut known = Surfaces::new();
    check(
        &Catalogs::basic(),
        &basic(),
        &[open("https://agentd.dev")],
        &mut known,
    )
    .unwrap();
    for bad in [
        "javascript:alert(1)",
        "file:///etc/passwd",
        "data:text/html,x",
    ] {
        let e = problems(&[open(bad)]);
        assert!(
            e.iter()
                .any(|p| p.message.contains("only http:// and https://")),
            "{bad}: {e:?}"
        );
        assert!(e.iter().any(|p| p.path.ends_with("/args/url")), "{e:?}");
    }
    let e = problems(&[create(
        "s",
        json!([{"id": "root", "component": "Image", "url": "//cdn.example/x.png"}]),
    )]);
    assert!(e[0].message.contains("scheme-relative"), "{e:?}");
    assert_eq!(e[0].path, "/0/createSurface/components/0/url");
}

#[test]
fn composition_rules_of_a_catalog_hold() {
    let doc = json!({
        "catalogId": "https://example.com/brand.json",
        "protocolVersion": "1.0",
        "instructions": "Use Panel for everything.",
        "components": {
            "Panel": {"type": "object", "allowedParents": ["Surface"], "allowedChildren": ["Label"],
                      "properties": {"component": {"const": "Panel"},
                                     "children": {"$ref": "common_types.json#/$defs/ChildList"}},
                      "required": ["component"]},
            "Label": {"type": "object", "allowedParents": ["Panel"],
                      "properties": {"component": {"const": "Label"},
                                     "text": {"$ref": "common_types.json#/$defs/DynamicString"}},
                      "required": ["component", "text"]}
        }
    });
    let dir = std::env::temp_dir().join(format!("a2ui-cat-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("brand.json"), doc.to_string()).unwrap();
    let cats = Catalogs::load(&["brand.json".into()], Some(&dir)).unwrap();
    assert_eq!(
        cats.ids(),
        [BASIC_CATALOG_ID, "https://example.com/brand.json"]
    );
    let c = cats.get("https://example.com/brand.json").unwrap();
    assert!(tool_description(&[c]).contains("Use Panel for everything."));
    assert!(tool_description(&[c]).contains("components Label, Panel"));
    let off = vec!["https://example.com/brand.json".to_string()];
    let mk = |comps: Value| json!({"version": "1.0", "createSurface": {"surfaceId": "b", "catalogId": "https://example.com/brand.json", "components": comps}});
    check(
        &cats,
        &off,
        &[mk(
            json!([{"id": "root", "component": "Panel", "children": ["l"]},
                    {"id": "l", "component": "Label", "text": "hi"}]),
        )],
        &mut Surfaces::new(),
    )
    .unwrap();
    let e = check(
        &cats,
        &off,
        &[mk(
            json!([{"id": "root", "component": "Label", "text": "hi"}]),
        )],
        &mut Surfaces::new(),
    )
    .unwrap_err();
    assert_eq!(e[0].code, UNALLOWED_PARENT, "{e:?}");
    let e = check(
        &cats,
        &off,
        &[mk(
            json!([{"id": "root", "component": "Panel", "children": ["p"]},
                    {"id": "p", "component": "Panel"}]),
        )],
        &mut Surfaces::new(),
    )
    .unwrap_err();
    let codes: BTreeSet<&str> = e.iter().map(|p| p.code).collect();
    assert!(
        codes.contains(UNALLOWED_PARENT) && codes.contains(UNALLOWED_CHILD),
        "{e:?}"
    );
    // A catalog file that is no catalog, an old one, a duplicate id.
    std::fs::write(
        dir.join("old.json"),
        json!({"catalogId": "x", "components": {"A": {"type": "object"}}}).to_string(),
    )
    .unwrap();
    std::fs::write(dir.join("dup.json"), json!({"catalogId": BASIC_CATALOG_ID, "protocolVersion": "1.0", "components": {"A": {"type": "object"}}}).to_string()).unwrap();
    std::fs::write(dir.join("bad.json"), json!({"components": {}}).to_string()).unwrap();
    let e = Catalogs::load(
        &[
            "old.json".into(),
            "dup.json".into(),
            "bad.json".into(),
            "gone.json".into(),
        ],
        Some(&dir),
    )
    .unwrap_err();
    assert_eq!(e.len(), 4, "{e:?}");
    assert!(e[0].contains("0.9"), "{e:?}");
    assert!(e[1].contains("already held"), "{e:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_renderer_says_what_it_takes_per_message() {
    let caps = json!({"1.0": {"supportedCatalogIds": [BASIC_CATALOG_ID, "https://other/x.json"]}});
    let m = json!({"parts": [{"text": "hi"}], "metadata": {CAPABILITIES: caps}});
    let got = renderer_catalogs(&m).unwrap();
    assert_eq!(Catalogs::basic().offered(&got), basic());
    // From a DataPart's metadata when the message has none.
    let m = json!({"parts": [{"data": {}, "metadata": {CAPABILITIES: caps}}]});
    assert!(renderer_catalogs(&m).is_some());
    // Another version's entry offers nothing; no entry offers nothing.
    let m = json!({"parts": [], "metadata": {CAPABILITIES: {"0.9": {"supportedCatalogIds": [BASIC_CATALOG_ID]}}}});
    assert_eq!(renderer_catalogs(&m), None);
    assert_eq!(renderer_catalogs(&json!({"parts": []})), None);
    // The validator agrees with the schema about what we read.
    assert!(
        validate_with(
            &docs().renderer_capabilities,
            &caps,
            &Resolve {
                catalog: &json!({})
            }
        )
        .is_ok()
    );
}

#[test]
fn actions_and_calls_come_back_as_dataparts() {
    let action = json!({"version": "1.0", "action": {"name": "submit", "surfaceId": "order",
        "sourceComponentId": "send", "timestamp": "2026-12-06T10:00:00Z", "context": {"qty": 2}}});
    // Both spellings of the media type; a list, or one message.
    for p in [
        json!({"data": [action], "metadata": {"mimeType": MIME_TYPE}}),
        json!({"data": action, "mediaType": MIME_TYPE}),
    ] {
        let m = json!({"parts": [p]});
        assert_eq!(action_of(&m).unwrap()["name"], "submit");
    }
    // A plain DataPart is not one; an invalid action is an error, not an action.
    assert!(action_of(&json!({"parts": [{"data": [action]}]})).is_none());
    let bad = json!({"parts": [part_json(&[json!({"version": "1.0", "action": {"name": "x"}})])]});
    assert!(inbound(&bad)[0].is_err());
    assert!(action_of(&bad).is_none());
    // A whole number a protobuf peer sent back as 2.0 is 2.
    let floaty = json!({"parts": [part_json(&[json!({"version": "1.0", "action": {"name": "submit", "surfaceId": "order",
        "sourceComponentId": "send", "timestamp": "2026-12-06T10:00:00Z", "context": {"qty": 2.0}}})])]});
    assert_eq!(action_of(&floaty).unwrap()["context"]["qty"], json!(2));
    assert_eq!(
        words_of(&action).unwrap(),
        format!("A2UI user action:\n{}", action["action"])
    );
    let call = json!({"version": "1.0", "callAgentFunction": {"surfaceId": "s", "functionCallId": "f1",
        "callFunction": {"@call": "lookup", "args": {}}}});
    let answer = unknown_function(&call["callAgentFunction"]);
    assert_eq!(answer["agentFunctionResponse"]["functionCallId"], "f1");
    assert_eq!(
        answer["agentFunctionResponse"]["error"]["code"],
        "UNKNOWN_FUNCTION"
    );
    validate_with(
        &docs().agent_to_renderer,
        &answer,
        &Resolve {
            catalog: &basic_catalog().doc,
        },
    )
    .unwrap();
    assert!(words_of(&call).is_none());
    // The action a gate waits for holds against its schema.
    crate::jsonschema::validate(&action_schema("order"), &action["action"]).unwrap();
    assert!(crate::jsonschema::validate(&action_schema("other"), &action["action"]).is_err());
}

#[test]
fn the_part_carries_both_media_type_spellings() {
    let p = part_json(&[form()]);
    assert_eq!(p["mediaType"], MIME_TYPE);
    assert_eq!(p["metadata"]["mimeType"], MIME_TYPE);
    assert!(p["data"].is_array());
    assert!(is_part(&p));
}

#[test]
fn an_agui_context_entry_offers_a_catalog_agentd_holds() {
    let cats = Catalogs::basic();
    let entry = |v: Value| vec![(AGUI_SCHEMA_CONTEXT.to_string(), v.to_string())];
    assert_eq!(
        agui_catalog(
            &entry(json!({"catalogId": BASIC_CATALOG_ID, "components": {}})),
            &cats
        ),
        Some(BASIC_CATALOG_ID.to_string())
    );
    assert_eq!(
        agui_catalog(
            &entry(json!({"catalogId": BASIC_CATALOG_ID, "protocolVersion": "1.0"})),
            &cats
        ),
        Some(BASIC_CATALOG_ID.to_string())
    );
    // Another version, a catalog agentd does not hold, another entry.
    assert_eq!(
        agui_catalog(
            &entry(json!({"catalogId": BASIC_CATALOG_ID, "protocolVersion": "0.9"})),
            &cats
        ),
        None
    );
    assert_eq!(
        agui_catalog(&entry(json!({"catalogId": "https://x/y.json"})), &cats),
        None
    );
    assert_eq!(
        agui_catalog(&[("page".into(), "/billing".into())], &cats),
        None
    );
}

#[test]
fn identifiers_dates_and_uris_are_read_as_the_schemas_mean() {
    for ok in ["a", "_x", "com_example", "é1", "ñandú"] {
        assert!(is_identifier(ok), "{ok}");
    }
    for bad in ["", "1a", "a-b", "a b", "@x"] {
        assert!(!is_identifier(bad), "{bad}");
    }
    assert!(is_date_time("2026-12-06T10:00:00Z"));
    assert!(is_date_time("2026-12-06T10:00:00.123+02:00"));
    assert!(!is_date_time("2026-12-06 10:00"));
    assert!(!is_date_time("yesterday"));
    assert!(is_date("2026-02-28") && !is_date("2026-13-01"));
    assert!(is_uri("https://a.b/c") && is_uri("mailto:x@y") && !is_uri("not a uri"));
    assert!(is_semver_ish("1.0") && is_semver_ish("1.0.2-beta") && !is_semver_ish("01.0"));
}

#[test]
fn set_pointer_writes_and_deletes() {
    let mut d = json!({});
    set_pointer(&mut d, "/a/b", json!(1));
    set_pointer(&mut d, "/list", json!([1, 2]));
    set_pointer(&mut d, "/list/2", json!(3));
    assert_eq!(d, json!({"a": {"b": 1}, "list": [1, 2, 3]}));
    set_pointer(&mut d, "/a/b", Value::Null);
    assert_eq!(d["a"], json!({}));
    set_pointer(&mut d, "/", json!({"x": 1}));
    assert_eq!(d, json!({"x": 1}));
}

#[test]
fn an_agui_action_is_a_renderer_message() {
    let fp = json!({"a2uiAction": {"userAction": {"name": "submit", "surfaceId": "qty-form", "context": {"qty": 7}}}});
    let now = crate::obs::log::rfc3339_millis(std::time::SystemTime::now());
    let a = agui_action(Some(&fp), &now).unwrap();
    let m = json!({"parts": [part_json(&[a])]});
    let got = inbound(&m);
    assert!(got[0].is_ok(), "{got:?}");
    assert!(
        words_of(got[0].as_ref().unwrap())
            .unwrap()
            .starts_with(ACTION_PREFIX)
    );
    assert!(
        agui_action(
            Some(&json!({"a2uiAction": {"userAction": {"name": "x"}}})),
            "t"
        )
        .is_none()
    );
    #[cfg(feature = "a2a")]
    {
        let mut msg = a2a_types::Message::new(a2a_types::Role::User, vec![]);
        msg.message_id = "m".into();
        let mut wire = crate::a2a::wire::message_to_wire(&msg);
        wire["parts"] = json!([m["parts"][0]]);
        let text = crate::a2a::wire::message_input(&wire).unwrap();
        assert!(text.starts_with(ACTION_PREFIX), "{text:?} from {wire}");
    }
}
