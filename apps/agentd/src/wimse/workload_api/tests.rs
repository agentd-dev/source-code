// SPDX-License-Identifier: AGPL-3.0-only
use super::mock::MockWorkloadApi;
use super::*;
use crate::wimse::identity::tests::ed_pem;
use crate::wimse::jose::Alg;
use crate::wimse::jose::tests::{RSA_JWK, key};
use crate::wimse::wit::tests::{NOW, claims, issuer, mint_with};
use serde_json::json;
use std::time::Instant;

const WAIT: Duration = Duration::from_secs(10);

/// A WIT-SVID for `id`, its key as a JWK (RSA) or PEM (Ed25519), with a
/// `jti` to tell rotations apart.
fn svid(id: &str, hint: &str, jti: &str, rsa: bool) -> WitSvid {
    let (iss, _) = issuer("td.example", Alg::Es256);
    let (key_text, cnf) = if rsa {
        (RSA_JWK.to_string(), key(Alg::Ps256))
    } else {
        ed_pem()
    };
    let mut c = claims(id, &cnf);
    c["jti"] = json!(jti);
    WitSvid {
        spiffe_id: id.into(),
        wit_svid: mint_with(&iss, &json!({"typ": "wit+jwt", "kid": "issuer-1"}), &c),
        wit_svid_key: key_text,
        hint: hint.into(),
    }
}

fn events() -> (Observer, Arc<Mutex<Vec<Event>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    (
        Arc::new(move |e: &Event| s.lock().unwrap().push(e.clone())),
        seen,
    )
}

/// Waits for the observer to be told: the client publishes a change first and
/// tells of it after, so a state that has changed says nothing about the event.
fn told(seen: &Mutex<Vec<Event>>, what: &str, f: impl Fn(&Event) -> bool, times: usize) {
    eventually(what, || {
        seen.lock().unwrap().iter().filter(|e| f(e)).count() == times
    });
}

fn eventually(what: &str, f: impl Fn() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < WAIT, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn dir() -> tempfile::TempDir {
    tempfile::Builder::new().prefix("wl").tempdir().unwrap()
}

#[test]
fn sockets_parse() {
    assert_eq!(
        parse_socket("unix:///run/spire/agent.sock").unwrap(),
        Socket::Unix("/run/spire/agent.sock".into())
    );
    assert_eq!(
        parse_socket("unix:/run/a.sock").unwrap(),
        Socket::Unix("/run/a.sock".into())
    );
    assert_eq!(
        parse_socket("tcp://127.0.0.1:8081").unwrap(),
        Socket::Tcp("127.0.0.1:8081".parse().unwrap())
    );
    for bad in [
        "unix://relative.sock",
        "tcp://localhost:8081",
        "tcp://127.0.0.1",
        "http://127.0.0.1:1",
        "/run/a.sock",
    ] {
        assert!(parse_socket(bad).is_err(), "{bad}");
    }
    assert!(socket_of(Some("unix:///a")).is_ok());
}

#[test]
fn pick_takes_the_one_the_selector_names() {
    let a = svid("spiffe://td.example/a", "internal", "1", false);
    let b = svid("spiffe://td.example/b", "external", "2", false);
    let both = [a.clone(), b.clone()];
    // One offered: taken.
    assert_eq!(
        pick(std::slice::from_ref(&a), &Selector::default())
            .unwrap()
            .spiffe_id,
        a.spiffe_id
    );
    // Two and no selector: the first, the Workload API's default SVID
    // (finding 6g: this was refused).
    assert_eq!(
        pick(&both, &Selector::default()).unwrap().spiffe_id,
        a.spiffe_id
    );
    // By SPIFFE ID, compared normalised.
    let sel = Selector {
        spiffe_id: Some("spiffe://TD.example/b".into()),
        hint: None,
    };
    assert_eq!(pick(&both, &sel).unwrap().spiffe_id, b.spiffe_id);
    // By hint.
    let sel = Selector {
        spiffe_id: None,
        hint: Some("internal".into()),
    };
    assert_eq!(pick(&both, &sel).unwrap().spiffe_id, a.spiffe_id);
    // Neither matches: refused.
    let sel = Selector {
        spiffe_id: Some("spiffe://td.example/c".into()),
        hint: None,
    };
    assert!(pick(&both, &sel).unwrap_err().contains("none is"));
    // Same ID twice, the hint decides; without it, ambiguous.
    let a2 = svid("spiffe://td.example/a", "external", "3", false);
    let same = [a.clone(), a2];
    let sel = Selector {
        spiffe_id: Some(a.spiffe_id.clone()),
        hint: None,
    };
    assert!(pick(&same, &sel).unwrap_err().contains("ambiguous"));
    let sel = Selector {
        spiffe_id: Some(a.spiffe_id.clone()),
        hint: Some("internal".into()),
    };
    assert_eq!(pick(&same, &sel).unwrap().hint, "internal");
}

#[test]
fn bundles_are_keyed_by_normalised_trust_domain() {
    let mut m = HashMap::new();
    m.insert("spiffe://TD.Example".into(), r#"{"keys":[]}"#.into());
    m.insert("spiffe://other.example/".into(), r#"{"keys":[]}"#.into());
    m.insert("td2.example".into(), r#"{"keys":[]}"#.into());
    m.insert("spiffe://bad.example".into(), "not json".into());
    m.insert("spiffe://arr.example".into(), "[]".into());
    let b = bundles_of(&WitBundlesResponse { bundles: m });
    assert_eq!(
        b.keys().cloned().collect::<Vec<_>>(),
        ["other.example", "td.example"]
    );
}

#[test]
fn a_svid_debug_never_shows_the_token_or_the_key() {
    let s = svid("spiffe://td.example/a", "", "1", true);
    let d = format!("{s:?}");
    assert!(!d.contains(&s.wit_svid));
    assert!(!d.contains("\"d\""));
    assert!(d.contains("spiffe://td.example/a"));
}

#[test]
fn the_identity_is_delivered_then_rotated() {
    let d = dir();
    let mock = MockWorkloadApi::unix(&d.path().join("agent.sock")).unwrap();
    mock.set_svids(vec![svid("spiffe://td.example/me", "", "first", true)]);
    let (obs, seen) = events();
    let api = WorkloadApi::start(mock.socket(), Selector::default(), false, Some(obs)).unwrap();
    api.wait_ready(WAIT).unwrap();
    let id = api.current(NOW).unwrap();
    assert_eq!(id.id.normalized(), "spiffe://td.example/me");
    assert_eq!(id.jti.as_deref(), Some("first"));
    assert_eq!(api.status().generation, 1);

    // The agent rotates: the open stream carries the new one.
    mock.set_svids(vec![svid("spiffe://td.example/me", "", "second", false)]);
    eventually("the rotated identity", || api.status().generation == 2);
    assert_eq!(api.current(NOW).unwrap().jti.as_deref(), Some("second"));
    // One stream, held open — not a call per message.
    assert_eq!(mock.calls(), 1);
    assert_eq!(mock.refused(), 0, "every call carries workload.spiffe.io");
    assert_eq!(mock.asked_for(), [""]);
    let reloaded = |e: &Event| matches!(e, Event::Reloaded { .. });
    told(&seen, "both reloads", reloaded, 2);
    // Past the WIT's exp the identity is not used.
    assert!(matches!(
        api.current(NOW + 7200),
        Err(IdentityError::Expired { .. })
    ));
}

#[test]
fn a_refused_identity_keeps_the_last_good_one() {
    let d = dir();
    let mock = MockWorkloadApi::unix(&d.path().join("agent.sock")).unwrap();
    mock.set_svids(vec![svid("spiffe://td.example/me", "", "good", false)]);
    let (obs, seen) = events();
    let api = WorkloadApi::start(mock.socket(), Selector::default(), false, Some(obs)).unwrap();
    api.wait_ready(WAIT).unwrap();
    // A WIT whose key is not its cnf key.
    let mut bad = svid("spiffe://td.example/me", "", "bad", false);
    bad.wit_svid_key = ed_pem().0;
    mock.set_svids(vec![bad]);
    eventually("the refusal", || api.status().last_error.is_some());
    assert_eq!(api.current(NOW).unwrap().jti.as_deref(), Some("good"));
    let refused = |e: &Event| matches!(e, Event::Refused(why) if why.contains("cnf.jwk"));
    told(&seen, "the refusal's event", refused, 1);
}

#[test]
fn the_selector_picks_and_the_default_is_the_first() {
    let d = dir();
    let mock = MockWorkloadApi::unix(&d.path().join("agent.sock")).unwrap();
    mock.set_svids(vec![
        svid("spiffe://td.example/a", "internal", "a", false),
        svid("spiffe://td.example/b", "external", "b", false),
    ]);
    // No selector: the first, the Workload API's default SVID.
    let api = WorkloadApi::start(mock.socket(), Selector::default(), false, None).unwrap();
    api.wait_ready(WAIT).unwrap();
    assert_eq!(
        api.current(NOW).unwrap().id.to_string(),
        "spiffe://td.example/a"
    );
    drop(api);
    // By SPIFFE ID, which is also sent with the request.
    let sel = Selector {
        spiffe_id: Some("spiffe://td.example/b".into()),
        hint: None,
    };
    let api = WorkloadApi::start(mock.socket(), sel, false, None).unwrap();
    api.wait_ready(WAIT).unwrap();
    assert_eq!(api.current(NOW).unwrap().jti.as_deref(), Some("b"));
    assert!(
        mock.asked_for()
            .contains(&"spiffe://td.example/b".to_string())
    );
    drop(api);
    // By hint.
    let sel = Selector {
        spiffe_id: None,
        hint: Some("internal".into()),
    };
    let api = WorkloadApi::start(mock.socket(), sel, false, None).unwrap();
    api.wait_ready(WAIT).unwrap();
    assert_eq!(api.current(NOW).unwrap().jti.as_deref(), Some("a"));
}

#[test]
fn bundles_arrive_and_are_replaced() {
    let mock = MockWorkloadApi::tcp().unwrap();
    assert!(mock.address().starts_with("tcp://127.0.0.1:"));
    mock.set_svids(vec![svid("spiffe://td.example/me", "", "1", false)]);
    let (_, anchors) = issuer("td.example", Alg::Es256);
    let jwks = json!({ "keys": anchors.keys("td.example").unwrap().iter().map(|k| k.jwk().clone()).collect::<Vec<_>>() });
    let mut m = HashMap::new();
    m.insert("spiffe://td.example".to_string(), jwks.to_string());
    mock.set_bundles(m.clone());
    let (obs, seen) = events();
    let api = WorkloadApi::start(mock.socket(), Selector::default(), true, Some(obs)).unwrap();
    api.wait_ready(WAIT).unwrap();
    eventually("the bundles", || api.bundles().1 >= 1);
    let (b, _) = api.bundles();
    assert_eq!(b.keys().collect::<Vec<_>>(), ["td.example"]);
    assert_eq!(b["td.example"], jwks);
    // A second trust domain joins.
    m.insert(
        "spiffe://partner.example".to_string(),
        r#"{"keys":[]}"#.into(),
    );
    mock.set_bundles(m);
    eventually("the new bundles", || api.bundles().1 >= 2);
    assert_eq!(api.bundles().0.len(), 2);
    let joined = |e: &Event| matches!(e, Event::Bundles { domains } if domains.len() == 2);
    told(&seen, "the new bundles' event", joined, 1);
    assert_eq!(mock.refused(), 0);
}

#[test]
fn unimplemented_is_reported_once() {
    let d = dir();
    let mock = MockWorkloadApi::unix(&d.path().join("agent.sock")).unwrap();
    mock.set_unimplemented(true);
    let (obs, seen) = events();
    let api = WorkloadApi::start(mock.socket(), Selector::default(), true, Some(obs)).unwrap();
    let e = api.wait_ready(WAIT).unwrap_err();
    assert!(e.contains("does not serve WIT-SVIDs"), "{e}");
    eventually("both refusals", || {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|e| matches!(e, Event::Unimplemented(_)))
            .count()
            == 2
    });
    // Asked again only at the longest backoff: no flood of calls.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(mock.calls(), 2);
    let told: Vec<Event> = seen.lock().unwrap().clone();
    assert!(told.contains(&Event::Unimplemented("FetchWITSVID")));
    assert!(told.contains(&Event::Unimplemented("FetchWITBundles")));
}

#[test]
fn a_repeated_failure_is_told_once() {
    let (obs, seen) = events();
    let sh = Shared {
        state: Mutex::new(State::default()),
        cv: Condvar::new(),
        observer: Some(obs),
    };
    for _ in 0..3 {
        failed(&sh, 0, Ended::Unimplemented);
        failed(&sh, 0, Ended::Broke("gone".into()));
        failed(&sh, 0, Ended::Broke("gone".into()));
    }
    let told = seen.lock().unwrap().clone();
    assert_eq!(
        told.iter()
            .filter(|e| matches!(e, Event::Unimplemented(_)))
            .count(),
        1
    );
    // "gone" after Unimplemented is news each time the reason changes.
    assert!(
        told.iter()
            .filter(|e| matches!(e, Event::Refused(_)))
            .count()
            <= 3
    );
    assert!(sh.lock().settled);
}

#[test]
fn a_client_started_first_finds_the_agent_when_it_comes() {
    let d = dir();
    let path = d.path().join("agent.sock");
    let (obs, _) = events();
    let api = WorkloadApi::start(
        Socket::Unix(path.clone()),
        Selector::default(),
        false,
        Some(obs),
    )
    .unwrap();
    // Nothing listens yet: the first attempt fails, and says where.
    let e = api.wait_ready(WAIT).unwrap_err();
    assert!(e.contains("agent.sock"), "{e}");
    let mock = MockWorkloadApi::unix(&path).unwrap();
    mock.set_svids(vec![svid("spiffe://td.example/me", "", "late", false)]);
    eventually("the identity after backoff", || api.current(NOW).is_ok());
    assert_eq!(api.status().last_error, None);
}

#[test]
fn the_stream_is_reopened_when_the_agent_restarts() {
    let d = dir();
    let path = d.path().join("agent.sock");
    let mock = MockWorkloadApi::unix(&path).unwrap();
    mock.set_svids(vec![svid("spiffe://td.example/me", "", "one", false)]);
    let api = WorkloadApi::start(mock.socket(), Selector::default(), false, None).unwrap();
    api.wait_ready(WAIT).unwrap();
    drop(mock);
    // The last good identity is kept while the agent is away.
    eventually("the break", || api.status().last_error.is_some());
    assert_eq!(api.current(NOW).unwrap().jti.as_deref(), Some("one"));
    let mock = MockWorkloadApi::unix(&path).unwrap();
    mock.set_svids(vec![svid("spiffe://td.example/me", "", "two", false)]);
    eventually("the new identity", || {
        api.current(NOW)
            .is_ok_and(|i| i.jti.as_deref() == Some("two"))
    });
}
