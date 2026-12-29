// SPDX-License-Identifier: AGPL-3.0-only
//! An idle agent writes nothing. The reactor checkpoints on every tick; a
//! checkpoint that marks the manifest dirty when nothing changed makes every
//! idle daemon rewrite and fsync its whole manifest once per debounce window,
//! for ever (measured on a fleet: 3–4 writes a second of 86 KB each, a third of
//! a core per agent). Through the real binary and the file store, the
//! manifest's envelope `seq` must not move while the daemon only ticks.
//!
//! And an idle agent sleeps. The state of a workflow removed from the
//! configuration stays in the manifest; when the loop's next wake-up counted
//! its overdue deadline, which nothing fires or clears, the daemon woke every
//! 5 ms instead of every 200 ms, for ever.

mod common;

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn manifest_seq(path: &str) -> Option<u64> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<serde_json::Value>(&text).ok()?["seq"].as_u64()
}

/// An hourly schedule: it keeps the daemon alive with nothing to do.
fn hourly(name: &str) -> String {
    format!(
        "  - name: {name}\n    steps:\n      s: {{kind: schedule, every: 1h}}\n      \
         f: {{kind: finish, depends_on: [s], status: completed}}\n"
    )
}

/// Write a config over the file store at `dir` and start a daemon on it;
/// returns once its manifest exists and start-up has settled.
fn start(dir: &str, workflows: &str) -> (Child, String) {
    let config = common::unique_path("manifest-idle", "yaml");
    // `debounce_ms: 0` is the worst case: every dirty tick is a write.
    std::fs::write(
        &config,
        format!(
            "agent:\n  name: idle\nstore:\n  kind: file\n  file:\n    path: {dir}\n  checkpoint:\n    debounce_ms: 0\n\
             workflows:\n{workflows}lifecycle:\n  drain_timeout: 3s\n"
        ),
    )
    .unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_agentd"))
        .args(["--config", &config])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn agentd");
    let manifest = format!("{dir}/agentd/idle/manifest/agent.json");
    let deadline = Instant::now() + Duration::from_secs(20);
    while manifest_seq(&manifest).is_none() {
        assert!(Instant::now() < deadline, "no manifest at {manifest}");
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(1500));
    (child, config)
}

fn stop(mut child: Child, config: &str) {
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let _ = child.wait();
    let _ = std::fs::remove_file(config);
}

/// The voluntary context switches of every thread of `pid`: each park of the
/// loop is one, so they count its wake-ups.
fn sleeps(pid: u32) -> u64 {
    let mut n = 0;
    for task in std::fs::read_dir(format!("/proc/{pid}/task"))
        .unwrap()
        .flatten()
    {
        let status = std::fs::read_to_string(task.path().join("status")).unwrap_or_default();
        n += status
            .lines()
            .find_map(|l| l.strip_prefix("voluntary_ctxt_switches:"))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
    }
    n
}

#[test]
fn an_idle_daemon_does_not_rewrite_its_manifest() {
    let dir = common::unique_path("manifest-idle", "state");
    let _ = std::fs::remove_dir_all(&dir);
    let (child, config) = start(&dir, &hourly("hourly"));
    let manifest = format!("{dir}/agentd/idle/manifest/agent.json");
    let before = manifest_seq(&manifest).unwrap();
    // About fifteen ticks.
    std::thread::sleep(Duration::from_secs(3));
    let after = manifest_seq(&manifest).unwrap();

    stop(child, &config);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        after,
        before,
        "an idle daemon rewrote its manifest {} times in 3 s",
        after - before
    );
}

#[test]
fn an_overdue_start_of_a_removed_workflow_does_not_wake_the_loop() {
    let dir = common::unique_path("manifest-gone", "state");
    let _ = std::fs::remove_dir_all(&dir);
    // Life 1 leaves the state of `gone` in the manifest...
    let (child, config) = start(&dir, &format!("{}{}", hourly("hourly"), hourly("gone")));
    stop(child, &config);
    // ...with a deadline long past, as after a stop of a day or more.
    let manifest = format!("{dir}/agentd/idle/manifest/agent.json");
    let mut env: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest).unwrap()).unwrap();
    assert!(
        env["state"]["starts"]["gone.s"].is_object(),
        "life 1 kept the state of gone.s: {env}"
    );
    env["state"]["starts"]["gone.s"]["next_ms"] = serde_json::json!(1);
    std::fs::write(&manifest, env.to_string()).unwrap();

    // Life 2 no longer has `gone`. Idle, the loop parks every 200 ms: about
    // fifteen times in 3 s, where a 5 ms floor is some six hundred.
    let (child, config) = start(&dir, &hourly("hourly"));
    let before = sleeps(child.id());
    std::thread::sleep(Duration::from_secs(3));
    let woke = sleeps(child.id()) - before;
    stop(child, &config);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(woke < 100, "an idle daemon woke {woke} times in 3 s");
}

#[test]
fn an_overdue_loop_start_whose_run_is_live_does_not_wake_the_loop() {
    let dir = common::unique_path("manifest-loop", "state");
    let _ = std::fs::remove_dir_all(&dir);
    // A loop's run sleeps for an hour: it stays live, and a restart restores
    // it. The loop fires again only when that run has finished.
    let workflow = "  - name: pacer\n    steps:\n      l: {kind: loop}\n      \
                    nap: {kind: sleep, depends_on: [l], duration: 1h}\n      \
                    f: {kind: finish, depends_on: [nap], status: completed}\n";
    let (child, config) = start(&dir, workflow);
    stop(child, &config);
    // The loop's deadline is overdue while its run is still live.
    let manifest = format!("{dir}/agentd/idle/manifest/agent.json");
    let mut env: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest).unwrap()).unwrap();
    assert!(
        env["state"]["entities"]
            .as_array()
            .is_some_and(|e| e.iter().any(|r| r["kind"] == "run")),
        "life 1 kept the sleeping run: {env}"
    );
    env["state"]["starts"]["pacer.l"]["next_ms"] = serde_json::json!(1);
    std::fs::write(&manifest, env.to_string()).unwrap();

    let (child, config) = start(&dir, workflow);
    let before = sleeps(child.id());
    std::thread::sleep(Duration::from_secs(3));
    let woke = sleeps(child.id()) - before;
    stop(child, &config);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(woke < 100, "an idle daemon woke {woke} times in 3 s");
}
