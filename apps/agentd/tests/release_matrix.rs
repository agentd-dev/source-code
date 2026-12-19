// SPDX-License-Identifier: AGPL-3.0-only
//! **The feature set CI lints is the feature set the release ships.**
//!
//! `release.yml` builds the binaries and the container with one `FEATURES`
//! list. `ci.yml` lints a matrix of feature rows, one of which is commented
//! "the release-artifact set, exactly". It was not: `sign`, `oci` and
//! `decrypt` were added to the release long after that row was written, so the
//! exact combination that ships was the one combination nothing linted — and
//! `-D warnings` breaks appeared in a solo `--features oci` build that no row
//! covered.
//!
//! A comment cannot keep two files in step. This can.
#![cfg(unix)]

use std::path::Path;

fn workflow(name: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.github/workflows")
        .join(name);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// `FEATURES: "a,b,c"` from release.yml.
fn release_features() -> Vec<String> {
    let text = workflow("release.yml");
    let line = text
        .lines()
        .find(|l| l.trim_start().starts_with("FEATURES:"))
        .expect("release.yml declares FEATURES");
    let list = line.split_once(':').unwrap().1.trim().trim_matches('"');
    list.split(',').map(|s| s.trim().to_string()).collect()
}

#[test]
fn ci_lints_exactly_what_the_release_ships() {
    let want = release_features();
    assert!(want.len() > 5, "FEATURES parsed as {want:?}");

    let ci = workflow("ci.yml");
    // Every row in the clippy matrix, as its feature list.
    let rows: Vec<Vec<String>> = ci
        .lines()
        .filter_map(|l| l.trim().strip_prefix("- \""))
        .filter_map(|l| l.split_once('"').map(|(row, _)| row))
        .filter_map(|row| row.split("--features ").nth(1))
        .map(|f| {
            f.split_whitespace()
                .next()
                .unwrap_or("")
                .split(',')
                .map(str::to_string)
                .collect()
        })
        .collect();
    assert!(!rows.is_empty(), "no --features rows found in ci.yml");

    // The exact release combination is a row.
    let mut sorted_want = want.clone();
    sorted_want.sort();
    let has_exact = rows.iter().any(|r| {
        let mut s = r.clone();
        s.sort();
        s == sorted_want
    });
    assert!(
        has_exact,
        "no ci.yml row is the release set exactly.\n  release.yml FEATURES: {}\n  add: - \"--features {}\"",
        want.join(","),
        want.join(",")
    );

    // …and every feature it ships is also linted on its own, because
    // `--all-features` unification hides a solo-build break.
    let solo: Vec<&Vec<String>> = rows.iter().filter(|r| r.len() == 1).collect();
    let missing: Vec<&String> = want
        .iter()
        .filter(|f| !solo.iter().any(|r| &&r[0] == f))
        .collect();
    assert!(
        missing.is_empty(),
        "shipped features with no solo lint row in ci.yml: {missing:?}"
    );
}

/// The IMAGE ships what the binaries ship.
///
/// The image's job once left `FEATURES` to the Dockerfile's own default, and
/// the default stopped matching `release.yml`: `sign`, `oci` and `decrypt` reached
/// the standalone binaries and never reached the image, so
/// `ghcr.io/agentd-dev/agentd` could not verify an instruction signature the
/// release notes said it could. Two artifacts of the same release must have the
/// same capabilities.
#[test]
fn the_image_is_built_with_the_same_features_as_the_binaries() {
    let want = release_features();
    let dockerfile =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Dockerfile"))
            .unwrap();
    let line = dockerfile
        .lines()
        .find(|l| l.starts_with("ARG FEATURES="))
        .expect("the Dockerfile declares ARG FEATURES");
    let mut have: Vec<String> = line
        .split_once('=')
        .unwrap()
        .1
        .trim()
        .trim_matches('"')
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();
    let mut want_sorted = want.clone();
    have.sort();
    want_sorted.sort();
    assert_eq!(
        have, want_sorted,
        "the Dockerfile default and release.yml FEATURES disagree — a local \
         `docker build .` would not produce the released image"
    );

    // …and the workflow passes it rather than trusting the default to stay
    // right, which is how it drifted in the first place.
    let release = workflow("release.yml");
    assert!(
        release.contains("--build-arg \"FEATURES=$FEATURES\""),
        "the builder job must pass FEATURES explicitly as a build-arg"
    );
}

/// Every place that WRITES OUT the shipped feature set writes the same one.
///
/// The list is copied into the README, the deployment guide, the architecture
/// note and the Dockerfile's own header. Every one of those copies was a
/// release behind. A reader who follows any of them builds something other
/// than what ships.
#[test]
fn every_documented_copy_of_the_feature_set_is_current() {
    let want = release_features().join(",");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut stale = Vec::new();
    for f in [
        "README.md",
        "Dockerfile",
        "docs/deployment.md",
        "docs/architecture.md",
        // ci.yml writes the list twice — the matrix row and the step that
        // builds the binary the image ships — and the second copy was a
        // release behind, so the static-link gate compiled a narrower binary
        // than the one it was gating.
        ".github/workflows/ci.yml",
    ] {
        let text = std::fs::read_to_string(root.join(f)).unwrap();
        for (n, line) in text.lines().enumerate() {
            // A list naming `aauth` alongside `oauth` is claiming to BE the
            // shipped set. Deliberate subsets (the Dockerfile's
            // `--build-arg FEATURES=a2a,metrics,cron,otel` example) name
            // neither, and are left alone.
            let mut rest = line;
            while let Some(i) = rest.find("a2a,metrics") {
                let run: String = rest[i..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == ',' || *c == '-')
                    .collect();
                if run.contains("aauth") && run.contains("oauth") && run != want {
                    stale.push(format!("{f}:{}: {run}", n + 1));
                }
                rest = &rest[i + 3..];
            }
        }
    }
    assert!(
        stale.is_empty(),
        "these name the shipped feature set and are out of date (want {want}):\n{}",
        stale.join("\n")
    );
}

/// A document that says the release binaries carry something "from the next
/// release" is true until that release and false from then on. Docs reach
/// agentd.dev from `main`, a release behind the binaries a reader downloads,
/// and the release turns the CHANGELOG's `## Unreleased` into its version:
/// every such note goes with it, the sentence then saying what the release
/// carries. The install guide's `cargo install` names the release set, or,
/// while its note says the published crate waits for the next release, the
/// release set without the features that note names — cargo refuses the whole
/// command for one feature the published crate does not have.
#[test]
fn a_note_of_the_next_release_goes_with_the_release() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read =
        |f: &Path| std::fs::read_to_string(f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
    // A paragraph's words, wrapped lines and blockquote markers aside.
    let words = |p: &str| {
        p.lines()
            .map(|l| l.trim_start().trim_start_matches('>'))
            .flat_map(str::split_whitespace)
            .collect::<Vec<_>>()
            .join(" ")
    };
    let unreleased = read(&root.join("CHANGELOG.md"))
        .lines()
        .find(|l| l.starts_with("## "))
        .is_some_and(|l| l == "## Unreleased");

    // The site's condensed reference and the Agent Skill reach agentd.dev
    // from `main` too.
    let mut docs = vec![
        root.join("README.md"),
        root.join("apps/site/public/llms.txt"),
        root.join("skills/agentd/SKILL.md"),
    ];
    for dir in ["docs", "docs/ext"] {
        for p in std::fs::read_dir(root.join(dir))
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
        {
            if p.extension().is_some_and(|x| x == "md") {
                docs.push(p);
            }
        }
    }
    let mut notes = Vec::new();
    for f in &docs {
        let text = read(f);
        let mut line = 1;
        for p in text.split("\n\n") {
            let p_words = words(p);
            // The sentence, or the table cell, that says it.
            if let Some(said) = p_words
                .split(['.', '|'])
                .find(|s| s.contains("the next release"))
            {
                let name = f.strip_prefix(&root).unwrap_or(f).display();
                notes.push(format!("{name}:{line}: {}", said.trim()));
            }
            line += p.lines().count() + 1;
        }
    }
    assert!(
        unreleased || notes.is_empty(),
        "the CHANGELOG has no Unreleased section, so the next release has shipped, \
         and these still wait for it:\n{}",
        notes.join("\n")
    );

    let install = read(&root.join("docs/install.md"));
    let line = install
        .lines()
        .find(|l| l.starts_with("cargo install agentd-cli"))
        .expect("docs/install.md installs the published crate");
    let named: Vec<String> = features_named(line).into_iter().map(|(_, f)| f).collect();
    let want = release_features();
    assert!(
        named.iter().all(|f| want.contains(f)),
        "docs/install.md installs the published crate with a feature the release set \
         does not name: {named:?}"
    );
    let waiting: Vec<&String> = want.iter().filter(|f| !named.contains(f)).collect();
    if !waiting.is_empty() {
        let note = install
            .split("\n\n")
            .map(words)
            .find(|p| p.contains("the next release"))
            .unwrap_or_else(|| {
                panic!(
                    "docs/install.md installs the published crate without {waiting:?}, \
                     and no note says they wait for the next release"
                )
            });
        for f in waiting {
            assert!(
                note.contains(&format!("`{f}`")),
                "docs/install.md leaves `{f}` out of `cargo install`, and its note does \
                 not say it waits for the next release: {note}"
            );
        }
    }
}

/// The local pre-push gate runs the same rows as CI. A gate that is a subset of
/// CI is a gate that says "clean" and then goes red on push.
#[test]
fn the_local_gate_runs_the_same_rows_as_ci() {
    let ci = workflow("ci.yml");
    let gate = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/ci/ci-gate.sh"),
    )
    .unwrap();

    let ci_rows: Vec<String> = ci
        .lines()
        .filter_map(|l| l.trim().strip_prefix("- \""))
        .filter_map(|l| l.split_once('"').map(|(row, _)| row.to_string()))
        .filter(|r| r.contains("--features") || r.contains("--release"))
        .collect();
    let missing: Vec<&String> = ci_rows
        .iter()
        .filter(|r| !gate.contains(r.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "tools/ci/ci-gate.sh is missing rows CI runs: {missing:#?}"
    );
}

fn gate_script() -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/ci/ci-gate.sh"))
        .unwrap()
}

/// ci.yml's `test` job (the cargo loop): everything before the next job.
fn test_job(ci: &str) -> &str {
    let job = ci
        .split("\n  test:\n")
        .nth(1)
        .expect("ci.yml has a `test` job");
    let end = job
        .match_indices('\n')
        .map(|(i, _)| i + 1)
        .find(|&i| {
            let line = job[i..].lines().next().unwrap_or("");
            line.len() > 3
                && line.starts_with("  ")
                && !line.starts_with("   ")
                && !line.trim_start().starts_with('#')
                && line.trim_end().ends_with(':')
        })
        .unwrap_or(job.len());
    &job[..end]
}

/// The drift tests: (package, test target, test name). Each compares a
/// vendored copy — the instruction.md SDK's registry, or the Personal Agent
/// Protocol draft — with upstream, and each SKIPS — reporting `ok` — where no
/// upstream clone is at hand.
const DRIFT_TESTS: &[(&str, &str, &str)] = &[
    (
        "agentd-cli",
        "apps/agentd/tests/instruction_spec_corpus.rs",
        "the_vendored_schema_matches_upstream_when_present",
    ),
    (
        "agentd-cli",
        "apps/agentd/tests/companies.rs",
        "the_vendored_draft_matches_upstream_when_present",
    ),
];

/// CI checks the vendored specification against ONE upstream revision, named
/// by its full sha. Following upstream's main turned the drift tests red on any
/// upstream commit — a failure about someone else's repository, not this one —
/// and moving the pin is now a change made with the re-vendor it describes.
#[test]
fn the_spec_checkout_is_pinned() {
    let pin = spec_pin();
    assert!(
        pin.len() == 40 && pin.bytes().all(|b| b.is_ascii_hexdigit()),
        "the spec checkout must pin a full 40-hex commit sha, not {pin:?}"
    );
}

/// The `ref:` of ci.yml's specification checkout: the one home of the pin.
fn spec_pin() -> String {
    let ci = workflow("ci.yml");
    let step = ci
        .split("repository: instruction-md/specification")
        .nth(1)
        .expect("ci.yml checks out instruction-md/specification");
    let step = step.split("\n      - ").next().unwrap_or(step);
    step.lines()
        .find_map(|l| l.trim().strip_prefix("ref:"))
        .map(|p| p.trim().to_string())
        .unwrap_or_else(|| panic!("the spec checkout carries no `ref:`:\n{step}"))
}

/// The documents that tell a reader which revision is vendored — the crate's
/// README (its crates.io page, whose guide links point INTO that revision)
/// and the corpus directory's UPSTREAM.md — name the pin, and no other
/// revision. Their copies are what a re-vendor is told to update by hand, so
/// one left behind would otherwise stay green while describing another tree.
#[test]
fn every_document_naming_the_vendored_revision_names_the_pin() {
    let pin = spec_pin();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for doc in ["apps/agentd/tests/instruction-spec-corpus/UPSTREAM.md"] {
        let text = std::fs::read_to_string(root.join(doc)).unwrap();
        assert!(
            text.contains(&pin),
            "{doc} does not name the pinned revision {pin}"
        );
        for run in text
            .split(|c: char| !c.is_ascii_hexdigit())
            .filter(|t| t.len() >= 40)
        {
            assert_eq!(run, pin, "{doc} names a revision that is not ci.yml's pin");
        }
    }
}

/// Every drift check RUNS, in CI and in the local gate, against the pinned
/// revision: each gate runs them by exact name and fails on the skip marker or
/// on anything but one passing test, because a skipped drift test still says
/// `ok`. Neither gate may `--skip` them, and the local gate reads the pin from
/// ci.yml instead of keeping a copy that could fall out of step.
#[test]
fn the_spec_drift_checks_cannot_be_skipped() {
    let ci = workflow("ci.yml");
    let gate = gate_script();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for (file, text) in [
        ("ci.yml's test job", test_job(&ci)),
        ("tools/ci/ci-gate.sh", &gate),
    ] {
        for (pkg, source, name) in DRIFT_TESTS {
            let target = Path::new(source).file_stem().unwrap().to_str().unwrap();
            assert!(
                text.lines()
                    .any(|l| l.trim() == format!("drift {pkg} {target} {name}")),
                "{file} does not run {name} by name"
            );
            // The marker the gate looks for is the one the test prints.
            let test_src = std::fs::read_to_string(root.join(source)).unwrap();
            assert!(
                test_src.contains(&format!("fn {name}()"))
                    && test_src.contains("drift check skipped"),
                "{source} no longer has {name} printing \"drift check skipped\" when it skips"
            );
        }
        for needle in [
            r#"--exact "$3" --nocapture"#,
            "drift check skipped",
            r"test result: ok\. 1 passed",
        ] {
            assert!(
                text.contains(needle),
                "{file}'s drift step lacks {needle:?}"
            );
        }
        for l in text.lines().filter(|l| l.contains("--skip")) {
            assert!(
                !DRIFT_TESTS.iter().any(|(_, _, name)| l.contains(name)) && !l.contains("vendored"),
                "{file} skips a drift test: {l}"
            );
        }
    }
    // The pin has one home: ci.yml. The local gate reads it, so it holds no
    // sha of its own.
    let hex_run = gate
        .split(|c: char| !c.is_ascii_hexdigit())
        .find(|t| t.len() >= 40);
    assert!(
        hex_run.is_none(),
        "tools/ci/ci-gate.sh carries a commit sha ({hex_run:?}) — read ci.yml's pin instead"
    );
    assert!(
        gate.contains("repository: instruction-md\\/specification")
            && gate.contains(".github/workflows/ci.yml"),
        "tools/ci/ci-gate.sh must read the spec pin from ci.yml"
    );
    assert!(
        gate.contains("repository: personal-agent-protocol\\/personal-agent-protocol"),
        "tools/ci/ci-gate.sh must read the Personal Agent Protocol draft's pin from ci.yml"
    );
    // And the workspace test run sees the same pinned trees.
    let tests = gate.find("cargo test --workspace");
    for var in ["INSTRUCTION_SPEC_REPO", "COMPANIES_DRAFT_REPO"] {
        let export = gate.find(&format!("export {var}="));
        assert!(
            matches!((export, tests), (Some(e), Some(t)) if e < t),
            "tools/ci/ci-gate.sh must point {var} at the pinned tree before the workspace test run"
        );
    }
}

/// deny.toml is enforced, in CI and before a push. It sat unenforced from
/// v1.16.0 on, failing on licences nobody saw, because no job ran it. And
/// agentd's own AGPL is excepted per crate, never allowed: on the allow-list
/// it would admit an AGPL dependency without a word.
#[test]
fn the_supply_chain_gate_runs_in_ci_and_locally() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap();

    let ci = workflow("ci.yml");
    let job = ci
        .split("\n  deny:\n")
        .nth(1)
        .expect("ci.yml has a `deny` job");
    let job = job.split("\n\n").next().unwrap_or(job);
    assert!(
        job.lines().any(|l| l.trim() == "- run: cargo deny check"),
        "ci.yml's deny job does not run `cargo deny check`:\n{job}"
    );
    assert!(
        read("tools/ci/ci-gate.sh")
            .lines()
            .any(|l| l.trim().starts_with("cargo deny check")),
        "tools/ci/ci-gate.sh does not run `cargo deny check`"
    );

    let deny = read("deny.toml");
    let allow = deny
        .split("\nallow = [")
        .nth(1)
        .and_then(|s| s.split("\n]").next())
        .expect("deny.toml has a [licenses] allow list");
    let allowed: Vec<&str> = allow
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .collect();
    assert!(
        !allowed.iter().any(|l| l.contains("AGPL")),
        "deny.toml allows AGPL for every dependency; except agentd's own crates by name instead: {allowed:?}"
    );

    // The exceptions name exactly the workspace's AGPL crates — read from the
    // workspace's own manifests, not from a list kept beside them. An
    // exception for any other crate would let an AGPL dependency in by name.
    let members: Vec<String> = read("Cargo.toml")
        .lines()
        .find_map(|l| l.trim().strip_prefix("members = ["))
        .expect("the workspace lists its members")
        .trim_end_matches(']')
        .split(',')
        .map(|m| m.trim().trim_matches('"').to_string())
        .filter(|m| !m.is_empty())
        .collect();
    assert!(members.len() > 2, "members parsed as {members:?}");
    let package = |manifest: &str, key: &str| -> String {
        manifest
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once('=')?;
                (k.trim() == key).then(|| v.trim().trim_matches('"').to_string())
            })
            .unwrap_or_else(|| panic!("no `{key}` in a member manifest"))
    };
    let mut agpl: Vec<String> = members
        .iter()
        .map(|m| read(&format!("{m}/Cargo.toml")))
        .filter(|t| package(t, "license") == "AGPL-3.0-only")
        .map(|t| package(&t, "name"))
        .collect();
    agpl.sort();
    let exceptions = deny
        .split("\nexceptions = [")
        .nth(1)
        .and_then(|s| s.split("\n]").next())
        .expect("deny.toml has [licenses] exceptions");
    let mut excepted: Vec<String> = exceptions
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with('{'))
        .map(|l| {
            assert!(
                l.contains(r#"allow = ["AGPL-3.0-only"]"#),
                "an exception grants something other than agentd's own licence: {l}"
            );
            l.split("crate = \"")
                .nth(1)
                .and_then(|r| r.split('"').next())
                .unwrap_or_else(|| panic!("an exception names no crate: {l}"))
                .to_string()
        })
        .collect();
    excepted.sort();
    assert_eq!(
        excepted, agpl,
        "deny.toml's AGPL exceptions must name exactly the workspace's AGPL-3.0-only crates"
    );

    // The local gate judges with CI's cargo-deny, or says it does not: it
    // reads the version from ci.yml rather than keeping a copy.
    let gate = read("tools/ci/ci-gate.sh");
    assert!(
        gate.contains("CARGO_DENY_VERSION") && gate.contains("--version $deny_version"),
        "tools/ci/ci-gate.sh must read cargo-deny's version from ci.yml"
    );
}

/// cargo deny judges the graph the release SHIPS. It judged the default graph
/// only, where Zlib (foldhash, zlib-rs) and `paste` (through cel-interpreter)
/// never appear — so the licence and the advisory the release actually carries
/// passed unseen. deny.toml's `[graph] features` is release.yml's FEATURES,
/// exactly, and the release's default features stay on in both.
#[test]
fn the_supply_chain_gate_judges_the_graph_the_release_ships() {
    let deny =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deny.toml"))
            .unwrap();
    let graph = deny
        .split("\n[graph]\n")
        .nth(1)
        .and_then(|s| s.split("\n[").next())
        .expect("deny.toml has a [graph] section");
    let key = |k: &str| {
        graph.lines().find_map(|l| {
            let (name, v) = l.split_once('=')?;
            (name.trim() == k).then(|| v.trim().to_string())
        })
    };
    let features: Vec<String> = key("features")
        .expect("deny.toml's [graph] names the features it judges")
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split(',')
        .map(|f| f.trim().trim_matches('"').to_string())
        .filter(|f| !f.is_empty())
        .collect();
    assert_eq!(
        features,
        release_features(),
        "deny.toml's [graph] features must be release.yml's FEATURES exactly"
    );
    // release.yml builds with the default features on (`tls`), and neither
    // narrows nor widens the graph beyond that list. Every other `[graph]`
    // key narrows what is judged (`exclude` drops a crate, `targets` a
    // platform, `exclude-dev`/`exclude-unpublished` a class of crates), so
    // one appearing here is refused outright — `exclude = ["cel-interpreter"]`
    // would re-hide the very advisory this graph exists to see.
    let known = ["features", "no-default-features", "all-features"];
    for l in graph.lines().map(str::trim) {
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some((name, _)) = l.split_once('=') {
            assert!(
                known.contains(&name.trim()),
                "deny.toml's [graph] {} narrows the graph cargo deny judges below what the release ships",
                name.trim()
            );
        }
    }
    for (k, shipped) in [("no-default-features", "false"), ("all-features", "false")] {
        if let Some(v) = key(k) {
            assert_eq!(
                v, shipped,
                "deny.toml's [graph] {k} judges a graph the release does not build"
            );
        }
    }

    // A waived advisory says why, in the file, where the next reader sees it.
    let ignore = deny
        .split("\nignore = [")
        .nth(1)
        .and_then(|s| s.split("\n]").next())
        .unwrap_or("");
    for entry in ignore
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        assert!(
            entry.starts_with("{ id = \"") && entry.contains("reason = \""),
            "an advisory ignore without its reason: {entry}"
        );
    }
}

/// The `[features]` a manifest declares, by name.
fn declared_features(manifest: &str) -> Vec<String> {
    let text = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(manifest))
        .unwrap_or_else(|e| panic!("{manifest}: {e}"));
    let mut out = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') && !t.starts_with("[\"") {
            inside = t == "[features]";
            continue;
        }
        if inside
            && let Some((name, _)) = t.split_once('=')
            && !t.starts_with('#')
            && !t.starts_with('"')
        {
            out.push(name.trim().to_string());
        }
    }
    out
}

/// The feature names each `--features <list>` in `text` passes.
fn features_named(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let mut rest = line;
        while let Some(i) = rest.find("--features") {
            rest = &rest[i + "--features".len()..];
            let Some(list) = rest.strip_prefix(' ').or_else(|| rest.strip_prefix('=')) else {
                continue;
            };
            let list = list.trim_start_matches(['"', '\'']);
            let run: String = list
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == ',' || *c == '-' || *c == '/')
                .collect();
            for name in run.split(',').filter(|s| !s.is_empty()) {
                // `agentd/tls` forwards to the library's feature of the same name.
                let name = name.rsplit('/').next().unwrap_or(name);
                // A placeholder (`--features X`) names nothing.
                if !name.chars().any(|c| c.is_ascii_uppercase()) {
                    out.push((n + 1, name.to_string()));
                }
            }
        }
    }
    out
}

/// Every `--features` a reader is told to pass names a feature that exists.
///
/// A deleted cargo feature makes cargo refuse the whole command before it
/// builds anything, and the prose that still names it is what people copy.
/// History (the changelog, RFCs and design notes) records what was, and is
/// left alone.
#[test]
fn every_feature_a_reader_is_told_to_pass_exists() {
    let known = declared_features("Cargo.toml");
    assert!(
        known.iter().any(|f| f == "a2a"),
        "features parsed as {known:?}"
    );

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for p in rd.filter_map(Result::ok).map(|e| e.path()) {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if p.is_dir() {
                if !matches!(
                    name,
                    "target" | "node_modules" | "dist" | ".git" | "design" | "rfcs"
                ) {
                    walk(&p, out);
                }
            } else if name != "CHANGELOG.md" {
                // The changelog is history: it names features since renamed.
                out.push(p);
            }
        }
    }
    let mut files = Vec::new();
    for dir in [
        "docs",
        "examples",
        "tools",
        "packaging",
        "apps/agentd",
        "e2e",
        ".github",
        "skills",
        "apps/interface",
        "apps/site/public",
    ] {
        assert!(
            root.join(dir).is_dir(),
            "{dir} is gone — update the scan set"
        );
        walk(&root.join(dir), &mut files);
    }
    for f in [
        "README.md",
        "CONTRIBUTING.md",
        "CONFORMANCE.md",
        "Dockerfile",
        "install.sh",
    ] {
        files.push(root.join(f));
    }
    let mut seen = 0;
    let mut stale = Vec::new();
    for f in &files {
        // This file spells a deleted feature on purpose, to test the scan.
        if f.ends_with(file!().rsplit('/').next().unwrap()) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(f) else {
            continue;
        };
        for (line, name) in features_named(&text) {
            seen += 1;
            if !known.contains(&name) {
                stale.push(format!("{}:{line}: {name}", f.display()));
            }
        }
    }
    assert!(seen >= 20, "only {seen} feature names found — wrong root?");
    assert!(
        stale.is_empty(),
        "these tell a reader to pass a cargo feature that does not exist:\n{}",
        stale.join("\n")
    );
}

#[test]
fn the_feature_scan_reads_each_spelling() {
    let text = "$ cargo build --features a2a,workflow\nFEATURES=x cargo b --features=\"tls,agentd/oci\"\nbuild with --features X\n";
    assert_eq!(
        features_named(text),
        vec![
            (1, "a2a".into()),
            (1, "workflow".into()),
            (2, "tls".into()),
            (2, "oci".into())
        ]
    );
}

/// Bazel builds and tests agentd with every feature. crate_universe resolves
/// the workspace with each member's default features, so the
/// `agentd-bazel-features` member asks for every feature of agentd-cli,
/// and `tools/bazel/defs.bzl` compiles the crates with the same list. A
/// feature missing from either would leave its optional dependencies out of
/// the Bazel graph or its code out of the Bazel tests, unseen.
#[test]
fn bazel_builds_every_feature_there_is() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap();
    let mut declared: Vec<String> = declared_features("Cargo.toml")
        .into_iter()
        .filter(|f| f != "default")
        .collect();
    declared.sort();

    let carrier = read("tools/bazel/features/Cargo.toml");
    let line = carrier
        .lines()
        .find(|l| l.starts_with("agentd-cli = "))
        .expect("the features crate depends on agentd-cli");
    let mut asked: Vec<String> = line
        .split("features = [")
        .nth(1)
        .and_then(|s| s.split(']').next())
        .expect("agentd-cli's features are listed")
        .split(',')
        .map(|f| f.trim().trim_matches('"').to_string())
        .filter(|f| !f.is_empty())
        .collect();
    asked.sort();
    assert_eq!(
        asked, declared,
        "tools/bazel/features/Cargo.toml must ask for every feature of agentd-cli"
    );

    let defs = read("tools/bazel/defs.bzl");
    let mut built: Vec<String> = defs
        .split("ALL_FEATURES = [")
        .nth(1)
        .and_then(|s| s.split(']').next())
        .expect("defs.bzl has ALL_FEATURES")
        .lines()
        .map(|l| l.trim().trim_end_matches(',').trim_matches('"').to_string())
        .filter(|f| !f.is_empty())
        .collect();
    built.sort();
    assert_eq!(
        built, declared,
        "tools/bazel/defs.bzl's ALL_FEATURES must be every feature of agentd-cli"
    );

    // The release binary Bazel builds has release.yml's features and the
    // default `tls`, no more and no fewer.
    let mut release: Vec<String> = defs
        .split("RELEASE_FEATURES = [")
        .nth(1)
        .and_then(|s| s.split(']').next())
        .expect("defs.bzl has RELEASE_FEATURES")
        .lines()
        .map(|l| l.trim().trim_end_matches(',').trim_matches('"').to_string())
        .filter(|f| !f.is_empty())
        .collect();
    release.sort();
    let yml = read(".github/workflows/release.yml");
    let mut shipped: Vec<String> = yml
        .lines()
        .find_map(|l| l.trim().strip_prefix("FEATURES: "))
        .expect("release.yml sets FEATURES")
        .trim_matches('"')
        .split(',')
        .map(str::to_string)
        .chain(["tls".to_string()])
        .collect();
    shipped.sort();
    shipped.dedup();
    assert_eq!(
        release, shipped,
        "tools/bazel/defs.bzl's RELEASE_FEATURES must be release.yml's FEATURES and tls"
    );
}

/// rules_rust takes CARGO_PKG_VERSION from a target's `version`, not from
/// Cargo.toml, so each crate's BUILD.bazel carries the version too. A
/// release that bumped only Cargo.toml would ship a Bazel binary that
/// reports the old one.
#[test]
fn every_bazel_version_is_its_cargo_version() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap();
    let value = |text: &str, prefix: &str| -> String {
        text.lines()
            .find_map(|l| l.strip_prefix(prefix))
            .unwrap_or_else(|| panic!("no `{prefix}` line"))
            .trim()
            .trim_matches('"')
            .to_string()
    };
    for krate in ["apps/agentd", "e2e/conformance"] {
        let cargo = value(&read(&format!("{krate}/Cargo.toml")), "version = ");
        let bazel = value(&read(&format!("{krate}/BUILD.bazel")), "VERSION = ");
        assert_eq!(bazel, cargo, "{krate}/BUILD.bazel's VERSION");
    }
}

/// Every place that states the current version states the crate's. The release
/// cut writes them all (tools/release/projects.json and version.mjs); a place
/// it missed, or one edited by hand, shows here.
#[test]
fn every_place_that_states_the_version_states_this_one() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read =
        |f: &str| std::fs::read_to_string(root.join(f)).unwrap_or_else(|e| panic!("{f}: {e}"));
    let version = env!("CARGO_PKG_VERSION");

    let projects: serde_json::Value =
        serde_json::from_str(&read("tools/release/projects.json")).unwrap();
    let project = &projects["projects"][0];
    assert_eq!(projects["projects"].as_array().unwrap().len(), 1);
    assert_eq!(project["path"], "apps/agentd");
    assert_eq!(projects["tagFormat"], "v{version}");

    for f in [
        "apps/interface/package.json",
        "apps/interface/package-lock.json",
    ] {
        assert!(
            project["versionFiles"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["file"] == f),
            "projects.json does not write {f}"
        );
        let json: serde_json::Value = serde_json::from_str(&read(f)).unwrap();
        assert_eq!(json["version"], version, "{f}");
    }
    let lock: serde_json::Value =
        serde_json::from_str(&read("apps/interface/package-lock.json")).unwrap();
    assert_eq!(lock["packages"][""]["version"], version);

    // The docs: an image tag, an archive name, or the binary's own line.
    // why-rust.md is left out: it dates each measurement by its release.
    let mut seen = 0;
    let mut stale = Vec::new();
    for e in std::fs::read_dir(root.join("docs")).unwrap().flatten() {
        let name = e.file_name().into_string().unwrap();
        if !name.ends_with(".md") || name == "why-rust.md" {
            continue;
        }
        for (n, line) in read(&format!("docs/{name}")).lines().enumerate() {
            for said in ["agentd-dev/agentd:", "agentd-v", "agentd ", "agentd/"] {
                for (i, _) in line.match_indices(said) {
                    let got: String = line[i + said.len()..]
                        .chars()
                        .take_while(|c| c.is_ascii_digit() || *c == '.')
                        .collect();
                    let got = got.trim_end_matches('.');
                    if got.matches('.').count() == 2 {
                        seen += 1;
                        if got != version {
                            stale.push(format!("docs/{name}:{}: {got}", n + 1));
                        }
                    }
                }
            }
        }
    }
    assert!(seen > 20, "only {seen} versions found in the docs");
    assert!(
        stale.is_empty(),
        "these state a version that is not {version}:\n{}",
        stale.join("\n")
    );
}
