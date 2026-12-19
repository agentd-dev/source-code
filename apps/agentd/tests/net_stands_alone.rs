// SPDX-License-Identifier: AGPL-3.0-only
//! **`net` stands on its own.** The transport parses no payload and knows
//! nothing of agentd. When it was a crate, its manifest said so: no `serde`
//! among its dependencies, and no path back to the engine. It is a module now,
//! so this says it (docs/adrs/0005-agentd-is-one-crate.md).
//!
//! The conformance suite depends on the second half: it compiles `net` from
//! its source, and a reference to the engine would bring the engine into the
//! suite that judges it.

use std::path::{Path, PathBuf};

/// The code of `src`, its comments cut off. `//` inside a string literal
/// (a URL) is not a comment.
fn code(src: &str) -> impl Iterator<Item = (usize, String)> + '_ {
    src.lines().enumerate().map(|(n, line)| {
        let mut cut = line.len();
        let mut quoted = false;
        let b = line.as_bytes();
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'\\' if quoted => i += 1,
                b'"' => quoted = !quoted,
                b'/' if !quoted && b.get(i + 1) == Some(&b'/') => {
                    cut = i;
                    break;
                }
                _ => {}
            }
            i += 1;
        }
        (n + 1, line[..cut].to_string())
    })
}

/// What a line may not say, and why.
fn violation(line: &str) -> Option<&'static str> {
    if line.contains("serde") {
        return Some("parses a payload (serde)");
    }
    let mut rest = line;
    while let Some(i) = rest.find("crate::") {
        rest = &rest[i + "crate::".len()..];
        if !rest.starts_with("net::") {
            return Some("reaches outside `net`");
        }
    }
    if line.contains("agentd::") || line.contains("super::super::super") {
        return Some("reaches outside `net`");
    }
    None
}

#[test]
fn net_uses_no_serde_and_nothing_of_the_engine() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/net");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&root)
        .expect("src/net")
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    assert!(
        files
            .iter()
            .all(|f| f.extension().is_some_and(|x| x == "rs")),
        "a directory under src/net needs this scan to walk it: {files:?}"
    );
    assert!(files.len() >= 6, "src/net parsed as {files:?}");
    let mut found = Vec::new();
    for f in &files {
        let src = std::fs::read_to_string(f).unwrap();
        for (n, line) in code(&src) {
            if let Some(why) = violation(&line) {
                found.push(format!("{}:{n}: {why}: {}", f.display(), line.trim()));
            }
        }
    }
    assert!(
        found.is_empty(),
        "net must stand alone:\n{}",
        found.join("\n")
    );
}

/// The scan itself, on lines written to trip it.
#[test]
fn the_scan_sees_code_and_only_code() {
    for bad in [
        "use serde_json::Value;",
        "#[derive(serde::Serialize)]",
        "use crate::config::Settings;",
        "let x = crate::net::http::get(crate::sec::secret());",
        "let u = \"https://x\"; crate::obs::log(u);",
    ] {
        let hit = code(bad).any(|(_, l)| violation(&l).is_some());
        assert!(hit, "missed: {bad}");
    }
    for good in [
        "// the caller parses it with serde",
        "use crate::net::tls::ClientIdentity;",
        "let u = \"https://example.com\"; // crate::config says so",
    ] {
        let hit = code(good).any(|(_, l)| violation(&l).is_some());
        assert!(!hit, "flagged: {good}");
    }
}
