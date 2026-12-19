// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { test } from "node:test";
import { changelog, nameNextRelease, notes, packageVersion, problems, rewrite } from "./version.mjs";

const up = (s) => rewrite(s, "1.35.0", "1.36.0");

test("the current version moves, wherever a doc states it", () => {
  for (const [a, b] of [
    ["agentd 1.35.0", "agentd 1.36.0"],
    ["ghcr.io/agentd-dev/agentd:1.35.0 --version", "ghcr.io/agentd-dev/agentd:1.36.0 --version"],
    ["agentd-v1.35.0-x86_64-unknown-linux-musl.tar.gz", "agentd-v1.36.0-x86_64-unknown-linux-musl.tar.gz"],
    ["as in `agentd/1.35.0`. Some", "as in `agentd/1.36.0`. Some"],
    ["| Crate | Version (v1.35.0) |", "| Crate | Version (v1.36.0) |"],
    ["for example v1.35.0.", "for example v1.36.0."],
    ["(`1.35.0`, `1.35`, `1`, `latest`)", "(`1.36.0`, `1.36`, `1`, `latest`)"],
    ["its minor line\n(`1.35`) and", "its minor line\n(`1.36`) and"],
  ]) assert.equal(up(a), b);
  assert.equal(rewrite("(`1.35.0`, `1.35`, `1`, `latest`), its major line (`1`)", "1.35.0", "2.0.0"),
    "(`2.0.0`, `2.0`, `2`, `latest`), its major line (`2`)");
});

test("history and other versions stay", () => {
  for (const s of [
    "Up to v1.35.0 the library was", "Up to\n> v1.35.0 it was", "taken on in v1.35.0 for",
    "since 1.35.0", "after v1.35.0, `cargo tree`", "11.35.0", "1.35.01", "1.35.0.1", "1.35.0-rc.1",
  ]) assert.equal(up(s), s);
});

test("the next release gets its number", () => {
  assert.equal(nameNextRelease("is in `agentd-cli` from the next release. Up", "1.36.0"), "is in `agentd-cli` from v1.36.0. Up");
  assert.equal(nameNextRelease("From the next\n> release it", "1.36.0"), "From v1.36.0 it");
  assert.equal(up(nameNextRelease("From the next release", "1.36.0")), "From v1.36.0");
});

test("the changelog's Unreleased section becomes the release", () => {
  const log = "# Changelog\n\nAbout.\n\n## Unreleased — one crate\n\n- new\n\n## v1.35.0 — pq\n\n- old\n";
  const cut = changelog(log, "1.36.0", "");
  assert.equal(cut, log.replace("## Unreleased", "## v1.36.0"));
  assert.equal(notes(cut, "1.36.0"), "- new\n");
  assert.equal(notes(cut, "1.35.0"), "- old\n");
  assert.throws(() => notes(cut, "1.3"), /no section/);
  const none = "# Changelog\n\nAbout.\n\n## v1.35.0\n\n- old\n";
  assert.equal(notes(changelog(none, "1.36.0", "### Features\n\n- x\n\n"), "1.36.0"), "### Features\n\n- x\n");
});

test("only [package]'s version is the crate's", () => {
  assert.equal(packageVersion('[package]\nname = "a"\nversion = "1.2.3"\n\n[dependencies]\n'), "1.2.3");
  assert.throws(() => packageVersion('[package]\nname = "a"\n\n[x]\nversion = "1"\n'), /no version/);
});

test("a release cut changes versions and nothing else", () => {
  const cut = (f, a, b) =>
    problems({ files: [f], from: "1.35.0", to: "1.36.0", show: (side) => (side === "before" ? a : b) });
  assert.deepEqual(cut("docs/install.md", "agentd 1.35.0\n", "agentd 1.36.0\n"), []);
  assert.deepEqual(cut("docs/features.md", "From the next release\n", "From v1.36.0\n"), []);
  assert.deepEqual(cut("apps/interface/package.json", '"version": "1.35.0"', '"version": "1.36.0"'), []);
  assert.deepEqual(cut("Cargo.lock", "a", "b"), []);
  assert.equal(cut("docs/install.md", "agentd 1.35.0\n", "agentd 1.36.0 | sh\n").length, 1);
  assert.equal(cut("apps/interface/package.json", '"version": "1.35.0"', '"version": "1.36.0", "x": 1').length, 1);
  assert.equal(cut("apps/agentd/src/main.rs", "1.35.0", "1.36.0").length, 1);
  assert.equal(cut(".github/workflows/release.yml", "a", "b").length, 1);
  assert.equal(cut("docs/new.md", null, "x").length, 1);
});
