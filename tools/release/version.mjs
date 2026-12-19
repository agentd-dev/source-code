#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// What a release writes besides the manifests, and what it may write.
//
//   node tools/release/version.mjs write           after the release engine set
//                                                  the manifests (projects.json)
//   node tools/release/version.mjs check <commit>  the commit is a release cut
//                                                  and nothing else
//   node tools/release/version.mjs notes <version> the release's changelog section
//
// `write` moves every current version in the docs to the new one, gives "the
// next release" its number, and names the changelog's Unreleased section. A
// version a text gives as history ("up to v1.35.0") stays.

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const MANIFEST = "apps/agentd/Cargo.toml";
const CHANGELOG = "CHANGELOG.md";
const MANIFESTS = [
  MANIFEST,
  "apps/agentd/BUILD.bazel",
  "apps/interface/package.json",
  "apps/interface/package-lock.json",
];
const LOCKS = ["Cargo.lock", "Cargo.bazel.lock.json", "MODULE.bazel.lock"];

const git = (...args) =>
  execFileSync("git", args, { encoding: "utf8", maxBuffer: 256 << 20 });
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** The files that state the current version in prose or in a sample. */
export function isDoc(file) {
  return (
    ["README.md", "apps/agentd/README.md", "apps/site/public/llms.txt",
      "apps/interface/tools/frames.mjs", "apps/site/lib/tui-frames.json",
      "docs/_generated/tui-frames.json"].includes(file) ||
    /^docs\/([^/]+|ext\/[^/]+)\.md$/.test(file) ||
    /^skills\/.+\.md$/.test(file)
  );
}

/** `version` of the `[package]` section. */
export function packageVersion(toml) {
  const m = /^\[package\]$[^[]*?^version = "([^"]+)"$/m.exec(toml);
  if (!m) throw new Error(`${MANIFEST}: no version in [package]`);
  return m[1];
}

// A line break inside a sentence, blockquote markers included.
const GAP = "[\\s>]+";
const HISTORY = `\\b(?:up to|until|before|since|after|from|in|as of|by)${GAP}`;

/** The text with `from` as the current version, at `to`. */
export function rewrite(text, from, to) {
  const [a, b] = [from, to].map((v) => v.replace(/-.*/, "").split("."));
  const minor = (v) => `${v[0]}.${v[1]}`;
  return text
    // The image tags, then the sentence that explains them.
    .replaceAll(`\`${from}\`, \`${minor(a)}\`, \`${a[0]}\`, \`latest\``,
      `\`${to}\`, \`${minor(b)}\`, \`${b[0]}\`, \`latest\``)
    .replaceAll(`(\`${minor(a)}\`)`, `(\`${minor(b)}\`)`)
    .replaceAll(`major line (\`${a[0]}\`)`, `major line (\`${b[0]}\`)`)
    .replace(new RegExp(`(?<!${HISTORY}v?)(?<![\\d.])${esc(from)}(?!\\d|\\.\\d|-(?:rc|canary)\\b)`, "gi"), to);
}

/** "from the next release" as "from v1.36.0". */
export function nameNextRelease(text, to) {
  return text.replace(new RegExp(`\\b(from|in|until|with|before)(${GAP})the${GAP}next${GAP}release\\b`, "gi"),
    (_, word, gap) => `${word}${gap}v${to}`);
}

/** The changelog before the cut, with its Unreleased section named. `generated`
 * is what the engine wrote from the commits, used when nobody wrote a section. */
export function changelog(before, to, generated) {
  if (/^## Unreleased\b/m.test(before)) return before.replace(/^## Unreleased\b/m, `## v${to}`);
  const at = before.search(/^## /m);
  if (at < 0) throw new Error(`${CHANGELOG}: no section`);
  return `${before.slice(0, at)}## v${to}\n\n${generated.trim()}\n\n${before.slice(at)}`;
}

/** The section of one version, without its heading. */
export function notes(text, version) {
  const m = new RegExp(`^## v${esc(version)}(?![\\w.-]).*$`, "m").exec(text);
  if (!m) throw new Error(`${CHANGELOG}: no section for v${version}`);
  const rest = text.slice(m.index + m[0].length);
  const end = rest.search(/^## /m);
  return `${(end < 0 ? rest : rest.slice(0, end)).trim()}\n`;
}

function write() {
  const from = packageVersion(git("show", `HEAD:${MANIFEST}`));
  const to = packageVersion(fs.readFileSync(MANIFEST, "utf8"));
  if (from === to) throw new Error(`${MANIFEST} is still at ${from}: the engine writes it first`);
  const stable = !to.includes("-");
  const waiting = [];
  for (const f of git("ls-files").split("\n").filter(isDoc)) {
    const old = fs.readFileSync(f, "utf8");
    let text = rewrite(old, from, to);
    if (stable) {
      text = nameNextRelease(text, to);
      if (new RegExp(`the${GAP}next${GAP}release`, "i").test(text)) waiting.push(f);
    }
    if (text !== old) fs.writeFileSync(f, text);
  }
  if (waiting.length) {
    throw new Error(`these still wait for "the next release"; say it as "from the next release", or reword: ${waiting.join(", ")}`);
  }
  if (stable) {
    const now = fs.readFileSync(CHANGELOG, "utf8");
    const before = git("show", `HEAD:${CHANGELOG}`);
    const body = /^## .*\n([\s\S]*?)(?=^## |^All notable)/m.exec(now)?.[1] ?? "";
    fs.writeFileSync(CHANGELOG, changelog(before, to, body));
  }
  console.error(`version.mjs: ${from} -> ${to}`);
}

/** Why a commit is not a release cut, as a list; empty when it is one. */
export function problems({ files, from, to, show }) {
  const out = [];
  const same = (a, b) => a === b;
  for (const f of files) {
    if (LOCKS.includes(f) || f === CHANGELOG) continue;
    const [a, b] = [show("before", f), show("after", f)];
    if (a === null || b === null) out.push(`${f}: added or removed`);
    else if (MANIFESTS.includes(f)) {
      if (!same(a.replaceAll(from, to), b.replaceAll(from, to))) out.push(`${f}: more than the version changed`);
    } else if (isDoc(f)) {
      if (!same(nameNextRelease(rewrite(a, from, to), to), b) && !same(rewrite(a, from, to), b)) {
        out.push(`${f}: more than the version changed`);
      }
    } else out.push(`${f}: not a file a release writes`);
  }
  return out;
}

function check(commit) {
  const parents = git("show", "-s", "--format=%P", commit).trim().split(" ");
  if (parents.length !== 1) throw new Error(`${commit} has ${parents.length} parents`);
  const show = (side, f) => {
    try {
      return git("show", `${side === "before" ? parents[0] : commit}:${f}`);
    } catch {
      return null;
    }
  };
  const files = git("diff", "--name-only", "--no-renames", parents[0], commit).split("\n").filter(Boolean);
  const from = packageVersion(show("before", MANIFEST));
  const to = packageVersion(show("after", MANIFEST));
  const bad = problems({ files, from, to, show });
  if (from === to) bad.push(`${MANIFEST}: the version did not change`);
  if (bad.length) throw new Error(`${commit} is not a release cut:\n  ${bad.join("\n  ")}`);
  console.log(`${commit}: ${from} -> ${to}, ${files.length} files, nothing but the release`);
}

function main([cmd, arg]) {
  process.chdir(git("rev-parse", "--show-toplevel").trim());
  if (cmd === "write") return write();
  if (cmd === "check" && arg) return check(arg);
  if (cmd === "notes" && arg) return process.stdout.write(notes(fs.readFileSync(CHANGELOG, "utf8"), arg));
  throw new Error("usage: version.mjs write | check <commit> | notes <version>");
}

if (import.meta.url === pathToFileURL(path.resolve(process.argv[1] ?? "")).href) {
  try {
    main(process.argv.slice(2));
  } catch (e) {
    console.error(`version.mjs: ${e.message}`);
    process.exit(1);
  }
}
