# Contributing to agentd

Thanks for contributing!

## Licensing & DCO sign-off

agentd is **AGPL-3.0-only** (see [`LICENSE`](LICENSE)) — contributions are
accepted **inbound = outbound** under the same licence; no CLA is required.
Instead, sign off every commit with the **Developer Certificate of Origin**
(certifying you wrote it / may submit it):

```sh
git commit -s -m "your message"   # appends a Signed-off-by: line
```

`pr.yml` checks for a `Signed-off-by` line on every commit in a PR, and that
the PR title is a conventional commit (`feat: …`, `fix(mcp): …`): the
title becomes the squash-merge commit.

## Source headers

New source files carry an SPDX header on line 1:

```rust
// SPDX-License-Identifier: AGPL-3.0-only
```

## Conformance — keep the served surfaces honest

agentd's conformance is judged by **behaviour**, against the specifications and
the contracts it documents ([`CONFORMANCE.md`](CONFORMANCE.md)). If you change a
served surface (exit codes, the A2A listener, events, config admission, env, the
store contract):

- extend the black-box suite in `e2e/conformance` with a check that
  fails when the change is reverted;
- keep credentials out of every surface a caller can read;
- keep one spelling per name: `AGENTD_` is the only environment prefix, and an
  agentd-owned name carries no version. A renamed or removed key, flag, method
  or variable is deleted outright — no alias, no by-name refusal; the generic
  unknown-name path refuses it.

## Dev workflow

```sh
cargo build -p agentd-cli                      # default features
cargo test --workspace --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --all
cargo run -p agentd-conformance                # the black-box behavioural suite
```

Build with **default** features too, not only `--all-features`: the default
build carries a three-dependency moat (`libc`, `serde`, `serde_json`) that a
full-feature build hides, and a new dependency that lands there is a decision,
not an accident. Features are compile-time, and a feature-solo build is the only way to catch
a `cfg` that only compiles when a neighbour is also on.

### Bazel

cargo is the inner loop; Bazel builds and tests the same code in CI, and
must stay green with it. Run `bazel` (bazelisk, which reads `.bazelversion`)
with a named config, never a list of flags:

```sh
bazel test //...                               # every test target
bazel build //... --config=lint --config=fmt   # clippy and rustfmt
bazel build //apps/agentd:agentd_release --config=release \
  --config=x86_64-unknown-linux-musl           # the static release binary
```

Dependencies stay in `Cargo.toml` and `Cargo.lock`; Bazel reads them through
crate_universe. After a dependency change, re-pin its lock with
`CARGO_BAZEL_REPIN=1 bazel mod deps --lockfile_mode=update` and commit
`Cargo.bazel.lock.json` and `MODULE.bazel.lock`. The version is not
yours to change: a release writes it everywhere
([ADR 0006](docs/adrs/0006-releases-continue-semver-on-main.md)), and
`release_matrix.rs` holds the places equal. A new feature goes into `tools/bazel/features/Cargo.toml` and
`tools/bazel/defs.bzl`, which the same test checks.

### CI

`.github/workflows/ci.yml` runs Bazel (`lint`, `build-test`), the cargo loop
(`test`, the per-feature `features` rows, `static-binary`), the clients
(`interface`, `contract`), the container (`image`), `deny`, and `policy`:
actionlint and zizmor on the workflows, gitleaks over the history and
osv-scanner over every lockfile. `gate` passes only when all of them do.
The tools `policy` runs are pinned in `tools/tools.lock.json`:

```sh
bazel run @multitool//tools/actionlint:cwd
bazel run @multitool//tools/zizmor:cwd -- --offline .github/workflows
bazel run @multitool//tools/gitleaks:cwd -- git --redact --no-banner .
bazel run @multitool//tools/osv-scanner:cwd -- scan source --config=osv-scanner.toml --recursive .
```

A workflow pins every action to a commit SHA with its tag in a comment, from
`actions/*`, `github/*`, `tsok-org/.github` or a short allowlist; sets
`permissions: {}` at the top and asks per job for what it needs; and passes
event data to `run:` through `env:`. Dependabot (`.github/dependabot.yml`)
opens the update PRs, and `pr.yml`'s `lock` job repins the Bazel locks on
them.

By submitting a contribution you agree it is licensed under AGPL-3.0-only and
that you have signed off the DCO.
