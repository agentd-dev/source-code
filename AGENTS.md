# agentd: contributor and agent guide

This repo follows the tsok engineering practice. This file holds what is specific to this repo.
`CLAUDE.md` imports it.

## Repo

- Type C, public repo. GitHub-hosted runners only.
- Default branch: `main`. Squash merge. Conventional-commit PR titles. DCO sign-off on every
  commit (`git commit -s`). Licence: AGPL-3.0-only (`docs/adrs/0004-agentd-is-agpl-3.0-only.md`).
- agentd is a Linux-native daemon. CI and the release binaries are Linux only.

| Project | Path | Ships |
|---|---|---|
| agentd-cli | `apps/agentd` | crate (crates.io): the engine (library `agentd`) and the binary; static musl binaries (GitHub Release); OCI image and builder image (GHCR) |
| agentd-conformance | `e2e/conformance` | the black-box behavioural suite (not published) |
| @agentd-dev/cli | `apps/interface` | npm: the TUI and web clients; the hosted UI image (`deploy.yml`) |
| site | `apps/site` | https://agentd.dev (GitHub Pages, `deploy.yml`) |

## Commands

```bash
bazel test //...                                   # every test target
bazel build //... --config=lint --config=fmt       # clippy and rustfmt
bazel build //apps/agentd:agentd_release --config=release \
  --config=x86_64-unknown-linux-musl               # the static release binary
bazel run @multitool//tools/actionlint:cwd         # workflow lint (also zizmor, gitleaks, osv-scanner)
cargo deny check                                   # dependency policy (deny.toml)
./tools/ci/ci-gate.sh                              # the cargo side of CI, locally
```

Native loop (must stay green): `cargo test --workspace --all-features`, and a feature built on
its own (`cargo test -p agentd-cli --features <one>`): `--all-features` hides a broken solo
build. Clients: `cd apps/interface && npm ci && npm run build && npm test`.

## Rules for this repo

- agentd has no users yet. Do not version agentd-owned identifiers (no `/v2` URIs, no
  `config::v2`) and do not keep legacy, compat or migration code: change the thing. Keep only
  versions an external spec requires (A2A 1.0, MCP protocol versions).
- Protocols come from their official SDKs (`rmcp` for MCP; `a2a-lf`, `a2a-pb`, `a2a-server-lf`
  for A2A; `instruction-md`). Do not add an unofficial protocol crate.
- Third-party versions change only in `Cargo.toml` / `Cargo.lock` (or a `package-lock.json`).
  After a `Cargo.lock` change run `CARGO_BAZEL_REPIN=1 bazel mod deps --lockfile_mode=update`
  and commit `Cargo.bazel.lock.json` and `MODULE.bazel.lock`.
- A crate version bump changes `VERSION` in that crate's `BUILD.bazel` too. A new cargo feature
  goes into `tools/bazel/features/Cargo.toml` and `tools/bazel/defs.bzl`. `release_matrix.rs`
  checks both.
- Never edit a release version or create a tag. The maintainer runs `release.yml` by hand on
  `main` (a dry run is the default); it writes the version everywhere and `main` takes the release
  commit. npm and crates.io trust the file `release.yml` and the environment `release` by name. Do
  not rename them.
- A doc that means "from the next release" says exactly that; the cut replaces it with the version.
- Workflows: `ci.yml`, `pr.yml`, `deploy.yml`, `nightly.yml`, `codeql.yml`, and the release
  workflows above. Another file needs an ADR in `docs/adrs/`. Every `uses:` is pinned to a SHA
  with the tag in a comment. CLI tools come from `tools/tools.lock.json` (`@multitool`), not
  from marketplace actions.
- A new job in `ci.yml` goes into `gate.needs`. `CI / gate` is the one check that matters.
- Dependabot opens the dependency PRs. The `lock` job in `pr.yml` repins the Bazel lock files
  on them.
- Secrets: never in code, logs, PR text or chat. Test keys live under `tests/fixtures` or
  `testdata`; a new one that gitleaks reports goes into `.gitleaksignore` after checking it is
  a fixture.
- Docs say what the code does. A doc that describes a flag, field or default is checked by
  tests (`docs_surface_guard`, `docs_samples`); change the doc with the code.

## Where things are

| Path | What |
|---|---|
| `apps/agentd/src/` | the engine: config, runtime, workflows, auth, A2A, `mcp` (the MCP client), `net` (the transport); `main.rs`, `launcher.rs` and `build_info.rs` are the binary |
| `apps/agentd/tests/` | the end-to-end tests |
| `e2e/conformance/` | the behavioural conformance suite (`CONFORMANCE.md`) |
| `apps/interface/`, `apps/site/` | the clients and the website |
| `docs/` | user docs; `docs/rfcs/` designs; `docs/adrs/` decisions |
| `examples/`, `skills/`, `packaging/` | sample configs, the agentd Agent Skill, the builder image and system packaging |
| `tools/release/` | what a release writes, builds and checks (`docs/adrs/0006-releases-continue-semver-on-main.md`) |
| `tools/ci/` | `ci-gate.sh`, schema generation |
| `tools/bench/` | the BFCL benchmark (`nightly.yml`, by hand) |
| `tools/bazel/`, `platforms/`, `toolchains/` | Bazel macros, the features crate, musl platforms |
| `tools/tools.lock.json` | pinned CLI tools for CI |
