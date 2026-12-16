# 0004. agentd is AGPL-3.0-only

- Status: accepted
- Date: 2026-12-16
- Deciders: Andrii Tsok

## Context

The engineering practice has a default licence for new open-source repositories. agentd was
licensed before it adopted the practice: `LICENSE` is the GNU Affero General Public License
version 3, every crate and npm package says `AGPL-3.0-only`, and commercial licences are offered
for proprietary embedding (README, "License"). The practice asks that a repository whose licence
differs from the default records why. This record does that. It does not change the licence.

## Decision

agentd stays AGPL-3.0-only:

- `LICENSE`, the `license` field of every crate (`agentd-core`, `agentd-cli`, `agentd-mcp`,
  `agentd-net`, `agentd-conformance`, and the unpublished `agentd-bazel-features`) and of the npm
  package `@agentd-dev/cli` say `AGPL-3.0-only`.
- agentd is a network daemon. The AGPL's network clause is the point: anyone who runs a modified
  agentd as a service offers its source to the people who use it. Commercial licensing covers
  embedding agentd in proprietary software.
- Contributions are inbound = outbound under AGPL-3.0-only with a DCO sign-off on every commit
  (`CONTRIBUTING.md`, checked by `pr.yml`), not a CLA.
- Dependencies stay permissive. `deny.toml` allows only permissive licences, and excepts
  `AGPL-3.0-only` for agentd's own crates by name, so an AGPL dependency cannot enter unseen.
- Third-party material vendored into the tree keeps its own terms and is listed in `NOTICE`.

## Consequences

- A change to the licence is a separate decision with its own record. It needs the copyright
  holder, and the DCO alone does not grant a relicence of contributions.
- A new crate or package in this repository says `AGPL-3.0-only`, and gets its exception in
  `deny.toml` by name.
- Release tooling that assumes the practice's default licence (package metadata, archive
  contents, generated notices) reads the licence from each project instead.
