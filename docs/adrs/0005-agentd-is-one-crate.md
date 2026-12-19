# 0005. agentd is one crate

- Status: accepted
- Date: 2026-12-19
- Deciders: Andrii Tsok

## Context

agentd was published as four crates: `agentd-net` (transport), `agentd-mcp` (the MCP client),
`agentd-core` (the engine) and `agentd-cli` (the binary). No crate on crates.io outside this
repository depends on any of them. The split had a price on every change:

- Four versions, four manifests, and a publish order in which each crate waits for the one before
  it to reach the index.
- The feature list written twice. `agentd-cli` mirrored each of `agentd-core`'s features, and CI
  linted and tested both crates in every feature row to catch a drift between them.
- Every name the engine needed from the two small crates was public API under semver, though
  nobody but the engine used it.

## Decision

One published package, `agentd-cli`, with a library `agentd` and a binary `agentd`, in
`apps/agentd`.

- The engine's modules are unchanged. `agentd-net` is the module `agentd::net`. `agentd-mcp` joins
  the module the engine already had for MCP, `agentd::mcp`; no name in the two collided.
- The package keeps the name `agentd-cli`: `cargo install agentd-cli` is the documented install,
  and `agentd` on crates.io belongs to an unrelated project.
- Features keep their names and the default stays `tls`. Every third-party crate resolves with the
  features it had.
- `agentd::net` stays free of `serde` and of the engine. The crate boundary held that before;
  `apps/agentd/tests/net_stands_alone.rs` holds it now.
- The conformance suite still links none of agentd. It needs an HTTPS client, and compiles
  `agentd::net` from its source with `#[path]`, as it already did for the JSON Schema and JSON
  Patch checkers. The alternative, a client of its own, would be a second TLS setup to maintain
  for the same independence: `net` speaks HTTP and knows nothing of what agentd does with it.
- The published versions of `agentd-net`, `agentd-mcp` and `agentd-core` stay on crates.io, not
  yanked. They get no further releases.

## Consequences

- A release publishes one crate, once, with one version.
- An embedder changes one line, and the paths of the two small crates:
  `agentd-core` → `agentd-cli`, `mcp::…` → `agentd::mcp::…`, `net::…` → `agentd::net::…`.
- The transport or the MCP client can no longer be used without compiling the engine. If someone
  needs that, `net` can become a crate again as it stands; `mcp` needs only `net`.
- A change anywhere recompiles one large crate, where a change to the engine used to leave the two
  small ones alone. They were about 4% of the source.
