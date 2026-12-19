// SPDX-License-Identifier: AGPL-3.0-only
//! agentd — a minimal, MCP-native, reactive agent runtime.
//!
//! One binary that is CLI, daemon, and subagent re-exec. A **supervisor**
//! owns lifecycle, triggers, and the process tree but never reasons; the
//! **agentic loop** lives only inside subagent processes. Tools come only
//! from MCP servers; reactivity comes from MCP resource subscriptions; agents
//! reach each other over A2A.
//!
//! The split is deliberate: because only subagent processes reason, a wedged
//! or runaway model can never take the supervisor down with it, and the
//! supervisor's kill/reap/budget guarantees hold no matter what a model does.
//!
//! Module map below. `agentloop` is named to avoid the `loop` keyword.

pub mod a2a; // A2A surface: principals/roles/authorization + durable tasks
pub mod a2ui; // A2UI 1.0: catalogs, validation of every surface agentd sends, the renderer's actions (RFC 0059 §5)
#[cfg(feature = "aauth")]
pub mod aauth; // agent-side AAuth signing for AAuth-protected MCP endpoints
pub mod agentloop; // the in-child ReAct loop + terminal-status state machine
pub mod auth; // endpoint credential providers + durable token cache: OAuth, AWS SigV4, SPIFFE
pub(crate) mod b64; // base64, std padded + url unpadded — hand-rolled, always compiled
pub mod cel; // CEL expression seam (feature `cel`; always compiled, fail-closed without it)
#[cfg(any(
    feature = "companies",
    all(
        feature = "oauth",
        feature = "tls",
        any(debug_assertions, feature = "internal-mocks")
    )
))]
pub mod companies; // agentd as a Personal Agent at Companies, and the fake Company it is tested against (RFC 0047)
pub mod config; // precedence (built-in<file<env<flag) + validate-at-startup; config::{file,yaml,paths,watch}
pub mod context; // durable transcripts, plan, memory, compaction, skills
#[cfg(feature = "xaa")]
pub mod delegation; // acting for one enrolled person at MCP servers through their IdP: ID-JAG, EMA (RFC 0044)
pub mod engine; // workflow engine: graph model, templates, durable runs + scheduler
pub mod exit; // the public exit-code table + terminal-status -> code map
pub mod governor; // token governor: windowed durable budgets + shedding tactics
pub mod identity; // instance identity from the Kubernetes downward API (env-only)
pub mod intel; // intelligence client + provider adapters
pub mod jsonpatch; // dependency-free JSON Patch (RFC 6902): ui.state patches, AG-UI STATE_DELTA
pub mod jsonschema; // dependency-free JSON Schema subset validator (tool contracts, workflow schemas)
pub mod mcp; // MCP: the blocking client over the official SDK, its transport, agentd's endpoint integration, the A2A peer client + test mocks
pub mod net; // transport primitives: blocking HTTP/1.1 + SSE, TLS, unix sockets, SSRF guard. Serde-free and on its own
pub mod obs; // logging, health, tracing, metrics
#[cfg(feature = "oci")]
pub mod oci; // instruction documents pulled from an OCI artifact registry (RFC 0040)
#[cfg(feature = "x402")]
pub mod payments; // paying for things with x402, only within a spend policy (RFC 0049)
pub mod registry; // tool registry: internal > code > MCP, contracts, overrides, grants
pub mod runtime; // the runtime: event loop, turn workers, lifecycle
pub mod sec; // secrets, tool-scope, gated exec
pub mod sha; // dependency-free SHA-256 (content identity: workflow hashes, skill bodies, artifacts)
pub mod signals; // sigaction + self-pipe wakeup; SIGTERM/INT/CHLD/PIPE/HUP latches
pub mod spending; // allowances: what agentd may spend, over what period, and who approves (RFC 0057)
pub mod state; // durable state model: entities, manifest, inbox, timers, restore
pub mod store; // remote state store adapters: a 4-op contract over MCP tools / HTTP / memory
pub mod subagent; // supervisor<->subagent control protocol
pub mod supervisor; // the reactor, process tree, spawn/reap/liveness/kill/restart
pub mod tools; // CODE-REGISTERED tools — the embedder seam
pub mod triggers; // execution modes + reactive routing + timers
#[cfg(feature = "wimse")]
pub mod wimse; // WIMSE workload identity: WITs, HTTP Message Signatures, WPTs, the SPIFFE Workload API (RFC 0060)
pub mod wire; // MCP + intelligence wire types

/// Crate version, surfaced in logs (`agentd_build_info`) and `--version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Announce a bound loopback listener's address through `addr_file` — the
/// discovery handshake for the built-in test mocks (`--internal-mock-llm`,
/// `--internal-mock-mcp-http`): the harness passes a fresh path, waits for the
/// file to exist, then reads `host:port` from it. Written atomically (tmp +
/// rename) so a waiter never observes a half-written address.
pub fn announce_addr(addr_file: &str, listener: &std::net::TcpListener) -> std::io::Result<()> {
    let addr = listener.local_addr()?;
    let tmp = format!("{addr_file}.tmp");
    std::fs::write(&tmp, addr.to_string())?;
    std::fs::rename(&tmp, addr_file)
}
