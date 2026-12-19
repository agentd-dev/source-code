// SPDX-License-Identifier: AGPL-3.0-only
//! The **agentd runtime**: the supervisor's event loop over durable state, the
//! turn workers it spawns, and the lifecycle policy.
//!
//! Startup is strictly ordered, because each step depends on the last:
//! parse+validate config → connect MCP servers (a failed server is contained,
//! not fatal) → connect the store or refuse to start → restore → build the
//! registry, validating overrides against the servers that actually answered →
//! discover skills → resolve the instruction → load workflows → arm start
//! nodes (`once` fires unless a live run was restored, so a restart does not
//! re-fire it) → re-spawn pending subagents → announce `proc.ready` → enter
//! the loop. Nothing accepts outside work before `proc.ready`.

#[cfg(feature = "a2a")]
pub mod a2a_server;
pub mod activity;
#[cfg(all(feature = "xaa", feature = "a2a"))]
pub(crate) mod admission; // AUTH_REQUIRED at a workflow's admission (RFC 0044 §5.4 Door 2)
pub mod artifacts;
pub mod audit;
mod binding_report; // the consumer-alignment report, off the loop (RFC-0028 §3.3)
pub mod breaker;
pub mod children;
#[cfg(feature = "a2a")]
pub(crate) mod client_tools; // the application's own tools: offered, parked, answered (RFC 0059 §4.4)
pub(crate) mod companies; // who reaches a Company's tools, and only through the supervisor (RFC 0047)
#[cfg(feature = "companies")]
pub(crate) mod company_calls; // a Company's agent and APIs, its conversation stream (RFC 0047 §5.5.7–§5.5.8)
#[cfg(feature = "companies")]
pub(crate) mod company_direct; // the User talks with a Company themselves (RFC 0047 §5.8.2)
#[cfg(feature = "companies")]
pub(crate) mod company_operations; // the User approves what the agent does at a Company (RFC 0047 §5.8.1)
#[cfg(feature = "companies")]
pub(crate) mod company_sign_in; // the User signs in at a Company, at their own gate (RFC 0047 §5.7)
#[cfg(feature = "a2a")]
pub mod conversations;
pub(crate) mod decide; // deciding nodes + the decide tool (RFC 0046 P2)
#[cfg(feature = "xaa")]
pub(crate) mod delegated; // delegated servers' calls and the person's consent gates (RFC 0044)
pub(crate) mod drain; // the graceful drain: what runs on, what it stops, what it parks
pub mod env; // system-prompt data + the default template
pub mod events;
#[cfg(feature = "exec")]
pub mod exec; // guarded local command runner behind the `exec` tool (default-OFF)
#[cfg(feature = "xaa")]
pub(crate) mod firings; // act_for firings, and the waits on a person no one else decides (RFC 0044 M4)
pub(crate) mod forwarded; // a caller's forwarded credentials and claims, as its work spends and reads them (RFC 0058 §5)
pub mod freshness; // §7.7 signed-instruction freshness watch: re-fetch + refuse-on-stale
pub mod goal;
pub mod http_node;
pub mod human; // human-in-the-loop: ask_human gates + fallbacks
#[cfg(feature = "a2a")]
pub mod identities; // the identity registry: principal names that survive restarts
pub(crate) mod instances; // instance-tier template children (a full daemon each)
pub(crate) mod intel; // intelligence connections + model resolution (RFC 0046)
pub mod join; // servers down at boot join when they come up
#[cfg(feature = "mcp-events")]
pub mod mcp_events; // MCP Events (RFC 0045): occurrences into declared streams
pub mod mcp_sign_in; // a server dialed on use signs in then, at a gate (RFC 0055 §4.3)
pub mod mcp_tasks; // MCP Tasks (RFC 0050): a step's or a turn's task, followed to its end
pub mod nested;
#[cfg(feature = "x402")]
pub(crate) mod payments; // a step's x402 payment over HTTP, MCP or A2A: the policy, the approver's gate, the ledger (RFC 0049)
pub mod pressure; // disk/memory pressure: shed new work, drain what is in flight
pub mod reactor;
pub(crate) mod registries; // registry servers: resolved on use, pinned per run (RFC 0055 §4)
pub mod reload;
pub(crate) mod retire;
pub(crate) mod run_usage; // each model call's tokens, as an AG-UI run reports them (RFC 0059 §4.2)
pub(crate) mod skills; // the skills catalogue: built, loaded into contexts, its tools (RFC 0051)
pub(crate) mod spending; // allowances as the runtime holds them: live, reported, swept (RFC 0057)
pub mod starts;
pub mod steps;
#[cfg(feature = "xaa")]
pub(crate) mod stepup; // step-up sign-ins as consent gates (RFC 0044 §5.10 L4)
pub(crate) mod streams;
pub(crate) mod subagent_log; // `subagent.log`: a child's last log lines, for the operator
pub mod subagents;
pub mod surface;
pub(crate) mod taint; // which work read outside text, and which holds delegated data (RFC 0044 P2)
pub mod timers;
pub mod tools;
pub mod turns;
pub(crate) mod ui; // A2UI surfaces painted on tasks: ui.render, the ui node, gates asked as forms (RFC 0059 §5)
pub(crate) mod ui_state; // a thread's shared state: the caller's input, the ui.state node, deltas (RFC 0059 §4.4)
pub mod waits;
#[cfg(feature = "a2a")]
pub mod webhooks;
pub(crate) mod withhold; // a tainted result read back by a context holding sensitive + egress
pub mod worker;

pub use reactor::Runtime;

use crate::config::settings::{Loaded, ModelRole, StoreKind};
use crate::context::Contexts;
use crate::context::memory::Memory;
use crate::engine::run::StepStatus;
use crate::governor::Governor;
use crate::mcp::client::McpClient;
use crate::obs::log::{Comp, Level, LogCtx, Logger};
use crate::registry::{Registry, ServerTools};
use crate::state::{Durable, Kind, Policy, now_ms};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The `kid` from a compact JWS's protected header, if any.
#[cfg(feature = "sign")]
fn jws_kid(jws: &str) -> Option<String> {
    let head = jws.split('.').next()?;
    let bytes = crate::b64::url_decode(head).ok()?;
    serde_json::from_slice::<Value>(&bytes)
        .ok()?
        .get("kid")
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// Resolve an Ed25519 verification key (+ its lifecycle state) from a list of
/// key sources: an `instruction://…` uri is read from the serving client and
/// parsed as a JWKS (`keys[] {kid, x, state?}`, revoked keys never returned);
/// anything else is a FILE holding a raw-32 / hex / base64url public key
/// (state "active"). The first source that yields a key matching `kid` (or
/// any key when the JWS names none) wins.
#[cfg(feature = "sign")]
fn resolve_verify_key(
    client: &Arc<McpClient>,
    sources: &[String],
    kid: Option<&str>,
) -> Option<(Vec<u8>, String)> {
    for src in sources {
        if crate::config::attest::is_jwks_uri(src) {
            let Ok(r) = client.read_resource(src, None) else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<Value>(&r.text()) else {
                continue;
            };
            for k in v["keys"].as_array().into_iter().flatten() {
                if k["kty"].as_str() != Some("OKP") || k["crv"].as_str() != Some("Ed25519") {
                    continue;
                }
                if let Some(want) = kid
                    && k["kid"].as_str() != Some(want)
                {
                    continue;
                }
                if let Some(key) = k["x"].as_str().and_then(|t| crate::b64::url_decode(t).ok()) {
                    let state = k["state"].as_str().unwrap_or("active").to_string();
                    return Some((key, state));
                }
            }
        } else if let Ok(key) = crate::config::attest::load_key_file(src) {
            return Some((key, "active".to_string()));
        }
    }
    None
}

/// The listener's RFC 9728 protected-resource metadata (RFC 0044 §5.9):
/// `a2a.resource`, the issuers whose tokens it takes and their scopes,
/// served at the resource's path-inserted well-known URL. None while every
/// issuer signs invocation assertions (RFC 0058 §3): the metadata names
/// authorization servers, and there is none.
#[cfg(all(feature = "a2a", feature = "oauth"))]
fn resource_metadata_of(
    inbound: &crate::a2a::inbound::Inbound,
    settings: &crate::config::settings::Settings,
) -> Option<crate::a2a::serve::ResourceMetadata> {
    if !inbound.has_access_issuer() {
        return None;
    }
    let url =
        crate::auth::http::insert_well_known(inbound.resource()?, "oauth-protected-resource")?;
    let (_, path) = crate::auth::http::split_origin(&url)?;
    let name = settings
        .agent
        .name
        .as_deref()
        .filter(|n| !n.trim().is_empty())
        .unwrap_or("agentd");
    Some(crate::a2a::serve::ResourceMetadata {
        path: path.to_string(),
        body: serde_json::to_vec(&inbound.resource_metadata(name)).unwrap_or_default(),
        url,
    })
}

/// Where the store keeps the audit chain's head.
const AUDIT_CHAIN_HEAD: &str = "chain-head";

/// Open the audit chain `c` names against the head `durable` keeps, and
/// keep each new head there.
fn open_audit_chain(
    c: &crate::config::settings::AuditChain,
    durable: &Arc<Durable>,
) -> Result<(crate::obs::chain::Chain, crate::obs::chain::Opened), String> {
    let head = durable
        .get(Kind::Audit, AUDIT_CHAIN_HEAD)
        .map_err(|e| format!("audit chain: the store's head: {e}"))?
        .and_then(|e| serde_json::from_value(e.state).ok());
    let store = Arc::clone(durable);
    let sink: crate::obs::chain::HeadSink = Box::new(move |h| {
        if let Ok(v) = serde_json::to_value(h) {
            let _ = store.put(Kind::Audit, AUDIT_CHAIN_HEAD, v, None);
        }
    });
    crate::obs::chain::Chain::open(c.options()?, head, Some(sink))
}

/// Check every secret reference in `doc`; prompt for the promptable ones when
/// `--prompt-missing` was given and a controlling terminal exists; report
/// whatever is still missing — all of it, together — and return the exit code
/// if startup cannot proceed.
///
/// Only `{{secret:NAME}}` is promptable: a missing `{{secret-file:…}}` is a
/// path that does not exist (typing its CONTENT at a prompt would not make the
/// file appear), and an undefined `{{config.…}}` is an authoring error whose
/// fix belongs in the file, not in a terminal that will forget it.
fn reference_preflight(
    doc: &Value,
    settings: &crate::config::settings::Settings,
    at: &str,
    log: &Logger,
) -> Option<i32> {
    let mut missing = crate::config::settings::missing_references(doc, at, &settings.vars);
    if missing.is_empty() {
        return None;
    }
    if crate::config::prompt::prompt_missing_requested() {
        let mut found = Vec::new();
        crate::config::settings::scan_references(doc, at, &mut found);
        let mut names: Vec<String> = found
            .into_iter()
            .filter(|r| r.kind == "secret" && !crate::sec::secret::secret_available(&r.name))
            .map(|r| r.name)
            .collect();
        names.sort();
        names.dedup();
        for name in names {
            match crate::config::prompt::read_secret_from_tty(&format!("{name} (secret)")) {
                Ok(v) => crate::sec::secret::set_prompted(&name, v),
                Err(e) => {
                    log.error("prompt.failed", json!({"secret": name, "err": e}));
                    break;
                }
            }
        }
        missing = crate::config::settings::missing_references(doc, at, &settings.vars);
        if missing.is_empty() {
            return None;
        }
    }
    for m in &missing {
        log.error("config.invalid", json!({"error": m}));
    }
    log.error(
        "proc.exit",
        json!({"code": crate::exit::USAGE, "err": format!("{} unresolved reference(s)", missing.len())}),
    );
    Some(crate::exit::USAGE)
}

/// What a caller embedding the daemon in its own process adds to it, beyond
/// the configuration. Nothing here is configuration: it exists only in the
/// process that built it, so no file, flag or variable can set it.
#[derive(Default)]
pub struct RunOpts {
    /// The launcher's slot (`agentd tui` / `agentd ui`): the launch grant its
    /// client signs in with, and for `agentd ui` the launched UI's origin.
    #[cfg(feature = "a2a")]
    pub launch: Option<std::sync::Arc<crate::a2a::oauth::LaunchSlot>>,
}

/// Start the runtime for a loaded configuration and block until it stops.
/// Returns the process exit code: startup failures report before the loop is
/// entered, so a non-zero return here is always a refusal to run rather than a
/// partially started daemon.
pub fn run(loaded: &Loaded, args: &[String], env: &[(String, String)]) -> i32 {
    run_with(loaded, args, env, RunOpts::default())
}

/// [`run`], with what the embedding process adds ([`RunOpts`]).
pub fn run_with(loaded: &Loaded, args: &[String], env: &[(String, String)], opts: RunOpts) -> i32 {
    #[cfg(not(feature = "a2a"))]
    let RunOpts {} = opts;
    let settings = loaded.settings.clone();
    let instance = settings.instance_name();
    let run_id = match settings.lifecycle.run_id.clone() {
        Some(r) => r,
        None => crate::state::ulid::new(),
    };
    // The process's own trace: what belongs to no unit of work — boot,
    // reload, drain, the store, background MCP traffic. An operator's
    // `observability.traceparent` is continued; otherwise it is minted. Each
    // unit of work gets a trace of its own when it is accepted.
    let trace =
        crate::obs::trace::TraceContext::resolve(settings.observability.traceparent.as_deref());
    crate::obs::trace::set_process(trace.clone());
    // Where spans go, before the first one begins; the inherited environment
    // variable is the fallback.
    crate::obs::otel::set_endpoint(settings.observability.otel.endpoint.clone());
    let level = settings
        .observability
        .log_level
        .as_deref()
        .and_then(Level::parse)
        .unwrap_or(Level::Info);
    let mut ctx = LogCtx {
        run_id: run_id.clone(),
        agent_id: "sup".into(),
        agent_path: "0".into(),
        comp: Comp::Supervisor,
        pid: std::process::id(),
        trace_id: None,
        span_id: None,
        parent_span_id: None,
        trace_flags: None,
    };
    ctx.set_trace(&trace);
    let log = Logger::new(ctx, level).with_content(settings.observability.log_content);
    log.info("proc.start", json!({"version": crate::VERSION, "instance": instance, "config_files": loaded.files.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>()}));
    for w in &loaded.warnings {
        log.warn("config.warning", json!({"warning": w}));
    }
    crate::signals::install();
    crate::supervisor::reap::set_child_subreaper();
    // What the supervisor holds stays in it: no process of its uid reads its
    // memory, no core dump holds it, and no child is handed a variable a
    // supervisor-only secret is read from.
    for refused in crate::sec::harden::supervisor() {
        log.warn("proc.harden", json!({"refused": refused}));
    }
    crate::sec::harden::set_reserved(settings.supervisor_only_env());
    crate::sec::harden::set_passthrough(settings.spawn.env_passthrough.clone());
    // Every worker runs as the uid and gid the operator named, when it named
    // them (load refused them where this process cannot drop to them).
    crate::sec::worker::set(settings.spawn.worker());
    if let Some((uid, gid)) = settings.spawn.worker() {
        log.info("proc.worker", json!({"uid": uid, "gid": gid}));
    }
    // Where the configuration holds a supervisor-only key, no child opens
    // the vault, a key file or the audit chain (RFC 0044 P2a); a kernel
    // without Landlock is said out loud, since the P1 residual holds there.
    let protected = settings.supervisor_only_paths();
    if !protected.is_empty() {
        let denied: Vec<String> = protected
            .iter()
            .map(|p| p.path.display().to_string())
            .collect();
        match crate::sec::landlock::abi() {
            Some(abi) => log.info("proc.landlock", json!({"abi": abi, "denied": denied})),
            None => log.warn(
                "proc.landlock.unavailable",
                json!({"denied": denied,
                       "msg": "this kernel has no Landlock: a child of this uid can read these paths (RFC 0044 invariant 1, the P1 residual)"}),
            ),
        }
    }
    crate::sec::landlock::set_protected(protected);
    // The entropy source every secret is minted from, opened before anything
    // listens: a host without one refuses to start rather than failing the
    // first request that needs a token, and no later mint needs a free fd.
    if let Err(e) = crate::sec::random::open() {
        log.error(
            "proc.exit",
            json!({"code": crate::exit::GENERIC, "err": format!("OS randomness (/dev/urandom): {e}")}),
        );
        return crate::exit::GENERIC;
    }
    // Consumer presence (RFC-0028 §3.3): every MCP session this process opens
    // announces which workload it is, alongside name/version.
    crate::mcp::set_workload_label(&instance);
    // Which software is calling, on every request this process and its
    // children make (`http.user_agent`); validated with the settings.
    let user_agent =
        crate::config::settings::render_user_agent(settings.http.user_agent.as_deref(), &instance)
            .and_then(|ua| crate::net::http::set_user_agent(Some(&ua)).map_err(|e| e.to_string()));
    if let Err(e) = user_agent {
        log.error(
            "proc.exit",
            json!({"code": crate::exit::USAGE, "err": format!("http.user_agent: {e}")}),
        );
        return crate::exit::USAGE;
    }
    // A credential that cannot be produced is said on this log.
    crate::auth::report::set_logger(&log);

    // The reference preflight, phase 1: every `{{secret:…}}` / `{{secret-file:…}}`
    // visible in the assembled document, checked BEFORE anything dials out —
    // reported together, optionally filled in interactively. Phase 2 runs after
    // workflow loading, for definitions that arrive from files and URLs.
    if let Some(code) = reference_preflight(&loaded.doc, &settings, "config", &log) {
        return code;
    }
    let envmap = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());

    // Outbound trust anchor.
    #[cfg(feature = "tls")]
    if let Some(path) = settings.security.tls_ca.as_deref()
        && let Err(e) = std::fs::read(path).and_then(|pem| crate::net::tls::install_extra_ca(&pem))
    {
        log.error(
            "proc.exit",
            json!({"code": crate::exit::USAGE, "err": format!("security.tls_ca {path}: {e}")}),
        );
        return crate::exit::USAGE;
    }
    // The TLS key exchange, before the first dial or listener for the same
    // reason: configs are built once and cached.
    #[cfg(feature = "tls")]
    {
        use crate::config::settings::PostQuantum;
        use crate::net::tls::{KeyExchange, install_key_exchange, key_exchange_groups};
        let k = match settings.security.post_quantum {
            PostQuantum::Preferred => KeyExchange::Preferred,
            PostQuantum::Required => KeyExchange::Required,
        };
        if let Err(e) = install_key_exchange(k) {
            log.error(
                "proc.exit",
                json!({"code": crate::exit::USAGE, "err": format!("security.post_quantum: {e}")}),
            );
            return crate::exit::USAGE;
        }
        log.info(
            "tls.key_exchange",
            json!({"post_quantum": match k { KeyExchange::Preferred => "preferred", KeyExchange::Required => "required" },
                   "groups": key_exchange_groups()}),
        );
    }
    // An instance child takes the channel its parent handed it at spawn —
    // the one way it reaches its parent — before anything else is opened.
    #[cfg(unix)]
    if std::env::var_os(crate::supervisor::reap::INSTANCE_CHILD_ENV).is_some() {
        log.info(
            "instance.channel",
            json!({"held": crate::a2a::channel::take_inherited()}),
        );
    }
    // The AAuth identity, set up — the provider's metadata verified, the first
    // agent token fetched — before anything is dialed. It signs this
    // process's MCP, model and A2A requests; each turn worker and subagent is
    // handed it with its spawn (`aauth::handoff`) and an instance child is
    // composed it — its parent's key, which it loads and never makes — so the
    // whole tree signs as one agent.
    #[cfg(feature = "aauth")]
    if let Some(a) = &settings.security.aauth {
        let aauth = crate::config::AAuthSettings {
            provider: a.provider.clone(),
            key_file: a
                .key_file
                .clone()
                .unwrap_or_else(|| "/var/lib/agentd/aauth-key".into()),
            create_key: std::env::var_os(crate::supervisor::reap::INSTANCE_CHILD_ENV).is_none(),
            enrollment_token: a.enroll_token.as_ref().map(|s| s.0.clone()),
            enroll_assertion_file: a.enroll_assertion_file.clone(),
            person_server: a.person_server.clone(),
        };
        if let Err(e) = crate::aauth::setup(&aauth, Duration::from_secs(30)) {
            log.error("proc.exit", json!({"code": crate::exit::USAGE, "err": e}));
            return crate::exit::USAGE;
        }
    }

    // Resource containment: arm the process-tree cgroup so
    // each spawned child (turn workers + subagents) is placed in its own leaf
    // with the configured `memory.max`/`pids.max`, and gets `cgroup.kill` atomic
    // teardown. A no-op unless `security.cgroup.spec` is set.
    #[cfg(unix)]
    if settings.security.cgroup.spec.is_some() {
        let c = &settings.security.cgroup;
        if let Some(configured) = crate::supervisor::cgroup::configure(
            c.spec.as_deref(),
            c.memory_max.as_deref(),
            c.pids_max.as_deref(),
        ) {
            log.info("cgroup.armed", json!({"parent": configured.parent.display().to_string(), "limits_unavailable": configured.limits_unavailable}));
        }
    }

    // agentd's Client ID Metadata Document (RFC 0052): its key loaded, or
    // created `0600`, before any token request signs with it, and its two
    // documents kept for the A2A listener when it serves them.
    #[cfg(feature = "oauth")]
    #[cfg_attr(not(feature = "a2a"), allow(unused_variables))]
    let client_documents = match &settings.security.client {
        None => Vec::new(),
        Some(c) => match crate::auth::client_metadata::of_client(c) {
            Ok(id) if c.serve => id.documents(),
            Ok(_) => Vec::new(),
            Err(e) => {
                log.error("proc.exit", json!({"code": crate::exit::USAGE, "err": e}));
                return crate::exit::USAGE;
            }
        },
    };

    // Intelligence: every connection's credential, resolved once here (a
    // header is applied per dial; a token file and a login cache are read at
    // each one). The models are not: they resolve at each call.
    let intel = match intel::Conns::build(&settings, &envmap) {
        Ok(c) => c,
        Err(e) => {
            log.error("proc.exit", json!({"code": crate::exit::USAGE, "err": e}));
            return crate::exit::USAGE;
        }
    };

    // MCP servers (contained failures: a down server is logged; tools that need
    // it are unavailable; the store server must be up).
    let mut mcp: BTreeMap<String, Arc<McpClient>> = BTreeMap::new();
    let mut mcp_specs = BTreeMap::new();
    let mut server_tools: Vec<ServerTools> = Vec::new();
    let mcp_timeout = settings
        .mcp
        .default_timeout
        .map(|d| d.0)
        .unwrap_or(Duration::from_secs(60));
    // The dial-time backstop behind boot validation: under `closed` egress
    // an endpoint with no service-catalog entry must never reach the socket,
    // whichever path assembled it; nor may a spec that cannot be built.
    let mut dial = match reload::dial_specs(&settings) {
        Ok(specs) => specs,
        Err(errs) => {
            log.error(
                "proc.exit",
                json!({"code": crate::exit::USAGE, "err": errs.join("; ")}),
            );
            return crate::exit::USAGE;
        }
    };
    for s in &settings.mcp.servers {
        let Some(spec) = dial.remove(&s.name) else {
            continue;
        };
        // A Company's server is the supervisor's to dial, after discovery
        // and a Session: it joins off the loop (`join`), never here.
        if spec.company.is_some() {
            mcp_specs.insert(s.name.clone(), spec);
            continue;
        }
        // A delegated server is dialled only by the supervisor's pool, with
        // an enrolled person's minted token: never at boot, and never with
        // agentd's own credential (RFC 0044 §5.7).
        if spec.delegated {
            mcp_specs.insert(s.name.clone(), spec);
            continue;
        }
        // A `connect: on_use` server is dialed when something first needs it
        // (`join`), never at boot.
        if s.on_use() {
            log.info("mcp.connect.deferred", json!({"server": s.name}));
            mcp_specs.insert(s.name.clone(), spec);
            continue;
        }
        // A registry server's endpoint is its registry's record's, read off
        // the loop when it is dialed (`join`), so even one dialed at boot
        // joins that way.
        if s.registry.is_some() {
            mcp_specs.insert(s.name.clone(), spec);
            continue;
        }
        let per_timeout = s.timeout.map(|d| d.0).unwrap_or(mcp_timeout);
        match crate::mcp::from_spec(&spec, per_timeout)
            .map(supervisor_client)
            .and_then(|mut c| c.initialize().map(|()| c))
        {
            Ok(mut c) => {
                c.set_tool_meta(crate::mcp::tool_meta(&run_id, &instance));
                let tools = c.list_tools().unwrap_or_default();
                // What the connect's priming list and this one dropped.
                report_dropped_tools(&log, &s.name, &c);
                log.info(
                    "mcp.connect",
                    json!({"server": s.name, "tools": tools.len(),
                           "protocol": c.protocol_version()}),
                );
                server_tools.push(ServerTools {
                    name: s.name.clone(),
                    ns: s.ns.clone(),
                    tags: spec.tags.clone(),
                    tools,
                });
                mcp.insert(s.name.clone(), Arc::new(c));
            }
            Err(e) => {
                log.warn(
                    "mcp.connect.fail",
                    json!({"server": s.name, "err": e.to_string()}),
                );
                crate::obs::metrics::record_mcp_connect_failure(&s.name);
            }
        }
        mcp_specs.insert(s.name.clone(), spec);
    }

    // The store. `none` means an in-process store, which is only ever the
    // right answer for a job-shaped instance: a long-lived one either
    // defaults to `file` or asks for `none` in writing, and validation
    // refuses that combination before startup gets here.
    let store = match settings.store.kind {
        StoreKind::None => {
            log.warn(
                "store.none",
                json!({"note": "no durable store: state lives in this process only (job shape)"}),
            );
            Arc::new(crate::store::memory::MemoryStore::new()) as crate::store::SharedStore
        }
        _ => {
            let mcp_ref = mcp.clone();
            match crate::store::open(&settings.store, &|name: &str| {
                mcp_ref
                    .get(name)
                    .map(|c| c.clone() as Arc<dyn crate::store::mcp::McpCall>)
            }) {
                Ok(Some(s)) => s,
                Ok(None) => Arc::new(crate::store::memory::MemoryStore::new()),
                Err(e) => {
                    log.error("proc.exit", json!({"code": crate::exit::MCP_REQUIRED_DOWN, "err": format!("store: {e}")}));
                    return crate::exit::MCP_REQUIRED_DOWN;
                }
            }
        }
    };
    let durable = Arc::new(Durable::new(
        store,
        settings.store.prefix(),
        &instance,
        Policy::from_settings(&settings.store),
        Some(log.clone()),
    ));

    // Restore. A store that cannot be read is fatal: starting with an empty
    // view of state a previous life already wrote would silently re-run
    // finished work.
    let restored = match durable.restore() {
        Ok(r) => r,
        Err(e) => {
            log.error(
                "proc.exit",
                json!({"code": crate::exit::MCP_REQUIRED_DOWN, "err": format!("restore: {e}")}),
            );
            return crate::exit::MCP_REQUIRED_DOWN;
        }
    };
    // The file store, named out loud. Durability is a property of the
    // DIRECTORY, not of agentd: on a mounted volume this survives anything, on
    // a container's writable layer it survives a restart of this process and
    // not a reschedule. A store that implies more durability than it delivers
    // is the dangerous case, so the path, the life we are in and whether it was
    // chosen or defaulted all go on one line. Logged after `restore` because
    // that is where the manifest's `generation` becomes known — a fresh
    // instance has no manifest and is generation 1.
    if settings.store.kind == StoreKind::File {
        let root = crate::config::settings::file_store_root(&settings.store);
        log.info(
            "store.file",
            json!({
                "path": root.display().to_string(),
                "generation": restored.manifest.as_ref().map(|m| m.generation).unwrap_or(1),
                // `store.kind` absent from the effective document (files ← env ←
                // flags) is exactly what `load` defaulted to `file`.
                "defaulted": loaded.doc.pointer("/store/kind").is_none(),
                "msg": "durable state is on the local filesystem; it survives a restart of this process but not a move to another host — use store.kind mcp|http for a fleet",
            }),
        );
    }

    // The hash-chained audit log (RFC 0044 P2a), verified from its oldest
    // kept record to the head the store keeps, before anything is served or
    // any grant loaded: a chain that does not hold is a refusal to start.
    let audit_chain = match &settings.observability.audit.chain {
        None => None,
        Some(c) => match open_audit_chain(c, &durable) {
            Ok((chain, opened)) => {
                if let Some(n) = opened.repaired {
                    log.warn(
                        "audit.chain.repaired",
                        json!({"path": c.path, "dropped_bytes": n}),
                    );
                }
                log.info(
                    "audit.chain.open",
                    json!({"path": c.path, "records": opened.records, "segments": opened.segments,
                           "retired": opened.retired, "head": chain.head().seq}),
                );
                Some(Arc::new(chain))
            }
            Err(e) => {
                log.error("proc.exit", json!({"code": crate::exit::USAGE, "err": e}));
                return crate::exit::USAGE;
            }
        },
    };

    // Acting for the enrolled person (RFC 0044): the grants loaded, nothing
    // minted. A delegated server's tools come from its catalogue — the
    // operator's file, or what its first delegated connection listed.
    #[cfg(feature = "xaa")]
    let delegation = match crate::delegation::Delegation::build(
        &settings,
        Arc::clone(&durable),
        audit_chain.clone(),
        &log,
    ) {
        Ok(d) => d,
        Err(e) => {
            log.error("proc.exit", json!({"code": crate::exit::USAGE, "err": e}));
            return crate::exit::USAGE;
        }
    };
    #[cfg(feature = "xaa")]
    if let Some(d) = &delegation {
        for s in settings
            .mcp
            .servers
            .iter()
            .filter(|s| d.is_delegated(&s.name))
        {
            if let Some(tools) = d.catalogue(&s.name) {
                server_tools.push(ServerTools {
                    name: s.name.clone(),
                    ns: s.ns.clone(),
                    tags: mcp_specs
                        .get(&s.name)
                        .map(|sp: &crate::config::McpServerSpec| sp.tags.clone())
                        .unwrap_or_default(),
                    tools,
                });
            }
        }
    }

    // The tool registry. Overrides are validated against the servers that
    // actually connected, so an override naming a tool nothing offers is a
    // startup error rather than a silent no-op.
    let registry = match Registry::build(&settings, &server_tools) {
        Ok(r) => r,
        Err(errs) => {
            for e in &errs {
                log.error("config.invalid", json!({"error": e}));
            }
            log.error(
                "proc.exit",
                json!({"code": crate::exit::USAGE, "err": "tool registry"}),
            );
            return crate::exit::USAGE;
        }
    };
    for w in &registry.warnings {
        log.warn("registry.warning", json!({"warning": w}));
    }

    // The skills catalogue: the sources' Skills extension, the folders and
    // the instruction's own (RFC 0051).
    let (catalogue, notes) = skills::build(&settings, &mcp);
    skills::say(&log, notes);

    // Channels.
    let (events_tx, events_rx) = std::sync::mpsc::channel();
    // Child frames ride the SAME channel the loop parks on: a frame arriving
    // while the reactor is in `recv_timeout` must WAKE it rather than wait for
    // the next tick, or a subagent's 5 ms answer costs a full tick of latency.
    //
    // The readers send DIRECTLY into this channel — no forwarder thread — so
    // that joining a child's reader is a real ordering guarantee: everything
    // the child wrote is IN the queue when join returns, and a reap requeued
    // after it necessarily lands behind those frames. An intermediate hop
    // would break that, letting the requeued reap overtake frames still
    // sitting in the hop's own queue and settle a child before its last
    // words were read.
    let child_tx: crate::supervisor::spawn::FrameSink = {
        let events_tx = events_tx.clone();
        std::sync::Arc::new(move |node, msg| {
            events_tx.send(events::Event::Child(node, msg)).is_ok()
        })
    };
    let (reap_tx, reap_rx) = std::sync::mpsc::channel();
    let exe = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("agentd"));

    // A tier that declares its window replaces the guess from the model NAME,
    // which is a substring match and simply wrong for any provider whose
    // naming does not happen to match; with routes, the smallest window any
    // turn may run in.
    let model_window = settings
        .context
        .model_window
        .unwrap_or_else(|| settings.intelligence.turn_window());
    // Pressure watches the FILE store's filesystem (a memory/mcp/http store's
    // durability does not live on this disk). `min_free` defaults to 256MB:
    // a checkpoint failure at ENOSPC halts the daemon, so at that point
    // shedding new work while draining is strictly better than dying mid-write.
    let pressure = {
        use crate::config::settings::StoreKind;
        let (path, shed) = if settings.store.kind == StoreKind::File {
            let root = crate::config::settings::file_store_root(&settings.store);
            let min = settings
                .store
                .file
                .as_ref()
                .and_then(|f| f.min_free.as_deref())
                .map(super::runtime::pressure::parse_bytes)
                .transpose()
                .unwrap_or_else(|e| {
                    log.warn("config.warning", json!({"warning": format!("store.file.min_free: {e}; using the 256MB default")}));
                    None
                })
                .unwrap_or(256 << 20);
            (Some(root), min)
        } else {
            (None, 0)
        };
        std::sync::Arc::new(pressure::Pressure::new(path, shed))
    };

    // The Personal Agent: its identity loaded (the key created `0600` when
    // absent) and its Companies registered. Nothing is dialled here: each
    // Company's MCP servers join off the loop, as a server down at boot does
    // (`join`), so a Company that does not answer holds nothing up.
    // What each allowance was charged (RFC 0057): read before either rail
    // can charge one.
    let spending = match crate::spending::Spending::open(Arc::clone(&durable)) {
        Ok(s) => {
            match s.set_allowances(crate::spending::Allowance::all(&settings.security.payments)) {
                Ok(()) => Arc::new(s),
                Err(e) => {
                    log.error("proc.exit", json!({"code": crate::exit::USAGE, "err": e}));
                    return crate::exit::USAGE;
                }
            }
        }
        Err(e) => {
            log.error("proc.exit", json!({"code": crate::exit::USAGE, "err": e}));
            return crate::exit::USAGE;
        }
    };
    #[cfg(feature = "companies")]
    let companies = match crate::companies::Supervisor::build(
        &settings,
        Arc::clone(&durable),
        &log,
        Arc::clone(&spending),
    ) {
        Ok(c) => c,
        Err(e) => {
            log.error("proc.exit", json!({"code": crate::exit::USAGE, "err": e}));
            return crate::exit::USAGE;
        }
    };
    #[cfg(all(feature = "a2a", feature = "oauth"))]
    let inbound = crate::a2a::inbound::Inbound::build(&settings, &log);
    // WIMSE (RFC 0060): every identity source of this process reports to
    // the log — and so the `_runtime` stream — and the listeners' verifier
    // reads the trust domains' keys now, so one that does not read refuses
    // the start.
    #[cfg(feature = "wimse")]
    let wimse = {
        crate::wimse::set_observer(identity_observer(log.clone()));
        match crate::wimse::inbound::Verifier::new(&settings.wimse) {
            Ok(v) => v,
            Err(e) => {
                log.error(
                    "proc.exit",
                    json!({"code": crate::exit::USAGE, "err": format!("wimse: {e}")}),
                );
                return crate::exit::USAGE;
            }
        }
    };
    // The spend policy, the wallets and the ledger (RFC 0049): a wallet key
    // that does not open to its address refuses the start, and a payment
    // still out when the last life stopped is unknown from here on.
    #[cfg(feature = "x402")]
    let (payments, payments_restored) =
        match crate::payments::Payments::build(&settings, Arc::clone(&durable), &log) {
            Ok(Some((p, restored))) => (Some(p), restored),
            Ok(None) => (None, Vec::new()),
            Err(e) => {
                log.error("proc.exit", json!({"code": crate::exit::USAGE, "err": e}));
                return crate::exit::USAGE;
            }
        };
    #[cfg(feature = "x402")]
    if let Some(p) = &payments {
        spending.count_x402(Arc::clone(p) as Arc<dyn crate::spending::Counted>);
    }
    let mut rt = Runtime {
        spending,
        spending_swept_ms: 0,
        instance: instance.clone(),
        run_id: run_id.clone(),
        durable,
        audit_chain,
        #[cfg(feature = "companies")]
        companies,
        #[cfg(feature = "companies")]
        company_sign_ins: BTreeMap::new(),
        #[cfg(feature = "companies")]
        company_operations: BTreeMap::new(),
        #[cfg(feature = "companies")]
        company_directs: BTreeMap::new(),
        #[cfg(feature = "xaa")]
        delegation,
        #[cfg(feature = "x402")]
        payments,
        #[cfg(feature = "x402")]
        payment_gates: BTreeMap::new(),
        #[cfg(feature = "x402")]
        payment_closed: std::collections::VecDeque::new(),
        #[cfg(feature = "x402")]
        payments_swept_ms: 0,
        #[cfg(feature = "x402")]
        payment_rejections: Default::default(),
        #[cfg(all(feature = "a2a", feature = "oauth"))]
        inbound,
        #[cfg(feature = "wimse")]
        wimse,
        #[cfg(feature = "xaa")]
        consents: BTreeMap::new(),
        #[cfg(feature = "xaa")]
        consented_steps: BTreeMap::new(),
        #[cfg(feature = "xaa")]
        consented_once: BTreeMap::new(),
        #[cfg(feature = "xaa")]
        once_swept_ms: 0,
        #[cfg(feature = "xaa")]
        consents_asked: BTreeMap::new(),
        #[cfg(all(feature = "xaa", feature = "a2a"))]
        held_starts: BTreeMap::new(),
        #[cfg(all(feature = "xaa", feature = "a2a"))]
        admission_offers: BTreeMap::new(),
        #[cfg(feature = "xaa")]
        elicits: BTreeMap::new(),
        mcp,
        mcp_specs,
        resubscribe_retry: BTreeMap::new(),
        release_due_ms: 0,
        #[cfg(feature = "mcp-events")]
        mcp_events: Default::default(),
        mcp_tasks: Default::default(),
        joining: Default::default(),
        mcp_sign_ins: BTreeMap::new(),
        registries: Default::default(),
        registry,
        contexts: Contexts::new(model_window),
        memory: Memory::new(
            settings.memory.max_value_bytes.unwrap_or(65_536) as usize,
            settings.memory.list_default_limit.unwrap_or(100) as usize,
        ),
        artifacts: artifacts::Artifacts::new(),
        skills: catalogue,
        governor: Governor::new(&settings.intelligence.budget),
        workflows: BTreeMap::new(),
        configured_workflows: Default::default(),
        runs: BTreeMap::new(),
        children: children::Children::new(exe, child_tx, reap_tx),
        timers: timers::Timers::new(),
        events_rx,
        events_tx,
        binding_reports: Default::default(),
        reap_rx,
        pending: Vec::new(),
        turn_queue: Default::default(),
        staged_turns: BTreeMap::new(),
        inbox_queue: Default::default(),
        subagents: BTreeMap::new(),
        instruction: reactor::Instruction {
            version_id: None,
            delivered_digest: None,
            id: None,
            text: String::new(),
            source: "static",
            uri: None,
            server: None,
            version: 1,
        },
        job_shape: false,
        forwards_in_flight: Default::default(),
        // Populated lazily: a principal's ID is derived when the caller is
        // resolved (`user:<sub>`), not declared in config, so the quotas an
        // operator wrote can only be indexed once someone presents them.
        principal_budgets: BTreeMap::new(),
        principal_labels: BTreeMap::new(),
        // Seeded from the rules, so work restored with an owner acts with
        // that owner's role and grants in force now — the operator included
        // — before anyone has presented anything.
        principal_index: crate::a2a::principals::declared_principals(&settings.a2a),
        exit: None,
        draining: false,
        lifetime_spent: false,
        paused: false,
        drain_started: None,
        drain_reason: String::new(),
        drain_forced: false,
        drain_instances: Default::default(),
        respawn_waits: Default::default(),
        recomposing: Default::default(),
        once_fired: Default::default(),
        private_instances: None,
        instance_doors: Default::default(),
        #[cfg(feature = "a2a")]
        instance_followers: instances::Followers::new(instances::FOLLOWERS_MAX),
        instances_metered_at: 0,
        drain_left: Default::default(),
        idle_since: None,
        intel,
        trace,
        started: Instant::now(),
        seq: 0,
        process_nonce: crate::state::ulid::new(),
        counters: Default::default(),
        refusal: None,
        job_runs: Vec::new(),
        executing: BTreeMap::new(),
        last_manifest_flush: Instant::now(),
        #[cfg(feature = "metrics")]
        shape_at: None,
        goal_judge_at: None,
        freshness_deadline_ms: None,
        freshness_frozen: false,
        served_machinery: None,
        machinery_in_force: None,
        machinery_noted: None,
        machinery_reload: false,
        machinery_first_read: true,
        #[cfg(feature = "a2a")]
        tasks: BTreeMap::new(),
        #[cfg(feature = "a2a")]
        event_to_task: BTreeMap::new(),
        #[cfg(feature = "a2a")]
        a2ui_surfaces: Default::default(),
        #[cfg(feature = "a2a")]
        a2ui_painted: Default::default(),
        #[cfg(feature = "a2a")]
        a2ui_call_tasks: Default::default(),
        ui_state_log: Default::default(),
        #[cfg(feature = "a2a")]
        tasks_swept: Instant::now(),
        #[cfg(feature = "a2a")]
        idem_sweep: Default::default(),
        #[cfg(feature = "a2a")]
        conv_index: Default::default(),
        #[cfg(feature = "a2a")]
        #[cfg(feature = "a2a")]
        a2a_feed: None,
        #[cfg(feature = "a2a")]
        reserved_task_id: None,
        #[cfg(feature = "a2a")]
        a2a_active: surface::Active::NONE,
        #[cfg(feature = "a2a")]
        a2a_trace: None,
        #[cfg(feature = "a2a")]
        a2a_span: None,
        #[cfg(feature = "a2a")]
        a2a_transport: a2a_server::TRANSPORT_A2A,
        #[cfg(feature = "a2a")]
        a2a_sink: None,
        #[cfg(feature = "a2a")]
        a2a_serving: None,
        #[cfg(feature = "a2a")]
        webhook_handler: None,
        activity: BTreeMap::new(),
        usage_ledger: Default::default(),
        last_root_reply: None,
        root_turn_exit: None,
        #[cfg(feature = "a2a")]
        feed_marks: BTreeMap::new(),
        #[cfg(feature = "a2a")]
        feed_last: Instant::now(),
        status_values_cache: std::sync::Mutex::new(None),
        read_flows: std::sync::Mutex::new(Vec::new()),
        #[cfg(feature = "a2a")]
        webhook_callbacks: std::sync::Arc::new(std::sync::Mutex::new(
            std::collections::HashMap::new(),
        )),
        #[cfg(feature = "a2a")]
        webhook_sync: std::collections::HashMap::new(),
        pressure: pressure.clone(),
        pressure_seen: pressure::Level::Ok,
        resched: false,
        reap_deferred: Default::default(),
        step_rates: Default::default(),
        settings_doc: loaded.doc.clone(),
        args: args.to_vec(),
        env: env.to_vec(),
        pinned: BTreeMap::new(),
        retiring: BTreeMap::new(),
        pin_written: Default::default(),
        recent_signals: BTreeMap::new(),
        memory_keys: std::collections::HashMap::new(),
        stream_dirty: false,
        start_held: Default::default(),
        settings,
        log: log.clone(),
    };

    // Adopt the restored state.
    let lost_ctx = rt.contexts.restore(restored.of(Kind::Context));
    if !lost_ctx.is_empty() {
        log.warn("restore.context.lost", json!({"ids": lost_ctx}));
    }
    rt.timers.restore(restored.timers());
    rt.artifacts.restore(restored.of(Kind::Artifact));
    let mut replayed: Vec<(String, String)> = Vec::new();
    for env in restored.of(Kind::Run) {
        match serde_json::from_value::<crate::engine::RunState>(env.state.clone()) {
            Ok(mut r) => {
                r.dirty = false;
                if !r.status.is_terminal() {
                    // A run carries on in the trace it started in; one
                    // recorded before runs had traces starts one now.
                    if r.trace.is_none() {
                        r.trace = Some(crate::obs::trace::TraceContext::mint());
                    }
                    // Replay policy: a step left `running` by the crash is
                    // re-executed under the SAME idempotency key, so a remote
                    // that already saw the first attempt can deduplicate it;
                    // a suspended step keeps the wait it was parked on.
                    for (id, st) in r.steps.iter_mut() {
                        if st.status == StepStatus::Running {
                            log.in_trace(r.trace.as_ref()).info(
                                "restore.step.replay",
                                json!({"run": r.id, "step": id, "attempt": st.attempt}),
                            );
                            st.status = StepStatus::Pending;
                            st.worker = None;
                            // The step's `on_replay` policy is applied in a
                            // second pass: the definitions are not loaded yet
                            // here, and the policy lives in the definition.
                            replayed.push((r.id.clone(), id.clone()));
                        }
                    }
                    r.status = crate::engine::RunStatus::Running;
                    r.dirty = true;
                }
                rt.runs.insert(r.id.clone(), r);
            }
            Err(e) => log.warn(
                "restore.run.corrupt",
                json!({"id": env.id, "err": e.to_string()}),
            ),
        }
    }
    for env in restored.of(Kind::Subagent) {
        match serde_json::from_value::<reactor::SubagentRecord>(env.state.clone()) {
            Ok(s) => {
                rt.subagents.insert(s.handle.clone(), s);
            }
            Err(e) => log.warn(
                "restore.subagent.corrupt",
                json!({"id": env.id, "err": e.to_string()}),
            ),
        }
    }
    // Ids carry on above the highest a restored record holds. The counter
    // began at 0 in every process, so a new child could be handed `sub-1`
    // while a restored `sub-1` stood, and its record replaced the old one.
    rt.seq = rt
        .subagents
        .keys()
        .filter_map(|h| h.rsplit_once('-').and_then(|(_, n)| n.parse::<u64>().ok()))
        .max()
        .unwrap_or(0);
    #[cfg(feature = "a2a")]
    {
        rt.restore_a2a_tasks(restored.of(Kind::Task));
        rt.restore_a2ui_surfaces(restored.of(Kind::Surface));
        // Every caller's `contextId`s still name the conversations they
        // named: a message after the restart continues one, rather than
        // being bound to a fresh one beside it.
        rt.conv_index = conversations::ConversationIndex::rebuild(&rt.contexts, &rt.tasks);
    }
    if let Some(m) = &restored.manifest {
        rt.governor.restore(&m.budget, now_ms());
    }
    for ev in restored.inbox_pending() {
        rt.inbox_queue.push_back(ev);
    }
    if restored.manifest.is_some() {
        log.info("restore.adopted", json!({"runs": rt.runs.len(), "contexts": rt.contexts.len(), "subagents": rt.subagents.len(), "timers": rt.timers.len(), "artifacts": rt.artifacts.len(), "inbox_pending": rt.inbox_queue.len(), "lost": restored.lost.len()}));
        rt.restore_pins();
        // Audit the restore: adopting a previous life's durable state is a
        // trust event, and any entity that could not be read back is recorded
        // as `lost` so the gap is visible rather than inferred from silence.
        rt.audit(audit::AuditEvent {
            action: "restore",
            target: json!({"runs": rt.runs.len(), "subagents": rt.subagents.len(), "inbox_pending": rt.inbox_queue.len(), "lost": restored.lost.len()}),
            outcome: if restored.lost.is_empty() { "restored" } else { "restored_with_loss" },
            principal: Some("system"),
            role: Some("system"),
            request_id: None,
            sid: None,
            trace: None,
            link: None,
            workload: None,
        });
    }
    // A payment the last life left out is `unknown` from here on: its
    // `authorized` record is closed in the chain (RFC 0049 D10).
    #[cfg(feature = "x402")]
    rt.payments_restored(payments_restored);

    // The instruction: either static text, or a resource URI that is read
    // now and subscribed to so later updates reach the agent. An `oci://`
    // reference was already pulled and folded at CONFIG LOAD (its machinery
    // had to join the config); here it only records its provenance — the uri
    // the freshness watch re-pulls, and the manifest digest that pins what ran.
    if let Some(origin) = rt.settings.agent.instruction_origin.clone() {
        rt.instruction.text = rt.settings.agent.instruction.clone().unwrap_or_default();
        rt.instruction.source = "oci";
        rt.instruction.uri = Some(origin.uri.clone());
        log.info(
            "instruction.loaded",
            json!({"uri": origin.uri, "manifest_digest": origin.manifest_digest,
                   "bytes": rt.instruction.text.len(), "version": rt.instruction.version}),
        );
    } else if let Some(text) = rt.settings.agent.instruction.clone() {
        if crate::config::settings::looks_like_resource_uri(&text) {
            match rt.subscribe_instruction(&text) {
                Ok(()) => {}
                Err(e) => {
                    log.error("proc.exit", json!({"code": crate::exit::MCP_REQUIRED_DOWN, "err": format!("agent.instruction {text}: {e}")}));
                    return crate::exit::MCP_REQUIRED_DOWN;
                }
            }
        } else {
            rt.instruction.text = text;
        }
    }
    // A folder instruction says WHICH documents it combined, in the order it
    // combined them. Without it the agent's standing policy is the one input
    // an operator cannot reconstruct from the config alone.
    if let Some(dir) = rt.settings.agent.instruction_spec.dir.as_ref()
        && !rt.settings.agent.instruction_dir_files.is_empty()
    {
        log.info(
            "instruction.loaded",
            json!({"dir": dir.path(),
                   "glob": dir.glob().unwrap_or(crate::config::fileset::DOCUMENT_GLOB),
                   "files": rt.settings.agent.instruction_dir_files,
                   "order": match dir.order() {
                       crate::config::fileset::Order::Date => "date",
                       crate::config::fileset::Order::Name => "name",
                   },
                   "bytes": rt.instruction.text.len()}),
        );
    }
    // An instruction document says how it was read: by which reader, against
    // which specification, with how many diagnostics, and what it mapped.
    if let Some(read) = rt.settings.agent.instruction_read.clone() {
        log.info("instruction.read", read);
    }
    for f in &rt.settings.agent.skill_fetches {
        log.info("skills.fetched", f.clone());
    }
    // The agents it defines, as composed: the team, before any is spawned.
    rt.log_document_templates(None);
    // Who reports to whom, when the configuration draws any of it.
    rt.log_org_chart();

    if let Err(errs) = rt.load_workflows() {
        for e in &errs {
            log.error("config.invalid", json!({"error": e}));
        }
        log.error(
            "proc.exit",
            json!({"code": crate::exit::USAGE, "err": "workflow definitions"}),
        );
        return crate::exit::USAGE;
    }
    // Workflow tools: registered here from the configuration, and re-derived
    // on every change to the installed set (`Registry::register_workflow_tools`
    // names each caller). The configuration is the only door
    // — `workflow.create`/`update` refuse a `tool:` block —
    // because the registry is otherwise built once and validated fail-closed,
    // and a root turn that could mint or shadow a tool name would make it a
    // mutable index with no operator in the loop. A restored run pinned to a
    // retired definition counts for the read-back contracts' taint.
    {
        let retired = rt.retired_with_live_runs();
        let defs: Vec<&crate::engine::Workflow> = rt
            .workflows
            .values()
            .map(|w| w.as_ref())
            .chain(&retired)
            .collect();
        let errs = rt.registry.register_workflow_tools(&rt.settings, &defs);
        if !errs.is_empty() {
            for e in &errs {
                log.error("config.invalid", json!({"error": e}));
            }
            log.error(
                "proc.exit",
                json!({"code": crate::exit::USAGE, "err": "workflow tool registration"}),
            );
            return crate::exit::USAGE;
        }
        rt.log_workflow_tools();
    }
    // Workflows — a definition that fails to load is a config error, not a
    // warning: a daemon must not run with a workflow it silently dropped.
    // Phase 2 of the reference preflight: the workflows are loaded now, so the
    // ones that arrived from files, URLs and directories are visible. A secret
    // that only a fetched definition mentions is found HERE, before any start
    // node arms — not at 03:00 when the schedule first fires the step that
    // needed it.
    {
        let mut all = serde_json::Map::new();
        for (name, wf) in &rt.workflows {
            let mut steps = serde_json::Map::new();
            for (sid, step) in &wf.steps {
                steps.insert(
                    sid.clone(),
                    Value::Object(step.spec.clone().into_iter().collect()),
                );
            }
            all.insert(name.clone(), Value::Object(steps));
        }
        if let Some(code) =
            reference_preflight(&Value::Object(all), &rt.settings, "workflows", &rt.log)
        {
            return code;
        }
    }

    // `on_replay` was published in the JSON Schema, documented, and read by
    // nothing: every in-flight step was re-executed on restore regardless. Now
    // the declared policy decides. `retry` (the default) keeps the old
    // behaviour, so this only changes runs that asked for something else.
    if !replayed.is_empty() {
        let policies: Vec<(String, String, Option<crate::engine::model::OnReplay>)> = replayed
            .iter()
            .map(|(rid, sid)| {
                let policy = rt.runs.get(rid).and_then(|r| {
                    let step = rt.workflows.get(&r.workflow)?.steps.get(sid)?;
                    Some(step.on_replay)
                });
                (rid.clone(), sid.clone(), policy)
            })
            .collect();
        for (rid, sid, policy) in policies {
            // A step whose call to a Company may have been sent is never sent
            // again (RFC 0047 §5.9): `skip` still skips it, and anything else
            // ends it `outcome unknown`.
            let company = rt
                .runs
                .get(&rid)
                .and_then(|r| r.steps.get(&sid))
                .and_then(|st| st.company.clone());
            match (policy, company) {
                (Some(crate::engine::model::OnReplay::Skip), _) => {
                    if let Some(r) = rt.runs.get_mut(&rid) {
                        r.end_step(&sid, StepStatus::Skipped, None, None);
                    }
                    rt.run_log(&rid).info(
                        "restore.step.skipped",
                        json!({"run": rid, "step": sid, "on_replay": "skip"}),
                    );
                }
                (_, Some(company)) => {
                    if let Some(r) = rt.runs.get_mut(&rid) {
                        r.end_step(
                            &sid,
                            StepStatus::Failed,
                            None,
                            Some(format!(
                                "{}company {company} may have performed this step's call: the step was running when the process stopped, and agentd does not send it again — read its state at the Company before deciding",
                                companies::OUTCOME_UNKNOWN
                            )),
                        );
                    }
                    rt.run_log(&rid).warn(
                        "restore.step.failed",
                        json!({"run": rid, "step": sid, "company": company, "reason": "outcome_unknown"}),
                    );
                }
                (Some(crate::engine::model::OnReplay::Retry) | None, None) => {}
                (Some(crate::engine::model::OnReplay::Fail), None) => {
                    if let Some(r) = rt.runs.get_mut(&rid) {
                        r.end_step(
                            &sid,
                            StepStatus::Failed,
                            None,
                            Some(
                                "step was in flight when the process died and its \
                                 on_replay policy is `fail`"
                                    .into(),
                            ),
                        );
                    }
                    rt.run_log(&rid).warn(
                        "restore.step.failed",
                        json!({"run": rid, "step": sid, "on_replay": "fail"}),
                    );
                }
            }
        }
    }
    // Arm the runtime-events tap before the first tick, so the events of
    // starting up are themselves observable. `audit.sink: [stream]` needs the
    // tap too — it queues through the same drain — so arm it for that alone
    // even when no families were selected.
    {
        let re = rt.settings.observability.runtime_events.clone();
        let audit_stream = rt.settings.observability.audit.stream.clone();
        let audit_wants_stream = rt
            .settings
            .observability
            .audit
            .sink
            .as_ref()
            .is_some_and(|s| {
                s.iter()
                    .any(|x| matches!(x, crate::config::settings::AuditSink::Stream))
            });
        if re.is_some() || (audit_wants_stream && audit_stream.is_some()) {
            let (stream, include, sampled, cap) = match &re {
                Some(r) => (
                    r.stream.clone().unwrap_or_default(),
                    r.include.clone(),
                    r.sampled.clone(),
                    r.queue_cap(),
                ),
                None => (
                    String::new(),
                    Vec::new(),
                    Vec::new(),
                    crate::config::settings::DEFAULT_TAP_QUEUE as usize,
                ),
            };
            crate::obs::log::install_runtime_tap(&stream, include.clone(), sampled.clone(), cap);
            rt.log.info(
                "stream.tap",
                json!({"stream": stream, "include": include, "sampled": sampled,
                       "queue": cap, "audit_stream": audit_stream}),
            );
        }
    }
    // `lifecycle.run_until` decides whether this process is a job or a daemon:
    // `idle` is the job shape, `drained` is a daemon, and `auto` infers the job
    // shape when nothing can bring in outside work — no A2A listener and no
    // long-lived start node. The load asked the same question when it decided
    // whether the instruction is a task to run once.
    rt.job_shape = !rt
        .settings
        .is_daemon(rt.workflows.values().any(|w| w.is_long_lived()));
    // Restored `once` runs of a job count toward its exit code.
    for r in rt.runs.values() {
        if rt.job_shape
            && rt
                .workflows
                .get(&r.workflow)
                .and_then(|w| w.step(&r.start.node))
                .is_some_and(|s| s.kind == "once")
        {
            rt.job_runs.push(r.id.clone());
        }
    }
    // Skill references in the instruction preload into the root context; one
    // that loads nothing is told there, beside the instruction that wrote it.
    let refs = rt.skills.references(&rt.instruction.text.clone());
    if !refs.is_empty() {
        for (_, line) in rt.preload_skills(crate::context::ROOT, &refs, None, None) {
            rt.note_root(format!("{line} (referenced by the instruction)"));
        }
    }
    // `lifecycle.watch_config`: a file change reloads exactly like SIGHUP,
    // through the same validate-then-apply path.
    #[cfg(all(unix, feature = "config-watch"))]
    if rt.settings.lifecycle.watch_config {
        // One watcher thread per distinct target: several workflows commonly
        // name one folder, and a duplicate watch is a duplicate reload.
        let mut watched_files: std::collections::BTreeSet<String> = Default::default();
        let mut watched_dirs: std::collections::BTreeSet<(String, String)> = Default::default();
        let mut watch_file = |path: &str, log: &crate::obs::log::Logger| {
            if watched_files.insert(path.to_string()) {
                crate::config::watch::spawn_config_watcher(std::path::Path::new(path), log);
            }
        };
        for (path, _) in &loaded.files {
            watch_file(path, &log);
        }
        // The instruction FILE too. It is the document an operator edits most
        // often, and watching only the config meant editing it changed
        // nothing until something else triggered a reload — the reload path
        // re-read it correctly, nothing ever asked it to.
        if let Some(path) = rt.settings.agent.instruction_path.clone() {
            watch_file(&path, &log);
        }
        // Every document a RELOAD re-reads, for the same reason: a workflow
        // named by `file:`, and the files a `dir:` instruction combined.
        // (Credential and TLS files are deliberately NOT here: `a2a.tls`,
        // `webhooks.tls` and `security` are restart-only, so a watch would
        // fire a reload that could not apply the rotation and would report
        // success anyway. `intelligence.token_file` needs no watch at all —
        // it is re-read at every dial.)
        for f in &rt.settings.agent.instruction_dir_files {
            watch_file(f, &log);
        }
        // Each directory whose AGENTS.md the prompt carries, for the file
        // by name: one appearing there is as much a change as one edited.
        let workspace_dirs = rt
            .settings
            .agent
            .workspace
            .as_deref()
            .and_then(|root| {
                let cwd = std::env::current_dir().ok();
                crate::config::agents_md::dirs(std::path::Path::new(root), cwd.as_deref()).ok()
            })
            .unwrap_or_default();
        for w in &rt.settings.workflows {
            if let Some(f) = w.get("file").and_then(Value::as_str) {
                watch_file(f, &log);
            }
        }
        let mut watch_dir = |dir: &str, glob: &str, log: &crate::obs::log::Logger| {
            if watched_dirs.insert((dir.to_string(), glob.to_string())) {
                crate::config::watch::spawn_dir_watcher(std::path::Path::new(dir), glob, log);
            }
        };
        for d in &workspace_dirs {
            watch_dir(&d.to_string_lossy(), crate::config::agents_md::FILE, &log);
        }
        // …and the FOLDERS, on their globs: for a folder the change an
        // operator makes most often is dropping a new document in, which no
        // watch on the files already there can see.
        if let Some(dir) = rt.settings.agent.instruction_spec.dir.clone() {
            watch_dir(
                dir.path(),
                dir.glob().unwrap_or(crate::config::fileset::DOCUMENT_GLOB),
                &log,
            );
        }
        for w in &rt.settings.workflows {
            if let Some(d) = w.get("dir").and_then(Value::as_str) {
                let glob = w
                    .get("glob")
                    .and_then(Value::as_str)
                    .unwrap_or("*.yaml,*.yml,*.json");
                watch_dir(d, glob, &log);
            }
        }
        // The skills folders: skills are documents read from disk, and the
        // reload rebuilds the catalogue from them. The folder watch catches a
        // change at the top of the folder; the per-file watches catch an edit
        // to a `<name>/SKILL.md`, which an inotify watch on the parent folder
        // never sees.
        for dir in [
            rt.settings.skills.dir.clone(),
            rt.settings.skills.project_dir.clone(),
        ]
        .into_iter()
        .flatten()
        {
            watch_dir(&dir, "*", &log);
        }
        for path in rt.skills.local_files() {
            watch_file(&path, &log);
        }
    }
    rt.arm_workflows();
    rt.arm_long_lived_starts();
    // A restored `wait on: resource` was subscribed on the previous life's
    // connection, which this life never dialed: without a subscribe here the
    // server never notifies, and the wait sits until its timeout, or for
    // ever. Here, with the definitions loaded and the pins restored, because
    // a wait that can never be woken fails its step, and failing a step
    // resolves it against the definition its run started with.
    rt.resubscribe_waits(&|_, _| true, "boot");
    // The MCP tasks a previous life followed are polled again, each from
    // its record; a step that waits on one is still suspended on it.
    rt.restore_mcp_tasks();
    // A restored `wait on: webhook` is served its callback again.
    #[cfg(feature = "a2a")]
    rt.restore_webhook_callbacks();
    // MCP Events bindings: listed and polled from the loop, from the cursors
    // the store kept.
    #[cfg(feature = "mcp-events")]
    rt.events_sync("boot", &[]);
    rt.arm_goal();
    rt.arm_freshness();
    rt.respawn_restored_subagents();
    rt.respawn_restored_instances();
    // Each open Company conversation's reader, from its saved cursor, its
    // events handed to the loop for the stream `company.<name>`.
    #[cfg(feature = "companies")]
    rt.resume_company_conversations();
    // The delegation supervisor's notes reach the loop, each workflow step
    // suspended on the person's consent asks again, and the person's
    // personal key is opened off the loop, ready for the first record.
    #[cfg(feature = "xaa")]
    {
        rt.delegation_wire();
        rt.restore_firings();
        rt.rebuild_consents();
        #[cfg(feature = "a2a")]
        rt.end_restored_admissions();
        if let Some(d) = &rt.delegation {
            d.warm_personal();
        }
    }
    // The A2A transport: the HTTPS listener for conversations,
    // command DataParts, and durable tasks. A bind/TLS/principals failure at
    // startup is fatal — the daemon cannot serve its only external channel.
    #[cfg(feature = "a2a")]
    if rt.settings.a2a.listen.is_some() {
        let resolver = match crate::a2a::Resolver::build(&rt.settings.a2a, &envmap) {
            Ok(r) => r,
            Err(e) => {
                log.error(
                    "proc.exit",
                    json!({"code": crate::exit::USAGE, "err": format!("a2a identity: {e}")}),
                );
                return crate::exit::USAGE;
            }
        };
        let write_timeout = rt.settings.lifecycle.drain_timeout();
        // The client identity, when it is served here rather than hosted.
        #[cfg(feature = "companies")]
        let (documents, callback) = match (&rt.companies, &rt.settings.security.companies.client) {
            (Some(c), Some(client)) if client.serve => (
                c.identity.documents(),
                c.identity
                    .redirect_uri
                    .as_deref()
                    .map(crate::config::settings::companies::path_of),
            ),
            _ => (Vec::new(), None),
        };
        #[cfg(not(feature = "companies"))]
        let (documents, callback): (Vec<(String, Vec<u8>)>, _) = (Vec::new(), None);
        // agentd's Client ID Metadata Document beside it, when served here.
        #[cfg(feature = "oauth")]
        let documents = [documents, client_documents].concat();
        // The listener as a resource server for the enterprise's tokens
        // (RFC 0044 §5.9): each issuer's metadata and keys read before the
        // first request, so the card declares what it can verify.
        #[cfg(feature = "oauth")]
        let inbound = rt.inbound.clone();
        #[cfg(feature = "oauth")]
        if let Some(i) = &inbound {
            i.warm();
        }
        #[cfg(feature = "oauth")]
        let resource_metadata = inbound
            .as_ref()
            .and_then(|i| resource_metadata_of(i, &rt.settings));
        #[cfg(not(feature = "oauth"))]
        let resource_metadata = None;
        match a2a_server::spawn_a2a_listener(
            &rt.settings.a2a,
            rt.events_tx.clone(),
            resolver,
            &rt.durable,
            write_timeout,
            log.clone(),
            opts.launch.clone(),
            documents,
            callback,
            #[cfg(feature = "oauth")]
            inbound,
            resource_metadata,
            #[cfg(feature = "wimse")]
            rt.wimse.clone(),
        ) {
            Ok(serving) => {
                rt.a2a_feed = serving.feed.clone();
                rt.a2a_sink = Some(std::sync::Arc::clone(&serving.listener.sink));
                // An instance child's connections are served by this
                // listener's router, as the child's own principal.
                #[cfg(unix)]
                rt.instance_doors.open(serving.listener.door.clone());
                // Every delegated call made through a session is admitted
                // against the listener's session store, and the sign-ins
                // at the IdP on its origin are completed by the delegation
                // supervisor (RFC 0044 §5.4).
                #[cfg(feature = "xaa")]
                if let Some(d) = &rt.delegation {
                    if let Some(s) = &serving.sessions {
                        d.sessions_to(std::sync::Arc::clone(s)
                            as std::sync::Arc<dyn crate::delegation::SessionBook>);
                    }
                    if let Some(signins) = serving.authority.as_ref().and_then(|a| a.signins()) {
                        signins.set_federation(std::sync::Arc::new(
                            crate::delegation::federation::Federation {
                                d: std::sync::Arc::clone(d),
                                tx: rt.events_tx.clone(),
                            },
                        ));
                    }
                }
                // The listener stops the moment it is dropped, so the runtime
                // holds it for as long as it is serving.
                rt.a2a_serving = Some(serving);
                // The introspection reads tail the live log ring. Install the
                // ring only when introspection is on, so the ordinary build
                // keeps its zero-cost logging hot path.
                if rt.settings.a2a.introspection.enabled {
                    rt.arm_introspection_ring();
                    log.info("a2a.introspection", json!({"enabled": true}));
                }
                // Publish restored tasks now that the shared view exists.
                for id in rt.tasks.keys().cloned().collect::<Vec<_>>() {
                    rt.task_sync(&id);
                }
            }
            Err(e) => {
                log.error(
                    "proc.exit",
                    json!({"code": crate::exit::USAGE, "err": format!("a2a listen: {e}")}),
                );
                return crate::exit::USAGE;
            }
        }
    }
    // The inbound webhook surface: a dedicated HTTP listener that turns
    // signed requests into workflow runs. A bind/TLS failure at startup is fatal —
    // a daemon that can't serve its declared webhooks is misconfigured.
    #[cfg(feature = "a2a")]
    if rt.settings.webhooks.listen.is_some() {
        let nodes = rt.webhook_nodes();
        let write_timeout = rt.settings.lifecycle.drain_timeout();
        match webhooks::spawn_webhook_listener(
            &rt.settings,
            nodes,
            rt.webhook_callbacks.clone(),
            #[cfg(feature = "mcp-events")]
            rt.events_hook_routes(),
            rt.events_tx.clone(),
            &envmap,
            write_timeout,
            rt.pressure.clone(),
            log.clone(),
            #[cfg(feature = "oauth")]
            rt.inbound.clone(),
            #[cfg(feature = "oauth")]
            rt.a2a_serving.as_ref().and_then(|s| s.sessions.clone()),
            #[cfg(feature = "oauth")]
            rt.a2a_serving.as_ref().map(|s| s.bridge.clone()),
            #[cfg(feature = "wimse")]
            rt.wimse.clone(),
        ) {
            // Held so a reload can rebuild the routes into the live handler.
            Ok(h) => rt.webhook_handler = Some(h),
            Err(e) => {
                log.error(
                    "proc.exit",
                    json!({"code": crate::exit::USAGE, "err": format!("webhooks listen: {e}")}),
                );
                return crate::exit::USAGE;
            }
        }
    }
    // The document's agents, under `subagents.document_agents.start:
    // on_compose`: started once the listeners are up, past the restored
    // children (a live one is not started twice).
    rt.start_document_agents(None);
    // Observability serving: the Prometheus `/metrics` surface and the
    // health-file heartbeat a fleet supervisor watches, when configured.
    #[cfg(feature = "metrics")]
    if let Some(addr) = rt.settings.observability.metrics_addr.clone()
        && let Err(e) = crate::obs::serve::spawn(&addr, log.clone())
    {
        log.warn(
            "metrics.serve.fail",
            json!({"addr": addr, "err": e.to_string()}),
        );
    }
    if let Some(path) = rt.settings.observability.health_file.clone() {
        crate::obs::health::spawn_writer(
            std::path::PathBuf::from(path),
            run_id.clone(),
            "1".into(),
            // The same window `/healthz` judges by: two liveness verdicts from
            // one heartbeat is a monitoring bug waiting to happen.
            std::time::Duration::from_millis(crate::obs::health::LIVENESS_STALE_AFTER_MS),
        );
    }
    // OTLP span export: the supervisor's spans — runs, steps, turns, the
    // requests it serves and sends — leave from a background thread, never
    // from the loop. A no-op without an endpoint.
    crate::obs::otel::arm_traces(&log);
    // OTLP logs export (optional): mirror the JSON-lines log surface
    // to `<endpoint>/v1/logs` when `observability.otel.logs` is on.
    #[cfg(feature = "otel")]
    if rt.settings.observability.otel.logs == Some(true)
        && let Some(ep) = rt
            .settings
            .observability
            .otel
            .endpoint
            .clone()
            .or_else(|| std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok())
    {
        crate::obs::otel::arm_logs(&log, &ep, "agentd", crate::VERSION);
        log.info("otel.logs.armed", json!({"endpoint": ep}));
    }
    // `--prompt`: the task, delivered as a MESSAGE into the agent's root
    // context — the same path an A2A message takes. Root scope is the point:
    // the agent answers with its full tool surface, so a prompt may set the
    // instance up (`workflow.create` a loop/schedule/subscribe) instead of
    // only answering once. Whether the process then exits is the ordinary
    // lifecycle question: `auto` stays up iff something long-lived is armed.
    // The prompt is what the process was started to do: its turn is traced
    // as a `once` start's run is (`Runtime::boot_parent`).
    let parent = rt.boot_parent();
    if let Some(prompt) = rt.settings.agent.prompt.clone()
        && !prompt.trim().is_empty()
        && let Err(err) = rt.accept_event(
            events::kinds::A2A_MESSAGE,
            Some("operator".into()),
            json!({"text": prompt, "context_id": crate::context::ROOT}),
            parent.as_ref(),
        )
    {
        log.warn("prompt.reject", json!({"err": err}));
    }
    // A debug-only seam (`AGENTD_TEST_INBOX_FILE`): inject inbox events from a
    // JSON file, so the e2e suite can drive the runtime without standing up an
    // A2A listener. Compiled out of a release build without `internal-mocks`.
    #[cfg(any(feature = "internal-mocks", debug_assertions))]
    if let Ok(path) = std::env::var("AGENTD_TEST_INBOX_FILE") {
        match std::fs::read_to_string(&path).map_err(|e| e.to_string()).and_then(|t| serde_json::from_str::<Value>(&t).map_err(|e| e.to_string())) {
            Ok(Value::Array(events)) => {
                for e in events {
                    let kind = e["kind"].as_str().unwrap_or(events::kinds::A2A_MESSAGE).to_string();
                    let principal = e["principal"].as_str().map(str::to_string);
                    let payload = e.get("payload").cloned().unwrap_or(Value::Null);
                    if let Err(err) = rt.accept_event(&kind, principal, payload, None) {
                        log.warn("test.inbox.reject", json!({"err": err}));
                    }
                }
                let _ = std::fs::remove_file(&path);
            }
            other => log.warn("test.inbox.bad_file", json!({"path": path, "err": format!("{other:?}").chars().take(200).collect::<String>()})),
        }
    }
    rt.checkpoint(true);
    let code = rt.run_loop();
    if let Some(chain) = &rt.audit_chain {
        chain.flush_head();
    }
    let _ = &rt.last_manifest_flush;
    // A job-shaped run prints its result on stdout, so it composes with a
    // shell pipeline the way any other one-shot command does.
    if rt.job_shape
        && let Some(out) = rt.job_output()
    {
        match out {
            Value::String(s) => println!("{s}"),
            Value::Null => {}
            other => println!(
                "{}",
                serde_json::to_string_pretty(&other).unwrap_or_default()
            ),
        }
    }
    code
}

/// A static **capability document** for `--capabilities`: describes the
/// configured surface with **no side effects** — it does not connect to MCP
/// servers, read secrets, or start the loop, so it is safe to run against a
/// production configuration. It reflects the configuration (what the agent is
/// set up to do), not live state.
pub fn capabilities(loaded: &Loaded) -> Value {
    // Derived from the kind table, so the manifest reports every start kind
    // agentd actually has — this list used to be hand-maintained and was
    // missing `stream` and `webhook`, which made a webhook-only workflow
    // report `start_kinds: []`.
    let start_kinds = crate::engine::model::start_kinds();
    let s = &loaded.settings;
    let workflows: Vec<Value> = s
        .workflows
        .iter()
        .map(|w| {
            let starts: Vec<String> = w["steps"]
                .as_object()
                .map(|steps| steps.values().filter_map(|st| st["kind"].as_str()).filter(|k| start_kinds.contains(k)).map(str::to_string).collect())
                .unwrap_or_default();
            json!({"name": w["name"].as_str().unwrap_or(""), "description": w.get("description").and_then(Value::as_str), "start_kinds": starts, "inputs_schema": w.get("inputs").is_some()})
        })
        .collect();
    json!({
        "version": crate::VERSION,
        "agent": {"name": s.instance_name(), "instruction": s.agent.instruction.is_some(), "preflight": format!("{:?}", s.agent.preflight).to_lowercase()},
        "intelligence": {"model": s.intelligence.role_wire_model(ModelRole::Turn), "endpoints": s.intelligence.endpoints.len(), "providers": s.intelligence.providers.keys().collect::<Vec<_>>()},
        "mcp_servers": s.mcp.servers.iter().map(|m| m.name.clone()).collect::<Vec<_>>(),
        "internal_tools": crate::registry::internal::names(),
        "tools": {"overrides": s.tools.overrides.keys().cloned().collect::<Vec<_>>(), "disabled": s.tools.disabled},
        "workflows": workflows,
        "knowledge": {"server": s.knowledge.server},
        "search": {"server": s.search.server},
        "skills": {"sources": s.skills.sources.len()},
        "a2a": crate::runtime::surface::manifest::a2a_section(s),
        "store": format!("{:?}", s.store.kind).to_lowercase(),
        // For the file adapter the kind alone under-reports: what an operator
        // actually gets depends on the directory it lands in, and on whether
        // they chose it or the long-lived default did. Additive, and `null`
        // for every other adapter, so the `store` string above stays the
        // stable answer to "which adapter".
        "store_file": (s.store.kind == StoreKind::File).then(|| json!({
            "path": crate::config::settings::file_store_root(&s.store).display().to_string(),
            "defaulted": loaded.doc.pointer("/store/kind").is_none(),
        })),
        // A FOURTH copy of "which starts keep us alive" used to live here as an
        // inline `matches!`, and like the other three it was wrong — missing
        // `a2a`, `stream` and `webhook`, so a webhook-only instance reported
        // `daemon: false`. Derived now, like the rest.
        "lifecycle": {
            "run_until": format!("{:?}", s.lifecycle.run_until).to_lowercase(),
            "daemon": s.a2a.listen.is_some() || s.workflows.iter().any(|w| {
                w["steps"].as_object().is_some_and(|st| {
                    st.values().any(|n| {
                        n["kind"].as_str().is_some_and(crate::engine::model::is_long_lived_start)
                    })
                })
            }),
        },
        // The routes an operator actually exposed, and whether each is
        // authenticated. Absent entirely before, so a configured listener and
        // its routes were invisible to anything reading the manifest. Read
        // through the one list of what opens a route, so a wait nested in a
        // body is listed as the listener serves it. Over the inline
        // definitions: the manifest is built from the configuration, before
        // `file:`, `url:` and `dir:` definitions resolve.
        "webhooks": s.webhooks.listen.as_ref().map(|l| json!({
            "listen": l,
            "default_auth": s.webhooks.default_auth.is_some(),
            "routes": s.workflows.iter().flat_map(|w| {
                let wf = w["name"].as_str().unwrap_or("").to_string();
                crate::engine::model::inbound_routes(w).into_iter().map(move |r| {
                    let route = r.route.unwrap_or(&Value::Null);
                    json!({
                        "workflow": wf, "node": r.step, "what": r.what,
                        "path": route["path"], "methods": route["methods"],
                        // Whether THIS route carries its own auth; the default
                        // above applies when it does not.
                        "auth": r.auth.is_some(),
                    })
                }).collect::<Vec<_>>()
            }).collect::<Vec<_>>(),
        })),
        // The instruction document as an agent: what the trust ladder granted,
        // and every extended-family block that loaded (kind → count). Present
        // only when the instruction is an Instruction Document (`instruction/1`)
        // that declared any.
        "document": (!s.agent.document_capabilities.is_empty()
            || !s.agent.document_declarations.is_empty())
            .then(|| json!({
                "spec": "instruction/1",
                "capabilities": s.agent.document_capabilities,
                "declarations": s.agent.document_declarations.iter()
                    .map(|(k, v)| (k.clone(), json!(v.len())))
                    .collect::<serde_json::Map<_, _>>(),
            })),
    })
}

/// The static bearer for one dial of `target`'s connection: a mounted token
/// FILE read AT THIS INSTANT, else the resolved `token`. A file that cannot be
/// read is the error — never the static value it was configured to replace,
/// nor no credential at all — reported as a credential that cannot be
/// produced ([`crate::auth::report`]).
///
/// The file is deliberately not cached. A Kubernetes projected service-account
/// token is rewritten in place about hourly, and the SPIFFE JWT-SVID an
/// operator configures right beside it already re-reads per request through
/// `{{secret-file:…}}`. A value copied into a startup field is stale from the
/// first rotation onward — on a daemon built to run for weeks, that is the
/// same "copied once, never rebuilt" defect the reload guardrails exist for.
/// One `open(2)` per dial buys it back.
pub(crate) fn bearer_now(
    target: &str,
    token_file: Option<&str>,
    static_token: Option<&str>,
) -> Result<Option<String>, String> {
    match token_file {
        Some(path) => {
            crate::auth::report::outcome(target, crate::sec::secret::read_token_file(path))
                .map(Some)
        }
        None => Ok(static_token.map(str::to_string)),
    }
}

/// A resource instruction read, verified and folded through one server, not
/// yet the running instruction ([`Runtime::adopt_instruction`] makes it so).
pub(crate) struct FetchedInstruction {
    server: String,
    /// The connection it was read through, which the adoption subscribes on.
    client: Arc<McpClient>,
    res: String,
    text: String,
    version_id: Option<String>,
    delivered_digest: Option<String>,
    canonical: Option<String>,
    /// The read's `md.instruction/resolution` (RFC-0015): `resolved` when the
    /// registry delivered the text for this reader, which is then used as
    /// served; anything else was delivered here.
    resolution: Option<String>,
    /// What the document's machinery folds into, when it carries any: a
    /// resolved read, plain prose and a document of text alone carry none.
    machinery: Option<ServedMachinery>,
}

/// A served document's machinery as read: the document a config load folds
/// ([`crate::config::settings::RegistryDocument`]), and the digest of what it
/// maps onto (`config::idoc::machinery_digest`), which tells an edit that
/// moves a server from one that moves only prose.
#[derive(Debug, Clone)]
pub(crate) struct ServedMachinery {
    pub(crate) document: crate::config::settings::RegistryDocument,
    pub(crate) digest: String,
    /// The registry's version id for it, when it is a registry.
    pub(crate) version_id: Option<String>,
}

/// What a served read delivers, and the machinery it carries. A RESOLVED read
/// is text the registry already delivered for this reader, used as served and
/// carrying acknowledgements, not machinery. Otherwise (`raw`, the default, or
/// no resolution at all) the delivered text is the CLEANED document when it
/// carries anything delivery renders or removes — a block, a keyword line, a
/// note, front or end matter — gated exactly as at load, under grant ∩
/// ceiling ∩ author-attested (§7.8 wire admission: a signature CAPS). A
/// document that no longer folds is an error, and the running text stays.
///
/// The machinery joins the configuration through a reload, which folds
/// `raw` as a load folds a fetched file (`Runtime::track_machinery`).
fn deliver_served(
    raw: String,
    resolved: bool,
    grants: &[String],
    attested: Option<Vec<String>>,
    res: &str,
    version_id: Option<String>,
) -> Result<(String, Option<ServedMachinery>), String> {
    if resolved || !crate::config::idoc::needs_delivery(&raw) {
        return Ok((raw, None));
    }
    let mut granted: std::collections::BTreeSet<String> = grants.iter().cloned().collect();
    if let Some(caps) = &attested {
        granted.retain(|g| caps.contains(g));
    }
    let ex = crate::config::idoc::extract_from_wire(&raw, &granted, attested.as_deref()).map_err(
        |errs| {
            format!(
                "instruction no longer folds: {}",
                errs.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        },
    )?;
    let machinery = crate::config::idoc::machinery_digest(&ex).map(|digest| ServedMachinery {
        document: crate::config::settings::RegistryDocument {
            uri: res.to_string(),
            raw,
            attested,
        },
        digest,
        version_id,
    });
    Ok((ex.cleaned, machinery))
}

/// An instruction resource reference split into the server it names (an
/// `mcp://<server>/<uri>`) and the resource URI; a bare URI names no server,
/// and whichever connected one serves it answers.
pub(crate) fn instruction_resource(uri: &str) -> (Option<&str>, &str) {
    match uri.strip_prefix("mcp://").and_then(|r| r.split_once('/')) {
        Some((s, r)) => (Some(s), r),
        None => (None, uri),
    }
}

impl Runtime {
    /// One line per registered workflow tool, carrying the tags that were
    /// DERIVED from what its steps reach. The derivation is the safety
    /// argument — a workflow author cannot declare its own trifecta floor — so
    /// an operator has to be able to see what it concluded, at startup and
    /// whenever a reload registers the tools again.
    pub(crate) fn log_workflow_tools(&self) {
        for w in self.workflows.values() {
            // Read back from the registry, so a line is only ever about a
            // tool that is actually there.
            let Some(t) = &w.tool else { continue };
            let Some(spec) = self.registry.get(&t.name) else {
                continue;
            };
            self.log.info(
                "registry.workflow_tools",
                json!({"tool": t.name, "workflow": w.name,
                       "mode": if t.mode == crate::engine::model::WorkflowToolMode::Sync { "sync" } else { "async" },
                       "tags": spec.tags,
                       "arguments": spec.input_schema}),
            );
        }
    }

    /// Read the instruction resource and subscribe to it, so an update at the
    /// server reaches this agent without a reload.
    pub(crate) fn subscribe_instruction(&mut self, uri: &str) -> Result<(), String> {
        // An OCI artifact reference (RFC 0040): pull over the Distribution API,
        // digest-verified. Re-invoked by the §7.7 freshness watch, where a
        // changed manifest digest on a `:tag` reference is a new version.
        if uri.starts_with("oci://") {
            #[cfg(feature = "oci")]
            {
                // The freshness re-pull verifies exactly as the first pull did:
                // a rotated tag is a new artifact and gets the same scrutiny.
                let pulled = crate::oci::pull_verified(
                    uri,
                    self.settings
                        .agent
                        .instruction_spec
                        .oci
                        .as_ref()
                        .and_then(crate::config::settings::OciSource::cosign_key),
                )?;
                let signature = pulled.signature.clone();
                let raw = self.decode_instruction_bytes(pulled.bytes)?;
                // The pin that guarded the FIRST pull guards every re-pull. A
                // document swapped under a running agent is precisely what an
                // author signature is for, and a control that stops applying
                // once the daemon is up is not a control. Refuse-and-keep: the
                // caller surfaces the error and the running text stands.
                let attested = self.verify_repulled_authorship(&raw, signature.as_deref())?;
                // The DELIVERED text is the cleaned document (machinery folds
                // to acknowledgement lines, notes and end matter go), behind
                // the same `needs_delivery` gate config load used. A
                // re-pulled document's machinery CHANGES apply on
                // reload/restart (the §5.5 quiesce doctrine); a document that
                // no longer folds keeps the running text — refuse-and-keep,
                // never a half-applied instruction.
                let text = if crate::config::idoc::needs_delivery(&raw) {
                    // grant ∩ ceiling ∩ attested, exactly as §7.6 step 5 folds
                    // it at load: a re-pulled document that attests FEWER
                    // families gets fewer, never the set the old one carried.
                    let granted: std::collections::BTreeSet<String> = self
                        .settings
                        .agent
                        .document_capabilities
                        .iter()
                        .filter(|c| attested.as_ref().is_none_or(|a| a.contains(c)))
                        .cloned()
                        .collect();
                    match crate::config::idoc::extract_from_wire(
                        &raw,
                        &granted,
                        attested.as_deref(),
                    ) {
                        Ok(ex) => ex.cleaned,
                        Err(errs) => {
                            return Err(format!(
                                "re-pulled instruction no longer folds: {}",
                                errs.iter()
                                    .map(ToString::to_string)
                                    .collect::<Vec<_>>()
                                    .join("; ")
                            ));
                        }
                    }
                } else {
                    raw
                };
                let changed = self.instruction.text != text;
                self.instruction = reactor::Instruction {
                    text,
                    source: "oci",
                    uri: Some(uri.to_string()),
                    server: None,
                    version: self.instruction.version + u64::from(changed),
                    // A registry version id is a REGISTRY concept; an OCI
                    // artifact pins by digest instead (recorded on the pull).
                    version_id: None,
                    delivered_digest: Some(pulled.layer_digest.clone()),
                    id: None,
                };
                self.log.info(
                    "instruction.loaded",
                    json!({"uri": uri, "manifest_digest": pulled.manifest_digest,
                           "layer_digest": pulled.layer_digest,
                           "bytes": self.instruction.text.len(),
                           "version": self.instruction.version}),
                );
                return Ok(());
            }
            #[cfg(not(feature = "oci"))]
            return Err("an oci:// instruction requires building with --features oci".to_string());
        }
        let (server, res) = instruction_resource(uri);
        let fetched = self.fetch_instruction_mcp(&self.mcp, server, res)?;
        self.adopt_instruction(fetched, true);
        Ok(())
    }

    /// The §7 AUTHOR signature on a re-fetched document, checked against the
    /// same `agent.instruction.trust` pins config load used.
    ///
    /// Returns the attested capability families when a pin verified, `None`
    /// when nothing is pinned. Every failure is an error — the caller keeps
    /// the running instruction rather than adopting an unverified one.
    ///
    /// Only the OCI re-pull needs it: an `mcp:` read verifies on the wire
    /// (`verify_registry_read`), and a file/url source is re-read by a config
    /// reload, which runs the load-time check.
    #[cfg(feature = "oci")]
    fn verify_repulled_authorship(
        &self,
        raw: &str,
        signature: Option<&str>,
    ) -> Result<Option<Vec<String>>, String> {
        let pins = &self.settings.agent.instruction_spec.trust;
        if pins.is_empty() {
            return Ok(None);
        }
        #[cfg(feature = "sign")]
        {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            // A refusal joins the caller's error text over its Display.
            match crate::config::attest::verify_authored(raw.as_bytes(), signature, pins, now)
                .map_err(|e| e.to_string())?
            {
                crate::config::attest::Authorship::Verified { capabilities, .. } => {
                    Ok(Some(capabilities))
                }
                // Keys this process cannot resolve locally. The operator
                // already chose what that means at startup
                // (`agent.instruction.unenforceable`); re-deciding it here
                // would let a re-pull be stricter than the boot that allowed
                // the agent to run at all.
                crate::config::attest::Authorship::NoLocalKeys
                | crate::config::attest::Authorship::Unpinned => Ok(None),
            }
        }
        // A pin on a build that cannot verify is refused at config load, so
        // this is unreachable in a running daemon — and fails closed anyway.
        #[cfg(not(feature = "sign"))]
        {
            let _ = (raw, signature);
            Err("the instruction is trust-pinned, but this build cannot verify signatures — rebuild with --features sign".to_string())
        }
    }

    /// Fetched instruction bytes → the plaintext document. When the `decrypt`
    /// feature is built and the bytes are an encrypted envelope (RFC 0041),
    /// they are decrypted with the operator's recipient keys first; otherwise
    /// they must be UTF-8.
    fn decode_instruction_bytes(&self, bytes: Vec<u8>) -> Result<String, String> {
        #[cfg(feature = "decrypt")]
        let bytes = crate::config::decrypt::maybe_decrypt(
            bytes,
            self.settings.agent.instruction_spec.decrypt.as_ref(),
        )?;
        #[cfg(not(feature = "decrypt"))]
        if crate::config::envelope::looks_encrypted(&bytes) {
            return Err(
                "the instruction is an encrypted envelope; decrypting it requires building \
                 with --features decrypt"
                    .to_string(),
            );
        }
        String::from_utf8(bytes).map_err(|_| "the instruction is not valid UTF-8".to_string())
    }

    /// §7.6 wire verification for a registry-served instruction: when an
    /// `agent.instruction.trust` entry pins a `publisher` for this document, the
    /// read MUST carry a valid author attestation from a key of that
    /// publisher's set — and, when `reader` is configured, a valid delivery
    /// attestation for this reader too, checked by the instruction.md SDK
    /// (`config::attest`). Every failure is a refusal carrying a stable
    /// code (the running text is kept; the caller surfaces the error), never
    /// a downgrade. Returns the capability set the read admits for the §7.8
    /// wire-admission intersection, or `None` when no source demanded
    /// verification.
    ///
    /// A `resolved` read is the registry's DELIVERED text, which the author
    /// never signed: the author signature covers the authored document, so
    /// its digest is not compared with these bytes. What binds them to it is
    /// the delivery attestation — its digest is over the delivered bytes,
    /// and its manifest's authored digest is the one the author signed — so
    /// a pinned resolved read verifies only for a source that names its
    /// `reader`, and is refused by that name otherwise.
    #[allow(clippy::type_complexity)]
    fn verify_registry_read(
        &self,
        client: &Arc<McpClient>,
        uri: &str,
        raw: &str,
        meta: &Option<Value>,
        resolved: bool,
    ) -> Result<Option<Vec<String>>, crate::config::idoc::Refusal> {
        use crate::config::idoc::Refusal;
        let doc_id = uri.split('@').next().unwrap_or(uri);
        let Some(src) = self
            .settings
            .agent
            .instruction_spec
            .trust
            .iter()
            .find(|s| s.uri.split('@').next().unwrap_or(&s.uri) == doc_id)
            .filter(|s| !s.publisher.is_empty())
        else {
            return Ok(None);
        };
        // A §7 condition Appendix B has no row for, named for its document.
        let attestation = |message: String| Refusal::new("attestation", message);
        if resolved && src.reader.is_none() {
            return Err(attestation(format!(
                "{doc_id}: a resolved read is the registry's delivered text, which the author \
                 never signed — under a pinned publisher it verifies only through a delivery \
                 attestation: pin `reader` for this source, or read it raw"
            )));
        }
        #[cfg(not(feature = "sign"))]
        {
            let _ = (client, raw, meta);
            Err(attestation(format!(
                "agent.instruction.trust pins publisher {:?} for {doc_id}, but this build \
                 cannot verify signatures — rebuild with --features sign",
                src.publisher
            )))
        }
        #[cfg(feature = "sign")]
        {
            use crate::config::attest;
            let get = |k: &str| -> Option<String> {
                meta.as_ref()
                    .and_then(|m| m.get(format!("md.instruction/{k}")))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            };
            // A pinned read of a revoked version HOLDS (§7.7): refuse the swap.
            if meta
                .as_ref()
                .and_then(|m| m.get("md.instruction/revoked"))
                .is_some_and(|v| !v.is_null())
            {
                return Err(attestation(format!(
                    "{doc_id}: this version is REVOKED — refusing to apply it"
                )));
            }
            let jws = get("signature").ok_or_else(|| {
                attestation(format!(
                    "agent.instruction.trust pins publisher {:?} but the read carries no author signature — refuse (§7.6)",
                    src.publisher
                ))
            })?;
            let kid = jws_kid(&jws);
            // Resolve the author key set: pinned entries first, else the
            // read's own publisherKeys discovery uri.
            let mut key_uris: Vec<String> = src.author_keys.clone();
            if key_uris.is_empty()
                && let Some(disc) = get("publisherKeys")
            {
                key_uris.push(disc);
            }
            let (key, state) =
                resolve_verify_key(client, &key_uris, kid.as_deref()).ok_or_else(|| {
                    attestation(format!(
                        "{doc_id}: no author verification key resolves (kid {kid:?})"
                    ))
                })?;
            match state.as_str() {
                "active" | "retired" => {}
                other => {
                    return Err(attestation(format!(
                        "{doc_id}: author key {kid:?} is {other} — refusing (§7.7)"
                    )));
                }
            }
            let now = crate::state::now_ms() / 1000;
            let at = |r: Refusal| Refusal::new(r.code, format!("{doc_id}: {}", r.message));
            // The author signs the authored bytes as they are, and must name
            // the pinned document and publisher: the SDK checks all three. A
            // registry could otherwise serve, under a URI pinned for one
            // document, another the same publisher signed. A resolved read
            // is not the authored text: its chain to this signature is the
            // delivery's manifest, checked below, so its author is verified
            // there.
            let claims = if resolved {
                None
            } else {
                Some(
                    attest::verify_author(&jws, &key, raw.as_bytes(), doc_id, &src.publisher, now)
                        .map_err(at)?,
                )
            };
            // Delivery attestation: only when this consumer knows who it is.
            // The SDK's checks — audience, expiry, the delivered digest, the
            // manifest's chain to the author signature, the delivery ceiling
            // within the author's — then the effective set is narrowed by
            // what the delivery attests, not only by what the author did.
            let (claims, caps) = if let Some(reader) = &src.reader {
                let d_jws = get("deliverySignature").ok_or_else(|| {
                    attestation(format!(
                        "{doc_id}: reader is pinned but the read carries no delivery signature"
                    ))
                })?;
                let d_kid = jws_kid(&d_jws);
                let mut d_uris = src.delivery_keys.clone();
                if d_uris.is_empty()
                    && let Some(disc) = get("deliveryKeys")
                {
                    d_uris.push(disc);
                }
                let (d_key, _) =
                    resolve_verify_key(client, &d_uris, d_kid.as_deref()).ok_or_else(|| {
                        attestation(format!(
                            "{doc_id}: no delivery key resolves (kid {d_kid:?})"
                        ))
                    })?;
                let verified = attest::verify_delivery(
                    &d_jws,
                    raw.as_bytes(),
                    &d_key,
                    &key,
                    reader,
                    &src.publisher,
                    now,
                    &self.settings.agent.document_capabilities,
                    &src.max_capabilities,
                )
                .map_err(at)?;
                // The author signature the delivery chains to is the one this
                // read carries — the one whose key state was checked above.
                if verified.delivery.author.as_deref() != Some(jws.as_str()) {
                    return Err(attestation(format!(
                        "{doc_id}: the delivery attests a different author signature from \
                         the one the read carries"
                    )));
                }
                if verified.author.doc != doc_id {
                    return Err(attestation(format!(
                        "{doc_id}: the signature is for {:?}, not the pinned document — refuse",
                        verified.author.doc
                    )));
                }
                (verified.author, verified.effective)
            } else {
                let claims = claims.expect("an unresolved read verified its author");
                // An empty `max_capabilities` is no per-source cap: the
                // author's own set is the bound. The caller intersects the
                // grant.
                let caps = claims
                    .capabilities
                    .iter()
                    .filter(|c| src.max_capabilities.is_empty() || src.max_capabilities.contains(c))
                    .cloned()
                    .collect();
                (claims, caps)
            };
            self.log.info(
                "instruction.verified",
                json!({"uri": uri, "kid": kid, "key_state": state,
                       "publisher": src.publisher,
                       "author_capabilities": claims.capabilities,
                       "capabilities": caps,
                       "delivery_checked": src.reader.is_some()}),
            );
            Ok(Some(caps))
        }
    }

    /// Read a resource instruction through `mcp` and fold it — every step
    /// that can refuse it — without adopting it. The connection set is a
    /// parameter because a reload reads the instruction through the servers
    /// it has staged, and adopts it only if the whole reload applies.
    pub(crate) fn fetch_instruction_mcp(
        &self,
        mcp: &BTreeMap<String, Arc<McpClient>>,
        server: Option<&str>,
        res: &str,
    ) -> Result<FetchedInstruction, String> {
        // Find the serving client: never a Company's server, which is
        // reached only through its tools (RFC 0047 §5.6).
        if let Some(s) = server
            && self.is_company_server(s)
        {
            return Err(format!(
                "mcp server {s:?} is a Company's, and an instruction is never read from one"
            ));
        }
        let candidates: Vec<(String, Arc<McpClient>)> = match server {
            Some(s) => mcp
                .get(s)
                .map(|c| vec![(s.to_string(), c.clone())])
                .unwrap_or_default(),
            None => mcp
                .iter()
                .filter(|(n, _)| !self.is_company_server(n))
                .map(|(n, c)| (n.clone(), c.clone()))
                .collect(),
        };
        let mut last_err = String::from("no connected MCP server serves it");
        for (name, c) in candidates {
            match c.read_resource(res, None) {
                Ok(r) => {
                    // An encrypted envelope served as a resource decrypts (or
                    // refuses) here — a decode failure is terminal, not a
                    // reason to try another server for the same document.
                    let raw = self.decode_instruction_bytes(r.text().into_bytes())?;
                    // The registry's alignment metadata (`md.instruction/*`,
                    // RFC-0028 §3.3), when the server is one.
                    let meta = r.contents.first().and_then(|c| c.get("_meta")).cloned();
                    let get_meta = |k: &str| -> Option<String> {
                        meta.as_ref()
                            .and_then(|m| m.get(format!("md.instruction/{k}")))
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    };
                    // A RESOLVED read is text the registry already ran §3.5 on
                    // for this reader: delivering it again is not idempotent
                    // (labels re-bolded, a keyword line quoted in an example
                    // made a live rule, a quoted `<!--` made a note), so it is
                    // used as served. The registry stamps `deliveredDigest`
                    // on EVERY read, raw ones included, so the digest alone
                    // says nothing about who delivered; the resolution does,
                    // and the digest then binds it to these exact bytes. A
                    // resolved read carries acknowledgements, not machinery:
                    // nothing folds from it.
                    let resolution = get_meta("resolution");
                    let resolved = resolution.as_deref() == Some("resolved");
                    // §7.6 wire verification, BEFORE anything interprets the
                    // bytes: a source that pins a publisher gets exactly what
                    // that publisher signed, or nothing.
                    let attested = self
                        .verify_registry_read(&c, res, &raw, &meta, resolved)
                        .map_err(|r| r.to_string())?;
                    if resolved
                        && get_meta("deliveredDigest")
                            .is_none_or(|d| d != instruction_md::digest(raw.as_bytes()))
                    {
                        return Err("registry delivered text does not match its deliveredDigest"
                            .to_string());
                    }
                    // The delivered text, and the machinery it carries
                    // (`deliver_served`). (`sealed` was decrypted above.)
                    let (text, machinery) = deliver_served(
                        raw,
                        resolved,
                        &self.settings.agent.document_capabilities,
                        attested,
                        res,
                        get_meta("versionId"),
                    )?;
                    return Ok(FetchedInstruction {
                        server: name,
                        client: c,
                        res: res.to_string(),
                        text,
                        version_id: get_meta("versionId"),
                        delivered_digest: get_meta("deliveredDigest"),
                        canonical: get_meta("canonical"),
                        resolution,
                        machinery,
                    });
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        Err(last_err)
    }

    /// Adopt a fetched resource instruction: subscribe to it, make it the
    /// running instruction, and report the apply boundary. Nothing here
    /// refuses — the subscription and the binding report are best-effort and
    /// logged — so a reload that fetched it can adopt it with everything else.
    /// `wake`: a change of text is said (`instruction.updated`) and handed to
    /// the root conversation (`agent.wake_on` / `agent.on_instruction_updated`)
    /// here, however it was noticed — a notification, the refresh re-read, a
    /// re-dial — except on the first read, and where the caller says it
    /// itself (a reload that changed the configured source).
    pub(crate) fn adopt_instruction(&mut self, fetched: FetchedInstruction, wake: bool) {
        let FetchedInstruction {
            server: name,
            client: c,
            res,
            text,
            version_id,
            delivered_digest,
            canonical,
            resolution,
            machinery,
        } = fetched;
        // Watched only where the server offers subscriptions. A server that
        // serves resources and no subscriptions is followed by the refresh
        // re-read alone — said once, when the instruction is first read from
        // it, not on every re-read.
        let first_read = self.instruction.server.as_deref() != Some(name.as_str())
            || self.instruction.uri.as_deref() != Some(res.as_str());
        if !c.capabilities().supports_subscribe() {
            if first_read {
                self.log.info(
                    "instruction.subscribe.unsupported",
                    json!({"server": name, "uri": res}),
                );
            }
        } else {
            // Bounded: a reload, a re-dial and the freshness watch all come
            // here from the loop.
            let subscribed = c.subscribe_within(&res, crate::obs::health::management_timeout());
            crate::obs::health::tick();
            if let Err(e) = subscribed {
                self.log.warn(
                    "instruction.subscribe.fail",
                    json!({"server": name, "uri": res, "err": e.to_string()}),
                );
                if !matches!(e, crate::mcp::client::McpError::Capability(_)) {
                    self.retry_subscribe(&name, &res);
                }
            }
        }
        let changed = self.instruction.text != text;
        let first = self.instruction.version == 0 || self.instruction.text.is_empty();
        let before = self.instruction.version;
        let old_version_id = self.instruction.version_id.clone();
        self.instruction = reactor::Instruction {
            text,
            source: "resource",
            uri: Some(res.clone()),
            server: Some(name.clone()),
            version: self.instruction.version + u64::from(changed),
            version_id: version_id.clone(),
            delivered_digest: delivered_digest.clone(),
            // Only a registry document has an id the registry knows it by.
            id: res
                .starts_with("instruction://")
                .then(|| reactor::instruction_id_of(canonical.as_deref().unwrap_or(&res))),
        };
        self.log.info("instruction.loaded", json!({"server": name, "uri": res, "bytes": self.instruction.text.len(), "version": self.instruction.version, "version_id": version_id, "resolution": resolution}));
        // The APPLY boundary (RFC-0016 §6): a registry version
        // change is one log line, old → new, timestamped like
        // every line — the publish→applied latency measure.
        if version_id.is_some() && version_id != old_version_id {
            self.log.info(
                "instruction.applied",
                json!({"uri": res, "old_version_id": old_version_id,
                       "new_version_id": version_id,
                       "delivered_digest": delivered_digest}),
            );
            self.report_instruction_binding(
                &name,
                canonical.as_deref(),
                version_id.as_deref(),
                delivered_digest.as_deref(),
                &res,
            );
        }
        if wake && changed && !first {
            self.log.info(
                "instruction.updated",
                json!({"version": self.instruction.version, "version_id": self.instruction.version_id}),
            );
            if self
                .settings
                .agent
                .wake_on()
                .contains(&crate::config::settings::WakeEvent::InstructionUpdated)
            {
                self.instruction_changed(
                    "the instruction resource changed",
                    before,
                    self.settings.agent.on_instruction_updated,
                );
            }
        }
        self.track_machinery(&name, &res, machinery);
    }

    /// Follow the machinery of the document the configured resource
    /// instruction was just read as. It is what every config load folds from
    /// here on; when it differs from the machinery the running settings were
    /// loaded with, the staged reload applies it — on the first read at boot
    /// always, after that under `agent.instruction.machinery: live` (the
    /// default) — or, under `reload`, `instruction.machinery.pending` says it
    /// waits for the next reload. Each version is acted on once. A document read for anything
    /// but the configured instruction (`instruction.subscribe` to another
    /// uri) lends no machinery.
    fn track_machinery(&mut self, server: &str, res: &str, machinery: Option<ServedMachinery>) {
        let Some(configured) = self
            .settings
            .agent
            .instruction
            .clone()
            .filter(|t| crate::config::settings::looks_like_resource_uri(t))
        else {
            return;
        };
        let (want_server, want_res) = instruction_resource(&configured);
        if want_res != res || want_server.is_some_and(|s| s != server) {
            return;
        }
        let first = std::mem::replace(&mut self.machinery_first_read, false);
        let machinery = machinery.map(|mut m| {
            m.document.uri = configured.clone();
            m
        });
        let digest = machinery.as_ref().map(|m| m.digest.clone());
        let version_id = machinery
            .as_ref()
            .and_then(|m| m.version_id.clone())
            .or_else(|| self.instruction.version_id.clone());
        self.served_machinery = machinery;
        if digest == self.machinery_in_force {
            self.machinery_noted = None;
            return;
        }
        if digest == self.machinery_noted {
            return;
        }
        self.machinery_noted = digest;
        if first
            || self.settings.agent.instruction_spec.machinery
                == crate::config::settings::InstructionMachinery::Live
        {
            self.machinery_reload = true;
        } else {
            self.log.warn(
                "instruction.machinery.pending",
                json!({"uri": configured, "version_id": version_id,
                       "note": "the served document's machinery changed; under agent.instruction.machinery: reload it applies at the next reload (SIGHUP) or restart"}),
            );
        }
    }

    /// Drain MCP notifications. An updated instruction resource is re-read and
    /// wakes the root (`instruction_updated`). A `tools/list_changed` is only
    /// recorded: the tool catalogue is rebuilt from a fresh `tools/list` at the
    /// next config reload, so a server cannot change what this agent may call
    /// without an operator-initiated reload.
    ///
    /// A lost session is re-dialed first: what the lost connection had queued
    /// moves to the new one, so the drain below still sees it.
    pub(crate) fn poll_mcp_notifications(&mut self) {
        self.redial_lost_sessions();
        self.retry_subscriptions();
        self.release_unowned_subscriptions();
        let mut narrowed: Vec<(String, String)> = Vec::new();
        for (name, c) in &self.mcp {
            for e in c.drain_listen_events() {
                if let crate::mcp::rmcp_client::ListenEvent::Narrowed { dropped } = &e {
                    narrowed.extend(dropped.iter().map(|u| (name.clone(), u.clone())));
                }
                let (level, event, fields) = listen_event_line(name, e);
                self.log.event(level, event, fields);
            }
        }
        // Asked for again: a server that keeps leaving a URI out answers the
        // retry with the refusal its owner is told of.
        for (server, uri) in narrowed {
            self.retry_subscribe(&server, &uri);
        }
        let mut updated_instruction = false;
        let mut tools_changed = Vec::new();
        #[cfg(feature = "mcp-events")]
        let mut events_changed: Vec<String> = Vec::new();
        let mut resource_updates: Vec<(String, String)> = Vec::new();
        let mut task_pushes: Vec<(String, Value)> = Vec::new();
        for (name, c) in &self.mcp {
            for n in c.drain_notifications() {
                match n.method.as_str() {
                    crate::mcp::wire::method::NOTIFY_TASKS => {
                        task_pushes.push((name.clone(), n.params.unwrap_or(Value::Null)))
                    }
                    crate::mcp::wire::method::NOTIFY_RESOURCES_UPDATED => {
                        let uri = n
                            .params
                            .as_ref()
                            .and_then(|p| p.get("uri"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if self.instruction.uri.as_deref() == Some(uri)
                            && self.instruction.server.as_deref() == Some(name.as_str())
                        {
                            updated_instruction = true;
                        }
                        resource_updates.push((name.clone(), uri.to_string()));
                    }
                    crate::mcp::wire::method::NOTIFY_TOOLS_LIST_CHANGED => {
                        tools_changed.push(name.clone())
                    }
                    #[cfg(feature = "mcp-events")]
                    mcp_events::wire::method::LIST_CHANGED => events_changed.push(name.clone()),
                    _ => {}
                }
            }
        }
        if updated_instruction {
            let _ = self.reread_instruction();
        }
        for (server, uri) in resource_updates {
            self.on_resource_updated(&server, &uri); // `wait` steps
            self.on_subscribe_resource(&server, &uri); // `subscribe` start nodes
        }
        for (server, params) in task_pushes {
            self.mcp_task_pushed(&server, &params);
        }
        for s in tools_changed {
            self.log.info("mcp.tools_changed", json!({"server": s, "note": "recorded only; the tool catalogue is rebuilt at the next config reload"}));
        }
        #[cfg(feature = "mcp-events")]
        for s in events_changed {
            self.events_list_changed(&s);
        }
    }

    /// Read the resource instruction again and subscribe it on the live
    /// connection; a changed text is `instruction.updated`, and wakes the
    /// root when `wake_on` asks for it.
    fn reread_instruction(&mut self) -> Result<(), String> {
        let Some(full) = self.instruction.source_ref() else {
            return Ok(());
        };
        // A changed text is said and handed on where it is adopted.
        self.subscribe_instruction(&full)?;
        Ok(())
    }

    /// Tell the root conversation its instruction changed: a note it reads on
    /// its next turn, or — under `agent.on_instruction_updated: think` — that
    /// note delivered, which starts a turn now, so the agent acts on the
    /// change with nobody prompting it (`instruction.woke`).
    pub(crate) fn instruction_changed(
        &mut self,
        what: &str,
        before: u64,
        on: crate::config::settings::OnInstructionUpdated,
    ) {
        let after = self.instruction.version;
        let line = format!(
            "instruction.updated: {what} (version {before} → {after}); re-read it with \
             instruction.read and act on what changed"
        );
        if on != crate::config::settings::OnInstructionUpdated::Think {
            return self.note_root(line);
        }
        match self.accept_event_in(
            events::kinds::A2A_MESSAGE,
            None,
            None,
            json!({"text": line.clone(), "context_id": crate::context::ROOT, "msg_depth": 1}),
            None,
        ) {
            Ok(_) => self.log.info(
                "instruction.woke",
                json!({"from": before, "to": after, "context": crate::context::ROOT}),
            ),
            Err(e) => {
                self.log
                    .warn("instruction.woke.fail", json!({"to": after, "err": e}));
                self.note_root(line);
            }
        }
    }

    /// Re-dial a server that forgot its session, and subscribe again on the
    /// new connection everything an owner wants there.
    ///
    /// A server that restarts loses its sessions, and with them every
    /// subscription agentd held — the `subscribe` starts, the suspended
    /// resource waits, a resource instruction. Without this the connection
    /// failed every call until a reload, and every watch went quiet with
    /// nothing in any log. What is subscribed again is read off the owners,
    /// not off the lost connection's set, through the code a reload's re-dial
    /// takes: a server that came back without `resources.subscribe` fails the
    /// waits on it and says `start.subscribe.unsupported`, as it does at boot;
    /// the instruction is read again, since the publisher may have changed it
    /// while the server was down; and a subscribe that fails in a way that
    /// may pass is asked again on a backoff.
    ///
    /// This runs on the loop. One server per pass, each call bounded by the
    /// management timeout and followed by a heartbeat, so several servers
    /// lost at once cannot hold the loop past the liveness window. A failed
    /// re-dial is retried on a backoff the client keeps.
    pub(crate) fn redial_lost_sessions(&mut self) {
        let Some((name, c)) = self
            .mcp
            .iter()
            .find(|(_, c)| c.redial_due())
            .map(|(n, c)| (n.clone(), Arc::clone(c)))
        else {
            return;
        };
        // A registry server whose record is stale is not dialed again at the
        // endpoint the record named: its record is read again first.
        if self.registry_record_stale(&name) {
            self.registry_redial(&name, "session_lost");
            return;
        }
        if c.redial_failures() == 0 {
            self.log.warn(
                "mcp.disconnect",
                json!({"server": name, "reason": "session_lost"}),
            );
        }
        let redialed = c.redial_within(crate::obs::health::management_timeout());
        crate::obs::health::tick();
        if let Err(e) = redialed {
            self.log.warn(
                "mcp.connect.fail",
                json!({"server": name, "err": e.to_string(), "reason": "session_lost"}),
            );
            crate::obs::metrics::record_mcp_connect_failure(&name);
            return;
        }
        report_dropped_tools(&self.log, &name, &c);
        self.log.info(
            "mcp.connect",
            json!({"server": name, "reason": "session_lost",
                   "protocol": c.protocol_version()}),
        );
        // Everything is asked for below, a pending retry's URIs included.
        self.resubscribe_retry.remove(&name);
        self.restore_subscriptions(&name, None, "session_lost");
        // Its MCP Events bindings are held against the new connection: a
        // re-dial is when a refusal is looked at again (§5.7).
        #[cfg(feature = "mcp-events")]
        self.events_sync("session_lost", std::slice::from_ref(&name));
    }

    /// Subscribe again, on `server`'s live connection, what an owner wants
    /// there — the `subscribe` starts of the armed workflows, the resources
    /// suspended waits wait on, the resource instruction — or, with `only`,
    /// just those of its URIs. The owners are the one record of what is
    /// wanted; a connection only knows what it holds.
    pub(crate) fn restore_subscriptions(
        &mut self,
        server: &str,
        only: Option<&std::collections::BTreeSet<String>>,
        reason: &str,
    ) {
        let wanted = |s: &str, u: &str| s == server && only.is_none_or(|o| o.contains(u));
        self.resubscribe_where(&wanted, &[], reason);
        if self.instruction.source == "resource"
            && let (Some(s), Some(u)) = (&self.instruction.server, &self.instruction.uri)
            && wanted(s, u)
        {
            let uri = u.clone();
            if let Err(e) = self.reread_instruction() {
                self.log.warn(
                    "instruction.reread.fail",
                    json!({"server": server, "uri": uri, "reason": reason, "err": e}),
                );
                self.retry_subscribe(server, &uri);
            }
        }
    }

    /// The (server, uri) pairs an owner wants subscribed: the `subscribe`
    /// starts of the armed workflows (all but `except`), the suspended
    /// `wait {on: resource}` steps of the live runs, and the resource
    /// instruction. What a re-dial restores, and nothing else is held.
    pub(crate) fn wanted_resources(
        &self,
        except: Option<&str>,
    ) -> std::collections::BTreeSet<(String, String)> {
        let mut wanted = std::collections::BTreeSet::new();
        for w in self
            .workflows
            .values()
            .filter(|w| w.armed && Some(w.name.as_str()) != except)
        {
            for s in w.start_steps() {
                if s.kind == "subscribe"
                    && let (Some(server), Some(uri)) = (s.field_str("server"), s.field_str("uri"))
                {
                    wanted.insert((server.to_string(), uri.to_string()));
                }
            }
        }
        for run in self.runs.values().filter(|r| !r.status.is_terminal()) {
            for st in run.steps.values() {
                if st.status == StepStatus::Suspended
                    && let Some(w) = &st.wait
                    && w["kind"] == "resource"
                    && let (Some(server), Some(uri)) = (w["server"].as_str(), w["uri"].as_str())
                {
                    wanted.insert((server.to_string(), uri.to_string()));
                }
            }
        }
        if self.instruction.source == "resource"
            && let (Some(server), Some(uri)) = (&self.instruction.server, &self.instruction.uri)
        {
            wanted.insert((server.clone(), uri.clone()));
        }
        wanted
    }

    /// Let go of what a connection holds that no owner wants any more: the
    /// URI of a wait that resolved, timed out or was cancelled, of a run that
    /// ended, of an instruction that moved. Without it the set a connection
    /// holds only grows over its life, and the server goes on notifying for
    /// URIs nothing reads. Looked at every few seconds, from the loop.
    fn release_unowned_subscriptions(&mut self) {
        let now = now_ms();
        if now < self.release_due_ms {
            return;
        }
        self.release_due_ms = now + RELEASE_EVERY_MS;
        let wanted = self.wanted_resources(None);
        // A lost session is the re-dial's: it restores from the owners.
        let held: Vec<(String, Arc<McpClient>)> = self
            .mcp
            .iter()
            .filter(|(_, c)| !c.session_lost())
            .map(|(n, c)| (n.clone(), Arc::clone(c)))
            .collect();
        let mut failed = false;
        for (server, c) in held {
            for uri in c.subscribed() {
                if wanted.contains(&(server.clone(), uri.clone())) {
                    continue;
                }
                let released = c.unsubscribe_within(&uri, crate::obs::health::management_timeout());
                crate::obs::health::tick();
                match released {
                    Ok(()) => self.log.info(
                        "mcp.unsubscribed",
                        json!({"server": server, "uri": uri, "reason": "unowned"}),
                    ),
                    Err(e) => {
                        failed = true;
                        self.log.warn(
                            "mcp.unsubscribe.fail",
                            json!({"server": server, "uri": uri, "reason": "unowned", "err": e.to_string()}),
                        );
                    }
                }
            }
        }
        // Each attempt waits on the server from the loop: one that is not
        // answering is not asked again every few seconds.
        if failed {
            self.release_due_ms = now_ms() + RELEASE_AFTER_FAILURE_MS;
        }
    }

    /// The spec a spawned child dials `name` with: the configured one, plus
    /// what reached the server on this process's live connection, so the
    /// child starts the same way. None for a Company's server: only the
    /// supervisor holds a Session, so no child is ever handed one to dial,
    /// whatever servers its step or spawn names (RFC 0047 §5.6).
    pub(crate) fn spawn_spec(&self, name: &str) -> Option<crate::config::McpServerSpec> {
        let mut spec = self.mcp_specs.get(name)?.clone();
        // Nor for a delegated server: only the supervisor's pool reaches it
        // (RFC 0044 §5.7).
        if spec.company.is_some() || spec.delegated {
            return None;
        }
        // Nor for an on-use server not connected yet: its tools reach a turn
        // once it has (RFC 0055 §4.3).
        if self.settings.mcp.on_use(name) && !self.mcp.contains_key(name) {
            return None;
        }
        // Nor for a registry server not resolved yet: its endpoint is its
        // record's.
        if spec.registry.is_some() {
            return None;
        }
        spec.first_request = self.mcp.get(name).and_then(|c| c.first_request());
        Some(spec)
    }

    /// An owner's subscribe to `uri` on `server` failed in a way that may
    /// pass — a timeout, a `5xx`, the session lost mid-call. (A listen the
    /// server acknowledged without the URI is its answer, not a failure that
    /// may pass: it is not asked for again.) Left there, the URI is in no set
    /// and nothing asks for it again: the start never fires, the wait parks
    /// until its timeout or for ever. So it is asked for again from the loop,
    /// on the schedule a re-dial keeps (1s doubling to 30s).
    pub(crate) fn retry_subscribe(&mut self, server: &str, uri: &str) {
        self.resubscribe_retry
            .entry(server.to_string())
            .or_insert_with(|| SubscribeRetry {
                not_before_ms: now_ms() + crate::mcp::client::redial_backoff(0).as_millis() as u64,
                ..Default::default()
            })
            .uris
            .insert(uri.to_string());
    }

    /// Ask again for the subscriptions of one server whose retry is due. A
    /// server no longer connected is dropped (a reload that connects it
    /// subscribes everything there), and so is one whose session is lost (its
    /// re-dial does).
    fn retry_subscriptions(&mut self) {
        let now = now_ms();
        let Some(server) = self
            .resubscribe_retry
            .iter()
            .find(|(_, r)| r.not_before_ms <= now)
            .map(|(s, _)| s.clone())
        else {
            return;
        };
        let Some(due) = self.resubscribe_retry.remove(&server) else {
            return;
        };
        if self.mcp.get(&server).is_none_or(|c| c.session_lost()) {
            return;
        }
        self.restore_subscriptions(&server, Some(&due.uris), "retry");
        // Whatever failed again was recorded afresh; it waits longer.
        if let Some(again) = self.resubscribe_retry.get_mut(&server) {
            again.failures = due.failures + 1;
            again.not_before_ms =
                now_ms() + crate::mcp::client::redial_backoff(again.failures).as_millis() as u64;
        }
    }
}

/// A connection the supervisor holds, as opposed to a worker's: it listens
/// for what the supervisor alone acts on — an MCP Events server's
/// `events/list_changed` (RFC 0045 §2.15).
pub(crate) fn supervisor_client(c: crate::mcp::client::McpClient) -> crate::mcp::client::McpClient {
    #[cfg(feature = "mcp-events")]
    let c = c.with_listen_extension(mcp_events::listen_extension());
    c
}

/// How often the loop lets go of subscriptions no owner wants
/// ([`Runtime::release_unowned_subscriptions`]).
const RELEASE_EVERY_MS: u64 = 5_000;

/// How long the loop waits after a pass that failed to let go of something.
const RELEASE_AFTER_FAILURE_MS: u64 = 60_000;

/// The subscriptions one server's owners want and its live connection does
/// not hold, and when to ask for them again.
#[derive(Default)]
pub(crate) struct SubscribeRetry {
    pub(crate) uris: std::collections::BTreeSet<String>,
    /// Rounds in a row that left something to ask again.
    pub(crate) failures: u32,
    pub(crate) not_before_ms: u64,
}

/// Log, once per tool per connection, every tool the server listed that the
/// MCP client dropped (an `x-mcp-header` annotation rmcp rejects, at
/// 2026-07-28): otherwise the agent loses a tool with nothing in any log.
/// Every place that dials a server or lists its tools calls this one function.
pub(crate) fn report_dropped_tools(
    log: &crate::obs::log::Logger,
    server: &str,
    client: &crate::mcp::client::McpClient,
) {
    for tool in client.drain_dropped_tools() {
        log.warn(
            "mcp.tool.dropped",
            json!({"server": server, "tool": tool,
                   "reason": "invalid x-mcp-header annotation"}),
        );
    }
}

/// How one listen event is logged: its level, its event name and its fields.
/// The one place the choice is made, so what a test asserts is what the
/// daemon logs.
///
/// An idle cut is routine — a listen is quiet whenever nothing changes, and
/// the pump re-opens it and re-reads what it holds — so it is said at info;
/// any other end, and a standing listen the server will not hold, is a warn.
pub(crate) fn listen_event_line(
    server: &str,
    e: crate::mcp::rmcp_client::ListenEvent,
) -> (crate::obs::log::Level, &'static str, Value) {
    use crate::mcp::rmcp_client::ListenEvent;
    use crate::obs::log::Level;
    match e {
        ListenEvent::Ended {
            reason,
            retry_ms,
            idle: true,
        } => (
            Level::Info,
            "mcp.listen.ended",
            json!({"server": server, "reason": "idle", "detail": reason, "retry_ms": retry_ms}),
        ),
        ListenEvent::Ended {
            reason, retry_ms, ..
        } => (
            Level::Warn,
            "mcp.listen.ended",
            json!({"server": server, "reason": reason, "retry_ms": retry_ms}),
        ),
        ListenEvent::Unavailable { reason, retry_ms } => (
            Level::Warn,
            "mcp.listen.unavailable",
            json!({"server": server, "reason": reason, "retry_ms": retry_ms}),
        ),
        ListenEvent::FlagsRefused { reason } => (
            Level::Warn,
            "mcp.listen.flags_refused",
            json!({"server": server, "reason": reason}),
        ),
        ListenEvent::Resumed => (Level::Info, "mcp.listen.resumed", json!({"server": server})),
        ListenEvent::Narrowed { dropped } => (
            Level::Warn,
            "mcp.listen.narrowed",
            json!({"server": server, "dropped": dropped}),
        ),
    }
}

/// What `instructions_bindings_create` binds to, and how: the `target` and
/// the `mode`. The registry takes a ref NAME (`latest`, `stable`: lowercase
/// letters, digits and hyphens — never `@latest` or the URI) to follow, or a
/// version to pin. A URI whose `@…` names a version (`@ver_<ULID>`, `@v3`,
/// `@3`) is pinned, to the version this read applied; any other `@…` is the
/// ref followed, and a URI with none follows `latest`. The same rule as the
/// instruction.md consumer SDK's `declareBinding`.
fn binding_target(uri: &str, applied_version: &str) -> (String, &'static str) {
    let selector = uri
        .split_once('@')
        .map(|(_, s)| s)
        .filter(|s| !s.is_empty());
    let Some(sel) = selector else {
        return ("latest".to_string(), "follow");
    };
    let ulid = |s: &str| s.len() == 26 && s.bytes().all(|b| b.is_ascii_alphanumeric());
    let numbered = |s: &str| {
        let n = s.strip_prefix(['v', 'V']).unwrap_or(s);
        !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
    };
    let version_id =
        sel.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("ver_")) && ulid(&sel[4..]);
    let pinned = version_id || numbered(sel);
    if pinned {
        (applied_version.to_string(), "pin")
    } else {
        (sel.to_string(), "follow")
    }
}

#[cfg(test)]
mod binding_target_tests {
    use super::binding_target;

    #[test]
    fn a_ref_is_sent_by_its_name_and_followed() {
        let v = "ver_01M69N5T2ATZNEJVW397VRQTXW";
        assert_eq!(
            binding_target("instruction://ins_01M69N5T2ATZNEJVW397VRQTXW@latest", v),
            ("latest".to_string(), "follow")
        );
        assert_eq!(
            binding_target("instruction://acme/support@stable", v),
            ("stable".to_string(), "follow")
        );
        // No ref at all: the registry's default ref, by name.
        assert_eq!(
            binding_target("instruction://acme/support", v),
            ("latest".to_string(), "follow")
        );
        assert_eq!(
            binding_target("instruction://acme/support@", v),
            ("latest".to_string(), "follow")
        );
    }

    #[test]
    fn a_version_in_the_uri_pins_the_version_applied() {
        let v = "ver_01M6A4D6VM7DM190DD1D7V14G0";
        for uri in [
            "instruction://ins_01M69N5T2ATZNEJVW397VRQTXW@ver_01M6A4D6VM7DM190DD1D7V14G0",
            "instruction://acme/support@v3",
            "instruction://acme/support@3",
        ] {
            assert_eq!(binding_target(uri, v), (v.to_string(), "pin"), "{uri}");
        }
        // Not a version: a ref that happens to start with v or ver.
        assert_eq!(
            binding_target("instruction://acme/support@ver-2", v),
            ("ver-2".to_string(), "follow")
        );
        assert_eq!(
            binding_target("instruction://acme/support@v3-beta", v),
            ("v3-beta".to_string(), "follow")
        );
    }
}

#[cfg(test)]
mod served_machinery_tests {
    use super::*;

    const WITH_SERVER: &str = "---\nspec: \"1\"\n---\n# Served\n\nUse the tools.\n\n\
        :::mcp{id=two title=\"Two\" src=\"http://127.0.0.1:10/mcp\"}\nThe second server.\n:::\n";

    fn deliver(raw: &str, resolved: bool) -> (String, Option<ServedMachinery>) {
        deliver_served(
            raw.to_string(),
            resolved,
            &["compute".to_string()],
            None,
            "instruction://x",
            Some("ver_1".into()),
        )
        .unwrap()
    }

    /// A resolved read is text the registry already delivered: used as
    /// served, it carries no machinery to fold.
    #[test]
    fn a_resolved_read_carries_no_machinery() {
        let (text, m) = deliver(WITH_SERVER, true);
        assert_eq!(text, WITH_SERVER);
        assert!(m.is_none());
    }

    #[test]
    fn a_raw_read_carries_its_machinery_and_prose_carries_none() {
        let (text, m) = deliver(WITH_SERVER, false);
        assert!(!text.contains(":::mcp"), "{text}");
        let m = m.expect("machinery");
        assert_eq!(m.document.raw, WITH_SERVER);
        assert_eq!(m.version_id.as_deref(), Some("ver_1"));
        assert!(deliver("You are a plain agent.\n", false).1.is_none());
    }

    /// The digest is the machinery's, not the text's: a prose edit keeps it,
    /// a server edit moves it.
    #[test]
    fn only_a_machinery_edit_moves_the_digest() {
        let digest = |raw: &str| deliver(raw, false).1.map(|m| m.digest);
        let prose = WITH_SERVER.replace("Use the tools.", "Use the tools carefully.");
        assert_eq!(digest(WITH_SERVER), digest(&prose));
        let moved = WITH_SERVER.replace("127.0.0.1:10", "127.0.0.1:11");
        assert_ne!(digest(WITH_SERVER), digest(&moved));
    }
}

#[cfg(test)]
mod listen_log_tests {
    use super::*;
    use crate::mcp::rmcp_client::ListenEvent;
    use crate::obs::log::Level;

    #[test]
    fn an_idle_cut_is_logged_at_info_as_idle_and_any_other_end_at_warn() {
        let (level, event, fields) = listen_event_line(
            "m",
            ListenEvent::Ended {
                reason: "mcp-http: timed out".into(),
                retry_ms: 250,
                idle: true,
            },
        );
        assert_eq!((level, event), (Level::Info, "mcp.listen.ended"));
        assert_eq!(fields["reason"], "idle");
        let (level, _, fields) = listen_event_line(
            "m",
            ListenEvent::Ended {
                reason: "the stream closed".into(),
                retry_ms: 250,
                idle: false,
            },
        );
        assert_eq!(level, Level::Warn);
        assert_eq!(fields["reason"], "the stream closed");
        let (level, event, _) = listen_event_line(
            "m",
            ListenEvent::Unavailable {
                reason: "refused".into(),
                retry_ms: 250,
            },
        );
        assert_eq!((level, event), (Level::Warn, "mcp.listen.unavailable"));
    }
}

#[cfg(test)]
mod bearer_tests {
    use super::bearer_now;

    /// A mounted token file is read at the instant of use, so a rotation
    /// reaches the very next dial. Reading it once at startup — what this
    /// replaced — makes the second assertion return the first token.
    #[test]
    fn a_rotated_token_file_reaches_the_next_dial() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "first\n").unwrap();
        let p = path.to_string_lossy().to_string();

        let b = bearer_now("intelligence", Some(&p), Some("static")).unwrap();
        assert_eq!(b.as_deref(), Some("first"), "trailing newline trimmed");

        // The kubelet rewrites the projected token in place.
        std::fs::write(&path, "second\n").unwrap();
        let b = bearer_now("intelligence", Some(&p), Some("static")).unwrap();
        assert_eq!(b.as_deref(), Some("second"), "re-read, not cached");
    }

    #[test]
    fn precedence_is_file_then_static() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "from-file").unwrap();
        let p = path.to_string_lossy().to_string();

        let b = bearer_now("intelligence", Some(&p), Some("static")).unwrap();
        assert_eq!(b.as_deref(), Some("from-file"), "a file beats the static");
        let b = bearer_now("intelligence", None, Some("static")).unwrap();
        assert_eq!(b.as_deref(), Some("static"));
        let b = bearer_now("intelligence", None, None).unwrap();
        assert_eq!(b, None, "no credential configured");
    }

    /// An unreadable file mid-rotation is the dial's error, under its
    /// target, and never falls back to a stale static value it was
    /// configured to replace.
    #[test]
    fn an_unreadable_token_file_is_the_dials_error() {
        let err = bearer_now("intelligence:file", Some("/no/such/token"), Some("static"))
            .expect_err("an error is reported");
        assert!(
            err.starts_with("intelligence:file: ") && err.contains("/no/such/token"),
            "{err}"
        );
        assert!(
            !err.contains("static"),
            "an error never carries a credential"
        );
    }
}

#[cfg(test)]
mod manifest_tests {
    use serde_json::json;

    /// The manifest lists the routes the listener serves, through the one
    /// list of what opens a route: a `wait {on: webhook}` nested in a body is
    /// one, with its path and auth where the wait carries them.
    #[test]
    fn the_manifest_lists_every_route_the_listener_serves() {
        let settings = crate::config::settings::Settings::from_document(
            json!({
                "agent": {"instruction": "x"},
                "webhooks": {"listen": "http://127.0.0.1:9"},
                "workflows": [{"name": "w", "steps": {
                    "s": {"kind": "webhook", "path": "/in", "methods": "POST"},
                    "each": {"kind": "foreach", "depends_on": ["s"], "over": "{{inputs.x}}",
                             "body": {"steps": {
                                 "cb": {"kind": "wait", "on": "webhook",
                                        "webhook": {"path": "/cb", "auth": {"hmac": {"secret": "{{secret:K}}"}}}}
                             }}},
                    "f": {"kind": "finish", "depends_on": ["each"], "status": "completed"}
                }}]
            }),
            "test",
        )
        .unwrap();
        let loaded = crate::config::settings::Loaded {
            settings,
            doc: json!({}),
            file_doc: json!({}),
            files: Vec::new(),
            warnings: Vec::new(),
            trace: Default::default(),
        };
        let routes = super::capabilities(&loaded)["webhooks"]["routes"].clone();
        assert_eq!(
            routes,
            json!([
                {"workflow": "w", "node": "each/cb", "what": "a `wait {on: webhook}`",
                 "path": "/cb", "methods": null, "auth": true},
                {"workflow": "w", "node": "s", "what": "a `webhook` start",
                 "path": "/in", "methods": "POST", "auth": false}
            ])
        );
    }
}

/// The log lines — and so the `_runtime` events — a WIMSE identity source's
/// reports become (RFC 0060 §6): the workload and its expiry, never a
/// token or a key.
#[cfg(feature = "wimse")]
fn identity_observer(log: crate::obs::log::Logger) -> crate::wimse::identity::Observer {
    use crate::wimse::identity::Event;
    std::sync::Arc::new(move |e: &Event| match e {
        Event::Reloaded {
            id,
            exp,
            generation,
        } => log.info(
            "wimse.identity.reloaded",
            json!({"workload": id, "expires": exp, "generation": generation}),
        ),
        Event::Expired { id, exp } => log.warn(
            "wimse.identity.expired",
            json!({"workload": id, "expired": exp}),
        ),
        Event::Refused(why) => log.warn("wimse.identity.refused", json!({"reason": why})),
        Event::Unimplemented(what) => {
            log.warn("wimse.identity.unimplemented", json!({"stream": what}))
        }
        Event::Bundles { domains } => {
            log.info("wimse.bundles.updated", json!({"trust_domains": domains}))
        }
    })
}
