# Changelog

All notable changes to **`agentd`** — the minimal, MCP-native, reactive agent
runtime (developed in the `agentd-dev` org). The format is loosely
[Keep a Changelog](https://keepachangelog.com); versions are the released git tags
(`vX.Y.Z`) and the published image `ghcr.io/agentd-dev/agentd:X.Y.Z`.

## Unreleased

- **The clients refuse a surface larger than 256 KB.** The web UI and the TUI
  weigh each A2UI surface, its components and data model together, as the
  agent's messages left it, so many small updates count too. A larger surface
  is not drawn; one line says how large it is. A conversation draws at most 64
  surfaces and 1 MiB of them, as agentd keeps; past that, the newest are refused
  the same way and the older stay drawn. The official renderer the web UI
  draws with spends about 150 bytes of memory per byte of a list whose items
  fail its checks, so an agent that sent a few megabytes of them could stop the
  browser tab. agentd checks every surface it sends, so it sends no such list;
  another A2A agent could.
- **agentd refuses to paint a surface larger than 256 KB.** A paint that
  would take one A2UI surface, its components and data model together, past
  256 KB is refused, and the model is told which surface and how large it would
  be; a data model a renderer sends back is held to the same limit. agentd's
  own clients draw none larger.

## v1.36.1

- **An idle agent is idle.** Two faults kept an agent with nothing to do busy
  for ever. Every pass of the loop marked the manifest as changed, so an agent
  on the file store rewrote and fsynced its whole manifest every 250 ms; the
  manifest lists every kept run, so the write grew with them (110 KB after
  1,600 runs). And the state of a workflow removed from the configuration
  stayed in the manifest, where its overdue schedule woke the loop every 5 ms
  instead of every 200 ms; so did a `loop` start's deadline while a run of its
  workflow was still live. Now unchanged budget counters write nothing, and
  only starts that can fire decide when the loop wakes. On a fleet, the
  two cost an agent a third of a core.
- **`cosign_key` reads what cosign 3 signs.** cosign 3 stores a signature as a
  Sigstore bundle that refers to the artifact, and agentd looked only for
  cosign 2's `sha256-….sig` tag: an instruction or prompt artifact signed with
  cosign 3 was refused as unsigned. agentd now reads both. With cosign 3, sign
  with a P-256 key; Ed25519 bundles are not accepted.
- **The release binaries name the crates in them.** The SBOM of v1.36.0's
  image and its `sbom.spdx.json` listed no dependency: a Rust binary says
  nothing about its crates by itself. The binaries in the archives and the
  official image now carry the list, in the `.dep-v0` section that
  `cargo auditable` defined, and scanners such as syft and trivy read it. Both
  SBOMs list them, and a release whose binary has no list is refused.

## v1.36.0

- **Breaking for Rust embedders: agentd is one crate.** `agentd-core`,
  `agentd-mcp` and `agentd-net` are merged into `agentd-cli`, which now has a
  library, `agentd`, beside the binary. `cargo install agentd-cli` is
  unchanged, and so are the binary, its features and its defaults. If your
  program depends on `agentd-core`, change the package; the paths under
  `agentd::` are the same:

  ```toml
  agentd = { package = "agentd-core", version = "1.35" }  # old
  agentd = { package = "agentd-cli", version = "1.36" }   # new
  ```

  `mcp::…` of `agentd-mcp` is now `agentd::mcp::…`, and `net::…` of
  `agentd-net` is `agentd::net::…`. The three old crates stay on crates.io and
  get no further releases. The source is all in `apps/agentd/`
  ([ADR 0005](docs/adrs/0005-agentd-is-one-crate.md)).

- **Releases are built by Bazel and published without tokens.** One workflow
  cuts the version, builds both static binaries and the image, and publishes
  to GitHub, GHCR, npm and crates.io by OIDC
  ([ADR 0006](docs/adrs/0006-releases-continue-semver-on-main.md)). What
  changes for you: each archive has its own `.sigstore.json` signature, a
  build provenance attestation (`gh attestation verify`) and an SBOM;
  `--build-info` of a release binary names its commit; and the signing
  identity is `release.yml` on `main`, where it was the release's tag. A
  `cosign verify` that pins `@refs/tags/` must accept `@refs/heads/main`.
  The archives' names and contents are the same.

- **The repository has the standard layout.** `crates/agentd-cli` is
  `apps/agentd`, which the library crates joined (above), and
  `crates/agentd-conformance` is `e2e/conformance`. The rest moved too:
  `web/` → `apps/site/`, `interface/` → `apps/interface/`, `scripts/` →
  `tools/ci/`, `bench/` → `tools/bench/`, `rfcs/` → `docs/rfcs/`. The site now
  resolves a doc's repository links against that doc's own directory, and two
  path guards that skipped missing directories now fail on them.

- **Bazel builds and tests agentd.** `MODULE.bazel` (Bazel 9.3.3, rules_rust
  0.75 with crate_universe, toolchains_musl) reads the dependencies from
  `Cargo.toml` and `Cargo.lock`; cargo stays the local loop. `bazel test //...`
  runs every test target, `--config=lint` and `--config=fmt` run clippy and
  rustfmt, and `//apps/agentd:agentd_release` with `--config=release` builds
  the static musl binary for x86_64 and aarch64 with release.yml's features.
  A new `bazel` CI job runs all three. Rust is pinned to 1.100.1 in
  `rust-toolchain.toml` and `MODULE.bazel`. The conformance suite drives a
  binary named in `AGENTD_CONFORMANCE_BIN` instead of building one.

- **The workflows follow the standard set:** `ci.yml`, `pr.yml`,
  `deploy.yml`, `nightly.yml` and `codeql.yml`, beside the release
  workflows, which change with the release model. `dco.yml`
  became `pr.yml` (with a conventional-commit title check), `site.yml` and
  `hosted-ui.yml` became `deploy.yml`, and the manual benchmark is a
  dispatch job of `nightly.yml`. Every action in them is pinned to a commit
  SHA, each new workflow starts from `permissions: {}`, and every job has
  a timeout. CI gained `policy` (actionlint, zizmor, gitleaks over the
  history, osv-scanner over every lockfile) and one `gate` check over all
  jobs; the cargo job that was called `gate` is `test`. Dependabot opens
  weekly update PRs. The hosted UI image is built per architecture on a
  native runner. The interop tests' Python dependencies, `anyhow` and
  `rustix` moved past their advisories.

- **Repository guides.** `AGENTS.md` (with `CLAUDE.md` importing it) says
  how to build, test and change this repository; `.github/CODEOWNERS`,
  `lefthook.yml` (gitleaks, rustfmt, actionlint, DCO) and an ADR template
  are added. The decision records moved from `docs/rfcs/adr/` to
  `docs/adrs/`, and ADR 0004 records that agentd is AGPL-3.0-only.

- **Fixes from the first CodeQL triage.** The clients join URLs and trim an
  agent's text in linear time: a long run of slashes or spaces could hold
  the terminal client for seconds. The voice example hands a sentence to the
  text-to-speech program on stdin, so one that starts with `-` is not read
  as an option.

- **Dependencies updated.** The official A2A SDK moves to `a2a-lf` 0.4.3,
  `a2a-pb` 0.4, `a2a-server-lf` 0.6 and `a2a-client-lf` 0.3; `instruction-md`
  to 0.6.1; `rmcp` to 3.15, with the other crates on their minor and patch
  releases. The terminal client and web UI move to ink 8, TypeScript 7,
  React 19.3 and `@a2ui` 0.17.1/0.18.0; the UI image builds on
  Node 26 (LTS) and serves from nginx 1.31. The A2A interop test uses
  `a2a-sdk` 1.4.1. `sse-stream` stays on 0.2 because rmcp's transport
  takes 0.2's types, zod on 3 because `@a2ui/react` takes it as a peer,
  and the image's Rust stays at the crates' `rust-version`; Dependabot
  skips all three. instruction-md 0.6.1 reads the
  specification at commit `4bb0328` (S32 and S34 in the first edition).
  The A2A SDK now reads a request without `params` and keeps a `ListTasks`
  page's REQUIRED fields, so agentd's bridges for both are gone; it still
  writes a DataPart's whole numbers as doubles, so that bridge stays.

## v1.35.0 — post-quantum

- **TLS agrees post-quantum keys.** Every connection, in and out, now offers
  the hybrid X25519MLKEM768 (RFC 10024) first: its key stays secret while
  either X25519 or ML-KEM-768 holds, so traffic recorded today cannot be
  decrypted by a future quantum computer. TLS's crypto provider is now
  aws-lc (`aws-lc-rs`), the rustls provider with ML-KEM; `ring` had none.
  Building from source still needs only a C compiler: `aws-lc-sys` builds
  with `cc`, and CI and the image make a fall back to CMake an error.
- **`security.post_quantum: preferred | required`** (`--post-quantum`,
  `AGENTD_POST_QUANTUM`). `preferred`, the default, falls back to a
  classical group for a peer without ML-KEM. `required` offers and accepts
  only the ML-KEM hybrids, over TLS 1.3, in the daemon and its children, and
  refuses a peer that cannot agree one. Restart-only. The startup line
  `tls.key_exchange` names the setting and the groups offered.
- **`security.zero_trust` refuses `security.post_quantum: preferred`.** A
  zero-trust configuration now needs `post_quantum: required`.
- **Post-quantum encrypted instructions.** An age file sealed to an
  `age1pq1…` recipient (the `mlkem768x25519` stanza, HPKE over
  MLKEM768-X25519), which current `age-keygen` makes by default, opens with
  an `AGE-SECRET-KEY-PQ-1…` identity in `agent.instruction.decrypt.keys`.
  Checked against every C2SP CCTV vector for the stanza and the age spec's
  own key. Stanza bodies must now be canonical base64, as the spec says.
- **ML-DSA signatures (RFC 9964).** `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`,
  with `AKP` keys, verify wherever agentd checks a JWS: enterprise access
  tokens and platform assertions (add them to the issuer's `algs`), ID
  tokens (`xaa`), and WIMSE tokens and proof keys, where agentd's own key may
  be ML-DSA too. Checked against the RFC's examples.
- `agentd-core` and `agentd-cli` 1.35.0; `agentd-net` 4.1.0 (the aws-lc
  provider and `tls::KeyExchange`, `install_key_exchange`,
  `key_exchange_groups`, `is_post_quantum`). `agentd-mcp` 6.0.0 is unchanged.

## v1.34.0 — zero trust, enforced

- **Zero trust, enforced: `security.zero_trust`.** With it on (or
  `--zero-trust`, `AGENTD_ZERO_TRUST`), a configuration that leaves any trust
  implicit is refused at load, every refusal at once, each naming the setting
  that ends it. It refuses:
  - the implicit operator on a credential-less TCP listener;
  - plaintext listeners and plaintext outbound endpoints, loopback included;
  - an `any` principal rule with a role, and a webhook route with no verifier;
  - open egress, the trifecta override and the local command runner;
  - `agent.approval: accept` and mutable workflows;
  - running with no audit trail;
  - an instruction from a URL, a registry or an OCI artifact that no trust
    pin, digest or cosign key verifies.

  `--validate-config`, the start and every reload judge alike, and a reload
  that would break the posture is refused with the running configuration
  kept. The switch is restart-only and operator-only. A webhook route from
  a workflow file, a URL or the store is judged when the listener builds it.
  [Run agentd as a zero-trust agent harness](docs/zero-trust.md) is the
  guide.
- **A webhook route can require a workload: `auth: {workload: <pattern>}`.**
  Only a delivery whose WIMSE proof verifies as a workload the pattern admits
  is accepted; one with no proof, or another workload's, is refused `401`.
  `webhooks.default_auth.workload` sets it for every route without its own.
  The pattern's trust domain must be configured, and `workload` is the
  route's only verifier.
- Fix: `ecdsa` 0.17.1 and `elliptic-curve` 0.14.3. `ecdsa` 0.17.0, behind
  `k256`, was yanked upstream.
- `agentd-core` and `agentd-cli` 1.34.0. `agentd-mcp` 6.0.0 and `agentd-net`
  4.0.0 are unchanged.

## v1.33.0 — the agent proves which workload it is

- **WIMSE workload identity (RFC 0060), a preview in the release binaries.**
  agentd is a WIMSE workload as a caller and as a callee, under a new
  `wimse:` section, following draft-ietf-wimse-http-signature-09,
  -workload-creds-03, -identifier-04, -wpt-02 and -mutual-tls-03. Its own
  Workload Identity Token and key come from files, read again when they
  change, or from the SPIFFE Workload API's WIT-SVID profile
  (`FetchWITSVID`, `FetchWITBundles`; SPIRE 1.16 serves it behind the
  experimental `enable_wit_svids`). Trust anchors are per trust domain and
  configured, never discovered from a token. ES256, ES384, RS256, PS256 and
  Ed25519 are accepted; ML-DSA is refused with a reason.
- **As the caller**, `auth: {kind: wimse}` on a model connection or
  provider, an MCP server or registry, an `http.endpoints` entry or an A2A
  peer sends agentd's WIT with an RFC 9421 signature (tag
  `wimse-workload-to-workload`, `Content-Digest` for a body) or a Workload
  Proof Token (`Authorization: WPT`). `sign_response: true` asks for a
  signed answer and fails the call without one. An expired WIT is never
  sent.
- **As the callee**, the A2A listener (with the AG-UI door) and the
  webhooks verify both proofs before they read the request: a refused
  signature is `400` `wimse-signature-invalid`, a refused WPT `401` with
  `WWW-Authenticate: WPT`, and neither says why. Nonces and `jti`s go into a
  replay cache. A caller that asks gets an answer signed with agentd's own
  WIT; an answer that would stream is refused before it runs
  (`wimse-signed-response-unavailable`), and an agentd with no identity
  answers `501` (`wimse-signed-response-unsupported`). A trust domain is
  client authentication, as an inbound-token issuer is, so a listener bound
  beyond loopback may take WIMSE callers alone.
- **Workload Identity Certificates.** A trust domain's `ca_file` joins the
  A2A and webhook listeners' TLS; a client certificate that chains to it
  must carry exactly one URI SAN, a workload identifier of that domain, and
  is a workload caller like a WIT.
- **Principals by workload.** `a2a.principals[].match.workload` names a
  verified workload by its identifier, exact or with one `*` in the path.
  It combines with `san`, `sub`, `spki` and `bearer_ref`, which the same
  request must then meet too, and not with `token_iss`, `uid` or `any`. A
  verified workload no rule names has no role, and is never the implicit
  operator. Its identifier and trust domain reach a routed message's and a
  webhook's `caller` (`caller.workload`, `caller.trust_domain`) and the
  audit line.
- **The card** carries an `HTTPAuthSecurityScheme` with `scheme: WPT` and the
  extension `https://agentd.dev/a2a/ext/wimse`, which declares the
  signature profile A2A has no scheme for, the trust domains and whether
  signed answers are made.
- **Events and status:** `wimse.identity.reloaded`, `.expired`,
  `.refused`, `.unimplemented`, `wimse.bundles.updated`, `wimse.refused`
  and `wimse.response.unsigned`, on the `_runtime` stream like every log
  line; a `wimse` entry in the status document. The conformance suite has
  a `wimse` family.
- **Limit: an A2A peer takes `proof: wpt` and no `sign_response`.** The
  official A2A client lets agentd add headers to a request, but not see the
  URL and body it sends or the answer it gets, so agentd cannot sign one.
  The load refuses the rest, saying so.
- `wimse` joins the release feature set, the image and the builder's
  release tier. Its crates are the gRPC stack `a2a` already brings, so the
  release graph does not grow.
- `agentd-mcp` 6.0.0 and `agentd-net` 4.0.0 (breaking for code that builds
  `HttpError`, `RawRequest` or `PeerIdentity` itself, or matches every
  `HttpError`). `agentd-mcp`: a `RequestSigner` signs each request as sent and checks
  its answer (`Outgoing`, `Incoming`, `HttpError::Unverified`), and a raw
  handler gets the client's certificate chain (`RawRequest::peer_chain`).
  `agentd-net`: `tls::peer_chain`, `TlsAcceptor::from_paths_with` (extra
  client CAs that do not make a certificate required) and
  `x509::PeerIdentity::uris`.

- **Fix: ULIDs stay in order.** A ULID read the clock before it took the
  lock, so a thread could issue an id smaller than one another thread had
  already issued. A wall clock stepped back did the same, and an overflow of
  the 80 random bits wrapped. Now the clock is read under the lock and never
  below the last id's millisecond, and an overflow moves on to the next
  millisecond.

- **Fix: `{{ config.NAME }}` with spaces is substituted.** The load-time
  `vars` substitution read only `{{config.NAME}}`; written with spaces inside
  the braces, as every other template is, the token reached the run-time
  template, which has no `config`, so a `foreach` over a `vars` list failed
  with "template path config.team is not set" (the chief-of-staff example
  among them). A whole token keeps its type, so a list stays a list.

- **Fix: `instruction.read` answers for an instruction from a file.** It
  returned `"uri": null` for an instruction with no resource URI, which its
  own output schema refuses, so the model got an error instead of its
  instruction. The key is now left out.

- **Fix: a job does not exit with a `subagent.send` unsent.** A send to an
  instance child is queued for that child's follower thread; the idle check
  did not count it, so a job whose last steps sent to a child could exit
  before the message left. A send now keeps the process busy until it is
  sent, fails or is abandoned.

- **Fix: preflight's `status` is this agent's own runs only.** The preflight
  prompt named its intents without defining them, so a capable model filed
  "which drafts wait for my review?" as `status`, which is answered from the
  agent's own counts ("Status: 0 runs, 5 conversations") with no turn. The
  intents are now defined in one table the chat prompt and the decision
  model share, `status` narrowed to the agent's own runs, tasks or budget;
  and a `status` that names a tool it needs is answered by a turn.

## v1.32.0 — the agent asks in a shape, and draws its own interface

- **Security: one request could crash the daemon.** serde_json 1.0.157, for
  RUSTSEC-2026-0650 and RUSTSEC-2026-0649. `axum` turns on serde_json's
  `raw_value` feature, and through its private raw-value token a request
  body could nest past the parser's depth limit and overflow the A2A
  listener's stack: a single `SendMessage` from anyone who could reach the
  listener aborted the whole daemon, in v1.31.0 and before. agentd never
  builds a `RawValue` from untrusted data, so RUSTSEC-2026-0649 did not
  apply; the version clears it all the same. A test sends the advisory's
  body and checks that the daemon answers the next request.

- **Fix: a step gate's timeout leaves the run to settle its task.** A
  `human` step's gate and its wait-record share one deadline. When the
  gate's fired first it failed the run's task, so a step with
  `on_error: continue` finished into a task already failed. The run's end
  now settles its task, as a turn's does.

- **Fix: a cancelled turn task stays cancelled.** `CancelTask` on a
  conversation turn's task that was waiting at a gate failed only the gate;
  the turn went on and settled the task COMPLETED when it finished. The turn
  now stops with its task, queued or running, and a task in a terminal state
  is never settled again by the work behind it.

- **A2A Structured Input (RFC 0059 P1).** agentd speaks the A2A project's
  Structured Input extension
  (`https://github.com/a2aproject/experimental-ext-structured-input/tree/main/v1`,
  spec 1.0.0, experimental), declared on the card with
  `params: {jsonschema_draft: "2020-12"}`, never required. A gate that asks
  for a shape — a `human` step or `ask_human` with a `schema`, a policy or
  payment approval, a Company or MCP sign-in, an operation approval —
  publishes it as an `input_schema` DataPart of its `input-required`
  status message, tagged with a request id that a re-ask keeps. A
  `structured_input` DataPart with that id is the answer, taken as the
  data it is rather than flattened to text; data that does not validate
  is asked again with a `validation_error` part in the JSON Schema Basic
  output format (`keywordLocation`, `instanceLocation`, `error`); an
  answer tagged for another request is asked again without one; one
  untagged DataPart that validates answers too.
- **Answer a peer's request from a workflow.** `a2a.delegate` ends with
  `output.input_request: {task, context, id, schema, text, errors?}` when
  the peer's task asks for input in a shape, instead of waiting out its
  timeout; `a2a.send` takes `reply: {task, id, data}` and sends the tagged
  answer; a `human` step with `schema: "{{ steps.<id>.output.input_request.schema }}"`
  relays the question to this instance's person. An instance child's
  reply to `subagent.send` carries its `input_request`.
- **The web UI and TUI** build a gate's form from the `input_schema` part
  and answer with a tagged `structured_input` part.
- **Breaking: `askSchema` is gone** from the task-annotations extension
  and its schema bundle. A gate's answer schema is the status message's
  `input_schema` part; there is no second spelling.
- The JSON Schema validator reports each violation's keyword location
  beside its instance location.
- **The AG-UI door (RFC 0059 P2).** `a2a.agui: {enabled, path}` (default
  off, `/agui`; operator-only, restart-only) serves AG-UI 1.0 on the A2A
  listener: `POST <path>` takes a `RunAgentInput` and streams the run as
  Server-Sent Events (one event per `data:` line, LF, `: keep-alive`, closed
  after the terminal event), `GET <path>` answers `AgentCapabilities`. The
  caller is named by the listener's own check, now one function both doors
  call, so principals, inbound tokens and assertions, grants, token scopes
  and routed `match` hold as over A2A; malformed or refused input is an HTTP
  error with no stream. `threadId` is the conversation; agentd keeps the
  history and reconciles the client's messages by id. A run streams text
  messages, tool calls with their results, a routed workflow's steps and the
  subagents its work spawned, and ends `RUN_FINISHED` (success, interrupt or
  cancelled) or `RUN_ERROR`. Every human gate (`ask_human`, a `human` node, a
  policy approval, a sign-in, a payment) ends the run with the interrupt
  outcome, and the next run's `resume[]` answers it (held to the gate's
  schema; a refused answer raises it again) or abandons it; a gate left
  uncovered is raised again. A routed run's trigger and its `match` read
  `transport` (`agui` or `a2a`). The AG-UI 1.0 schema and conformance
  streams are vendored (MIT) for the tests, which validate every event and
  hold every stream to the specification's order.
- **A2UI surfaces (RFC 0059 P3).** agentd paints A2UI 1.0 surfaces — forms,
  cards, lists — for a renderer, over A2A and over the AG-UI door. The card
  declares A2UI's A2A extension (`https://a2ui.org/a2a-extension/a2ui/v1.0`,
  `supportedCatalogIds` the catalogs agentd holds, `acceptsInlineCatalogs:
  false`). A surface is painted only in reply to a message whose
  `a2uiRendererCapabilities["1.0"]` names one of them (per message, as A2UI
  says), as an `application/a2ui+json` DataPart on a status message (both
  `mediaType` and `metadata.mimeType`); over AG-UI it is an
  `ACTIVITY_SNAPSHOT` (`a2ui-surface`, `a2ui_operations`), the catalog read
  from the A2UI middleware's `context[]` entry.
- **Every A2UI message is validated before it leaves**: against A2UI's own
  `agent_to_renderer.json` with the surface's catalog, then for one `root`,
  unique ids, resolving child references, no cycle and the catalog's
  `allowedParents`/`allowedChildren`; an `openUrl` that is not `http(s)` and a
  scheme-relative media URL are refused. Errors are A2UI's `{code,
  surfaceId, path, message}`. The A2UI 1.0 schemas and basic catalog are
  vendored (Apache-2.0, `NOTICE`) and compiled in as data; the
  specification's 178 schema test cases pass. Catalogs are never fetched.
- **`ui.render`**, offered to a turn only when its caller's renderer takes a
  catalog agentd holds, with the catalogs' components and instructions in
  its description; a refused surface returns the errors for the model to
  fix.
- **The `ui` workflow node** paints a surface from a template (`surface`,
  `components`, `data`, `catalog`, `text`), checked at load when it has no
  template; `await: action` makes it a gate answered by an action on the
  surface (`to`, `timeout` and the `human` rules apply; no judge answers
  it), whose output is the action. A `human` step or `ask_human` may carry
  `ui:` to ask its question as a form; the action's `context` is the answer,
  held to the schema, and Structured Input stays the fallback.
- **Actions come back**: an action on the surface a gate waits on answers
  it — sent on its task, or naming no task in the caller's conversation —
  only from a principal the gate takes; another surface's is asked again;
  one no gate waits on is the conversation's next user message (`A2UI user
  action:`). Over AG-UI, `forwardedProps.a2uiAction.userAction`. A
  renderer's `callAgentFunction` is answered `UNKNOWN_FUNCTION`.
- **`a2ui.catalogs: [path]`** adds operator catalogs (A2UI 1.0 catalog
  definitions) beside the basic catalog: operator-only, reloadable.
- The JSON Schema validator learns `unevaluatedProperties`, `propertyNames`,
  regex `patternProperties` and `format` through its resolver, and settles a
  discriminated or `const`-ruled-out `oneOf`/`anyOf` branch without walking
  it.
- **Frontend tools over AG-UI (RFC 0059 P4).** A run's input `tools` are
  offered to the turn beside agentd's own, marked as run by the user's
  application. A call streams `TOOL_CALL_START`/`ARGS`/`END` with no result,
  the turn waits like a human gate, and the run ends a success whose
  `pendingToolCallIds` names the calls in call order; the next run's tool
  messages answer them (`error` as an error result) and the turn goes on. A
  run that continues the thread without answering every call is a `400`. A
  name that is one of agentd's own tools, one a model cannot call, a
  duplicate or non-object `parameters` refuse the run: never renamed or
  hidden. A frontend tool's result taints its unit as outside text; no
  policy or grant names one. The calls and answers are durable with the
  task, so a turn replayed after a restart takes the kept answer. An A2A
  client can offer the same tools (`metadata.agui.tools`) and answer with
  `aguiToolResult` DataParts. `AgentCapabilities` declares client tools.
- **Shared state over AG-UI.** Each thread holds a JSON document. A run's
  input `state` replaces it; a turn reads it in its prompt as `ui_state`
  (the built-in template shows it last, as data the application supplied);
  the new **`ui.state` workflow node** `set`s it or `patch`es it with an RFC
  6902 patch, atomically. The door tells changes as `STATE_DELTA` against
  the consumer's baseline (its input `state`, or `{}`), a whole replacement
  as `STATE_SNAPSHOT`, and gives a run that brings no state the thread's
  first. `AgentCapabilities` declares snapshots, deltas and persistent
  state. A dependency-free RFC 6902 implementation backs both.
- **Reasoning, usage and the thread over AG-UI (RFC 0059 P5).** A
  provider's readable reasoning — Anthropic thinking text, a Responses API
  reasoning summary or reasoning text, Bedrock `reasoningText` — is told as
  `REASONING_START`, a reasoning message per block, `REASONING_END`, before
  the message or tool call it led to, and inside a workflow `agent`/`think`
  step; encrypted and redacted reasoning is never sent (no
  `REASONING_ENCRYPTED_VALUE`). The transcript keeps what was shown with
  its message (`Msg::Assistant.reasoning`, at most 32 KiB, never sent back
  to a model); a step keeps its own (`StepState.reasoning`).
  `RUN_FINISHED.usage` (and `RUN_ERROR`'s) is one `TokenUsage` per provider
  and model, summed over the calls made within the run — turns, preflight,
  compaction, a routed run's steps, subagents — each counted by the run it
  was made in, so a resumed run reports only its own; no call, no `usage`.
  A run whose client's messages differ from agentd's starts with
  `MESSAGES_SNAPSHOT` when declaring the thread drops nothing the client
  holds (a client re-opening a thread with none is given it all). Every
  message agentd writes keeps one id for the conversation's life
  (`agentd-<birth>-<position>`, unmoved by compaction, which now counts what
  it folds), streamed and snapshotted alike, and a user message keeps its
  sender's id (and is declared without the A2UI data models agentd told the
  turn after it). `AgentCapabilities` declares reasoning. A run's `usage`
  counts the calls of its own tasks and runs — another run of the same
  thread at once counts its own — and a subagent's subagents through it;
  an emulated decision asked twice counts both calls, every part.
  `TokenUsage` breaks its totals down where the provider reports the parts
  — `reasoningTokens` (Chat Completions and Responses), `cachedInputTokens`
  (all four dialects), `cacheWriteInputTokens` (Anthropic, Bedrock) — and
  leaves out a part no call reported. The OpenAI Chat Completions API
  returns no reasoning text, so a model asked there streams none (a
  provider limit; non-standard gateway fields are not read).
  The mock model returns a turn's `reasoning` on the Responses API. A new
  `ag-ui` conformance family drives the door and holds every stream to
  AG-UI 1.0's schema and order.
- **Anthropic and Bedrock input token counts now include prompt-cache reads
  and writes.** Every place that reads a call's input tokens counts them:
  the governor's token budgets (windows and `lifetime_tokens`) charge them,
  and the token metrics and `usage` report them. A deployment that caches
  its prompts sees higher input counts than before and reaches a token
  budget sooner.
- **The model answers an instance child's request with data.**
  `subagent.status` carries the child's `input_request`, and
  `subagent.send {handle, reply: {task, id, data}}` sends the tagged
  Structured Input answer on the child's task (`message` is optional beside
  it). Before, the request was dropped from the reply the model read.
- **agentd's web UI and TUI render A2UI surfaces**: the web UI with the
  official A2UI renderer (`@a2ui/react` + `@a2ui/web_core` 0.17.0,
  Apache-2.0; licences in `dist/web/third-party-licenses.txt`), the TUI as a
  text rendering of the basic catalog with keyboard input. Every message
  they send advertises the basic catalog, and a button press sends its A2UI
  action back on the gate's task.
- **The TUI evaluates A2UI functions and `@checks`, and shows every
  surface (RFC 0059 §5.4).** Every function of the basic catalog
  (`required`, `regex`, `length`, `numeric`, `email`, `formatString`,
  `formatNumber`, `formatCurrency`, `formatDate`, `pluralize`, `openUrl`,
  `and`, `or`, `not`, and `@index` in list templates) is evaluated as the
  official renderer does. A failed check's message is a `✗`
  line under its component; a button whose checks fail is drawn dim and
  pressing it says why instead of sending. An unknown function is a marker
  (`⟨name: unknown function⟩`) and a check holding one fails; a `regex`
  pattern that could backtrack catastrophically is not run, nor one whose
  backtracking would grow too far with the value's length (`a*a*a*…b`), and
  each check runs once per pattern and value; `openUrl`
  prints an http(s) URL and opens nothing. All of a conversation's surfaces
  are stacked, oldest first; `PgUp`/`PgDn` move between them, and `/help`
  lists the forms' keys. A workflow `ui` step or `human.ui` with functions
  and checks works end to end in both clients
  (`interface/test/a2ui-workflow.e2e.mjs`, run by `npm run test:live`).
- **The TUI draws the whole A2UI basic catalog.** Slider (a bar, `←`/`→`
  by its steps within min and max), DateTimeInput (typed ISO date, time or
  both by its enable flags, written only when whole), Image, Video and
  AudioPlayer (a line with the alt text and the http(s) URL, never
  fetched), Icon (a glyph or `:name:`), Tabs (a tab row, `←`/`→`), Modal
  (opened inline from its trigger, closed with `Esc`) and Divider (a rule).
  Every input is bound two-way and checked; only another catalog's
  component is a `[Name]` line.
- **A2UI functions format in the person's locale**: the TUI's from
  `LC_ALL`/`LC_MESSAGES`/`LANG`, the web UI's from the browser, `en-US`
  when unknown.
- **The web UI can show A2UI media from other origins**, when whoever
  serves it names them: `agentd-ui --media-origins` or
  `AGENTD_UI_MEDIA_ORIGINS` (also read by the `agentd-ui` image), https
  origins only, added to the page's `img-src` and `media-src`. A wildcard,
  path, `http:`, `data:`, `blob:` or `javascript:` entry is refused at
  start. Unset, media loads from the page's own origin only, as before.
- **A2UI surfaces outlive a restart (RFC 0059 P5).** The surfaces agentd
  painted are kept in its store per conversation (a new store kind,
  `surface`), at most 64 and 1 MiB per conversation, so an update after a
  restart is checked against the tree it lands on and the AG-UI door repaints
  them as they stood. A surface goes with its `deleteSurface`, and a
  conversation's surfaces go when the conversation does.
- **A2UI data model sync.** `send_data_model: true` on a `ui` node,
  `human.ui` or `ask_human`'s `ui` (and `sendDataModel` in a model's own
  `createSurface`) asks the renderer for the surface's values with every
  message. `metadata.a2uiRendererDataModel` is checked against A2UI's
  `renderer_data_model.json` (now vendored) and 64 KiB, or the message is
  refused; the models of surfaces the conversation asked for are taken as
  the person's input: told to the turn as user-supplied data, and a `ui`
  step's `await: action` output carries its surface's as `dataModel`. A
  message whose models would take the conversation's surfaces past 1 MiB is
  refused (`INVALID_PARAMS`).
- **A2UI inline catalogs**, behind `a2ui.inline_catalogs` (default off; the
  card's `acceptsInlineCatalogs` follows it): checked whole, at most 4 per
  message and 64 KiB each, no id agentd holds, component and function names
  of at most 64 characters, no `$ref` into themselves, held for the
  declaring task alone and counted in its history's bytes; off, none is
  kept. Nothing they say — their id and names included — reaches the tool
  description: the model knows each as `inline-1`, `inline-2`, … with a
  count of its components, reads a definition as data with
  `ui.render {catalog: "inline-1"}`, and paints with the handle, which
  agentd makes the catalog's id.
- **A2UI agent functions.** `a2ui.functions: [{name, workflow, catalog?,
  timeout?}]` answers a renderer's `callAgentFunction` with a run of a
  workflow: declared schema-only in an `a2ui.catalogs` file, the call's
  `args` checked against that declaration (`INVALID_FUNCTION_CALL`), the
  caller held to the workflow's grants as for `workflow.run`, and an
  inbound token to `workflow:<name>` among its scopes, whether or not the
  message names a task (`PERMISSION_DENIED`), the run's output the answer's
  `value`, a timeout (default 30s, at most 10m) answered `TIMEOUT` with the
  run cancelled; a run refused at its start (the workflow's `inputs`, or
  `on_overflow: drop`) is answered at once (`INVALID_FUNCTION_CALL`,
  `UNAVAILABLE`). A message makes at most 4 calls, or is refused
  (`INVALID_PARAMS`). A call that names no catalog is looked up in its
  surface's.
  Unknown names stay `UNKNOWN_FUNCTION`. A function no catalog file declares
  is the basic catalog's (A2UI's fallback routing), its schema
  `a2ui.functions[].args`; agentd's copy of the basic catalog declares it so
  its surfaces may call it. Inbound calls for any function but the basic
  catalog's own were dropped as invalid; they are read now.
- **A2UI over the AG-UI door, completed.** `forwardedProps` carries
  `a2uiRendererCapabilities` (inline catalogs included, merged with the
  middleware's catalog entry), `a2uiRendererDataModel` and
  `a2uiCallAgentFunction`; an agent function's answer streams as an
  `a2ui-surface` `ACTIVITY_SNAPSHOT` `a2ui-function-<functionCallId>` whose
  operations are the `agentFunctionResponse`. The `ag-ui` conformance
  family's A2UI check covers it.
- **agentd's web UI and TUI sync data models and call agent functions.**
  Every message they send carries the data models of the surfaces that
  asked (`sendDataModel`), with the person's edits; a button whose function
  the basic catalog does not define calls it on the agent and shows the
  answer — in the web UI through `@a2ui/web_core`'s own routing, which the
  answer settles. `AgentdClient.callFunction` sends a call and waits for
  its answer.
- Docs: the workflow language's form example was a literal template
  placeholder; it is the order form again.

## v1.31.0 — a work platform calls agentd as its remote agent

- **Platform callers: signed invocation assertions.** A work platform that
  calls a remote agent with a short-lived JWT it signs per request (an RFC
  7523 §3 JWT assertion) is a caller: `a2a.inbound_tokens[]` takes
  `profile: assertion`, with any StringOrURI `issuer`, a required pinned
  `jwks_uri` on any origin and no metadata read, required `audiences` and
  `tenant_claim`, `typ` absent or `JWT` (`at+jwt` refused unless listed),
  `exp` required, and a lifetime of at most `max_token_age`; `clients`,
  `scopes_to_skills` and `flow` are refused under it. The caller is
  `user:assertion:<iss>#<tenant>/<subject>`, or with no person and
  `require_user_token: false` the tenant, `agent:assertion:<iss>#<tenant>`.
  The card declares the issuer as an HTTP bearer scheme with
  `bearerFormat: JWT`; the RFC 9728 metadata never names it. A webhook's
  `auth.jwt` takes one. `a2a.resource` is needed only beside an
  access-token issuer. `subject_claim` and `tenant_claim` take an RFC 6901
  JSON Pointer in every profile (RFC 0058).

- **`A2A-Version` as a request parameter.** `POST /?A2A-Version=1.0` with no
  header is read as the header (A2A 1.0 §3.6.1); a header and a parameter
  that disagree are `-32009`.

- **A principal rule's `blocking_wait`.** `a2a.principals[].blocking_wait`
  sets how long a blocking `SendMessage` from the callers the rule names
  waits before answering with the task as it stands, over
  `a2a.blocking_wait`.

- **Inbound tokens are client authentication.** A non-loopback A2A listener
  loads with `a2a.inbound_tokens` and no `a2a.bearer` or client CA.

- **Forwarded credentials and caller claims (RFC 0058 §5).** An
  `a2a.inbound_tokens` issuer names, under `forward: {<name>: {header, ttl,
  to}}`, the request headers its verified callers hand a token over in, for
  calling them back: captured only after the caller's token or assertion
  verified, held in memory with its inbound session (never persisted,
  logged, listed, or shown to a model), replaced by a later request that
  carries it, kept while it is good, a JWT no longer than its own `exp`; a
  value over 16 KiB is dropped. A new credential kind, `auth: {kind:
  forwarded, from, credential, header?, prefix?}`, on `http.endpoints.<name>`
  and `mcp.servers[]` alone, sends it as `Authorization: Bearer` (or the
  named header): only for work that caller started (`no_delegation`
  otherwise), while it is held (`subject_expired`), to a URL its `to`
  matches (`forward_not_permitted`, before a byte is sent). An MCP server
  that forwards is a delegated server of the supervisor's (the `xaa`
  feature), with a `tools_file` and a trifecta tag. `claims: {<name>:
  <claim or JSON Pointer>}` names what the caller's work reads as
  `caller.<name>`: in every workflow template beside `caller.principal`, in
  a routed message's `caller`, and in the prompt template's `caller`. Both
  need the issuer's `name`.

- **A core A2A message starts a workflow (RFC 0058 §6).** An `a2a` start
  node takes `match`, a CEL condition over a plain message — `message` (its
  ProtoJSON shape), `text` (its text parts joined), `data` (its first
  DataPart's object), `metadata` and `caller` (`principal`, `labels`) — so a
  client that speaks no agentd extension, such as a work platform sending a
  structured DataPart, drives deterministic work. A new plain message is
  offered to the `match` starts in declaration order (the configuration's
  workflow order, then node id); the first that holds starts its workflow,
  whose run is the message's task and whose finish output is its artifact.
  No match is a conversation turn, as before; a command and a message that
  continues a task never reach `match`. A match whose workflow the caller's
  grants do not let it run is refused `-31403` `PERMISSION_DENIED`, never
  answered as a turn. The condition compiles at load (a bad one refuses the
  configuration; it needs the `cel` feature), an evaluation error counts as
  no match for that node, and `match` excludes `command` and `schema`. The
  run's payload is `{message, text, data, metadata, caller}`.

- **A workflow calls a peer's operator methods.** An `a2a.send` whose
  `command` is an operator op calls `agentd.operator/<command>` on the peer
  with `args` as its params, and the step's output is the method's result —
  so a parent reads a child's `status`, a run or a log, and pauses or drains
  a peer it operates. `parts`, `context`, `idempotency` and `payment` are
  refused on such a step, and `a2a.delegate` refuses an operator op.

- **Breaking: the operator surface is a method extension, and the command
  extension carries the workload.** A new extension,
  `https://agentd.dev/a2a/ext/operator`, declares one JSON-RPC method per
  operator op, `agentd.operator/<op>`, its params the op's arguments:
  `status`, `config`, `workflow.cancel`, `subagent.status`, `subagent.log`,
  `plan.get`, the introspection reads, `admin.*`, `auth.*`,
  `payment.allowances`, `company.*` and `delegation.*`. A read's result is
  its document; work's is the Task it created, at once. A method is answered
  only while the request's `A2A-Extensions` names the operator URI — a peer
  that activates the command extension alone never reaches one — and holds
  the caller to the op's floor, grants and inbound-token scopes
  (`command:<op>`) exactly as before; op names in grants and policies mean
  the same op. The command extension keeps `workflow.run`,
  `workflow.signal`, `subagent.send`, `subagent.kill` and the `_instance.*`
  reports; an operator op sent as a command DataPart is `UNKNOWN_OP`, and a
  workflow still may not declare any built-in op's name. `workflow.status`
  is removed: read a run's task with `GetTask`/`ListTasks` (its state is
  coarser — `running`, `suspended`, `paused` and `pending` are all
  `TASK_STATE_WORKING`, `stalled` is `TASK_STATE_FAILED`), and every run,
  with its exact status, in `agentd.operator/status`'s `runs`. A declared
  command's task is now linked to the run its start fires, so `CancelTask`
  on it cancels the run. The `--login company:`, `--logout company:` and
  `--delegation-*` clients call the operator methods over the unix
  listener; audit actions are `a2a.agentd.operator/<op>`; the TUI and web UI
  read the operator extension's ops and `settable` from the card. The
  schema bundle is at `https://agentd.dev/a2a/ext/operator/schema.json`
  (`agentd --extension-schema operator`), and `--capabilities` adds
  `operator_ops` and lists the served operator methods.

- **Breaking: the A2A SDK owns the inbound protocol.** The listener keeps
  only the host's gates — origin, failure limit, `415`, who is calling, the
  rate quota, the extensions, and the method's and a command op's
  authorization — and hands every request to `a2a-server-lf`'s router,
  which checks the envelope and `A2A-Version`, decodes the params and writes
  every answer and error. agentd's own envelope checks, version gate, send
  decoding, read-op reply framing and error rewriting are gone. On the
  wire: every error carries the protocol's `google.rpc.ErrorInfo` (reason by
  code, `a2a-protocol.org`, a `timestamp`), and a reason agentd coined is
  its `metadata.agentdReason` (`DRAINING`, `UNKNOWN_OP`, `RATE_LIMITED`,
  …) rather than an `agentd.dev` `ErrorInfo`; the listener's `-31401` and
  `-31403` keep agentd's own. A `-31403` the runtime decides (a workflow's
  start roles) keeps its 403, and a token caller's `insufficient_scope`
  challenge: the listener sets the status of agentd's two identity codes. `A2A-Version` is held to its major, so
  `1` and `1.1` are served as 1.0; `id: null` and `params: null` are
  requests; a streamed read op's frame carries an SSE `id:`. The SDK's
  unreleased fixes (a2a-rs 4ab9443, 90e2876, 1d12a9c) are bridged in one
  module, `a2a::sdk_gaps`, until they ship.

- **Breaking: the A2A SDK owns the outbound protocol, and signed A2A peers
  are removed.** Every A2A request agentd sends a peer (`SendMessage`,
  `SendStreamingMessage`, `GetTask`) goes through `a2a-client-lf`'s
  `A2AClient` over its JSON-RPC transport, which writes the envelope and
  the ProtoJSON, states `A2A-Version`, parses the stream and decodes the
  errors; agentd keeps the delegation policy (card cache, tenant, required
  extensions, stream-then-unary, polling recovery, deadlines, x402) and
  builds the HTTP client: its ring TLS with the mTLS identity, the unix
  socket, no proxy. The SDK's client signs nothing per request, so an A2A
  peer with `auth: {kind: aws}` is refused at load, naming the peer, and an
  AAuth identity no longer signs A2A requests (MCP and model calls are
  signed as before). On the wire: a peer that answers the streaming method
  with a plain JSON result, or `SendMessage` with a bare task, is refused
  rather than polled; a DataPart's whole numbers go out as doubles (`7.0`)
  until a2a-pb releases 90e2876. Two requests are still framed by agentd,
  one request each: an instance child's reports to its parent, through its
  channel (a delegation to `parent` is refused), and an x402 payment message
  (or its rejection), sent byte for byte so its `x402Version` stays an
  integer, until a2a-pb releases 90e2876.

- **MCP Events follows the Beta specification** (SEP-3415, merged; the
  `ext-events` Beta text). The server's `heartbeatMs` grant on
  `notifications/events/active` sets a push stream's idle bound: three
  grants, counted from `active`, with no ceiling. `events/poll`,
  `events/stream`, `events/subscribe` and `events/unsubscribe` carry
  `Mcp-Name` and an `Mcp-Param-{Name}` for each argument the type's
  `inputSchema` annotates with `x-mcp-header`. A type with invalid
  annotations is left out of the listing (`mcp.events.type.dropped`). On
  `-32020` the server is listed again before the retry. A dropped push
  stream reconnects after a full-jitter wait.
- **Breaking:** the design sketch's spellings are no longer read. Events is
  declared only under `extensions["io.modelcontextprotocol/events"]`, not a
  top-level `events` capability; only the spec's codes (`-32023`…`-32027`)
  mean what they mean, and `-32011`…`-32015` are unknown codes; a
  descriptor's schemas are read from `inputSchema`/`payloadSchema` only.
- **Extension revisions (SEP-3392).** A server that declares Skills, Events
  or Tasks with a `revision` agentd does not implement is treated as not
  declaring it: Skills says why in `skills.source.unavailable`, Events
  refuses its bindings with `unknown_revision`, and Tasks is not declared on
  the calls.
- **rmcp 3.11** (from 3.5). Tools whose `x-mcp-header` annotations are
  nested on a `properties` path now list. A bounded call that expires is
  cancelled at the server (`notifications/cancelled`, and its response
  stream closed); agentd's own declaring `tools/call` path arms the same
  guard on each MRTR round. Also from the SDK: 401/403 keep their status,
  SSE reconnects stop on permanent errors, and tool results without
  `content` are accepted.
- `agentd-mcp`: the `extensions` and `headers` modules, and `call_raw_with`
  and `stream_raw_with` for an extension method's own headers.
- **A2A compliance.** A blocking `SendMessage` waits until its task is
  terminal or interrupted, as A2A 1.0 §3.2.2 requires; the 25 s cap is gone,
  and `a2a.blocking_wait` lets an operator set one (unset by default).
  Deleting a push config is idempotent (§3.1.10): one already gone answers
  `{}`. A push config's `authentication` may carry a scheme alone (only
  `scheme` is required). The task-annotations schema publishes `mcpSignIn`,
  which agentd already sent, so a client that validates annotations no longer
  refuses a task waiting on an MCP sign-in; `code` is left out for a browser
  sign-in rather than sent as `null`.
- A message's task settles when another reader takes the message: it
  completes when a waiting step takes it as its answer (`delivered_to` the
  runs it woke), or when an `into` start appends it to a stream (the stream,
  subject and position), and fails when that append is refused. Before, such
  a task stayed `working`, which the old 25 s cap hid.
- **A2A SDK:** `a2a-lf` 0.4.2, `a2a-pb` 0.3.2, `a2a-server-lf` 0.5.3.

## v1.30.0 — a document's integrations policy narrows what it connects

- A document's integrations policy is enforced (instruction.md proposal
  S34, instruction-md 0.5): the host's `host-integrations` block merged
  with the author's `integrations`. A target the policy does not allow is
  not connected, a blocked tool is excluded, and a server left with no tool
  to offer is not activated. The author check is the SDK's again, which
  takes the host's block out itself.

## v1.29.0 — a signature verifies over a text served with its host's policy

- An author signature verifies over an instruction served with its host's
  `host-integrations` block (instruction.md proposal S34): the block sits at
  the top of the front matter, outside the signed bytes, and is taken out
  before the digest is checked. A block anywhere else is the author's and
  stays signed. This is the instruction.md SDK's rule, built into agentd
  ahead of the SDK release that carries it.

## v1.28.0 — every request says it is agentd's

Every HTTP request agentd makes now says which software is calling:
`User-Agent: agentd/<version>`. Until now only push notifications and
stream webhooks carried one, so a model provider, an MCP server, a
registry or a token endpoint saw no `User-Agent`, and servers that refuse
such requests (GitHub's API, many CDN firewalls) refused agentd.

- `http.user_agent` sets it from a template with `{{version}}`, `{{os}}`,
  `{{arch}}` and `{{instance}}`; an unknown placeholder is refused at load,
  and an empty value sends none. A request's own `User-Agent` header wins.
  Restart-only.
- Turn workers and subagents send the supervisor's value; an instance child
  renders the template under its own name.
- A Company is always sent `agentd/<version>`, the name and version its MCP
  sessions already carry, never the operator's template.
- `agentd-net` 3.1.0: `http::set_user_agent` and `http::user_agent`, a
  process-wide `User-Agent` for requests whose caller names none.

## v1.27.0 — an instruction's events by its id, and its report off the loop

When agentd follows an instruction from an `instruction://` URI, it asks
for that instruction's own event types by its id: `instructionId` is
added to the subscription on `events/stream` and `events/poll` wherever
the server's listing declares the argument and the operator set none, so
a registry attributes the stream to that instruction and sends only its
occurrences. The registry's bindings report is made on a worker of its
own, in apply order, so a slow registry no longer stalls the daemon.
agentd-core and agentd-cli 1.27.0 and @agentd-dev/cli 1.27.0; agentd-mcp
5.1.0 and agentd-net 3.0.1 are unchanged.

- **Added.** An instruction read from `instruction://<id>[@ref]` follows its
  own event types (`agent.instruction.mcp.events`) with `instructionId: <id>`
  on each `events/stream` and `events/poll`, wherever the type's `events/list`
  descriptor declares that argument. The id is the registry's canonical
  without its scheme. A registry serving several instructions to one agent,
  such as instruction.md's `md.instruction.activity`, can then tell their
  streams apart. An `instructionId` set in the operator's entry is sent as
  written, a type whose descriptor does not declare the argument is asked for
  as before, and an `mcp.servers[].events` binding that shares the type keeps
  every instruction's occurrences. The argument is not part of the binding's
  identity, so the binding and its cursor stay the same when it is added.
  `mcp.events.armed` now logs the `arguments` sent.
- **Fixed.** A slow registry no longer stalls the daemon after an
  instruction version is applied. The consumer-binding calls
  (`instructions_bindings_create`, then `instructions_bindings_report`) ran
  on the reactor loop, so every workflow step and status read waited for the
  registry to answer. They now run on a worker of their own, in the order the
  versions were applied, and the binding id is still written to the durable
  store from the loop. `instruction.binding.reported` follows
  `instruction.applied` after one registry round trip, or two when the
  binding is created first (docs/telemetry-reference.md).

## v1.26.0 — a document's own spending, and events pushed

A served instruction document can carry its own wallets and allowances
(RFC 0057 phase C, on instruction.md S29): under the operator's
`agent.document_capabilities: [spending]`, and over the wire only with a
pinned author's signature attesting it, each becomes a `doc:<id>`
allowance that only narrows the operator's caps, payees and ceiling, with
each approval tier answered by its own approver. MCP Events can be pushed
(RFC 0045 P4): `delivery: [push, poll]` holds one `events/stream` open
where the server offers it, from the cursor kept, and the instruction's
own event types use it first. agentd-core and agentd-cli 1.26.0,
agentd-mcp 5.1.0 (the stream request) and @agentd-dev/cli 1.26.0;
agentd-net 3.0.1 is unchanged.

**Added.**

- **A served document's own wallets and allowances (RFC 0057 phase C).**
  Under a new document grant, `agent.document_capabilities: [spending]`
  (off by default; over `url:`, `oci:` or `mcp:` only from a pinned
  publisher whose author signature attests `spending`, as `agents`), an
  instruction document's `::wallet{account=…}` picks one of the operator's
  wallets, on x402 version 2, and each `:::allowance{id=…}` becomes the
  allowance `doc:<id>` in the same spending engine and ledger as the
  operator's. The document's own workflows pay under it with
  `payment: {allowance: <id>}`, and read what is left with
  `{kind: tool, name: payment.allowances}`. It only narrows: every asset
  cap, the operator's payee list and the step's `max` still hold; its
  payees are matched against the paid resource's origin host; and the new
  `security.payments.document_ceiling` holds all document spending to one
  operator allowance. A document's `approver=#person` is answered by the
  principal the operator binds in the new `security.payments.approvers`;
  unbound, the allowance pays only up to `approve-above`
  (`approver-unbound`); that approver answers only the allowance's own `approve-above`, every other trigger asks the operator's approver, and when several ask every one of them must say yes. A document allowance with `payees` pays only on an `http` step (`rail-cannot-enforce: payees` on a tool or a peer). Without the grant the allowances are delivered as
  text and nothing is paid under them, said once. A re-release that changes
  an allowance applies at once, counting what was spent. `payments.allowances`
  and `payment.allowances` mark each allowance `source: operator` or
  `source: document`, with the document's URI, and the TUI's `/allowances`
  says which document. Not for a Company's operations, and a document's
  receipts are not in the registry's consumer report.
- **instruction-md 0.4.** The official instruction.md SDK, on specification commit `bf4f9a0`, with the
  `wallet` and `allowance` kinds (S29) and protocol names on every connected
  kind (S28). Every existing document reads as before; an allowance's
  reader or composer error refuses the document, as any reader error does. Which x402
  versions a bare `x402` rail means is read from the SDK's x402 binding.

- **MCP Events push delivery: `delivery: [push, poll]`.** A binding or a
  grant that lists `push` first, on a server whose `events/list` offers it,
  holds one `events/stream` open per subscription instead of polling, and
  an occurrence reaches its stream well under a second after the server
  sends it, where polling waits a second or more. The stream follows MCPG
  0.1.0's `events/stream` (MCPG RFC 0031): the `active`, `event`,
  `heartbeat`, `error` and `terminated` frames, each tagged with the
  request's id, and the extension's error codes read in either numbering.
  Push keeps poll's rules. The cursor never moves past an occurrence that
  is not durably appended. Pressure, a degraded store or a dry `rate`
  closes the stream, and the next stream asks again from the stored
  cursor. A dropped or silent stream reopens from the cursor with backoff
  and jitter. A stream counts as silent after three of the server's
  heartbeat intervals, or 90 s before two heartbeats show the interval. A
  `truncated` signal is the same `mcp.events.gap` a poll reports. A server
  that does not offer push, or that refuses the stream (method not found,
  unsupported, forbidden), moves the binding to the next listed mode. The
  move is said once as `mcp.events.delivery {binding, mode, reason}` and
  holds until a reload or a re-dial. Any other failure retries push. The
  stream runs on its own thread over the server's own connection, so
  signing, mTLS and endpoint vetting apply. New log lines are
  `mcp.events.stream.opened` and `mcp.events.stream.closed {reason}`.
  Status counters carry the active bindings by mode
  (`mcp_event_bindings_push`, `_poll`, `_webhook`), and
  `events.subscriptions` carries each subscription's `mode`. `delivery`
  stays required, with no default (RFC 0045 P4).
- **The instruction's own event types are pushed where the server offers
  push.** `agent.instruction.mcp.events` follows each type as `[push,
  poll]`. On a server that offers push, such as MCPG 0.1.0, an edit is
  heard within a fraction of a second, and the consumer shows as listening
  by push. Anywhere else it is polled, as before.

**Fixed.**

- **MCP Events reads the error codes MCPG 0.1.0 sends by default.** MCPG
  numbers the extension's errors `-32011`…`-32015`, the design sketch's
  numbering, where SEP-3415 uses `-32023`…`-32027`. Poll and webhook read
  only SEP-3415's, so against a default MCPG a type that was gone, a
  forbidden subscription or a mode it would not deliver in looked like a
  failure that may pass, and the binding backed off and asked again
  instead of being refused or re-listed. Every `events/*` answer, and a
  webhook `terminated` envelope, is now read in either numbering.

## v1.25.0 — talk to a subagent, read its log

The TUI completes with `→`, and a subagent's view holds a message field,
the child's replies to it, and its log, followed live. A new
operator-only `subagent.log` reads the log agentd opened for the child and
nothing else, as an op and as a read-only tool for workflows; an instance
child's answer to `subagent.send` is read back and matched to the send it
answers. `/allowances` shows each spending allowance, and `agent.title`
names this agent in the org chart. A step started just after a person
signs in waits for the delegated server's tool list instead of failing,
and the list is fetched again after a transient failure, as long as the
server asks for, and not after a refusal. agentd-core and agentd-cli
1.25.0 and @agentd-dev/cli 1.25.0; agentd-mcp 5.0.0 and agentd-net 3.0.1
are unchanged.

**Added.**

- **`agent.title`: this agent's own title in the org chart.** A short
  label, such as `Chief executive`, that fills the `self` entry's `title`
  in the operator's `status` (`org`) and in the `agent.org` log, which is
  now logged when this agent's title alone is set. A label only: it grants
  nothing, and the Agent Card does not carry it. It reloads (a reload that
  changes it lists `agent.title` among what changed), and it is the
  operator's: a served document's `:::config` setting it is refused,
  naming the field, as a peer's `title` is.
- **`/allowances` in the TUI and the web UI.** Reads `payment.allowances`
  and shows each spending allowance as a short block: its id and title,
  currency, this period (per what, since when), spent of budget, payments
  of `times` when set, and the amount above which a payment asks. Offered
  only while the agent's card lists the op for the caller.
- **Completion in the TUI's prompt.** While the composer offers a
  suggestion and the cursor is at the end, the rest of the selected one is
  drawn after the cursor, dim, and `→` accepts it as `Tab` does; elsewhere
  `→` moves the cursor. The dim text is never part of what is sent, and it
  is cut at the end of its row, measured in terminal columns (a wide
  character or an emoji takes two), or not drawn when the line already
  wraps, so the composer never grows a row for it. A `→` typed before a
  redraw completes what was typed. The names it offers are the daemon's
  (workflows, skills, conversations another user named), so the dim text,
  the suggestion row and the composer spell out any control character in
  them rather than pass it to the terminal.
- **Talk to a subagent from its detail view.** `m` or `Enter` on the TUI's
  subagent detail opens a message field there (`Enter` sends, `Esc` leaves
  it), with what was sent and what the child answered shown above it, each
  item cut to three rows and the whole exchange kept to the rows the view
  has left, so a long reply never pushes the frame. Each message waits for
  its own reply, matched by the `reply_to` that `subagent.status` names (the
  task the send ran as): a second message does not lose the first one's
  answer, and an instance child's own result is never shown as its answer.
  `AgentdClient.subagentSend()` returns `{task, data}`. A child that cannot
  take a message — not running, not warm — or a send the daemon refuses is
  said in the field. `/send <handle> <text>` in the chat works as before.
- **An instance child's answer to `subagent.send` is read back.** The
  message still goes over the child's socket; the parent now follows the
  child's task to its answer, off the loop, and records it as the child's
  `reply`: `subagent.status` carries it, the feed's `updated` moves, and a
  `subagent.turn` line with `tier: instance` says so. The child's `result`
  stays its own report, the one a `sync` spawn waits for. The reply kept is
  the newest send's, and `reply_to` names that send by the id its answer
  gave the caller (the A2A task of the command, else the tool's
  `message_id`): an older send's slower answer never takes its place. One
  thread per child carries its sends in order and reads the newest's
  answer, looking after 500 ms and then at twice the wait up to 5 s; at most
  32 children's answers are read at once, and a send past that still goes,
  its answer saying `followed: false`.
- **`subagent.log {handle, lines?, after?}`**, an operator-only read op and
  a read-only tool for the root and workflows: the newest lines of one
  child's log (200 by default, at most 1000) and a cursor to read on from.
  An instance child's come from its own log file, the path its parent
  recorded, at most its last 256 KiB, and only from the file the parent
  opened for it at spawn: a symlink, a FIFO or another file the child puts
  at that path is refused without being opened through or waited on, and
  a failed child's exit cause is read by the same rule. Only whole lines
  come back; a line longer than the window is passed over as one
  `{"truncated": true, "bytes": N}` line. A flat worker's are this daemon's
  lines about it from the in-memory log ring, while one is kept
  (`a2a.introspection.enabled`). The lines are agentd's JSON lines as
  written. In the TUI, `l` on a child's detail view opens a log pane that
  follows new lines (one read at a time, each from the last one's cursor,
  so a slow read never appends its lines twice), scrolls with `↑`/`↓` and `PgUp`/`PgDn`, and shows each
  line as its time, level, event and own fields; it is offered only when the
  card lists the op. Published in the command extension's vocabulary and
  schema, and in the client's `OPS` and `AgentdClient.subagentLog()`.

**Fixed.**

- **A step started just after a person enrols waits for the server's tool
  list.** An enrolment keeps the grant, then lists the delegated server's
  tools with it; a step that named one of those tools in between — a
  firing of a schedule, say — failed `is not in the delegated server's
  tool catalogue: the person enrols`, though the person just had. Such a
  step now waits for the list, for its `timeout` (else 30 s), suspended
  like a connect wait and costing no attempt, and is judged against it
  once it lands. A listing that fails or does not finish in time fails the
  step `the delegated server's tool catalogue could not be fetched: …`,
  with the reason. A step for someone with no grant is still refused at
  once. The fetch itself, made once before, is tried again after a
  transient failure — a connection that failed or timed out, a `429` or
  `5xx`, an IdP that did not answer — after 250 ms, 1 s and 4 s, each
  logged as `delegation.catalogue.retry`; a `429` or `503` with
  `Retry-After` is waited at least that long, on the same connection, and
  one asking for longer than the retries have left fails it at once (`the
  server asked for no request for Ns`). A `4xx`, a refused credential —
  a `401` or `403` agentd's transport saw under the SDK's "transport
  channel closed" included — the server's own error answer, or a build
  without what the endpoint needs fails it at once. Two sign-ins at once
  leave no step waiting on a listing nobody finishes, and a step's wait
  for the list is forgotten when it ends.

## v1.24.0 — the org chart

Reporting lines in the operator's configuration: `reports_to` and `title`
on `subagents.templates.<name>` and on `a2a.peers[]`, a label only that
grants nothing, checked at load (an unknown name, an agent reporting to
itself, a cycle across templates, peers and a document's own lines), shown
wherever a document's reporting line already was, and drawn whole as the
operator's `org` in `status`. A reload moves a line without a restart. The
operator's names stand across kinds: a document's peer or agent under a
name the operator gives a template, a peer or `agent.name` is held.
agentd-core and agentd-cli 1.24.0 and @agentd-dev/cli 1.24.0; agentd-mcp
5.0.0 and agentd-net 3.0.1 are unchanged.

**Added.**

- **Reporting lines in the operator's configuration.**
  `subagents.templates.<name>.reports_to` and `.title`, and
  `a2a.peers[].reports_to` and `.title`, draw who reports to whom: a
  `reports_to` names another template, a peer, or this agent by its
  `agent.name`. A label only, like a document agent's (RFC 0056 §3.7): it
  grants no tool, no peer route and no authority. A template's line is its
  own `reports_to`, else the one its document's nesting gives it; an
  operator template holding a document agent of its name carries the
  operator's. The load refuses, at the field, an unknown name, a template
  or peer reporting to itself, a name two of them share, and a cycle across
  templates and peers, with its path. The operator's `status` read carries
  the whole chart as `org` (`{name, kind: self|template|peer, title,
  reports_to}`), which a workflow reads with a `status` tool step; a
  template's line is on `instance.spawn`, the child's record,
  `subagent.list`, `subagent.get`, the feed's `subagent` items and the
  TUI's subagents screen. Both fields reload: a moved template line updates the
  record of every live child of the template, instance or flat, without a restart
  (`subagent.template.reports_to_changed`), a moved peer line logs
  `a2a.peer.reports_to_changed`, and `agent.org` logs the chart at load and
  after a reload that moved it. A served document's `:::config` cannot set
  a peer's `reports_to` or `title` (operator-only); `subagents` stays
  wholly the operator's. The operator's names stand across kinds: a
  document's peer named as an operator template or `agent.name`, a document
  agent named as an operator peer or `agent.name`, and a document's
  `agent.name` naming an operator template or peer are held (`host-policy`),
  so a document cannot make the operator's lines ambiguous. The Agent Card
  does not carry the chart. See
  [Draw the org chart](docs/delegate-subagents.md#draw-the-org-chart).

## v1.23.0 — spending controls

Allowances (RFC 0057, agentd's half of instruction.md RFC-0041): what
agentd may spend, over what period, on whom, and who approves above an
amount, set once in the operator's configuration and enforced across x402
payments and a Company's priced operations, counted per allowance and
calendar period and changed live by a reload. A Company's charges follow
agentd's own record of each operation, so a Company can't erase or credit
back what it was paid. Also: a recompose that can't start keeps the
running agent, a once start never fires twice for one definition,
`on_compose` turned on by reload starts the composed agents, a moved
report reports to its new manager, and a registry's binding is made
though its tool results carry a `resource_link`. agentd-core and
agentd-cli 1.23.0 and @agentd-dev/cli 1.23.0; agentd-mcp 5.0.0 and
agentd-net 3.0.1 are unchanged.

**Added.**

- **Allowances (RFC 0057, phases A and B).** `security.payments.allowances.<id>`
  says what agentd may spend, on what, over what period, and who approves:
  a `currency`, a `max` per payment, a `budget` per UTC calendar period
  (`per: day`, `week`, `month`, `quarter`, `year` or `once`), a `times`
  count, `payees`, `wallets`, a `from`/`until` window and an
  `approve_above` with its own `approver`. Amounts are exact decimals in
  the allowance's currency. An allowance narrows, never widens: a payment
  under it passes every other check too. Each load check names the field.
- **x402 under an allowance.** A paying step draws on one with
  `payment: {allowance: <id>}`; `wallet` and `max` may then be left to it.
  An asset is usable only in the currency it names
  (`security.payments.assets.<name>.currency`); one whole token is one
  unit of it, and agentd never converts. Past a limit the payment is
  refused unsent, naming it: `allowance data: budget 30 USD per month, 29.8
  spent, this payment 0.25`. Above `approve_above` the allowance's approver
  is asked. A currency an asset doesn't name, and any `categories`, are
  refused `rail-cannot-enforce`. Ledger and audit records name the
  allowance, the charge in its currency and the tier.
- **A Company's priced operations against an allowance.**
  `companies.<name>.spending: {allowance, amount}` names the term that is
  the charge. Past a limit the operation is not confirmed and is cancelled
  at the Company, with the reason. Above `approve_above` a standing
  permission does not apply and the User is asked. The allowance never
  approves an operation. A confirm sent is a charge; a cancellation the
  Company confirms credits it back. Allowances alone need no wallet and no
  `x402` feature.
- **Allowances reload.** A change applies at once and is logged
  (`payment.allowance.changed`, `payment.allowance.removed`); an open
  approval is checked again when it is answered. A reload that removes an
  allowance a workflow step names is refused, and the old configuration
  stays. The rest of `security.payments` stays restart-only.
- **What is left.** The status document's `payments.allowances`, and the
  operator-only `payment.allowances` op and read-only tool, give each
  allowance's period, budget, what was spent and how many payments were
  made. A workflow reads it with `{kind: tool, name: payment.allowances}`.

**Fixed.**

- **A registry's binding is made though its result carries a `resource_link`.**
  The instruction.md registry answers its tools with the JSON as text, a
  `resource_link` and `structuredContent`; agentd parsed the whole text,
  which notes the link, so no binding was made and no
  `instructions_bindings_report` was sent, with nothing logged. A tool
  result is now read as JSON from `structuredContent`, or else from its text
  parts only, and a create that names no binding id is logged as
  `instruction.binding.fail`.

- **A recompose validates before it retires.** When a reload changes a live
  singleton's template, the new composition is composed and checked as its
  respawn would check it, its own workflows compiled and their `tool` steps
  checked against the tools the child will have, before the live child is
  retired. One that cannot start leaves the child running and is logged as
  `subagent.template.recompose_refused` with the reason; before, a bad
  document release retired the child and its replacement failed to start.
  A spawn makes the same workflow check, and refuses with `composes an
  invalid config` instead of starting a child that exits at once.
- **`workflow.resume` and redefining a workflow do not fire a `once` start
  again.** Each re-armed every workflow, so a `once {policy: always}` start
  fired once more on every resume, `workflow.create` and `workflow.update`.
  A resume now arms only the workflow it resumed, a definition only itself,
  and a `once` start fires once per definition in a process's life
  (`start.once.skipped` says `fired`). A reload that installs a changed
  definition still fires it, as before.
- **A reload that turns `subagents.document_agents.start: on_compose` on
  starts the agents already composed.** It started only agents the same
  reload added; now it starts every instance-tier document agent whose
  singleton is not live, under the instance ceilings, and a refused one is
  logged as `subagent.template.start_refused`.
- **A moved report reports to its new manager.** A document version that
  moves a nested agent to another manager leaves its composition as it was,
  so nothing recomposed and the live child's record kept the old
  `reports_to`. The reload now updates the record without restarting the
  child, the feed's `subagent` item and `subagent.list` carry the new line,
  and the parent logs `subagent.template.reports_to_changed`.

## v1.22.0 — a document's own agents

An instruction document can now define the team agentd runs: each `agent`
with no protocol becomes a subagent template, nested agents carry their
reporting line, `subagents.document_agents.start: on_compose` starts the
team at load, and a reload recomposes the live children. It is behind a
new operator grant, `agent.document_capabilities: [agents]`, off by
default, and over the wire it needs a pinned publisher whose signature
attests `agents`. Also a run of fixes found by recording the support and
company demos: the TUI in a narrow pane, keys typed faster than a redraw,
the subagents screen's reporting line after a resync, and a TLS certificate
rotation written in the same clock tick. agentd-core and agentd-cli 1.22.0,
agentd-net 3.0.1 and @agentd-dev/cli 1.22.0; agentd-mcp 5.0.0 is unchanged.

**Added.**

- **A document's own agents (RFC 0056).** Under a new operator grant,
  `agent.document_capabilities: [agents]` (off by default), an instruction
  document defines the team of agents agentd runs as its subagents. An
  `agent` with no `protocol`, `src` or `endpoint`, written
  `::::agent{id=support title="Support lead"} … ::::`, becomes the template
  `subagents.templates.support`: its body is its instruction, read under the
  document's declared parameters, with its own `:::mcp`, `:::skill`,
  `:::workflow` and `:::config`, and it is a `singleton` instance child when
  the body carries machinery. Nothing inside an agent's body configures the
  parent. The body is compiled with no grants (an A2A agent or an agent in it
  stays text), and held to every rule a template is. The operator's ceilings
  bound the team (`limits.subagents.instances`, `subagents.defaults`, the
  parent's servers and egress), and the load warns when the document defines
  more instance agents than they allow. An operator template of the same
  name stands; the document's agent is held as text with a `host-policy`
  warning. Over the wire (`url:`, `oci:`, `mcp:`), the agents run only when
  the document verified against a pinned publisher and the author's
  signature attests `agents`, and a child whose machinery names a secret
  refuses the document. Without the grant an agent with no protocol is held,
  said, naming the grant. A document's workflow spawns its agents with
  `{kind: subagent, template: <id>}` and reaches a live one by its id with
  `a2a.send` or `a2a.delegate`; each child runs its own workflows in its own
  daemon. The parent logs `subagent.template.composed` for each agent at
  load, and `instruction.read` counts `agents`.
- **Reporting lines.** An agent written inside a document agent (the outer
  fence longer: `:::::agent{id=cmo}` … `::::agent{id=community}` … `::::` …
  `:::::`) is its own template, composed under the same grant and rules, and
  labelled `reports_to: cmo`, at any depth. Its block is cut out of its
  manager's instruction, so adding a report leaves the manager's composition
  as it was and a reload restarts nothing else. The line is a label only:
  no tools or peer between the two. It is on `subagent.template.composed`
  (now with `title`, `reports_to`, and the counts `servers`, `workflows`,
  `skills` beside `server_names`, `workflow_names`, `skill_names`), on
  `instance.spawn`, on the child's record, and in the A2A feed's `subagent`
  items (`template`, `tier`, `reports_to`), which the TUI's subagents screen
  now shows as columns.
- **`subagents.document_agents.start: on_compose`** (operator-only,
  reloadable; default `manual`) starts each instance-tier document agent's
  singleton at load and whenever a reload adds one, with no workflow, under
  every instance ceiling: a refused start is logged per agent
  (`subagent.template.start_refused`) and the others start. A spawn of a
  document agent whose singleton is live is answered with that one
  (`already_live: true`, `subagent.template.already_live`) instead of a
  refusal.
- **A document agent's references resolve.** `:person[…]{ref=#id}` and
  `:agent[…]{ref=#id}` naming the document's people and agents read as they
  do in the document, not `[unresolved]`, and are not warned about. Names in
  text only: no gate may address them.
- **`instance.spawn` names the child's directory and log** (`dir`, `log`,
  absolute), so a viewer tails each child's log without deriving it.
- **A reload recomposes the live instance children.** A child whose template
  a reload removed is retired (`subagent.template.retired`); a singleton
  whose template's composition changed is retired and started again from the
  new one with the params it was spawned with
  (`subagent.template.recomposed`, `subagent.template.respawned`). This holds
  for every template; before, a reload changed no live child, and removing a
  singleton template left its child running without its peer alias. The
  respawn replaces its predecessor and is not counted against the instance
  ceilings; one that pressure or the new params would refuse keeps the old
  child running (`subagent.template.recompose_refused`), and a template that
  is no longer a singleton instance child is retired, not respawned. A flat,
  prose-only document agent is given no server of the parent's.
- **An instance template's skills reach its child.** Its inline `:::skill`
  blocks are composed as the child's `skills.inline`, a new operator-only
  setting of skills given as text, under their instruction.md ids
  (`web.search` included, checked at template compile); they were stripped
  and lost.

- **`examples/demos/support-tmux.sh` takes its size** from `SUPPORT_COLS`,
  `SUPPORT_ROWS` and `SUPPORT_WATCH_ROWS` (defaults 120, 32 and 8).

**Fixed.**

- **The TUI's composer holds a long input in a narrow pane.** The input box
  is given its width, and the composer's height is measured, so wrapped
  input no longer overflows into the transcript.
- **A reply wrapped in a narrow pane keeps every character.** The TUI wraps
  the transcript itself at the column it draws at; before, a word at a
  break could lose a character or lead with a space.
- **A reply taller than the pane shows its end, every row in order.** The
  transcript's window cuts the oldest wrapped rows of the first entry it
  shows, measured exactly (user messages, command suffixes, hints and
  durations included), and the top and bottom bars are measured rather
  than guessed.
- **Keys typed faster than a redraw all land, and Enter sends them.** The
  composer edited the value as of the last render, so keys that arrived
  before React re-rendered (a fast typist, `tmux send-keys`) overwrote each
  other and Enter sent what was there before.
- **The status document and `subagent.list` name each child's reporting
  line.** The feed's `subagent` items carried `template`, `tier` and
  `reports_to`; the status document a client adopts on connect or resync
  left `reports_to` out, and `subagent.list` carried none of them, so the
  TUI's subagents screen lost its "reports to" column on a resync.
- **A TLS certificate rotation written in the same clock tick is picked
  up** (agentd-net 3.0.1). The reloading acceptor compared only the files'
  mtimes; it now compares mtime, size and inode.
- **pulldown-cmark 0.13.6** (RUSTSEC-2026-0433), a build-time dependency of
  the A2A protocol bindings.

## v1.21.1 — the operator's names stand, and only Personal Agent Protocol 0.1 is spoken

Two fixes, found by running the 1.21.0 demo kits and a Company against
the release. A served instruction document's live machinery no longer
fails over a name the operator already uses: the operator's server, peer or
workflow stands, the document's is held as text, and the rest applies.
And a Company whose discovery document names a protocol version other than
0.1 is refused rather than read as 0.1. agentd-core and agentd-cli 1.21.1
and @agentd-dev/cli 1.21.1; agentd-mcp 5.0.0 and agentd-net 3.0.0 are
unchanged.

**Fixed.**

- A served instruction document's machinery no longer refuses the
  operator's whole live apply over a name. A document's MCP server or A2A
  peer under a name the operator already uses, at another endpoint, and a
  document's workflow under a name the operator's inline `workflows` uses,
  are held as text: the operator's stands, a `host-policy` warning names
  each, and the rest of the document's machinery applies. On 1.21.0 the
  first live apply of the home and month-end close demo kits was refused
  (`duplicate server name 'erp'`, `workflow "hot-afternoon" is defined
  twice`), so their documents' machinery never applied; a publisher could
  block any consumer's live apply by choosing a name. A server whose
  endpoint matches the operator's is still that server, and a document
  still never re-points one.

- A Company whose discovery document says a `protocol_version` other than
  `0.1` is refused (`company.refused`, `reason: protocol_version`), naming
  the version. agentd refused only another major, and used a newer minor —
  a 0.3 Company — as if it were 0.1; from draft 0.2 on, a Personal Agent
  MUST NOT use a document whose `major.minor` it does not support, since
  before 1.0 each version may break the one before (0.3 removes
  `auth.direct`/`auth.device` and the `poppy:read`/`poppy:write` scopes, and
  requires a `Poppy-Session` on every request). The fake Company's
  `newer-minor` variant serves 0.3.

## v1.21.0 — instruction/1 on the official SDK, sections that own their endpoints, and MCP registries

Instruction documents are `instruction/1`, read by the official
instruction.md Rust SDK, `instruction-md`, from crates.io: its checks, its
agent text, its digests and its signature verification, with agentd's own
`agentd-instruction` gone from the workspace. Each section owns its
endpoints (RFC 0055): the `services:` catalogue is removed, every kind moved
to the section that uses it, and `http.endpoints` and `companies` are new. An
`mcp.servers` entry with `connect: on_use` is dialed when first needed and
signs the person in then, at a gate on the A2A interface; `mcp.registries`
reads servers from registries on the official MCP Registry API v0.1, held to
the names the operator approves. An instruction's machinery — its servers,
skills, workflows and configuration — applies live by default when a new
version is delivered. agentd is a client of MCP Tasks and of the Skills
extension. The release binaries and the image carry `companies`, `xaa` and
`x402`, each inert until configured, and the builder image,
`ghcr.io/agentd-dev/agentd-builder`, is published with the release; each
tarball and the image carry `LICENSE` and `NOTICE`. `agentd-mcp` is 5.0.0
and `agentd-net` 3.0.0.

**Breaking.**

- Instruction documents are `instruction/1`, the instruction.md
  specification's first edition (commit `af8400f`), and the reader is the
  official instruction.md Rust SDK, `instruction-md`: its read, its checks,
  its agent text (`instruction-text/1`), its digests and its JWS
  verification. agentd delivers the SDK's agent text byte for byte. A 1.1
  document is refused, each `:::!kind` line named with the SDK's
  `instruction.md/legacy-syntax` code, and an `instruction/workflow` body is
  checked by the SDK (`invalid-workflow`, …). agentd maps
  `:::mcp{id src tools allow deny}` to `mcp.servers` (`id` → `name`, `src` →
  `endpoint`, `tools`/`allow` → `allow`, `deny` → `exclude`),
  `::agent{protocol=a2a endpoint|src}` to `a2a.peers` under the `identity`
  grant, `:::workflow{dialect="instruction/workflow"}` to `workflows`,
  `:::config{dialect="agentd/config"}` to the document's configuration
  fragment, an inline `:::skill` to the catalogue, and `::person`/`::role`
  to people a `human` step may address (`to: <id>`, answered by the
  operators). A connected object agentd does not activate — outside its
  grants, from the wire under the §7.8 floor, in a dialect it does not run —
  stays in the agent text and is a `host-policy` warning (§17), never a
  silent drop. `instruction.read` logs, at boot, the reader, the
  specification commit, the authored digest, the diagnostics and what the
  document mapped.
- `agent.document_capabilities` takes `identity` and `interface`; the 1.1
  families (`material`, `knowledge`, `compute`, `infra`, `compose`) and the
  1.1-only blocks (`:::!stream`, `:::!tools`, `:::!endpoint`, `:::!peer`,
  `:::!human`, `:::!agent`, variants, overrides, `:::!secret-ref`) are gone:
  streams and tools are written in a `:::config` block, a route is a
  workflow with a `webhook` start, an A2A agent is `::agent`. A document
  never puts a channel on a gate; the operator's `agent.gate_channels` does.
  `when`/`unless` variants and the facts they were decided by are gone.
- An author signature travels beside the document and signs its stored
  bytes: a registry read's metadata, a file's `<path>.jws`, a folder
  entry's own `<file>.jws`, an OCI layer's `md.instruction/signature`
  annotation. Claims are `spec: "instruction/1"`, the publisher is `pub`, and
  a delivery names its `instruction-resolved/1` manifest.
- `agentd-instruction` (lib `instruction_core`) is no longer part of agentd:
  it left the workspace and the dependency graph, and the release publishes
  it no more. agentd's configuration YAML reader, which lived in it, is back
  in `agentd-core` (`config::yaml`), unchanged. The spec drift check holds
  the SDK's registry to the pinned specification's `registry.json`.
- Each section owns its endpoints (RFC 0055 §3, phase 1). The `services:`
  catalogue is removed, and the schema refuses the key like any unknown one.
  Each kind moved to the section that uses it: `kind: mcp` to
  `mcp.servers[]` (which gains `rate`, `breaker` and `connect: boot |
  on_use`), `kind: intelligence` to `intelligence` and
  `intelligence.providers.<name>` (each gains `rate`), `kind: peer` to
  `a2a.peers[]` (which gains `rate` and `timeout`), `kind: http` to the new
  `http.endpoints.<name>` (`endpoint`, `auth`, `headers`, `methods`, `rate`,
  `timeout`; an `http` step uses the entry its URL matches, or names it with
  `endpoint:` and a relative `url`; a URL whose path holds a dot-segment,
  plain or percent-encoded, matches no entry and an `http` step with one
  fails unsent; an instance child is composed its parent's `http.endpoints`), and `kind: company` to the new
  top-level `companies.<name>`, every field as it was, without `kind`.
  `service:` on `mcp.servers[]` and `a2a.peers[]` is removed: an entry
  carries its own endpoint, credential, tags and ceiling. A `connect: on_use`
  server is dialed the first time a step, a resource wait, a `subscribe`
  start or an instruction document needs it; a step waits for it up to the
  server's `timeout`, and the trifecta check counts it at load. An instruction
  document's `:::mcp` (or `:::config` server) whose `src` matches an operator
  `mcp.servers` endpoint is that server — one connection, the operator's
  name, credential, tags and ceiling, the document's `tools=` only narrowing
  it — and a document's `:::agent` the same against `a2a.peers`; one that
  matches nothing is held as text with a `host-policy` warning under
  `egress: closed`, and is its own `untrusted_input` server under `open`.
  `security.egress: closed` checks each destination against its own
  section: MCP against `mcp.servers`, models against `intelligence`, peers
  against `a2a.peers`, A2A push targets against `a2a.peers` and the new
  `a2a.push.allow`, every other HTTP request (`http` steps, documents and
  skills fetched by URL, `store.http`, stream forwards) against
  `http.endpoints`, Companies against `companies`;
  `observability.otel.endpoint` stays the one exception. The prompt
  template's `{{services}}` is `{{endpoints}}` (`{name, kind, tags,
  tags_text, tools, tools_text, rate}` over `mcp.servers`, `a2a.peers` and
  `http.endpoints`), and the built-in template's "Services" section is
  "Endpoints". `agentd --login` takes `a2a:<peer>` and `http:<endpoint>`;
  `service:<name>` is gone. `examples/startup/services.yaml` is gone: each
  desk declares its own servers.

**Security.**

- ctutils 0.4.5, for RUSTSEC-2026-0385: its constant-time mask generation
  and `u128` comparisons could compile to a branch on a secret. It reaches
  agentd only under `k256`, the `x402` feature's secp256k1, and `cargo
  deny` reports it once `x402` is in the graph it judges.
- tokio 1.53.3, for RUSTSEC-2026-0386: `AsyncFd::new` and the constructors
  beside it accepted any `AsRawFd`, so safe code could register a
  descriptor it did not own, and a closed and reused descriptor number could
  leave a freed registration behind. agentd's own code constructs no
  `AsyncFd`; tokio reaches it through `a2a` and the official MCP and A2A
  SDKs, and `cargo deny` reports it against an advisory database that has
  the advisory.

**Added.**

- Sign in on use (RFC 0055 §4.3, P2). A `connect: on_use` MCP server that
  needs a person to sign in is signed in to when it is first needed, not
  ahead with `agentd --login`: its `auth`'s device grant (or browser +
  PKCE, `grant: authorization_code`) when the login cache holds nothing
  usable, and, for a server with no `auth` that answers with an RFC 9728
  challenge, the device grant at the authorization server its metadata
  names, with agentd's Client ID Metadata Document as the client. Where to
  sign in is a sign-in gate on the A2A interface — the waiting run's task
  goes `input-required`, badged, with the URL and the code (`mcpSignIn`),
  and its one answer is `cancel` — and is logged
  (`mcp.sign_in.required {server, url, method}`; the code is logged only where there is no A2A listener to show it on, and a runtime-event tap never carries it into a stream). The code is the task's status while
  the gate is open and never enters its history, a turn or a run's output.
  The step waits
  durably; a restart starts a new sign-in. Once signed in
  (`mcp.sign_in.done`) the token is cached under `mcp:<name>` as a login
  is, the server is dialed and the step goes on; past the step's
  `timeout` (else the server's, else the device code's life) it fails
  `sign_in_timeout`, and a denied, expired or cancelled sign-in fails it
  `sign_in_<reason>` (`mcp.sign_in.failed`). A turn is told which servers
  are being signed in to (the prompt's `signing_in`). The internal mock MCP
  server takes `--bearer <token>`.

- MCP registries (RFC 0055 §3.1, §4, phase 3). `mcp.registries[]` names
  the registries the operator trusts as directories of MCP servers — `name`,
  `url`, `auth`, `headers`, `servers` (globs over `namespace/server` names,
  the approval: missing or empty approves nothing), `tags` (default
  `{"*": [untrusted_input]}`, `trusted` refused), `allow`/`exclude`,
  `rate`, `timeout`, `refresh` (default `1h`), `allow_private`, `discover`.
  A registry server is named three ways, each dialed on first use: an
  `mcp.servers` entry with `registry` + `server` (+ `version`) in place of
  `endpoint`; an `mcp.tool`, `mcp.resource` or `wait {on: resource}` step
  with `registry` + `server`, which needs no `mcp.servers` entry; and an
  instruction's `:::mcp{id registry=<url> server=<name>}`, held as text with
  a `host-policy` warning unless the URL is an `mcp.registries` entry's and
  the name passes its globs (`account` and `resolver` are warnings too).
  Its record (`GET {url}/v0.1/servers/{name}/versions/{version}`) is held
  to what agentd dials — the name asked for, the exact version asked for
  (other than `latest`), not `deleted` (`deprecated`
  connects and warns), a Streamable HTTP remote (`sse` skipped, said;
  packages only refused), `https://` to a public address unless
  `allow_private`, remote header `{variable}`s filled from the operator's
  headers, a document's `src` one of its remotes (else the document's block
  is refused: its steps fail, and the operator's own entry it folded into
  connects as without it) — kept in the store for
  `refresh` and read again on any re-dial once stale (a moved remote is
  followed, a record since `deleted` refused), and a run keeps calling the
  version it first called. The
  lethal-trifecta check counts every approved name at the registry's tags at
  load. `discover: true` gives the model `mcp.registry.search` and
  `mcp.registry.connect` over the approved names. `agentd mcp registry
  search <term>` lists what a registry serves. Events:
  `mcp.registry.resolved`, `.deprecated`, `.refused`, `.unreachable`,
  `.pinned`, `.server`, `.server.dropped`, `.search`.
- `agent.on_instruction_updated: note | think`. Under `think`, with
  `instruction_updated` in `agent.wake_on`, a released change to the
  instruction starts a turn of the root conversation by itself: the agent
  acts on the change with nobody prompting it (`instruction.woke`). The
  default, `note`, leaves a note as before. `instruction.updated`, and the
  wake, now fire however the change was noticed — the refresh re-read and a
  re-dial as well as a subscription notification.

- A document an MCP registry serves (`agent.instruction: instruction://…`)
  now applies its machinery: its `:::mcp` servers, inline skills, workflows
  and `:::config`. Before, only its text was kept, and nothing it declared
  applied, not even after a restart. The first read at startup runs the
  staged reload (`trigger: instruction`), which folds the document with the
  same checks a fetched file gets: the §7.8 wire floor, every operator-only
  refusal, its servers untrusted unless the catalogue vouches. Every later
  reload folds the document last read, so a `SIGHUP` keeps its servers.
  A re-delivered version whose machinery differs applies at once by default.
  The new operator-only `agent.instruction.machinery: reload` makes it wait
  for the next reload (`instruction.machinery.pending`). A text-only edit is
  adopted live, as before. `instruction.machinery.applied` names the servers
  and skills added and removed.
- A document's skill can name its `SKILL.md` by `src` on GitHub (a
  `github.com` blob or tree link, or `raw.githubusercontent.com`), and agentd
  fetches it at load and reload instead of holding it as text. The fetch
  takes the rules a `url:` document gets (https, the egress policy, a public
  address) and is capped at `skills.max_bytes`. The text is marked
  untrusted, like a server's skill. Each fetch logs `skills.fetched`. A failed
  fetch is a warning that leaves the skill out, and never refuses the
  document or the reload. Fetched skills count in
  `instruction.machinery.applied`.
- The built-in HTTP mock MCP server's `mock.serve_document` replaces the
  document `instruction://ins_live…` reads as, for e2e tests.
- The OpenAI Responses API dialect (`POST /v1/responses`), for OpenAI's
  newest models, which take function tools only there: gpt-5.6-sol on
  `/v1/chat/completions` answered every call that carried tools with a
  400. `dialect: openai-responses` asks every model on the connection on
  the Responses API. The default `openai` dialect now routes by itself, at
  the path beside a configured `…/chat/completions` one: on any host, the
  models Chat Completions refuses tools for — `gpt-5.N` with N of 6 or
  more, `gpt-6` and every later family (gpt-6.1-sol among them), the
  `o1-pro`/`o3-pro`/`gpt-5…-pro` and `codex` models; on
  `api.openai.com`, every `gpt-5` model and later as well. Other hosts are
  OpenAI-compatible servers that mostly speak chat alone, and older models
  stay on chat; `dialect:
  openai-chat` keeps every model on Chat Completions. The dialect sends
  `instructions` and `input` items (prior tool calls as
  `function_call`/`function_call_output`), flat function tools,
  `reasoning.effort`, `max_output_tokens`, the answer's schema as
  `text.format`, and `store: false`; a reasoning model's encrypted
  reasoning goes back to it while a turn is still calling tools, and to no
  other model. Errors, retries and failover are the chat dialect's.
- `intelligence.models.<name>.temperature` (0 to 2): the sampling
  temperature sent to that model. Unset sends none.
- `examples/demos/`: two finance demos agentd runs itself — accounts payable (invoices as MCP Events, decided under an instruction followed over MCP, a gate to the controller or CFO above the limit) and month-end close (a bank-feed subscription, a second agentd asked over A2A, journal entries drafted with `journal.post` never granted, a review gate) — with stand-in MCP servers on the official TypeScript SDK and `rehearse.sh`, which runs both on the mock model and asserts every beat from the logs. Three more, each reacting live to an instruction change: regulated support (three agentd instances — chat, voice, email — follow one disclosure; a release and a rollback reach all three within a second, and the deadline the customer hears comes from the delivered text), the coding agent (with `exec`, confined and allow-listed under `egress: closed`, it deletes a flaky test under v1 and, once the lead's rule is applied mid-conversation, refuses and fixes the cause), and home climate (a parameter release changes the thermostat's next target; a resource change sends the home agent an A2A request, then a gate asks before cooling) — with a thermostat, an air conditioner, a home agent on the official A2A JavaScript SDK and a scripted model as stand-ins, a 120x32 tmux layout, and `rehearse.sh` taking the binary from `AGENTD_BIN`. Every demo config asks `gpt-6.1-sol` as a declared reasoning model the turn role names, at the host alone, so agentd picks its API.
- `private_key_jwt` client authentication for an `oauth2` block (RFC 7523):
  `auth.client_auth: {method: private_key_jwt, key, kid, assertion_aud}`
  sends no secret, and each token and revocation request carries a fresh
  ES256 assertion signed with `key`, a PKCS#8 P-256 key given as a secret
  reference: `iss` and `sub` the `client_id`, `aud` the token endpoint (or,
  with `assertion_aud: issuer`, the `issuer`), a minute's life and a random
  128-bit `jti`. Its `kid` is the key's RFC 7638 thumbprint unless `kid`
  names one. `method: client_secret_basic` sends the `client_secret` in an
  `Authorization: Basic` header instead of the form body. `client_auth`
  applies to every grant, `client_credentials` included, which then needs
  no `client_secret`; an inline `key` is refused at load.
- `agentd-core`: `auth::http`, the one helper OAuth requests go through —
  status, headers and body returned, no redirect followed, a server-chosen
  URL dialled HTTPS-only through the SSRF guard (`Dial::Vetted`);
  `auth::client_assertion::ClientKey` (ES256 signing on `ring`, a PKCS#8
  key loaded or created `0600`, `client_assertion`, `sign_jwt`);
  `auth::jwk` (`p256_public`, `thumbprint`); `auth::seal::SealKey`
  (AES-256-GCM `seal` and `open` with associated data, and
  `associated_data`); `auth::revoke`; `auth::cache::{lock_file, FileLock,
  take_file}`; `sec::random::b64url_token`;
  `oauth2::{discovery_urls, revoke, ClientAuth, AssertionAud, TokenError}`
  and `PollOutcome::Wait`; `login::{refreshed_cred, resource_of}`;
  `config::ClientAuthSpec` and `AuthSpec::client_auth`. `OAuth2Params` has
  `issuer`, `iss_supported`, `revocation_url` and `client_auth`, and
  derives `Default`; `oauth2::refresh` returns a `TokenError`, which carries
  the server's `Retry-After`. The `oauth` feature carries `ring`, already in
  the graph through rustls: no new crate.
- `agentd-net`: `http::parse_retry_after` reads `Retry-After` as
  delay-seconds or an HTTP-date in each of the three forms RFC 9110 has a
  recipient accept; `Response::retry_after`, `StreamingResponse::retry_after`
  and `RETRY_AFTER_MAX`, the five minutes a server's wait is cut to.
- `agentd-core`: `jsonschema::validate_with` and its `Resolver`, for a
  schema set published as several files: a `$ref` into another document is
  resolved by the caller and walked in that document, and every regex
  `pattern` is held to the caller's check for it — one with no check is a
  violation, never a silent pass.
- The Personal Agent Protocol draft, which agentd's Personal Agent support
  (RFC 0047) is built against, vendored at commit `95fcbf2` under
  `crates/agentd/tests/companies/vendor/`: the Company kit's 19 JSON Schemas
  and the specification, Operations extension and guides pages, verbatim,
  Apache-2.0 with the licence alongside, a `PIN` naming the commit and a
  drift test CI runs against a checkout of it. Forcing tests fail a re-pin
  that brings a regex pattern without a hand-written check, a schema the
  checks do not load, or a keyword the validator would skip.
- A fake Company to test a Personal Agent against: the hidden
  `--internal-mock-company` mode of debug and `internal-mocks` builds with
  `oauth` (and the default `tls`). It serves the discovery document and RFC 8414 metadata, every
  grant of the token endpoint, device authorization with a scripted User,
  Direct Sign-In, revocation, an MCP server that takes only Bearer tokens
  issued for its URL, and an OpenAPI operation that takes DPoP Session
  Tokens; it verifies both assertions against the agent's fetched key set and
  every DPoP Proof as the draft lists, validates each document it sends
  against the vendored schemas, and has twelve `--variant`s that each break
  one rule.
- Conformance families `mcp-auth-core` (RFC 8414 and RFC 9728 metadata read
  first at the path-inserted URLs, a mismatched issuer refused, revocation on
  `--logout`) and `companies` (22 checks of the fake Company, each quoting
  the sentence of the draft it tests, verbatim, and each failing when the
  fake breaks that rule or a variant built to break it goes uncaught). The
  suite's binary is built with `oauth`.
- Acting at Companies for a person (RFC 0047, P1a), behind the new cargo
  feature `companies`, in the release binaries (see Changed). A `services` entry of
  `kind: company` declares a Company by its domain (`endpoint:
  https://<host>`), and `security.companies` names the one User the instance
  acts for (`user`, default `operator`), the client identity every Company
  sees (`client: {id, name, logo_uri, jwks_uri, key_file,
  published_key_files, serve}`), the seal key (`seal_key`), the browser
  servers to keep off Companies (`browsers`, validated) and the calls in
  flight per Company (`limits.in_flight`, default 4). After load — never
  under `--validate-config`, which dials nothing — the supervisor reads each
  Company's discovery document and RFC 8414 metadata and verifies them: a
  major `protocol_version` other than `0`, an `organization.domain` that is
  not the serving host, an issuer that is not `auth.issuer` byte for byte, a
  `poppy_domains` without the domain, no `ES256` (or the algorithms only under
  the prefixed member), a missing endpoint, a redirect that is not HTTPS, and
  a URL the documents name off the entry's `hosts` are each refused, logged
  as `company.refused {company, reason}` (and `company.endpoint.refused
  {company, field, host}`) and as `auth.unavailable` for target
  `company:<name>`. Every Company dial goes through the SSRF guard; loopback
  and private addresses need `allow_private`. The documents are kept for
  their max-age, clamped to a minute and a day; a refetch that names another
  issuer suspends the Company, and one that changes the MCP APIs logs
  `company.apis_changed`, once per change, and changes no server until a
  restart. A Company that is down or does not verify is tried again with the
  backoff of a server down at boot, and its tools join when it does;
  `auth.recovered` is said once a token is issued again, not when the
  documents alone verify.
- A Company's MCP APIs are MCP servers named at load — after the entry, or
  by `mcp_names` when the Company lists several (several without names
  refuse the Company) — whose tools register only as `<server>.<tool>`, their
  descriptions prefixed with a note of whose words they are, the Company's
  name in it quoted and capped. The supervisor holds a signed-out Session
  at each Company: a random User ID per (User, issuer),
  kept durably (sealed with AES-256-GCM, under ids the store cannot map to
  issuers, when `seal_key` is set), the Session started with the JWT bearer
  grant, an ES256 Session assertion and client assertion (`aud` the issuer,
  a minute's life, a fresh `jti` on every retry) and a DPoP proof from a key
  held in memory for the process; `use_dpop_nonce` is retried once with the
  nonce. After a restart the same User ID and `session_id` are renewed with
  the new DPoP key. Each MCP server gets a Bearer token requested without a
  proof and with `resource` its `url`, once its RFC 9728 metadata names the
  issuer; `401 invalid_token` renews it and retries once, `403
  sign_in_required` is a typed tool error, and `403 extension_required`
  makes the server unusable (`company.interface.refused`), its next calls
  refused unsent; a tool's own error is handed on as the Company wrote it.
  Under `privacy: strict`, the default, a Company's MCP calls carry none of
  agentd's correlators: no `agent/*` `_meta` key, no idempotency key, no
  trace context. `privacy: standard` sends them and is logged at boot
  (`company.privacy.standard`). No token request follows a redirect or puts
  a token in a URL.
- A Company's tools are the supervisor's alone. No turn worker, subagent or
  instance child is handed a Company server's spec or route: a turn routes
  every Company tool back to the supervisor, and a subagent granted a Company
  server is handed its tools' definitions (`SpawnPayload::supervisor_tools`)
  and their names among `gated_tools`, whatever `security.policies` says, so
  its calls come back too. They are offered only in work the configured User
  owns, or in unowned work when the User is `operator` or an operator
  principal; anywhere else a call is refused naming both. A workflow
  reaches them through `tool` steps (`shop.search`), under the same rule: an
  `mcp.tool` or `mcp.resource` step, a resource wait or a `subscribe` start
  naming a Company's server is refused — at load, by `workflow.create`, and
  when a templated name renders to one — and no instruction, workflow
  definition or `store.mcp` is read from one.
- `agentd --print-company-client <dir>` writes the client metadata document
  and key set for static hosting, creating the signing key `0600`; with
  `client.serve: true` the A2A listener serves both at their URLs' paths
  (`Cache-Control: max-age=300`). Before its first Session the supervisor
  fetches both from where they are published and requires them to match
  (`company.identity.unpublished` otherwise), and requires `seal_key` to be
  the key the store's User IDs were sealed with, and to be set once they are
  (`company.seal_key.mismatch`). Load refuses, naming each: a company entry
  with `auth`, `headers`, `methods` or `breaker`, an endpoint
  with a path, interfaces other than `mcp`, two `mcp_names` alike or a name
  another server has, an `mcp.servers` entry referencing a company entry, a
  profile, skills source, override or `store.mcp.server` naming a Company's
  server, no
  `security.companies.client`, a non-HTTPS `client.id`, a `jwks_uri` on
  another host, `serve` without the A2A listener at the `client_id`'s origin,
  `user: operator` beside two operator principal rules, `store.kind` `none`
  or `memory`, and a remote store without `seal_key`, which in a file must be
  a secret reference. A reload that adds, removes or changes a company entry
  is `config.reload.restart_required`.
- `agentd-mcp`: `McpClient::with_vetted_dial` and
  `HttpTransport::set_vetted` dial a server through the SSRF guard.
  `agentd-core`: the `companies` module (`discover`, `dpop`, `http`,
  `identity`, `mcp`, `session`, `token`, `user_id`, `Supervisor`,
  `print_client`), `config::settings::companies`, `ServiceKind::Company`,
  `Security::companies`, `McpServerSpec::company`, `Ask::PrintCompanyClient`,
  `a2a::serve::Opts::documents`. The fake Company records each token
  request's assertion and proof claims, the proof key's thumbprint and the
  vendored schemas the request was held to, and its control steers
  `refuse_tokens`, `refuse_grants`, `extension_required`, `extra_mcp` and
  `end_sessions`. In
  debug and `internal-mocks` builds `AGENTD_TEST_FRAMES_FILE` records every
  frame to and from a child, with its environment, and
  `AGENTD_TEST_COMPANY_MAX_AGE_MS` sets how long verified Company documents
  are kept.
- Conformance: seven `companies/agent-*` checks hold agentd itself to the
  draft through the fake's record — no assertion to a Company that fails
  discovery, the published `client_id`, the assertions' `aud`, a proof on
  every token request, the Bearer token for the MCP server only, nonce
  support, and the same User across a restart. The suite's binary is built
  with `companies`.
- Acting at Companies, the rest of P1 (RFC 0047). **The strict privacy
  profile** (`privacy: strict`, the default): a Company's `tools/call`
  carries its idempotency key keyed with HMAC-SHA256 under the (User,
  Company) pair's own secret, so a retry keeps its key and no two Companies
  see one alike, and a trace of its own per (unit of work, Company), so one
  run calling two Companies sends them two traces, neither the run's — the
  call's span in agentd's own trace links to it. Nothing else of agentd's:
  no `agent/instance`, `agent/run_id`, `agent/ctx`, `agent/acting_for`,
  `agent/labels`, no `tracestate`. A connection's own requests (the
  handshake, the tool list) carry no trace context and no `clientInfo.title`;
  no Company request carries an AAuth signature. `privacy: standard` sends
  agentd's usual correlators, the instance label and the process trace on
  connection requests included.
- **The User's gates** (RFC 0047 §5.7): addressed to the configured User — an
  addressee only code writes — with text fixed in code and a Company's words
  only quoted beside its verified domain. Only the User answers one: an
  operator who is not the User is refused, with no override. No judge
  answers one, whatever `agent.approval` or `agent.ask_human_fallback` say;
  one nobody can be asked, or that times out, refuses its call. The first is
  **the cross-Company gate** (§6.2): a Company call's result adds the
  Company's origin, `company:<issuer>`, to the record of the conversation,
  run or subagent it reaches, never removed and handed on as outside input
  is (what it starts, spawns, signals, steers, and results read back); a call
  to another Company from work holding one asks the User first, holding the
  call, before any `security.policies` rule — `approve` sends it, `deny`
  refuses it. Conversations keep the record too (`carries`), and a read-back
  handed whole gives a conversation the Companies it carries; so does a
  message — `message.send` or a `message` step — to whatever it reaches: the
  conversation its turn runs in, the run it wakes, the run it starts. A
  Company's error is its content as its answer is: any failed call but one
  that never reached the Company or its token endpoint adds the origin.
- **Calls that are never repeated blind** (§5.9): a Company `tools/call` that
  failed after it was sent — no answer in time, a `5xx` (bare or with a
  JSON-RPC error), a result agentd could not read, the connection lost —
  answers `outcome unknown: company <c> may have performed <tool>`, and is
  not sent again, a step's `retry:` included (`step.retry.skipped`); nor by a
  restart: a step whose Company call was out when the process stopped ends
  `outcome unknown` (`restore.step.failed`), whatever its `on_replay` but
  `skip`. How far a call got is the transport's word, never read from the
  error's text, which holds the Company's. The handshake, the tool list and
  token requests are safe to repeat: the handshake and the list are sent
  again on any failure, token requests on no answer or a `5xx`, at most three
  times in all, backing off 250 ms doubling to 2 s with jitter.
- **One not-before instant per Company** (§5.9): a `429` or `503` with
  `Retry-After` from any of its endpoints holds every request to it — every
  task, every interface — until the wait is over (cut to 5 minutes); a call
  before it fails at once, unsent: `rate limited by <c> until <time>`. A
  response `Date` more than 30 s from agentd's clock is logged once
  (`company.clock_skew`).
- **The browser guard** (§5.5.9): a call on a server
  `security.companies.browsers` names is refused unsent when any string
  argument names a Company's host as a browser reads it — any number of `/`
  or `\` after the scheme, or none, a backslash or the last `@` ending the
  host, percent escapes, trailing dots, numeric IPv4 forms, a bare
  `host/path` — or a host that is not ASCII, which agentd does not compare
  (`company.browser.refused`). A declared browser's tools are served by the
  supervisor, in a turn and in a subagent, and an `mcp.tool` step on one is
  held to the same rule.
- `company.status`, an internal tool offered where a Company is declared, in
  the User's work only: each Company as the supervisor knows it now —
  verified or not, domain, issuer, signed in, the not-before instant, calls in
  flight, which MCP servers joined. Operator ops `company.status` (the same,
  with why a failed Company failed) and `company.user_id.reset {company}`,
  which forgets the User ID, its secret and the `session_id`, drops the
  Session and the Company's MCP connections, which join again on new MCP
  sessions, so the Company sees a new User (an audit record). With a seal key
  that opens none of the store's records, the reset starts that one Company
  over with the key and the others stay unavailable until each is reset;
  then the store takes the key.
- Events `company.rate_limited`, `company.clock_skew`,
  `company.cross_company.asked` (also an audit record, `company.gate`),
  `company.browser.refused`, `company.user_id.reset`; metrics
  `agent_company_requests_total{company,interface,outcome}`,
  `agent_company_token_requests_total{company,grant,outcome}`,
  `agent_company_signed_in{company}`,
  `agent_company_rate_limited_until_seconds{company}` and
  `agent_company_gates_total{company,kind,answer}` (docs/telemetry-reference.md).
- `agentd-core`: `companies::carry`, `companies::privacy`, `companies::http::Pace`,
  `companies::mcp::{Failure, call_failed}`,
  `Supervisor::{status_of, reset_user, private_meta, secret}`,
  `registry::internal::company_status_output`, `obs::otel::mcp_span_linked`.
  `agentd-net`: `http::http_date` is public. The fake Company records, for
  every MCP request, its `_meta` keys, its trace id, its `clientInfo.title`
  and a `tools/call`'s idempotency key, and for any request an AAuth
  signature, a `traceparent` header and a `User-Agent`, and the
  `Mcp-Session-Id` an MCP request carries; it dates every reply, and its
  control gains `stall`, `fail` (bare, or with a JSON-RPC `error` or `result`)
  and `date_skew_s`. The TypeScript
  client speaks `company.status` and `company.user_id.reset`.
- Conformance: five more `companies/agent-*` checks — no correlator of
  agentd's and no trace or key shared by two Companies, nothing sent to one
  Company for another's content without the User, nothing before a
  `Retry-After` is over, no call that may have run sent twice, no issued
  token in agentd's log.
- Signing the User in at a Company (RFC 0047, P2). A company entry's
  `sign_in` lists the sign-in types agentd may start there, `device` and
  `direct`, the first the Company offers taken; `mediated` is refused at
  load, naming why. `scopes` is the most account scopes agentd asks for.
  Both need `security.companies.seal_key`, and `direct` the identity served
  (`client.serve`): the callback is `security.companies.client.redirect_uri`
  (default `<client_id origin>/companies/callback`), which the client
  metadata document's `redirect_uris` lists only then. `company.sign_in
  {company, scopes?, new_account?}` — an internal tool, and an operator op
  only the configured User may send — signs the Session in with an Account
  Token already held that covers the scopes, with no gate. Otherwise it opens
  the User's sign-in gate, a Company gate (addressed to the User, its text
  fixed in code, no operator override, no judge), which shows the Company's
  verification link and the code to check there (Device Sign-In), or the
  Company's authorization URL with S256 PKCE and a single-use `state`
  (Direct Sign-In). The User signs in on the Company's own page; agentd never
  opens it. The gate closes by itself when the Company answers, and takes
  only `cancel`. The device poll keeps `interval`, adds 5 s on `slow_down`
  and stops on `access_denied` and `expired_token`, and follows a sign-in
  for 30 minutes at most, whatever `expires_in` says. A device authorization
  whose `verification_uri` or `verification_uri_complete` is not an HTTPS
  URL with a plain host on the entry's hosts, in printable ASCII, opens no
  gate (`company.endpoint.refused`, field `verification_uri`), and the
  refusal names the field and the host, never the link. A plain host has no
  userinfo and no `\`, which a browser reads as `/`; every URL a Company's
  documents name is held to it too. The gate is the one gate on its task:
  an ask there is refused while it is open, and cancelling its task
  (`CancelTask`) ends the sign-in. In unowned work a workflow step's gate is
  a task of the run, which the run settles. A Direct callback
  is spent at its first use, and one whose `iss` is not the Company's issuer
  byte for byte is refused, its code never exchanged. The tool call waits,
  and returns `{signed_in, scope, requested}` — the scopes granted beside
  those asked for — or `cancelled`, `denied`, `expired`, `account_mismatch`
  or `interrupted`; the model never sees the code, the link or a token. A
  sign-in pending when agentd stops ends `interrupted` at the next start,
  its gate saying so, and a step waiting on it is answered so.
- **Account Tokens.** The one a sign-in gives agentd is kept only sealed:
  AES-256-GCM under the seal key, bound to the `client_id`, the issuer and
  the User, under an id the store cannot map to a Company. The supervisor
  reads it for each request that uses it, and sends it only in the form body
  of a token or revocation request. Every token after a sign-in is granted
  on it, with the `refresh_token` grant and the `session_id` — renewing the
  Session, signing it in, or starting a new one already signed in when the
  Company ended it — narrowed to the entry's `scopes`, and for an MCP
  server's Bearer token without a proof and with `resource`; one that grants
  none of those scopes, or is held where the entry no longer lists
  `sign_in`, is not used, and requests there are signed out. One the Company
  rotates is kept before the response is used, under the Session's lock,
  which a sign-in and a sign-out take too: a renewal in flight never writes
  a rotated token over a new sign-in's, nor leaves one good after a
  sign-out. `403 sign_in_required` with
  one held signs the current Session in with it and sends the call once
  more; `401 invalid_token` renews with it. Only `invalid_grant` forgets it
  (`company.account_token.dropped`), and the Session goes on signed out. A
  sign-in that replaces it — more scopes, or `new_account`, which signs in in
  a new Session — revokes the old one; `account_mismatch` issues no tokens
  and keeps it. `company.sign_out {company}` (a tool, and the User's op)
  revokes it at the revocation endpoint (RFC 7009, `token_type_hint
  refresh_token`, the client assertion) and forgets it, and the Session goes
  on signed out; `company.user_id.reset` revokes and forgets it first.
- `agentd --login company:<name>` and `--logout company:<name>`: thin
  clients of the running daemon, which send it the op `company.sign_in` or
  `company.sign_out` over its unix A2A listener, print what it says — where
  to sign in and the code to check, then how it ended — and exit 0 when it
  succeeded, 1 when it ended otherwise or no daemon answered, 2 when the
  configuration cannot reach it (`a2a.listen` not a unix socket, or
  `security.companies.user` not `operator`). The sign-in happens in the
  daemon; the client never holds a code or a token.
- The A2A listener serves the Direct Sign-In callback, with `client.serve`
  and a Company listing `direct`, at the redirect URI's path and no other:
  its query goes to the supervisor, and the page says only that it can be
  closed (`Cache-Control: no-store`, `Content-Security-Policy:
  frame-ancestors 'none'`).
- Events `company.sign_in.requested`, `company.signed_in`,
  `company.sign_in.failed` (each also an audit record, `company.sign_in`),
  `company.sign_in.mixup`, `company.sign_in.callback_refused` (at most once
  a minute, with how many were refused),
  `company.signed_out` (also an audit record, `company.sign_out`),
  `company.account_token.rotated`, `.replaced` and `.dropped`;
  `agent_company_gates_total` counts sign-in gates (`kind: sign_in`) and
  `agent_company_token_requests_total` the `refresh`, `device_code`,
  `authorization_code`, `device_authorization` and `revoke` requests.
- `agentd-core`: `companies::{account, signin, cli}`,
  `Supervisor::{with_session, begin_sign_in, poll_device, direct_callback,
  direct_returned, direct_finish, forget_direct, sign_out, revoke_account,
  take_account, holds_account}`, `signin::Returned`,
  `Session::{signed_in, take_account}`,
  `companies::token::{Grant, DeviceAuthorization, DEVICE_FOR,
  device_authorization, revoke}`, `config::settings::companies::{SignIn, sign_in_of, signs_in,
  signs_in_directly}`, `Client::redirect_uri`, `Service::{sign_in, scopes}`,
  `Identity::load` takes whether a Company may be signed in to directly,
  `a2a::tasks::{SignInGate, Task::sign_in}`, `a2a::serve::Opts::callback`,
  `mcp::a2a_client::call`, `registry::internal::{company_sign_in_output,
  company_sign_out_output}`. The fake Company's control gains `slow_down`,
  `sign_out_sessions`, `disconnect`, `device` (the `expires_in` and
  `interval` its device authorizations say) and a `stall` of token requests
  by grant (`token:<grant_type>`), held after they took effect and recorded
  as `/_mock/held`; its record gains when each request
  arrived (`at_ms`), a token request's `scope` and the Account Token it was
  granted on, a device authorization's `scope`, a revocation's Account Token
  and `token_type_hint`, and whether an Account Token it issued was anywhere
  in a request but the one form member that may carry it. The TypeScript
  client speaks `company.sign_in` and `company.sign_out`.
- Conformance: four more `companies/agent-*` checks — a Device Sign-In only
  as the User does it, Account Tokens only in a token request's form, the
  newest Account Token used across a restart, and signing out by revoking.
- A Company's agent and its APIs (RFC 0047, P3). A company entry's
  `interfaces` may list `agent` and `openapi` beside `mcp`; an entry without
  `mcp` names no MCP server, is verified at boot all the same, and refuses
  `rate`, `allow`, `exclude` and `mcp_names`, which shape only the Company's
  MCP servers. Every
  conversation and API request is the supervisor's, off its loop, under the
  rules of a Company's MCP tools — the User's work only, `limits.in_flight`,
  the Company's `Retry-After`, the cross-Company gate, the Company's origin on
  whatever reads the answer — and carries the User's DPoP Session Token with a
  proof of its own (`ath` over the token, the origin's nonce), and no
  correlator of agentd's. A request made for a unit of work names in
  `traceparent` the trace its profile gives — under `strict` the unit's own
  trace at this Company, under `standard` the unit's — and is a span of the
  unit's in agentd's trace, linked to what the Company was sent; a reader's
  names the process trace under `standard` and none under `strict`. A read
  asked to `wait` is waited for that long and 15 s more, however short the
  entry's `timeout`. `401 invalid_token`
  renews and sends once more, `403 sign_in_required` with an Account Token
  held signs the Session in with it and sends once more, and
  `insufficient_scope` and `extension_required` are typed errors naming what
  the Company needs. A request that failed before a byte of it left is sent
  again, at most three times in all; one that left and got no answer, or a
  `5xx`, only when it is safe to.
- **Conversations** (`poppy`, draft §7), through internal tools:
  `company.converse {company, conversation?, text?, data?, wait?}` sends a
  message — with no conversation, the first of a new one — and with `wait`
  (at most 30 s) reads the reply; `company.read {company, conversation,
  wait?}` answers the events since the model's last read; `company.handoff`
  asks for a person; `company.close` closes it. A message's id is `msg_` and
  128 random bits, kept for its call before it is sent, so every send of the
  call — the transport's retry, and a workflow step's `retry:` or its replay
  after a restart — carries the same id; other content under it is the
  Company's `message_id_conflict`, typed. A workflow step's own call is keyed
  by its run and step, not its attempt, and a model's call inside a step by
  its turn, so the step's next attempt sends new ones. Its
  `sender` is always `agent`, `role` is never sent, and its `context` holds
  only what `security.companies.context` (`locale`, `time_zone`,
  `share_availability`) or the entry's own `context` shares — `user_available`
  from whether the User has a client attached to the observation feed. The
  conversation errors of §7.13 are typed; one the Company no longer has, or
  has closed, is kept closed.
- **Readers.** Each open conversation — at most
  `security.companies.limits.conversations` in the instance (default 16), a
  new one refused until one closes — is followed by a reader on a thread of
  the supervisor's, stopped when the conversation closes and when the
  instance drains. It asks for a stream (`Accept: text/event-stream`, a 30 s
  long poll from a Company that does not stream), opens it again with
  `Last-Event-ID` set to the last event it handled when it ends, skips event
  types it does not recognise and events it handled before, never reads a
  `text-delta` piece, and appends the `message`, `state`, `authorization` and
  `user_requested` events to the stream `company.<name>` — declared by agentd
  for every entry that uses `agent` — each carrying the Company's origin, then
  saves its cursor; a restart reads on from it. `cursor_expired` reads again
  from the start, saying part of the conversation is missing on the log, on
  the stream and to the model at its next read. An `authorization` event is
  answered with the User's Account Token when one held covers its scopes —
  the Session is signed in and the conversation goes on with the new token —
  and otherwise reaches the model as a note that `company.sign_in` asks the
  User; a `user_requested` event is answered in the conversation: the User is
  not available for a direct conversation. Neither opens a gate. A read's
  answer is taken as open issue #13 leaves it: `events` required, the rest
  as given.
- **OpenAPI** (draft §6): `company.api {company, api?, method, path, query?,
  json?, expect?}` calls one operation of a listed OpenAPI 3.0 or 3.1
  description — fetched as the discovery documents are, JSON only, at most
  1 MiB, each operation's `$ref`s followed when it is called or described,
  within the description, at most 16 deep and to at most 20 000 values — and
  `company.api.describe {company, api?, operation?}` lists its operations or
  gives one's parameters and schemas. `services.<name>.api_allow` (`METHOD
  /path-template`, needs `openapi`) is the ceiling: an operation outside it or
  outside the description, and path parameters, a query or a body that fail
  the operation's schemas, are refused unsent, and so is a path segment that
  is `.` or `..` or holds `/` or `\` once decoded; what is sent is the
  operation's template, its parameters percent-encoded into it. A write
  carries an `Idempotency-Key`, a UUID kept for its call, and is sent again
  after a lost answer only when its operation declares that header; any other
  write that may have run is `outcome unknown`. It answers `{status, json}`,
  a status outside `expect` (default 2xx) an error. An `http` step with
  `auth: {kind: company, company: <name>}` is a `company.api` call made by
  the workflow, its `url` the operation's; `headers`, `body`, `sign`,
  `allow_private` and `idempotency` are refused with it, and closed egress
  does not judge its URL, which the company entry's hosts do.
- A Company's tags fold into check 1 for its `company.*` tools as for its MCP
  servers, the conversation and API tools carry them, and the stream-taint
  check takes `company.<name>` as fed by the Company. The tools are offered
  only where an entry uses `agent` (`company.converse`, `.read`, `.handoff`,
  `.close`) or `openapi` (`company.api`, `.api.describe`).
- A DPoP token for an API or conversation endpoint the Company lists with a
  `resource` (draft §3.1, §4.3): the Session's renew grant with a proof and
  that `resource`, held per `resource` and dropped when the Session is signed
  in or out.
- A workflow step's own tool call's `agent/idempotency_key` — and with it
  the message id and `Idempotency-Key` minted for the call — no longer
  carries the attempt: it is the same across the step's retries and a
  restart's replay, as an `mcp.tool` step's is. A model's call inside a step
  carries the process and its child, as a turn's does: two attempts of a
  step's turn, each counting its requests from 1, were sent the same key.
- Events `company.conversation.opened`, `.id` (debug), `.closed`,
  `.cursor_expired`, `.declined`, `.read_failed`, `.unfollowed`;
  `company.verified` names the interfaces the entry uses; the gauge
  `agent_company_conversations_open{company}`; `agent_company_requests_total`
  counts `interface` `agent` and `openapi` — a `company.api` status outside
  `expect` an `error` — and
  `agent_company_token_requests_total` the grant `resource`.
- `agentd-core`: `companies::{conversation, api, request, ledger}` —
  `Supervisor::{converse, read, conversation_op, call_api, describe_api,
  description, send_signed, open_signed, request_trace, connection_trace,
  deliver_to, resume_conversations, stop_readers, conversations_open}`,
  `conversation::{Say, Delivery, Item, Sink, Page, page, is_id, MAX_WAIT,
  NOT_AVAILABLE}`, `api::{Call, Description, Description::detail, Detail,
  Operation, Param, describe, matching, segments}`, `request::{Signed,
  Repeat, CallError, Answer, HOLD_MARGIN}`, `obs::otel::company_span`,
  `ledger::{Ledger, Book, Conversation}` — the record kind
  `state::Kind::Company`, `Session::{dpop_token, proof, learn_nonce,
  refused_dpop}`, `token::Request::resource`,
  `discover::{Listed, Verified::{conversation, openapi, interfaces},
  Entry::{interfaces, api_allow}}`, `auth::http::{Failure, send_reaching,
  send_streaming}`, `companies::http::Dialer::{send_reaching, stream,
  document_up_to}`, `config::settings::companies::{Context, context_of,
  interfaces_of, any_uses, interface_tags, entry_tags, stream_of,
  parse_operation, same_template, is_conversation_tool, is_interface_tool,
  CONVERSATION_TOOLS, API_TOOLS, OPERATION_METHODS, DEFAULT_CONVERSATIONS}`,
  `Service::{api_allow, context}`, `Limits::conversations`, and
  `runtime::a2a_server::SharedFeed::{attach, attached}`. The fake Company
  lists its agent (after a protocol of a type agentd does not speak) and
  serves conversations — messages answered once per id, events read as JSON
  or a stream that ends, `text-delta` pieces marked `DELTA:`, an event of a
  type the draft does not define before each reply, `authorization` events
  for an order asked about signed out — and three more API operations, one
  declaring `Idempotency-Key`; its control gains `http_fail` (with `ms`, the
  answer held back after the request took effect), `refuse_dpop`,
  `conversation.user_requested` and `expire_events`, and its record a
  conversation request's message id, `sender`, `role`, `context` and text,
  its cursor, `Last-Event-ID` and whether it asked for a stream, whether the
  token was signed in, an API write's `Idempotency-Key` and body, and the
  trace id a `traceparent` header names.
- Conformance: eight more `companies/agent-*` checks — a message retried
  with its id, every message as the agent, what agentd does not recognise
  skipped, a stream opened again after the last event, the saved cursor
  read on from after a restart, the User not available said in the
  conversation, a Session Token with every API and conversation request, an
  `Idempotency-Key` reused on retry.
- A Company's operations (RFC 0047, P4; the draft's Operations extension,
  version 1). With `security.companies.client.extensions: [operations]` the
  client metadata document lists the extension, and an operation a Company
  proposes — in an MCP result's `structuredContent.operation`, an OpenAPI
  `202 {operation}` or a conversation message's `operation` — is kept in the
  User's sealed ledger at the Company with the Session it was proposed in,
  every channel it came through and the SHA-256 of the request that proposed
  it (the tool and its arguments, or the method, path, query and body, as
  canonical JSON). Nothing proposed is acted on. `company.operation.get` and
  `company.operation.cancel {company, operation_id}` read and cancel one;
  `company.operation.confirm {company, operation_id}` confirms it and takes
  nothing else — a revision or `approved_by` from the model is refused by
  the tool's arguments. It reads the operation again at the operations
  endpoint (never the model's copy), requires it `proposed` and unexpired,
  and sends `{revision, approved_by}` only with the User's approval of that
  revision — while the Company says of it what their gate showed: other
  terms under the same revision ask again (`company.operation.rewritten`) —
  or a standing permission that covers it, under the operation's lock (a
  compare-and-set on the ledger record), again with the same id and
  revision when no answer came. `terms_changed` asks again, the change
  named; `user_approval_required` asks the User, never a permission;
  `in_progress` is read again after its `Retry-After` from the ledger, so
  across a restart too, by a thread per Company; a confirm no attempt of
  which was answered, or whose answer agentd could not keep, is `outcome
  unknown`, its lock let go, read until it is final, and a later confirm
  sends the one the User approved. A 200 with no confirmation in it
  confirmed nothing (`not_confirmed`). While an operation is not final the
  request that proposed it is refused unsent, and an operation of the same
  terms in the same Session as an older open one is not confirmed. A final
  state is appended to the stream `company.<name>` — which every entry has
  once the extension is listed — subject `operation`, carrying the
  Company's origin, and the operation answers as agentd's view with the
  Company's words under `operation`.
- **The approval gate**, a Company gate: the User's alone — an operator who
  is not the User is refused, no judge answers it — on the task of the work
  that asks, or in unowned work with `agent.ask_human_unowned: gate` on one
  made for it, its text agentd's: the Company's quoted name beside its
  verified domain, the account, the summary as written, the terms flattened
  beside it, the revision, when it expires and what changed. `approve`
  confirms with `approved_by: user`; `decline` cancels the operation at the
  Company; anything else is refused with the gate left open, and so is a
  message the task holds already, which answers no later question. Each
  question is a task of its own: asked again, the User is asked on a new
  task and the earlier one closes — cancelled when it was made for the
  question — refusing every message while the confirm lives, so a second
  `approve` where an earlier revision was shown approves nothing, and the
  confirm's audit record names the task whose question the User answered.
  Cancelling its task while it is open, or 24 hours, confirms nothing, and a
  restart ends one it finds open. Once the confirm is on its way, a cancel
  of the work that asked stops it before it is sent, or — the Company having
  taken it, or maybe — cancels the operation there (Ops §7), the confirm's
  records kept and the withdrawal audited.
- **Standing permissions**, `security.companies.standing[]` (restart-only,
  operator-only, needs `cel`): `{company, via: {tool: <glob>} | {api:
  "METHOD /path-template"}, terms: [<keys>], when: <CEL>, expires, uses?}`.
  One applies only when the Company does not require the User's own
  approval, every channel the operation came through is `via` — one
  proposed in a conversation never matches — the revision has terms and
  every top-level key is listed, `when` over `terms` and `summary` is true
  with every term it reads present, it has not expired, and a use is free —
  asked again at each confirm, a retry's too. A limited use is reserved
  with the confirm's lock, spent once the Company records a confirmation by
  the permission, and given back when it does not take the confirm or the
  operation ends unconfirmed, so two calls racing for the last one confirm
  once and a cancel after a taken confirm gives nothing back. Operations
  final with nothing to hand on, proposed ones a day after they expired,
  and proposed ones past 128 are forgotten; none confirmed and not final
  is. A sign-in to a new account suspends the Company's
  standing permissions until a restart. Load refuses one that could never
  apply, naming why: without the extension listed, a company that is not an
  entry, a `via` that is not exactly one channel or names no tool of the
  Company's servers or no operation in `api_allow`, `terms` empty or
  repeated, `when` without `cel` or not CEL, `expires` not RFC 3339,
  `uses: 0`.
- **Direct Conversations** (draft §7.10). A `user_requested` event asks the
  User, on a task of its own they own, whether to talk with the Company
  directly — at most one question per conversation at a time, when the A2A
  listener serves and `agent.ask_human_unowned` is `gate` — and the model may
  ask with `company.direct {company, conversation}`, pending until they
  answer. The question is the User's alone, its text agentd's with the
  Company's reason quoted. Their answer is the Direct Conversation's first
  message, sent as they wrote it with `parent_conversation_id` and `sender:
  human`, or `decline`, which agentd says in the conversation the Company
  asked in, as it says the User is not available when nobody can ask them,
  they do not answer in 30 minutes, cancel the task, or a restart finds it
  open. The task then relays the conversation: what the User sends on it
  goes to the Company as they wrote it, `sender: human`, under a message id
  kept for their A2A message — once, however often their client sends it —
  and what the Company says there is posted to it as the Company's words;
  it ends when the conversation closes, a cancelled task closes it at the
  Company, and a restart binds it again. While the first message is on its
  way the task takes no other, and a restart sends it again under the id it
  was sent with. `company.converse` and `company.handoff` refuse a Direct
  Conversation, and a `user_requested` in one asks nothing and says
  nothing.
- Events `company.operation.{proposed, refused, asked, approved, declined,
  confirmed, read, read_failed, final, interrupted, rewritten, withdrawn,
  cancelled}`, `company.standing.{used, suspended}`,
  `company.direct.{requested, repeated, asked, joined, conversation,
  undelivered, closed, resumed, ignored}`;
  `company.conversation.declined` gains `answer` and
  `company.conversation.opened` `direct`. Audit records `company.operation`
  (`asked`, `approved`, `declined`, `not_addressed`, `confirmed`,
  `not_confirmed`, `confirm_refused`, `confirm_unknown`, `confirm_unsent`,
  `withdrawn`, `final`), each naming the `operation_id` and revision,
  `company.standing` (`used`) and `company.direct`. The counter
  `agent_company_operations_total{company, state, approved_by}`;
  `agent_company_gates_total` counts kinds `operation` and `direct`, and
  `agent_company_requests_total` the interface `operations`.
- `agentd-core`: `companies::{operations, direct}` —
  `Supervisor::{recognise, repeats, get_operation, cancel_operation,
  confirm_operation, track_operations, standing_suspended, suspend_standing,
  operations_listed, notify_to, set_direct_askable, join_direct,
  relay_words, say_declined, may_follow}`, `operations::{Sent, sent, Step,
  Outcome, Rule, Final, covers, question, canonical, call_digest,
  api_digest, approval_digest}`, `direct::{Asked, Answer, answer_of,
  question, relayed}`, `companies::{Notice, Notify}`, `ledger::{Operation,
  Channel, Approval, Uses, Book::{settle, trim_operations}, LAPSED_FOR_MS,
  PROPOSED}`, `conversation::DECLINED`, `a2a::tasks::Task::holds_inbound`,
  `discover::Verified::operations`, `wire::{operations, EXTENSIONS_MEMBER,
  ROLE_COMPANY}`, `config::settings::companies::{Extension, Standing, Via,
  lists_operations, has_stream, is_operation_tool, OPERATION_TOOLS,
  DIRECT_TOOL}`, `a2a::tasks::{CompanyGate, CompanyGateKind}` and
  `obs::log::rfc3339_ms`. The fake Company lists the Operations extension
  and proposes an exchange as an operation to an agent that lists it — by
  the MCP tool `exchange_item`, the API's exchanges and the Company Agent —
  serves the operations endpoint held to §5.2 (the latest revision, an
  allowed `approved_by`, a state other than `proposed` answered as it is)
  and Direct Conversations; its control gains `operations` (`in_progress`,
  `revise`, `user_approval_required`, `refuse_standing`,
  `insufficient_scope`, `drop`, `cancel_first`, `rewrite`, `extra_term`,
  `no_terms`), a `user_requested` asked in a Direct Conversation too, and
  its record an operation request's id, revision,
  `approved_by` and state, and a message's `parent_conversation_id`.
- Conformance: seven more `companies/agent-*` checks — the Operations
  extension listed, only what the User approved confirmed, the User asked
  again when the terms change, an operation in progress read after its
  `Retry-After`, a confirm retried with the same operation, the User asked
  before a Direct Conversation, and a decline said in the conversation.
- A Company's OpenAPI operations as tools of their own (RFC 0047, P5a).
  Each operation `api_allow` lists that the Company's description declares
  is a tool, offered once the description is read — at boot, and for a
  Company down at boot once it comes up, with no restart (`company.api.joined`)
  — under a server named after the entry, or the one the new
  `services.<name>.api_names` (`{url: name}`, restart-only and operator-only
  as `mcp_names` is) gives each OpenAPI API. Its name is the operator's,
  made from the `api_allow` entry: the method and path in lower case, each
  run of other characters one `_`, none at either end, at most 64 characters
  (`GET /orders/{order_id}` is `shop.get_orders_order_id`); the
  `operationId`, summary and description go into its description, after the
  note of whose words follow, each quoted, control characters removed and
  capped at 2000 characters. Its input schema is the operation's path and
  query parameters, required as declared — nested under `path` and `query`
  when a name is another's, `json` or `expect` — `json` for a JSON body and
  `expect`, closed to anything else; an operation that requires a header or
  cookie other than `Idempotency-Key`, whose schemas do not resolve within
  their bounds, or whose input schema is over 16 KiB has no tool, and an
  allowed operation the description does not declare has none, each said
  once (`company.api.not_offered`). A call is `company.api`'s call of the
  operation, made from the tool's arguments and sent by the same code under
  every rule `company.api` keeps; a path parameter's value that would make
  the path another operation's is refused unsent. What holds `company.api`
  holds the operation tools: a `security.policies` rule judges their calls
  as `company.api`'s too, with `company.api`'s arguments, the first rule
  matching either deciding, and `tools.disabled`, `tools.narrow` and
  `agent.tools` for `company.api` apply to them. A fetch that finds the
  description changed lists the tools again, and those that changed replace
  the old ones in the registry (`company.api.changed`); so does a refetch
  that finds the OpenAPI APIs the company lists changed, withdrawing the
  tools of an API it no longer lists until it lists it again. A call a policy
  held for approval is sent only while its arguments still make the request
  the gate asked about. An entry that uses `mcp` and `openapi` names its
  operation tools under `<entry>_api` unless `api_names` names them. A key of the entry's
  `tags` other than `*` that names operation tools sets their tags, with
  `*`'s; one no such key names carries every tag the entry lists, as
  `company.api` does. The tools reach turn workers and subagents as a
  Company's MCP tools do. `company.api.describe`
  names each allowed operation's tool, and `company.status` lists the server
  among the Company's `servers`, `joined` once its tools are offered. Load
  refuses an entry whose servers would share a name (one that uses `mcp` and
  `openapi` names one apart with `api_names` or `mcp_names`), an `api_names`
  without `openapi` or an operation in `api_allow`, or naming a server that
  is not one, an operation `api_allow` lists twice, two entries that make one
  tool name, and a tag key, a policy's `match.tool`, a workflow's `tool`
  step or a standing permission's `via.tool` that names an operation tool
  the entry does not make. Events `company.api.{joined, changed,
  not_offered, unavailable}`. `agentd-core`:
  `Supervisor::{operation_tools, call_operation}`,
  `api::{Offered, Shape, as_company_api, operation_input, MAX_INPUT_SCHEMA}`,
  `sec::policy::Call::also`, `Registry::contract_of`,
  `Notice::DescriptionChanged`, `config::settings::companies::{operation_name,
  operations_of, operation_tags, api_server_names, is_api_server,
  api_tool_names, unknown_operation_tool, MAX_OPERATION_NAME}`,
  `CompanyServer::interface`, `discover::Entry::apis`,
  `registry::internal::company_api_output`. The fake Company's control gains
  `openapi` (`rename`, `drop`, `summary`, `add`, `max_age`), its `getOrder` an
  `expand` query parameter, and its record each API request as it came
  (`sent`).
- Several accounts per User at one Company (RFC 0047, P5b). Each account is
  named by a label the User's side gives it at sign-in — `account`,
  `[a-z0-9_-]{1,32}`, `default` when a sign-in names none — that is
  agentd's own word and reaches the Company in nothing agentd sends. Each
  has its own Account Token, sealed under an id of `issuer|principal|label`
  with associated data naming the label, and its own Session, with a DPoP
  key and Session Token of its own; work done while no account is held goes
  in one signed-out Session per Company. At most eight accounts are held at
  one Company. `company.sign_in` and `company.sign_out` take `account`, as
  do the command ops of the same names and `agentd --login` and `--logout`
  after a `/` (`company:<name>/<label>`); the sign-in gate names the label.
  A sign-in to a label holding a token that covers the scopes opens no gate,
  one to a label not held starts a Session of its own, `new_account`
  replaces the label's account in a new Session that takes the label only
  on success, and `account_mismatch` is the label's alone. Signing out of
  one account revokes its token alone. `company.api`, the operation tools
  (nesting their parameters when one is named `account`), `company.converse`
  starting a conversation, `company.direct`, `company.operation.*` and the
  `http` step's `auth.account` name the account to act with: with one held
  and none named, that one; with several and none named, or one not held,
  the call is refused unsent. A conversation belongs to the account it began
  in — or, begun signed out, the first one it uses, two calls racing to bind
  it binding it to the first and the other refused unsent — and every
  request on it, its reader's too, is made there; `company.direct` is
  refused before the User is asked when the account its conversation goes
  in cannot be used. An operation is read, confirmed and cancelled in the
  Session that proposed it, and its approval gate names the account. A Company's MCP tools, whose schemas are the Company's, act with
  the account labelled `default`, or the only one held, and signed out with
  several held and none `default`. `security.companies.standing[].accounts`
  lists the labels a standing permission covers; without it, it covers
  `default` alone, so a second account never widens it. A sign-in that goes
  in a new Session may be to another account than the label held, so one
  with `new_account`, or one under a label whose account was signed out of,
  reset or lost with its Session, suspends the permissions covering that
  label until a restart; which labels were given up is kept sealed, so a
  restart between the sign-out and the sign-in changes nothing. A label
  whose token the Company stopped taking (`invalid_grant`) signs in again in
  its own Session, where the Company takes only the same account, and stays
  covered. `company.status`
  lists each Company's `accounts` by label, with their scopes, expiry,
  sign-in kind and whether their Session is signed in — never a token. The
  User ID stays one per User per Company, so a Company can tell that the
  accounts are one person's. Events about an account carry `account` — the
  `company.operation.*` and `company.standing.*` events among them —
  `agent_company_signed_in` gains the label `account`, and the
  `company.sign_in`, `company.sign_out`, `company.operation` and
  `company.standing` audit records name it; a sign-in whose token cannot be
  kept revokes it (`company.account_token.unkept`). `agentd-core`:
  `companies::account::{DEFAULT_LABEL, MAX_ACCOUNTS, GONE_KEPT, is_label,
  label_refused, full}`, `Accounts::{labels, given_up}`,
  `Supervisor::{account_for, accounts_at, mcp_account, take_accounts}`,
  `signin::{Step::Account, SignOutError}`, `operations::Step::Account`,
  `operations::Final::account`, `Session::{held, bound_session_id}` and its
  `account`, `config::settings::companies::{DEFAULT_ACCOUNT,
  is_account_label}`, `registry::internal::company_account_arg`. The fake
  Company's record gains each request's `token_session` and `token_account`,
  and every request as it came (`sent`), not only an API's.
- Docs: [Act at companies for a person](docs/act-at-companies.md), the guide
  to the `companies` preview, with a Personal Agent Protocol section in
  docs/interoperability.md; and on agentd.dev's landing page a strip of the
  protocols and specifications agentd supports, each a link to the docs that
  cover it, which `web/tools/check-standards.mjs` resolves after every site
  build.
- MCP Tasks (RFC 0050): agentd is a client of the Tasks extension,
  `io.modelcontextprotocol/tasks` (SEP-2663), on MCP 2026-07-28
  connections. It declares the extension on a `tools/call` that has a bound
  (a turn's, a workflow step's, a store adapter's; a call with none, such as
  a subagent's or a mapped contract's, is answered inline), on `tasks/get`,
  `tasks/update` and `tasks/cancel`, and on a listen that asks for task ids,
  and refuses a `CreateTaskResult` on any other method. A seed that is not
  `working` is fetched with `tasks/get` at once for its result. A workflow
  `tool` or `mcp.tool` step whose call becomes a task waits on it durably:
  the task is kept in the store under a handle (`mt_` and 16 hex digits,
  which is all a log line names), polled again after a restart, and its
  outcome finishes the step as the call's answer would. The step's `timeout`, a cancelled
  run, or a step that no longer waits sends `tasks/cancel`, and so does
  giving a task up while the server may still run it. A turn's call
  follows its task, its questions put to the gate a direct elicitation
  opens, and hands one still running near the call's bound to the
  supervisor; the model then follows it with the internal tools
  `mcp.task.get` and `mcp.task.cancel`. A turn cancelled while it follows
  its task cancels it, and a task a workflow's `agent` step handed over is
  cancelled when its run ends. Polling honours `pollIntervalMs` between
  250 ms and 10 minutes; a server that takes a listen's `taskIds` pushes
  `notifications/tasks`, and the task is then polled every 10 minutes as a
  backstop; the supervisor keeps at most 32 open tasks on a server, its
  declaring calls in flight counted. A question a task asks on a connection
  that declares no elicitation is declined, a round's keys in one
  `tasks/update`; a decline the server refuses waits as a failed poll does.
  `mcp.servers[].tasks: auto | off` (default
  `auto`) refuses a server's tasks, and a server that then requires the
  extension fails the call with an error that names it. Events
  `mcp.task.*`; metrics `agent_mcp_tasks_open{server}` and
  `agent_mcp_tasks_total{server, outcome}`.
- `agentd-mcp`: `wire::{Task, TaskStatus, Called, TASKS_EXTENSION}` and
  the `tasks/*` method names; `tasks` (`Tracker`, `Ask`, `Followed`, `Lost`,
  `poll_interval` and the poll bounds); `McpClient::{with_tasks,
  declares_tasks, call_tool_called, get_task, update_task, cancel_task,
  follow_task, listen_tasks}`, `client::task_outcome` and
  `client::STOP_CHECK`; `rmcp_client::RmcpBuilder::with_tasks`;
  `rmcp_transport::TaskListen`. `call_tool_with_meta_within` follows a task
  to its end inside its bound and cancels it there; a `call_tool*` with no
  bound does not declare the extension. `follow_task` takes the caller's
  stop. `agentd-core`: `runtime::mcp_tasks::handle`, and
  `runtime::worker::McpCaller::{call_or_task, cancel_task}`.
- The mock MCP server's `mock.job`, a job that becomes an MCP task where
  the call declares the extension (its `seed`, `update_error` and
  `get_error` shape the seed and refuse requests), and `--tasks-push`.
- MCP Skills (RFC 0051): agentd is a client of the Skills extension,
  `io.modelcontextprotocol/skills` (SEP-2640), on MCP 2026-07-28
  connections whose server declares it. A `skills.sources` server's skills
  are listed with `skills/list` (every page, at most 64), a skill no
  listing names is got with `skills/get` (`@skill:<server>/<path>`, or
  `skills.load {server, uri}`), and a `dynamic` skill's directory, and each
  subdirectory it lists, is read with `resources/directory/read` where the
  server declares `directoryRead`. An entry is refused when its `resources`
  is missing or malformed, a file sits outside the skill, a `uri` holds a
  character a URI cannot carry unencoded (a space, a line break, a quote,
  an angle bracket), its `name` or `description` breaks the Agent Skills
  rules, or it lists more than 512 files or 16 MiB; one file may be the
  whole 16 MiB.
  Each file is checked against its entry's size and `sha256:` digest when
  it is read, and refreshed once with `skills/get` on a mismatch;
  `SKILL.md`'s frontmatter is compared field by field with the entry's. A
  `dynamic` skill is refused unless the source sets `dynamic: allow`. A
  skill is named by its server and `uri` in the catalogue, the body cache,
  a context's loaded set and every log line. A server's body reaches the
  model inside a `<skill_content>` block that names the server and the
  `uri` and says it is untrusted text, and nothing the server wrote leaves
  it: the catalogue gives each skill one line, the server and `uri` are
  escaped, and a `<skill_content` or `</skill_content` in the body is made
  inert. Each skills source counts as `untrusted_input` in the root grant's
  trifecta check. A decline is logged and told to whoever referenced the
  skill, on one line: the instruction in a root note, a message in its
  conversation, a step in its prompt, a tool call as its error. Events
  `skills.discovered`, `skills.declined`, `skills.loaded`,
  `skills.unknown`, `skills.collision`, `skills.load.refused`,
  `skills.load.failed`, `skills.source.unavailable` and `skills.unloaded`.
- Agent Skills in folders (RFC 0051): `<name>/SKILL.md` skills are read
  from `skills.dir` (the user scope; `skills/` beside the configuration by
  default) and from `.agents/skills/` beside a loaded configuration file
  (the project scope, never the working directory alone), the project's
  winning a name over the user's, said as `skills.collision`. A skill is
  held to the Agent Skills rules — `name` 1–64 characters of `a-z`, `0-9`
  and `-` with no leading, trailing or doubled hyphen and equal to its
  directory's name; `description` 1–1024 characters; `license` a string,
  `compatibility` 1–500 characters, `metadata` a map of strings — and one
  that breaks a rule refuses the configuration, naming the file and the
  rule. `allowed-tools` and other fields are read and ignored.
- The `skills.read {name, path}` tool: a file of a skill loaded in the
  caller's context, through the skill's own origin — a server's only a file
  its entry lists, checked against the digest; a folder's only under its
  directory. Its result names the origin, and a server's says it is
  untrusted.
- `skills.sources[].dynamic: refuse | allow` (default `refuse`).
- References name a skill by its name when one skill has it, else
  `<origin>/<name>` or `<origin>/<path>`, where the origin is a source's
  server name or `local` for agentd's own; a name more than one skill holds
  is an error listing each candidate. A skills source named `local` is
  refused. A context names each skill it loaded by the reference it loaded
  it under, and `skills.read` and `skills.unload` find it by that or by
  what the catalogue calls it now.
- `agentd-mcp`: `skills` — `Skill`, `SkillResource`, `Files`, `Invalid`,
  `Listing`, `Got`, `Support`, `declared`, `check_name`,
  `check_frontmatter`, the limits and method names — and
  `McpClient::{skills_support, list_skills, get_skill, read_directory}`,
  `check_uri` and `Skill::relative`; `http::RESOURCE_READ_MAX` (24 MiB), the
  cap on a `resources/read` answer, every other answer staying at 8 MiB.
  `agentd-net`: `StreamingResponse::{into_body_within, sse_within}` and
  `SseReader::within`, a body or an event read within the caller's cap.
  `agentd-core`: `context::skills` rebuilt around `SkillId` (`Catalogue`,
  `SkillMeta`, `SkillBody`, `Declined`, `LoadError`, `ReadError`,
  `SourcePolicy`, `Scope`, `Collision`, the `SkillServer` trait's
  extension methods) and `context::skills::local`; `mcp::prompt_text`;
  `ContextState::load_skill` takes the skill's identity, `SkillRef::id`
  is required, `ContextState::{loaded_skill, release_skills}`, and
  `ContextState::unload_skill` takes the identity the catalogue resolves.
- The mock MCP server serves the Skills extension on its 2026-07-28 edge
  (ten skills, eight listed three to a page, one with a tampered file, one
  with a tampered `SKILL.md`, one with a file past 8 MiB), and
  `--no-skills` leaves it undeclared.
- Conformance family `mcp-skills`: a listed skill loaded once its digest
  matches, one whose bytes differ declined after a `skills/get` refresh, a
  prompt that is no skill.
- A Client ID Metadata Document (RFC 0052,
  draft-ietf-oauth-client-id-metadata-document-02): `security.client`
  (`id`, `name`, `logo_uri`, `jwks_uri`, `key_file`,
  `published_key_files`, `redirect_uris`, `grants`, `serve`) is agentd's
  OAuth client where it has no registration. An `oauth2` block with no
  `client_id` — on an MCP server, a service entry, a model connection or
  an A2A peer — presents the document's URL as its `client_id`, with a
  `private_key_jwt` assertion signed by `key_file`, at an authorization
  server whose RFC 8414 metadata advertises
  `client_id_metadata_document_supported`; where it does not, `--login`
  and the daemon's first token request fail before anything else is
  sent, saying what to register. agentd does not register dynamically. Such
  a block needs `issuer`, no `client_secret`, a grant `security.client.grants`
  lists (`device` by default), and of `client_auth` only `assertion_aud`.
  The document carries `client_id`, `client_name`, `logo_uri`, `jwks_uri`,
  `redirect_uris`, the `grant_types` and `response_types` of its grants
  and `token_endpoint_auth_method: private_key_jwt`, and is checked to
  carry no secret and no private key. An `authorization_code` login
  listens on the port of the first loopback redirect URI it lists, or on a
  free one when the URI names none. `security.client.id` is held to the
  draft's rules: HTTPS, a path of its own, no userinfo, query, fragment or
  dot segment. With `serve: true` the A2A listener serves the document and
  its key set at their URLs' paths.
- `agentd --print-client-metadata <dir>` writes `client.json` and
  `jwks.json` for `security.client`, for static hosting, creating the key
  `0600` when absent. Dials nothing; needs `oauth`.
- `agentd-core`: `auth::client_metadata` — `Identity` (one client
  identity's document, key, key set, `documents`, `print`,
  `client_assertion`), `of_client`, `print_client` and `check`, the draft's
  rules on what a document carries; `config::settings::client` —
  `Client`, `client_id_url_error`, `loopback`, `Loopback`,
  `listener_answers`; `Settings::auth_spec`, an `auth:` block's runtime
  spec with the document filled in; `AuthSpec::client_id_metadata_document`;
  `OAuth2Params::{client_id_metadata_document, redirect_uri}`;
  `Discovered::{client_id_metadata_document_supported, admits_document}`;
  `oauth2::client_credentials`; `CachedCred::authorization_server`;
  `OAuth2Params::authorization_server`; `companies::served_paths`.
- AGENTS.md (RFC 0053): `agent.workspace` names the operator's
  workspace, and the `AGENTS.md` of its root, then of each directory on
  the way down to agentd's working directory when that is inside it,
  reach every turn's system prompt as text, each under its path from the
  root, root first and the nearest last, below the instruction (the
  template's `agents_md`; the built-in template's `## AGENTS.md`). They
  are never parsed as an instruction document: a `:::!` block in one is
  text. UTF-8, at most 32768 bytes together, a symlink followed only to a
  file inside the workspace; a file that breaks one refuses the load or
  the reload, naming it. A reload reads them again (`agent.workspace` in
  `config.reloaded`), and `lifecycle.watch_config` watches each directory
  on the way down. Operator-only; a custom template that never renders
  `agents_md` while a workspace is named loads with a warning.
- `agentd-core`: `config::agents_md` (`AgentsMd`, `read`, `dirs`, `FILE`,
  `MAX_BYTES`); `Agent::{workspace, workspace_notes}`.

- RFC 8707 resource indicators: every authorization, token, refresh and
  client-credentials request an `oauth2` block makes carries `resource` —
  on an MCP server or an MCP catalog entry the server's `endpoint` in
  canonical form (scheme and host lowercased, no fragment, no trailing
  `/`), as MCP's authorization spec requires. `auth.resource` is `auto`,
  `omit` or a URI; unset, `auto` on an MCP target and `omit` on a model
  connection or an A2A peer, since Microsoft Entra refuses the parameter
  (AADSTS901002). The `mcp.servers[].oauth` shortcut sends the server's
  endpoint. A `resource` that is not an absolute http(s) URI without a
  fragment is refused at load.
- An MCP server's `oauth2` block may name no `issuer` and no `token_url`:
  `--login` and the daemon's first request that needs a token read the
  server's RFC 9728 metadata, and a login is kept with the issuer it names.
- The authorization-code login sends an OpenID Connect `nonce` when it asks
  for `openid`, and refuses an ID token that does not carry it, names
  another issuer, or is not for its `client_id`; `oauth2::Tokens` keeps the
  `id_token`.
- MCP's step-up flow: a `403` whose challenge is `insufficient_scope` with
  the scopes a call needs renews a login's token for the union of the
  scopes it holds and those named, and sends the call again — at most twice
  for one union in a process's life. A renewal the authorization server
  refuses keeps the union with the login (`step_up` in its cache record),
  and the next `agentd --login` asks for it. A `client_credentials` grant
  asks for nothing more.
- Typed principals (RFC 0044 §5.2): every principal the A2A listener names
  carries the tuple its transport established — `source` (`x509`,
  `bearer`, `device`, `operator`, …), issuer and stable id: a certificate's
  SubjectPublicKeyInfo hash, a rule's id, a device session's name — and
  `PrincipalRef::grant_id` derives a key from it over length-prefixed
  fields, never from the display string.
- The supervisor makes itself non-dumpable (`PR_SET_DUMPABLE` 0) and sets
  its core-dump limit to zero at start; a kernel that refuses either is a
  `proc.harden` warning. Every child it starts — turn worker, subagent,
  think child, instance — is started without the environment variables a
  supervisor-only secret is read from: the `{{secret:NAME}}` of
  `security.companies.seal_key`.
- `agentd-mcp`: `http::SCOPE_META`, `request_scope` and
  `with_request_scope`: a host names whom an MCP request is made for under
  `params._meta["agentd-mcp/scope"]`, and the transport takes it out of the
  request before it is signed or sent and hands it to the signer.
- `agentd-net`: `x509::PeerIdentity::spki`, the DER of a certificate's
  SubjectPublicKeyInfo.
- `agentd-core`: `a2a::principals::typed` (`PrincipalRef`, `Source`) and
  `Principal::typed`; `CertId::spki_sha256`; `Auth::resource` and
  `resource_for`, `config::settings::{ResourceParam, canonical_resource}`,
  `Settings::{auth_spec_at, supervisor_only_env}`; `AuthSpec::{resource,
  protected_resource, catalog}`, `McpOauthSpec::resource`;
  `auth::challenge::{reach, same_origin, ResourceMetadata}`;
  `oauth2::{discover_by, refresh_scoped}`, `Discovered::{pkce_s256,
  endpoints_on_origin, code_challenge_methods_supported}`,
  `OAuth2Params::{resource, pkce_s256, dial}`; `login::{resolve_params,
  spec_of}`; `CachedCred::{scope, step_up}`; `sec::harden`.
- Acting for one enrolled person at MCP servers through their enterprise
  IdP (RFC 0044 P1), behind the new cargo feature `xaa`, in the release
  binaries (see Changed), and `security.experimental.id_jag: true`. An MCP server's
  `auth` of `grant: id_jag` names its IdP (`identity.providers.<name>`:
  `issuer`, `client_id`, `client_auth` or `client_secret`, `profile:
  generic | okta`, `sign_in`, `subject`, `subjects`, `jwks_uri`), its
  authorization server (`audience`) and itself (`resource`), both required
  pins, and agentd's client there (`client_id`, `client_auth`). The
  supervisor exchanges the person's grant at the IdP for an ID-JAG (RFC
  8693, draft-ietf-oauth-identity-assertion-authz-grant-04), refuses one
  whose `typ`, `aud`, `client_id`, `iss`, `sub`, `exp`, `resource` or scope
  is not what it asked for, redeems it with the JWT bearer grant (RFC 7523)
  and calls the server with the access token, declaring MCP's
  `io.modelcontextprotocol/enterprise-managed-authorization` extension in
  `initialize` (2025-11-25) and in every request's `_meta` (2026-07-28), with
  the ID-JAG's `sub` as `agent/acting_for` and a random handle as
  `agent/grant`. No worker is handed a delegated server and no call falls
  back to agentd's own credential; nothing is minted at boot, and each
  delegated call's answer, and each refusal — a server's error quoting the
  token it was presented included — reaches the model, the log and
  `delegation.denied` with every live token value scrubbed. Before anything
  is minted for a delegated server, its RFC 9728 metadata, read from the
  well-known locations on its endpoint's origin, must describe the pinned
  `resource` byte for byte and list the pinned `audience`; otherwise the
  call is `config`.
- `agentd --login idp:<name>[/<grant>]`: the running daemon signs the
  per-person operator in — the unix A2A listener's peer, matched by the new
  `a2a.principals[].match.uid` and pinned by `idp_subject: {iss, sub}` — by
  the IdP's device grant or an authorization code with PKCE, `state`,
  `nonce` and RFC 9207 `iss` through a one-time start link and a state-bound
  cookie on a loopback callback. The ID token is verified with the IdP's key
  set (ES256 or RS256), its `iss` and `sub` must be the pin, a template
  (`identity.delegation.templates[]`) must admit the person, and the refresh
  token is sealed with AES-256-GCM under `identity.delegation.seal_key`, bound
  to the grant, the subject, the epoch and the refresh-token version, beside
  a tombstone register that refuses a revoked epoch or an older record.
  Enrolment lists each allowed server's tools with one delegated token
  (`tools_from: first_grant`; `file` pins them). Signing in again keeps a
  grant only while it is the same — the same identity, unexpired, under the
  template that admits the person now with the ceilings it allows now — and
  otherwise replaces it one epoch up; the refresh token a sign-in replaces
  is revoked at the IdP. A grant is held at every call to the ceilings its
  template allows now.
- Renewal and revocation (RFC 0044 §5.8): an access token is used to
  `exp − 60 s`, at most `identity.delegation.at_cache_cap` (60m) and only
  within `liveness_interval` (15m) of a proof that the refresh token is
  alive; a `401` re-presents the cached ID-JAG unless the server's
  authorization server refused one; one IdP call per grant at a time, a
  rotation kept with compare-and-swap before use — and before the ID-JAG it
  came with is checked, so one a check refuses does not leave the vault
  holding a spent token; `invalid_grant` runs the
  liveness probe, which revokes a dead grant; `insufficient_user_authentication`
  is a `step_up` the person answers by signing in again; per-day,
  per-month and per-run mint budgets with `delegation.quota_warn`.
  `agentd --delegation-revoke <principal | idp:<name>#<sub>>` revokes at the
  IdP (RFC 7009), tombstones and purges; `--delegation-list` lists the
  grants and open gates; `--delegation-lint` prints the Resource connections
  each IdP must have. Every refusal is a typed `DelegationError` with RFC
  0044's code, and `delegation.*` events record it.
- The person's consent (RFC 0044 §5.10, P1): a delegated `sensitive` or
  `egress` call, and any `egress` call from work that holds delegated data —
  a workflow step that sends the run's data out by its own effect included:
  `http`, `a2a.send`, `a2a.delegate`, an `emit` forwarded out, an `mcp.tool`
  or `mcp.resource` step at a server tagged `egress` — gates for the person,
  who answers with `agentd --delegation-approve <gate>` or
  `--delegation-deny <gate>`, bound to the gate's nonce and the hash of its
  arguments; never an operator, a judge or a message on the task. An
  approved step runs with the spec the person saw. An unanswered gate
  denies after `identity.delegation.consent_timeout` (24h). A workflow
  step's gate survives a restart.
- A subagent never acts with the person's grant, and neither does a run its
  call started — through a workflow tool, `workflow.run` or
  `workflow.signal` — or a run that one started: their delegated calls are
  `delegation_not_permitted`. A run records the subagent behind it
  (`RunState::subagent`). Autonomous work never runs as the person:
  `identity.autonomous_as` naming the per-person operator is refused at load,
  and `security.exec.enabled` is refused beside `identity.providers` or a
  seal key as well as beside a delegated server. `security.policies[].match`
  gains `delegated`, `tainted` and `any_tags`.
- A mock IdP, resource authorization server and EMA MCP server: the hidden
  `--internal-mock-xaa` mode of debug and `internal-mocks` builds with `xaa`.
  The conformance family `ema` (30 checks) drives agentd against it; the
  suite's binary is built with `xaa`. `--internal-mock-mcp-http --prm
  <issuer>` serves RFC 9728 metadata naming that authorization server.
- `agentd-core`: `auth::idjag` (`exchange`, which returns a rotated refresh
  token beside its checked ID-JAG, `rotation_of`, `redeem`, `refresh`,
  `check_exchange`, `check_redeemed`, `merge_idp`, `idp_metadata`,
  `ras_metadata`, `verify_id_token`, `fetch_jwks`) and `auth::idjag::wire`,
  every identifier the flow puts on the wire;
  `auth::client_assertion::{RsaClientKey, AnyClientKey}`;
  `config::settings::delegation`; `delegation` (`Delegation`,
  `DelegationError`, `Code`, `vault`, `enrol`, `cli`, `lint`, `mock`);
  `OAuthGrant::IdJag`; `ClientAuth::alg`; `ClientAuthSpec::alg`;
  `McpServerSpec::delegated`; `OAuth2Params::prompt_only`;
  `sec::secret::{refs_of, env_refs_of, canonical_ref, canonical_path}`;
  `auth::challenge::resource_metadata`; `mcp::mock_http::Options::prm`;
  `RunState::subagent`. `agentd-mcp`:
  `McpClient::with_extension` and `RmcpBuilder::with_extensions`.
- `detach: true` on an `mcp.tool` step, and on a `tool` step whose tool is on
  an MCP server's route (RFC 0054). When the call becomes an MCP task, the
  step finishes at once with `{task: {server, id, status}}`, `id` being
  agentd's handle for the task, and the run owns the task: it is followed
  and kept durably like a step's, and cancelled with `tasks/cancel` when the
  run ends with it still open. A call the server answers at once outputs
  that answer, as without `detach`. `detach` is a literal boolean, and is
  refused beside `cache`.
- `wait {on: mcp_task, task: <handle>}` resolves `done` once that task
  ended, or at once if it already has, with `{task, server, tool, status,
  ok, result?, error?}`. Its `timeout` ends the wait and leaves the task to
  the run. A `task` that names no task this run detached fails the step,
  naming it.
- `input: {to?, timeout?}` on `mcp.tool` and `tool`: a form elicitation
  that the step's own or detached task asks goes to a person through the
  gate a `human` step opens. Over A2A it opens on a task of its own in the
  run's conversation, never on the run's task, so two questions, or a
  question and a `human` step's or policy's gate, are open at once. `to`
  takes a `human` gate's addressee forms and is checked at load as one is.
  `timeout` defaults to 24 hours, after which the answer is `cancel`; for a
  step that waits on its own task, the step's `timeout` (an `mcp.tool`
  step's `limits.step_timeout` by default) bounds the question too, and the
  gate shows the earlier deadline. The round's keys are asked one at a
  time, and their answers, a URL elicitation's `decline` among them, go
  back together in one `tasks/update`. A key is kept as answered only once
  the server acknowledged it, so a restart ends the question's task and
  asks again on a new one.
- `mcp.task.get` and `mcp.task.cancel` reach a task a step of the caller's
  run detached. Reading it leaves it for the run's waits. Cancelling it
  sends `tasks/cancel` and goes on following it, so a wait resolves with
  what the server made of the cancel.
- Events `mcp.task.detached`, `mcp.task.input.asked`,
  `mcp.task.input.answered` (whose `action` is `accept`, `decline` or
  `cancel`, never the answer's content) and `mcp.task.input.interrupted`.
- RFC 0054, which applies the rule that capabilities fit workflows to RFCs
  0044, 0047 and 0050 to 0053, and a "Capabilities in workflows" section
  in the workflow guide mapping each capability to its step shapes.
- Keys an external signer holds (RFC 0044 P2a, the `xaa` feature):
  `identity.delegation.key_custody: external` with `identity.delegation.signer:
  {socket, uid, timeout, seal_key, seal_key_previous}`. agentd builds each
  `private_key_jwt` assertion — at the IdP and at each delegated server's
  authorization server, the key named by `client_auth.kid` — and the signer
  signs it (ES256 or RS256); each grant's refresh token is sealed under a
  fresh data key that the signer wraps under its key-encryption key, bound
  to the grant, so neither a private key nor the seal key is ever in
  agentd's memory, environment or files. The protocol is agentd's own, four
  ops over a unix socket in length-prefixed JSON (`docs/external-signer.md`).
  The socket's peer must be the uid configured or nothing is sent; the start
  checks every key and refuses one the signer does not hold, and logs
  `delegation.signer.unavailable` when it does not answer. A delegated call
  whose assertion cannot be signed or whose grant cannot be opened fails
  with the new code `signer_unavailable` before anything is sent. A request
  ends within `timeout` (5s), its connect included, so a signer whose
  backlog is full or that is stopped does not hold agentd; one that could
  not connect is tried once more after 100 ms while time allows. Before
  agentd asks the IdP anything that may rotate a refresh token, the signer
  wraps the data key of the record that would keep the new one, so a
  rotated token is kept even when the signer fails afterwards. Under
  `external`, a `key` or `seal_key` is refused and each key needs its
  `kid`; a `signer.uid` that is agentd's own is a load warning.
- The hash-chained audit log (RFC 0044 P2a, T32): `observability.audit.chain:
  {path, rotate_at, retention}` appends every audit record to a file only the
  supervisor writes, each line carrying `seq` and `prev`, the SHA-256 of the
  line before. Every start verifies every kept segment and the head the store
  keeps (`audit.chain.open`), and a chain with a record changed, removed,
  moved or cut from its front or tail refuses the start (exit 2) naming the
  line; a last line cut short by a crash is cut back and recorded
  (`audit.chain.repaired`). The store is handed only a head whose records
  are flushed, so a power cut is not taken for a cut tail; with
  `store.kind: none` or `memory` the head lives only in the process, and
  the load warns. Segments rotate at `rotate_at` (64MiB) and are deleted
  after `retention` (400d), each deletion a record naming the segment's
  last record, written first; a segment removed by hand refuses the start.
  Each segment's header carries the tombstone register. Delegation's
  records are appended and flushed by the thread that makes them, before
  the token or the answer they record is handed on, and the person's
  consent answers before they take effect. The register of the grant vault
  is anchored in the chain before the store is written, and a load is held
  to the higher of the two, so a store restored from before a revocation
  refuses the revoked grant (T26). An anchor the chain does not take is
  logged (`delegation.register.unanchored`) and tried again at the next
  raise and the next start; the store's register is raised and a revoked
  record deleted all the same. `docs/security.md` gives how to start a new
  chain after a refusal.
- Children that cannot open the vault or a key file (RFC 0044 P2a,
  invariant 1, T4): where the configuration holds a supervisor-only key —
  `identity.providers`, a delegated server or `security.companies.seal_key`
  — every child and every `exec` command starts in a Landlock domain that
  denies it the file store's root and everything beneath it (a key file or
  the chain kept inside it included), every `{{secret-file:…}}` such a key
  is read from, the external signer's socket, and the audit chain with its
  closed segments; with only the audit chain set, the chain. An
  instance-tier child keeps its own directory under the store's root.
  `proc.landlock` names the ABI and the paths; on a kernel without Landlock
  `proc.landlock.unavailable` says the children run unconfined. Raw
  syscalls, no crate.
- `spawn.env_passthrough`: environment variables every child is also
  started with, by name or `PREFIX*` pattern (live, operator-only); `*`
  alone, or a variable a supervisor-only secret is read from, is refused.
- `agentd-core`: `sec::signer::{Signer, SignerError, PublicKey,
  read_frame, write_frame, peer_uid}`, its reference signer
  `sec::signer::mock` (debug and `internal-mocks` builds, `agentd
  --internal-mock-signer <socket> [--knobs <json>]`); `obs::chain::{Chain,
  Options, Opened, Head, Anchor}`; `sec::landlock::{abi, confine,
  confine_beside, set_protected, Protected}`; `sec::harden::{confine, child_env,
  child_env_of, wanted_by, wanted_by_spawn, set_passthrough, matches, wipe,
  BASELINE}`;
  `oauth2::ClientAuth::PrivateKeyJwtSigner` and `oauth2::signer_failed`;
  `client_assertion::assertion_input`; `idjag::Refusal::Signer`;
  `delegation::Code::SignerUnavailable`; `delegation::vault::{Custody,
  NotStored, Ahead}`, `Vault::{meta, ahead, store_ahead}`, a logger
  argument to `Vault::new`, and `Refused::SignerUnavailable`;
  `Settings::supervisor_only_paths` and `Settings::spawn`.
- The taint engine (RFC 0044 P2b, T11, T12): work — a run, a step, a
  turn's conversation, a subagent — is tainted once outside text reached
  it, and holds delegated data once a delegated server's result did. The
  sources: a delegated server's results (unless `auth.trusted_output:
  true`, new, which keeps the data and drops the taint), an
  `untrusted_input` tool's result — recorded when a worker announces the
  call, before it is made — a webhook's, a stream's and an A2A start's
  route, a non-operator principal's A2A message, an A2A peer's answer, an
  `http` step's response, an `mcp.tool` or `mcp.resource` result from a
  server whose tags or tools' tags name `untrusted_input`, a built-in
  `search.*` step's result from an `untrusted_input` tool, knowledge context
  and a `knowledge.*` step's result, a served instruction (every unit), and
  a memory entry or an artifact tainted work wrote: each keeps what its
  writer carried, and each reader takes it on. Both facts are durable and
  travel with the work's text into what it starts, spawns, signals or
  steers, the messages it sends (`message.send`, a `message` step), the
  plan notes it leaves, the events it emits and the results read back from
  it. A step's cached output hands the run it is given what the run that
  produced it carried, and a run that holds delegated data keeps nothing in
  the step cache (`step.cache.not_kept`): the cache is every run's.
  `security.policies[].match.holds_delegated_data` (new) and `.tainted`
  match them; one run's `workflow.status` shows them under `taint`.
- The person's consent gates, hardened (RFC 0044 P2b, T7, T8, T29): the
  person reads agentd's own text of a gate — fixed lines, every value the
  work chose quoted and escaped to printable ASCII, the arguments up to
  4,000 characters with their length, the rule, and what tainted the work
  — in `--delegation-list` and before `--delegation-approve` answers; a
  message on an A2A task whose work waits on a consent gate, and an answer
  by an operator who is not the person, are refused and recorded
  (`delegation.consent.refused`); a gate that denies at its deadline is an
  audit record (`via: on_timeout`). In the TUI and the web UI a gate agentd
  raised itself — a policy's, a Company's — carries the badge *agentd
  security gate*, from the new task annotation `securityGate`, which a
  model's `ask_human` never has; a policy `ask` shows `{{args}}` as
  printable-ASCII JSON, at most 1,500 characters, and `{{tool}}` quoted, and
  the cross-Company gate shows its arguments as printable-ASCII JSON.
- What a person's consent gate showed is sealed for them (RFC 0044 §6.4):
  each person has a personal key in the vault, kept as a grant's refresh
  token is (sealed under the seal key, or wrapped by the external signer),
  and a consent record in the audit chain holds the gate's content only
  sealed under it (`personal: {key, sealed}`), its routing fields in the
  clear. A key is made only for a person holding a grant; under the
  external signer it is opened off the loop, at start and when a gate of
  theirs opens, and a record is sealed only with a key already open.
  `agentd --delegation-audit` (op `delegation.audit`, a task whose result
  is the records, read off the loop) reads a person's records back with it;
  `agentd --delegation-forget <principal>` (op `delegation.forget`) denies
  every gate open for them (`via: forgotten`), revokes their grants and
  destroys the key — its id raised in the tombstone register the chain
  anchors — so their records stay in the chain, unreadable, no key is made
  for them again, and the chain still verifies (`delegation.forgotten`).
- The external signer's own policy (RFC 0044 P2b): the reference signer
  signs only a client assertion — a JWS header of exactly `{alg, typ: JWT,
  kid}` naming the key, claims of exactly `iss` = `sub`, an `aud` among the
  key's `audiences`, an `iat` within 120 s, an `exp` at most 300 s after it
  and a `jti` — and wraps, unwraps and derives only under keys configured
  for that; anything else is `denied`. `docs/external-signer.md` makes the
  same rules normative for every signer. A new op, `derive {key, data}` →
  `{mac}`, HMAC-SHA256 under a named key.
- The companies preview's seal key at the external signer:
  `security.companies.key_custody: external` with
  `security.companies.signer: {socket, uid, timeout, seal_key,
  derive_key}`. Each User ID, Account Token and ledger record is sealed
  under a data key of its own the signer wraps, and the keys the record ids
  are made under are `derive`d of fixed labels, once a process, so the ids
  keep their shape; agentd holds neither key. A signer that refuses at start
  refuses the start; one that does not answer is
  `company.signer.unavailable`, and every Company waits for it — never
  starting a User over. `local`, with `seal_key`, stays the default.
- Workers under a uid of their own (RFC 0044 P2b): `spawn.uid` and
  `spawn.gid` start every turn worker, subagent and think child, an
  instance child's own workers and every `exec` command as that uid and gid,
  with no supplementary group, no capability in any set and
  `no_new_privs`, before the Landlock domain (`proc.worker`), so no worker
  can set its uid back to agentd's. Refused at load where agentd cannot drop
  to them (neither root nor `CAP_SETUID`, `CAP_SETGID` and `CAP_KILL`; root
  needed with an instance-tier template), and for agentd's own uid, root's
  or an external signer's. An instance child itself keeps agentd's uid,
  unless `spawn.instance_uid` gives it one of its own.
- Many people, each acting through their own IdP (RFC 0044 P2, part 1, the
  `xaa` feature): an `identity.delegation.templates` entry admits principals
  by `source` — `operator` (a per-person operator; several rules may each
  pin one person), `oidc` (a person signed in through `a2a.login`) or
  `device` (an RFC 0043 device session whose name an operator bound to one
  person). Each grant is keyed by the person's typed principal at the IdP's
  issuer; no token, ID-JAG cache entry or MCP connection is shared between
  two people.
- `a2a.login: {idp, token_ttl}`: a display client signs a person in at an
  `identity.providers` entry on a TCP listener. `POST
  /oauth2/login_authorization` (named `login_authorization_endpoint` in the
  RFC 8414 metadata) answers with a start link and a request code; the
  link, single use and good for 60 seconds, sets a `__Host-` cookie bound to
  the sign-in and sends the browser to the IdP with PKCE; `/oauth2/callback`
  is taken only with that cookie, so an IdP URL forwarded to someone else
  fails there; the client polls `/oauth2/token` with the grant
  `https://agentd.dev/oauth/grant-type/login` and is issued a session of
  `user:oidc:<iss>#<sub>` (`fs_…`) carrying the IdP proof, never an IdP
  token. Where a template admits the person the sign-in is their enrolment;
  where none does they are signed in and the refresh token is revoked at
  the IdP. The listener declares `bearer`, grants a loopback caller no
  implicit operator and serves `/oauth2/revoke`. Logged
  `auth.login.signed_in`; the feed's `auth` kind gains `signed_in`.
- Device principals that delegate: `identity.delegation.device_pins.<name>:
  {iss, sub}` binds a device name to one person, and
  `identity.delegation.device_first_binding: true` binds an unpinned name
  to its first enrolment (a load warning says the risk). A device session
  enrols with `delegation.enrol` — its task's `signIn` annotation is the
  start link — and uses the grant only while the IdP proof it holds is the
  name's person: another device under the name, or one that proved someone
  else, is `not_enrolled`, and a sign-in as someone else is
  `binding_mismatch`, the grant untouched. `auth.sessions` shows each
  session's `source` and `idp_proof`; `delegation.enrolled` its `session`
  and `bound_by`.
- Work acts through the session it was started through: a run, a
  conversation turn, a subagent, a signal, a message — and the runs, turns
  and messages they start — carry the RFC 0043 session id. When it ends —
  revoked, expired, or a restart — the work's next delegated call fails
  `revoked`, and a consent gate it waits on closes `revoked` at once
  (`delegation.consent` `via: revoked`).
- The person's consent gate in their display client: the gate is shown on
  the task of the work it holds (`input-required`, badged, its
  `consentGate` annotation naming it) and answered with `delegation.approve`
  or `delegation.deny` through a session whose own IdP sign-in is younger
  than `identity.delegation.consent_session_max_age` (`12h`; refused
  `stale_session` or `no_idp_sign_in` otherwise, `via: gate` when taken).
  `templates[].approvers: [principal, operator]` lets an operator answer too
  (`via: operator`). When the IdP asks for a fresher sign-in, the call waits
  on a sign-in gate instead — a start link (`kind: authorize`) or the IdP's
  device grant (`kind: device`, polled off the loop, its code sealed under
  the person's key in the step's wait) — and is made with the fresh ID token
  once the grant's own person signs in; a restart resumes a device gate's
  polling and closes an `authorize` one.
- `templates[].subagents: inherit`: a subagent's call, and a run it starts,
  acts with the person's grant at the delegated servers the subagent itself
  declared, holding no token. `templates[].agent_mode_servers` and
  `servers.<name>.document_workflows` load, are validated and warn that they
  change nothing until RFC 0044 P2's second part.
- A reload applies `identity.delegation.templates`, `device_pins`,
  `device_first_binding`, `consent_session_max_age` and `consent_timeout`:
  a narrowed template holds its grants at the next call; a removed template,
  a server removed from one, a changed or removed pin and first binding
  turned off revoke what they allowed — at the IdP, tombstoned, off the loop
  — and drop those device names' sessions' proofs
  (`delegation.bindings.cleared`).
- An instance child's own channel to its parent: at spawn the parent hands
  the child one end of a socket pair at fd 3 (`AGENTD_INSTANCE_CHANNEL`),
  and every connection the child opens over it is `instance:<handle>`, named
  by the channel. That principal may send `_instance.result` and
  `_instance.emit` about its own handle and nothing else
  (`instance.op.refused`); the child logs `instance.channel` as it takes it.
- `spawn.instance_uid`, `spawn.instance_gid`: agentd running as root starts
  each instance child under that uid and gid, with no capability and inside
  its Landlock domain, after making its directory the child's; its own
  workers run under it too. Refused at load for root's, agentd's own, a
  signer's uid or `spawn.uid`, and where agentd is not root.
- The display clients sign people in at their IdP and answer their gates:
  `agentd-tui --login idp`, the web UI's **sign in with your organization**,
  `/enrol <idp>`, `/consent` (`approve <gate>`, `deny <gate>`) and the web
  UI's consent panel; a reply never answers a consent gate. The client core
  gains `idpLoginOf`, `idpLogin`, `LOGIN_GRANT_TYPE`, `IdpLoginRefused`,
  `IdpLoginExpired`, `consentWait`, `consentLine`,
  `parseDelegationCommand`, `runDelegationCommand`, and `TaskView`'s
  `consentGate` and `signIn`.
- `examples/okta-xaa-mcp.yaml`: people signing in through `a2a.login` and a
  pinned laptop, validated on a build with `xaa`.
- Fourteen `ema` conformance checks of the first part of P2: a login is the
  enrolment, two people two grants, tools offered only with a grant, a
  forwarded sign-in fails at the
  callback, no template no grant, an unpinned device needs first binding, a
  pinned device binds its pin alone, one device name one binding, a gate is
  answered through a fresh sign-in, an ended session ends its delegation, a
  gate survives a restart, the login listener's rules, a reload narrows then
  revokes, and a subagent inherits what it declares;
  `ema/step-up-uses-the-fresh-id-token` now proves the sign-in gate. The
  suite's binary is built with `hot-reload` too.
- `agentd-core`: `a2a::login` (`SignIns`, `Federation`, `Purpose`, `Ask`,
  `Answer`, `Signed`, `StartLink`, `LOGIN_GRANT_TYPE` and its paths);
  `a2a::channel`; `a2a::oauth::Session::{typed, proof}`, `IdpProof`,
  `Sessions::{session, set_proof, drop_proofs}` and
  `Authority::{with_signins, signins}`;
  `a2a::Principal::{instance, instance_handle}`;
  `runtime::surface::auth::ListenerAuth::{login, issues_sessions}`;
  `delegation::{Acting, Who, WhoKind, SessionBook, SessionInfo}` and
  `Delegation::{who, session_live, sessions_to, templates, reload,
  revoke_grant, eligible}`, `admit` and `usable` taking an `Acting`;
  `config::settings::delegation::{A2aLogin, Approver, SubagentsMode,
  DocumentWorkflow}`; `sec::worker::{instance_refusal,
  instance_refusal_here, start_instance_as}`.
- `agentd-core`: `engine::run::Carries::{taint,
  tainted, holds_delegated_data, taint_sources, kept_by_holder}` and
  `engine::run::DELEGATED`; `context::memory::Memory::{set_carrying,
  push_carrying, get_carrying}`, `Record::carries`, and `shift` and `pop`
  returning what the entry carried; `runtime::artifacts::Artifact::carries`
  and `NewArtifact::carries`; `sec::policy::Facts`, `Call::facts` and
  `question`; `sec::render::{quoted, ascii_json, capped}`;
  `sec::worker::{set, get, confine, refusal, refusal_here}`;
  `sec::signer::Signer::derive`;
  `obs::chain::Chain::records`; `companies::keys::{Keyring, KeyError}`, and
  `Accounts::new`, `Ledger::new` and `UserIds::new` taking it;
  `delegation::Delegation::{seal_personal, open_personal, forget,
  warm_personal, warm}`, `delegation::enrol::Said::Answered` and
  `delegation::vault::Vault::{personal_key, forget_personal, external}`;
  `a2a::tasks::Task::security_gate`.
- The policy each person's grant is held to (RFC 0044 P2, part 2, the
  `xaa` feature). `security.policies[].match` gains the facts
  `unattended` (the work runs for nobody, or for
  `identity.autonomous_as`), `document_sourced` (a run of a workflow an
  instruction document defined, at a server whose template does not list
  it) and `mode` (`delegated` where the work acts with a person's grant,
  else `agent`). An `ask` with `to: principal` is the person's consent gate
  on any matcher — no `question`, since its text is agentd's; denied
  unanswered; refused without a delegated server — and `once_per:
  run_tool` makes it ask at the first use per run and tool alone. A gate
  names an operator's rule `security.policies[<i>]`, and shows the
  workflow, `document_sourced` and `unattended`.
- Gates of one shape answered together: `delegation.list` shows each
  gate's `shape` (its rule, server, tool and argument names, never their
  values); `delegation.approve` and `delegation.deny` take `gates: [{gate,
  nonce, args_hash}, …]` — 1 to 50 open gates of one shape, each held to
  its own binding and recorded on its own, a batch naming any other
  deciding nothing; `agentd --delegation-approve <gate>,<gate>` sends one.
  `identity.delegation.consent_per_minute` (10, reloadable) caps the gates
  opened for one person in any minute: a call past it is refused, never
  asked (`delegation.consent.rate_limited`, warned and audited).
- A signed-in person's own message is theirs: a message, signal or run
  start a person sends through a session whose principal is their grant's
  — a device session having itself signed in as the identity its name is
  bound to — taints no work acting with their grant, and is outside text
  to anyone else's work (`a message of the signed-in grant holder <id>`
  among its taint sources).
- Certificate principals that delegate: `a2a.principals[].match.spki`, the
  SHA-256 of a client certificate's SubjectPublicKeyInfo (64 lowercase
  hex), admits that key alone; with an `id` and an `idp_subject` pin it is
  a person (`user:<id>`, or `operator:<id>` for an operator rule), admitted
  by a template's `principals.source: x509`, enrolling with the IdP's
  device grant over its certificate and answering its gates over it (`via:
  certificate`). Its grant is the key's.
- `delegation.revoke` is open to any named caller: a person revokes their
  own grants from their own session (`delegation.revoke {}`) — the grants
  that session holds, so a device session under the same name that never
  signed in as the name's identity revokes nothing — and only an operator
  revokes another's.
- `templates[].budget.per_minute` (4) caps a person's mints at one server in
  any minute, every mint asked for counted: past it a call is
  `budget_exhausted` before the IdP is asked.
- `templates[].agent_mode_servers` takes effect: work acting with a
  person's grant is not offered an agent-mode MCP server tagged `sensitive`
  or `egress`, and its call of one — a tool, or an `mcp.tool` or
  `mcp.resource` step — is refused (`mode_mixing`,
  `delegation.agent_mode.refused`) unless the template lists the server;
  each such call is an audit record (`delegation.agent_mode_call`, outcome
  `admitted` or `refused`).
- `servers.<name>.document_workflows` takes effect: a workflow an
  instruction document defined asks before every delegated `egress` call
  (`document_sourced_delegated_egress`) until the person's template lists
  it there by name and the definition digest `workflow.list` shows; a
  subagent such a workflow spawns asks as the workflow does. While the
  instruction is frozen (`agent.instruction.unavailable: freeze` past its
  deadline), no model turn or subagent, no run a model asked for — by
  `workflow.run`, a workflow tool or a `workflow.signal` that starts or
  wakes it, and every run those start — and no run of a workflow it
  defined makes a delegated call, and no model writes a workflow
  (`workflow.create`, `workflow.update`).
- A delegated server's elicitation asks the grant's person alone: a
  connection made with a person's grant declares the elicitation
  capability, and a server's `elicitation/create` becomes a gate owned by
  and addressed to that person, in agentd's words with the server's quoted
  (`delegation.elicitation`). It is answered as the person's consent gates
  are, and only through a session that holds the grant it was asked
  through: a device session under the same name that never signed in at
  the IdP is refused (`delegation.elicitation.refused`, warned and
  audited). No operator, judge or approval policy answers it, the answer is
  shaped to the server's schema, and unanswered within the server's call
  timeout it is cancelled. A URL elicitation is declined.
- A worker uses the delegated tools it was offered alone: a turn worker
  those its plan offered, a subagent those of the delegated servers it
  declares that its `tools:` grant admits; any other is refused before any
  check or mint (`tool.refused`, `why: not_offered`).
- `security.exec.enabled` loads beside a delegation's keys under the whole
  isolation set: `spawn.uid` and `spawn.gid`, Landlock, and every path only
  the supervisor may open — the store, each key file, a signer's socket,
  the audit chain and its segments — closed to the worker uid by its mode,
  its ownership and every directory above it, the store's root judged as
  agentd restricts it only where agentd's own uid owns it; the load names
  each piece missing. A command from work holding delegated data asks the
  person (`exec_holding_delegated_data`).
- Fifteen `ema` conformance checks of the second part of P2: a person's own
  message is theirs, the person's rules ask as shipped and configured,
  gates of one shape are answered together and paced, agent-mode servers
  are hidden from delegated work, a document's workflow asks unless
  listed, a document's subagent is its workflow's work, pairwise subjects
  are recorded not compared, a person's mints are paced, an elicitation
  asks the grant's person and is answered through the grant, a person
  revokes their own grant, a certificate principal delegates, a command
  beside a delegation runs isolated and asks, a stale instruction makes no
  delegated call, and a worker uses only what it was offered. The suite's
  binary is built with `exec` too, and a debug build's worker asks the
  supervisor for the calls `AGENTD_TEST_WORKER_ASK` names (`test.worker_ask`).
- `agentd-core`: `sec::policy::{ConsentRule, consent_rules, consent_rule,
  evaluate_past}` and `Facts::{unattended, document_sourced,
  delegated_work, mode}`; `config::settings::{PolicyTo, OncePer,
  AuthorityMode}`, `Policy::once_per`, `PolicyMatch::{unattended,
  document_sourced, mode}` and `PrincipalMatch::spki`;
  `config::settings::delegation::{certificates, pinned, PER_MINUTE,
  CONSENT_PER_MINUTE}`, `Delegation::consent_per_minute` and
  `TemplateBudget::per_minute`; `sec::worker::{Made, access, unopenable}`;
  `delegation::{Elicitation, Note::Elicit}`, `Person::{principal, role}`,
  `Who::via_self` and `Delegation::{acting_templates, holds,
  revoke_held}`; `engine::model::Workflow::document` and
  `engine::run::RunState::by_model`. `agentd-conformance`:
  `Harness::{at, spawn_logged_env}`.
- Enterprise access tokens on the A2A listener (RFC 0044 §7.P3a): with
  `a2a.inbound_tokens` and `a2a.resource`, a front end that signs people in
  at the organization's identity provider calls the agent with each
  person's JWT access token (RFC 9068, or an Okta custom authorization
  server's under `profile: okta`), and the caller is the person it names,
  `user:oidc:<iss>#<subject>` — `#<tenant>/<subject>` under a
  `tenant_claim`, so one subject in two tenants is two people. Every token
  is held to its issuer, pinned
  byte for byte; to a key from the key set the issuer's own metadata names
  (a header's `jku`, `x5u`, `jwk` and `x5c` never read); to an asymmetric
  algorithm the issuer allows (`none` and every HMAC refused, and a `crit`
  header); to the `typ` its profile allows; to `aud` naming
  `a2a.resource` and no client, a client and scopes present and no
  `nonce` — never an ID token; to a client the issuer lists; to `exp`,
  `nbf`, `iat` and `max_token_age`; and to naming a person — a
  `client_credentials` token names no user, and is refused unless
  `require_user_token: false` makes it an agent. Its `act` chain is
  recorded, and one deeper than `max_chain_depth` (4) refused. A refusal
  is a `401` whose challenge says `invalid_token` and names the listener's
  RFC 9728 metadata, served at `/.well-known/oauth-protected-resource`
  (`a2a.denied` with `reason: invalid_token`, the issuer and why, never
  the token). `scopes_to_skills` maps scopes to `conversation`,
  `workflow:<glob>` and `command:<op>`: a send no scope reaches is a `403`
  naming `insufficient_scope` and the scope that would; a plain message on
  a task the caller has answers a question its work asks under the scope
  that started it, and needs `conversation` to become a turn. Each issuer
  is an `oauth2` scheme on the card, with `oauth2MetadataUrl` and its
  authorization-code (PKCE) or device-code flow, declared while its keys
  are loaded and fresh enough to check a token (`a2a.inbound.ready`); while
  none is, the card declares `bearer`. `a2a.principals[].match.token_iss` (with
  `sub`) gives an issuer's callers a role. The caller is kept as an inbound
  session for as long as the token is good, listed by `auth.sessions` and
  ended by `auth.sessions.revoke {sid}`; the token is never forwarded. In
  the release feature set (`a2a`, `oauth`).
- `TASK_STATE_AUTH_REQUIRED` (A2A §7.6, with `xaa` and `a2a`): a caller an
  access token named who starts a workflow that calls a delegated server
  where they hold no usable grant, while a template admits them, waits
  before any step runs in `auth-required` with a single-use start link on
  the listener origin; their sign-in at the IdP is bound to the token's
  subject and kept as their grant, and the work starts with no follow-up
  message (`a2a.task.auth_required`, `why: admission`, then `decision:
  signed_in`). Offers are paced to 3 per person in 10 minutes. A message
  on a task that waits on a sign-in is refused, unless a `human` step of
  the same run asks on it; nothing the sign-in obtains reaches the caller.
  Cancelling the task ends its sign-in: finished after, it keeps nothing
  and starts nothing (`decision: cancelled`).
- `a2a.delegate` follows a peer's task through `TASK_STATE_AUTH_REQUIRED`:
  the run's task — or one made for the principal the step's `auth_to`
  names, else the run's — waits in `auth-required` too, quoting the peer as
  untrusted text (`a2a.peer.auth_required`); the step polls the peer's task
  once a second for up to `auth_timeout` (1 h) past `timeout`, and a
  restart follows the same task rather than sending the objective again.
- The same-domain exchange (RFC 0044 M1b, `xaa`): `mcp.servers[].auth.grant:
  token_exchange` reaches a server behind the person's own IdP with an RFC
  8693 on-behalf-of exchange there — access token for access token, for the
  pinned `audience` and `resource` — authenticated as the provider's own
  client. `subject: grant` (default) exchanges an access token the grant's
  refresh token gets; `subject: inbound` exchanges the caller's own token
  at the issuer that issued it and nowhere else, its result living no
  longer, its tools from `tools_from: file`, and `subject_expired` once it
  has expired or the IdP refuses it. The answer is held to the pinned
  audience and the person, no scope beyond those asked, and a refresh
  token in it dropped. `identity.providers.<name>.equivalent_issuers` names
  the inbound issuers whose subjects are the provider's, and
  `templates[].clients` the front ends whose callers a template admits.
- `webhooks.*.auth.jwt {issuer, audience, max_lifetime}`: a webhook start
  a person's short-lived token from an `a2a.inbound_tokens` issuer signs,
  for the webhook's own audience — never the listener's — with a `jti`
  never taken twice, runs as the person the listener's `a2a.principals`
  rules name, through a webhook session of its own. The token's `jti` is a
  durable idempotency marker beside the sender's header key, so a replay
  after a restart is a duplicate whatever header it carries. Only the
  operator's own configuration takes one, directly or through
  `webhooks.default_auth.jwt`: a served document's workflow that would is
  refused at load, and a definition `workflow.create`/`update` would store
  is refused when written and left out when read back. It is a route's
  authentication on a non-loopback `webhooks.listen`.
- Twenty-seven `ema` conformance checks of P3's first part, a mock A2A peer in
  `agentd --internal-mock-xaa` (`peer_auth`, `peer_authorized`), its IdP
  signing any token a check asks for (`/_mock/mint`) and exchanging an
  access token for an MCP server's (`m1b_aud`).
- `agentd-core`: `a2a::inbound::{Inbound, Verified, Refused, For, Scheme,
  check, skill_matches}`; `config::settings::inbound::{InboundIssuer,
  InboundProfile, InboundFlow, TypRule, WebhookJwt}`, `A2a::{resource,
  inbound_tokens}`, `PrincipalMatch::token_iss`, `OAuthGrant::TokenExchange`,
  `Auth::subject`, `WebhookAuth::jwt`; `config::settings::delegation::
  {ExchangeSubject, Provider::equivalent_issuers, Template::clients}`;
  `delegation::{ServerKind, Server::kind, InboundInfo, Code::SubjectExpired,
  WhoKind::Inbound}`; `auth::idjag::{AccessExchange, ExpectAccess,
  check_access_exchange, exchange_access}` and
  `wire::TOKEN_TYPE_ACCESS_TOKEN`; `a2a::tasks::State::AuthRequired`;
  `a2a::oauth::InboundSession` and `Sessions::{inbound_upsert, inbound,
  inbound_list, inbound_revoke}`; `a2a::INBOUND_SID_PREFIX`;
  `a2a::login::SignIns::end_where`; `Resolver::token_principal` is public;
  `mcp::a2a_client::{PeerWait, Follow}`.
- Work nobody is there for (RFC 0044 §7.P3b, `xaa`): a workflow's
  `act_for: {principal, via}` names the person its `schedule`, `loop` and
  `once` firings act for with nobody there — `via: ciba`, each firing
  approved by them on their own device, or `via: standing`, with their
  grant and nobody asked — as their template's `unattended: never | ciba |
  standing` allows. Only the operator's own configuration declares one;
  beside a `webhook`, `stream`, `correlate`, `subscribe`, `signal`, `event`
  or `a2a` start, or a webhook wait, it is refused at load
  (`act_for_trigger_not_allowed`), and `standing` at a `profile: okta` IdP
  needs `allow_against_idp_guidance: true` (`standing_against_idp_guidance`).
  Signing in consents to every `act_for` workflow naming the person, at its
  definition digest then; a firing of another digest, or for a person with
  no usable grant, starts no run (`start.unattended.suspended`,
  `unattended_suspended`) until they sign in again. A firing's work acts
  through an authority of its own that ends with its run — a call on its
  way included, which then mints nothing and is not made — is tainted and
  unattended, and is refused a delegated tool tagged `egress` unless the
  template lists it in `unattended_tools` (`delegation.unattended.refused`);
  every mint it makes is recorded `unattended`, with its `via`. A run its
  work starts — a `workflow` step, `workflow.run`, or a signal or message
  that starts one — is a firing of its own for the same person
  (`start.unattended.carried`), acting for them only where its own
  workflow declares an `act_for` naming them that they consented to; a
  conversation turn the work starts by message acts with no one's grant.
- OpenID CIBA Core 1.0 in poll mode (`identity.providers.<name>.ciba:
  {enabled, request_expiry, per_day}`): a `via: ciba` firing's first
  delegated call at its person's IdP waits while agentd asks them — `scope`
  `openid` alone, an ID token fresh from a refresh as the hint, or the
  `preferred_username` they enrolled with, kept sealed under their personal
  key, where the IdP returns none; agentd's own binding message; the expiry
  as `requested_expiry`, or `request_expiry` under `profile: okta` — and
  polls through `authorization_pending` and `slow_down`. The approval's ID
  token must name the grant's own `iss` and `sub` (`binding_mismatch`
  otherwise) and is the subject of that firing's exchanges alone, in
  memory; its tokens are pooled for the firing alone. A firing asks once at
  a grant — its run's record says so before the request is sent; another
  call it makes while the request waits waits on the same request, and a
  restart asks once more (below) — at most one request per person and
  workflow waits, another firing asking once that wait closes, and at most
  `per_day` (10) a day are sent (`budget_exhausted`); a denial or an expiry
  is `ciba_denied`; a refresh token the IdP issued with an approval is
  revoked when the run ends (`delegation.ciba`), kept sealed until then
  (below).
- `mcp.servers[].auth.on_revoked: ask` (refused at load until now): a
  workflow step whose grant was revoked or expired, or whose run's session
  ended, waits for its person — among their gates, the run's task in
  `auth-required` — for at most `identity.delegation.consent_timeout`, and
  is made again with no message once they enrol again, or once a live
  session of theirs holds a proof of the identity the grant is bound to
  (the run moves to it, `delegation.session.rebound`). A call that waited
  before any rule was consulted meets the operator's rules and the person's
  consent when it is made again. A model's call, and work that read outside
  text or that nobody is there for, fails `revoked` as before
  (`delegation.reenrol`).
- DPoP on a delegated server's authorization-server and MCP legs (RFC 9449,
  `mcp.servers[].auth.dpop: auto | off`): where the server's RFC 9728
  metadata and its authorization server's both advertise ES256 proofs, the
  access token is bound to a key agentd makes in memory — the redemption
  carries a proof, sent once more with a `use_dpop_nonce` nonce, and must
  come back `token_type: DPoP`; each MCP request presents it as `DPoP` with
  a proof of that request, sent once more with the nonce an MCP server's
  `use_dpop_nonce` challenge issues. A server that takes bound tokens alone
  (`dpop_bound_access_tokens_required`) is refused before anything is
  minted where agentd cannot bind one.
- Fourteen `ema` conformance checks of P3's second part, and the mock IdP's
  CIBA (`/bc/authorize` and the poll: `ciba`, `ciba_pending`,
  `ciba_slow_down`, `ciba_expires_in`, `ciba_sub`, `ciba_refresh_token`),
  sign-in recency (`signin_auth_time`), a refresh with no ID token
  (`refresh_id_token`), a slow refresh (`slow_refresh_ms`), and DPoP at its
  authorization server and MCP server (`dpop`, `prm_dpop`, `dpop_required`,
  `dpop_nonce`, `mcp_dpop_nonce`).
- `agentd-core`: `auth::ciba::{Ask, Hint, Started, Polled, authorize,
  poll, binding_message}`; `auth::dpop` (from `companies::dpop`, with
  `TYP` and `ALG`); `auth::idjag::IdpMeta::ciba_endpoint`,
  `RasMeta::dpop`, `Redeemed::dpop`, `wire::USE_DPOP_NONCE`;
  `auth::challenge::ResourceMetadata::{dpop_signing_alg_values_supported,
  dpop_bound_access_tokens_required}`; `config::settings::delegation::
  {Ciba, Unattended, Via, DpopMode, Template::{unattended, unattended_tools,
  allow_against_idp_guidance}, Provider::ciba, document_act_for}`,
  `Auth::dpop`; `delegation::unattended::{ActForDecl, Firing, CibaOutcome}`,
  `Who::firing`, `Person::rule`, `Code::{CibaRequired, CibaDenied,
  UnattendedSuspended}`, `Delegation::{act_fors, firing_ready,
  firing_started, firing_ended, firing_live, firing_at, ciba_asking,
  firings_asking, not_asking, start_ciba, poll_ciba, rebind, step_up_at}`,
  `SessionBook::sessions`, `vault::Grant::{unattended, ciba}`;
  `engine::model::{ActFor, ActForPrincipal, ACT_FOR_STARTS}` and
  `Workflow::act_for`; `engine::run::{Unattended, UNATTENDED_SID_PREFIX,
  HANDED_ON_SID}` and `RunState::unattended`.
- CIBA follow-ups (RFC 0044 §7.P3c, `xaa`). **A restart asks once more:** a
  `via: ciba` firing whose request was waiting on its person, or approved,
  when agentd stopped sends one new request after the restart — the step
  that waited waits on the same gate for it, a later call that finds no
  approval asks — its binding message saying `again`, and nothing of the
  old request (its `auth_req_id`, its approval, the tokens minted with it)
  used; the run's record says so before it is sent (`unattended.asked:
  {<grant>: once | again | refused}`, `delegation.ciba {decision:
  asked_again}`), so a second restart fails the firing closed and a denied
  or expired request is never asked again. **An approval's refresh token
  never outlives its run:** one an IdP issues with an approval is kept
  sealed in the store, as a grant's refresh token is — under `seal_key`, or
  a data key the external signer wraps — while the run lasts, and revoked
  (RFC 7009) and forgotten when it ends; one a crash or a restart left in
  the store is revoked at its IdP and forgotten at the next start's first
  pass, before any CIBA request is sent (`delegation.ciba {left_by:
  restart}`, `delegation.ciba.unforgotten`) — where the external signer or
  the store keeps that pass from finishing, the record stays and the pass
  is tried again, 5 s later and doubling to 5 min, until it finishes, and a
  request made meanwhile fails unsent (`delegation.ciba.unrevoked`); one
  that cannot be kept sealed is revoked at once, and the approval fails
  `signer_unavailable`. **The approval binds the exchange:** in a `via:
  ciba` firing a `grant: token_exchange` server's exchange presents the
  approval's ID token as the subject (`subject_token_type` id_token,
  `delegation.minted {subject: approval}`), never the grant's access token;
  an authorization server that answers `invalid_request` for it fails the
  call `config`, and a `profile: okta` IdP — whose on-behalf-of exchange
  takes an access token alone — is refused before the person is asked.
- Six `ema` conformance checks of those
  (`ema/ciba-firing-asks-once-more-after-a-restart`,
  `ema/ciba-firing-fails-closed-on-a-second-restart`, in place of
  `ema/ciba-firing-fails-closed-on-restart`;
  `ema/ciba-firing-refused-asks-no-more-after-a-restart`,
  `ema/ciba-refresh-token-revoked-after-a-crash`,
  `ema/ciba-refresh-token-revoked-once-the-signer-is-back`,
  `ema/ciba-exchange-binds-to-the-approval`), and the mock IdP's ID-token
  subject on its same-domain exchange (`m1b_id_token_subject`), the ID token
  a CIBA approval answered in its record (`issued_id_token`), and a slow
  revocation (`slow_revoke_ms`).
- `agentd-core`: `delegation::vault::{Approval, Unopened}` and
  `Vault::{keep_approval, approvals, open_approval, forget_approval}`;
  `Delegation::{revoke_left_approvals, sweep_left_approvals,
  firing_asked}`; `engine::run::Asked`;
  `auth::idjag::AccessExchange::subject_token_type`.
  **Breaking:** `engine::run::Unattended::asked` is a map of grant to
  `Asked`, and `Delegation::firing_started` takes one.
- Paying for an HTTP resource with x402 v2 (RFC 0049 unit 1, under ADR
  0003), behind the new cargo feature `x402`, in the release binaries (see
  Changed). An `http` step with `payment: {wallet, max, approve?}`, in a
  workflow of the operator's own configuration, reads a `402`'s
  `PAYMENT-REQUIRED`, takes the first `exact` entry on an EVM chain with the
  `eip3009` transfer method and the `authorization` flow that the step's
  `max` and `security.payments` allow, signs an EIP-3009
  `TransferWithAuthorization` as EIP-712 typed data (secp256k1, RFC 6979,
  low `s`, a random 32-byte nonce, valid from 30 s before now for the
  server's `maxTimeoutSeconds` or `max_validity`, whichever is shorter) and
  sends the same request once more with `PAYMENT-SIGNATURE`; the
  `PAYMENT-RESPONSE` is read into the step's output as `payment` and into
  the audit chain. A `402` that names another resource than the URL asked
  is refused unsent (`resource_mismatch`), and no redirect is followed. A
  step without `payment` answered `402` fails as before, its error saying
  the server asks to be paid and, with `x402`, its output holding the
  request as `payment_required`. The field is literal: a template in it is
  refused at load, and so is an instruction document's workflow with a
  paying step; a definition `workflow.create` or `workflow.update` stored
  fails the step unpaid. No tool a model calls pays.
- `security.payments`, the spend policy every payment is held to,
  operator-only and restart-only: wallets, each a sealed key file
  (`key_file`, the key sealed under AES-256-GCM with `seal_key`, a single
  `{{secret-file:…}}` reference, bound to the wallet and its address, opened
  for each signature and wiped after) or a key of the external signer
  (`key_custody: external`); assets by CAIP-19 id with their `decimals`;
  payees by address, held to EIP-55; caps `per_payment`, `per_run`,
  `per_day` and `per_payee` in whole units read exactly into atomic units,
  counted over every payment that left agentd or may have, and a refused
  one until its authorization expires; `approve_above`; `approver`
  (`operator`, or one principal id); `approval_timeout` (1h);
  `ask_when_tainted` (true); `max_validity` (5m). It needs
  `observability.audit.chain` and a store that outlives the process. A
  payment outside the policy is refused unsent naming every entry's every
  reason (`payment.refused`, and a `refused` record in the chain).
- The approver's gate: a payment above an asset's `approve_above`, of a
  step that says `approve: true`, or — with `ask_when_tainted` — of work
  that has read outside text or that a model asked for, waits on an A2A
  task of the approver's own, marked as agentd's security gate, its text
  agentd's and the request and the server's description quoted and escaped
  on one line. Only the approver's `approve` or `decline` answers it;
  anyone else, an operator included, is refused and the gate stays open,
  and no judge answers it. Unanswered within `approval_timeout` it
  declines; the policy is checked again when an approval lands; a restart
  ends the waiting step, nothing paid (`interrupted` in the audit chain).
  With no A2A listener such a payment is refused unsent (`no_approver`),
  and the load warns.
- The payment ledger, in the store (`payment/ledger/<request>.<attempt>`):
  each payment is `sending` on the disk before the signed request leaves,
  then `settled`, `refused`, `unknown` or `unsent`; a restart reads a
  `sending` record as `unknown` (`payment.ledger.restored`, and an
  `unknown` record in the audit chain). A step whose request settled, or
  whose payment's outcome is unknown — no answer, a timeout, a 5xx,
  `settlement_pending`, a success with no `PAYMENT-RESPONSE` — is never
  paid again: a `retry:`, a replay or a restart fails it (`payment_made`,
  `payment_unknown`) before anything is sent. Every step of a payment is a
  `payment` record in the audit chain, flushed before the payment goes on;
  one the chain cannot take refuses the payment. The `payment` event
  family: `payment.required`, `.refused`, `.asked`, `.approved`,
  `.declined`, `.interrupted`, `.sent`, `.settled`, `.failed`, `.unknown`,
  `.ledger.restored`, `.ledger.swept`, `.wallet`, `.signer.unavailable`;
  none carries a signature or a key.
- x402 on Solana (RFC 0049 §10): the `exact` scheme's SPL transfer, for the
  same steps under the same policy, ledger, gate and audit. A wallet with
  `chain: solana` is an Ed25519 key — its seed sealed in its key file as an
  EVM key is, or held by the external signer — and pays assets
  `solana:<genesis hash prefix>/token:<mint>` (`token_program: spl-token`,
  the default, or `token-2022`) to payees by base58 address. agentd builds
  the binding's version-0 transaction — SetComputeUnitLimit 20 000,
  SetComputeUnitPrice 1, `TransferChecked` from the wallet's associated
  token account to `payTo`'s, a Memo of `extra.memo` or 16 random bytes —
  with the server's `extra.feePayer` as fee payer and in no instruction,
  reads it back before it signs, verifies the signature under the wallet's
  address, and leaves the fee payer's signature to the sponsor. A blockhash
  comes from `extra.recentBlockhash`, else from `getLatestBlockhash` at the
  network's `security.payments.rpc` endpoint (`https://`, or `http://` to
  this host); with neither, the entry is passed over. A refused transfer
  counts against the caps for 300 s, and its record's nonce is the memo.
  No crate is added: Ed25519 is `ring`'s; base58 and the curve check of
  associated token accounts are by hand. The external signer gains
  `sign_solana_transaction {key, message}` → `{sig}` and answers an
  Ed25519 key's `public_key` `EdDSA`; the reference signer signs only that
  transfer, for its mints, payees and maximum. The mock x402 server offers
  and settles Solana entries as a sponsor does, and answers
  `getLatestBlockhash` at `/_mock/rpc`.
- `mcp.tool`, `a2a.send` and `a2a.delegate` steps pay with x402 within
  `security.payments`, as an `http` step does (the `x402` feature, RFC 0049
  §7.1, §7.2): `payment: {wallet, max, approve?}`. An `mcp.tool` step pays a
  tool result that asks to be paid — `isError` with a `PaymentRequired` for
  `mcp://tool/<tool>` — by making the call once more with the same
  arguments and `_meta` and the payment in `_meta["x402/payment"]`, and
  reads the settlement from the result's `_meta["x402/payment-response"]`.
  A paying call is never made an MCP task: `detach` and `input` are refused
  beside `payment`, and a delegated server's call is never paid. An
  `a2a.send` or `a2a.delegate` step activates the a2a-x402 extension in
  `A2A-Extensions`, answers a peer's task that asks to be paid with the
  payment, on the connection that asked, and follows the task until its
  receipt (a send) or its end (a delegation), asking for none of the task's
  history once it pays; the task it keeps has every `x402.payment.payload`
  taken out, so a peer that hands the payment message back puts no signed
  payment in the output or the log. The approver's question quotes the
  peer's task id, or the tool's name. A paying step's output is `{result,
  payment}`. Each transport hands its payment request to
  `Runtime::pay_for` as a `PaidCall`, so the policy, the approver's gate,
  the ledger, the audit records and both chain families are the `http`
  step's: such a payment is made at most once, and one whose outcome is
  unknown never again.
- A step with no `payment` field fails at once on a tool or a peer that asks
  to be paid, saying so: an `a2a.delegate` step no longer follows such a
  task until its `timeout`, and a peer whose card requires a2a-x402 is
  refused before anything is sent to it.
- An `a2a.send` or `a2a.delegate` step that will not pay a peer that asked
  through a2a-x402 — the policy refuses the payment, the approver declines
  it or does not answer in time, or the step went another way — answers on
  the peer's task with a message whose metadata is
  `x402.payment.status: payment-rejected` and nothing else (a2a-x402 v0.2
  §5.4), on the connection that asked, so the peer ends the task. It is
  never sent while a payment of the step's request is out, settled or of
  unknown outcome, nor for a payment that could not be recorded (the ledger
  or the audit chain did not keep its record), signed or sent, nor when no
  gate could be opened to ask the approver.
  It goes off the loop, within the step's `timeout` and 10 s, and an idle
  exit waits for it; a `payment.rejected` line says whether the peer took
  it. `PaidCall` gains `rejects` and `reject`, and `agentd-core` gains
  `mcp::a2a_client::PaidPeer::reject` and `a2a::x402::{PAYMENT_REJECTED,
  rejected}`.
- The mock MCP server's `mock.paid` tool (debug and `internal-mocks` builds
  with `x402`) asks to be paid, verifies a payment as a resource server
  does, and settles, refuses, fails, stalls or answers `settlement_pending`
  as the call says.
- `agentd-core`: `mcp::x402` and `a2a::x402`, where x402 rides on each;
  `a2a::peer::{send_message_params_on_task,
  get_task_params_without_history}`; `mcp::a2a_client::{send_paying,
  delegate_paying, Paying, PaidPeer, PaidAnswer, Reached}`;
  `payments::x402::Settlement::from_value`; and, in debug and
  `internal-mocks` builds, `payments::mock::verify`, the EVM check the mock
  x402 server, `mock.paid` and the e2e suite's charging peer share.
- `agentd --print-wallet-address <wallet>` prints a wallet's address, making
  its sealed key file `0600` when it is absent, or asking the external
  signer. The start is refused when a key file is a symlink, another user
  owns it or can read it, or it does not open to its address. The key file,
  the seal key and the signer's socket are supervisor-only paths under
  Landlock, beside the store root.
- The external signer protocol: `public_key` answers a wallet key `ES256K`
  with its secp256k1 JWK (RFC 8812), and a new op, `sign_typed_data {key,
  typed_data}` → `{sig}`, signs EIP-712 typed data whole, so the signer
  computes the digest from what it read. The reference signer
  (`--internal-mock-signer`, now in `x402` builds too) takes wallet keys
  `{"alg": "ES256K", "assets", "payees", "max_value", "max_validity"}` and
  signs only an EIP-3009 authorization of exactly that shape, for a
  configured token, from its own address, within its bounds. agentd
  recovers every signature to the wallet's address before it sends it.
- A mock x402 resource server, the hidden `--internal-mock-x402` mode of
  debug and `internal-mocks` builds with `x402`: it answers `402` with a
  `PAYMENT-REQUIRED`, recovers the signer of each `PAYMENT-SIGNATURE` and
  holds it to what it offered, answers x402's error codes, and settles,
  refuses, stalls, answers `settlement_pending`, no settlement, a 500 or a
  garbled one, or names another resource, as steered.
- The `payments` conformance family (seven checks, each quoting the x402 or
  ADR 0003 sentence it proves), `x402_e2e` and `x402_transports_e2e` end
  to end, the CI rows `--features x402` and `--features x402,a2a`, and the
  guide [Pay for things with x402](docs/pay-with-x402.md); agentd.dev's
  strip lists x402 v2.
- Eight more `payments` conformance checks, each quoting the x402,
  a2a-x402 or ADR 0003 sentence it proves: on Solana, an `exact` transfer
  within the policy that the sponsor verifies, and refusals unsent; over
  MCP, the payment in `_meta["x402/payment"]` and the settlement read
  back, refusals unsent, the approver alone answering above the threshold,
  and an unknown outcome never paid again; over A2A, a peer's task paid on
  that task, and `payment-rejected` when agentd will not pay — against a
  charging A2A peer written in the suite, which settles through the mock
  x402 server.
- [Human in the loop](docs/human-in-the-loop.md) has a section on payment
  approvals: who is asked, the gate's text, how to answer, the timeout, and
  that a payment a model asked for goes to the approver.
- `agentd-core`: `payments::{caip, eip712, evm, ledger, policy, scheme,
  wallet, x402, svm, ed25519, base58, mock, svm_mock}` and `Payments`; `payments::scheme::Family`, the one
  place that tells chain families apart;
  `sec::signer::Signer::{sign_typed_data, sign_solana_transaction}`;
  `config::settings::payments::{Payments, StepPayment, PAYING_KINDS}`.
  `x402` adds the RustCrypto crates `k256` (secp256k1 ECDSA, `ecdsa` alone)
  and `sha3` (Keccak-256), optional and enabled by `x402` alone, with their
  28 dependencies; none is in the release graph.
- `agentd-core`: `config::settings::McpServer::{untagged, counted_tags}`,
  the one rule for what an MCP server counts as, and `sec::scope::TRUSTED`.
- `agentd --build-info`: how the binary was built, as one JSON object —
  `name`, `version`, `revision`, `source_modified`, `features` (every cargo
  feature compiled in, the ones another implies included, sorted),
  `target`, `profile`, `rustc` and `builder`. The revision, whether the
  source was modified and the builder are what the build was given in
  `AGENTD_REVISION`, `AGENTD_SOURCE_MODIFIED` (`true` or `false`; any other
  value fails the build) and `AGENTD_BUILDER`, and `null` without them. It
  reads no configuration, like `--version`. `agentd-core`:
  `Ask::BuildInfo`, which the binary answers, since only it knows its
  features.
- The builder image, `ghcr.io/agentd-dev/agentd-builder`, tagged as the
  image is, signed with cosign and SBOM-attested: the source of the release
  with every dependency vendored, on `rust:1.96-alpine` pinned by digest,
  CI's cargo-deny with a snapshot of the RustSec advisory database, and
  `agentd-build`, which builds agentd offline with an allow-listed set of
  cargo features: `agentd-build --features LIST [--no-default-features]
  [--allow FEATURE]… [--check-config FILE]… [--expect-features LIST]
  [--out DIR]`. Before it compiles, it refuses a feature its features file
  (`/etc/agentd-build/features`, `name<TAB>tier<TAB>reason`) does not offer,
  `internal-mocks`, and `exec` without `--allow exec`, and it warns when the
  features, with what each implies, are not a set CI tests, naming the
  nearest one. It then builds with `--release --locked --offline`, judges
  the build's own dependency graph with `cargo deny`, checks that the
  binary's `--build-info` lists the features asked for, validates each
  `--check-config` against the binary, and writes `DIR/agentd`,
  `DIR/build-info.json` and the `LABEL` line for the image that carries it.
  Given the configuration whose workflows the binary will run,
  `--check-config` refuses a build that lacks what a node needs: a CEL
  `when` guard without `cel`, a cron schedule without `cron`, a webhook
  start without `a2a`. `agentd-build --list` shows what it offers and the
  sets CI tests. A
  builder made `FROM agentd-builder` with a narrower features file offers
  less: a feature it leaves out cannot come in through one that implies it.
  The official image is built by the same `agentd-build`, in the
  `Dockerfile`'s `build` stage, `FROM` the `builder` stage, and the release
  builds it `FROM` the builder it publishes, by digest. A build in a builder
  reports the release and commit the builder was told (`VERSION` and
  `REVISION`, which the release passes); a builder built from a checkout is
  told neither, and a build in it reports `revision`, `source_modified` and
  `builder` as `null`.
- A release publishes nothing before `ci.yml`'s `cargo deny` job passes
  again, at tag time, and publishes to crates.io only after the binaries,
  the builder and the image are out. The builder's `cargo deny` reads the
  advisory database as it is when the builder is built, so an advisory
  published since CI last ran refuses the tag before anything is published,
  rather than leaving crates on crates.io for a release with no image.
- The image's `dev.agentd.features` label: the features `agentd
  --build-info` reports, so a registry says what an image can do without
  running it. The `Dockerfile` takes it as `BUILD_INFO_FEATURES`, and the
  build refuses, before it compiles, a value that is not what the binary
  will report for `FEATURES`.
- The guide [Build your own agentd](docs/build-your-own.md): when the
  release binaries are enough, the features a configuration and its
  workflows need, a `Dockerfile` `FROM` the builder image that checks the
  configuration it will run, `agentd-build` and its tiers, checking a build
  (`--build-info`, the label, a turn as PID 1, cosign), and the other ways —
  the repository's `Dockerfile` by URL, `cargo install`, a checkout,
  embedding — compared. The note scan of `release_matrix.rs` reads
  `web/public/llms.txt` and the Agent Skill as well.

**Changed.**

- The instruction registry's consumer-binding tools are called by their
  current names, `instructions_bindings_create` and
  `instructions_bindings_report` (instruction.md renamed them from
  `instructions.bindings.*`), so agentd is listed again among an
  instruction's consumers.
- The release binaries and the image carry `companies`, `xaa` and `x402`
  (the user's decision): `release.yml`'s `FEATURES`, the `Dockerfile`'s
  default, `deny.toml`'s graph and the CI row of the release set name all
  three. Each does nothing until configured — `companies` without a
  `companies` entry or `security.companies`, `xaa`
  without `identity.*` (and a delegated server without
  `security.experimental.id_jag: true`), `x402` without
  `security.payments` — and given a configuration that uses none of them, a
  release binary serves the same agent card, logs the same lines and writes
  the same files as one without them. `x402` brings `k256`, `sha3` and 28
  RustCrypto crates under them: the release graph is 193 crates, 163
  before, and the three make the x86_64 binary 1.8 MiB larger (a local
  build of the release profile). A configuration that declares a Company is
  told at load, in one `config.warning`, that the support tracks the
  Personal Agent Protocol draft pinned at `95fcbf2`. agentd.dev's standards
  strip marks none of them a preview any more: the Personal Agent Protocol
  and ID-JAG are drafts, and DPoP, token exchange, CIBA, Enterprise-Managed
  Authorization, x402 and a company's OpenAPI operations are listed without
  a mark.
- Each release tarball holds `LICENSE` and `NOTICE` beside `agentd`, and
  the image carries the two under `/usr/share/doc/agentd/`, copied from the
  source its binary was built from. `NOTICE` carries the CC BY 4.0
  attribution for the instruction.md registries every binary embeds through
  `instruction-md`. `builder_image.rs` holds `release.yml`'s packaging and
  the `Dockerfile`'s runtime stage to both files.
- **Breaking:** `agentd-mcp`'s `wire::CallToolResult` has a field `meta`,
  the result's `_meta` as the server sent it: x402 over MCP reads a
  payment's settlement there (RFC 0049 §7.1). The struct is not
  `#[non_exhaustive]`, so a struct literal of it names `meta` too.
- **Breaking:** a child's environment is an allow-list (RFC 0044 §7.1). A
  turn worker, subagent, think child or instance is started with the
  baseline (`PATH`, `HOME`, `TMPDIR`, `TZ`, `LANG`, `AGENTD_CRED_DIR`,
  `RUST_LOG`, `NO_PROXY`, `XDG_*`, `LC_*`, `SSL_CERT_*`, `OTEL_*`,
  `*_PROXY`), each `{{secret:NAME}}` its own connections reference (text in
  its conversation that spells one brings nothing), `AWS_*` with the `aws`
  sources' endpoint overrides when an `aws` credential is routed to it, the
  `AGENTD_INTELLIGENCE_TOKEN*` credentials a worker reads itself for the
  top-level connection's endpoints, an instance's intelligence configuration
  variables, and `spawn.env_passthrough` — and nothing else of the parent's
  environment, which a child used to inherit whole. A variable a child read
  outside that set — one a tool's process or a library reads by convention
  — goes in `spawn.env_passthrough`.
- **Breaking:** an instance-tier template spawn whose param value spells a
  secret reference (`{{secret:…}}` or `{{secret-file:…}}`) is refused: folded
  into the child's configuration, it would have the child resolve a
  credential, and be started with its variable, at the caller's choice. A
  template that needs a credential references it in its own text.
- **Breaking:** where the configuration holds a supervisor-only key, a
  child or an `exec` command cannot create or remove an entry directly in a
  directory on the way to the file store, a supervisor-only key file, the
  external signer's socket or the audit chain (the Landlock domain grants
  nothing there), and is started with `no_new_privs`. Keep those paths in
  directories of their own, not in `/tmp`.
- Under `key_custody: external` the grants are listed at start from their
  metadata, unopened, so a signer down at start loses none; under a local
  key a grant that does not open is still left out at start.
- **Breaking:** the person's consent rules read the taint engine (RFC 0044
  P2b). Any `egress` call — delegated or agentd's own — asks when the work
  is tainted and holds delegated data (`rule:
  egress_from_tainted_work_holding_delegated_data`, formerly
  `egress_holding_delegated_data`, which asked whenever the work held
  delegated data); a delegated `sensitive` or `egress` call asks from
  tainted work (`delegated_call_from_tainted_work`); every delegated
  `egress` call asks (`delegated_egress`). A delegated `sensitive` call that
  is not `egress`, from work that read no outside text, no longer asks;
  neither does agentd's own egress after a read from a `trusted_output`
  server alone.
- **Breaking:** where a delegation is declared, every `egress` MCP tool of a
  turn or a subagent is served by the supervisor, as a policy-gated tool
  is: one round trip, so the consent rule sees the call.
- **Breaking:** a message on an A2A task whose work waits on the person's
  consent gate is refused (`invalid params`), whoever sends it; the gate
  stays open.
- **Breaking:** the reference signer's `idp` and `ras` keys sign nothing
  until the `keys` knob gives each its `audiences`.
- **Breaking:** an instance child reaches its parent only over the channel
  its parent handed it, as `instance:<handle>`: its composed configuration
  no longer carries a `parent` peer with the parent's bearer, and a child
  never reaches its parent as the operator. A child's machinery that called
  any of its parent's ops but its two reports is refused now: send what the
  parent needs as `_instance.emit` on a mirrored stream, or as its result.
  An instance-tier spawn is no longer refused for want of a parent
  credential.
- **Breaking:** `delegation.enrol`, `delegation.list`, `delegation.approve`
  and `delegation.deny` are open to any named caller and decided by who the
  caller is — a person enrols themself, lists their own grants and gates,
  and answers their own gates; an operator lists everything. They were the
  operator's floor; a client that offered them to operators alone reads
  `params.ops` again.
- **Breaking:** a template's `principals.source` is `operator`, `oidc` or
  `device`, and required; `oidc` needs an `a2a.login` at the template's IdP
  and `device` the device grant; `x509` (P2's second part) and `bearer`
  (`principal_not_delegable`) are refused by name. Several per-person
  operators load beside each other.
- **Breaking:** an `insufficient_user_authentication` from the IdP waits on
  a sign-in gate — a start link for a display session's work, the IdP's
  device grant for a per-person operator's where the provider's
  `sign_in.grants` offers it — rather than failing the call `step_up`; it
  still fails `step_up` where neither is offered.
- **Breaking:** a revoked grant's calls fail `revoked`, no longer
  `not_enrolled`, for as long as the tombstone register keeps the
  revocation — a restart and a store restored from before it included —
  whoever revoked it: the person, an operator, a reload,
  `--delegation-forget` or a dead liveness probe.
- **Breaking:** `delegated_egress` asks at the first use per run — or
  conversation, or subagent — and tool, not at every call; an approval of
  it is kept in memory, so a restart asks again. The person's rules are
  held in this order, after every rule of the operator's:
  `egress_from_tainted_work_holding_delegated_data`,
  `delegated_call_from_tainted_work`, `exec_holding_delegated_data`,
  `document_sourced_delegated_egress`, `delegated_egress`.
- **Breaking:** a person's own start of their run, and their own message
  in it, no longer taint it: a delegated `sensitive` call the person's own
  run makes before it reads outside text goes ahead unasked. A per-person
  operator who holds a grant is held the same way, so their message,
  signal or run start now taints any work that does not act with their
  grant — another person's run it reaches, a subagent that does not
  inherit — where an operator's text tainted nothing; the bare operator's
  still taints nothing.
- **Breaking:** work acting with a person's grant is refused an agent-mode
  MCP server tagged `sensitive` or `egress` (`mode_mixing`) unless their
  template's `agent_mode_servers` lists it.
- **Breaking:** a delegation several people can hold grants under — more
  than one pinned person or device name, `a2a.login`, or
  `device_first_binding` — is refused at load on a kernel without Landlock,
  unless workers run as a `spawn.uid` every supervisor-only path is closed
  to.
- **Breaking:** `security.policies[].to` is an addressee or `principal`, and
  `Policy::to` and `Verdict::to` are `Option<PolicyTo>` in `agentd-core`.
- `security.exec.enabled` beside a delegation's keys is no longer refused
  outright: it loads under the isolation set above, and the refusal
  otherwise names what is missing.
- `--delegation-list` shows a gate's arguments, its text and its binding
  only to the person who answers it; anyone else sees its id, tool, server,
  principal and deadline. The `delegation.consent` log line carries a
  gate's arguments only under `observability.log_content`, and an audit
  record of a decision its content only sealed.
- A conversation keeps, of a run's or a child's result it reads back whole,
  the delegated data and the taint as well as the Companies; a message a run
  or a child sends hands the same to whatever takes it.
- A Company store whose external signer does not answer is
  `company.signer.unavailable`, and `company.user_id.reset` refuses rather
  than start the User over; `company.seal_key.mismatch` is a key, or a
  custody, that opens nothing.
- `agentd --internal-mock-signer` is served in a debug or `internal-mocks`
  build with the `companies` feature, as with `xaa`.

- A login is cached with the authorization server it was made at — the
  block's `issuer`, the one RFC 9728 found, or else the block's
  `token_url` — and is not presented, renewed or revoked under a block whose
  server is another: requests fail naming the `--login` that fixes it. A
  record that names no server is presented nowhere.
- A confidential `oauth2` client authenticates at the device authorization
  endpoint as it does at the token endpoint (RFC 8628 §3.1), with its
  `client_secret` or a `private_key_jwt` assertion.
- A `client_credentials` grant's token is fetched with the block's client
  authentication, and its `audience` is sent with the request. It is
  fetched again a minute before it expires, or halfway through a lifetime
  shorter than two minutes.
- `security.companies.client.id` is held to the Client ID Metadata
  Document's rules on a client identifier URL, and the Companies' client
  identity is built by `auth::client_metadata`, as `security.client`'s is.
- A company entry's `interfaces` take `agent` and `openapi`, which load
  refused while only a Company's MCP servers were used.
- A Company's `user_requested` event asks the User whether to talk with it
  directly when they can be asked, and is answered in the conversation that
  the User is not available only when they cannot. A conversation's reader
  hands on `direct_opened` and `direct_closed` events too, to the model and
  the stream `company.<name>`.
- The credentialed HTTP helper (`auth::http`) makes the TLS handshake before
  it writes a request, so a server it cannot reach over TLS has been sent
  nothing, and says so (`Failure::Unsent`).
- `agentd-mcp`: a `RequestSigner`'s `on_response` is also shown a `429` or
  `503` that carries `Retry-After`, so a signer can hold every request its
  credential serves (the transport's own per-socket wait is unchanged).
  `McpClient::call_tool_reaching` (and `RmcpClient::call_tool_reaching`) say
  of a failed `tools/call` how far it got (`client::Reach`: unsent, unsigned,
  unanswered, answered with a status, or answered with a result that could
  not be read), from the transport — an error the transport made up, and a
  JSON-RPC error that came with a failing status, carry a mark only this
  process can write.
- `subagent.kill` ends a child inside a model call or an MCP tool call,
  within about 7 seconds. The kill only sent a cancel, which a child reads
  before its next step: one in a long call ran on, and spent, until the call
  returned, and a result it reported then completed the record it had been
  killed in. A child the cancel has not stopped 5 seconds after the kill is
  now sent `SIGTERM` to its process group, and `SIGKILL` 2 seconds later,
  each logged as `subagent.kill.escalated`; one that stops on the cancel is
  never signalled. The record stays `cancelled`, with the kill's reason as
  its error, however the child ends.
- A daemon's instruction is its policy, not a task it runs at startup. With
  no workflow and no prompt, an instruction became the workflow `main`
  (`once → agent → finish`) whatever the instance, so a daemon — one with an
  A2A listener, as `agentd tui` and `agentd ui` need, or with
  `lifecycle.run_until: drained` — ran it when it started: a model turn
  nobody asked for, which spent tokens, could call tools and left a run in
  status, on every start with a memory store and once per state directory
  with a file store. A job keeps that workflow. A daemon runs nothing until
  work reaches it, and `--effective-config` shows it no generated workflow.
  Work at startup is said: `agent.prompt`, delivered into the root
  conversation at every start, or a workflow with a `once` start. An
  instance-tier subagent child is a daemon too, since its parent gives it an
  A2A listener: a template whose machinery declares no workflow no longer
  runs its prose when the child spawns. The prose is the child's policy, and
  work at spawn is a `:::!workflow` with a `once` start, or a first message,
  such as `subagent.send` or an `a2a.send` step.
- `lifecycle.run_until: drained` on an instance nothing can give work to —
  no `a2a.listen`, no workflow and no `agent.prompt` — is refused at load.
  It loaded and waited for ever. A webhook listener or a `goal` does not
  count on its own, since each only starts workflows, and nor does a
  workflow the agent created at runtime: the load cannot see the store.
- `agentd-mcp`: `http::RequestSigner::sign` returns
  `Result<Vec<(String, String)>, String>`. An empty vec still sends the
  request unsigned on purpose; an `Err` is a credential the signer cannot
  produce, and the transport fails the request without sending it, with the
  new `HttpError::Credential` carrying the cause. Every signer had only
  "send nothing" to say when its credential failed. A breaking change to the
  crate's public API.
- `agentd-core`: `auth::device::TokenSource::new` takes the endpoints (an
  `auth::device::Endpoints`, discovered at the first request that needs
  them), the login target and the cache directory;
  `mcp::oauth::OAuthBearerSigner::new` takes the target it reports under;
  `intel::client::IntelError` has `Credential`, `IntelClient` has
  `with_credential_error`, `subagent::protocol::IntelConfig` has
  `credential_error`, and `subagent::protocol::AgentMsg` has `Credential`.
- A credential that cannot be produced is logged once, not once a request:
  `auth.unavailable` (warn) names the target and the cause when its requests
  start failing, then at most once a minute while they keep failing, and
  `auth.recovered` (info) says when one succeeds again, as
  `otel.export.failed` and `otel.export.recovered` do for a collector. The
  supervisor writes them for the whole process tree: a turn worker or
  subagent hands what its credentials do up to it, so a credential every
  turn fails on is one line a minute, not one a turn. An unreadable
  `intelligence.token_file` is one: `intel.token_file.error`, which was
  written on every call and let the call go out with no token, is gone.
- An `issuer` is asked for its endpoints by the first request that needs
  them, and by each later one until it answers, not when the connection is
  built; an `aws` `source: env` reads its keys at each request. A login made
  while the daemon runs is read at the next request that has no usable
  token.
- An AAuth-signed request whose agent token cannot be produced fails
  unsent, as a request with any other credential does: the Agent Provider
  does not answer or its metadata is not verified, or it will not enroll the
  key or issue a token. It went out unsigned. The failure is logged as
  `auth.unavailable` and `auth.recovered` under the target `aauth`. Model
  calls and A2A calls are signed whenever an identity is configured, so with
  no agent token held they fail too, and a model call that fails this way is
  not failed over. A request that presents a user-scoped auth token (Case C)
  needs no agent token, and is still signed while the provider is down. The
  A2A links between a parent and its instance child are not signed at all:
  an instance child's reports to its `parent` peer, and the parent's
  `subagent.send` and `a2a.send` to the child. agentd's listener checks no
  AAuth signature, and the socket's peer credential or the composed bearer
  names the caller, so a sync instance spawn does not wait on the provider.
- The daemon refreshes its agent token in the background before it is due:
  five minutes before, or half-way through the life of a token that lives
  less than ten minutes. A refresh that fails is tried again 30 seconds
  later. Requests that find no token at once share one fetch, and its
  failure.
- The daemon verifies its Agent Provider, enrolls the key and fetches the
  first agent token when it starts, before it dials anything else.
  Enrollment waited for the first signed request. A provider that does not
  answer does not stop the start: the requests that need it fail, unsent,
  until it answers, and each asks it again.
- `agentd-core`: `subagent::protocol::SpawnPayload::aauth` is an
  `AAuthHandoff` (with `AAuthKey`, `HandedToken` and `HandedServer`), not
  `config::AAuthSettings`, which no longer derives `Serialize` or
  `Deserialize` and has a `create_key` field. `AgentMsg::AAuthToken` hands a
  token a child earned up to the supervisor, and
  `mcp::a2a_client::PeerAuth::tree` marks a link of the tree's own.
  `aauth::ApdClient::token` verifies the provider's metadata before its
  first enrollment; `aauth::AgentKey::load` reads a key without creating
  one, `aauth::AAuthClient::with_key_file` names the file a key came from,
  and `aauth::MetadataError` says why metadata was not accepted.
- Authorization-server discovery asks for the RFC 8414 document before the
  OpenID Connect one, with the well-known suffix inserted before the
  issuer's path (`https://sso.example/.well-known/oauth-authorization-server/tenant`),
  then OIDC's inserted and appended forms. It asked for OIDC's appended form
  first and RFC 8414's appended form second, so an issuer with a path was
  looked up at the wrong RFC 8414 URL. The document's `issuer` must equal
  the configured `issuer` byte for byte: an authorization server whose
  metadata names another issuer, or none, is refused until it is fixed or
  its endpoints are pinned. Metadata that does not match was never safe to
  use; it is how a mix-up points a client at another server's endpoints.
- RFC 9728 protected-resource discovery asks the path-inserted URL
  (`https://mcp.example/.well-known/oauth-protected-resource/mcp`) before
  the root one. It asked only the root.
- A refreshed token is written to the login cache before it is used, the
  rotated refresh token with it, and a refresh response that carries no
  refresh token keeps the old one. A refresh was kept in memory only, and
  one without a refresh token dropped it, so a restart lost a rotated token
  and renewed with a spent one, and a server that does not rotate left
  nothing to renew from once the access token expired. Every process of the
  tree renews from the token the cache holds, under a lock on the target's
  entry there (an advisory `flock` on a `.lock` file beside it), so the
  processes and connections that find the token due at once renew it once:
  the rest wait and take what the first wrote back, where each presenting
  the same refresh token would have a server that rotates refuse all but
  one, or end the grant as stolen. `--login` and `--logout` take the same
  lock. The file is replaced whole, through a `0600` temp file renamed over
  it, so a reader never sees part of one and a crash or a full disk
  mid-write leaves the old. A write that fails leaves the refresh unused,
  and requests fail, naming the cause, until it succeeds. A process whose
  login `--logout` removed stops at its next renewal: it fails its
  requests, naming the login, and writes nothing back. It renewed in memory
  from the refresh token it held, so a running daemon outlived a logout.
- `agentd --logout <target>` deletes the cached credential here and then
  revokes it at the authorization server when its metadata lists a
  `revocation_endpoint` (RFC 7009) — the refresh token, else the access
  token. It only deleted the local file, and the token kept working at the
  server. The delete comes first, so a logout cut short by a server that
  does not answer, or by Ctrl-C, has still removed it. A revocation that
  fails is reported, and the logout exits 2 saying the token stays good at
  the server until it expires.
- A browser login checks the redirect's `iss` (RFC 9207): one naming
  another issuer than the one the request went to is refused as a mix-up,
  and one with none is refused when the server's metadata declares
  `authorization_response_iss_parameter_supported`. The code of a refused
  redirect is never exchanged.
- A browser login's `state` and PKCE verifier come from the kernel's random
  source with no fallback: a host that cannot read it fails the login. They
  fell back to a mix of the clock and the pid, which an attacker can guess.
- The MCP transport shows the request signer every `403`, as it does a
  `401` and a `202`, with the `WWW-Authenticate`, `DPoP-Nonce` and
  `Retry-After` the server sent, and the signer may renew and retry. A
  `401` or `403` whose challenge names an error is a typed error that says
  it: `HTTP 403: insufficient_scope (needs scope "…")`, `sign_in_required`,
  `invalid_token`. It was `HTTP 403`, and the signer never saw a `403`.
- agentd honours `Retry-After` where it is the client. An MCP server that
  answers `429` or `503` with one is sent nothing more — no call, no
  handshake, no notification stream, no re-dial — until the wait is over;
  a request in that time fails at once, unsent. A model endpoint's wait of
  up to 30 seconds is waited out before the in-place retry (it retried after
  250 and 500 ms), and a longer one ends the retry and takes the endpoint
  out of rotation for it, so another serves meanwhile; a run's deadline
  still bounds every wait. A token endpoint's stops further refreshes until
  it passes, and a device login's next poll waits it out. A server's wait
  is cut to five minutes, so a wrong one cannot take a server out of a
  long-lived daemon.
- `agentd-mcp`: `http::AuthResponse` has `www_authenticate`, `dpop_nonce`
  and `retry_after`; `http::HttpError` has `Refused(http::Challenge)` and
  `RetryAfter { status, wait, sent }`; `http::Challenge::parse` reads a
  `WWW-Authenticate` value. A breaking change to the crate's public API.
- Acting at Companies (the `companies` preview, RFC 0047 P5b): a sign-in
  signs in to an account's own Session, a new one for an account not held
  yet, never the signed-out Session; signing out of the last account held
  leaves its Session going on signed out, as the signed-out Session from
  then on, and the Session of one signed out of while others are held is no
  longer used. The sign-in gate's text and the sign-in and sign-out
  answers name the account by its label (`Signed in at shop, as the account
  "default", for …`; `Signed out of the account "default" at shop: …`), the
  sign-out answer carries `account`, and `agent_company_signed_in` is by
  `company` and `account`. An Account Token kept by a build from before
  labels is under the earlier record id and is not read: sign the User in
  again after upgrading. Conversations and operations kept before carry no
  account and are taken as begun, or proposed, signed out.
- Skills come only from the MCP Skills extension and from `SKILL.md`
  folders (RFC 0051), a breaking change. A server's prompts and its
  resources whose URI starts with `skill://` or whose MIME type is
  `text/x-skill+markdown` are not skills; prompts stay readable with the
  `mcp.resource` step's `prompt`. `skills.sources[].discover` is gone and
  is refused as any unknown key is: delete it, and serve the skills from a
  server that implements the extension at MCP 2026-07-28. A loose
  `<name>.md` in a skills folder is not read, and a `SKILL.md` needs
  frontmatter with a `name` equal to its directory's and a `description`:
  move each skill to `<name>/SKILL.md`. An explicit `skills.dir` that
  cannot be read refuses the configuration. A name held by two origins —
  two servers, or a server and an inline or folder skill — resolves to
  neither: write `@skill:<server>/<name>` or `@skill:local/<name>`. An
  inline skill wins a name over a folder's only. The `skill.loaded`,
  `skill.unknown` and `skill.load.refused` events are
  `skills.loaded`, `skills.unknown` and `skills.load.refused`;
  `skills.discovered` names each skill as an object (`{name, uri}`,
  `{name, path}` or `{name}`) and its origin by `server`, `scope` and
  `dir`, or `origin: instruction`; `skills.file.unreadable` is gone. The
  `skills.load` tool takes no `arguments` or `version`. A build with the
  `exec` feature refuses `security.exec.enabled` together with
  `skills.sources`.

- An authorization server an MCP server's RFC 9728 metadata names is held
  as a URL the server chose: on the server's own origin it is reached as
  the server is; anywhere else only over HTTPS, through the SSRF guard (no
  loopback, private or link-local address), and under `security.egress:
  closed` only when a `services` entry covers it. Its metadata must keep
  its token, device and revocation endpoints on its own origin. RFC 9728
  metadata whose `resource` is not the server's `endpoint` byte for byte is
  refused (RFC 9728 §3.3), where it was used. Metadata of an issuer the
  operator pinned is trusted for the endpoints it names, as before.
- The authorization-code login refuses an authorization server whose
  metadata does not list `S256` in `code_challenge_methods_supported`
  before printing a URL. With every endpoint pinned, no metadata is read
  and nothing is judged.
- `a2a.principals[].match`: every field a rule names must match — `san`
  and `sub` together admit a certificate both match, `bearer_ref` beside
  either admits the bearer only with a certificate they match — and `sub`
  is a glob, as `san` is. A rule naming several matchers was refused at
  load; `any` beside another matcher still is.
- Whose a run is comes from the transport that authenticated its trigger,
  passed beside the payload: an A2A message's sender, a principal's
  signal's sender, else the autonomous actor. A `principal` key in a
  trigger's payload no longer names it. (A webhook's body and a stream
  event's data were nested under `body` and `data`, so none could reach it.)
- Every MCP call says whom it is for: the `mcp.tool` workflow step, the
  calls a turn worker or a think child makes itself, the knowledge
  auto-context call and a subagent's own calls carry `agent/acting_for` and
  `agent/labels`, as the supervisor's tool calls did.
- AAuth's user-scoped (Case C) tokens are held for the authority and the
  principal the request was made for: never presented on another
  principal's request, and neither presented nor earned on a request made
  for nobody. A child is handed only the tokens of whom it works for, and
  `AgentMsg::AAuthToken` and `AAuthHandoff` carry that `principal`.
- `--login`'s and the daemon's OAuth requests share one resolution of a
  block's endpoints (`login::resolve_params`); the `mcp.servers[].oauth`
  shortcut's token request goes through `auth::http`, which follows no
  redirect.
- The document boundary (RFC 0042) as RFC 0044 §5.14.1 amends it: `mcp`
  straddles it. A served document, a `:::!config` or `:::!mcp` fragment and a
  subagent template's machinery may still declare MCP servers, but not one of
  `grant: id_jag`, not `auth.idp`, `.audience`, `.resource`, `.client_auth`,
  `.tool_scopes`, `.scope_mode`, `.tools_from`, `.tools_file`, `.id_jag`,
  `.id_jag_reuse`, `.on_revoked`, `.allow_unbound_at`, `.attribution` or
  `.max_at_age` on any server, and no reference to a secret under
  `identity.*` or on a delegated server, by any spelling: a reference is
  compared by what it resolves to (a trimmed name, a canonical path), and a
  `*_file` field's path as a file reference. A document that declared an MCP
  server with `auth.audience`, `auth.resource` or `auth.client_auth` now has
  that server's credential set by the operator.
- A principal rule with `match.uid` makes the unix listener's peer of that
  uid `operator:<id>`, owning its tasks and conversations by that id; every
  other unix peer is `operator`, as before.
- `identity.providers` and `identity.delegation`'s keys and caps
  (`seal_key`, `seal_key_previous`, `key_custody`, `signer`, `at_cache_cap`,
  `liveness_interval`) are restart-only, and a reload that adds, removes or
  changes a `grant: id_jag` server, or adds, removes or changes a
  per-person operator's `a2a.principals` rule, refuses with
  `config.reload.restart_required`; its templates, pins, first binding and
  consent timing reload.
- A `wait` whose `on` is none of its forms is refused at load, listing
  them. Before, the step failed when it ran. `task` on any other wait than
  `on: mcp_task` is refused too.
- A step skill reference that two skills answer to is refused at startup,
  on a reload, for a stored definition and for one the agent writes, naming
  every candidate in its `<origin>/<path>` form. Before, it was told only in
  the step's prompt when the step ran. A reload that builds the skills
  catalogue again — its section or the inline skills moved, or a local
  skills folder is configured — re-reads the workflows and checks them
  against the catalogue it stages. A `skills:` entry that is not a
  non-empty string is refused at load. Before, it was dropped.
- `detach` or `input` on a `tool` step whose tool is not on an MCP server's
  route is refused at startup.

- A step-up's sign-in must carry `auth_time` and be as recent as the IdP
  asked: within its `max_age`, or — where it named none — after it asked
  (OIDC Core §3.1.2.1). A sign-in older than that, or whose ID token
  carries no `auth_time`, is refused and the call fails `step_up`; before,
  a missing `auth_time` was read as now, and a `max_age` of 0 asked for
  nothing. A sign-in with `agentd --login idp:<name>` answers a step-up the
  same way, and a device-grant step-up a restart resumes is held to the
  moment its wait record says the IdP asked.
- **Breaking:** `agentd-core`'s `companies::dpop` is `auth::dpop`, under
  the `oauth` feature, and serves delegated servers too;
  `companies::wire::DPOP_TYP` is `auth::dpop::TYP`.
  `auth::idjag::redeem` takes the DPoP key and nonces a bound redemption
  is proved with, and `check_redeemed` whether one was.
- **Breaking:** a step-up's sign-in gate puts its task in
  `TASK_STATE_AUTH_REQUIRED`, not `TASK_STATE_INPUT_REQUIRED`: the person
  signs in out of band and the call goes on with no message. Its fresh ID
  token is the subject of that call alone — its server, run or
  conversation, and step — never of another call to the same server. The
  web UI shows its sign-in link and its deny button on the task.
- `security.policies` reloads: a reload swaps the list whole at the next
  call (`security.policies.reloaded`); a list that does not load, or whose
  rules could hold a tool a running turn or subagent dials itself, refuses
  the reload and the old list stands, and an open gate keeps the rule that
  raised it. Every other `security` path stays restart-only.
- A first-use approval (`once_per: run_tool`, `delegated_egress`) is kept
  in the store with its run, bound to the rule, the call's shape, and the
  person's grant and templates: a restart no longer asks again, and a
  revoked grant or a changed template does. It ends with the run, a
  subagent's with the subagent, and every one is forgotten a day after it
  was given.
- **Breaking:** `mcp::a2a_client::delegate` takes a `Follow` (what to tell
  of a peer's `AUTH_REQUIRED`, how long to wait on it, and a task to resume);
  `Follow::default()` is the old behaviour. A delegation's poll never
  sleeps past its deadline.
- An inbound issuer's metadata is read from every discovery document that
  answers, the first filling in what a later one adds — Okta's org server
  names its key set only in the OpenID document.
- **Breaking:** an MCP server that declares no tags is untrusted at
  runtime, as the Rule of Two already counted it: what it answers taints
  the work that reads it, as an `untrusted_input` server's does — a turn or
  a subagent calling one of its tools, a `tool` or `search.*` step on one,
  a `memory.*` or `artifact.*` step `tools.overrides` maps onto one, an
  `mcp.tool` or `mcp.resource` step at it (its `server:` judged as it
  renders), a `wait {on: resource}` on one of its resources, the run a
  `subscribe` start on one fires. So a `security.policies` rule matching
  `tainted: true`, the person's consent rules
  (`egress_from_tainted_work_holding_delegated_data`,
  `delegated_call_from_tainted_work`), a payment's approval under
  `ask_when_tainted`, and the judge that answers a gate for the operator —
  which answers none that carries outside text — now hold work that read
  such a server, where they let it through before. A server whose results
  nobody outside writes is tagged with the legs it carries and not
  `untrusted_input`, or, when it carries none, with the new tag `trusted`:
  `tags: {"*": [trusted]}` (`--mcp-tags name=trusted`). `trusted` is no
  leg of the Rule of Two and changes nothing beside `untrusted_input`; it
  is refused on a delegated server, whose results `auth.trusted_output`
  vouches for, and on a Company entry. Tools an embedder registers in code
  taint nothing, and a Company's servers carry its entry's tags, or
  `untrusted_input` and `egress`, as before.
- **Breaking:** the resource a `wait {on: resource}` reads from an
  `untrusted_input` server, as from an untagged one, taints the run, as an
  `mcp.resource` step's read does; it was not recorded.
- **Breaking:** an `mcp.tool` or `mcp.resource` step, or a resource `wait`,
  whose `server:` is a template taints its run by the server it renders to;
  it was judged by the template's text, which names no server, and tainted
  nothing. A `memory.*` or `artifact.*` step that `tools.overrides` maps
  onto an `untrusted_input` or untagged server taints its run, as the same
  call through a `tool` step does.
- **Breaking:** a `subscribe` start on an `untrusted_input` or untagged
  server fires a run that carries the resource it read: tainted from its
  start, and, in the stream-taint check, outside text it hands on to the
  streams it emits onto and the runs it starts, as a webhook start's run is.
- **Breaking:** an instruction document, and a subagent template's
  machinery, vouch for none of the servers they declare: each counts as
  `untrusted_input` beside the legs it names, in the Rule of Two and at
  runtime, unless the operator's `kind: mcp` catalog entry it names with
  `service:`, or whose endpoint it gives, declares tags. A document that
  declared a server with `sensitive` and `egress` inline is refused as the
  lethal trifecta; `trusted` on a document's server is refused.
- **Breaking:** a skill an MCP server serves taints the conversation, run
  or subagent that loads or reads it — `skills.load`, `skills.read`, a
  reference in the instruction or a message, preflight's choice, a step's
  `skills:` — whatever the server is tagged, as the Rule of Two counts
  every skills source `untrusted_input`. A skill from a folder or the
  instruction taints nothing.

**Fixed.**

- A tool call refused before anything ran says why in the log. The
  supervisor logs `tool.refused` at info with a code (`why`:
  `invalid_arguments`, `not_granted`, `policy`, `consent`,
  `exec_not_allowed`, `exec_cwd`, …), and a turn's `tool.result` carries it
  as `refused`; the text the model read is added only under `log_content`,
  as it can quote the arguments. Before, a refused `exec` was a bare
  `tool.result is_error=true ms=0`, and a live take of the coding-agent
  demo was lost to a refusal nobody could see.
- An internal tool's optional argument given as `null`, where its schema
  takes no `null`, is read as not given rather than refusing the call
  (`{"cmd": "go", "cwd": null}` was `invalid arguments for exec: /cwd:
  expected type string, got null`). A model asked for tools non-strictly,
  as the Responses dialect asks, often fills every parameter it was shown.
  A required argument, one that takes `null`, and nested values are left as
  sent.

- `instructions_bindings_create` names its target as the registry takes
  it. agentd sent `@latest` (the `@` and all), which the registry refused
  with a 400 on `target`, "a ref name is lowercase letters, digits and
  hyphens", so no consumer binding was ever made and no applied version
  was reported. It now follows the URI's ref by name (`latest` when the URI
  names none), and a URI that names a version (`@ver_…`, `@v3`, `@3`)
  pins the binding (`mode: pin`) to the version it applied, as the
  instruction.md consumer SDK does. `instruction.binding.created` logs the
  `target` and `mode`; a binding response's `binding.id` is read too.
- The built-in mock model (`mock:<script>`) answers the Responses API. A
  model the default `openai` dialect asks there on any host (gpt-5.6 and
  later, gpt-6.1-sol, the `-pro` and `codex` models) was asked there on the
  mock's too, and the mock, which answered Chat Completions alone, failed
  every turn with "response has no output", so a rehearsal had to rename
  its model. The mock now serves `POST …/responses` beside its chat route
  with the same scripts and playbooks: it reads `instructions`, input
  messages and `function_call_output` items as the chat request they stand
  for, and answers with `message`/`output_text` and `function_call` items
  and `input_tokens`/`output_tokens` usage, so a rehearsal under the real
  model's name takes the path the live run takes.
- agentd no longer sends `temperature: 0` to every model. gpt-5.5 refused
  every call with a 400 ("Only the default (1) value is supported") even
  with no temperature configured, because each turn, step, judge and goal
  check asked at 0. A temperature is now sent only when the model's config
  sets one, and never — on either OpenAI dialect — to a model of an OpenAI
  reasoning family (`gpt-5` and later, `chatgpt-5`, `o1`, `o3`, `o4`),
  as none was already sent to a Claude model or a reasoning model.
- `instructions_bindings_create` is no longer refused by the instruction
  registry. agentd sent its consumer as `{label, kind, workload}`, and the
  registry, whose consumer is `{name, kind, host, version}` with no other
  property, refused the call (`Additional properties are not allowed
  ('label', 'workload' were unexpected)`), so no binding was created and no
  applied version was ever reported. The consumer is now `{name: <instance
  name>, kind: "agentd", host: <agent name>, version: <agentd version>}`,
  and the in-tree mock registry refuses any other property, as the registry
  does.

- A restarted parent no longer loses a durable instance child whose
  previous process is still draining. A parent that idle-exits or dies
  leaves the child to drain on the SIGTERM its death sends, so a parent
  started again at once (a rolling restart, a crash loop) found the child's
  state still locked: the respawned child failed at its store's lock within
  milliseconds (`instance.exited` `failed`, `… is locked by pid N`), was
  never tried again, and every call to it failed for the parent's whole
  life. The parent now checks the child's store lock before it respawns the
  child. While the previous process holds the lock, the respawn waits
  (`instance.respawn_wait`, naming the holder) and goes ahead on the first
  tick after the lock is released (`instance.respawn` with `waited_ms`). A
  child still held past the parent's `lifecycle.drain_timeout` plus five
  seconds is given up: its record closes `failed` with the holder in its
  error, and the parent logs `instance.respawn_failed`. While it waits, the
  child is not a peer, and `subagent.send` to it is refused.
- A binary built with `xaa` and given no delegation asks its store nothing
  about one. It listed the store's credential records at the first pass and
  every hour, and read one back at the end of every run and subagent —
  store calls a binary without the feature never made, and a round trip
  each on an `mcp` or `http` store. Both now wait for a configured
  delegation, the only thing that writes those records.
- A run's A2A task that its run had completed or cancelled moved again
  when a gate it had held closed afterwards: a `human` step that timed out
  into the run's end turned the completed task `failed`. A gate that closes
  now leaves a settled task as it is.
- A reload that rebuilt the skills catalogue dropped the body of every
  loaded skill from the prompts of the contexts that had loaded it, while
  their loaded sets still named it: a context keeps the bodies it loaded
  until it loads another version, of the skills the new catalogue holds. A
  server's skill whose source the reload removed, or that its source no
  longer admits, is unloaded from every context, logged `skills.unloaded`.
- `agent_company_token_requests_total` counted a `refresh`, `device_code`,
  `authorization_code`, `device_authorization` or `revoke` request as grant
  `other`, and `agent_company_gates_total` a sign-in gate as kind `other`
  with its answer `other`: each is counted by its own name, as the telemetry
  reference lists them.

- A subagent's tokens are charged call by call, as each model call
  returns. They went up once, when the child's run or warm turn ended, so
  the calls of a run that never ended (a child killed by a signal, or one
  whose model failed partway) and of a warm turn that was cancelled or re-run
  on a swapped model were missing from the budget, from
  `agent_tokens_total` and from the child's record. A child that died
  without a result also recorded `0` tokens in `subagent.result` and its
  record, whatever it had reported.
- A parent is charged for what its durable instance children spend. It
  looked for a child's manifest one directory under the child's store, but
  a child's name is composed, `<parent>/<template>`, and its store keeps the
  manifest two directories down, so no child was ever metered: a spawned
  desk spent off its sponsor's books, and `instance.metered` was never
  logged. The parent now reads the manifest where the file store maps the
  child's key. A child is also metered once more as it exits and when a
  restarted parent finds it again, so what it spent after the last
  five-second poll is charged too; before, a child that ended between polls
  was never polled again. Each runtime keeps its own poll clock, where every
  runtime in a process shared one.
- A charge no admission came before — a subagent's model call, the goal
  check, a child's spend — counted in whichever windows the last admission
  had rolled to, and the next admission in a later window cleared it: an
  agent that spawns instance children and makes no model call of its own
  never had its windows filled. A charge now counts in the windows open
  when it is made. **Breaking:** `agentd-core`'s `governor::Governor::charge`
  takes the moment of the charge (`now_ms`) and rolls the windows to it, as
  `Governor::admit` does.
- A reload refuses a change to a restart-only setting that the
  instruction's own `:::!config` makes — `lifecycle.run_until`,
  `store.kind`, `store.prefix`, `store.max_value_bytes` or `agent.name` — as
  it refuses the same change in a config file. It applied the change to a
  process built at startup on the old value: a document that set
  `run_until: idle` turned a listening daemon into one that exited as soon
  as it was idle, and with the change above it would also have generated
  the instruction's one-shot workflow and run it, unprompted.
- Nothing configured to authenticate is sent without its credential. A
  device or authorization-code login that was never made or expired with no
  refresh token, a client-credentials or refresh call that failed, an issuer
  that did not answer when the connection was built, an AWS source with no
  credentials, a `{{secret:…}}` or `{{secret-file:…}}` that did not resolve
  at the request: each signer then added no header, and the request went out
  without one. For a model connection the `auth:` bearer was dropped
  silently and the call dialed with whatever else was configured, or with
  nothing, until a reload, and nothing was logged; a turn worker or
  subagent whose SigV4 signer could not be built dialed its model unsigned.
  Each request that needs the credential now fails unsent, with an error
  naming the target and the cause — a model call as an authentication error
  (no failover, no fallback model; a one-shot job exits 4), an MCP call or
  connect, an A2A peer call — and the next request tries again.
- An A2A peer's `auth:` in a binary built with `a2a` but without `oauth` is
  refused at load, naming the feature. It loaded, and the peer was called
  with no credential.
- An A2A peer's own `auth:` with an oauth2 `device` or `authorization_code`
  grant, or with no `grant`, is refused at load, naming the way that works:
  the block on a `kind: peer` service entry, the peer's `service:` naming
  it, and `agentd --login service:<entry>`. It loaded and could never have a
  credential, since `--login` takes no target for a peer's own block, so the
  peer was called without one.
- The error for a missing login names the command that makes it,
  `agentd --login <target>`, with the target filled in; it said
  `agentd login`, a command that does not exist.
- Turn workers, subagents and instance-tier children sign as the agent.
  Only the daemon process held the AAuth identity, so the model calls and
  MCP calls of every turn, and everything a subagent or an instance child
  did, went out unsigned, and an AAuth-protected server refused them. A turn
  worker and a subagent, warm and restored ones included, are handed the
  daemon's key file and the agent token it holds with their spawn, on the
  child's private stdin pipe, and sign with them; a child asks the provider
  for nothing until that token is due a refresh, so one enrollment and one
  token serve the whole tree. They are handed what the tree knows of each
  server too: the access token a server issued (Case B), the user-scoped
  token the Person Server issued for it (Case C), unless it expires within a
  minute, and whether it wants a `Content-Digest`, so a child neither earns
  them again nor reads a discovery document the daemon read. A token a child
  earns is handed up to the daemon, and the children spawned after it are
  handed it. A child refuses a key file that no longer holds the daemon's key
  and never creates one. An instance child is composed the daemon's provider
  and key file, again when it is restored, loads that key without ever
  creating one, and fetches its own token for that key when it starts; a
  spawn whose key file no longer holds the daemon's key is refused. A key an
  embedder holds only in memory is written for an instance child to its
  `0700` directory, `0600`, and removed when the child exits or fails to
  start. The durable subagent record keeps none of it.
- The daemon checks the Agent Provider's metadata
  (`/.well-known/aauth-agent.json`) before it enrolls the key, fetches a
  token or presents one. Only `AAuthClient::prime` checked it, and nothing
  in the daemon called that, so a host serving metadata that names another
  provider was enrolled with. Metadata naming another issuer, or a document
  that does not parse, refuses the start, exit 2. A provider that does not
  answer, or answers with a server error, is not verified, and nothing is
  enrolled with it or signed under it until it answers.
- An instance-tier child's directory — its composed config, socket, log and
  store — belongs to the parent that spawned it. It was
  `subagents/<handle>/` under the file store's root, which a parent with a
  `memory`, `none`, `mcp` or `http` store resolved to the default state
  directory, so every such parent of a user shared one `inst-1`: a new
  parent's `inst-1` restored the runs of every earlier `inst-1` and replayed
  the commands they had been sent, and two parents running at once shared
  one socket path and one store, so one parent's child could not start, or
  the parent reached the other's. Two file-store agents that used one state
  root in turn shared their children the same way. A durable child's
  directory is now `subagents/<store>/<prefix>/<instance>/<handle>/`, with
  `<prefix>` and `<instance>` each one percent-encoded path segment: under
  the file store's root with `<store>` `file`, or, for an `mcp` or `http`
  store, under the default state directory with `<store>` the kind and a
  digest of the store's address. A parent with a `memory` or `none` store
  runs every child non-durable, on a memory store, whatever `durable` says.
  A non-durable child's directory is in a directory of the parent process's
  own, `agentd-<id>/` (mode 0700), under `$XDG_RUNTIME_DIR` when that is a
  directory the user owns with mode 0700, else under the system temporary
  directory. The child's directory is removed when it exits, unless it
  failed or crashed: then it stays, its log in it, until the parent exits.
  The parent's is removed when the parent exits. A socket path too long for
  a unix socket falls back to a name in the temporary directory derived
  from the child's directory, not `agentd-<handle>.sock`.
- A parent's `instance.exited` event for a child that failed carries the
  `cause` the child logged as it exited, such as the listener's bind error.
  Before, the parent's log said only `status: failed`.
- An instance child whose directory was 85 to 91 bytes long could not bind
  its socket on a host with seven-digit pids, and exited 2: its listener
  binds the socket in a staging directory, at a path 23 bytes longer than
  the child's directory, and only the socket's own path was checked against
  a 100-byte limit. The parent now checks the path the listener binds
  against the size of a unix socket address, and refuses a spawn for which
  neither the child's directory nor the temporary directory gives a path
  short enough, naming `TMPDIR`.
- A `think` step, and each preset that runs as one (`classify`, `extract`,
  `summarize`, `judge` and `route` on a chat model), loaded the skills it
  named and logged `skills.loaded`, but left their bodies out of its
  prompt. So did an `agent` step with a `system` of its own. Each now
  carries them after its system text.
- A model step loaded, logged and rendered each skill it named twice,
  because the field was read both as the kind's own and as the field every
  step accepts. Each is now loaded once.
- `security.policies[].match.delegated`, `.tainted` and `.any_tags` were
  parsed and then ignored, so a rule naming them matched every call its
  other conditions matched: a `deny` with `tainted: true` refused clean
  calls, an `allow` with `tainted: false` passed tainted ones. They are
  matched now, and an `any_tags` name that is no tag is refused at load.
- An agent-mode `egress` tool called by a turn or a subagent was dialed by
  the worker itself, so the rule that egress from work holding delegated
  data asks the person held only for workflow steps. Such a tool now comes
  back to the supervisor where a delegation is declared.
- A conversation that read a run's result whole did not record that the run
  held delegated data, so its own egress afterwards was not asked about.

## v1.20.0 — one trace per unit of work, a drain that keeps work, and metrics that are written

Each unit of work — a workflow run, an A2A task, a webhook delivery, a
stream event's run — is its own W3C trace. It continues the caller's
`traceparent` from A2A, webhooks, stream events and MCP Events, is kept
with the work across a restart, goes out on every MCP request, model call,
A2A call, push, `http` step and forward, and is named by every log line,
reply and status about it; with OTLP on, the exported spans form one tree.
A drain lets running work finish and parks what it has to stop, for the
next life to resume. Every series `/metrics` renders is one something
writes, and OTLP export reaches an `https://` collector. `agentd-mcp` is
4.0.0: its resource, prompt and completion calls take request metadata.

**Security.**

- rustls 0.23.46, for RUSTSEC-2026-0346 to 0349, published after v1.19.1:
  client session `Debug` output printed TLS secrets, buffered application
  data reached the outer server after an ECH rejection, Brotli certificate
  decompression could allocate up to 1 GiB before the peer was
  authenticated, and an unauthenticated ServerHello could downgrade later
  connections to classical key exchange.

**Fixed.**

- `/metrics` counts the work of the supervisor's children. A turn worker or
  a subagent runs in a process of its own, with no `/metrics`, so its model
  calls, their errors, what the last call found of its endpoint and its
  loop steps never reached the scrape: `agent_intel_up` read `0` after a
  run whose calls all succeeded. A child now sends what it counted up the
  control channel ahead of each frame, and the supervisor adds it to its
  own.
- A finished run counts once in `agent_runs_total`. It counted twice, once
  under a coarse status and once under its own, and the label now holds a
  run's statuses: `completed`, `failed`, `refused`, `cancelled`, `stalled`.
- A refused reload counts `rejected` in `agent_config_reload_total`, where
  it counted `other`.
- Series rendered with a value nothing wrote are written:
  `agent_turns_total` for every kind of turn worker (`root`, `step`,
  `think`, `decide`, `preflight`, `compaction`); `agent_limit_exceeded_total`
  when a turn or a subagent ends on its step, token or time bound, and when
  the lifetime budget is spent; `agent_refusals_total` when a budget, a
  policy, the trifecta check or a subagent cap refuses;
  `agent_subagent_stuck_kills_total` when the liveness check kills a child;
  `agent_subagent_restarts_total` when a restarted supervisor spawns an
  unfinished subagent again; `agent_reactor_stalls_total` when the loop
  comes back from a gap `/healthz` answered `503` for (a slow start before
  the loop runs is not one); `agent_reactions_total` for each start fired;
  `agent_intel_all_down`; `agent_budget_tokens_remaining`, absent without a
  lifetime budget; `agent_active_subagents`, `agent_tree_depth` and
  `agent_tree_breadth`; `agent_inflight_reactions` and
  `agent_reaction_lag_ms`; and `agent_subscriptions_active{kind="resource"}`.
- `agent_mcp_events_total` counts a webhook delivery that fails its check
  as `unauthenticated`, as the reference said, and an occurrence that only
  the instruction follows as `followed`. Both counted `other`.
- The help text of `agent_intel_errors_total` says what it counts: failed
  sweeps of the model endpoints, so a call that backs off and sweeps again
  counts each. It said failed calls.
- OTLP export reaches an `https://` collector. Every export refused an
  `https://` endpoint, the release builds' included, and the refusal was
  discarded, so no trace and no log line arrived and nothing said so. The
  collector is dialled over TLS and its certificate checked against the
  bundled roots plus `security.tls_ca`, as every outbound connection's is;
  a binary built without the `tls` feature refuses an `https://`
  `observability.otel.endpoint` at load.
- A failed OTLP export is logged, where it was dropped without a word:
  `otel.export.failed` names the signal, the endpoint and the error when
  exports start failing, then at most once a minute while they keep
  failing, and `otel.export.recovered` says when the collector takes a
  batch again, also at most once a minute, so a collector that drops
  every other batch gets one line of each a minute.
- An `observability.otel.endpoint` the exporter cannot POST to, such as a
  bare `host:port` or a `grpc://` URL, is refused at load. It loaded, and
  every export failed.
- A drain lets running work finish, and nothing it stops is failed.
  `SIGTERM`, `SIGINT`, `admin.drain` and a `drain` policy cancelled every
  child at once and sent `SIGTERM` to any still running 5 seconds later, so
  a step whose turn was in a model call failed with "worker exited without
  a result", its run failed with it, and the restart had nothing to resume.
  A conversation turn, a step's turn, the thinks serving them, a subagent
  and a call out on an executor thread now run on until
  `lifecycle.drain_timeout` and record their results as usual, and each run
  stops at its next step, checkpointed, for the next start. What still runs
  at the timeout, or when a second signal forces the drain, is killed and
  left for the next start: its step stays `running` and is replayed as a
  step a crash caught running is, a conversation turn's message stays in
  the inbox, and a subagent is recorded `parked` and spawned again, a
  `detached` one included. A `sync` subagent a stopped turn was waiting on
  is recorded `cancelled` instead, since the turn's replay asks for it
  again. A warm subagent, which never ends on its own, is cancelled as the
  drain begins and parked the same way, and an exit asked for — a `finish`
  with `exit: true`, `lifetime_exhausted: exit`, a store that cannot write
  — still stops what runs at once, and parks it too, while the
  `lifecycle.shutdown` workflows run to their end. One `drain.interrupted`
  line names what was left. No step starts inside a `foreach`, `parallel`
  or other body during a drain, as none starts at the top level.
- A turn a drain stopped at an `ask_human` gate is asked again after the
  restart. The gate's task was failed ("the asking turn ended before the
  gate was answered"), so the caller was told the work failed and the
  turn's replay found nobody to ask. The task goes back to `working`, and
  the replay asks on it.
- A `lifecycle.shutdown` run a forced drain cuts short is cancelled. It
  stayed in the store, and the next start ran it at its boot: a
  deregistration from the last shutdown could land after the new
  instance's registration.
- An instance-tier child drains with its parent. The parent's drain left it
  running and exited, so a parent that is PID 1 took it down with `SIGKILL`
  as its namespace closed. The parent now sends it `SIGTERM` as the drain
  begins, waits for it within its own `drain_timeout`, and records it
  `parked`, so the restarted parent spawns it again.
- A job a drain cut short does not exit 0. Every drain exited 0, so a
  Kubernetes Job evicted mid-run reported success for work it never did. A
  job's drain exits with the code an idle exit would: 3 for a run left
  unfinished, as the exit-code table says of a job that ended with a run
  unfinished, and 3 for a turn or subagent the drain stopped or work it
  never let start. A daemon still drains to 0.
- `agent_drains_total{phase="forced"}` is written when the drain timeout, a
  second signal or an exit asked for stops work that was still running, an
  abandoned drain included. Every drain counted `completed`.
- A message whose turn was stopped — by a drain, or a crash — reaches the
  model once when the next start answers it. Its replay appended it to the
  conversation a second time, so the model read it twice.
- Each unit of work is a trace of its own. A daemon put every run, turn and
  child of its life in one trace, derived from the process run id, so a
  pinned `--run-id` gave every life of it the same trace and a restart moved
  resumed work into a new one. A start firing, an A2A message or the
  `--prompt` gets a trace when it is accepted, kept with the inbox event and
  the run: a replayed event, a run resumed after a restart, a drain, a wait or
  a human gate, and a step replayed after a crash stay in it. A run another
  run starts — a child workflow, `workflow.run`, a signal or a message it
  sends — continues the starter's trace.
- The supervisor's lines about a run, a step, a turn, a subagent, an
  instance child or a gate carry that unit's `trace_id` — those a drain
  writes as it parks them included — as its audit record's `trace` and its
  events on the `_runtime` stream do. Every line carries `span_id`, and
  `parent_span_id` when the span has a parent; the log format promised both
  and no line had them.
- Every MCP request carries a trace context of its own. The `traceparent`
  was minted once per connection and sent on `tools/call` only, so every
  call on a connection showed the same span and a `resources/read`,
  `prompts/get` or `completion/complete` showed none. Each request now
  carries a span of its own in `params._meta`, in the trace of the unit it is
  made for, with `tracestate` beside it; an `mcp.resource` step's
  `resources/list` and `resources/templates/list` carry the run's, a span
  per page. What a connection asks for itself — its handshake, the lists
  that keep the catalogue, subscriptions and MCP Events requests — carries
  the process trace.
- The `approve` judge and the goal check send a `traceparent` on their model
  calls. They sent none.
- An upstream `traceparent` keeps its sampling flag: an unsampled `00` went
  out as `01` on every hop, and its turns exported their spans. A turn in an
  unsampled trace exports none. The upstream's span is the parent of the
  process's, where it was dropped. A `traceparent` is read as W3C Trace
  Context says: version `ff` and uppercase hex are refused, and a later
  version is read by its first four fields, where it was refused.
- A turn worker's and a subagent's spawn payload carries the unit's
  `traceparent` and `tracestate`, not only its trace id, so the worker's
  lines, MCP requests and model calls are spans under the step or turn that
  started it. A restored subagent keeps the trace it was spawned in, as the
  supervisor's lines about it do.
- An instance child continues the trace of the unit that spawned it, handed
  to it as its `observability.traceparent`. Its environment is scrubbed, so
  it started an unrelated trace. An `exec` command gets the unit's trace as
  `TRACEPARENT` and `TRACESTATE`.
- An A2A request's `traceparent` and `tracestate` are continued. The
  listener read neither, on TCP or on the unix socket, so a caller's trace
  ended at agentd's door. The task a request opens and the run or turn it
  becomes are spans under the caller's span, its flags and `tracestate`
  kept; a caller that cannot set a header may put them in the message's
  `metadata`. A message that continues a task continues the task's trace,
  which is stored with the task and kept across a restart, and records the
  request's `traceparent` as `link` on an `a2a.task.continued` line.
  `workflow.run`,
  an `a2a` start and `workflow.signal` continue it in the run they start; a
  child's `_instance.*` report is recorded in the trace of the unit that
  spawned the child, with the report's span as `link`. A browser page may
  send both headers.
- The answer to a human gate over A2A leaves the gate's run in its trace and
  records the answering request's `traceparent` as `link` on the
  `human.answered` line and the `ask_human.answered` audit record. The audit
  record of an A2A call is in the trace of the task it answered, else of the
  caller's request; it named the process trace. When that task is in
  another trace than the caller's, the record names the caller's span as
  `link`.
- Every A2A request agentd makes carries `traceparent` and `tracestate`: an
  `a2a.delegate`'s card read, send and polls, an `a2a.send`, an `emit`
  forwarded to a peer and a message to an instance child. They carried
  none, so an agentd peer started a trace of its own. The hop is a span of
  the step's, logged as the `span_id` of its `a2a.delegate` or `a2a.send`
  line, and the peer's task and run are its children. An A2A push
  notification carries a span of the task's. A reply that wakes an
  `a2a.wait` or a `wait {on: message}` leaves the run in its trace and names
  the span the message was accepted in as `link` on the run's new
  `wait.resolved` line; nothing in the run named the reply.
  `a2a.message.delivered` names the runs it woke.
- A webhook route continues the request's `traceparent`: the run it fires
  is a span under the sender's. A `wait {on: webhook}` callback, a route's
  `signal:`, and any signal that wakes a waiting step leave the run in its
  trace and record the sender's `traceparent` as `link` on a new
  `signal.delivered` line in it; `webhook.callback` and `webhook.signal`
  carry the `link` too. An MCP Events occurrence's `_meta.traceparent`, or
  its webhook delivery's header, is the parent of the run its event starts.
  The trace was dropped at each, the header surviving only as data in the
  run's `headers`.
- A stream event records the span it was emitted in, as the CloudEvents
  distributed-tracing attributes `traceparent` and `tracestate` on the
  durable envelope, and a `stream` start's run continues it. Nothing about
  the producer's trace was kept, so a consumer started a trace of its own.
  A `batch` or `correlate` run starts a new trace and names each member's
  `traceparent` in `links` on its `start.fired` line; an event appended with
  `into:` by a webhook or an `a2a` start does the same, `links` on its
  `webhook.into` or `start.a2a.into` line. A `wait {on: event}` keeps its
  run's trace and names the event's span as `link` on `wait.resolved`. An
  `emit` forwarded to a webhook sends `traceparent` and `tracestate`
  headers; an instance child's mirrored event keeps its producer's trace.
- The `http` step sends a span of the step's as `traceparent` and
  `tracestate`, unless its `headers` set either, when it sends only what
  they set. It sent none.
- The exported spans are one tree. A turn exported its `invoke_agent` span
  as a root, under no step or turn, with a `chat` and an `execute_tool` span
  whose ids no request carried, so the span a model provider or an MCP
  server recorded as its parent was never exported, and the supervisor
  exported nothing: no run, step, request served or sent. The supervisor
  now exports a span per workflow run, per step attempt, per A2A message and
  per signal, a SERVER span per request it serves under a caller's span, a
  CLIENT span per request it sends (MCP, model, A2A, `http` step, push,
  forward) and a PRODUCER span per event it emits or appends, and the
  process's span when it exits. A worker's `invoke_agent` is the span its
  spawn payload names as its child — under the step's span, or the
  message's — and its `chat` and `execute_tool` spans are the ones their
  requests sent. A decide turn exports its spans too, and a command the
  `exec` tool runs is the span its `TRACEPARENT` names. A run an `a2a`
  start fires is INTERNAL, under the SERVER span of the message it was
  fired for. A line's `link` and `links` are the links of the span it is
  in, at any log level, so a `batch` run's span links its members'; a line
  about a span that has already ended — the answer to a gate a conversation
  turn raised, a child's report after its step — puts them on a span of its
  own, named for the line, under it. A push's and a stream forward's span
  names where the request went (`url.scheme`, `server.address`,
  `server.port`), not its URL, which can be a credential. An unsampled
  trace exports nothing. The supervisor's spans leave from a background
  thread, never the loop, and an exit waits at most 3 s on what is left:
  past that, or once a batch fails, the rest is dropped.
- An OTLP log record names its span: `traceId` and `spanId` are the line's.
  They were unset, so a backend could not join a record to its trace.
- An event on the `_runtime` stream names the span its line was in as its
  `traceparent`, so a workflow consuming `_runtime` continues the trace of
  what it watches. It started an unrelated trace.
- A webhook's answer names the run the delivery started: `run_id` and
  `trace_id` in the body of a `202`, of a `respond: sync` answer and of a
  `duplicate`, and a `traceparent` response header naming the run's span.
  An `into:` append's answer names the event's trace. The sender could not
  tell which run its delivery became. The `202` names the run the delivery
  was queued as, which `concurrency.on_overflow: drop` or the workflow's
  `inputs.schema` can still refuse: the `run.dropped` or
  `run.inputs.invalid` line that says so names it as `run`, in its trace.
- The outputs that describe work name its trace: an A2A task's annotations
  (`traceId`, `spanId`), the run summaries of `status`, `run.get` and
  `workflow.status`, the event feed's `run`, `step`, `activity` and `audit`
  events (`trace_id`), and the operator's `status`, the process's
  (`trace_id`).

**Changed.**

- Without `observability.traceparent`, the process trace is random. It was
  derived from the run id.
- The work a process was started to do — the `--prompt`, and a run from a
  `once` start — is a span of the process trace in a job, so a one-shot job
  is one trace, and under `--traceparent`, so the caller's trace reaches the
  work. A daemon's is a trace of its own, as any other unit's: the process
  trace carries its background requests for as long as it runs.
- `agentd-mcp`: `McpClient::read_resource`, `get_prompt` and `complete` take
  the request's `_meta`, `list_resources` and `list_resource_templates` a
  source minting each page's, and `McpClient::with_request_meta` stamps keys
  into every request a connection sends, minted per request. `agentd-core`:
  `LogCtx` has `span_id` and `parent_span_id`, `Logger::in_trace` writes the
  lines about a unit of work, `mcp::tool_meta` takes no trace id, and a spawn
  payload's `Telemetry` carries `traceparent` and `tracestate` in place of
  `trace_id`.
- An A2A answer that names a task — `SendMessage`, `SendStreamingMessage`,
  `GetTask`, `SubscribeToTask` — carries a `traceparent` response header
  naming the span the task's work is done in, which CORS exposes to a page.
- A stream event's envelope has `traceparent` and `tracestate` when the
  event was produced in a trace, so a `stream` start's output has them too.
- `agentd-core`: `a2a::push::deliver` takes the delivery's trace,
  `PeerAuth` has `trace`, `A2aBridge::call` and `A2aRequest` carry the
  request's, `RequestScope::in_trace` sets it, and `obs::trace` has
  `inbound`, `TraceContext::headers` and `TraceContext::from_members`.
- A step attempt is a span of its own under the run's, kept on the step's
  record. Its `step.start`, `step.done`, `step.retry`, `wait.resolved` and
  `signal.delivered` lines are in it, and what the step sends — an MCP
  request, an `http` request, an A2A request, an `emit`, a child run, a turn
  worker — is under it, where it was under the run's span.
- A model call sends one span for the whole completion: its retries, a
  failover to another endpoint and its fallback model send the span its
  `chat` records. Each POST sent a span of its own.
- What an MCP connection asks for itself — its handshake, the lists that
  keep the catalogue, subscriptions and MCP Events requests — names the
  span of the process that asks: the supervisor's, or a turn worker's or
  subagent's `invoke_agent`. Each named a span of its own under it, which
  nothing exported.
- A `wait {on: webhook}` callback's `webhook.callback` line is in a span of
  the callback's own, under the caller's when it sent a `traceparent`, and
  that span is the callback's exported SERVER span. A route's
  `webhook.signal` line is in the span of the run or event the delivery
  became. Both were in the process's span.
- `agentd-core`: `obs::otel` exports spans built with `span` (a `Span` of a
  `Kind`, with attributes, a request's `destination` and links), records a
  turn's with `run_begin` (which takes the turn's span), `chat_span`,
  `tool_span` and `mcp_span`, notes a line's links with `capture_links`,
  and exports with `flush`, `arm_traces` and `shutdown`, an exit's within
  `LAST_EXPORT`; `obs::trace::turn`
  is a turn's span in a worker; `IntelClient::complete_in` sends a call as a
  given span and `complete_recorded` records it; `mcp::stamp_trace` returns
  the span it stamped; `LogCtx` has `trace_flags` and `trace()`;
  `obs::log::tap_direct` and `TappedEvent` carry the span a record is in.

**Removed.**

- `agent_restarts_total`, `agent_restarts_tripped_total` and
  `agent_pending_events`: nothing restarts a supervisor in place or trips a
  restart breaker, and the inbox backlog is `agent_inbox_pending`. The
  unlabelled `agent_subscriptions_active` sample: the resource
  subscriptions are `agent_subscriptions_active{kind="resource"}`.
- Label values nothing wrote:
  - `agent_runs_total{status}`: `exhausted_steps`, `exhausted_tokens`,
    `deadline`, `loop_detected` and `crashed`. A run ends `completed`,
    `failed`, `refused`, `cancelled` or `stalled`.
  - `agent_subagents_exited_total{status}`: `refused`, `exhausted_steps`,
    `exhausted_tokens`, `deadline`, `stalled` and `loop_detected`. The
    label says how the process ended: `completed`, `crashed`, `cancelled`.
  - `agent_subagent_stuck_kills_total{signal}`: `term`.
  - `agent_subagent_restarts_total{reason}`: `crashed`, `stuck` and `rate`.
    The one reason is `restored`.
  - `agent_refusals_total{reason}`: `mcp`.
  - `agent_limit_exceeded_total{limit}`: `depth`, `tree_tokens`,
    `restart_storm` and `spawn_rate`. A subagent cap counts in
    `agent_refusals_total`.
  - `agent_turns_total{kind}`: `knowledge`.
  - `agent_steps_total{status}`: `skipped`. The family counts the steps that
    ran; a skipped step never did.

## v1.19.1 — agent turns where agentd is PID 1

**Fixed.**

- A daemon that is PID 1 — the image's entrypoint under `docker run` or in a
  Kubernetes pod — runs its agent turns and its instance children. A child
  that found its parent was PID 1 took itself for an orphan: every turn
  exited 1 before it began, and an instance child stopped itself and was
  reported `crashed`. A child now compares its parent with the pid that
  spawned it, so one whose spawner died during the spawn also exits when a
  subreaper other than init adopts it — a subagent of an instance daemon,
  say — where it stayed.
- The built-in mock model (`mock:final`, `mock:file:<playbook>`) runs in the
  image. It announced its address through a file in the temporary
  directory, which an image built `FROM scratch` does not have, so a turn on
  it failed with exit 4.

## v1.19.0 — product documentation, and configuration that means what it says

The documentation is rewritten as product documentation, for everyone who
meets agentd: evaluators, newcomers, workflow authors, operators, security
reviewers and integrators. It has five parts — Product, Get started,
Guides, Concepts and Reference — with tutorials, task guides, references
and use cases, and every complete configuration sample in it is loaded by
the binary in CI. Writing it against the code found configuration that was
accepted and did nothing, and a deadline that did not bound the run it
named; those are fixed below.

**Added.**

- The release binaries and the image carry the mock model endpoint
  (`mock:final`, `mock:file:<playbook>`, cargo feature `mock-models`), so an
  agent or a workflow can be tried and tested without a model provider.

**Fixed.**

- `--deadline` bounds the run it names. A one-shot `--instruction` run did
  not take it at all, and a model call in flight was bounded only by its own
  timeout; a step's turn now ends when its run's deadline passes, a call in
  flight included, and the run exits 124.
- OTLP traces go to `observability.otel.endpoint`; only the logs did, and
  traces read the environment variable alone.
- A `--prompt` one-shot exits with its turn's outcome — `4` when the model
  cannot be reached, `7` when a budget refuses or ends the turn, `124` past
  the deadline — where it exited 0 with nothing on stdout.
- A system prompt template's `#each` copied all the template's data for
  every item, so a long list took time quadratic in its length; it is
  linear.
- A subagent's record ends with its child, however the child ends: on a
  budget (`exhausted_steps`, `exhausted_tokens`, `deadline`), killed by a
  signal, or torn down by the supervisor. It stayed `running`, so a wait on
  it never answered and it held a `breadth` slot for ever. A child's
  deadline also bounds its model call in flight.
- After a restart, a new subagent is not handed a restored one's handle,
  which replaced the restored record. A turn's or a subagent's MCP
  `agent/idempotency_key` is its process's and its child's own — they
  repeated across turns and across lives, even with a pinned run id, and a
  server that dedupes would have answered a new call with an old result. A
  workflow step's key still holds across its retries.
- A gate answer that is a whole number stays one (`5`, not `5.0`).
- A wait's `on_timeout` target that the timeout never routes to is pruned
  once the wait has ended, so a step depending on both paths goes on with
  the live one; the run stalled when the wait succeeded.
- A `human` step with a `schema` outputs the answer in that shape — a
  person's, or the one `agent.approval: accept` takes — so a later step
  reads `steps.<gate>.output.<field>`; the output was the reply text, and a
  path into it never resolved.

**Security.**

- A trust pin whose author key file cannot be read refuses the instruction.
  It fell back to `unenforceable`, so under the default `warn` an unsigned
  document loaded with a warning.
- A document that arrived over the wire — a `url:`, `oci:` or `mcp:`
  instruction, or a subagent template's `url:` or `oci:` source — never
  uses the `compose` or `identity` families, whatever the grant or the
  signature says: the specification's §7.8 floor. Nor does it reach them
  through blocks every document may use: a `:::!config` that writes
  `a2a.peers`, or a secret named in a header or a step, which would send
  the operator's credential wherever the document points it.
- A subagent sees each MCP server as the agent does: the supervisor sends
  the child the registry's own list of its tools. A tool the operator
  excluded or disabled is not reachable from a child, and a child's tools
  carry the agent's names whatever order its servers come in, so a tool a
  `security.policies` rule gates is always routed back to the supervisor.
- A `url:` document source is HTTPS (plain `http://` to a loopback host
  only) at every redirect hop, is never downgraded from `https://`, and
  each redirect target is held to `security.egress`.
- In a config file or a workflow file, webhook verifier secrets (`bearer`,
  `header.equals`, `hmac.secret`) and `a2a.principals[].match.bearer_ref`
  are references, as every other credential there is.

**Changed (breaking).** These load and did nothing; they are refused at load
now: a real model connection with no model named; an A2A principal rule
matching a client certificate (`san`, `sub`) without `a2a.tls.client_ca`; a
model connection's `auth` that sends no bearer (a static credential under a
header other than `Authorization`, an x509 SVID); an MCP server with both
`auth` and `oauth`; and, in a binary built without the feature that reads
it, `a2a.listen`, `webhooks.listen` and `a2a.peers` (`a2a`),
`observability.metrics_addr` (`metrics`), `observability.otel` (`otel`),
`security.aauth` and an MCP server's `aauth: true` (`aauth`),
`security.exec.enabled` (`exec`), a model connection's or an MCP server's
`auth` or `oauth` (`oauth`), and `lifecycle.watch_config` (`config-watch`).
A subagent's `tools` grant names tools as the agent's catalogue does: with a
server's `ns` prefix, and `<server>.<tool>` where the name is taken.
`min_success` belongs to `parallel`, which reads it, and is refused on a
`race`, which accepted it and did nothing with it. `--validate-config` now
refuses what startup refused or what would never run: a step naming an MCP
server or a stream the configuration does not declare, an `event` start on
an event the runtime never raises, and a template path to a step the
workflow does not have. A declared MCP server that is down at startup no
longer stops it: a step calling it fails when it runs, until it joins.

**Removed.** Keys that were accepted and read by nothing:
`observability.report_file` (`--report-file`), `observability.otel.traces`,
`observability.otel.metrics`, `intelligence.budget.reserve`,
`a2a.conversation_ttl`, `store.audit`, and `scope` on a budget block.

## v1.18.0 — MCP 2026-07-28, MCP Events, and kinds of intelligence

Reading the substrate an MCP Events bridge would stand on (RFC 0045) found
eleven defects in agentd's streams, webhooks and resource subscriptions, and
none of them needs Events to matter. Two lost events outright: a stream
consumer moved past an event its start then refused to fire, and a stream
event a webhook had already acknowledged could be overwritten after a crash.
The others went quiet without a word in any log: a trim that skipped a
lagging consumer, a resource subscription a restarted server had forgotten,
a listen stream that ended, a subscribe that failed once and was never asked
again. This is RFC 0045's P0. It adds no Events surface, and every fix has a
test that fails on the old code.

agentd also implements the Instruction Specification at revision 1.1, upstream
345f275, with the S7 resolution manifest and S27 end matter. CI pins that
revision, and both drift checks run against it. Documents gain author notes,
end matter, named and conditional rules, reasons, `unless` and `otherwise`,
typed parameters, overrides, label styles and `!eval`. Some delivered bytes of
existing version-1 documents change too, and the entries below list each one.
agentd-instruction 0.3.0 carries this work; its API is breaking (see
Crates), and it was published ahead of this release.

And agentd speaks MCP 2026-07-28 (RFC 0045's P1): every connection starts
with `server/discover`, the revision with no handshake and no session, and a
server that predates it is reached through the 2025-11-25 `initialize`
handshake as before. Moving there took more than a dependency bump: rmcp
3.5.0, agentd's own fallback (rmcp's would have cut off slow servers and
servers pinned to an older revision), and a 2026-07-28 connection that keeps
working the way a handshake connection did — its listens are not cut when
quiet, an update lost while one re-opened is recovered by a re-read, tool
changes still arrive, and every tool call, a turn worker's included, carries
the headers its tool requires. It was checked live against the official
TypeScript and Python SDK servers and the instruction.md dev gateway before
the switch landed.

Then MCP Events itself (RFC 0045's P2, against SEP-3415 — a draft
extension, defined for 2026-07-28 only): a server's event occurrences reach
declared streams, polled, and everything downstream is what streams already
do. Operators bind event types with fixed arguments; inside an operator's
grant, a workflow's `wait` and the model (the `events.*` tools) subscribe at
runtime. The feature ships in the release binaries and says at load that it
tracks a draft.

And intelligence comes in kinds (RFC 0046). A model is a chat, reasoning or
decision model, reached on a named provider, and every job the agent does —
its turns, thinking, deciding, triage, compaction, the goal check and
approvals — runs on the model its role names. A decision model answers typed
questions with a confidence (`decide`, `classify`, `route` and `judge`,
preflight, the goal check, guarded approvals); where none is configured, the
turn model answers through structured generation, held to the answer's
schema by the provider. A reasoning model thinks at an effort; a step may be
guarded by a decision; preflight may route each turn to a model. Building
the guards found the workflow routing edges broken in six places, each fixed
below.

### MCP Events (RFC 0045 P2, P3)

**Added.**

- `mcp.servers[].events` — a binding: one event type, fixed `arguments`,
  `delivery` (the acceptable modes in preference order; `poll` in this
  release), `into` (a declared stream and subject), `replay`, `rate`.
  Polled on four threads of their own; each occurrence becomes one stream
  event under a deterministic id, `mcp/<server>/<type>/<eventId>`, the
  server's data under `data.payload`. The cursor never moves past an
  occurrence that is not durably appended; a 35-minute dedup set and the id
  make re-delivery harmless; `rate` holds whatever the server sends; a
  `truncated` answer, a re-arm without replay and a schema changed in place
  are `mcp.events.gap`.
- `mcp.servers[].event_grants` — an event type runtime subscriptions may be
  made for, with `fixed` arguments, `max` live subscriptions, a `lifetime`
  and `tools`. A `wait {on: event, subscribe: {server, event, arguments}}`
  subscribes from now, wakes only on its own subscription's occurrences and
  lets go when it leaves the wait; with `tools: true`, the root and workflow
  steps get `events.list`, `events.subscribe`, `events.unsubscribe` and
  `events.subscriptions`. Runtime subscriptions survive a restart; every
  subscribe and unsubscribe is logged and audited. A wait whose subscription
  is refused, taken by a grant change or not kept across a restart fails,
  saying why, instead of waiting for nothing; a reload or restart applies a
  narrowed grant (`fixed`, `tools`, `lifetime`, `max`) to what is already
  live; and the trifecta check reads a subscribing wait's grant stream.
- Discovery at connect, in either capability spelling (SEP-3415's extension
  key, or the sketch's top-level `events` some servers still send), only on
  2026-07-28 connections; `events/list` paged and listed again every
  15 minutes, or at once when the server says its list changed — asked for
  on the standing listen with `eventsListChanged`, and taken off that stream
  before rmcp, whose listen would end on it.
- Every refusal is said once at error level with its reason
  (`mcp.events.refused`: `revision`, `no_capability`, `method_not_found`,
  `unknown_event`, `no_common_mode`, `invalid_arguments`, `forbidden`,
  `not_supported`, `list_too_large`), and nothing is sent where nothing may
  be. Anything that may pass backs off with jitter and keeps its cursor.
- Metrics: `agent_mcp_events_total`, `agent_mcp_events_requests_total`,
  `agent_mcp_event_gaps_total`, `agent_mcp_events_dedup_evicted_total`,
  `agent_mcp_event_lag_ms`, and the `kind="event"` series of
  `agent_subscriptions_active`; the bindings' counts in the status
  `counters`.
- A binding's or grant's stream carries its server's tags (untrusted when
  untagged) into the load-time trifecta check. Bindings and grants are
  operator-only: a served document or a subagent template declaring either
  is refused.
- The `mcp-events` feature, in the release set (and the image, `deny.toml`'s
  graph and the CI matrix).
- agentd-mcp: `McpClient::call_raw` (a request the SDK does not model, with
  what the revision requires, bounded as a whole) and `with_listen_extension`
  / `rmcp_transport::ListenExtension` (filter members and notifications an
  extension adds to a connection's listen).
- The built-in mock serves Events on its 2026-07-28 edge (`--events
  extension|top-level|none`), webhook delivery included (`--hook-ca`).
- Webhook delivery (P3): `delivery: [webhook, …]`, the server POSTing each
  occurrence to the webhook listener at `<webhooks.url>/hooks/_mcp/<binding>`.
  Every arm is a fresh subscription (unsubscribe, then subscribe from the
  stored cursor) under a secret minted for it and held in memory only, so
  what the server abandoned while agentd was away is replayed; the lease is
  refreshed at 80%. The listener checks the Standard Webhooks signature
  before anything else and answers the verification challenge only under it;
  an occurrence is answered `200` once durably appended, `429`/`503` when it
  cannot be kept yet — and while such a refusal is outstanding no cursor is
  persisted, so the server's watermark cannot carry it past an occurrence it
  gave up; a refusal outstanding for 5 minutes pauses the binding until it
  can re-arm. A refresh reporting failed deliveries re-arms from the cursor;
  `gap` and `terminated` envelopes are taken; removal and a credential
  change unsubscribe on the connection the subscription was made on. Load
  checks: the listener, an `https://` `webhooks.url`, no client-certificate
  listener, a credential on the server.
- A `wait {on: webhook}` survives a restart: its record keeps the callback
  route and its auth references (never a resolved secret), and boot serves
  the route again. It could only time out after one before.
- What a run carries is recorded on the stream events it `emit`s, and the
  runs that consume them carry it: a `stream`, `batch` or `correlate` start's
  run, and a `wait {on: event}`'s. A run only the runtime knows to carry
  outside input (an A2A peer's request started it) no longer launders it
  through a stream.
- Webhook idempotency markers are swept on a store without `list` too (an
  MCP or HTTP store that offers none): each period's markers are recorded in
  a small paged index (pages of at most 4 KiB), written before the marker —
  an index write that fails does not keep the marker from being written —
  and the sweep deletes through it, keeping a marker whose delete failed on
  its page until it goes. They were kept for ever there.
- An MCP server down at boot joins when it comes up: dialed again off the
  loop (1 s after the first failure, doubling to 60 s), and the connection
  adopted — its tools added to the registry beside the others' as last
  built, its `subscribe` starts, resource waits and Events bindings restored
  on it (`mcp.joined`); nothing else moves. Until now it joined only through
  a reload that dialed it, or a restart.
- `webhooks.url` (restart-only): the URL the webhook listener is reached at
  from outside, behind a proxy — `https://` (loopback `http://` aside), never
  a wildcard host, with an optional path prefix. A `wait {on: webhook}`'s
  callback URL is built on it, where it was built on the bound `listen`.
- agentd-mcp: `RawHandler::body_limit` — a per-path body cap, answered `413`
  on the declared `Content-Length`, the body never buffered (an over-long
  body was dropped without an answer).
- A served instruction follows its updates by MCP Events:
  `agent.instruction.mcp: {server, resource, events: [...]}` names event
  types of the instruction's server (`instruction.ref.changed`, or `{name,
  arguments}`), each polled for on the server that served it, and an
  occurrence reads the instruction again — a burst of them one read, at most
  one a second (`instruction.event`). They land in no stream; a binding the
  operator declared with the same type and arguments is shared, both kept.
  Beside the `resources/updated` subscription and the refresh timer, never
  instead of them: a server without the type or without Events refuses it
  in `mcp.events.refused`, and the instruction is followed the other ways.

### MCP 2026-07-28 (RFC 0045 P1)

**Changed (breaking).**

- **Every MCP connection starts with `server/discover`.** A 2026-07-28
  server is reached with it alone; an older one refuses it and is reached
  through `initialize` offering 2025-11-25 (or the newest older revision it
  lists). The refusal decides: a `-32020`/`-32021`, a `401`, an unreachable
  server or nothing in common fail the connect; anything else — a `-32601`
  in any frame or status, a `403`, a `4xx`/`5xx`, `{}`, a `202`, silence
  until the connection's timeout — falls back. A fallback refused too names
  both refusals. A re-dial, and a turn worker's or subagent's dial, start
  the way the server was reached.
- **Headers the MCP client sets itself are refused at load**
  (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, `Mcp-Param-*`,
  `Mcp-Session-Id`, `Last-Event-ID`) on `mcp.servers[].headers` and an MCP
  service's headers: a copy went out beside the client's own.
- **agentd-mcp's socket hands back the server's answer:** a JSON-RPC 2.0
  error in a non-2xx body (`401`/`403` excepted) or in an event-stream frame
  with no usable id is the request's answer; a session is adopted only from an
  `initialize` that succeeded. `ListenEvent::Ended` carries `idle`, and
  `ListenEvent` gains `Unavailable` and `FlagsRefused`.

**Added.**

- 2026-07-28-only servers are reachable, and `mcp.connect` says which
  revision a connection negotiated (`protocol`).
- On a 2026-07-28 connection: a listen stream has its own idle bound (10
  minutes, never below the timeout) and an idle cut is said at info; after
  every re-listen the URIs it holds are read again and one that changed, or
  that could not be compared, is woken once (state converges); a listen for the
  server's advertised `list_changed` notifications is held from connect, so
  `mcp.tools_changed` and a warm subagent's tool refresh keep working
  (`mcp.listen.unavailable` once when the server will not hold it); the
  connection lists its tools once at connect, so every call carries its
  `Mcp-Param-*` headers. A `tools/list` answer comes back to the SDK whole —
  a notification a server streams ahead of it goes to the host's queue
  directly — so the headers do not depend on timing inside rmcp (unless the
  server sends a request of its own ahead of the answer).
- `mcp.tool.dropped`: a tool rmcp drops for an `x-mcp-header` annotation it
  rejects is logged, once per tool per connection.
- agentd-mcp: `FirstRequest` and `start_with`, `first_request()`,
  `capability(name)` (any capability member as the server sent it),
  `drain_dropped_tools()`, `with_listen_idle`, `AgentdHttp::with_notifications`,
  `wire::DISCOVER_PROTOCOL_VERSION`,
  `wire::PROTOCOL_HEADERS`/`is_protocol_header`, and the
  `server/discover`/`subscriptions/listen` method names.

**Fixed.**

- A server's own refusal reaches the operator — "Unsupported protocol
  version (-32022)", not "HTTP 400" — and a refused `initialize` names it.
- A response stream the SDK drops hangs up its HTTP connection, which at
  2026-07-28 is the request's cancellation; a replaced listen no longer holds
  its connection and the server's subscription until the socket times out.
- `agentd login`'s RFC 9728 probe finds the challenge whichever check a server
  makes first: a bare `initialize`, then, only after an answer without a
  challenge, a `server/discover` with the standard headers.

**Changed with rmcp 3.5.** Up to 16 POSTs in flight per connection (3.1
sent one at a time); agentd's answers to a server's requests are bounded at
5s; an elicitation's `$schema` and property order are kept.

### Workflow routing edges

A routing edge — a `switch` case, `on_error: goto`, a wait's `on_timeout` —
runs its target past its dependencies. Building decision guards on routed
steps found the edges broken in six places; each fix has a test that fails
on the old code.

**Fixed.**

- A routed step ran whatever its CEL `when` said: the edge marked it ready
  before the guard was looked at, so a guarded case, recovery step or timeout
  branch was never guarded. The edge now skips only the dependency wait; a
  recovery step whose guard declines leaves the failure standing, and the run
  fails with it. A decision guard on a routed step is asked first.
- Inside a body, a wait's `on_timeout` branch ran at the body's entry — before
  any timeout — and the timeout then failed the body anyway. It is parked
  until the timeout routes to it, pruned when the wait is answered, and the
  body completes on it.
- Inside a body, `on_error: goto` never recovered anything: the body failed on
  the failure before its target could run. A failure an edge took fails the
  body only when its target declined or failed; a target routed on in turn
  answers for itself, so a chain of edges runs to its end.
- Inside a body, a step depending on a `switch` case that was not chosen
  stayed pending, and the body never finished. A body prunes the tail behind
  an untaken case, as the top level does, and prunes a step that depends on a
  failure an edge took — a step the top level never runs either.
- Inside a body, a step could run twice: a step that finished inline drove
  the body again, and the outer pass then ran the rest of its ready list a
  second time. Both schedulers now dispatch only a step still pending.
- A routed step caught running by a crash lost its routing on restore, and
  waited on the dependency the edge had routed around — for a recovery step,
  the very step that failed — so the run stalled.

### Kinds of intelligence (RFC 0046 P1–P5)

**Added (P5 — structured generation, decision guards, routing).**

- Structured generation: every call whose answer has a JSON Schema asks the
  provider to hold the model to it — `think` and `agent` nodes with an
  `output_schema`, the `think` tool's, `classify`/`route`/`judge`, an
  emulated decision (a `decide` node, `decide` call or deciding role with no
  decision model bound, answered by the turn model), preflight, compaction,
  the goal check, and the `approval: auto` judge on a closed ask. OpenAI is
  sent `response_format` (`strict` when every object requires all its
  properties, else the schema as guidance), Anthropic
  `output_config.format` beside a reasoning model's effort, a Claude model
  on Bedrock the same in `additionalModelRequestFields`. The wire copy
  closes each object and leaves out the constraints providers refuse; a
  schema no provider constrains (a free-form object, `oneOf`, `not`, a
  conditional, recursion) is asked in the prompt on Anthropic. The answer is
  still validated against the full schema and re-asked on a miss.
- `intelligence.providers.<n>.structured_output`: each provider says how it
  is asked, as the top-level connection does; each link of a fallback chain
  uses its own connection's.
- Decision guards: a step's `when:` may be a decision, `{noul: "<statement>",
  state?, confidence?, model?}`, instead of CEL. It is asked as a `decide`
  step of its own, `<id>.when` — in the run, budgeted and durable like any
  step — on its `model` or `roles.decide`: a decision model natively, else
  the turn model through structured generation. The guarded step depends on
  it alone and runs only when the statement holds (`noul` ≥ 0.5) and the
  answer is sure; otherwise it is pruned as a false CEL guard prunes it (in a
  nested body, skipped), with the tail that depends on it alone. Its default
  state is the step's dependencies' outputs by step id, or the run's inputs
  (a `foreach`/`batch` element in its body). Under a `confidence` (the
  guard's, else `roles.decide`'s) an unsure answer is escalated where the
  model names an `escalate` model and otherwise prunes the step; doubt never
  fails the run. A step a `switch`, `on_error: goto` or `on_timeout` routes
  to may carry one: the edge asks the guard first. A guard on a start node,
  or on a `subgraph` with a body step named `when`, is refused at load, and
  the guard's model is held to the deciding kinds' checks.
- Per-turn routing: `intelligence.routes` maps each model a turn may run on
  to when to use it (`fast: "a quick answer"`, `deep: "careful multi-step
  work"`). Preflight chooses one for each message it looks at — on a decision
  model as one more choice, the routes' criteria its options; on the turn
  model through structured generation, a `route` enum in its schema and the
  routes listed in its prompt — and the turn that answers that message runs
  on it instead of `roles.turn` (`turn.routed {ctx, model}`). No verdict, a
  route under the preflight role's `confidence` (`preflight.route_unsure`;
  the rest of the triage stands) or a route a reload removed meanwhile
  (`turn.route_removed`) leaves the turn on `roles.turn`; the next message
  is routed by its own preflight. Each route is a declared chat or reasoning
  model with a criterion, at most 32, and `routes` with `agent.preflight:
  never` is refused at load. The transcript is compacted to fit the smallest
  window among the turn model and the routes. Operator-only (a served
  document that sets it is refused) and reloadable.

**Changed (P5, breaking).** `structured_output` is `auto` (the default:
natively where the dialect and the schema allow) or `prompt` (never a
format on the wire, for an OpenAI-compatible server that refuses
`response_format`). `json_schema` and `tool` are removed and refused at
load; `prompt` on a `dialect: decisions` provider, which is sent no schema,
is refused too.

**Fixed (P5).** `intelligence.structured_output` was accepted and read by
nothing: every schema-bearing call asked for JSON in the prompt whatever it
said. A step's `when:` written as an object was dropped without a word and
the step ran unguarded; an object is now a decision guard, and any other
shape that is not a CEL string is refused at load. A conversation's
compaction window was fixed when the conversation was created, so a restart
or reload that moved the turn model to a smaller window left a restored
conversation compacting against the old one; it now follows the live
settings at each turn.

**Added (P4 — reasoning).**

- `intelligence.models.<n>.kind: reasoning` — a model that thinks before it
  writes, usable wherever a chat model is, with defaults `reasoning: {effort,
  budget}`; `effort:` on `think` and `agent` nodes and on the `think` tool
  overrides the effort for that call (refused where the model does not
  reason). Each dialect gets its own form: `reasoning_effort` (OpenAI, and
  OpenAI open-weight models on Bedrock), adaptive thinking at an effort
  (Anthropic, and Claude models on Bedrock) or the budget form when the model
  names a `budget` — with no temperature, and the output cap raised by the
  thinking's room, which budget admission counts. A Bedrock reasoning model
  whose id names no family agentd knows is refused at load.
- A turn that keeps calling tools sends the model's own message back as it
  came (Anthropic's signed `thinking` blocks, Bedrock's `reasoningContent`,
  in order) — to that model only: each message that thought records its
  dialect and model, so a fallback or degrade model gets the text and tool
  calls alone. Reasoning never enters the transcript and never outlives the
  turn.

**Added (P3 — decisions in the loop).**

- A role is a model's name or `{model, confidence}`: the threshold a
  deciding role's answers are acted on with (`decide`, `preflight`, `goal`,
  `approve`; refused on `turn`, `think`, `compaction`).
- `roles.preflight` on a decision model: the message's intent, whether it
  needs a plan, its risk and the skills it calls for, as one decision; a plan
  it calls for, or a question it says must be asked, is the turn's to write
  and the turn is told. An unsure answer leaves no verdict (the message is a
  task).
- `roles.goal` on a decision model: `achieved` and `stuck` as two
  statements about the status.
- `roles.approve` on a decision model: a closed ask (an `enum` or boolean
  answer, at the top of its schema or as its one property) is a choice among
  its answers, acted on only above the role's `confidence` — which a
  decision-model approver must set, and which an escalated answer is held to
  as well; an open question goes to the model's `escalate` model when that
  model writes, or stays `UNDECIDED`. The judges' decisions are logged
  (`intel.decision`, with the role).
- `roles.decide`'s `confidence` is the threshold of every deciding node and
  `decide` call that sets none.

**Changed (P3).** No judge, on any kind of model, answers an ask on the
operator's behalf when the run, subagent or peer conversation asking
carries outside input: the ask fails with that reason
(`human.judge.withheld`). The goal check's and the ask judge's tokens are
charged to the instance budget and counted in the status tokens. A
preflight that says a plan is needed (and wrote none) or the message is
ambiguous now tells the turn so, on a chat model too — only when a turn
runs. An auto-answer that does not fit the gate's schema fails the ask and
answers the asker (it waited until its deadline); a gate whose schema is a
bare boolean or number takes the answer as that value.

**Added (P2 — decisions).**

- `intelligence.models.<n>.kind`: `chat` (the default) or `decision`. A
  decision model answers typed questions about a state — `choice`, `noul`,
  `score` — natively, on a provider with the new `dialect: decisions` (the
  endpoint is the decisions resource's full URL; the body is the shape Jev,
  OpenRouter and Strands Decider share). A chat model answers the same
  decision by emulation, one structured call, `calibrated: false`.
- The `decide` node: `{state, questions, model?, confidence?, on_unsure?}` →
  one entry per question plus `model` and `escalated`; on `roles.decide`
  when it names no model. `classify`, `route` and `judge` are the same
  one-question decision on a decision model (`judge` gains `levels:`, a
  score beside its verdict), and the presets they were on a chat model.
- `confidence` and `on_unsure` (`escalate | fail | continue`) on every
  deciding node, and `intelligence.models.<n>.escalate`: an answer under the
  threshold is asked once more on the escalate model (final), fails the
  node, or is handed on `unsure: true`. The default escalates where it can
  and otherwise fails — a threshold is never quietly ignored.
- The `decide` tool for the agent, on `roles.decide`: an unsure answer is
  escalated where it can be, else handed back marked.
- Kinds checked at load: a decision model only where something decides, a
  chat model never on a decisions provider, a chat model's fallback never a
  decision model, the top-level connection never `dialect: decisions`.
- `intel.decision` and `intel.decision.escalate` log lines (answers, never
  the state). The built-in mock LLM answers decisions (a playbook's
  `decisions` rules).

**Changed (P2).** `classify` takes `classes` as a list or a map of class →
what it covers; the `route` and `judge` presets ask for and return a
`confidence`, and a chat `judge` with `levels:` returns a `level`. On a
decision model the three keep their outputs' keys but write no prose:
`judge` has no `reasons` and its `score` is the verdict's probability on
its 0..10 scale (with `levels:`, the position on those levels), and
`classify` and `route` have no `reason`. A `confidence` outside 0..1 is no
confidence: a native one is an error, a chat model's fails the threshold.
A decision's answers are checked whole; a chat model that misses the shape
is told why and asked once more, and the tokens of both are counted.

**Fixed (P2).** The `think` tool, preflight and compaction — and now the
`decide` tool — spent tokens no budget saw: their workers' admissions were
released as granted and nothing charged what they used. It is charged to
the instance and to the conversation they ran for.

**Changed (breaking).**

- **Model choice per job is `intelligence.roles`**: `turn`, `think`,
  `decide`, `preflight`, `compaction`, `goal`, `approve`. Each names a model
  and defaults to `turn`; `turn` is `intelligence.model` said another way, and
  setting both is refused ("say it once"). Three keys are removed, not
  aliased — an old key is an unknown key at load: `intelligence.default` →
  `roles.turn`, `intelligence.preflight_model` → `roles.preflight`,
  `context.summarize.model` → `roles.compaction`. `--model`/`MODEL` are
  unchanged.
- A workflow node with no `model:` runs on its kind's role: `think` on
  `think`, `classify`/`route`/`judge` on `decide`, `agent`/`extract`/
  `summarize` on `turn`. With no role bound, every one runs on `turn`, as
  before.
- The goal check runs on `roles.goal` and the `approval: auto` judge on
  `roles.approve` (both the turn's model until bound). `roles.approve` is
  operator-only, and resolves in the operator's own section — its models,
  its fallbacks, its turn model when unbound — so a served document cannot
  pick the judge of its own gates by declaring a model under its name or
  binding `turn`.
- A turn model the operator names wins over a served document's, in either
  spelling (`intelligence.model`, `roles.turn`); the document's is dropped
  with a warning rather than refused as said twice.
- Refusals name a "model" where they said "tier": `… is not a declared
  model`.
- `intelligence.timeout` is applied: one call's ceiling on the connection
  (default 120 s, which every call used — the key was accepted and read by
  nothing).
- `intelligence.token` wins over `token_file` when both are set, as the load
  warning always said (the file won at the dial).

**Added.**

- `intelligence.providers.<name>` — further connections, with the top-level
  one's vocabulary and nothing more (`endpoints`, `dialect`, `token`/
  `token_file`, `headers`, `auth`, `timeout`), each with its own client,
  failover, breakers and credential refresh, checked by the same rules,
  egress-checked under `egress: closed`, an inline `token` in a file refused,
  reloadable, and operator-only. Every endpoint of a provider dials with its
  own credential; the `AGENTD_INTELLIGENCE_TOKEN*` overrides are the top-level
  connection's alone. A model reaches one by name:
  `intelligence.models.<n>.provider`; a model a served document declares
  cannot name one. A discovered config file that adds a provider is warned
  about, as one that sets `intelligence.endpoints` is.
- `agentd --login intelligence:<provider>` logs into a provider's `oauth2`
  (or `aws` SSO) credential, cached under that target.
- `turn.model` names the `role` and `provider`; `turn.model_fallback` says
  when a fallback served a call; `intel.swap.sent` when a reload handed
  running subagents their model again.

**Fixed.**

- A model's `fallback` is walked: when a model is unavailable — every
  endpoint failed or broken open — the call is asked of its fallback, with
  the fallback's wire model on its own provider, and down the chain. It was
  validated and never read.
- `budget.degrade.model` reaches the worker resolved — a model's wire name,
  on its provider; a model's NAME was sent to the provider as a model.
- A reload set the turn model to the literal `intelligence.model`, ignoring
  `default` and the tiers, and never rebuilt the headers or the OAuth bearer.
  Nothing about a model is copied at startup now: each call resolves against
  the live settings, and a reload that moves any connection rebuilds every
  one.
- A reload reaches running subagents: each is handed its model resolved again
  and applies it at its next turn boundary under `intelligence.swap_policy`.
  The child always honoured the swap frame; nothing sent it, so a warm
  subagent dialed what it was spawned with for as long as it lived, and
  `swap_policy` did nothing.
- A restored subagent resolves its own model again; it was respawned on the
  parent's turn model, whatever it had been spawned on.
- A subagent's stored payload no longer carries its resolved intelligence
  headers, which may hold credentials; only the model reference is kept.
- No temperature is sent to a Claude model — on `dialect: anthropic`, or an
  `anthropic.…` model on Bedrock. agentd asked every call at temperature 0,
  which Claude Opus 4.7 and every Claude model since refuse with a 400: no
  current Claude model could serve a single call. Claude models that still
  take a temperature now run at their own default.

### Security (breaking)

- **A stream carries the taint of what feeds it, and a workflow that reads
  outside input into `sensitive` + `egress` is refused at load.** The root
  grant fold judged servers and the `subagent.run` gate judged a child's
  servers; neither saw text that reached a run through a stream, and workflow
  agent steps had no trifecta gate at all. So a config whose servers were all
  tagged passed, while a webhook `into:` appended a caller's body to a stream
  whose consumer handed it to an agent holding both other legs. Every stream
  now gets a tag set from what the configuration declares feeds it: a webhook
  or A2A `into:`, a template's `mirror_streams`, a run that a webhook or A2A
  start fires and that emits into it, and an `emit` from a run that read a
  tainted stream. A run that reads a tainted stream is judged with every
  server its model-driven steps reach, and so is any run it starts or feeds,
  through a `workflow` or `message` step, a workflow tool, or the tools that
  hand text on (`message.send`, `workflow.run`, `workflow.signal`,
  `subagent.run`, `subagent.send`). The pattern this refuses is a reader and
  an actor in one run, or an actor in a run the reader starts; what passes is
  the reader/actor split `docs/security.md` describes ("Streams carry the
  taint of what feeds them"), where no model-driven step that sees the text
  holds both other legs. It runs at `--validate-config` (over inline
  definitions and those in local files and folders), at start and on every
  reload (over the whole set, `url:` and `uri:` definitions included), and on
  `workflow.create`/`update`; a stored definition it refuses
  is left out of a reload rather than vetoing it. The refusal names the
  workflow, the stream, what feeds it, and the servers that bring the other
  two legs. `security.allow_trifecta` lifts it with every other trifecta
  gate. It is coarse and static, per stream and per server, not data-flow
  tracking; `docs/security.md` lists what it does not follow.
- **A template param that opens an author note or adds end matter refuses
  the spawn.** The spawn guard refused a param value that made machinery,
  but a value carrying `\n<!--` opened a note — and an unclosed note runs to
  the end of the text and is never refused, so every operator rule after the
  param vanished from what the child's model read. A value that made a
  trailing `---` block made end matter, the document's record rather than
  its text. Both are now refused as "introduced directive machinery", judged
  against the template's own delivered text, so a template that quotes a
  `<!--` or ends in a `---` block of its own still spawns. The machinery
  check is judged the same way: it read the folded text a second time and
  refused any spawn whose text did not parse again, but delivered text does
  not always — a verbatim block quoting `MUST[y]` twice is a duplicate, and
  an example quoting `[[must/x]]` dangles once delivery dropped the rule's
  name — so such a template compiled at boot and could never spawn. A spawn
  is now refused for machinery, or a refusal, the params added beyond the
  template's own.
- **A step's `servers:` is a cap.** With `security.policies` set, a tool a
  rule might touch was served through the supervisor's own connections and
  the step's plan still offered every server's tools, so a step held to
  `notes` could call `mail`. A step now sees only the MCP tools of the
  servers it lists, and a subagent's gated list only those of the servers it
  was handed.
- **A workflow tool's `grant` is enforced.** It was not, for root, workflow
  or subagent callers. A tool declared `workflows: false` or `root: false` is
  no longer offered to that caller.
- **A served document opens a webhook route only under the `interface`
  grant.** RFC 0042 lets a document write `workflows`, and a `webhook` start
  or a `wait {on: webhook}` inside one opens a route on the operator's
  listener. `:::!endpoint` needed the `interface` grant to do that; the same
  route written as a `:::!workflow` block or a `:::!config` entry needed
  nothing. Every spelling needs it now, including what a document references
  (`file:`, `url:`, `uri:`, `dir:`), which is judged once it resolves, at
  startup and on every reload. A subagent template opens no route through
  either door, since a child has no listener; before, a route in its
  `:::!config` fragment was accepted at boot and refused by the child at
  every spawn. A `wait {on: webhook}` nested in a body now also needs a
  listener and, on a non-loopback bind, auth, like one at the top level.
- **A definition the agent stores opens a webhook route only under the same
  grant.** `workflow.create` and `workflow.update` stored a `webhook` start
  or a `wait {on: webhook}` (nested ones included) whatever the operator had
  granted, so a route a document could not open, the agent could. They refuse
  one now unless `agent.document_capabilities` holds `interface`, naming the
  step and the grant, for every caller the tool is granted to. The grant is
  restart-only, so a reload cannot drop it; a start without it leaves a
  stored route out (`workflow.stored.invalid`) and keeps it in the store
  until the grant is back.
- **A tainted result read back by a context holding `sensitive` and
  `egress` is withheld.** The taint check followed outside text forward into
  the runs it reached and not back out of them: a workflow, or the root
  conversation, could read a tainted run's output and act on it holding both
  other legs. Every way a run's or a child's result is read back — a sync
  workflow tool's reply, `workflow.run` with `wait`, `workflow.wait` (tool or
  step), `wait {on: run}`, `workflow.status`, `status`, a `workflow` step
  that is not `detached`, a `join`, `subagent.status`, `subagent.await`,
  `subagent.list`, `wait {on: subagent}`, a `plan.update` binding's note,
  the notes a finished run or a child's result leave in the root transcript,
  and an `emit` step's `note:` — now answers a context that holds both legs
  with the run's or child's status and its text (output, error, step
  outputs, a child's instruction) replaced by a marker naming why, and logs
  `readback.withheld`. Who holds both legs is worked out from the same reach
  the load-time check judges, counting everything a context can hand the
  text on to: the root grant with every run it can start and every child
  those can spawn; a run's model-driven steps and everything it hands its
  text on to; a child's template. What a run or a child carries is recorded
  on its own durable record as text reaches it — its definition's taint when
  it starts and again when it ends, an A2A peer's request, signal or
  message, and whatever the run, child or peer that started, signalled,
  spawned or steered it carried — and a reader holding a leg less records
  what it was handed whole. A result is judged by that record, so deleting
  or replacing the definition, evicting the spawner's run, or a restart
  leaves it withheld. A result is withheld only for text the reader was not
  handed already, so a route's own run reading back its child gets it whole.
  A context that holds a leg less is handed the text whole and carries it
  on: its own result is withheld in turn, and what it starts or feeds is
  judged. No read-back is refused at load. The read-back contracts carry the
  run taint in their tags, as a sync workflow tool does, so a policy
  matching `untrusted_input` sees it.
- **Implicit notes are opt-in.** `agent.on_workflow_finished` defaults to
  `ignore` (it was `note`), and `subagent_result` is no longer in the default
  `agent.wake_on`; a warm child's per-turn note now reaches the root only
  under `subagent_result`, where it was written whatever the wake policy
  said. Each carried a run's or a child's text into the root transcript
  unasked. A root that relies on either note sets it.
- **A wait's `on` cannot be templated.** It was rendered at dispatch, while
  every load-time judgement of what a wait opens or reads — the route list
  and its `interface` grant, the taint check — read it as written: a stored
  `wait {on: "{{inputs.mode}}"}` passed both and opened a webhook route,
  with the auth the agent chose, once a run said `webhook`. A templated `on`
  is refused at load and by `workflow.create`/`update`.
- **Webhook idempotency markers are agentd's own.** They lived under
  `wh_idem/`, which `memory.*` did not reserve, so a model steered by an
  injected payload could forge a marker (a real delivery then answered
  `200 duplicate`) or erase one (a replay fired twice). They live under
  `_wh_idem/` now, which `memory.*` refuses. Nothing reads the old keys.
- **The parent refuses an `_instance.emit` into a stream the child's
  template does not mirror,** so the producers the taint check judges are the
  ones the runtime allows.
- **A workflow tool's tags follow the workflow set.** They were derived once,
  when the registry was built, so a reload that changed only the workflows
  kept the tags the previous set derived, and a definition written at runtime
  never moved them. They are re-derived on every workflow change: a reload
  that re-reads the workflows, `workflow.create`/`update`, and a retirement.
  A retired definition whose runs are still live counts until the last of
  them lands, so its runs' taint stays on the contracts that can still read
  their results back — across a restart too.
- **A pinned registry read is bound to the pinned document.** The trust pin
  is chosen by the URI's document id, but the signed `doc` claim was never
  compared with it: under a URI pinned for one document, a registry could
  serve another the same publisher signed, and it verified, with a `reader`
  and without. A read whose signature names another `doc` is now refused
  (`attestation`).
- **A signed `dir:` folder is capped by what its authors attested.** Each
  file was verified, but what it attested was then dropped, so the
  operator's grant reached the folder whole. The folder is now capped by its
  narrowest file. Pins whose keys are all registry JWKS uris were also
  passed over silently for a folder; `agent.instruction.unenforceable`
  now decides that case for a folder as it does for one document, so
  `refuse` refuses it.

### Fixed

- **A `think` or `decide` request is answered once.** The answer left the
  request pending, so the think child's exit answered it again — with "think
  worker exited without a result" — and an agent that read both replies could
  act on the error though the answer had arrived (seen in CI as the `decide`
  tool failing on one feature row). Answering now ends the wait; a
  `context.compact` answered on the spot is no longer left pending either.
- **A child's frames are no longer lost when a signal interrupts their
  read.** The supervisor's handlers are installed without `SA_RESTART`, so a
  `SIGCHLD` — any child exiting — could interrupt the thread reading another
  child's frames; the reader took the interrupted read for the end of the
  stream and stopped, and every later frame of that child was lost: a turn's
  tool request went unanswered until the turn's deadline. Seen in CI as a turn
  that asked `plan.get` the moment a subagent exited. An interrupted read is
  retried now, there and in `exec`'s output capture (which truncated).
- **A subagent template's gate channels are announced in its child.** A
  template whose `human` steps were addressed to a `::!human` with a channel
  loaded, but its child announced nothing, since the prose the child reads no
  longer declares the `::!human`s (the parent's boot warned). The parent now
  composes them into the child's new `agent.gate_channels` — operator-only,
  reloadable; an operator may write it for any configured workflow, and a
  document's own declaration stands where both name a step.
- **A subagent template's variants are judged by the model its child runs.**
  A template with `model: gpt-5.1` under a Claude agent had its
  `:::when{agent="gpt"}` blocks dropped and its `{agent="claude"}` ones kept:
  every template was folded with the agent's own model. Now its own `model:`
  decides (a tier is read as the provider's model), else
  `subagents.defaults.model`, else the agent's — and an instance-tier child
  runs that model: it ignored `subagents.defaults.model`, and the parent's
  `intelligence.default` tier overrode the template's own `model:`.
- **The TUI and web UI keep saying a session expired.** When a session
  expired while a listing was still out (a slow agent, a slow runner), the
  listing's late answer set the connection back to `polling`, and the UI
  showed a live observation that had ended. Once a terminal failure ends an
  observation, nothing else reports the connection's state.
- **A resource subscription no owner wants any more is let go of.** The set
  a connection held only grew: a wait that resolved or timed out, a run that
  ended, an instruction that moved left its URI subscribed for the life of
  the connection, and the server went on notifying for it. Every 5s the loop
  unsubscribes what no armed `subscribe` start, suspended `wait on: resource`
  or resource instruction wants (`mcp.unsubscribed`). A workflow a reload
  retires keeps its start's URI subscribed when a wait or the instruction
  still wants it — it used to look at other workflows' starts only. A fresh
  wait's first subscribe is bounded by the management timeout, like every
  other subscribe from the loop.
- **A config the loader refuses on reload is said in its own words.**
  `config.reload.invalid` printed a load failure debug-formatted
  (`Usage("agentd: …")`, quotes escaped).
- **`subagent.status` and `subagent.await` answer a child that finished
  without an error.** Their reply carried `error: null`, which their own
  contract types as a string, so a model asking about a child that had
  finished cleanly was handed a schema error in place of its status. `error`
  is now present only when there is one.
- **A stream consumer moves past an event only once it fired.** The offset
  moved first, and the firing could then be shed under pressure, refused by
  a freshness freeze, or lost when the inbox write failed (its error was
  discarded). The event was consumed all the same and never offered again; a
  `batch` lost the whole batch and a `correlate` join a completed set. Firing
  a start now says what became of it, and a consumer moves past an event only
  when it was accepted. Runs that pressure or a freeze used to drop now fire
  later. Two refusals would repeat for ever, so they are discarded by name
  instead of holding the consumer: an `inputs` mapping that cannot render
  (`start.inputs.invalid`), and a start bigger than `store.max_value_bytes`
  (`start.too_large`, new). Their lines name every event they held. A held
  join stops walking the stream and keeps its refused set in `pending`, so
  `max_pending` still counts it and no event sharing its correlation is lost.
  A store read error holds a consumer at that seq (`stream.read.failed`)
  instead of skipping a whole backlog unfired; a corrupt record is named
  (`stream.event.corrupt`) and skipped. A held consumer's refusal line is
  written once, when the hold starts.
- **An acknowledged stream event is never overwritten.** An event was written
  under a key derived from the stream head, and the head lives in the
  debounced manifest, so a process killed between the two left an event past
  the head that the next life overwrote. Event keys are create-only now: an
  occupied key is kept and the append steps over it (`stream.head.recovered`).
  A webhook `into:` saves the stream head before its `202`.
- **A job waits for its last `forward:` before it exits.** An `emit …
  forward:` pushes on its own thread, and a job-shaped instance exits the
  moment its run is terminal, so the push of the run's last emit was killed
  mid-dial whenever it was slower than the final checkpoint. The idle exit
  now waits for every push in flight; each is bounded by its own 30s
  deadline.
- **A trim past a lagging consumer is said.** `stream.consumer.skipped`
  (stream, workflow, node, from, to, events) is logged once per skip, and
  `agent_stream_lag{stream,consumer}`, named in RFC 0035 and never built, is
  written on every consumer pass (32 named consumers per start kind, the rest
  in one `other` series).
- **A webhook is marked seen only once it is kept.** The idempotency marker
  was written before the fire or append, so a delivery refused with `503`
  was answered `200 duplicate` on the sender's retry and lost. It is written
  once the run is admitted or the event appended, and a route's `signal:`
  goes out at the same point, so a retry is processed and wakes a waiter
  once. A firing the runtime refuses is no longer answered `202`: shed,
  frozen and a failed inbox write answer `503`, an `inputs` mapping that
  cannot render `422`, a start too large for the store `413`, and a
  `respond: sync` route is answered at once instead of waiting for a run that
  never starts. Markers answer replays for seven days and are then swept in
  whole buckets, without reading a live marker; a store without `list` keeps
  them. Markers written by an earlier release are not read, so a replay that
  straddles the upgrade may fire once more.
- **A server that forgets the session is re-dialed and its subscriptions
  restored.** A restarted MCP server forgot every subscription it held, while
  agentd's transport never said so: each call failed as a transport error
  until a reload, and a later subscribe returned early as "already covered".
  A `404` on a request that carried the session is now `SessionExpired`, the
  SDK no longer handshakes again behind the runtime's back, and the runtime
  re-dials (bounded by the management timeout, backing off 1s to 30s while
  the server refuses). The subscriptions are restored from what wants them:
  the armed `subscribe` starts, the suspended resource waits, and the
  resource instruction, which is also read again. It logs `mcp.disconnect`
  and `mcp.connect` with `reason: session_lost`.
- **A listen stream that ends is opened again.** The `subscriptions/listen`
  pump stopped silently. It now logs `mcp.listen.ended` and listens again
  with the same filter, backing off 250ms to 30s; a replaced pump is aborted
  rather than left listening with the old filter, and SDK notifications,
  which the pump dropped, wake it. A listen's acknowledgment is checked: a
  URI it leaves out is refused rather than recorded as watched, and a
  re-listen that comes back narrower is said (`mcp.listen.narrowed`) and
  retried. This path serves MCP `2026-07-28` connections (see the P1
  section above).
- **`resources/subscribe` needs the server's capability.** It was sent
  whether or not the server advertised `resources.subscribe`, though the docs
  said it never was, so a server that ignored it left a start or a wait
  waiting on nothing. A `subscribe` start now logs
  `start.subscribe.unsupported` at error level, a `wait {on: resource}` step
  fails naming the capability, and a resource instruction logs
  `instruction.subscribe.unsupported` once.
- **A failed resource subscribe is asked again.** A URI was recorded before
  the server call, so a failure left it recorded and every retry answered
  "already covered" without contacting the server. It is recorded once the
  server accepts it; adding a URI sends only that URI; and a subscribe that
  fails in a way that may pass (a timeout, a `5xx`, a session lost mid-call)
  is retried from the loop on a 1s to 30s backoff.
- **A restored resource wait is subscribed again at boot.** Its record
  survived a restart; the subscription that wakes it did not, and boot armed
  only the `subscribe` starts, so it sat until its timeout. Boot and reload
  now share one restore. A wait that can never be woken fails its step
  (`wait.resubscribe.fail`): its server is gone from the config, or does not
  offer `resources.subscribe`. A configured server that is only down at boot
  leaves its waits parked, said at error level, until a reload connects it.
- **The launcher writes each terminal line in one piece,** so a sign-in
  prompt is never read, or interleaved, without its "[n more waiting]" count.
- **An instruction's `SHOULD NOT:` reached the model as `**SHOULD:**`.**
  The keyword maps to the same kind as `SHOULD:`, and delivery labelled a
  line by its kind alone, so a prohibition was delivered as a
  recommendation; `:::should{not}` lost its flag the same way. Both now
  deliver `**SHOULD NOT:**`, from the registry's keyword flags and negated
  labels.

### Changed (breaking)

- **A2A runs on the A2A project's official Rust SDK.** The listener is the
  official server (`a2a-server-lf`) over agentd's own `RequestHandler`, the
  wire is its canonical ProtoJSON (`a2a-pb`) and the types are `a2a-lf`, from
  [`a2aproject/a2a-rs`](https://github.com/a2aproject/a2a-rs); the community
  `a2a-rs` crate, `buffa`, `buffa-types` and the vendored `connectrpc` are
  gone, and so is the crates.io build's need for `cmake` and a C++ compiler.
  agentd's identity, roles, admission and error fidelity are unchanged in
  front of it. Where the old library differed from the specification, agentd
  now follows the specification:
  - a streaming send and `SubscribeToTask` close at a terminal state only
    (A2A 1.0 §3.1.2, §3.1.6) — a task waiting at a gate keeps its stream;
  - `SubscribeToTask` on a task that has ended is `-32004` whatever the
    request carries: `Last-Event-ID` no longer replays a task's past
    transitions (a reconnecting client subscribes again and gets the task as
    it is, or reads an ended one with `GetTask`). The TUI and web UI let a
    stream go at a gate themselves and follow the task again when it moves;
  - a `pageSize` of 0 or less in `ListTasks` or
    `ListTaskPushNotificationConfigs` is "not specified" (the default page),
    as proto3 and the SDK read it, rather than refused;
  - task and context ids are the SDK's UUIDv7s (time plus 74 random bits);
  - a message that names a task and a different `contextId` is refused
    (`-32602`) by agentd's runtime, as the old library refused it (§3.4.1).
- **A2A streams are agentd's own.** Each task's transitions are published
  into a per-task channel, and every stream opens with the task as it is and
  carries only the transitions after that snapshot, in the reactor's order. A
  blocking `SendMessage` still waits at most 25 seconds for its task to
  settle.
- **A `schedule` that could never fire is refused at load.** The runtime
  drops a clock it cannot read, so a schedule with no `cron`, `every` or
  `at`, an `every` or `at` that is not a duration (the docs offered
  `at: "02:00Z"`, but `at` is a delay), a `cron` that does not parse, or a
  `cron` on a build without the `cron` feature validated and then never ran.
  An `every` beside `cron` or `at` is refused too, because `every` is read
  first and the other never was. An `at` beside a `cron` is still the first
  occurrence before `cron` takes over. As with the removed fields, a run in
  flight on such a definition is refused at the first restart, and a stored
  one no longer loads.
- **`--validate-config` parses workflow definitions in local files and
  folders.** It parsed inline ones only, so a definition in a `file:`, a
  `dir:` or the `workflows/` folder beside the config validated whatever it
  held, and the first real start refused it with exit `2`. These are local
  reads, so they are now parsed, their `config.*` references resolved, a
  name they share refused, and the stream-taint check run over them, as for
  inline ones. A secret only they name is still checked at start, where
  `--prompt-missing` can ask for it.
  `url:` and `uri:` definitions are still read at startup, because reading
  them dials.
- **An instruction document's names are unique across the whole document,
  and its keyword lines read the 1.1 grammar.** A name was judged among
  top-level blocks only, so a rule or a machinery block named inside a
  `:::when`, a section or another container could repeat a name in use, and
  could not be referenced. Names are now judged document-wide (S26): a name
  reused inside a nested container refuses (`duplicate-identity`), and a
  wiki-link or `@kind/name` resolves to a nested block. An `@` inside an
  `if`, `because`, `title`, `trigger` or `description` attribute, or a
  skill's `when`, is text and no longer a reference; anywhere else an
  unqualified `@name` still refuses. `MUST[name]:` names a one-line rule
  (S12), `MUST (if …):` gives it a condition (S15), and a `BECAUSE:`
  paragraph after a rule is its reason (S14); a rule that already has
  `because=` and is followed by one refuses (`because-repeated`). A skill's
  `trigger` is what the catalogue says it is for, with `when` as its alias.
  How these lines are delivered is the 1.1 delivery's, below.
- **An instruction document reads author notes, end matter and `!eval`, and
  holds attribute values and overrides to the 1.1 registry.** A line that
  begins with `<!--` at column 0, outside fenced code and front matter,
  opens an author note (S9), which ends at the first line holding `-->`:
  nothing in it is parsed, so a commented-out `:::!workflow` no longer loads
  and a `[[kind/name]]` in it is not resolved — in a set's rows too, and
  the 1.1 delivery below strips it. A document may end with end matter (S27): after a blank line, a
  `---`, a YAML mapping and a closing `---` as its last lines. It is the
  document's record: a document with any block no longer delivers it, and
  end matter there that is not a YAML mapping refuses the document
  (`end-matter-yaml`). A document with no block at all is held to the same
  rule through the delivery gate below. A bare
  `:::eval` is prose, as is any machinery name registered after version 1
  (S23); `:::!eval` loads and needs a name; a `target=@kind/name`, when
  written, must resolve. It configures and delivers nothing. A value outside an
  attribute's schema `enum` or `pattern` (`::param{type=integer}`,
  `:::output{schema=reply}`) refuses (`attribute-value`), on a block, on
  each row of a set (at the set's line, where the reference reports it, and
  once however many rows share the value), and on a front-matter
  `parameters` entry. A `:::when`
  or `:::unless` with no condition refuses (`missing-attribute`), and so
  does an `overrides` that names a guardrail (`override-guardrail`) or a
  stronger rule (`override-stronger`) in the same document. An unknown bare
  container's body is read raw to its first closing fence, so a fence
  inside it no longer opens a block; one nested in another block's body
  now delivers its text, which was dropped (`:::note` holding an
  `:::aside` delivered `A. C.` and now delivers `A. B. C.`). An unknown bare
  leaf (`::aside{…}`) stays in the text as written, where it was dropped. A
  blockquote alert is read as `x-grammar.alertOpen` reads one — `>` at
  column 0 and one word, `> [!NOTE]` — so an indented one, or `> [!SHOULD
  NOT]`, is a plain quote and delivered as written, where it was read and
  delivered as a rule. A `MUST[x]:` in a YAML section's description is that
  description's text and declares no `must/x`. Front matter may be empty
  (`---` then `---`), and an integer `spec: 1` reads as the version `"1"`.
- **An instruction document is delivered block by block, in its own label
  style.** Delivery re-normalised the whole spliced text, keyword by keyword,
  so it could not tell a rule from a keyword line quoted in an example, and a
  rule nested in a body was delivered raw or not at all. Every block is now
  rendered once, from the block, as the reference does (`deliver.ts`), and a
  prose body is delivered by the same rules. For a version-1 document that
  changes the delivered bytes:
  - A rule's name never reaches the model (S12): `NEVER[x]: …` delivers
    `**NEVER:** …`. A condition renders, `**MUST (if c):** …` (S15), and a
    reason goes on its own line straight after its rule,
    `**BECAUSE:** …`, keeping its line's indentation and list marker and
    dropping the blank lines before it (S14); a container's `because=` goes
    after its body.
  - An alias delivers its canonical label (`ALWAYS:` as `**MUST:**`,
    `AVOID:` as `**SHOULD NOT:**`), and `:::info` is labelled `**NOTE:**`,
    not `**INFO:**`.
  - A list marker is kept as written: `* MUST:` and `1) MUST:` were
    rewritten to `- ` and `1. `.
  - A keyword line that is indented is prose and delivered as written,
    because the keyword grammar matches at column 0; it was bolded.
  - An example is quoted (S16): `**EXAMPLE{ (avoid)}{ — title}:**` on its
    own line, then the body as written, with no keyword bolded and no
    reference degraded in it. An output is `**OUTPUT{ (format)}{ —
    title}:**` on its own line, then its body as prose (S17); its schema is
    never delivered.
  - A keyword line in an unknown bare block's body, or a bare `:::eval`'s,
    is no longer bolded: the body is delivered raw, fences removed (S23).
  - A rule inside a body — an output, a context, a kept `when`, a tool — is
    rendered as a rule; one inside a `:::context` was dropped.
  - Author notes are never delivered (S9), in prose or in any body — a
    glossary's and an inert block's included — and neither is end matter,
    an included document's included (S27). A `verbatim` body keeps `<!--`
    as written, and so does fenced code.
  - A `::!human` with `may` says what the role may be asked for: `[human
    role "x" may be asked (may: approve, deny)]`.
  - A reference inside an inline code span is no longer degraded, and a
    line of only spaces or tabs is delivered empty.
  - A skill written with a trigger says when to use it (S11): `[skill "x" is
    available — use it when …; reference it as @skill/x]`, from `trigger` or
    a skill's `when`, `trigger` winning.
  - The skill catalogue's body is rendered as the skill's prose would be
    delivered — rules labelled and never named, notes stripped, variants
    selected, includes inlined — where it carried `MUST[name]:` raw. It
    still substitutes no parameter, and it accounts for nothing the
    delivery does: an include in it spends none of the delivery's 1 MiB,
    and an override is neither applied nor found in it.
  - `delivery: {labels: plain}` delivers `MUST: x`, and `delivery: {labels:
    tags}` delivers `<must>x</must>` (a multi-line body opens the tag on its
    first line and closes it on its last; an example and an output stand
    their tags on lines of their own); the default is still bold (S25). An
    included document is delivered in its own style. A context, a tool, a
    form and a glossary are the same in every style.
- **An instruction document's variants, parameters and overrides follow
  revision 1.1.** For a version-1 document that changes the delivered bytes:
  - `:::unless` and `:::otherwise` select their body (S10), where both were
    delivered unwrapped. An `unless` is dropped only when every condition's
    key is known and matches. An `otherwise` is kept when no `when` or
    `unless` in the run right before it was kept — only blank lines and
    author notes may separate them, in the same parent — and one with no
    run is always kept; attributes on it are ignored.
  - A parameter value that does not fit its declared type (`number`,
    `boolean`, `enum`, `url`, `duration`) is not substituted: the
    `${name}` placeholder stays, and the default does not take its place.
    A default that does not fit is no value either, `example` never is,
    and only a value that fits is a fact a `when` or `unless` matches
    (S18). A front-matter default written as a YAML number or boolean is
    now used, where it was ignored, and a YAML list of `values` is listed
    by a form as `one of: a, b`.
  - `${x}` inside fenced code is no longer substituted (§3.4 rule 4); in an
    inline code span it still is, as the corpus pins. Whether a line is
    code is read from the source, so a rule whose body opens with a fence
    (`**MUST:** ```sh`) keeps it a fence.
  - A substituted value is capped at 2000 bytes, cut on a character
    boundary (§3.5 "size-capped"); a long default written many times
    delivered a copy each time.
  - A `param` declares wherever it is written, in a `when` or any other
    body as at the top level (§5.2); one in a body was ignored and its
    placeholder delivered raw.
  - An included document is resolved with its own parameters only (§5.2
    include rule 1). The includer's parameter values reached it as `when`
    facts, so its variants selected on a value its `${}` did not
    substitute, and the includer's substitution ran over its inlined lines,
    filling placeholders it left with the includer's values and
    substituting a value it had inserted again. Now an include sees the
    runtime facts and its own parameters, and its lines arrive substituted
    and are not touched again.
  - Where a runtime fact and a parameter share a key, a variant selects on
    the fact and `${key}` substitutes the parameter, as before; the
    reference lets the parameter win both, and which is right is open
    upstream.
  - `overrides="kind/name"` suppresses the rule it names, and its reason
    (S24). The target is looked up in the document, then in what it
    includes, in include order and depth first; a guardrail, or a rule
    stronger than its overrider, in an included document is kept. An
    `overrides` declared inside a dropped variant does not apply, and a
    target the document has only inside a dropped variant is looked for in
    what it includes. The skill catalogue's bodies are rendered without
    overrides.
  - The includes of one delivery are capped at 1 MiB inlined together; an
    include past the cap delivers the not-available note.
- **Machinery folds from an instruction document's top level only, and
  anywhere else is refused.** A `:::!tools`, `:::!workflow` or any other
  machinery block nested in a body — a `when`'s, kept or dropped, a
  `context`'s, a skill's — parsed, was never folded, and the document loaded
  as if it were not there: `:::!tools deny: [exec]` inside a `:::when` denied
  nothing. It is refused now (`nested-machinery`), naming the block and the
  body it is in; a sub-block in its parent (`case` in a `test`) is its
  parent's and is unaffected. An included document folds no configuration,
  so one carrying machinery is not available and delivers the not-available
  note, where its acknowledgement told the model of a workflow or a tool
  policy nothing had loaded. A machinery opener that only delivery reads —
  inside an alert's quoted lines, which parse reads as text — is delivered
  as the text it is.
- **An instruction document nests at most 32 blocks deep.** A block inside
  more than 32 others is refused (`nesting-depth`) and not read: fences of
  one length nest, so ten thousand `:::when` lines overflowed the reader's
  stack and aborted the process. Delivery renders a container's body from
  what parse read, where it read every body again at every level, so a
  megabyte nested a thousand deep took seconds; it now costs what the same
  text costs flat. A chain of bodies only delivery reads again — an alert
  quoted in an alert, a keyword's text opening with a keyword — is refused
  past 64.
- **agentd answers `when` and `unless` with `host`, `model` and `agent`, and
  `agent` is the model family.** Revision 1.1 made `agent` the model family
  (`claude`, `gpt`, …), and agentd supplied `agent=agentd`. It now supplies
  `host=agentd`; `model`, the model its turns use by default as the provider
  receives it (`intelligence.default`, else `intelligence.model`, a tier
  resolved to its `model`); and `agent`, that model's family when its id
  names one (`claude-*`, `gpt-*` and `o1`/`o3`/`o4-…`, `gemini-*`,
  `llama*`, `mistral*`, read from the id's last `/` segment with a Bedrock
  `anthropic.` prefix removed). With a recognised model,
  `:::when{agent="agentd"}` is now dropped and `:::when{agent="claude"}` is
  kept for a Claude model; with an unrecognised one, `agent` is an unknown
  key and both are kept (rule 3). The facts come from the operator's
  intelligence section, read before the document's `:::!config` merges under
  it, so a document cannot choose what its own variants are decided by.
  `environment` and `locale` are not supplied. Subagent templates are now
  folded with the same facts, where they were folded with none, and so are
  an OCI re-pull and a registry read. A reload that changes only the model
  reads a registry instruction again for the new facts; it kept the variants
  chosen for the old model while turns went to the new one, and reported
  the reload applied.
- **Delivered text is never delivered twice.** Delivery is not idempotent: a
  second pass turns `plain` labels back into bold, a fence or keyword line
  quoted in an example into a live rule, and a quoted `<!--` into a note
  that deletes what follows it.
  - A registry read with `md.instruction/resolution: resolved` is text the
    registry already delivered for this reader, and is used as served:
    nothing is extracted from it and nothing folds. Its
    `md.instruction/deliveredDigest` must be the digest of the bytes served,
    or the read is refused and the running instruction kept ("registry
    delivered text does not match its deliveredDigest"). A `raw` read, or one
    with no resolution, is delivered by agentd as before: the registry stamps
    `deliveredDigest` on every read, so the digest alone says nothing about
    who delivered. `instruction.loaded` for a resource read gains
    `resolution`. Under an `agent.instruction.trust` publisher pin a
    resolved read verifies through its delivery attestation — its digest is
    over the delivered bytes, and its manifest's authored digest is the one
    the author signed — instead of comparing the author's digest with bytes
    the author never wrote, which refused every pinned resolved read as a
    digest mismatch. A pinned source with no `reader` cannot check a
    delivery attestation, so a resolved read under it is refused by that
    name: read it raw, or pin `reader`.
  - An instance-tier child's instruction is delivered once, by the parent.
    The parent writes the template's delivered prose, params folded in, into
    the child's config, and marks the child's environment with that prose's
    digest; the child uses its instruction as written only when it is an
    instance child and its instruction is exactly that text. The mark is
    internal: no config path or `AGENTD_` alias reads it. The parent's own
    check of the composed config before the spawn no longer delivers that
    prose either; it refused templates the child would have used as
    written. A child respawned after the parent's restart is told the same,
    from the composed config it reads.
- **A document with no fence is delivered when it has anything delivery
  touches, so it can now be refused where it used to load raw.** agentd ran
  delivery only on text with a block in it, so a fence-free document of
  keyword lines, author notes or end matter reached the model as written:
  `MUST[x] (if c):` and `BECAUSE:` unrendered, and the notes and the record
  that S9 and S27 say are never delivered, delivered. The gate is now
  anything delivery renders, removes or refuses: a block (a leaf of a
  registered kind included), a keyword, alert or reason line, an inline
  `[[kind/name]]` or `[Label](#kind/name)` reference, a column-0 author
  note, front matter at line 1, or end matter. It
  applies to the agent's instruction at load, an OCI re-pull and a registry
  read alike (a registry's resolved read and an instance child's
  parent-delivered instruction are still used as served). Plain prose with
  none of these is still the model's byte for byte. Going through delivery
  is going through its refusals: such a document is now refused for
  `spec: "2"`, front matter that is not valid YAML, a dangling
  `[[kind/name]]`, a duplicate `MUST[x]`, or malformed end matter.
- **A `dir:` source drops each file's end matter, and `agent.prompt` drops
  end matter from every source.** End matter is a document's record, and
  only the last thing in a document is end matter, so in a combined folder
  every file's record but the last sat mid-text as prose. Each file's but
  the last is now split off before the files are joined, without a
  warning; the last file's ends the combined document and is read there as
  the same file's is read alone, so a `---` block that is body just before
  it stays body. Malformed end matter in any file refuses the source,
  naming the file (`… dir <dir>: <file>: end matter is not valid YAML:
  …`). This covers the agent's instruction, a subagent template's and
  `agent.prompt`'s `dir:`. A pinned folder's per-file signatures are still
  checked over each file's full bytes. A prompt from any source, `text:`
  and a literal included, now loses its end matter too, with a warning
  naming `agent.prompt` and the lines dropped, since a task typed at a
  terminal can end in a `---` block meant as text; malformed end matter
  refuses with `agent.prompt: end matter is not valid YAML: …`. Nothing else
  in a prompt is processed: it is the task, not an instruction document.
- **`/hooks/_` is agentd's.** A `wait {on: webhook}` callback is armed under
  `/hooks/_cb/`, and configured routes match first, so a route there could
  take a suspended run's callback. A `webhook` start `path` or a wait's
  `webhook.path` under `/hooks/_` is refused when the workflow is parsed,
  wherever it came from.
- **The §7 delivery manifest is the S7 shape, and a delivery whose embedded
  manifest is not is refused.** The manifest is typed: counter ids
  (`when#1`, not a source line), each parameter's declared `source`, the
  facts a variant compared, includes by `target`, `limits` with both
  `include_depth` and `include_bytes` (UTF-8), and `unresolved`. Its signed
  form is RFC 8785 JSON without `authored.version`. A registry that still
  embeds the earlier shape (`limits: {}`, no `unresolved`) fails delivery
  verification wherever a trust pin sets `reader`.

### Removed

- The start fields nothing read: `schedule.tz`, `schedule.jitter`,
  `schedule.catch_up`, `subscribe.coalesce`, `subscribe.deliver`,
  `subscribe.on_no_listener` and `signal.deliver`. They parsed and changed
  nothing (a `tz` ran its cron in UTC regardless). A workflow that names one
  meets the generic unknown-field refusal. That holds for what was stored
  before the upgrade too: a run in flight on a definition that named one is
  refused at the first restart, because the definition it is pinned to no
  longer parses (`workflow.pin_missing`, then `run.refused`), and a
  definition stored with `workflow.create`/`update` that names one no longer
  loads (`workflow.stored.invalid`). The shipped examples, the docs, the
  published schemas and the site editor no longer offer them, and a docs
  check now holds every node table, including a row that names a family of
  kinds, to the fields the node catalogue gives those kinds.

### Tooling

- CI builds clean on Rust 1.99, and a failed clippy step no longer skips the
  test steps after it, so a lint error cannot hide a test failure. The job
  still fails.
- CI checks the vendored Instruction Specification against one pinned
  upstream revision, not upstream's moving main. Both drift checks run by
  name in CI and in `scripts/ci-gate.sh`, and a run that skipped fails: a
  skipped drift test still reports `ok`. The local gate reads the pin from
  `ci.yml` and fails when it cannot reach that revision.
- agentd-instruction is linted with and without `sign`, and tested in its
  default build, in CI and in `scripts/ci-gate.sh`. Its docs are built with
  rustdoc warnings denied in both builds, so a broken intra-doc link fails
  the gate instead of shipping to docs.rs.
- `release_matrix.rs` holds the crate README and the corpus `UPSTREAM.md` to
  `ci.yml`'s spec pin.

### Crates

agentd-mcp 3.0.0 has breaking API changes: `McpError::SessionExpired` is a new
variant, and `capabilities()` and `protocol_version()` return owned values,
because the negotiated state now belongs to the live connection, which a
re-dial replaces. It now needs rmcp ^3.5, connects discover-first (see the
P1 section), and `HttpTransport::send` returns a non-2xx JSON-RPC error body
as the response.

agentd-instruction 0.3.0 re-vendors Instruction Specification 345f275
(registry revision 1.1); CI pins that revision. Every source file in it now
carries the crate's own `MIT OR Apache-2.0` header; seven still said
AGPL-3.0-only from before the 0.2.0 relicence. The schema and the whole
conformance directory (corpus, refusals, advisories, README, LICENSE) are
upstream's bytes. A name is required where the schema's rules require one,
not wherever a kind has identity: 1.1 gives every prose kind identity, and an
anonymous `MUST:` stays valid. The conformance runner compares every
vendored artifact, and each one passes; a file it does not know how to
compare fails as an unknown artifact.
Revision 1.1 registers `unless` and `otherwise` as structural kinds. A
structural block with a body that is not a variant delivers that body
unwrapped: a block the registry knows is never dropped from the delivered
text while the load reports success.

`doc::contains_blocks` is replaced by `doc::needs_delivery`, which is true
for anything §3.5 delivery renders, removes or refuses — a block (a leaf of a
registered kind included), a keyword, alert or reason line, an inline
reference, a column-0 author note, front matter or end matter — and false
for plain prose, which delivery would hand back unchanged up to layout (a
run of blank lines collapsed, leading and trailing ones dropped). The
conformance runner checks that over every line and every document of the
vendored corpus.

Instruction refusals carry their Appendix B code; config.invalid text is
unchanged. agentd-instruction's `Refusal` is now `{line, code, message}`
from `doc::parse` to the API: `doc::parse`, `fold`, `fold_with_params`,
`fold_full`, `extract`, `extract_with_facts` and `check_grants` return or
push `Vec<Refusal>` instead of `Vec<String>`. `message` no longer carries
the `line N:` prefix, and `Display` puts it back, so the printed text is
what it was. `From<String>`, `message_body()` and the string-parsing path
behind them are removed. New `CODES` lists every code (Appendix B, plus the
`schema` code a fixture pins), and `UNDETECTED` names the Appendix B codes
this crate never emits, with the reason. The refusal fixtures are matched by
line, code and message. A reference cycle and unreadable front matter now
name a line, as Appendix B and the other ports do: `line N: reference cycle:
skill/a → skill/b → skill/a` (it was `reference cycle through skill/a`), and
line 1 for the front matter.

agentd-instruction reads the rest of the revision 1.1 registry: labels and
negated labels, keyword flags, rule strengths, the reason keyword, context
keys, label styles, reserved bare names, the sigil table, the wire floor and
the revision, and per kind `x-alias-of`, `x-acknowledgement-trigger` and
`x-body-schema` (kept as data, never used to refuse), and per attribute its
`enum` and `pattern` (`Registry::attr_rule`). Keyword lines are matched by
`x-grammar.keywordLine`: at column 0, with an optional `[name]` and
`(if …)`. In the tree a keyword's flags (`SHOULD NOT` sets `not`), its name
and its condition are attributes, an alias kind stays as written, a rule's
reason is `attrs.because`, and `frontMatter` appears only when the document
has front matter. `Block` gains `reason` and `Document` gains
`has_front_matter`.

agentd-instruction reads author notes (S9), end matter (S27) and `!eval`
(S23), and enforces attribute values and overrides (S24). `doc::Node` gains
`Note` and `Inert`: an unknown bare block, or `eval` written bare, is an
`Inert` node rather than a `Block` of prose disposition, and the tree never
shows one. `Block` gains `notes`; `Document` gains `end_matter`, and its
`source` excludes end matter while `raw` keeps it. New:
`doc::split_end_matter` and `SplitEndMatter`, `doc::reserved_bare_names()`
and `Registry::needs_attrs`. `tree_json` emits `endMatter` after the blocks
when the document has end matter. Two choices differ from the TypeScript
reference and are to be raised upstream: an empty `:::unless` refuses as
`missing-attribute`, the Appendix B condition, where the reference reports
`schema`; and the corpus does not pin the line `end-matter-yaml` names,
which here, as in the reference, is the first end-matter line.

agentd-instruction delivers each block from its tree, in the new private
`deliver` module. `doc::fold_full` takes `(doc, granted, params, facts,
resolver)`: the include depth and the cycle path are its own. The keyword
normaliser is gone, and so is the `**EXAMPLE` literal.
`InlineSkill.body` is the rendered skill prose. `Block::delivery_body` is
what a machinery block's recorded `content` reads; delivery reads the
source.
`Extraction` gains `overridden`, the rules an override kept from delivery,
and `unfound_overrides`, the document's override targets found nowhere.
`CODES` gains `nested-machinery` and `nesting-depth`, this reader's own
limits, which Appendix B has no row for; new `NON_CATALOGUE` lists them with
`schema` (to be raised upstream). A container's child `Block` now carries its
`region` in the document body (it was `(0, 0)`), and `Block` carries the
layout of a container's body for delivery, so it can no longer be built
outside the crate.

agentd-instruction accounts for the §7.4 resolution manifest (S7) in the
delivery walk, and the corpus's `manifest.json` and `manifest.canonical.json`
are compared: the first by structure and as pretty bytes, the second byte for
byte. `Manifest` is typed — new `ParameterUse`, `Fact`, `Include` and
`Limits`; `Authored.version` is an `Option`, and every field §7.4 requires
has no default — with `signed_form()` and `canonical()`, the RFC 8785 bytes
a delivery attestation covers. Digests are in every build: `ring` is a
normal dependency, `digest`, `author_digest`, `strip_front_matter_signature`
and `front_matter_id` moved from `sign` to the crate root, and `sign` gates
JWS/Ed25519 verification only. The `dump` example prints `canonical` too,
and takes a corpus case directory, resolving includes as the runner does;
its `tree` mode prints the fixture's tree with members in `serde_json`'s key
order, not byte for byte.

The manifest accounts for the delivered text and nothing else. A name the
delivered document and an include both substitute is listed once per
distinct source and value, sorted by name, then source, then digest, so
every value in the text is accounted for. The reference de-duplicates by name
per substitution pass and lists such a name twice, and the corpus pins
neither; this is decided here and is to be raised upstream for S7. A key
compared twice records its latest value, as in the reference. A `title` is
substituted, and accounted for, only where its block delivers it, which is
an example, an output or a context; a rule's, an admonition's and a
glossary's title is not. An include that degrades to its note, because it
does not parse, does not fold or nests past the delivery cap, leaves no
entry, bytes or depth in the manifest and nothing its body accounted for.
`limits.include_bytes` counts inlined text only, while the 1 MiB cap still
counts every text read. `${name}` is scanned by `x-grammar.param`: a
placeholder after a stray `${`, as in `${a ${b}`, is substituted and
accounted for, as the reference's regex finds it, and a test holds the
hand-written scan to the vendored grammar.

agentd-instruction reports Appendix C advisories (`advise()`); agentd does
not surface them yet. `advise(&Document)` returns every `Advisory {line,
code, severity, message}`, sorted by line and then code, for the fourteen
Appendix C codes. New `Severity` (`warning`, `info`) and `ADVISORY_CODES`,
the code and severity table, which a test holds to Appendix C. The message
carries its `line N:` prefix, as `advisories.json` does. Advisories read
the document and change neither its parse nor its delivery. The line scans
(near-miss keywords, orphan reasons, keywords in examples, wiki-links,
sigil schemes and undeclared parameters) read prose only, never front or
end matter, fenced code, a machinery body or an author note. The block
checks (variant keys and groups, a skill's `when`, overrides and parameter
declarations) apply wherever the block is, inside a machinery body too.
Three choices here depart from the reference implementation's `advise.ts`
and are to be raised upstream. First, an author note in a block's or a
set's body counts as a note: the line scans skip it, and between two
variants it is transparent, as a top-level note is, so a `when`, a note and
an `otherwise` inside a container are one group with no `orphan-otherwise`.
`advise.ts` (and the Go and Python ports) scan such a note as prose and
report the `otherwise` as an orphan, though their own delivery keeps the
two as one group. Second, a `when` or `unless` with several unknown keys
reports them in name order, as the Go port does, where `advise.ts` and the
Python port use source order. Third, `skill-when-alias` also fires on a
bare `when` flag, because a bare flag is read as `when=""`; the reference
ports report only a string value. A section's child `Block` now carries its
`region` in the document body, as a container's child does. The `dump`
example prints `advisories`.

Attribute keys are read in lower case, as §3.2 makes canonical (breaking).
`{Name=x}` is `name` in the tree and the delivery, `{name=a Name=b}` is
refused as `repeated-attribute`, and `:::when{HOST="x"}` selects on the
`host` fact. A not-a-key message still quotes the token as it was typed.

Nesting is fence-length containment (§3.3 rule 4; breaking). Inside a block
opened with `:::`, an opener of three colons or more is a line of the body,
not a nested block, and the first `:::` closes the outer block. Only a
longer outer fence (`::::`) contains a `:::` block. Before, any opener
nested, so tree, delivery and advisories differed from the reference on
such documents. The tree and advisories now match it. Delivery still labels
a rule lifted from such a body (`**MUST:** q`), as the tree says it is one.
The reference delivers a kept variant by parsing its body again on its own,
where the stray opener runs unclosed and the rule is left unlabelled. This
is to be raised upstream with a conformance case. §3.1.1's scanner reads
fences the same way.

A front-matter parameter value that is a list is read as the reference's
`String()` renders it, joined by a bare comma (`[1, 2]` is `1,2`). This
applies to the default a `${x}` resolves to and to the `param-default-type`
message. A form's `one of:` lists a parameter's values trimmed and joined by
`, `, whether they were written as `values="a,b"` or as a YAML list.

agentd's §7 verification is the crate's: `config::attest` re-exports
`Claims`, `SPEC_CLAIM`, `WIRE_FLOOR`, `Verified`, `verify`,
`verify_document`, `admit_family` and the digests from agentd-instruction
instead of keeping a second copy, and keeps only signing, `verify_authored`,
key files and the freshness helpers. `attest::verify_document` takes the
pinned `publisher` and `max_capabilities` rather than an
`InstructionSource`. §7 refusals carry Appendix B codes: `sign::verify`,
`verify_author`, `verify_delivery`, `verify_document`, `admit_family` and
`attest::verify_authored` return `Refusal` (no line) instead of `String`,
coded `signature-typ-mismatch`, `audience-mismatch`, `digest-mismatch`,
`manifest-dropped-missing`, `unpinned-publisher`,
`delivery-ceiling-exceeded`, `wire-floor` or `ungranted-family`, and
`attestation` for the §7 conditions Appendix B has no row for (`CODES` and
`NON_CATALOGUE` gain it; to be raised upstream). The text is what it was, with
three exceptions. A delivery whose manifest has no `variants.dropped` is
refused as `manifest: variants.dropped is required (§7.4 rule 5)` rather
than as malformed claims. A JWS segment that is not unpadded base64url is
refused as `attestation: bad signature base64` (or `attestation: bad header
base64`, `attestation: bad claims base64`) rather than `invalid base64
character`; that covers the standard alphabet's `+` and `/`, a `=` and
anything after it, and nonzero leftover bits, all of which the crate's
decoder used to accept, so a signature segment could be re-spelled and
still verify. A header that is not JSON is refused as `attestation:
malformed header: …`. Whitespace inside a JWS, which agentd's copy skipped,
is refused.

The daemon's registry read verifies a delivery with the crate's
`verify_document` when its trust pin sets `reader`. Before, it checked only
the delivery's audience, expiry and digest itself, so it also skipped
`doc` against the front-matter id, the manifest's chain to the author
signature, and the delivery ceiling within the author's. The effective set
is now `document_capabilities ∩ max_capabilities ∩ author ∩ delivery`, so a
delivery that attests fewer families than its author narrows what the read
admits, which it did not before. The delivery must embed the author
signature the read carries. The author signature is compared with the §7.2
author digest, which excludes the front-matter `signature:` line, rather
than the plain digest, so a registry document that carries its own
signature verifies. The read's refusals carry their Appendix B codes, or `attestation`, and
`instruction.verified` gains `capabilities`, the set the read admits.

agentd-instruction 0.3.0 has a README: what the crate implements, the
vendored revision and how to re-vendor it, the 0.3.0 API, its features, its
refusal codes, and how to run conformance.

## v1.17.0 — A2A, and nothing beside it

The A2A listener spoke a private dialect beside the specification: an
anonymous `Pair` method that minted credentials, the card served as a JSON-RPC
method, 0.3 aliases, `-32003` for every refusal, authentication configured
under the UI's section, and a display client trusted because it was on
loopback. An audit against A2A 1.0.1 found 66 defects, and most of them were
that one defect seen from different sides (RFC 0043 maps each to the section
that closes it).

The boundary now sits where the specification draws it. agentd serves the 11
A2A 1.0 JSON-RPC methods; `GET /.well-known/agent-card.json`, public and
readable from any origin; three extensions it declares on the card, each
active only when a request activates it; one declared custom binding for the
unix socket; and an OAuth authorization server on the listener origin. It
answers nothing else. The TUI and the web UI are ordinary A2A clients of that
surface. `agentd tui` and `agentd ui` stay, as a thin launcher.

No agentd-owned name carries a version any more. A version inside a name is a
second name for the same thing, and both end up answered forever. An
incompatible change takes a new name instead. Versions an external
specification requires stay: A2A `1.0`, MCP's negotiated revision, JSON-RPC
2.0, the instruction.md spec, and crate semver.

### Breaking

The listener:

- **`A2A-Version` is required.** A request without it, or with anything but a
  `1.0.x`, gets `-32009` with `supportedVersions`. a2a-rs clients up to 0.10
  send no header, so they are refused.
- **`Content-Type: application/json` is required** (anything else is a bare
  415), and **so is a JSON-RPC `id`**: a notification is `-32600 "A2A requests
  must carry an id"`. The envelope is checked in full: `jsonrpc: "2.0"`, a
  method, a string or integer id, and object params.
- **Only the 11 A2A 1.0 methods and the declared extension methods are
  routed**, matched exactly, with no alias and no prefix strip. Any other name
  is `-32601` for every caller, before authorization. Any other route is 404.
- **An uncredentialed caller gets a 401** with a `WWW-Authenticate`
  challenge, and a failed credential gets a 401 with `error="invalid_token"`.
  A named caller refused a method or an op gets a 403 (`-31403`
  PERMISSION_DENIED). Before, all of these were HTTP 200 with `-32003` or
  `-32007`.
- **The implicit operator needs a loopback bind with no credential mechanism
  of any kind**, the device grant included. A request that carries `Origin`,
  as every browser request does (`Origin: null` included), is never the
  implicit operator. A request relayed from 127.0.0.1 to a wildcard listener
  is never the operator. A TCP listener with no credential now logs a
  `config.warning` saying that every local process presenting nothing is the
  operator.
- **The loopback-origin CORS trust is gone.** A browser reaches the listener
  only from an origin listed exactly in `a2a.cors.origins`, loopback UIs
  included. The one exception is the UI `agentd ui` launches: the launcher
  admits that origin for its own process. The card GET answers every origin
  with `Access-Control-Allow-Origin: *`.
- **Browser tokens live in `sessionStorage` only**, bound to the endpoint
  they were issued for. A browser always signs in.
- **Activating the command extension
  (`https://agentd.dev/a2a/ext/command`) is required.** A command needs the
  URI in `A2A-Extensions` and in `message.extensions`, one envelope, no task
  id of its own choosing, and arguments that the op's published schema
  accepts. An argument an op does not take is refused. A command refusal's
  `data` is `[BadRequest, ErrorInfo]`.
- **Read ops reply with a Message** (`status`, `config`, `workflow.status`,
  `subagent.status`, `plan.get`, the introspection reads). They create no
  task and bind no conversation.
- **Commands block unless `returnImmediately` is set**, as the specification
  says a send does.
- **Task ids are the server's: UUIDv4.** A message names a task only to
  continue it. An unknown or invisible task is `-32001`, and a settled one is
  `-32004`. A command that names a task is refused.
- **A contextId is its caller's own name.** Each principal has its own
  namespace, so two callers who both say `root` hold two conversations. An
  operator addresses conversations by the runtime's key.
- **Push notifications are in the 1.0 shape**: `authentication: {scheme,
  credentials}` is honoured as registered, the body is a `StreamResponse`
  carrying the task (`application/a2a+json`), Get and Delete need an `id`,
  and push config ids are ULIDs. `CancelTask` on a settled task is `-32002`.
- **The public card lists no workflows** and names no op beyond the static
  vocabulary. The extended card lists what the caller may run and call.
- **`capabilities.extendedAgentCard` is false when no scheme is declared**,
  and `GetExtendedAgentCard` is `-32004` there. Reading it needs a credential
  of a declared scheme. An `any`-rule caller or the implicit operator gets
  401.
- **The card's name and description are `agent.name` and
  `agent.description`**, and `agent.description` is operator-only.

Configuration:

- **`a2a.url` is an origin** (`scheme://host[:port]`, no path, written
  canonically) **and is required for a wildcard bind.** It is the card's
  interface URL and the OAuth issuer.
- **`a2a.principals[].id` is required for `bearer_ref` and `any` rules, and
  is unique across rules.** A certificate names its holder as `cn=<CN>` or
  `san=<SAN>`, so it can never spell a declared id. A rule may set only one
  matcher. A `bearer_ref` secret may not equal `a2a.bearer`, another rule's
  secret, or start with the session-token prefix.
- **The device grant needs an operator credential** (`a2a.bearer`, or an
  operator `bearer_ref` rule) and is refused beside `a2a.tls.client_ca` and on
  a unix listener.
- **`auth.device.approve` requires `as`.** A device principal is
  `user:<name>`, and every session approved under one name is one principal.
  A user-role principal id that a device was approved as is refused at load
  and at reload, and an approval name that is, or ever was, a rule id is
  refused.
- **A gate may be addressed only to someone who can see its task.** A task is
  visible only to its owner and to operators, so a `to:` must be absent (the
  task's owner answers) or name an operator (`{role: operator}`, with any
  labels, or the id `operator`). Any other `to:` is refused, naming the
  principal: at load (exit 2) and at reload for `security.policies[].to` and a
  workflow `human` step, at `workflow.create` and `workflow.update`, and when
  `ask_human` is called with one. Every operator is addressed as `operator`,
  whichever `a2a.principals` rule admitted it, so a rule's own id is refused
  too; its labels narrow a gate to it. A `to` that a step renders (a `{{…}}`
  or `CEL:` anywhere in it) is checked when the step runs. A `to:` is
  principal syntax only: a channel (`#ops`) names no principal and is
  refused, and the refusal says where a channel can come from — an
  instruction document (below, under Added).
- **The policy-ask addressee defaults to the operator**: an `action: ask`
  rule with no `to:` is addressed to `{role: operator}`, so the caller whose
  call is judged does not approve it.
- **An instance-tier spawn to a protected TCP parent needs a `{{secret:…}}`
  bearer.** An inline `a2a.bearer` is never handed to a child, so the spawn
  is refused (`instance.spawn.refused`) rather than run with its reports
  refused.
- **Environment variables are read only under `AGENTD_*`.** `AGENT_*`,
  `SERVE_*` and unprefixed spellings are no longer read, `SERVE_BEARER`,
  `AGENT_A2A_BEARER` and `AGENT_CONFIG` among them. The packaged
  `/etc/default/agentd` sets `AGENTD_ARGS` and `AGENTD_*`.
- **agentd identifiers carry no version.** The extensions are
  `https://agentd.dev/a2a/ext/command`, `…/events` and
  `…/task-annotations`, the unix binding is
  `https://agentd.dev/a2a/binding/jsonrpc-unix`, and the launch grant type is
  `https://agentd.dev/oauth/grant-type/launch`. The config schema's `$id` is
  `https://agentd.dev/schema/config.json` and the workflow schema's is
  `…/workflow.json`. A config document has no `config_version`, and a
  workflow document has no `version`.
- **`config::v2` is `config::settings`** for embedders.
- **`--capabilities` drops `runtime` and `surfaces`**, `proc.start` drops
  `runtime`, `config.valid` drops its schema marker, the store envelope drops
  `v`, and the exit-code and metrics contract-version constants are gone.

Workflows:

- **`a2a.wait` needs `from`** (addressee syntax: whose reply it waits for). A
  `wait {on: message}` without `from` hears only the run's own principal, an
  operator or the runtime. `conversation` is a key, a contextId, or `"*"` for
  any.
- **A message wait's step output** carries `conversation` as the runtime's key
  and `contextId` as the sender's name, for `a2a.wait` and `wait {on:
  message}` alike.
- **A workflow `a2a` start may not claim** the `_instance.` prefix or a
  built-in op's name.

Human-in-the-loop:

- **An owned ask gates on core A2A.** An ask backed by a live task a caller
  owns always gates while the listener serves, whatever the feed switch says.
  An ask no caller owns gates only with `agent.ask_human_unowned: gate`, and
  otherwise takes the fallback.
- **An approved policy gate runs the call it approved**, and the asker gets
  the tool's real result. The answer is `{decision: approve|deny}`.

The launcher and the display clients:

- **`agentd tui` and `agentd ui` are kept, as a thin launcher.** The daemon
  runs with exactly the arguments it was given: the launcher forces no
  configuration on (put `a2a.events.enabled` and `a2a.introspection.enabled`
  in the config). It never hands `a2a.bearer` or a resolved secret to the
  client, and it passes only the documented contract: `--endpoint`, plus
  `--launch-fd` (TUI) or `--listen-fd` (web UI). The client signs in with a
  single-use launch code the launcher mints in the daemon's process. The
  launcher refuses a unix listener, `a2a.listen` port 0,
  `a2a.tls.client_ca` and a non-loopback endpoint before it spawns anything.
  The daemon's log goes to `--daemon-log`. `--debug` and `--inline` are gone
  (the daemon answers an unknown argument).
- **The display clients are ordinary A2A clients.** They discover the card,
  send `A2A-Version`, activate only the extensions the card declares, and fall
  back to a standards-only mode (ListTasks polling plus `SubscribeToTask`)
  when there is no feed or `--no-extensions` asks for one.

### Removed

Named once, as history.

- JSON-RPC methods: `Pair` and `interface.pair`; `GetAgentCard`, `agent/card`
  and `agent/getAuthenticatedExtendedCard`; every `a2a.`-prefixed spelling;
  the 0.3 method names; the bare `SubscribeToEvents`.
- Routes: `/.well-known/agent.json`; agentd-ui's `/config.js`.
- Command ops: `interface.info`, `config.set`, `pairing.code`,
  `admin.lameduck`, and the argument aliases (`workflow.run` `name`,
  `subagent.send` `text`, the reads' `id`).
- Feed kinds `message`, `command` and `pairing`, the `interface` event
  family, the feed's `after` cursor and the hello's `debug`.
- Config keys: the `interface` section (`interface.enabled`, `.debug`,
  `.display`, `.origins`, `.pairing`); `a2a.principals[].match.aauth_agent`;
  `config_version`; a workflow's `version`, `start` and `nodes`; the push
  target's `bearer` and the 0.3 `schemes[]`.
- Launcher flags `--debug` and `--inline`, and `AGENTD_INTERFACE_LOG`.
- agentd-tui's `--bearer` and `--code`; the web UI's `?bearer=`, its typed
  bearer field, and credentials in `localStorage`.
- `--serve-mcp`, `SERVE_MCP` and the other `--serve-*` spellings;
  `--config-version`; the versioned `--config-schema` selector.
- The approval spellings `await`, `human`, `accept_all` and `yes`.
- The versioned identifiers: `config-1.json`, `workflow-3.json`,
  `x-agentd-contract-version`, every extension, binding and grant URI with a
  version segment, `interface/v1`, and the `agent://` alias.
- The `workflow` cargo feature: workflows are always compiled.
- Compatibility code for durable records written by earlier releases.

Each removed key, flag, op, method, feed kind and launcher flag meets its
layer's generic refusal: an unknown key, argument, op, method or extension.
There are no removal tables and no removed sections in `--help`.

### Security

- **F01**: with `a2a.tls.client_ca` and `a2a.bearer` both set, any CA-signed
  certificate that matched no rule was the operator without the bearer being
  checked. Evidence is now resolved step by step, each kind deciding only for
  itself: a presented bearer that matches nothing fails, and a certificate is
  the operator only while no rule exists.
- **F02**: `grants: ["*"]` on a user reached the operator-only ops, and
  `pairing.code` minted operator sessions. Every op's authorization floor is
  consulted before any grant, from one op table, and a grant naming an
  operator-only op on a non-operator rule is a load error.
- **F03**: any named caller could join, read and steer another principal's
  conversation, the root included, by naming its contextId. contextIds are
  per principal, a turn a listener message asks for runs only in a
  conversation its caller owns (`turn.refused.not_owner`), and `message.send`
  from a turn a non-operator drives is held to the same owner rule, so a
  caller's model cannot message into the root or another principal's
  conversation.
- **F04**: the command ops that name a run or a subagent acted on any id.
  Each now asks whose it is first, and a non-owner gets the same `-32001` as
  an unknown id. The model's `workflow.cancel`, `workflow.signal` and
  `subagent.*` tools are held to the same check, and a non-operator's model
  cannot use the instance-wide workflow tools.
- **F05**: `status` returned every principal's runs, outputs, conversations
  and subagents to any named caller. It now answers each caller with its own
  work and the instance's facts, from one visibility rule shared with the
  feed. The operator's `status` reports `conversation_bindings`.
- **F06**: `agentd ui` handed the operator's `a2a.bearer` to agentd-ui,
  which served it as a cross-origin-includable `/config.js`. No credential
  reaches the display client or the browser now, except a single-use,
  60-second launch code minted in the daemon's process and redeemable only
  from a loopback peer.
- **F07**: the web UI sent its bearer to whatever `?endpoint=` named, took
  credentials from the URL and kept them past disconnect. Sessions are bound
  to their endpoint, kept in the tab, dropped at expiry and revoked on
  disconnect.
- **F08**: pairing was an always-armed 6-digit code behind one global lockout,
  brute-forceable on a public listener. Sign-in is the RFC 8628 device grant: a
  256-bit device code, per-source, per-network and global caps, and an
  operator who approves each code under a name.
- **F24**: missing, invalid and expired credentials get 401 and wrong-role
  calls 403, each with its challenge.
- **F25**: the extended card advertised per-workflow authorization nothing
  enforced. `workflow.run` asks the grants and the default start node's
  `roles:`, and the card lists exactly what that admits.
- **F52**: the public card exposed every workflow and the operator, debug and
  pairing op inventory. It now carries only what is true for every caller.
- **The instruction freshness watch confirmed nothing** (present since
  1.0.0). The official MCP SDK's client response cache answered re-reads
  from memory within the server's `ttlMs` and replayed an expired entry as a
  success when the registry was gone, so `unavailable: refuse` and a pinned
  source's `freeze`, `drain` and `exit` never fired. The cache is off, and
  every re-read asks the serving server by `mcp://<server>/<uri>`. Registry
  load rises accordingly: `refresh` is the lever.
- **Every child agentd spawns holds no inherited descriptor it was not
  handed**, embedded in agentd-core or not, and without `/proc`: the exec
  tool, subagents, instances and the launcher's client keep their stdio and
  what they were given. Where `close_range` is refused and the descriptor
  limit is above 65536, a child's scan reaches past the highest descriptor
  `/proc/self/fd` lists; with no `/proc` either, the first such spawn reports
  `process.inherited_fds_unmarked`.
- The webhook listener's DNS-rebinding guard accepted any Origin whose host
  began with `127.`. It now accepts only `localhost` or a loopback IP literal.
- The auth-failure limiter counts failures, not callers: an origin refusal or
  an uncredentialed request is never counted, and a live session token is
  served past the limit.
- A refused `--name=value` argument is echoed by name only.

### Added

- **The device grant** (`a2a.device_grant`): RFC 8628 device authorization,
  RFC 6749 token, RFC 7009 revocation and RFC 8414 metadata on the listener
  origin, declared on the card as an OAuth 2 device-code scheme. The operator
  ops `auth.device.pending`, `auth.device.approve`, `auth.device.deny`,
  `auth.sessions` and `auth.sessions.revoke`; revocation by session id closes
  that session's open streams within a tick.
- **Named device identities**: a device signs in as `user:<name>`, so what it
  owns survives a re-login, and a durable identity registry keeps device names
  and rule ids apart across restarts.
- **The launch-code sign-in for `agentd tui` and `agentd ui`**: the TUI reads
  the code from an inherited fd; the web UI gets it in a URL fragment through
  a 0600 launch file (or printed with `--no-open`), and any later tab signs in
  by a code typed at the launcher's terminal.
- **The events extension** (`https://agentd.dev/a2a/ext/events`):
  `agentd.events/SubscribeToEvents`, with a closed vocabulary of kinds, a
  schema for each, and an `auth` kind. Switched by `a2a.events.enabled`.
- **The task-annotations extension**
  (`https://agentd.dev/a2a/ext/task-annotations`): agentd's facts about a task
  under that URI, present only when activated.
- **The unix binding** `https://agentd.dev/a2a/binding/jsonrpc-unix`, declared
  on a unix listener's card.
- **`Task.history`**: the caller's messages and the agent's status messages,
  in order.
- **Retention** (`store.retention.tasks {keep_last, ttl}`) for settled tasks.
- **`observability.status_values`**: memory keys `status` publishes as
  `values`.
- `a2a.url`, `a2a.cors.origins`, `a2a.introspection.enabled`,
  `agent.description`, `agent.ask_human_unowned` and
  `security.policies[].to`.
- **An instruction document's `@human/<name>` gate loads, and its channel is
  announced.** A `human` step a document addresses to one of its
  `::!human`s — top-level, or in an `iterate` or `subgraph` body — goes to
  that human's `principal`, held to the gate rule
  (`principal=operator` loads, `principal=user:alice` is refused), or, when
  it names none, to the operators exactly as `to: operator`. The human's
  `channel` is carried on the gate — `human.asked`'s `payload.channel` and
  the task's `askChannel` annotation — for a workflow or a bridge to route
  the question; it never decides who may answer, and no `to:` written
  anywhere else can set one. It is bound to the definition the document
  loaded: `workflow.create` and `workflow.update` cannot write under the
  document's workflow name (a configured name is refused), and a definition
  they write under any other name announces nothing. A subagent template's document addresses its gates the same way,
  so its child loads them, but a template's channels are not announced (the
  parent's boot warns). The spec's own conformance examples, which
  address their gates this way, now load; the instruction crate's fold and
  its corpus are unchanged.
- `admin.set {path, value}`, an operator op over the runtime-settable paths.
- `agentd --extensions` and `agentd --extension-schema <name>`, the registry
  and schema bundles that agentd.dev serves at each extension's URI.
- ListTasks honours every field it is sent (filters, paging with an opaque
  cursor, `historyLength`, `includeArtifacts`), and ListTaskPushNotificationConfigs
  pages.
- The launcher's `--daemon-log`, and `agentd ui`'s `--port` and `--no-open`.
- agentd-tui's `--launch-fd`, `--login [--scope user|operator]`,
  `--bearer-file` and `--no-extensions`; agentd-ui's `--listen-fd`.

### Fixed

The protocol findings of the audit:

- **C1**: SendMessage took a caller-chosen task id, reopened settled tasks and
  started a new task for another principal's id.
- **C2**: agentd's outbound `send` used the 0.3 role spelling, so every 1.0
  server, agentd's own included, refused it.
- **C3**: the server ignored every ListTasks field and did not sort.
- **C4**: push config Get and Delete without an id read an arbitrary config
  or deleted every one.
- **C5**: an inline push config on SendMessage always failed for a new task.
- **C6**: the conformance check for a disclaimed capability called a 0.3
  method name and passed on any server.
- **C7**: parts other than text or a command were refused or dropped;
  `-32005` is now used for an unsupported media type.
- **C8**: outbound delegation never read the peer's card and always streamed.
- **C9**: the display clients had no standards-only mode.
- **F09**: push credentials in the 1.0 shape were dropped.
- **F10**: `Pair` was an undeclared, anonymous method that issued
  credentials.
- **F11**: `GetAgentCard` was a non-spec method and the clients' only
  discovery.
- **F12**: extension activation had no effect on the server.
- **F13**: the command extension answered sends with results that were
  neither a Task nor a Message.
- **F14**: display-only ops sat under the generic command extension.
- **F15**: the card declared `protocolVersion` 0.3.0 for a 1.0 interface.
- **F16**: there was no `A2A-Version` negotiation on either side.
- **F17**: the card declared no security schemes.
- **F18**: the interface URL was the raw bind address.
- **F19**: human-in-the-loop gates worked only with the UI flag on.
- **F20**: sends used the 0.3 `configuration.blocking`.
- **F21**: client messages omitted `Message.role` and could pair a contextId
  with another context's task.
- **F22**: the display clients did no card discovery.
- **F23**: the display client used agentd's extensions without checking the
  card.
- **F26**: unknown methods got `-32003` instead of `-32601`.
- **F27**: legacy method aliases and the `a2a.` prefix were served.
- **F28**: the guard over non-spec methods could not see the listener's own
  vocabulary.
- **F29**: the `A2A-Extensions` echo misreported what was activated.
- **F30**: CORS blocked `A2A-Version` and discovery, hid the echo, reflected
  any origin and trusted every loopback origin.
- **F31**: the well-known card answered 200 with `null` or an internal error,
  with no validators.
- **F32**: skills were emitted without their required description.
- **F33**: the command extension under-declared its op space.
- **F34**: the extension specs did not define what the extensions carry, and
  the URIs 404'd.
- **F35**: clients depended on undeclared internal payload shapes.
- **F36**: the push body was a bare Task.
- **F37**: rate-limit refusals came back as success, draining had two codes,
  and CancelTask on a settled task returned it.
- **F38**: SSE streams closed early, framed errors as SSE on 200, and
  SubscribeToTask on a settled task opened a stream.
- **F39**: listener authentication and CORS were configured under the UI
  section.
- **F40**: the daemon owned the display clients' chrome layout.
- **F41**: the transcript reached clients only through a private feed.
- **F42**: the clients' observation created a durable task on every poll.
- **F43**: introspection, the log ring and runtime approval were gated on UI
  flags.
- **F44**: the client-daemon contract test ran only on interface changes and
  asserted internals.
- **F46**: the client's ListTasks ignored paging and never asked for
  artifacts.
- **F47**: the TS SSE parser handled only LF framing.
- **F48**: the TS client dropped error information and retried auth and
  version failures forever.
- **F49**: client auth ignored the card's schemes and session expiry.
- **F50**: the 0.2 discovery path was still routed.
- **F51**: the docs and comments contradicted the code on what is A2A.
- **F53**: the card name ignored `agent.name`.
- **F54**: malformed envelopes got `-32700` or `-32003` instead of `-32600`.
- **F55**: the feed resumed from the highest seen seq instead of the
  goodbye's.
- **F56**: the core audit path hard-coded one UI's polling.
- **F57**: the daemon CLI embedded the Node clients' flags and forced UI
  config.
- **F58**: the client hard-coded agentd configuration knowledge.

Also fixed on the way: a tool's `_meta` reaches an MCP server in
`params._meta` (it was sent inside `arguments`, or not at all); a call's
bound is honoured; the MCP notification stream carries its headers; operator
headers go out once per POST; a slow or abandoned `tools/call` no longer
holds up the next call on the same server.

- **Two workflows with one name are refused, naming both sources.** A `dir:`
  or `file:` workflow sharing its name with another, or with an instruction
  document's `:::!workflow`, silently replaced it at load. Startup now exits
  `2` and a reload is refused with nothing applied: a reload now reads and
  parses its workflow definitions before applying any section, where one that
  failed to load used to be refused after the new instruction, MCP servers,
  tools and skills were already live. A runtime-stored definition that a
  configured one of the same name keeps from loading is logged as
  `workflow.stored.shadowed` instead of being skipped silently, and
  discarded.
- **A reload applies completely or not at all.** Three checks could only
  run once a reload's new MCP servers and tool registry were live — a
  workflow step naming a tool or server they lack, a `uri:` workflow
  document read through a server the same reload adds, and the registry
  build itself — so a reload they refused left the settings, instruction,
  MCP connections, registry and skills on the refused configuration and kept
  only the running workflows. A reload is now staged beside the running
  state: added and changed servers are dialed into a connection set of their
  own (an unchanged server keeps its connection), and the registry, the
  workflows and their references, the skills, a resource instruction and the
  intelligence token are built and checked against it — and so are the
  listener's principal rules and webhook routes, which used to be rebuilt
  after everything else had switched, so rules or routes that failed to build
  were logged and skipped while the reload reported applied and the settings
  held the new rules. Any failure refuses
  the reload with nothing changed and closes what it dialed (`mcp.disconnect`,
  `reason: "reload refused"`); otherwise everything is switched in at once,
  with nothing left that can fail. A server counts as unchanged only when
  everything its dial reads is — endpoint, headers, `auth`, `oauth`, `aauth`,
  `service`, rate and timeout; comparing the endpoint, headers and `aauth`
  alone kept the old connection, and its old credential, when a credential
  was rotated or revoked, while the reload reported `mcp`. A re-dialed
  server is subscribed again for what the old connection carried: the
  `subscribe` starts of unchanged workflows, suspended `wait on: resource`
  steps and an unchanged resource instruction, which is read again through
  the new connection (all three silently stopped firing); a reload removing
  that instruction's server is refused, as a start is. A definition the agent
  stored (`workflow.create`/`update`) can no longer refuse the operator's
  reload or start: one naming a tool or server the reload takes away kept
  the tool enabled and the server connected; it is now left out, logged
  `workflow.stored.invalid`, kept in the store, and loads again once what it
  names is back — and the tools refuse to store a definition naming a tool,
  server or stream the agent does not have. A replaced workflow whose
  `schedule` node is unchanged keeps its next deadline (every edit pushed it
  back a full period). A `tool` step naming a workflow's tool is refused on
  every path (a reload that kept the registry accepted what a start refused),
  and a reload dials no endpoint closed egress does not admit. On the way: the workflows are re-checked
  whenever `mcp`, `tools`, `knowledge` or `search` change, so removing a
  server a workflow calls is refused rather than applied; a resource
  instruction served by a server the same reload adds is read through it
  (it was read first, failed, and the old text stayed while the reload
  reported `agent.instruction`), and one nothing serves refuses the reload,
  as does an unreadable `intelligence.token_file` (the new endpoint went live
  with the old credential); a rebuilt registry keeps the configuration's
  workflow tools (it dropped every one); a workflow a reload adds or changes
  has its `schedule`, `loop` and `subscribe` starts armed (an added schedule
  never fired); a workflow document that resolves to something other than a
  mapping is refused naming its source (it panicked the daemon); and a failed
  `url:` workflow source is named by scheme, host and path in the log and the
  refusal, with the fetch error scrubbed of the URL's userinfo, query and
  fragment (each on its own too, and a userinfo holding a raw `?` or `#`
  whole). A
  run in flight on a server the reload removes finishes the call it already
  made; its next step on that server fails as not connected.
- **A configured workflow cannot be edited or deleted at runtime.**
  `workflow.update` of a workflow the configuration defines (inline, `file:`,
  `dir:`, `url:`, `uri:`, an instruction document's `:::!workflow` or
  `:::!config` workflows, a subagent template's) was stored and reported as
  success, and the next restart or workflow reload put the configured
  definition back; `workflow.delete` of one came back the same way. Both, and
  `workflow.create` of such a name, are now refused, naming the source to
  change (`workflow.refused` in the log; a `url:` source is named by scheme,
  host and path, never its userinfo or query). A workflow created at runtime stays
  editable; when a reload defines its name in the configuration, the
  configured one loads, the stored one is discarded (logged, with its hash,
  as `workflow.stored.shadowed`) and the name is refused from then on, and
  when the configuration drops a name it is free to create again. A stored
  definition is never armed in place of a workflow the configuration
  stopped defining.
- **An `exec` workflow step keeps its command's exit status.** The daemon's
  reactor reaps every exited child in the process, and the `exec` runner
  polled its own child with `try_wait`: when a tick landed between the
  command's exit and the poll, the step failed with `wait <cmd>: No child
  processes` and no `exit_code`. The command is now spawned through the
  reaper's pid registry, so its status reaches the runner whichever side
  collects it, and a timed-out command is still killed and reaped.
- **A delegation whose deadline runs out mid-call reports a timeout.** An
  outbound A2A call whose deadline expired while a `GetTask` read was in
  flight failed with `Resource temporarily unavailable (os error 11)`: Linux
  reports an expired socket read timeout as `EAGAIN`. Both kinds now read as
  `timed out waiting for the peer`.

### Known limitations

- A `tools/call` that agentd abandons at its bound (a step timeout, a lease
  bound, a turn deadline) returns promptly but sends no
  `notifications/cancelled`: rmcp 3.1.2's `call_tool` hides the request id
  and its `input_required` retry helper is private. The server may keep
  running the side effect, and a retry under the same idempotency key can
  race it. Fixing it needs an rmcp change, or agentd driving the rounds
  itself.

### Tooling

- **`cargo deny check` passes and CI runs it** (a `deny` job, and a step in
  `scripts/ci-gate.sh`): ISC is allowed (ring, rustls-webpki, untrusted), and
  AGPL-3.0-only is excepted for agentd's own five crates by name, not allowed
  for dependencies. It judges the graph the release ships: deny.toml's
  `[graph] features` is release.yml's `FEATURES` (default features on), and a
  test fails if the two differ. That graph adds Zlib (foldhash, zlib-rs, both
  in the `a2a` stack), now allowed, and `paste` (RUSTSEC-2024-0436,
  unmaintained, a compile-time proc-macro through cel-interpreter with no
  known vulnerability), ignored with that reason until cel-interpreter moves
  off it. Nothing else is waived.
- `scripts/ci-gate.sh` dry-runs every unpublished crate together in one
  `cargo publish`, so a crate whose sibling dependency bumped in the same
  release (cli on core, core on mcp, mcp on net) is packaged and verified
  before the tag instead of after its dependency reaches crates.io.

### Crates

agentd-mcp and agentd-net have breaking API removals: the vsock transport,
the MCP server, the protocol version and era model, the native client and the
NDJSON framing in agentd-mcp, and the vsock feature and public
`validate_ca_pem` in agentd-net. The release bumps both to 2.0.0.

## v1.16.0 — a document configures what it is, not where it runs

v1.12.1 established that a served document may not configure the terms it is
judged by. This release is the mechanism behind that sentence, because the
enforcement was a list of six path prefixes and the settings schema has 143
paths — so the rule held for the six things somebody had thought of, and
everything else was writable by an unsigned, unpinned document with no
capability grant at all.

The boundary is now an allow-list, and the question it answers is whether a
setting describes the AGENT or the DEPLOYMENT it runs in. A path in neither
list is refused, and a test walks the generated schema to make sure there are
none.

### Security (breaking)

- **A served document may only configure what it IS.** The boundary between a
  document's machinery and the operator's configuration was a deny-list of six
  path prefixes — `agent.document_capabilities`, `agent.instruction`,
  `security`, `identity` and two retired spellings — and the settings schema has
  143 paths. Everything nobody had thought about was writable by an unsigned,
  unpinned instruction with no capability grant at all, because `:::!config` is
  family `core`, below the trust ladder entirely.

  Five of those were exploitable, and each was reproduced before it was closed:

  - **`services`** is the catalogue `security.egress: closed` is checked
    against. A document catalogued its own destination and the closed-egress
    sweep passed it — the gate still ran, and the allow-list it reads had become
    the gated party's to write. The pairing is deliberate: `mcp.servers` stays a
    document's to declare, `services` does not. The document says what it needs;
    the operator says what is reachable.
  - **`agent.tools`** — fragments merge deep and arrays CONCATENATE, document
    entries first, so an operator who narrowed `internal:` to `[think, finish]`
    got `[exec, subagent.run, think, finish]` once the document asked.
  - **`intelligence.endpoints`** — same concatenation, so the document's
    endpoint landed ahead of the operator's and became the primary: the whole
    conversation, system prompt and tool results included.
  - **`a2a.principals`** — `any → user` with `grants: ["*"]` admitted anonymous
    callers to every non-admin command. (`any → operator` was already refused by
    a validation check, and the admin family answers to the role regardless.)
  - **`interface.enabled` and `webhooks.listen`** — the human control plane and
    an inbound socket of the document's choosing.

  The boundary is now an **allow-list**: `DOCUMENT_MAY_WRITE` names what
  describes the agent (its workflows, streams, MCP servers, A2A peers, context,
  goal, limits, model choice, loop shape, and the two `tools` keys that only
  ever narrow), `OPERATOR_ONLY` names what describes the deployment, and a path
  in **neither is refused**. The
  polarity is the fix, not the list contents: a deny-list can only refuse what
  somebody already thought of, which is precisely how all five arose.

- **A subagent template's machinery faces the same boundary.** It had a
  seven-key list of its own that never consulted the document rule, so the
  boundary was reachable in one hop: the identical `:::!config` that is refused
  in the agent's own document — `identity.autonomous_as`,
  `agent.document_capabilities`, `agent.instruction.trust` — was accepted inside
  a template and the child was spawned with it. One classifier now answers
  wherever a served document contributes configuration, and it subsumes the old
  list. A child keeps ONE narrowing of its own, and it is a different rule
  rather than the same one twice: `a2a:` and `intelligence:` are a document's to
  write at large but a child's are overwritten wholesale at spawn, so a template
  writing them is refused instead of silently ignored — which had been true of
  `intelligence:` all along. A child's service catalogue is also assigned
  unconditionally: a parent with none must hand the child an empty one rather
  than leave whatever the template wrote.

### Added

- **`every_config_path_is_classified_for_documents`** — the forcing function,
  and the reason the two lists above will still be true next release. It walks
  the generated settings schema and fails on any path in neither list, the same
  shape `every_config_path_is_classified` has held the reload partition to since
  three reload defects turned out to be unclassified fields. Both checks now
  share one schema walk, because "what is the config surface?" has one answer.

## v1.15.0 — nothing claims more than it does

One subject, reached from several directions: the distance between what agentd
said and what agentd did. A card carrying four fields the protocol has no room
for. A routing key that never routed. A rate card nothing multiplied. A metric
field nothing recorded. A budget that could refuse forever and end nothing. A
conformance oracle whose independence had quietly become circular. Each is
either removed or made true — and where a claim is worth keeping, it is now
DERIVED from the thing it describes instead of maintained beside it.

### Changed (breaking)

- **The agent card is what the A2A library emits.** It carried four fields the
  protocol's own message does not have — `protocolVersion`, `url` and
  `preferredTransport` (the pre-`supportedInterfaces` card spelling) and a
  `stateTransitionHistory` capability — so every typed reader silently dropped
  them, and that loss was the stated reason for hand-serving the card instead of
  passing it to the SDK. Nothing in the repository read any of the four.

  The card is now built and then round-tripped through `a2a_rs`'s generated
  `AgentCard`, so the wire form is the one the A2A protobuf defines rather than
  our rendering of it. That also makes it canonical proto3 JSON: `required:
  false` on an extension is now ABSENT, which is what a conformant peer emits
  and reads. `supportsAuthenticatedExtendedCard` becomes the message's own
  `capabilities.extendedAgentCard`. A unit test pins the card as a fixpoint of
  the SDK's type — parse, re-serialize, compare — which is the mechanical form
  of "we do not invent card fields".

- **A spent lifetime token budget now ends the instance** —
  `intelligence.budget.lifetime_exhausted`, defaulting to `drain`. Before this,
  a daemon whose `lifetime_tokens` were spent sat there refusing every turn
  forever: admission failed, turns dropped, steps failed, and nothing acted on
  it, so the only warning was a gauge somebody had to be watching. A budget
  that cannot end anything is not a budget.

  `drain` finishes live work and exits `0`, which is what a lifetime ceiling is
  usually for — an orchestrator restarts the instance with a fresh window.
  `refuse` keeps the old behaviour for an operator who would rather inspect a
  stopped instance than lose it, and `exit` stops now with exit `7`. The
  transition is one `budget.lifetime_exhausted` line carrying the policy that
  applied, emitted once rather than once per refused admission.

  This is the vocabulary `agent.instruction.unavailable` already uses for the
  other "something this agent depends on ran out" question, minus the two words
  that cannot apply: you cannot `keep` spending, and `freeze` is
  indistinguishable from `refuse` when live work needs tokens too. Internally
  the lifetime ceiling answers `Admission::Exhausted` rather than `Fail`,
  because it is not a property of the unit that tripped it — no later unit can
  succeed either.

### Security

- **`security.egress: closed` now covers the instruction fetch.** An `url:` or
  `oci:` instruction is resolved BEFORE typed deserialization — its machinery
  has to fold into the configuration being built — so the boot sweep in
  `validate()`, which walks MCP, intelligence, peers, the store and workflow
  refs, structurally could not see it. `closed` meant closed everywhere except
  for the document that becomes the agent's own standing policy: agentd would
  dial an uncatalogued host to fetch it.

  The policy is now read off the raw document once, before anything dials, and
  covers `agent.instruction`, `agent.prompt` and subagent templates alike. It
  fails CLOSED on a config it cannot understand — an unparseable
  `security.egress` is treated as `closed`, an unparseable `services:` map as
  empty — so a typo in the catalog refuses the dial instead of waving it
  through, and the typed parse reports the real error a moment later.

### Changed

- **`examples/mcp-servers.json` is now `examples/mcp-servers.fragment.json`**,
  and carries no `config_version`. It was never a runnable config — it declares
  `mcp.servers` and nothing else, no instruction and no intelligence endpoint —
  but it looked like one, and SAMPLES.md told readers to "load it with
  `--config`". It is an inventory to layer *under* a config with a second `-c`,
  which is the shape `examples/startup/` already uses for its catalogue, and it
  now says so.

  Its four servers hold all three trifecta legs deliberately, so merging the
  whole file into one agent is refused. That refusal is the lesson the sample
  exists to teach, and a test now pins it — along with the fragment carrying no
  `config_version`, and the detection fix above. `.json` examples were not
  covered by the example sweep at all before this.

- **`docs/security.md` cites symbols, not line numbers.** All 83 `file.rs:NNN`
  anchors became `file.rs::symbol`, because ten of them broke during this very
  session as unrelated edits shifted the lines beneath them.

- **One dependency-count table.** It lived in both `docs/architecture.md` and
  `docs/why-rust.md` and they disagreed; why-rust.md is now authoritative, with
  the counting convention stated beside the numbers, and architecture.md links
  to it. A number that appears once cannot disagree with itself.

### Removed

- **`crates/a2a-oracle`.** It booted the daemon and re-parsed every response
  with `a2a-rs` to prove "two independent readings agree". That was true and
  valuable while the A2A server was hand-written; it stopped being either when
  the listener BECAME `a2a-rs`'s JSON-RPC adapter, because the same generated
  types then sat on both ends of the round trip and agreed by construction. Its
  README still opened "agentd's A2A server is hand-written".

  What it actually proved that nothing else did — that our method names and
  error codes are the SDK's own constants — needed no daemon at all and is now a
  unit test, strengthened to check both directions: a method we invented fails,
  and so does a spec method we forgot to answer. The live error-code behaviour
  it also covered was already asserted by
  `a2a-conversation/protocol-errors-use-the-specified-codes`. Removing it takes
  a whole crate, a CI job and ~180 build dependencies with it.

- **`intelligence.models.<tier>.service`.** It named a `kind: intelligence`
  catalogue entry, was checked at startup, and was then ignored: every tier's
  call went to `intelligence.endpoints` regardless. A config reading "this tier
  talks to my on-prem gateway" talked to the shared one — a routing key that
  does not route, which is the worst kind of security-adjacent lie because it
  reads like a control. Refused by name; the sibling `model`, `window` and
  `fallback` all have real consumers and stay.

- **`intelligence.pricing` and a tier's `pricing:`.** They parsed, validated,
  published a shape into the JSON schema for editor autocomplete — and nothing
  ever multiplied a rate by a token count. No event carried a money figure, and
  every limit under `intelligence.budget` is denominated in tokens and requests.
  An operator writing their rate card into the config could reasonably expect a
  spend figure back out; there was none. Real cost accounting is a feature worth
  designing (cached versus fresh tokens, tier rollups, what a currency budget
  does when a provider reprices mid-run), not a field left half-declared.

- **`emit: {metric: …}`.** The field validated, ran green and recorded nothing:
  no code path ever read it. An accepted field that does nothing is worse than a
  refused one, because the operator believes it worked.

- **`AliasKind::SetFromFile`.** No alias used it, so the arm was unreachable;
  the envelope-armoring it performed is done for real in `from_document`.

- **`sdk/typescript/`.** Nothing in the repository referenced it — no build, no
  test, no publish workflow, no documentation. It declared version 1.3.0 against
  a 1.14.1 runtime, emitted `type:` values absent from the node registry, and
  targeted a TOML dialect the loader has never read.

- **`ink-text-input`** from the interface's dependencies, and the `'spawning'`
  subagent status from four client call sites. No daemon ever sends `spawning`:
  a record is built with `spawned` and always overwritten with `running` or
  `failed` before the insert. Deleted rather than remapped to `retiring`, which
  would newly treat a retiring child as live and permit messaging and stopping
  it.

### Fixed

- **Three MCP methods moved onto the official SDK.** `prompts/get`,
  `completion/complete` and `resources/templates/list` were the last operations
  agentd reached over its own hand-rolled JSON-RPC path while every other call
  went through `rmcp`. They now call the SDK, which also means the completion
  `ref` is type-checked against the protocol's tagged union before it reaches
  the wire, and resource-template pagination is the SDK's cursor walk rather
  than ours.

- **`agentd --config-schema=1` no longer walks the config-discovery chain.**
  `is_informational` listed `--config-schema=2`, a spelling the argument loop
  refuses outright, and omitted `=1`, the one it accepts — so a malformed
  `agentd.yml` in the working directory could break a purely informational
  invocation, which is the exact failure that function exists to prevent.

- **One heartbeat, one liveness verdict.** The `--health-file` writer took a
  hardcoded 10s staleness window while `/healthz` judged the same heartbeat at
  `LIVENESS_STALE_AFTER_MS` (5s), so a wedged reactor read unhealthy on the
  endpoint and `alive: true` in the file for five seconds. The writer now takes
  the constant.

- **`--capabilities` reports the methods the listener actually serves.** The
  manifest's `a2a.methods` was a fourth hand-maintained copy and had drifted: it
  omitted `GetExtendedAgentCard` and the four push-notification-config methods,
  and listed `GetAgentCard`, which the dispatch table does not carry. It is now
  derived from `METHODS` plus the new `LOCAL_METHODS` — the two calls answered
  ahead of the dispatch table (`GetAgentCard`, `Pair`), which were served and
  named nowhere.

- **The interface ops are advertised.** `config.set`, `subagent.get` and
  `pairing.code` were dispatched by the listener but absent from
  `command_ops_of`, so the agent card's skills, the command extension's
  `params.ops` and `--capabilities` all under-reported the served surface —
  the drift the "one list feeds three views" invariant exists to prevent.
  `interface.info` now reads that same list instead of keeping a fifth copy.

- **The retired flat schema is `#[cfg(test)]`, so the compiler enforces what a
  comment used to claim.** `ConfigFile`, `config_schema`, `paths::bindings` and
  the four no-arg wrappers over them (`read_documents`, `env_document`,
  `resolve_flag`, `help_section`) were reachable from production and reached
  only from tests — the module header said so in prose, which is not a
  mechanism. They are now gated, and referencing one from production fails to
  compile. They stay because they are a genuinely useful FIXTURE: a small,
  stable schema for exercising merge semantics and the binding walk without
  pinning those tests to the real settings schema, which changes every release.

- **A document made of one v2 section is a v2 document.** The schema-detection
  key list was a hand-maintained subset and had fallen seven sections behind —
  `mcp`, `services`, `identity`, `interface`, `goal`, `subagents` and
  `webhooks` were all absent — so a `-c` overlay carrying only `mcp:`, an
  ordinary layer in the config chain, was refused as "the flat schema, which
  agentd does not accept". Doubly wrong: the document is not flat, and the
  retired schema had nothing to do with it. The list is now derived from the
  settings schema, so a section added tomorrow is detected tomorrow.

## v1.14.1 — the image ships what the binaries ship

### Fixed

- **The published container was built with a narrower feature set than the
  release's binaries.** `release.yml` builds the standalone binaries from its
  `FEATURES` list and left the container job to the Dockerfile's own `ARG
  FEATURES` default — which never gained `sign`, `oci` or `decrypt`. So
  `ghcr.io/agentd-dev/agentd` could not verify an instruction signature, pull
  an `oci://` instruction, or open an encrypted envelope, while the binary
  beside it could and the release notes said both could. Verified by running
  the published 1.14.0 image: `agent.instruction.trust` came back
  "this build cannot verify signatures".

  The workflow now passes `FEATURES` explicitly rather than trusting a default
  to stay in step, and the Dockerfile default matches. Two artifacts of one
  release have one capability surface.

- **Every documented copy of the feature set was a release behind** — the
  README (twice), `docs/deployment.md`, `docs/architecture.md` and the
  Dockerfile's own header. `docs/deployment.md`'s table now describes `cel`,
  `sign`, `oci` and `decrypt` as well.

- **Two more rows in `release_matrix.rs`**, since a comment is not a mechanism:
  the Dockerfile's `ARG FEATURES` must equal `release.yml`'s, the container job
  must pass it as a build-arg, and any list in those four documents that names
  itself as the shipped set (it names both `aauth` and `oauth`) must be current.

## v1.14.0 — who wrote it, who pushed it, and both keep being checked

Two independent questions about the document an agent takes its policy from —
who authored it, and who published the artifact carrying it — each with its own
answer, and neither of them stopping at startup.

### Changed (breaking)

- **The operator admin family is now command ops, not custom JSON-RPC
  methods.** `admin.drain`, `admin.lameduck`, `admin.pause`, `admin.resume`
  and `admin.cancel` are invoked as an ordinary A2A `SendMessage` carrying a
  command DataPart, the way every other agentd operation already was — so a
  peer holding a conformant A2A client can drain an instance without knowing
  anything agentd-specific. The reply is a Task, which is the protocol's model
  for work.

  The old `a2a.drain` / `a2a.pause` / … methods are **removed**, not
  deprecated: a call gets `-32601` and the code that served them is deleted.
  They were never A2A methods, so no conformant peer could reach them; keeping
  a second spelling alive would only have delayed the day somebody depended on
  it. agentd's own TypeScript client moved with them.

  The admin family answers to the ROLE alone: an explicit `grants:` entry does
  not reach it, not even `grants: ["*"]`, which preserves exactly what the
  method-level check gave before.

### Security

- **A pinned publisher is now verified on every transport, not just MCP.** The
  §7 author signature travels inside the document as a front-matter
  `signature:` line — `author_digest` has always excluded that line so it
  could — and it is checked at the one point every source converges on: after
  decryption, before anything interprets the bytes. A `file:`, `dir:`, `url:`
  or `oci:` instruction now gets the same authorship guarantee a registry read
  had.

  With a publisher pinned, an unsigned document is REFUSED, as is one signed by
  another publisher or naming a `doc` id no pin covers — matching on the
  document's own id alone would let an attacker dodge every pin by deleting a
  line. The attested capabilities cap the grant exactly as they do on the wire
  (§7.6 step 5): grant ∩ ceiling ∩ attested.

  A folder is verified **per file**, before combining: the combination carries
  no single signature, since a later document's front matter is dropped when
  they join. A pin whose `author_keys` are all registry JWKS URIs cannot be
  resolved by a local load, and falls to `agent.instruction.unenforceable`.

  This wires up `attest::verify_document`'s sibling path — the verification
  code was written, tested and exercised only by an example.

- **OCI artifacts can require a cosign signature** — `oci: {ref, cosign_key}`.
  The pull fetches the signature cosign stores beside the artifact (the
  `sha256-....sig` tag), verifies it against the configured public key (PEM
  SPKI, P-256 or Ed25519), and checks that the signed payload names THIS
  manifest digest — so a valid signature over a different artifact is refused,
  as is an unsigned one. The freshness re-pull applies the same check, because
  a moved tag is a new artifact.

  It answers a different question from `trust`: who PUSHED the artifact, versus
  who WROTE the document. Public-key only — keyless would add a Fulcio chain
  and a Rekor lookup to the startup path; the verification reuses the `ring`
  the `oci` feature already builds, so no new dependency.

  `cosign_key` is not special to `agent.instruction`: `agent.prompt` and a
  subagent template's `instruction` resolve through the same code and take the
  same `oci: {ref, cosign_key}`.

- **A trust pin keeps applying after startup.** The §7.7 freshness watch
  re-pulls an `oci:` instruction on a cadence, and adopted whatever came back:
  the author signature was checked at config load and never again. A pin exists
  precisely because a document can be swapped under a RUNNING agent, so
  verifying only at boot left the hole open. Every re-pull now verifies against
  the same pins, caps capabilities by what the NEW document attests (a
  re-pulled document that attests fewer families gets fewer), and refuses by
  keeping the running instruction rather than adopting an unverified one.

- **`unavailable: auto` freezes a pinned OCI source, as documented.** The
  pinned/unpinned decision matched the pin's `uri` against the source's — which
  works for a registry read, where both name the same document, and never
  matches an `oci://`, `file:` or `url:` source, whose signature travels inside
  the document instead. So `auto` silently read a pinned artifact as unpinned
  and chose `keep` where the docs promise `freeze`.

- **One `InstructionSource`.** The trust-pin type existed twice, once in the
  config surface and once in `attest`; they were the same fields with the same
  meaning, which is two places to update and one to forget.

### Removed

- **Every legacy spelling.** No deprecation windows anywhere in the config or
  CLI surface: each of these is refused by name, pointing at its replacement,
  and the code that served it is deleted.

  | Gone | Use |
  |---|---|
  | `--instruction-file` | `--instruction.file` (or `--instruction <PATH>`) |
  | `--prompt-file` | `--prompt.file` (or `--prompt <PATH>`) |
  | top-level `instruction: {decrypt}` | `agent.instruction.decrypt` |
  | a workflow entry's flat `glob:` beside `dir:` | `dir: {path, glob, order}` |

- **The superseded config loader.** `config::Config` — the pre-`config_version`
  loader with its own `load`/`reload`/`validate`/`effective_view` and its own
  `RESTART_ONLY_FIELDS` list — is deleted, about 4,300 lines. `config::v2`'s
  `Settings` has been the only loader the runtime calls for several releases;
  the old type stayed compiled, and every guardrail test that walks the config
  surface had to walk it twice. Two answers to "is this field reloadable?" is
  one answer too many.

  Dead code went with them: `principals::is_admin` and `principals::bare` (the
  compiler found the second), the bare `drain`/`pause`/`cancel` match arms that
  only the removed methods could reach, the operator pre-check in the listener,
  and the manifest's deprecated-methods field. `maybe_decrypt` now takes the
  recipient keys rather than a config section that no longer exists.

### Added

- **A2A extensions, declared and negotiated the way the specification
  provides.** Everything agentd speaks beyond the eleven core methods is now an
  `AgentExtension` on the card, with a versioned URI, a description and
  `required: false`:
  `https://agentd.dev/a2a/ext/command/v1` (the command ops) and
  `https://agentd.dev/a2a/ext/interface/v1` (`SubscribeToEvents`). The earlier
  `urn:agentd:interface` spelling is gone with everything else.

- **The `A2A-Extensions` handshake.** A client lists the URIs it means to
  activate; the response echoes the ones actually activated. Unknown URIs are
  dropped rather than refused, and no extension is `required`, so a client that
  sends no header still gets a complete service. The header is allowed in the
  CORS preflight and exposed on the response, so a browser client can use it.

- **Command ops are advertised as skills.** `GetAgentCard` lists them;
  `GetExtendedAgentCard` narrows the list to what the CALLING principal may
  run — so "which operations may I use" is answered by A2A's own discovery.

- **[docs/a2a-extensions.md](docs/a2a-extensions.md)** — the whole subject in
  one page: the spec's rules, what agentd declares and why, the handshake, the
  DataPart shape with the full op table, the one-line migration off the removed
  methods, and the three checks that keep the claim true.

### Fixed

- **The built-in command ops are a reserved namespace.** A workflow's `a2a`
  start node could declare any command name, and a declared command takes the
  durable-inbox path — which does not run the per-op authorization the
  built-ins carry. The dispatch comment claimed "a built-in wins"; the code
  checked the declaration first. Harmless while the built-ins were reads like
  `status`; not harmless once `admin.*` joined them, where a collision would
  shadow an operator's drain control with a run anyone the start node admits
  could fire — and where the model may create workflows, that author is the
  model. Now refused at validation (config load and `workflow.create`), and the
  listener dispatches a built-in to its own handler regardless.

- **CI now lints the feature set the release actually ships.** One matrix row
  was commented "the release-artifact set, exactly" and had not been: `sign`,
  `oci` and `decrypt` joined the release long after it was written, so the
  combination that ships was the one combination nothing linted, and neither
  was any of the three on its own. Both gaps produced `-D warnings` breaks in
  this cycle. The row is corrected, the three have solo rows, and
  `release_matrix.rs` now derives the requirement from `release.yml` — CI and
  the local gate cannot drift from the release, or from each other, without a
  test failing.

- **The shipped examples load again, and a test says so from now on.**
  `examples/instruction-registry-consumer.yaml` still wrote `instruction_sources:`
  at the top level, and four runner scripts plus the systemd unit still passed
  `--instruction-file` — both refused by name since the rename, so copying any
  of them produced an immediate exit 2. `examples/` is documentation people
  copy, and nothing in the tree checked it: now every example that declares
  `config_version` goes through `--validate-config`, and every shipped script
  and unit is scanned for a flag the CLI refuses.

- **An outbound command announces the extension it uses.** A peer call
  carrying a command DataPart now sends `A2A-Extensions`, on both the streaming
  and non-streaming paths, so the peer can confirm activation instead of
  inferring the vocabulary. agentd's TypeScript client does the same — on a
  command DataPart and on `SubscribeToEvents`, and on nothing else, since a
  plain conversational send uses no extension.

- **The capabilities manifest and the agent card cannot disagree.** Both, and
  the extension declaration, now read one list of ops (`command_ops_of`) and
  one list of extensions (`extensions_of`). The manifest previously carried its
  own copy of the ops, which had already drifted — it never mentioned the admin
  family — and it advertised the interface extension unconditionally while the
  card correctly withheld it when `interface.enabled` was off. A peer reads the
  card and a controller reads the manifest; the two must say the same thing.

## v1.13.0 — trust lives with the instruction it protects

Everything about an agent's instruction now sits under `agent.instruction.*`,
including who may sign it — and a setting that cannot enforce anything says so.

### Changed

- **The operator-only config surface is enforced by path.** A document's
  `:::!config` may not write `agent.document_capabilities`,
  `agent.instruction.*`, `security.*`, `identity.*`, `instruction.*` or the
  pre-1.13 `instruction_sources`; the check now matches wherever a document
  spells one of them, since fragments merge deep. Documents still configure
  what is not operator-only — store, limits, lifecycle, workflows. (The same
  check shipped in v1.12.1; this release extends it to `agent.instruction.trust`.)

### Changed (breaking)

- **`instruction_sources` is now `agent.instruction.trust`.** Everything else
  about the instruction already lived under `agent.instruction.*`, and this was
  the odd one out — worse, it was split: `freshness` in the pin is the same
  clock `refresh` sets, and being pinned is what makes `unavailable: auto` mean
  freeze. It is deliberately not called `sources`: `file`, `dir`, `url`, `oci`
  and `mcp` are the sources, while these say who may sign what they serve. The
  old top-level spelling is refused by name.

  It stays restart-only inside an otherwise reloadable setting — a revoked
  publisher must not survive a hot reload — and that arrangement is now
  declared in `RESTART_ONLY_WITHIN_RELOADABLE` and checked by the
  classification guardrail, which matches by prefix and would otherwise have
  read the subtree as reloadable.

### Added

- **`agent.instruction.unenforceable`** — `warn` (default), `refuse`, or
  `ignore`. Signature verification runs on the registry read path only, so a
  pin beside a `file:`/`dir:`/`url:`/`oci:` instruction, or one naming a
  document this agent never reads, enforces nothing. Startup now says so, and
  an operator who wants that fatal can have it.

## v1.12.1 — operator configuration is the operator's alone

### Changed

- **A document's `:::!config` may not write operator configuration**, checked
  by path: `agent.document_capabilities`, `agent.instruction.*`, `security.*`,
  `identity.*`, `instruction.*` and `instruction_sources`. A fragment merges
  deep into the configuration, so the rule now matches wherever a document
  spells one of those settings rather than only at the top level. Writing one
  is refused at load, naming what the document wrote.

  Documents continue to configure what is not operator-only — store, limits,
  lifecycle, workflows, MCP servers, streams — which is what the directive
  feature is for. Upgrading is recommended for anyone loading an instruction
  document from a source they do not control.

## v1.12.0 — what am I running, and who said so

Two things an operator meets before anything else in agentd: getting it
installed, and working out what a config actually does. Both got in the way.

### Added

- **`--effective-config`: what am I running, and who said so.** One JSON object
  on stdout — the assembled document, the layer that set each setting
  (`file ./agentd.local.yml`, `env`, `flag`, the conventional folder, the
  generator), the `:::!config` fragment the instruction declared, and the files
  that were loaded. `--validate-config` answers "is this valid"; nothing
  answered "what is it". A running config is now assembled from up to three
  discovery rungs, the environment, the flags, three conventional folders and a
  fragment inside an instruction that may itself be a folder, an artifact or a
  URL — that question got hard to answer by reading.

  It runs on an INVALID config on purpose (the moment it is most wanted),
  reporting the errors on stderr beside the document, and exits `0` because a
  report is not a verdict. Values under a credential-shaped key are redacted; a
  `{{secret:…}}` reference is shown as written. The provenance credits the
  layer that CHANGED a value, not a later one that restated it — naming the
  restater would send an operator to edit the wrong file. Documented in
  configuration.md §10a.

### Tests

- **The surfaces v1.11.0 changed but did not test.** Auditing the release
  rather than waiting for a failure turned up four: no guardrail tied an alias
  to a schema path (the `agent.instruction` / `agent.prompt` alias arms merge a
  patch directly, so a path that moved — as `glob` and `order` did — would
  write a key nothing reads); the config-KEY rename refusals had no test, only
  the removed-FLAG list; a workflow entry's `dir: {path, glob, order}` and its
  misplaced-`glob` refusal had none at all; and the reload's re-read of
  external documents had none. All four are covered and mutation-checked —
  reverting the re-read reproduces the original symptom exactly, a
  `"changed":["nothing"]` logged after the file on disk said otherwise.

### Fixed

- **`install.sh` no longer depends on one rate-limited endpoint.** Resolving
  "latest" went through the GitHub REST API, which allows 60 unauthenticated
  requests an hour per IP — a CI runner, a NAT'd office or a shared cloud host
  can exhaust that without ever having run the installer, and the install then
  died on a 403 with no way forward but pinning a version by hand. It now falls
  back to the `releases/latest` web redirect, which answers the same question
  and is not API-rate-limited, and the failure message names the releases page.

## v1.11.0 — one shape for every document a config names

v1.10.0 made `agent.instruction` one coherent setting. This release applies
the same shape everywhere a document is named, and closes two places where a
value was read once at startup and never again.

### Changed (breaking, one release old)

- **`agent.instruction.http:` is now `url:`** (`--instruction.http` →
  `--instruction.url`). A workflow entry's HTTP source has been `url:` since
  long before `agent.instruction` had one, and two spellings for one concept
  never get fixed later. Both the old flag and the old config key are refused
  by name, naming the replacement.
- **`intelligence.token_file` is read at every dial**, not once at startup. A
  Kubernetes projected service-account token is rewritten in place about
  hourly, and the SPIFFE JWT-SVID configured beside it already re-read per
  request — a token copied into a startup field was stale from the first
  rotation onward on a daemon built to run for weeks. A mistyped path is still
  a startup refusal; a read that fails later logs `intel.token_file.error` and
  lets the provider's own 401 speak.
- **A reload re-reads external documents** even when the config values around
  them are unchanged: a workflow entry naming `file:`/`dir:`/`uri:`/`url:`, and
  a local `skills.dir`. Editing a workflow file and sending SIGHUP used to
  reload successfully and change nothing — the entry it compared was identical.

### Fixed

- **The one-shot sugar workflow is decided after the instruction resolves.**
  `agentd --instruction X` with no workflows synthesizes a `main` workflow;
  that decision read the raw config document, where a v1.10.0 long-form
  `instruction: {file: …}` is an object rather than a non-blank string. Two
  consequences, both now closed: the long form got **no** sugar workflow (a
  configured agent that did nothing), and a short form naming a document that
  declares its own `:::!workflow` got the sugar `main` **on top of** its own
  machinery — a model loop nobody asked for, dialing intelligence and exiting
  4. The decision now reads the typed settings, where the source is resolved
  and the document's directives are already extracted.

### Added

- **A folder of documents as one instruction** — `dir: ./instructions`, or
  `dir: {path, glob, order}` when the defaults are not right. `glob` and
  `order` live INSIDE `dir` because they qualify it and nothing else: a
  setting with nothing to qualify is unsayable rather than validated (writing
  either beside `dir` is a refusal that names where they belong). `order:
  name` is path order — what a `10-`, `20-` convention exists to exploit —
  and `order: date` is mtime, oldest first; `**` recurses. Documents join with
  one blank line between them; the first file's front matter is kept and a
  later file's is dropped with a warning; a folder matching nothing is a
  refusal, not an empty instruction. The short form takes a folder too —
  `--instruction ./instructions/`, or any path that turns out to be a
  directory — and `--instruction.glob` / `--instruction.order` compose with it
  in either order.
- **The same shape for `agent.prompt`** — `--prompt.text`, `--prompt.file`,
  `--prompt.dir` (with `--prompt.glob` / `--prompt.order` setting the folder's
  own keys), `--prompt.url`, and the
  same classification of a bare value, so a path names the file. `--prompt-file`
  still works as the earlier spelling of `--prompt.file`.
- **The same shape for `subagents.templates[].instruction`** — `file:`,
  `dir:` (with its `glob`/`order`), `url:`, `oci:`, or the text itself. `mcp:` stays
  instruction-only: an MCP resource is read *and subscribed* by a client that
  does not exist at config load.
- **The same folder source for workflow directories**: `dir:` now also takes
  `{path, glob, order}`, through the same code as instructions —
  `config::fileset` is the single implementation of "which files, in what
  order". A flat `glob:` beside a string `dir:` is the older spelling and
  still works; `order:` exists only in the object form, so the new setting has
  exactly one home.
- **The watch covers every document a reload re-reads**: the instruction file,
  an instruction folder *and* its documents, each workflow `file:` and `dir:`,
  and `skills.dir`. For a folder the watch is on the folder and its glob,
  because the change an operator makes most often is dropping a new document
  in — which no watch on the files already there can see. One watcher thread
  per distinct target.

### Deliberately not watched

TLS material (`a2a.tls`, `webhooks.tls`, `security.*`) is restart-only, so a
watch there would fire a reload that cannot apply the rotation and would report
success anyway — the exact defect class the reloadable/restart-only partition
exists to prevent. `intelligence.token_file` needs no watch at all now.

## v1.10.0 — one instruction setting, and it keeps itself current

v1.9.0 taught agentd to fetch an instruction from anywhere. This release makes
that one coherent setting: `agent.instruction` says where the document comes
from, how current to keep it, and what to do when its source stops answering.

### Changed — `--instruction` now accepts what `--instruction-file` did

`agent.instruction` / `--instruction` takes the instruction TEXT, a FILE path,
or a URI (`oci://`, `mcp://`, `instruction://`, `https://`) and tells them
apart. `--instruction-file` still works; it is now the explicit spelling of
`--instruction.file` rather than the only way to name a file.

The classification is deliberately narrow, because reading prose as a path
would be the worst outcome available: a value is a file only when it cannot
plausibly be an instruction — no whitespace at all, and either `file://`, a
path-shaped prefix, or a document extension. A multi-line value is always
text. `"Summarize the file report.md"` stays text; `./agent.md` is a file; a
named file that is missing is a refusal naming both readings.

### Added

- **The long form.** `agent.instruction` also takes an object naming the
  source outright — `text:`, `file:`, `oci:`, `http:` or `mcp:` — plus
  `refresh:`, `unavailable:` and `decrypt:`. Under it a key means what it
  says, so only the short form is ever classified. Every setting is optional:
  the short form is the same setting with all of them at their defaults.
  `mcp:` takes the resource URI or `{server, resource}`, because the URI-only
  way to name a server nests one URI inside another.
- **`--instruction.<key>` flags** for every one of those:
  `--instruction.oci ghcr.io/acme/agent:v3`, `--instruction.refresh 60s`, and
  so on. They compose with the short form in either order.
- **`http:`** — an `https://` document fetched at load (redirects followed,
  non-2xx refused, size-capped, envelope-aware). Previously an `https://`
  value was routed to MCP servers as a resource lookup and never fetched.
- **`refresh: auto`** (the default) picks the mechanism that fits the source
  rather than polling everything: a FILE is watched by inotify — instant, and
  now watched alongside the config files, which it was not before; a
  `@sha256:` OCI pin is never re-read, because a digest cannot change; a
  mutable `:tag` or a served resource polls every 5m. `off` or a duration
  overrides it, and a change takes effect on reload without a restart.
  Automatic re-reading previously required an `instruction_sources` entry —
  the TRUST section — so an operator who wrote `:latest` and reasonably
  expected updates got none, silently.
- **`unavailable:`** decides what happens when the source stops answering
  after startup: `keep` (carry on with the last good instruction), `freeze`
  (serve live work, refuse new — the §7.7 posture), `drain` (finish live work,
  exit 0 so an orchestrator restarts into a fresh read), `exit`, or `auto`
  (the default: freeze a trust-pinned source, keep an unpinned one, because a
  stale authorization is a security question and an unreachable unsigned
  artifact is an availability one). Every outcome is one `instruction.unavailable`
  log line naming the policy that applied.

At **startup** an unreachable source stays fatal and no policy softens it:
there is nothing to fall back to, and an agent without its instructions is not
an agent. For the same reason, an `instruction:` block that names no source is
now refused rather than leaving the agent silently instruction-less — omit
`instruction` entirely for a workflow-only or `--prompt` agent.

### Documentation

`configuration.md` §5a is the full reference for all of it — classification,
what `auto` does per source kind and why, how `refresh` differs from
`instruction_sources[].freshness` (a poll interval versus the §7.7 revocation
deadline), each unavailability policy, and encrypted instructions.

## v1.9.0 — instructions that travel: registries, signatures, envelopes

An instruction document could already define a whole agent. This release is
about that document arriving from somewhere else and still being trustworthy:
pulled from a registry or an OCI artifact, encrypted end to end, signed by its
publisher and verified before a byte of it is interpreted.

The reference parser is now a published crate — `agentd-instruction`, MIT OR
Apache-2.0 — so other implementations of the specification link it instead of
reimplementing it.

### Changed — action required for one document shape

- **A machinery block of an identified kind now REQUIRES its `name`
  attribute.** The specification's `x-identity` (28 kinds) means identity is
  the `name` ATTRIBUTE and nothing else; a `name:` key inside a YAML body is a
  body field that happens to be called name. agentd previously accepted
  `:::!workflow` with the name in the body and delivered a nameless
  acknowledgement for it. It is now refused at load with
  `workflow requires name`. The fix is one line per block:

      :::!workflow          →   :::!workflow{name=drain}
      name: drain               steps: …
      steps: …

  Every conforming reader refuses the old shape, so a document that relied on
  it was already unusable outside agentd.

### Added


- **Instruction from an OCI artifact registry** (RFC 0040, feature `oci`,
  default-off): `agent.instruction: "oci://registry/repo:tag[@sha256:…]"` pulls
  the document over the Distribution API v2 at config load — token dance,
  manifest + blob digest verification (a `@sha256:` pin must match; a `:tag`
  records the digest it resolved to), static docker-config credentials
  (credential-helper binaries are never executed), CDN redirects followed
  without the registry token. The document's machinery folds into the config
  like an inline instruction; the §7.7 freshness watch re-pulls a `:tag` on its
  interval. Zero new crates — HTTP + JSON on the existing client, SHA-256 from
  `ring`.
- **End-to-end encrypted instructions** (RFC 0041, feature `decrypt`,
  default-off): any source (inline, file, MCP resource, `oci://`) may deliver
  an encrypted envelope — **age v1** (X25519 recipients + scrypt passphrases,
  binary or armored; interop verified against the real `age` binary both ways)
  or **JWE Compact** (`ECDH-ES`/`dir`, `A256GCM`/`A128GCM`) — and agentd
  decrypts on the fly with keys from the new operator-only
  `instruction.decrypt` section (restart-only; unreachable from a served
  `!config`). Decrypting grants nothing: the trust ladder and trifecta apply
  to the plaintext unchanged. Zero new crates: ring's AEADs/HKDF/HMAC/PBKDF2
  plus a hand-rolled RFC 7748 X25519 ladder (ring's agreement API cannot
  import a static recipient key) and RFC 7914 scrypt core, both pinned to
  their published test vectors. A build without the feature still detects an
  envelope and refuses it by name — ciphertext is never delivered as prose.
- **The reference parser as a crate**: `agentd-instruction` (lib
  `instruction_core`) — parse, validate, the byte-exact §3.5 delivery pipeline
  with its §7.4 manifest, the §9.1 block-tree dump, and §7 verification behind
  a `sign` feature. Published **MIT OR Apache-2.0** from 0.2.0 so the other
  implementations of the specification can link it rather than reimplement it;
  agentd itself stays AGPL-3.0-only. agentd consumes it through re-export
  shims, so `config::idoc` call sites are unchanged.
- **§7.6 wire verification of registry-served instructions**: pinning a
  `publisher` in `instruction_sources` makes verification mandatory — the
  author JWS against the publisher's key set (pinned key files or JWKS URIs,
  or discovered from the read's own `publisherKeys`), key lifecycle enforced
  (`retired` verifies past versions, `revoked` refuses), revoked versions
  refuse the swap, and the fold runs under grant ∩ ceiling ∩ author-attested
  capabilities. With `reader:` set, the audience-bound delivery attestation is
  verified too. Fail-closed throughout: an unsigned read under a pinned
  publisher refuses startup, and a failed re-read keeps the running text.
- **Registry-consumer alignment** (RFC-0016 §6, RFC-0028 §3.3): an
  `instruction://…@ref` read captures the registry's `md.instruction/*`
  metadata; the apply boundary is one log line
  (`instruction.applied {old_version_id → new_version_id, delivered_digest}`),
  which is the publish→applied latency measure; one durable consumer binding
  per instruction is created and reported after each apply; every MCP session
  announces `clientInfo {name, version}` plus the workload label; and the
  current `version_id` is exposed in status.
- **The §7.7 freshness watch**: a durable timer re-fetches a signed
  instruction on the shortest pinned `freshness`, and a source unreachable
  past its deadline REFUSES NEW WORK while live runs drain — a stale
  authorization stops being usable without stopping the agent mid-flight.

### Fixed

- The machinery acknowledgement named the wrong thing (or nothing) for a
  workflow whose name lived in its body — the model was told a workflow had
  loaded without being told which one. See **Changed** for what replaced it.
- `instruction_spec_corpus` and the shared conformance corpus were SKIPPING in
  CI rather than running: they defaulted to a path outside the repository, so
  every hosted runner reported `ok` while executing nothing. The corpus is now
  vendored in-tree (Apache-2.0, with its LICENSE), absence is a hard failure,
  and a drift check compares every fixture against the published specification
  — which CI now checks out so that check runs too.
- A `sleep`-step e2e raced its own daemon: a 1s timer could fire and be reaped
  between the test listing the timer row and killing the process.

### Notes for operators

- `oci` and `decrypt` join the release feature set; `sign` was already in it.
  A build without a feature refuses the corresponding input by name rather
  than degrading — an encrypted envelope is never parsed as prose, and an
  `oci://` instruction is never silently skipped.
- `scripts/ci-gate.sh` runs what CI runs, including the fifteen-row feature
  matrix and a `cargo publish --dry-run` of every crate a release publishes.
  The publish check exists because a path dependency on an unpublished crate
  is only reported by cargo at tag time, after the binaries are built.

## v1.8.0 — the instruction runtime: forms, delivery, signing

agentd is now a **conformant reference runtime for the
[Instruction Specification](https://github.com/instruction-md/specification)**
(instruction.md, version 1) across §3–§7 — verified against the spec's own
sample documents and delivered text by the specification's maintainer. The
registry is no longer transcribed into Rust: agentd vendors the spec's JSON
Schema and reads kinds, forms, bodies, grants and acknowledgements from it, so
they cannot drift from the specification by construction.

### Added

- **All §4 forms** for every kind that takes them: container (`:::!kind`), leaf
  (`::!kind{…}`), set (`:::!kind[]` — a table or definition list, one instance
  per entry) and section (`## !kind name`), plus the keyword (`MUST: …`) and
  alert (`> [!NOTE]`) prose forms. Fences, leaves and section headings are
  recognized at column 0 only; a section's region ends at its last non-blank
  line.
- **The §3.5 delivery pipeline**, byte-exact against the spec: prose degrades to
  its Appendix A form, a set delivers one line (`[3 human roles are declared:
  …]`), machinery acknowledges from the schema's templates (kinds with none
  deliver nothing), `when` variants are selected against the reader's
  parameters, `include` transcludes recursively (own parameters; cycles and
  unavailable documents degrade to a visible note), inline references degrade to
  their label, a `form` delivers its input list, and `${}` substitutes last.
- **§7 signing** behind a default-off `sign` feature — **no new dependency** (the
  `ring` already in the tree via rustls): author + delivery JWS/Ed25519
  attestations, the resolution manifest (with required `variants.dropped`), the
  §7.6 verification order (a signature caps, never grants), and the §7.8 hard
  floor (`compose`/`identity` never over the wire). A `sign_roundtrip` example
  produces and verifies a round-trip.
- **`instruction_sources`** operator configuration (§7.5): pinned signed
  sources — publisher, author/delivery keys, a per-source capability ceiling,
  and a `freshness` deadline; pinning is by key and publisher, restart-only. A
  served `:::!config` may not write it or `document_capabilities` (no
  self-grant).
- **The §7.7 freshness watch**: a durable periodic timer re-fetches a signed
  instruction on its `freshness` interval and **refuses new work while live runs
  drain** when the source is unreachable past its deadline; a successful re-read
  clears the freeze.
- Workflow-step reference resolution (`to: @human/x`, `schema: @ui/x`,
  `template: @agent/x`), `@secret-ref/x` → `{{secret:NAME}}` / `{{secret-file:PATH}}`
  by the declared kind, and the `!mcp` `deny`→`exclude` mapping.

### Changed

- The single sigiled format is spec **version 1** (`spec: "instruction/1"` in
  `--capabilities`); the earlier bare `:::type` dialect is removed. A bare name
  shadowing a machinery kind is refused, pointing at the sigiled form.
- A document's `${parameter}` references are resolved by the instruction
  resolver from their declared source (§5.2/§4.7) and are no longer expanded by
  the config `${VAR}` env layer.

## v1.7.0 — the instruction document as an open spec

The instruction-document surface (RFC 0034's `:::` directives) is now the
reference implementation of an open specification —
[the Instruction Document Specification](https://github.com/instruction-md/specification),
owned by instruction.md, CC-BY-4.0 spec text with an Apache-2.0 conformance
corpus. agentd runs that corpus in CI and its RFCs cite the spec as normative:
where they differ, the spec governs.

### Added

- **RFC 0039** (Draft) — dialect 2 of the instruction document: semantic
  nesting by fence length, block identity with `@refs`, 23 block kinds in seven
  families, and a **trust ladder** gating each family behind an explicit
  operator grant (fail-closed, restart-only), because a document that can
  execute code is a supply-chain surface. Design rationale and implementation
  record; the published spec is the normative text.

- **The conformance corpus**, vendored and run against the real binary
  (`instruction_spec_corpus.rs`). It pins dialect-1 behaviour as executable
  contract — a change that fails a fixture is a spec change, not a refactor —
  and asserts the spec's per-version registry equals the parser's own closed
  set (`known_kinds()`), so the registry cannot drift from the code it
  describes without CI noticing. A conformance run **names the binary** it was
  made against and refuses to report per-fixture results for one that predates
  directive extraction; the upstream drift check **fails** on an explicitly
  configured but missing spec repo, and only skips when unconfigured.

### Fixed

- **A dialect-2 document was silently swallowed as prose.** `open_fence`
  requires an alphanumeric after the colons, so a `:::!workflow` machinery
  fence fell through to the prose accumulator and its configuration vanished
  with no diagnostic — verified against 1.6.0: clean validation, zero
  registrations. `extract()` now refuses any `:::!` fence and any front-matter
  `spec:` of major version ≥ 2, naming the dialect-1 rewrite. The refusal keys
  on evidence of a newer dialect, not on front matter's mere presence, so plain
  prose files and dialect-1 documents are untouched. This is the forward-compat
  guard that lets an older agentd fail loudly rather than mis-load a document
  written for a newer one.

## v1.6.0 — a write you cannot read back is refused

### Added

- **`store.max_value_bytes`** — refuse a durable write whose serialized state
  exceeds N bytes, instead of writing it. Unbounded by default, so nothing
  changes for anyone who does not set it.

  The case it exists for: **a store's write limit and its read limit need not
  be the same number.** An MCP-backed store reached through a broker typically
  caps a tool RESULT well below its request body, so agentd could write a
  checkpoint it could not read back. The write succeeded; the failure then
  surfaced at the next **boot restore** — the moment the agent is least able to
  do anything about it, because it cannot come back. Refusing at write time
  keeps the failure where an operator is looking and where `store.on_error`
  can act on it.

  Enforced at the single durable-write chokepoint (`Durable::put`), measured on
  the serialized state before the CAS loop, so the answer does not drift with a
  seq that grows by a digit. Over the cap, `StoreError::TooLarge` names the key,
  the size and the cap, says the value was NOT written, and points at the two
  real remedies — compact the context, or raise the cap if the store can read
  it back. Nothing is stored: a partial write would be the same stranded
  checkpoint by another route.

  Restart-only, because the value rides the `Policy` built at startup. A cap an
  operator believed they had raised, while writes were still being refused at
  the old one, is exactly the lie the reload partition exists to prevent.

  Reported by the agentctl control-plane session, which hit it managing agents
  that checkpoint through an MCP state gateway. Their control-plane paths
  already handle any size via paginated + chunked reads; agentd's own runtime
  I/O is single-call, which is what left the gap. A chunked-read op was
  considered and declined: agentd's store profile means "any MCP server
  exposing four tools is a store", and requiring a non-standard fifth would
  break that for every other backend. If it is ever wanted it belongs as an
  OPTIONAL mapping-driven op with the single-call `get` as fallback.

### Fixed

- **A load-sensitive flake in `spawn_rate_cap_refuses_after_burst`.** It minted
  three children at `spawn_rate_burst: 3` / `spawn_rate_per_sec: 1000.0` and
  asserted the fourth was refused — which only holds if three `mint_child`
  calls finish inside the 1ms a token takes to refill at that rate. On a
  machine running the feature matrix they do not, and the test failed claiming
  the rate cap had not bitten when the cap was working and the clock had simply
  moved. Split in two: a slow-refill tree proves the cap bites before any
  refill can occur, a separate fast-refill tree proves a refill re-admits.
  Verified 0 failures in 8 runs under deliberate 4-way CPU load.

### Documented

- `store.retention.runs.{keep_last, ttl}` in `docs/configuration.md`. The
  mechanism has existed since 1.3.1 and reclaims terminal run records at
  run-terminal time (nothing in flight is ever dropped), but the default is
  unbounded — so a long-lived instance keeps one durable record per run for its
  whole uptime unless an operator sets one of these. It was reachable only from
  the schema, which is why a control plane looking for it concluded there was
  no GC at all.

## v1.5.0 — events that join, batch, and cross the wire

RFC 0035 phases B and C. Streams already carried events with durable
per-consumer offsets; this is the half that lets a workflow wait for a *set* of
them, work them in groups, and let one instance's events become another's.

### Added

- **`correlate` — the multi-event join.** `depends_on` joins steps; this joins
  events. `on` lists two or more subject patterns, `by` names the correlation
  (a dot path, defaulting to the envelope's own `correlation`, which `emit`
  already sets), and the node fires once when every subject has arrived sharing
  one value. Half-collected sets live in durable start-state, so a restart
  resumes a join rather than losing it.

  `window` is **required**, and that asymmetry with `batch` is deliberate: a
  batch is bounded by `size`, while a join's pending map is keyed by
  correlation value and is unbounded, so a pair whose partner never arrives
  would be a permanent durable leak. `max_pending` (default 1000) is the second
  bound and refuses the *newest* key loudly rather than evicting an older one
  that might still complete. `on_incomplete: fire_partial` fires the partial
  set when the window expires — "paid but never shipped" *is* the event — and
  the payload carries `complete` and `missing` so a run can tell a partial
  firing from a finished join. Without those two fields an escalation flow
  would happily "reconcile" an order that was never shipped.

  Spelled `on_incomplete`, not the RFC's original `on_timeout`: that field
  already means "jump to this step" everywhere else and is validated as a step
  id, so reusing it would make one field name mean two different things
  depending on the node kind. The RFC was updated to match the code.

- **`batch: {size, window}` on a `stream` consumer** — one run per group
  instead of one per event, for anything that amortises (a bulk write, one LLM
  call over a page). The payload becomes `events[]` / `count` / `full`, where
  `full: false` means the window elapsed before the batch filled. `batch` and
  `rate` are mutually exclusive: both pace consumption and compose confusingly.

- **`into: {stream, subject}` on `webhook` and `a2a` starts** — the request or
  message is APPENDED instead of firing a run. This is what gives a webhook
  replay-after-downtime: a run fired at request time is lost if nothing was
  ready for it, while an appended event waits on a durable stream for whatever
  consumes it, including a consumer that does not exist yet. Verification,
  filtering and rate limiting still run first, so it is a different destination
  for an accepted request, not a way past the gate. A refused append answers
  **503**, never a 202 over a dropped event, and `respond: sync` with `into` is
  refused at load — there is no run to wait for.

- **`forward: {webhook: URL}` / `{peer: name}` on a stream `emit`** — push the
  event outward as it appends. The durable copy is the source of truth and the
  push is only the notification, so a failed forward is logged and does not
  fail the step; a consumer that missed it still reads the event from its
  offset. A peer receives a `stream.forwarded` command, which its own `a2a`
  start can bind straight back onto a stream with `into:` — one instance's
  `emit` becoming another's stream event, each side keeping an independent
  durable copy. Outbound dials go through the same SSRF/egress guard as the
  `http` node: without that, appending an event on the way out would be a way
  to reach a host the egress policy refuses.

### Changed

- A workflow whose every start APPENDS (`into:`) no longer requires a `finish`
  step. Such a workflow is a route declaration, not a graph, and demanding a
  step that can never execute would both be noise and mislead the next reader
  into thinking a run happens.

### Documented

- RFC 0035 is now **Phases A–C implemented**; D (the MCP broker profile) stays
  draft. Phase C's `_feed`/`_audit` sub-item is recorded as satisfied by a
  deliberate substitution rather than built: the runtime's own events already
  reach a stream the operator *declares*, through
  `observability.runtime_events.include` (any event family, `interface` and
  `audit` among them) and `observability.audit.sink: [stream]`. Explicit beats
  magic — the stream is declared like any other, so its retention and consumers
  are ordinary configuration, and "a stream that is not declared can never be
  appended to" stays true.

## v1.4.0 — reloads that mean it

Three config paths reported a successful reload and changed nothing. Two were
known (v1.3.3 made them refuse rather than lie); the third was found by
classifying the whole surface, which is now the thing that stops a fourth.

### Fixed

- **`a2a.principals` reloads.** The rules compile into a `Resolver` the
  listener held from startup, so a demoted principal, an edited label or a
  rotated `bearer_ref` took effect only on restart. The bridge now holds the
  resolver behind an `RwLock` and a reload recompiles and swaps it; requests in
  flight keep the rules they were resolved under. A rebuild that fails keeps
  the rules already in force rather than falling open on an empty rule set.

- **Webhook routes and their auth reload.** Same shape: routes and `Verify`
  were built once into the handler. The route table is now rebuilt on every
  reload — deliberately unconditional, because a route's identity is spread
  across two sections (its auth can come from `webhooks.default_auth` while the
  node lives in `workflows[]`), and gating on either alone restores the silent
  no-op. This is what makes a `{{secret-file:…}}` rotated by a remounted
  Kubernetes Secret take effect, since that changes no config document at all.
  Live per-route state — the in-flight counter and the rate-limit bucket — is
  carried across the rebuild: resetting the counter under running requests
  would let the parallelism gate admit past its bound, and resetting the bucket
  would refill an exhausted allowance every time an unrelated key changed.

- **`interface.origins` reloads** — the third instance, found while doing the
  classification below rather than reported. The browser CORS allowlist was
  moved into the listener's app state at spawn and never re-read, and it was
  not restart-only either, so an operator removing an origin to revoke a web
  client got a successful reload and a listener that kept granting it.

- **`interface.debug` is applied in both places it lives.** It is also an
  atomic on the observation feed (it is runtime-settable through `config.set`),
  and a reload moved only the settings copy, so the two could disagree.

### Changed

- **`webhooks` is no longer restart-only as a whole**; `webhooks.listen` and
  `webhooks.tls` are. The socket needs a restart, the rules do not. Likewise
  `interface.enabled` and `interface.pairing` are now named restart-only —
  arming the observation feed and the pairing flow are startup decisions.
  `interface.enabled` refuses even though turning it *off* would work, because
  a knob that reloads in one direction only is worse than one that refuses.

### Added

- **Every configuration path is classified** — `RELOADABLE_PATHS` joins
  `RESTART_ONLY_PATHS`, and `every_config_path_is_classified` walks the
  generated schema to prove the two cover all 142 of them. This is the forcing
  function for the whole defect class: the failure mode is a field that is in
  neither list, which is not "probably fine" but *unexamined*, and all three
  defects above were exactly that. The existing reload e2e could not have
  caught any of them, because it asserts what the reload REPORTED. Each fix
  therefore ships with a test that asserts the **effect** — a retired webhook
  secret returning 401, a demoted principal being refused, a revoked origin
  losing its grant — and each was confirmed to fail without its fix.

### Documented

- **The RFC index had drifted from the code.** Fifteen rows still read
  "Proposed" for work that ships (0016–0018, 0024–0031, 0033), one was
  superseded (0015 — `--serve-mcp` now aliases `a2a.listen`, since A2A is the
  only external channel), and RFC 0019 (horizontal scaling) had already been
  **withdrawn** in its own file while the index still advertised it as planned.
  agentd holds no lease and partitions no work by design; `docs/scaling.md` and
  the removed-flag messages for `--shard`/`--claim` say so. Index and RFC
  status lines now agree.

## v1.3.4 — the socket, the certificate, and the map

### Fixed

- **A unix socket was world-accessible for the width of one syscall pair.**
  `bind()` applies the process umask, so the socket appeared at 0755 and was
  chmod'ed to 0600 immediately after. Immediately is not atomically: any local
  process that connected inside that window got a connection the `SO_PEERCRED`
  uid gate had already been configured to refuse, and on a shared host that
  window is reachable. The socket is now bound inside a 0700 staging directory
  and published with `rename(2)`, so it is never visible at any mode but 0600.
  The staging directory is removed on both the success and the bind-failure
  path, and the e2e test asserts nothing is left behind.

- **A2A TLS never picked up a renewed certificate.** The listener resolved
  `ServerConfig` once at startup and moved it into a `TlsAcceptor` that lived
  for the process, so a rotated certificate reached the reload machinery, was
  accepted, and changed nothing on the wire — a daemon kept serving the old
  chain until it was restarted, which for a 90-day ACME certificate is a
  scheduled outage that looks like a mystery. The accept loop now consults a
  provider closure per connection, so the next handshake after a rotation uses
  the new chain.

- **`--capabilities` under-reported the surface it exists to describe.** It
  omitted webhooks entirely (an integrator could not discover the listener, its
  routes, their methods or their auth without reading the config), omitted the
  exit-code and config-schema versions, and computed `lifecycle.daemon` from a
  hand-maintained list of long-lived start kinds that had fallen out of sync
  with the registry — the fourth such list in the tree. Long-lived starts are
  now derived from the node registry (`is_long_lived_start`), which is the same
  source `start_kinds` reports from.

- **The client-auth error recommended a combination that cannot exist.** A
  non-loopback `a2a.listen` refusing to start said to set `a2a.tls.client_ca`,
  `a2a.bearer`, "and/or" `interface.pairing`, which reads as three interchangeable
  options. `client_ca` builds a verifier with no unauthenticated fallback: it
  makes mTLS mandatory for *every* caller, so following the message by adding it
  alongside a bearer locks out the bearer-only clients and the pairing flow. The
  message now says so, and `docs/a2a.md` explains that `client_ca` gates the
  transport while bearer and principals decide who an admitted connection is.

### Documented

- **Principal rules are first-match-wins**, which `docs/a2a.md` had described as
  "the most specific rule wins" — true only if you order them that way. The
  practical trap is now spelled out: where a gateway forwards under one client
  certificate and distinguishes callers by bearer, the `san` rule matching that
  certificate must come last, or it matches everything and the rules below it
  are unreachable.

- **proto3 JSON field naming**, including that `GetTask` takes plain `id`
  (`taskId` is accepted; `task_id` is not a field in the protocol) — the shape
  every integrator so far has had to find by trial.

## v1.3.3 — a reload that told the truth

### Fixed

- `a2a.principals` and `webhooks` are restart-only. Neither is rebuilt by a
  reload — principals compile into the `Resolver` at startup, webhook routes and
  their auth into the listener — and neither was listed restart-only either, so
  a change was APPLIED in name only: `config.reloaded` reported success and the
  running daemon kept its boot snapshot. Rotating a webhook route's HMAC secret
  through a reload kept verifying against the OLD secret. A reload touching
  either is now refused as `restart_required` naming the path. Refusing is the
  honest posture until the resolver and listener are rebuilt on reload; a
  refusal an operator can see beats an apply that lied.

- The published config schema's `Service` and `A2aPeer` `$defs` had drifted from
  the loader: `Service.kind` offered `mcp` alone against four kinds in the code,
  and `Service.methods`, `Service.breaker` and `A2aPeer.service` were absent.
  With `additionalProperties: false` that made valid configs — including this
  repo's own `examples/voice/hands.yaml` — read as invalid in any editor
  honouring the schema.

  The drift check could not have caught it: CI regenerates the published files
  from the binary and diffs, which proves the FILE matches the GENERATOR and
  says nothing about whether the generator matches the LOADER. The
  struct/schema agreement test walks `properties` segment by segment, so it
  could not reach a map value (`services.<name>`) or an array item
  (`a2a.peers[]`) — exactly the two that drifted. It now covers both, and the
  `kind` enum, which a field-name comparison cannot see.

## v1.3.2 — what an outside integrator found

### Fixed

- The `@` completion inserted a bare `@name`, which the daemon never preloads:
  a skill is referenced by `skills.reference_prefix` (default `@skill:`), and
  `find_references` matches that literal prefix. Accepting a completion
  produced text that looked like a skill reference and loaded nothing.
  `docs/interface.md` documented the broken form as working, which is how it
  survived. The composer now inserts the full `@skill:<name>`, and the doc says
  what the daemon does.

  Choosing which side to move mattered: making `@` the default prefix instead
  would have matched the UI, but broken every `@skill:` reference already
  written into an instruction and claimed a prefix in ordinary prose. A bare
  `@name` is now deliberately free — agentd does not own the semantics of text
  in a user's message, so a deployment can mean whatever it likes by it.

## v1.3.2 — what an outside integrator found

### Fixed

- `webhooks` HMAC `algo:` was parsed and ignored. `algo: sha512` validated
  clean and then computed HMAC-SHA256, so every sender signing SHA-512 got a
  401 with nothing anywhere explaining why — a silent downgrade in a security
  field, which is worse than either implementing the digest or refusing the
  knob. Anything but `sha256` is now refused, at `--validate-config` AND at
  listener build: a startup-only refusal would have re-opened the very
  validate/startup divergence the credential scan closes.

- The `ask_human_fallback: wait` log said only "no human channel", where the
  `fail` branch names the cause ("interface.enabled is off"). `wait` is the
  branch operators actually configure, and the parked line is the one place
  they look; the asymmetry cost an integrator an hour. It now names the key and
  says the gate will park until its timeout.

## v1.3.1 — folders found where the config is

### Conventional folders are searched, not assumed

The four folders were looked for beside the LAST config file only. That is
right for `agentd.yml` + `agentd.local.yml`, and wrong for
`agentd -c ./agentd.yml -c /tmp/over.yml` — an ordinary shape where the overlay
lives nowhere near the project. The search found nothing and fell through to
the sugar `main` loop in silence, which is worse than any ordering question.

Candidates are now every config file's directory, most specific first; each
setting takes the first that has something for it. Keying on the FIRST would
have been wrong too — the chain's first rung is `~/.config/agentd`, where
nobody keeps a project's workflows.

The working directory is a candidate only when NO config file was loaded.
Adding it unconditionally leaked: `agentd -c examples/voice/ears.yaml` run from
a repository root adopted that repository's own `./skills`, which is exactly
the "a stray file modified a run you spelled out" surprise discovery refuses.
Naming a config decides the folders beside it too. Discovery loses nothing —
a discovered `./agentd.yml` has `.` as its directory already.

### Processing lines as they arrive (`examples/tail/`)

A worked example for reacting to appended CSV/text lines, with the file's owner
as an MCP server — the same edge/daemon split the voice example makes with
audio. Tailing correctly is four problems, and the example is honest about all
of them: a partial last line is held back until its newline lands, the cursor
is a byte offset kept in durable memory (so it survives a restart of either
process), rotation and truncation reset it rather than seeking past the end,
and `advance`-after-`work` keeps the loop at-least-once rather than losing rows
on a crash.

## v1.3.0 — a project is a directory

### The config you did not name

Discovery found exactly one file, `.agentd.yml` in the working directory. Three
rungs now, merged lowest first, with flags and environment still on top:

    $XDG_CONFIG_HOME/agentd/config.yml  (else ~/.config/agentd/config.yml)
    ./agentd.yml
    ./agentd.local.yml

`agentd.yml` is the name to teach; the dotted spellings stay valid because they
shipped. Discovery remains a fallback — naming a config means the caller
decided, and no rung is layered underneath it. Ambiguity is per RUNG:
`agentd.yml` beside `agentd.local.yml` is the design, `agentd.yml` beside
`agentd.yaml` is a coin toss and still exit 2. The rule that a discovered file
may not RELAX a security control now covers the whole chain rather than its
first entry — a machine-local overlay must not widen what the project file
could not.

### Conventional folders beside the config

`workflows/`, `skills/`, `subagents/` and `context/` fill in the settings
nobody wrote, so a project can be a directory you read rather than one long
YAML file. Injection happens on the merged document before typing, so
validation, `{{config.*}}` folding, the definition hash and hot reload all see
an ordinary explicit entry; the workflows folder becomes the `dir:` entry the
loader already expands, keeping the glob and the sort as one implementation.

Two rules make them conventions rather than declarations: they apply only when
the setting is **absent** (an explicit empty list means none), and only when
the folder **yields something** (a missing folder is silence, where a `dir:`
you named with no match is still exit 2). Load order is filename order.

### Skills without a server

`skills.dir` — and the `skills/` folder that sets it — is the first local skill
source. Skills previously reached agentd only through an MCP server or an
inline `:::skill` directive, which is the one place the "capability comes from
a server" rule bought nothing: a skill grants no tool, it is prose the model
reads. Both `<name>.md` and the Agent Skill form `<name>/SKILL.md` work, and
frontmatter is optional — without it the file stem names the skill and its
first paragraph describes it. Like `:::skill`, a local file wins a name
collision with a discovered one.

### Fixed

- `{{config.*}}` now resolves in a workflow `dir:` and `file:` reference, which
  the comment above the fold always claimed it did. Workflow documents are
  deliberately excluded from the settings-wide substitution so inline, file,
  url and dir entries are folded alike at LOAD time — but `dir:` was consumed
  by the directory expansion before that fold ran, and validation checked
  `file:` existence before it too, so both reached the filesystem as the
  literal token (`workflow dir {{config.wf_dir}}: not a directory`).

  It matters because config layers REPLACE lists: var-indirection is the only
  way an overlay can redirect a workflow folder without restating every entry
  the base config declared. An undefined var is still named exactly once — the
  loader reports it, and validation stays quiet rather than adding a second
  message for one typo.

## v1.2.0 — the runtime can address itself

Eight primitives, each closing a gap that turned out to be a missing *edge*
between two mechanisms agentd already had rather than a missing feature. A
run could be started ten ways but a turn could only be started from outside
the process; the durable log could be consumed but not waited on; the daemon
emitted events it could not itself react to. None of them needed a new
subsystem — each needed one mechanism pointed at another.

Alongside them: gates that name who must answer, published JSON Schemas so an
editor completes a config as you type, and a worked voice-agent example whose
point is that a microphone is an unauthenticated prompt channel and the
lethal-trifecta gate treats it as one.

### Anything inside the daemon can start a turn

`message` (node) and `message.send` (tool) deliver into one of this instance's
own conversations. Ten trigger kinds could start a run; nothing could start a
turn, so the accumulated context — plan, loaded skills, compaction history —
was addressable only from outside the process, over HTTP, by someone else.
This adds a third producer of an event that already existed, so the delivery
inherits durability, crash replay, the per-context lock and pressure shedding
unchanged.

The loop guard is hop depth, not volume: a run inherits the depth of the work
that caused it and `limits.max_message_depth` (default 8) refuses a chain
*before* the delivery is durable. `agent.on_workflow_finished: think` now
delivers, so it finally differs from `note`.

### The durable log is a wait condition

`wait {on: event}` parks a run on a declared stream until an event matching a
subject and a CEL `match` arrives — and `match` sees the run's own `inputs`
beside the `event`, which is what makes correlation expressible at all. A
timeout makes *absence* a declared branch. Waiters are grouped by stream so
each event is read once per tick however many runs are parked, and waits are
anchored at arm time with no `from: earliest`.

### The daemon can react to itself

`observability.runtime_events` mirrors selected event families onto a declared
stream; `observability.audit.sink: [stream]` gives the audit trail its first
supported path off the box. Families are a closed vocabulary, a family may be
sampled, the queue is bounded and counts drops, and appends shed under
pressure like any other admission.

### A verdict on the tool call

`security.policies` matches a call by name, tag, caller, principal or
*arguments* — the only place an argument can be judged, since grants are name
patterns — with verdicts allow / deny / ask / shadow. It covers subagents and
turn workers as well as root, because a table that held for one and not the
others would be worse than none. `shadow` refuses and says the call was held
rather than fabricating a result; an unanswerable `ask` denies; an argument
guard that will not compile is exit 2. This is also where the trifecta tags
finally do work at runtime.

### Attribution that travels

`identity.autonomous_as` names who autonomous work is done as, so a trigger no
longer drops the chain at its first hop. `a2a.principals[].labels` travels into
the run, the MCP `_meta` (`agent/acting_for`, `agent/labels`) and the audit
line, and `principals[].quotas.{rate,budget}` are enforced rather than merely
parsed. Deliberately not multi-tenancy.

### A run's logical identity

`key:` names the thing a run is about and `concurrency.scope: key` counts
against it — the difference between a queue and a per-entity lock.

### The model as a named tier

`intelligence.models` names each tier once, and `model:` selects one on every
kind that makes a model call — `agent` and `think`, plus the five shaping
presets (`classify`, `extract`, `summarize`, `judge`, `route`). A tier points
at a `services:` entry and may only narrow, inheriting its trifecta tags.
Declared windows replace the guess from the model name; unknown tiers and
fallback cycles are exit 2.

The presets reach the model by synthesizing a `think` spec, and that rewrite
carried `prompt`, `output_schema` and `skills` but not `model` — so the field
was refused by the parser on exactly the cheap high-volume kinds a tier
catalogue exists for, and the omission read as a deliberate limit. The rewrite
now carries `model` too, and a test per preset asserts the tier's wire model
reached the provider rather than the instance default.

### Workflows as tools

A `tool:` block registers a workflow as a first-class contract, so a caller
gets retry, breaker, idempotency and a human gate inside one apparent call.
Startup config only, and tags are derived from what the steps reach rather than
declared by the workflow author.

### Gates that name a decider

`to` on the `human` node and `ask_human` names **who must answer** — a
principal-id glob, or `{id, role, labels}` with every condition ANDed so adding
one always narrows. A reply from anyone else is refused with an explanation and
the gate stays open, rather than the answer sliding into the conversation
unnoticed.

The point is that the record is true: "the finance lead approved this refund"
is only worth keeping if someone else could not have satisfied it. So an
addressed gate is **never auto-answered**, whatever `agent.approval` or
`ask_human_fallback` say — a model judge standing in for the named decider
makes the record a lie. An operator *can* still answer, because refusing them
would be theatre when they can already rewrite the config or the store; the
override is marked `operator_override` in the task, the log and the audit
stream instead. And the audit line now names the person who replied: it
previously carried `via` — "human" or "auto" — which says how a gate was
answered and not by whom.

Declarations that name nobody are load errors rather than accepted-and-ignored,
since each produces a gate that *looks* routed and is not: an empty `to`, a
`role: anonymous` (precisely the identity nothing vouches for), and any typo in
a field or role name.


### Published schemas, for editor autocomplete

The config and workflow JSON Schemas are served at
`https://agentd.dev/schema/config.json` and `.../workflow.json` (pinned:
`config-1.json`, `workflow-3.json`), so a `# yaml-language-server: $schema=…`
modeline or a `yaml.schemas` entry gives key completion, enum values and
typo-flagging as you type rather than at `exit 2`.

Inline workflows complete too: a `workflows:` entry accepts a reference or a
whole definition, and the config schema now folds the workflow document's own
properties in — `steps`, every node `kind` and each kind's fields — where it
previously left them `additionalProperties: true` and offered nothing.

The files are generated from the binary and CI regenerates and diffs them, so
the published schema cannot drift from the loader. `contrib/` carries the
SchemaStore catalog entries and the submission notes: once registered there,
VS Code, JetBrains and `yaml-language-server` apply the schema from the
filename alone, with no per-project setup.

### A voice agent, as an example

`examples/voice/` is a household voice assistant in two instances plus a
stdlib-only reference MCP server for the microphone and the speaker. It exists
because a room full of unauthenticated speakers is the sharpest case the
lethal-trifecta gate has: the instance that can hear cannot unlock, the
schema-checked command object is the only thing that crosses, and the
confirmation gate carries `to: {role: operator}` so no answer spoken aloud can
satisfy it.

It also demonstrates four mechanisms that read as features when combined and
are one config line each: `on_overflow: replace` is barge-in, `window:
{samples: N}` on a `subscribe` start is conversational context, `event:
human.asked` speaks every gate in the instance aloud (including MCP
elicitations, which agentd bridges onto the same machinery), and a `schedule`
calling the mic server's own `configure` tool makes the wake word durable
policy rather than an edge setting. Runs with `--fake` and no hardware.

### Fixed

- the node registry's `think` and `agent` rows had drifted from the binary they
  claim to be generated from: both accept `model:` and neither said so.
- `docs/node-registry.md` showed `on_timeout:` on a `human` gate, which the
  parser refuses (it is a `wait` field). A gate that outlives its deadline
  fails the step, so the example now routes it with `on_error` and branches on
  a rendered default — a CEL `when` over a path a lapsed gate never wrote is
  fail-closed and takes the whole run with it.
- the step cache parked its key in the slot every suspending kind overwrites,
  so it never wrote for `agent`, `think`, `subagent`, `human`, `foreach` or
  `wait` — the kinds expensive enough to need it;
- `webhook.filter` was accepted by config and read by nothing; it now selects
  deliveries, answering 202 for a drop rather than a 4xx that would earn
  retries or a disabled endpoint;
- `on_workflow_finished: think` was byte-identical to `note`;
- `Registry::tags_of` had no callers, so trifecta tags gated at startup and
  never at dispatch;
- `a2a.principals[].quotas` were never enforced, and never checked for shape;
- `Principal::as_caller` was scaffolding for per-caller tool surfaces on one
  daemon — a design this project declined — and is removed;
- a human gate's enforcement lived only in the in-memory pending ask: the
  durable wait record stored an empty detail while a comment claimed "the
  definition's schema is reapplied by the step". Nothing reapplied it, so a
  restart rebuilt a gate that accepted any shape — and, once addressees
  existed, would have accepted any answerer. Both ride the wait record now;
- the two schemas shared one `$id`, and it pointed at a URL that 404ed — so
  any tool caching by identity could serve the wrong document, and no editor
  could fetch either. They have distinct ids now, matching where they are
  actually served;
- the workflow schema omitted `priority`, `unload`, `file` and `uri`, which the
  parser accepts. Harmless while the schema was advisory; a red squiggle on a
  valid document once an editor reads it. A test now holds the schema and the
  parser to the same field list;
- the config schema's title still said "(v2)" after the version reset, and
  `config.valid` reported `"schema":"2"` from a hardcoded literal — it reads
  the version constant now, so the two cannot disagree again;
- `ask_human`'s contract disagreed with its implementation in both directions
  at once. `to` was advertised and read by nothing, so a model could believe
  it had addressed a question that in fact went to whoever was watching.
  `recommend` was the inverse — read by the `approval: accept` path and
  advertised nowhere, so under `additionalProperties: false` a model supplying
  one was REFUSED, leaving that mode reachable only through a `default` buried
  in the caller's schema. Both are advertised and read now.

## v1.1.1 — comments that describe the code

Comments and documentation now explain the current logic — the rules,
invariants and failure modes — rather than citing the spec documents behind
them. Roughly 1,660 internal spec references and a layer of development
history ("used to", "no longer", "the old path", plan-phase markers,
version-era branding) are gone from code and prose; each was replaced with
the reasoning it stood in for. External IETF citations (message signatures,
device grant, PKCE, merge patch, resource metadata) are preserved, since
they are load-bearing for anyone reading the auth and MCP paths.

The specifications remain in `rfcs/` for the formal contract but are no
longer published as documentation, so the docs site is current product
only.

Reading every comment surfaced places where the documentation and the code
disagreed, all corrected: the budget governor documented "tightest window
wins" when the code stops at the first refusing scope; a doc comment
described parameters its function does not take; the person-server consent
flow was called unimplemented while it ships; six doc comments sat on the
wrong function; a conversation-turn caller distinction was built and then
ignored by both branches; and the README still declared the previous
`config_version`.

Crates: `agentd-core` / `agentd-cli` **1.1.1**; `agentd-mcp` / `agentd-net`
**1.0.1**. `@agentd-dev/cli` **1.1.1**; `ghcr.io/agentd-dev/agentd:1.1.1`.

## v1.1.0 — the prompt you can write

The system prompt stops being Rust and becomes **data plus a template** you
can override — with loops, conditions and limits over the agent's own
environment. The built-in default is written in that same language and
printed by `agentd --context-template`, and it is now ordered for provider
prefix caching, which the previous fixed order quietly defeated.

Crates: `agentd-core` / `agentd-cli` **1.1.0**; `agentd-mcp` / `agentd-net`
1.0.0 unchanged. `@agentd-dev/cli` **1.1.0**;
`ghcr.io/agentd-dev/agentd:1.1.0`.

### Added

- **The system prompt becomes data plus a template (RFC 0038).** The runtime
  exposes its environment — instance, instruction, workflows, services,
  streams, subagent templates, skills, peers, parked signals, memory keys,
  granted internal tools — and a two-block language renders it: `{{#if}}`,
  `{{#each}}` (with `this` and `@index`), interpolation and comments.
  Expressions resolve as a **path first, CEL second**, so bare lookups work
  in any build and only real expressions need `--features cel` (refused at
  config load otherwise, never mis-rendered at turn time). Two helpers fill
  CEL's gaps and are available to workflow expressions too: `take(list, n)`
  and `join(list, sep)`.
- **`agentd --context-template`** prints the built-in template, which is
  written in that same language — an override starts as a copy.
- **Named templates, selectable per node.** `context.template` is the
  instance default; `context.templates.<name>` are alternates a step picks
  with `context: {template: <name>}` — an extraction step can drop the whole
  environment without inlining one.
- **The default is ordered for prefix caching.** Providers cache on the
  literal prefix, so the shipped template runs stable-to-volatile: persona
  and instruction, then configuration-derived sections, then live state.
  Previously parked signals rendered *before* configuration, so ordinary
  coordination traffic invalidated the cache for everything after it.
- **`context.summarize.prompt` / `.model`** — override the compaction
  summarizer's guidance, and run it on a cheaper model. The summary's JSON
  schema stays fixed (it is parsed back into the context).

### Changed

- The persona line now names the internal tools this instance **actually
  grants**, derived from the registry. It previously recited a hardcoded
  list, so an instance that narrowed `agent.tools.internal` still told the
  model it had `subagent.*` — briefing it on tools it would be refused.
- **`context.cards` is removed** (shipped in v1.0.0, no users): the template
  supersedes it, and carrying two selection mechanisms would be worse than
  the break. A step's `context: {cards: […]}` becomes
  `context: {template: <name>}`.

## v1.0.0 — the relicense reset

**agentd restarts its public numbering at v1.0.0 under a new license.** The
whole tree — every crate (`agentd-core`, `agentd-cli`, `agentd-mcp`,
`agentd-net`, `agentd-conformance`), the Node clients, the site and the docs
— is now **AGPL-3.0-only**, and the git history was rewritten so no commit
claims otherwise (the vendored `third_party/connectrpc` keeps its own
Apache-2.0 license and attribution, as it must). agentd remains fully open
source; commercial licensing (for proprietary embedding or AGPL-free use)
and commercial support are available — contact **agent@agentd.dev**. The
previously published 2.x/0.x artifacts are withdrawn (GitHub releases, tags
and GHCR images deleted); the `config_version` marker becomes `"1"` and
version-branded strings drop the "2.0" era. Everything below this heading
ships as **v1.0.0**; the 2.x entries further down record the same code's
pre-reset history.

Crates: `agentd-core` / `agentd-cli` / `agentd-mcp` / `agentd-net`
**1.0.0**. `@agentd-dev/cli` **1.0.0**; `ghcr.io/agentd-dev/agentd:1.0.0`.

### Added

- **The service catalog & egress policy (RFC 0037 Phase A).** A top-level
  `services:` section names the external services a deployment may use — one
  shared RFC 0031 credential per entry (`agentd login service:<name>`),
  **authoritative trifecta tags** (an unconditional floor for any MCP server
  whose endpoint matches, so under-tagging cannot launder a sensitive
  endpoint past the gate), a tool-surface ceiling consumers can only narrow
  (`mcp.servers[].service:` references inherit connection settings and may
  not restate them), and per-instance `rate:` pacing of workflow `mcp.tool`
  steps. `security.egress: closed` refuses any MCP dial or A2A push target
  whose URL matches no entry; `--validate-config` prints each consumer's
  effective endpoint, admission lists and tags.
- **Subagent templates & instance-tier children (RFC 0036 Phase A).** A
  `subagents:` section with operator-declared `templates:` whose
  `instruction` is a full RFC 0034 document, section-wide `defaults:`, and
  `allow_freeform: false` to make templates the only spawn path. One
  resolution rule, two tiers: no machinery ⇒ the existing flat worker
  (template fields merge under the call site's); machinery
  (`:::workflow`/`:::mcp`/`:::stream`/`:::config`/`:::tools`) ⇒ an
  **instance-tier child** — a full agentd daemon composed by the parent
  (own workflows, signals, streams, file store), supervised and reaped,
  auto-wired as an A2A peer over a unix socket (`output.peer` works with
  `a2a.send`/`a2a.delegate` immediately), retired by `ttl:`/`until:` (a
  signal delivered in the child; `lifecycle.until_signal`) or
  `subagent.retire` through the child's own graceful drain, respawned after
  a parent restart, and capped by `limits.subagents.instances.*`. The model
  fills declared, schema-checked `params` only — extraction runs once at
  boot on operator text, params fold in as data, and a param value that
  would introduce a directive fence refuses the spawn.
- **Environment cards in the model's context.** The system prompt now
  carries what the instance can actually reach and park on: `## Services`
  (catalog + closed-egress note), `## Streams`, `## Signals` (waits parked
  right now + recently fired), `## Peers` (configured + live instance
  children), and `## Subagent templates` (with declared params) — selectable
  with `context.cards:` in config and per node via the `agent`/`think`
  step's `context: {cards: […], seed: […]}` object form.

- **Durability classes — the fast path for recomputable work.** A workflow
  can opt out of persistence entirely with `durable: false` (runs are
  memory-only: no run record, no checkpoints, forgotten by a restart — the
  dominant per-step cost gone), a subagent spawn/template takes the same
  knob (`durable: false` = no record, no restore-respawn; a non-durable
  instance child runs on a memory store), and `store.durability.work:
  ephemeral` flips the deployment default with `durable: true` opting
  individual workflows back in. The default is unchanged: durable. Mixed
  shapes get a load-time warning (a durable parent waiting on a non-durable
  child fails its wait after a restart); the inbox, tasks, memory and
  credentials stay durable regardless of class.

- **RFC 0037 Phase B — the whole outbound surface.** Catalog entries carry a
  `kind:` (`mcp` / `intelligence` / `peer` / `http`; matching is
  kind-filtered), `a2a.peers[].service:` references inherit like MCP servers
  (and give peers `agentd login` via the shared `service:<entry>` credential),
  and `closed` egress now covers intelligence endpoints, peers, the `http`
  step (literals at load, templates at execution, plus per-entry
  `methods:` ceilings), the HTTP store and workflow-reference URLs —
  `observability.otel.endpoint` is the one named exception. Per-entry
  `rate:` pacing now applies in EVERY process (turn workers and flat
  subagents pace their own in-loop calls), and per-entry `breaker:` is the
  default breaker policy for `mcp.tool` steps (state stays per step).
  `examples/startup/` runs on a shared `services.yaml` as the reference
  deployment.
- **RFC 0036 Phase B — instance children grow up.** `mode: sync` with
  `result: {workflow}` resolves the spawn with the child workflow's first
  output (a composed reporter of existing nodes dials the internal
  `_instance.result` op home; first completion wins; the child lives on);
  `mirror_streams:` forwards child stream events into the parent's
  same-named streams (`source: instance:<handle>`); a durable child's token
  usage meters against the parent's budget windows off its manifest (a
  non-durable child is invisible to the meter by construction); `status`
  shows template/tier/pid/retire_at per child.

### Changed

- The `subagent` node/tool: `template` + `params` instantiate a declared
  template (`instruction` and `template` are mutually exclusive;
  `tools`/`servers` are refused with `template` — the template defines the
  grant); the vestigial `workflow` field — accepted and silently ignored
  since the v1 in-child driver was removed — is gone from the registry.
- `subagent.send` to an instance-tier child delivers over its A2A socket
  into the child's conversation; `subagent.retire` begins graceful
  retirement (SIGKILL only after the drain window).

## v2.7.0 — the event-driven company

agentd becomes an event-driven agent, and the docs prove it with a company:
durable event streams (RFC 0035 Phase A), an instruction document that can
define the whole agent, workflow execution measured 2–12× faster, typed
cross-agent commands, and `examples/startup/` — eleven instances running
every role of a SaaS business except the two founders, written up as
[The two-person company](https://agentd.dev/docs/two-person-company/).

Crates: `agentd-core` / `agentd-cli` **2.7.0**; `agentd-mcp` 0.4.0 /
`agentd-net` 0.4.0 unchanged. `@agentd-dev/cli` **2.7.0**;
`ghcr.io/agentd-dev/agentd:2.7.0`.

### Added

- **The convenience batch** — every gap the `examples/startup/` build-out
  surfaced, closed at the source:
  - `wait.on_timeout: <step>` — a deadline is an EXPECTED branch: the named
    step runs (forced), the wait's dependents stay unfired, the run
    continues. Replaces the `on_error: continue` + sentinel-`switch` idiom.
  - **Typed A2A commands** — `a2a.send`/`a2a.delegate` take `command` +
    `args` and send the DataPart the peer's `a2a` start actually matches on
    (prose objectives reach the peer's *model*; commands now reach its
    *registry*, deterministically). The `a2a` start takes `schema:` — a
    payload contract enforced at the listener, synchronously, naming the
    mismatch — and its runs read `{{steps.cmd.output.args.*}}` typed. A
    command-fired run now completes its A2A task, so a delegate BLOCKS on
    the command's actual output.
  - `webhook` starts take `signal: "name/{{ body.field }}"` — the
    webhook→signal relay workflow collapses into one field.
  - `memory.push` / `memory.shift` / `memory.pop` — durable array
    operations: the queue primitive (`{found: false}` on empty, so a drain
    loop just stops), with no model call to mutate a list.
  - `stream` starts take `rate: "<burst>/<per>"` — paced consumption turns
    any stream into a worked-off queue (`1/1d` = one per day; events wait,
    durably, in order).
  - `human.asked` / `human.answered` internal events — a workflow
    (`{kind: event, on: human.asked}`) can escalate an opening gate
    out-of-band (mail the approver, ring a phone) instead of hoping someone
    is watching a terminal.
  - `switch` takes `on_no_match: skip` — an honest "else: do nothing"
    (completes, prunes every branch) instead of a forced failure or a
    dummy default step.
  - Durations accept `d` (days) and `w` (weeks) everywhere — `30d`, not
    `720h` — including rate windows.
  - `intelligence.endpoints: mock:<script>` — the built-in mock LLM spawned
    in-process: a whole agent runs offline with no key and no second
    process (debug builds always; release under `--features
    internal-mocks`).
- **`validate` counts as a pure data step** (no per-step checkpoint), and
  its `schema` field is no longer template-expanded.

### Fixed

- **A `from: new` stream consumer could skip events.** Its initial offset
  was resolved on every poll but persisted only when something fired, so
  everything emitted between arming and the first fire vanished. The anchor
  now persists the moment it is resolved.

### Changed

- **Workflow execution is 2–12× faster** (measured; `bench/wfperf/`).
  Profiling a 400-step chain showed the cycles going to per-step durable
  writes and clones, not scheduling. Fixed at the sources: `FileStore` no
  longer reads and re-parses the previous envelope on every put (the
  instance lock makes the in-memory seq exact); workflow definitions are
  shared (`Arc`), not deep-cloned per step; **pure data steps no longer
  checkpoint per step** — RFC 0025 §7 guards *effects*, and a crash replays
  a pure step deterministically, so an inline chain batches into its tick's
  single checkpoint (a completed `foreach` batch is still an explicit
  durability point, and a run-terminal completion still lands immediately);
  CEL programs are compiled once per expression, not per evaluation; the
  `memory.<key>` definition scan is memoized per content hash; and an `emit`
  wakes same-process `stream` consumers in the same reactor iteration
  instead of the next tick. Wall-clock on the bench shapes: a 200-assign
  chain 1564→155 ms on the file store (10×), interpolation-heavy 383→32 ms
  (12×), 300-element foreach 2475→612 ms (4×), CEL-gated chain 670→124 ms
  (5.4×). Crash-resume semantics verified: SIGKILL mid-chain and mid-batch
  both restart to the documented durability points.

### Added

- **The whole agent from one document** (RFC 0034 §5.1). Four config-defining
  directives — `:::config` (any v2 fragment), `:::mcp{name=…}` (an
  `mcp.servers[]` entry), `:::stream{name=…}`, `:::tools` — let
  `agentd --instruction-file agent.md` define everything a config file can:
  store, lifecycle, limits, MCP servers, streams, tool policy, workflows,
  skills. The document's fragment merges *under* explicit config (a file
  key, env var, or flag beats it; fragment `mcp.servers` append unless the
  name exists), through exactly the config file's own deserialization,
  validation, and reload partition — no parallel pipeline.
- **Per-server MCP tool admission** — `mcp.servers[].allow` / `exclude`
  globs gate a server's advertised tool names at the registry; exclude beats
  allow, and a gated-out tool is absent, not disabled — nothing downstream
  can resurrect it.

- **Event streams — Phase A of RFC 0035** (agentd as an event-driven agent).
  Declare durable, named streams under `streams:`
  (`orders: {retention: {max_events, max_age}}`); the `emit` step gains a
  stream form (`emit: {stream, subject, data, correlation}`) that appends a
  durable event, and the new **`stream` start** fires a run per event —
  including events another workflow published. `subject` matches exactly or
  by `prefix.*` glob, `filter` is CEL over the event, and `from: earliest`
  replays the whole backlog into a consumer that did not exist when the
  events were emitted. Offsets are durable (a restart resumes exactly where
  it left off) and consumers dedup by event id — the emit's id is the step's
  idempotency key, so crash-replayed publishes cannot double-fire. Naming an
  undeclared stream is a startup error, not a runtime surprise. Spec:
  RFC 0035 (Phases B–D — `correlate`, `wait {on: event}`, edge bindings, the
  `_runtime` stream — remain draft).

### Fixed

- **An unfiltered `event` watcher no longer triggers on its own runs.** A
  workflow with `{kind: event, on: workflow.finished}` and no filter used to
  fire on the completion of the run it had just fired — forever. Runtime
  events now never fire the workflow that produced them; watch yourself with
  an explicit filter if you truly mean to.

## v2.6.0 — the instruction becomes a document

Two features that make an agent something you author rather than assemble,
plus the missing thirds of two stories v2.5 started.

Crates: `agentd-core` / `agentd-cli` **2.6.0**; `agentd-mcp` 0.4.0 /
`agentd-net` 0.4.0 unchanged. `@agentd-dev/cli` **2.6.0**;
`ghcr.io/agentd-dev/agentd:2.6.0`.

### Added

- **Instruction directives** (RFC 0034, [docs](https://agentd.dev/docs/directives/)).
  `agent.instruction` is now a specified format — prose that may embed
  machinery in the `:::type{attrs}` colon-fence syntax: `:::workflow` bodies
  join `workflows:` exactly as inline entries (same folding, validation,
  hashing, pinning, retirement — and no sugar `main` loop when an instruction
  declares its own machinery); `:::skill{name}` defines an **inline skill**
  with no MCP server, referenced as `@skill:<name>`; `:::context` /
  `:::example` mark text as reference or few-shot, wrapped in tags the model
  reads unambiguously. The model always sees the *cleaned* text. Executed
  ONLY from operator-authored surfaces — never conversation text —
  fail-closed on unknown names, unclosed fences, bad bodies.
- **Graceful workflow retirement.** Every way a definition leaves — reload
  removal, replacement by a new version, `workflow.delete`, an instruction
  edit — now takes one path: disarm + unsubscribe MCP resources nothing else
  wants, pin the definition for live runs, stop admitting, apply the
  workflow's own `unload: {policy: drain|cancel|detach, timeout}` (default
  drain), and garbage-collect the pin when the last run lands
  (`workflow.retiring` / `workflow.unloaded`).
- **Circuit breakers on remote-effect steps** —
  `breaker: {failures, cooldown}` on `http` / `mcp.tool` / `a2a.send` /
  `a2a.delegate`: N consecutive failures open the circuit, further attempts
  fail instantly without dialling (`breaker open` error prefix — route
  fallbacks with `on_error` + `switch`), one probe per cooldown closes or
  re-opens it. State is durable and shared by fan-out iterations; proven by
  an e2e spanning five daemon processes.
- **Outbound rate pacing** — `rate: "<burst>/<per>s"` on the same kinds: past
  the burst the step *waits* on a durable timer (consuming neither an attempt
  nor a retry) instead of failing, so fan-outs drain at the declared pace.
  With `retry` (exponential, jittered — already shipped) the trio covers the
  failure taxonomy: transient / outage / quota.
- **Docs**: [Directives](https://agentd.dev/docs/directives/) and
  [PID 1 — agentd as init](https://agentd.dev/docs/pid-1/) concept pages;
  RFC 0034; RFC 0033 restored to the site index; the landing install panel
  grew curl/docker/npm/AI-agent channels with a copy button.

### Fixed

- `workflow.delete` stranded its own live runs (definition lost mid-flight);
  a reload leaked pinned definitions and MCP subscriptions forever; a
  *failed* reload left the workflow registry empty. All three are what the
  retirement path now guarantees against.
- A start node whose `inputs:` mapping fails to render now refuses to fire,
  loudly (`start.inputs.invalid`) — it used to fire with silently-empty
  inputs. The `event` start's payload shape
  (`{event, payload: {run, workflow, status}}`) is now documented.

## v2.5.1 — the answer must beat the obituary

A patch on the day of 2.5.0, for a defect the release's own CI surfaced. The
2.5.0 wake fix routed child frames through a forwarder thread; on a loaded
machine the forwarder could be descheduled, a child's exit could overtake its
final result frame, and a worker that had completed was failed as "worker
exited without a result". Readers now send directly into the reactor's queue
(a `FrameSink` closure — no hop thread), so joining a child's reader is a real
ordering guarantee: every frame it wrote is queued before its reap is
processed. Verified where it failed: the implicated suites pinned to 2 CPUs
against busy-loop spinners, 130/130 green.

Also: `schedule_at_once_e2e` now waits for outcomes instead of the runner's
clock (the other thing a slow CI machine disproved).

Crates: `agentd-core` / `agentd-cli` **2.5.1**; `agentd-mcp` 0.4.0 /
`agentd-net` 0.4.0 unchanged. `@agentd-dev/cli` **2.5.1**;
`ghcr.io/agentd-dev/agentd:2.5.1`.

## v2.5.0 — pressure, priority, and the fast lane

An agent that accepts work it cannot finish is worse than one that says no.
This release teaches the daemon to feel its own limits — disk, memory, CPU —
and to degrade in the order the operator chose; it makes retries safe to send
twice; and it makes the runtime fast where measurement, not intuition, said it
was slow.

Crates: `agentd-core` / `agentd-cli` **2.5.0**, `agentd-mcp` **0.4.0**
(`RawResponse` gained response headers); `agentd-net` **0.4.0** unchanged.
Display clients ship as `@agentd-dev/cli` **2.5.0**; the image is
`ghcr.io/agentd-dev/agentd:2.5.0`.

### Performance — measured, then fixed

- **Data pipelines run at execution speed.** The scheduler now re-runs to a
  fixpoint while inline steps (`assign`, `map`, `template`, `switch`…) keep
  completing, instead of advancing one step per 200 ms tick. A 200-step chain:
  **42.4 s → 2.26 s** (debug build).
- **A child's answer wakes the loop.** Subagent and turn-worker frames ride the
  same channel the reactor parks on, so a 5 ms answer no longer waits out the
  tick. A cross-agent delegation round trip: **214 ms → 18 ms**. Reaps are
  re-queued once behind the child's already-flushed frames, so "exited without
  a result" cannot be a race.
- **`subscribe` reads moved off the loop.** The notify-then-read for `subscribe`
  start nodes ran on the reactor thread; a slow MCP server could stall the
  daemon per update. Same fix the `wait on: resource` path already had.
- **A2A streaming results arrive.** The server sent the terminal status frame
  *before* the result artifact; a conformant client stops at terminal, so the
  answer was dropped ("completed without a distillate"). Artifact now precedes
  the final status, and the client recovers over unary `GetTask` when a peer
  still orders it the old way.

### Added

- **Resource pressure** (`store.file.min_free`, default 256 MB): the daemon
  watches the store filesystem's headroom (and the cgroup's memory), warns at
  2×, and below the threshold **sheds new work while in-flight work drains** —
  schedules skip with `start.shed`, webhooks answer `429` + `Retry-After`
  (after authentication), queued turns stay queued, `workflow.run` and subagent
  spawns refuse with the cause. Transitions log once
  (`pressure.warn/shed/cleared`); metrics schema 1.2 adds
  `agent_pressure_level`, `agent_disk_free_bytes`, `agent_runs_active`,
  `agent_turns_queued`.
- **Priority** — `priority: low|normal|high` on workflows and subagent spawns.
  `low` sheds one pressure level early (at *warn*), higher-priority runs
  schedule first each tick, and priority maps to OS niceness (`low` → +10,
  `high` → −5 best-effort). A tiebreak under scarcity, not a reservation.
- **OS resource caps for subagents.** `limits: {memory: 512MB, cpu: 5m}` become
  `RLIMIT_AS` / `RLIMIT_CPU` between fork and exec — kernel-enforced, beside
  the existing steps/tokens/deadline budgets. Verified in tests against
  `/proc/<pid>/limits` of the live child.
- **Idempotency for remote effects.** `http` (`idempotency: {header|query,
  value?}`), `mcp.tool` (automatic `agent/idempotency_key` in `_meta`),
  `a2a.send`/`a2a.delegate` (`idempotency: true` pins the A2A `messageId`).
  The default key is derived — `sha256(run_id.step_id)`, stable across retries
  by arithmetic, opaque on the wire — and `value:` substitutes an application
  key. The old `mcp.tool` key named the *attempt*, which defeated the field's
  purpose; the attempt now rides separately. Steps also see `env.step`,
  `env.attempt`, `env.idempotency_key`.
- **Unix-socket A2A for co-located instances.** `a2a.listen: unix:///path` and
  peer `endpoint: unix:///path`: same protocol, no TCP or TLS — the socket file
  is `0600` and every connection's `SO_PEERCRED` uid must be the daemon's own
  user (or root), which is strictly stronger than loopback TCP. TLS material on
  a unix listener is refused; webhooks deliberately stay `https://`.
- **Config `vars`** — named values (any JSON type, nested) referenced as
  `{{config.NAME}}` anywhere a string sits, substituted at load time so the
  definition hash pins the *resolved* workflow; exact-token references keep the
  value's type. The startup preflight now reports **every** unresolved
  `{{secret:…}}` / `{{secret-file:…}}` / `{{config.…}}` reference across the
  config and all loaded workflows in one refusal.
- **`--prompt-missing`** — each missing `{{secret:NAME}}` is asked for on
  `/dev/tty`, echo off, one by one; values live in process memory only and
  resolve exactly like environment ones. Refused without a controlling
  terminal. Tested against a real pty, including that the typed value is not
  echoed and reaches the point of use.
- **`--env <FILE>`** (repeatable) — a dependency-free dotenv subset loaded
  before anything reads the environment; the real environment beats any file,
  later files beat earlier. A malformed line refuses startup naming file:line.
- **Workflow sources.** A `workflows:` entry can be fetched by `url:` (with
  headers, timeout, and the same SSRF guard as `http` nodes; fail-closed at
  startup) or discovered by `dir:` + `glob:` (`**` crosses directories; zero
  matches is a refusal). `security.workflows.immutable: true` makes the loaded
  set read-only for the agent itself — `workflow.create/update/delete` are
  refused and logged `workflow.locked`.
- **`subscribe window`** — `window: {samples: N}` (≤ 256) keeps a durable ring
  of the last N read values and delivers it as `output.window`, oldest→newest:
  the trend, not just the reading, for hardware-driver-style streams. The ring
  accrues through a debounce — coalescing drops *firings*, the window keeps the
  *samples*.
- **Webhook arrival throttling** — `rate: "<burst>/<per>s"` per route: past the
  burst the route answers `429` with a computed `Retry-After`, before anything
  is written to the durable inbox. `parallelism` bounds how many run at once;
  `rate` bounds how fast they arrive.

### Changed

- `agentd-mcp`'s `RawResponse` carries extra response headers (how the webhook
  listener says `Retry-After`) — the 0.4.0 bump.
- The `unix:` scheme, retired for MCP/intelligence endpoints in the 2.0 pivot,
  returns **only** for A2A listeners and peers; `vsock:` stays retired.
- Docs: `configuration.md` (vars, sources, `--env`/`--fresh`/`--prompt-missing`,
  `min_free`), `operations.md` §7 (the shed/drain story), `workflows.md` and
  the node registry (idempotency, `rate`, `window`, subagent caps, priority),
  `a2a.md` (the unix-socket lane), `architecture.md` (the loop, as it now is —
  with the measured numbers).

## v2.4.0 — the display clients grow up

The clients could show you that an agent was working. This release is about
showing you *what* it is doing, letting you act on it, and letting the UI be
hosted somewhere other than the machine the daemon runs on.

Crates: `agentd-core` / `agentd-cli` / `agentd-conformance` **2.4.0**;
`agentd-net` **0.4.0** and `agentd-mcp` **0.3.1** unchanged. Display clients
ship as `@agentd-dev/cli` **2.4.0**; images are
`ghcr.io/agentd-dev/agentd:2.4.0` and, new, `ghcr.io/agentd-dev/agentd-ui`.

### Added

- **A hosted web UI.** The client is a thin one — the page connects to *your*
  daemon from *your* browser, and the host never sees a request to an agent or
  holds a credential. That is what makes it safe to be public, and CI asserts
  the bundle stays that way. Ships as an OCI image (unprivileged nginx,
  amd64+arm64) and a static tarball; `docs/hosting-the-ui.md` covers the deploy.
- **Private Network Access.** A page on a public origin reaching a daemon on
  loopback is the shape browsers gate: Chrome drops the request unless the
  preflight is answered with `Access-Control-Allow-Private-Network: true`.
  agentd now answers it, riding the existing `interface.origins` allow-list so
  it grants the origin you configured and no other.
- **Status values a workflow maintains.** A `memory:<key>` display item renders
  whatever a workflow wrote to that key — a branch, a PR number, a deploy
  state. agentd still executes nothing locally; the workflow reads the value
  from an MCP server and the chrome shows it. Unset renders nothing, and TTL is
  honoured so a stale value empties rather than lying.
- **An approval policy.** `agent.approval`: `ask` (a person answers), `auto` (an
  LLM judge decides, marked as such), `accept` (take the ask's recommendation).
  Runtime-settable, because how much you want to be asked changes with what the
  agent is doing. `accept` degrades to `auto` when there is no recommendation
  rather than inventing an answer.
- **Gates that ask the way their schema says.** The answer schema now travels
  with the gate, so a client offers the actual choices — single-select,
  multi-select, "other", yes/no — instead of a text box the person guesses the
  wording for. Free text still works for anything a form cannot express.
- **Subagent control.** Message a warm subagent or stop one, from the client
  that is already showing it. The web UI keeps the list beside the detail; the
  TUI uses `m` and `k`, with a confirmation on the one that is not undoable.
- **Per-step visibility.** Every step transition reaches the clients, so a run
  shows *what* it is doing rather than "3 done, 1 running" — with per-step
  durations, because the slow step is usually what you came to find.
- **Step breakpoints.** `workflow.pause {before_step}` stops a run just before a
  named step, so it can be inspected in the state it is in rather than one
  effect later. Durable, like pause itself.

### Changed

- **Durations everywhere they mean something**: the live counter while working,
  what it settled at when the turn ended, and how long each step took. A step
  whose start was never observed reports no duration rather than a wrong one.
- **Colour carries meaning** rather than decoration, and body text keeps the
  readable neutral even when its mark is coloured.
- **The interface documentation shows the program**, illustrated with frames
  the shipped TUI actually rendered and regenerated by `npm run frames`, so it
  cannot drift into describing something agentd no longer does.

## v2.3.0 — CEL in the box, and the branch nobody chose

A feature-parity analysis against LangGraph and LangChain raised 59 candidate
gaps; 56 survived adversarial refutation. This release is the roadmap that came
out of it, and the headline is a correctness bug: **the branch a `switch` did
not take still ran its whole tail.**

Crates: `agentd-core` / `agentd-cli` / `agentd-conformance` **2.3.0**;
`agentd-net` **0.4.0** and `agentd-mcp` **0.3.1** are unchanged. The display
clients ship as `@agentd-dev/cli` **2.3.0**; the image is
`ghcr.io/agentd-dev/agentd:2.3.0`.

### Fixed

- **An untaken branch ran its downstream.** `switch` marked the not-taken case
  *targets* `Skipped` but never their descendants, and a skipped step satisfies
  its dependents — so everything below the dead branch ran, sometimes before the
  chosen branch's own steps. The satisfying behaviour could not simply be
  removed: it is what lets a workflow with several start nodes fire one and
  still run the graph below the others, and what lets an uneven join proceed.
  So `Pruned` is now a distinct status — terminal, and **not** satisfying — with
  the rule that a step is pruned only when *every* inbound path is pruned. One
  live parent keeps it alive. A false `when` guard prunes for the same reason.
  Sibling start nodes stay `Skipped` and keep satisfying.
- **Fan-out was sequential by default and silently clamped at 8.** `foreach`
  defaulted to one lane at a time — a loop with extra syntax — and a request for
  more than the ceiling was quietly reduced, so a workflow could run eight-wide
  while its author believed it ran fifty. The ceiling is now
  `limits.workflow.fan_out`, over-asking is refused **at load** naming the step,
  and the default is 4.
- **A stall was reported as "no ready step"**, which is a symptom. It now names
  the first failed ancestor, and a run blocked behind a failure ends `failed`
  rather than `stalled`.
- **Retry had no jitter**, so steps that failed in one wave retried in lockstep.
  Deterministic per (run, step, attempt), so a replay reproduces the schedule.
- **A workflow silent about limits ran unbounded.** It now inherits
  `limits.run.*`, which the documentation already described as applying.

### Added

- **CEL ships in the released binaries.** `when`, `until`, `filter` and the
  `expr` of `map`/`filter`/`reduce` are how a workflow branches, and they were
  refused at load on every published build — so any non-trivial workflow was a
  build-from-source job. It costs 1.86 MiB (6.62 → 8.48 MiB amd64) and 23
  crates. `exec` stays out; that one is a security posture, not a size decision.
- **The A2A workflow nodes.** `a2a` (start), `a2a.send` and `a2a.wait` were
  refused by the parser; all three now work, which makes the asynchronous half
  of an agent-to-agent conversation expressible. A workflow declaring
  `{kind: a2a, command: "x"}` REGISTERS `x` as a command the listener accepts.
  `wait {on: message}` is fixed by the same change — it could previously only
  ever end by timing out.
- **Declared state.** `state: {key: {schema, reducer}}` — a schema gates the
  write at the step that produced it, and a declared reducer turns the
  concurrent-write check from a heuristic into a policy.
- **Retention.** `store.retention.runs: {keep_last, ttl}` evicts terminal runs;
  before this a long-lived instance kept one record per run forever.
- **Step-level debugging.** Every step transition emits a `step` feed event, and
  `workflow.pause {before_step}` is a durable breakpoint.
- **A node registry** at `docs/node-registry.md` — all 67 kinds with their
  required fields, generated from the binary's own registry.

### Changed

- **Declared knobs now work or are refused.** `outputs.schema` was checked for
  well-formedness and never applied; `on_replay` was published and read by
  nothing; `checkpoint` was an alias for `noop`; `human.to`/`reply_uri` were
  accepted and ignored; `collect.mode` typos fell through to overwrite;
  `store.durability: eventual` promised weaker-but-faster writes that were never
  wired. Each now does what it says, or fails saying it does not exist.
- **Two concurrent steps overwriting one variable** is refused at load — a
  last-write-wins race decided by completion order. Reducers, ordered pairs and
  mutually exclusive `switch` arms are exempt.
- **A `human` gate inside `foreach`/`parallel`/`batch`/`race`** is refused at
  load until each gate carries its own identity; only one can be live per run,
  so the second item would wait for a reply that can never reach it.
- **A human's answer is checked against `human.schema`**, and a mismatch
  re-asks rather than failing the step.

## v2.2.0 — durability by default, and the defects a real review found

The headline feature is small and the bug list is not. A multi-agent review of
the 2.1.0 tree raised 34 findings; 33 survived adversarial refutation, and the
worst of them wedged the daemon on **default configuration**. This release is
that list, closed, plus the store that should have existed all along.

Crates: `agentd-core` / `agentd-cli` / `agentd-conformance` **2.2.0**,
`agentd-net` **0.4.0** (new public API), `agentd-mcp` **0.3.1**. The display
clients ship as `@agentd-dev/cli` **2.2.0**; the image is
`ghcr.io/agentd-dev/agentd:2.2.0`.

### Added

- **A local file store (RFC 0033), and durability by default.** A long-lived
  instance — a schedule, a subscription, an A2A listener, a goal — used to exit
  `2` unless you had already stood up an MCP or HTTP coordination backend.
  Durability should be something a laptop already satisfies. `store.kind: file`
  is a full adapter: seq CAS, atomic writes (tmp → fsync → rename → fsync dir),
  `0700` directories and `0600` files at every level, path traversal closed at
  the adapter, and an exclusive `flock` so two instances on one directory fail
  at startup naming the holder's pid rather than interleaving into corruption.

  Identity is **`agent.name`**, not a hash of the config. A hash looks automatic
  and is actively harmful: adding an MCP server or fixing a typo changes it, so
  the agent starts fresh, abandons its in-flight workflows and orphans the old
  state — silently, from the most ordinary edit anyone makes. The digest is kept
  where it belongs, in the manifest, logging `store.config_changed` and resuming
  anyway. `--fresh` exposes the generation counter the manifest already had.

  One-shot runs are unchanged (they still write nothing), and an explicit
  `store.kind: none` is still refused. Durability is the filesystem's property,
  not agentd's: on a container's writable layer this survives a restart but not
  a reschedule, and the defaulted store says exactly that at startup.

### Fixed (BREAKING for two configurations — see the last two entries)

**Ship-blockers.**

- **The reactor livelocked on its own default concurrency policy.** A start
  event over the cap was pushed back onto the deque `process_inbox` was
  draining, and the cap can only be relieved by a later step of the same tick.
  The single writer spun at 100% CPU forever: no timers, no checkpoints, no
  SIGTERM. `on_overflow: queue` is the default and `max_runs` defaults to 4, so
  a workflow with no `concurrency:` block at all wedged the daemon on its fifth
  concurrent start. The default path had never been executed past the cap.
- **One malformed request killed the daemon.** A `SendMessage` whose `params`
  was not an object panicked the A2A listener through serde_json's `IndexMut`,
  and the release profile is `panic = "abort"`.
- **A hostile chunk header aborted the process** — the accumulated-length check
  overflowed. Reachable at startup, since agentd dials every configured MCP
  server then.
- **`poll_pending` removed by a stale index**, panicking the reactor when a
  reply re-entered and pruned the table underneath it.
- **A turn ending mid-tool-call wedged its context permanently**: an assistant
  message with `tool_calls` no result ever answered, replayed from durable
  state on every later turn and every restart.
- **A dead turn worker never failed its step.** The guard asked whether the
  child was still in the table; the reap path removes it first.

**Security.**

- **The SSRF guard was decorative.** It resolved a name, classified the
  addresses, then discarded them — and the callers dialled by *name*, resolving
  a second time. Hostile DNS answered the check with a public address and the
  connect with `169.254.169.254`. The guarded URLs are exactly the model- and
  peer-supplied ones. Now resolve-once, dial the vetted address, re-assert on
  every entry at the syscall boundary; TLS/SNI and `Host` stay on the hostname.
- **Two more credential-bearing dials took their URL from the remote side** —
  the AAuth Person-Server consent poll (a signed, token-bearing GET repeated
  twice a second for five minutes at a PS-chosen address) and RFC 9728
  discovery (whose answer then chose the issuer for the authenticated flow).
- **`SubscribeToTask` attached to any task id** with no ownership check.
- **A `{{secret:…}}` that failed to resolve was silently dropped**, so the
  daemon started and dialled the model with the `authorization` header absent.
- **`subagent.run`'s `tools` narrowing was accepted and never enforced** — the
  grant was written into the spawn payload and read by nothing, so a parent
  bounding an untrusted sub-task got a child with the full catalogue.
- **A discovered `.agentd.yml` could lift the lethal-trifecta gate** — `cd` into
  a repo you cloned, run a flags-only `agentd`, and that repo's dotfile governed
  your grant. Discovery is a convenience and may no longer relax a security
  control; an explicitly named `--config` still can. *(Behaviour change for
  anyone relying on 2.1.0 discovery to configure security settings.)*
- **A non-loopback `webhooks.listen` with no auth was a warning**, while
  `a2a.listen` in the same situation was a hard error. Both are inbound
  listeners that trigger work. It is an error now, checked per route.
  *(Breaking: a public webhook listener with an unauthenticated route now exits
  `2`. Set `webhooks.default_auth`, or give the node its own `auth`.)*

**Correctness and robustness.**

- `cancel_scoped_children` matched nothing: element and branch children are
  keyed `parent[ix].step` / `parent{branch}.step`, which never start with
  `parent.`, so the `foreach`/`parallel` failure paths and the `race` timeout
  cancelled no child, disarmed no timer and dropped no pending entry.
- `timeout` on `race`, `join` and `workflow.wait` was silently dead — the parser
  stripped it before the handlers read it.
- A `schedule` with `at:` re-armed forever: a job asked to run once at 03:00 ran
  continuously from 03:00 onward.
- `Timers::fire` deleted the durable timer *before* checkpointing its effect,
  orphaning the suspended step on a crash in that window. Restore gained a
  repair pass for a `Suspended` step whose timer did not come back.
- The reactor did a synchronous MCP `resources/read` on the single-writer
  thread, stalling timers, checkpoints, drain and SIGTERM for up to the MCP
  timeout — on the subscription path, which is agentd's whole reactivity story.
- Compaction could leave an assistant message first, which the Anthropic dialect
  cannot send; the context is durable, so one bad fold poisoned every later turn.
- MCP elicitation could not work: the answer was a bare string (so every
  request became `cancel`), the notification stream dialled without the request
  signer, and an interleaved server→client request was buffered until timeout.
- The A2A task id counter reset to 0 on restart while tasks were restored, so a
  new message silently joined a restored task.
- The A2A `config` command returned the raw merged settings, credentials in the
  clear, over a remote protocol surface.
- Non-ASCII in a JSON/JSONC config was silently mojibake'd by a byte-wise
  comment stripper.
- The observation feed never signalled `resync` when a client's cursor was ahead
  of it, so display clients silently stopped receiving events after a restart.
- The HTTP request reader bounded neither header bytes nor header count.
- `principals::bare()` leaked a String per request on an attacker-controlled
  method name.
- `intelligence.budget.windows[].reset` panicked instead of exiting `2` on a
  multi-byte character.

### Changed

- The measured footprint is re-measured rather than inherited. Idle RSS is
  **5.5 MiB** on one thread with a schedule workflow and a file store, and one
  CPU jiffy per six seconds. The README claimed ~2 MiB and `why-rust.md`
  3.8–3.9 MiB; both predated the protocol SDKs and neither had been re-measured.
  The README's footprint table also drops its retired three-dependency row and
  its stale v1.0.0 attribution.

## v2.1.0 — a project config, and a build that needs no C toolchain

### Added

- **`.agentd.yml` is discovered.** An invocation that names no config — no
  `--config`, no `AGENT_CONFIG` — now loads `.agentd.yml` (or `.agentd.yaml`)
  from the working directory, the way a linter or a formatter finds its
  dotfile, so a project with a checked-in config stops repeating the flag.
  It is only ever a fallback: naming a config means you have decided, and the
  dotfile is not consulted, merged, or layered underneath it. Only the working
  directory — no walk to a parent, no `$HOME`, no `/etc`. Both spellings
  present is an error (exit `2`) rather than a silent pick between them.
  `--help`, `--version`, `--config-schema` and `--workflow-schema` never
  discover a config, so a malformed dotfile cannot stop you reading the help.
  (`docs/configuration.md` §12.1.)

### Fixed

- **The build no longer needs a C toolchain.** `connectrpc`, a hard dependency
  of `a2a-rs`, declared rustls, tokio-rustls and hyper-rustls with their default
  features, which selects the C/assembly `aws-lc-rs` provider — and because
  Cargo unifies features additively and globally, that one default applied to
  the whole graph however carefully agentd, `agentd-net` and `a2a-rs` itself
  asked for `ring`. It put `cmake`, `make`, `perl` and a C++ compiler in the
  builder image, and it hung the v2.0.0 release's cross-compiled amd64 job for
  **90 minutes** while the *emulated* arm64 job finished in three. A vendored
  `connectrpc` with three corrected dependency entries and no Rust source
  changes removes it (`third_party/connectrpc/PATCH.md`); `aws-lc-rs`,
  `aws-lc-sys` and `rustls-native-certs` leave the graph. `Cross.toml` existed
  only to install `cmake` and is gone, the Dockerfile is back to `musl-dev`
  alone, and cross-building arm64 now takes 2 minutes. CI asserts `aws-lc`
  stays out, from the job that installs no `cmake`.

  This does **not** reach `cargo install agentd-cli` or crates.io consumers of
  `agentd-core`: `[patch.crates-io]` is workspace-local, and a published crate
  cannot turn off a transitive dependency's features. Those builds still need
  `cmake` until the fix is upstream. Every artifact we ship is unaffected.

- **The v2.0.0 amd64 release asset was stale.** The `SHA256SUMS` and the
  `x86_64` tarball on the v2.0.0 release dated from an earlier build of that
  tag and did not contain the 2.0 runtime, so an amd64 user installing v2.0.0
  received the older binary while `--version` reported `2.0.0`. Both are
  rebuilt from the tag and replaced, verified by behaviour rather than by
  `--version`. arm64 was always correct.

- **The documented binary size was wrong** — 2.98 MiB, measured on that stale
  asset. The shipped binary is **6.57 MiB** on amd64 and **4.98 MiB** on arm64
  (3.00 / 2.79 MiB compressed).

## v2.0.0 — the durable agent: A2A, workflows, display clients, and protocols from their own SDKs

The rewrite lands. agentd 2.0 is a daemon you can attach to, hand work to, and
hold to account: durable workflows that survive a restart, an A2A surface other
agents and your own display clients speak, human-in-the-loop gates that reach
every attached screen, and — as of this release — MCP and A2A implemented by
`rmcp` and `a2a-rs` rather than by us.

**Breaking.** The 1.x execution modes and their flags are gone (each exits `2`
naming its replacement), MCP and A2A wire details moved to strict proto3 JSON,
and clustering was removed rather than finished. Read the three BREAKING
sections below before upgrading.

Crates step to `agentd-core` / `agentd-cli` **2.0.0** (`agentd-mcp` /
`agentd-net` **0.3.0**); the display clients ship as `@agentd-dev/cli` **2.0.0**;
the image is `ghcr.io/agentd-dev/agentd:2.0.0`. The MSRV is **1.96**, set by the
protocol SDKs.

### Removed (BREAKING: clustering and sharding are gone)

Shard identity, work-claim leases and the standby pool were declared in the
config schema, validated at startup, and **read by nothing**. They had been that
way for a long time; the honest options were to finish them or remove them, and
the premise turned out to be wrong for agentd, so they are removed.

Coordination needs a shared source of truth. agentd already talks to two that
are better placed to own it than a replica is — the MCP server the work comes
from, and the store. A queue can hand an item to somebody else when a lease
expires; no agentd-side hash can. So a fleet partitions **upstream**: one
subscription per replica, or the queue's own claim/lease semantics called from a
workflow step. Both are described with working config in `docs/scaling.md`.

Gone: the `cluster` build feature; `cluster.shard` and `cluster.timer_shard`;
`--shard`, `--claim`, `--claim-ttl`, `--claim-renew-fraction`, `--standby`,
`--assign-from` and their env aliases; `claim` and `shard` as fields of a
`subscribe` start node; and the `agent_shard_skipped_total`, `agent_claims_*`
and `agent_saturation` metrics, which were reserved names flat at zero. Each
removed flag now exits `2` naming what to do instead. RFC 0019 is marked
**Withdrawn**, with the reasoning kept.

One thing this gives up honestly: in a fleet, three replicas arming the same
nightly `schedule` will run it three times. That is a real problem, and the right
place to solve it is one line of deployment config — replica 0 arms the schedule,
the others do not — rather than a hash inside the agent.

### Added (push notifications and the authenticated agent card)

- **Push notifications.** A caller registers a webhook and agentd POSTs its
  task's updates there instead of the caller holding a stream open. Default-OFF
  at two levels, because the URL comes from a peer: `a2a.push.enabled` says you
  will make the request at all, and `a2a.push.allow_private` — a separate and
  larger decision — says you will make it to a private or loopback address. The
  target is guarded at registration *and* again at delivery, since a name can
  resolve somewhere new in between. Configs are durable with the task, so a
  restart keeps the promise the caller was given.
- **`GetExtendedAgentCard`.** The authenticated card: the same document, with
  the skills this caller may actually run rather than every workflow. An
  anonymous caller gets `-32007`.
### Fixed

- **The agent card named no interface.** It carried the older flat
  `url`/`preferredTransport`, and nothing in `supportedInterfaces` — so a peer
  reading the card parsed it happily and had nowhere to send anything.
  Discovery is the card's whole purpose; the interface is now there, and the
  spec oracle asserts it.
- **`SendStreamingMessage` sometimes did not stream.** A command DataPart was
  answered with a JSON body, so a caller that asked for SSE could not parse the
  reply. A streaming method answers with a stream whatever the message contained.
- **`shard` on a `subscribe` start is refused rather than ignored.** It promised
  partitioned deliveries and filtered nothing, so a fleet built on it processed
  everything N times while looking configured. Failing to start is the honest
  answer; `docs/scaling.md` says what to use instead.

The spec oracle grew from 8 checks to 13 — discovery, capability honesty,
cancellation, stream resumability and the push-config surface — which is how the
first two fixes above were found.

### Changed (BREAKING: MCP and A2A are the published implementations now)

agentd used to implement both protocols itself. It does not any more, and the
reason is worth stating: a protocol written from your own reading of a
specification fails **silently, in the peer** — your tests encode the same
reading as your code, so they agree with it, and what finally disagrees is
somebody else's client, reporting nothing. Checking agentd's A2A output against
an independent implementation found four such faults in an hour (see the entry
below); that was the argument.

- **MCP is [`rmcp`](https://github.com/modelcontextprotocol/rust-sdk)**, the
  official Rust SDK: the handshake, the typed requests and notifications,
  capability negotiation, the streaming rules, the error mapping, the version
  table. It is not a feature you can turn off — there is no second
  implementation to fall back to; the hand-rolled client, the era probe and the
  modern-dialect implementation are gone, and so is the `rmcp-client` flag.
- **A2A is [`a2a-rs`](https://github.com/emillindfors/a2a-rs)**, generated from
  the specification's protocol buffers: method dispatch, the typed shapes, SSE
  framing, the blocking-send rule, the error codes. agentd supplies the ports —
  identity, the authorization matrix, and the durable tasks the reactor owns.
- **The socket stays agentd's.** Both SDKs run over agentd's own HTTP transport,
  so nothing that was working stopped: AAuth request signing with its
  challenge/re-sign loop, AWS SigV4, mTLS client identities, OAuth refresh, the
  SSRF guard. There is no split fleet and no fallback path.

Two bugs surfaced during the migration, both of the quiet kind: the SDK's
notification hooks were not connected to agentd's wake path (a reactive daemon
that never wakes), and the SDK ran on a current-thread runtime that only
advances inside `block_on` (so dispatch happened only while agentd was already
busy). Both fixed.

**What this costs.** The dependency graph went from 26 crates to 182 in the
shipped feature set, and the MSRV moves to **1.96**, which `a2a-rs` sets. The
build stays pure Rust: `connectrpc` (under `a2a-rs`) asks for rustls with
default features, which would have selected the C/assembly `aws-lc-rs` provider
for the entire graph, so a vendored copy with three corrected dependency entries
keeps it on `ring` — see `third_party/connectrpc/PATCH.md`. Building this
repository needs no `cmake` and no C++ compiler; building `agentd-core` *from
crates.io* still does, because a published crate cannot turn off a transitive
dependency's features. The CI job that asserted three direct dependencies is
retired, replaced by one that guards what a user actually receives: the release
binary is still a statically linked musl artifact on `scratch` — about 6.5 MiB,
no shell, no libc, nothing to scan but agentd itself — and asserts `aws-lc` has
not come back. The docs that claimed the old posture (`README`,
`architecture.md`, `why-rust.md`, `mcp.md`, the landing page) say this instead.

**What this changes on the wire.** The modern/stateless MCP revision now follows
rmcp's schedule — it pins `LATEST` to the legacy revision today, and agentd gains
the stateless one when the SDK does. `configuration.blocking` was never an A2A
field; the spec spells it `returnImmediately`, and the listener translates so
existing clients keep working.

### Fixed (the A2A wire was not quite proto3 JSON — a second reader found it)

A2A is defined in protocol buffers, and its JSON binding is proto3 JSON. agentd
followed that for task states (`TASK_STATE_*`) but had drifted elsewhere, in the
way that is hardest to notice: every one of these parses fine as *JSON* and is
rejected by a peer's *generated types*, in production, with no error we would
ever see.

- **`role` is `ROLE_AGENT`, not `"agent"`.** Every agent-authored `Message` —
  task status, streaming status frames — used the English word. A peer built
  from the schema could not deserialize any of them. (The outbound A2A *client*
  already sent `ROLE_USER`, so the two halves of agentd disagreed.)
- **`status.timestamp` is an RFC 3339 string, not epoch milliseconds.** It is a
  `google.protobuf.Timestamp`; an integer is a type error to a peer.
- **`ListTasks` returns `Task`s.** It was returning agentd's internal record —
  a flat `state`, plus `principal`/`link`/`updated` — so the one method whose
  whole job is enumerating tasks emitted objects a peer could not read as tasks.
  The result now also carries `totalSize`, `pageSize` and `nextPageToken`, which
  `ListTasksResult` requires.
- **`Task.history` is `repeated Message`**, so agentd's state transitions no
  longer sit there pretending to be messages. Everything agentd wants to say
  that the spec has no field for now lives under `metadata`, namespaced:
  `agentd/principal`, `agentd/link`, `agentd/statusHistory`, `agentd/created`.

The TUI and web clients read the new shape and still accept the old one.

### Added (an independent reader for the A2A spec)

- **`crates/a2a-oracle`** boots the real daemon, drives its real A2A listener,
  and parses every response with [a2a-rs] — an unrelated implementation of the
  same specification, by a different author, with types derived from the
  published schema. Our own tests were written from our own reading of the spec
  and so cannot catch a *plausible* misreading; this is a second reader that
  can, and it is what found everything in the section above. It is deliberately
  **outside the workspace** (it brings ~180 crates, which have no place in the
  `FROM scratch` static build) with its own target dir, and runs
  as its own CI job: `cargo test --manifest-path crates/a2a-oracle/Cargo.toml`.
- The conformance suite gained
  `a2a-conversation/tasks-are-proto3-json-on-every-path`, so the shapes stay
  fixed by the fast suite in ordinary CI.

[a2a-rs]: https://github.com/emillindfors/a2a-rs

### Fixed (`--validate-config` missed workflow errors — and the docs had some)

- **`--validate-config` now parses workflow definitions**, the same strict parse
  the runtime runs at startup. It used to check only the config *around* the
  workflows: a typo'd step field (`prompt:` on an `agent` node, which takes
  `instruction`) validated **clean** and then exited `2` on the first real
  start. A pre-flight check that passes what production refuses is worse than
  none — this is the split it existed to prevent. Structural errors are still
  reported first, so the more basic message keeps leading.
- **Audited every command and workflow sample in the docs against the binary**
  (flags against `--help`, node fields against `--workflow-schema`, whole blocks
  through `--validate-config`) and fixed what was wrong: `prompt:` on `agent`
  steps, `writes:`/`input:` on `agent` (they belong to `assign` / nowhere),
  `rate:` on `foreach` (a `batch` field), `min_success:` on `parallel` (a `race`
  field), `emit_url_to` on `wait` (never existed), `every:` on `loop` (it is
  `interval`; `every` is `schedule`'s), and `debounce:` on `subscribe` (it is
  `debounce_ms`). `docs/scaling.md` still taught the removed 1.x
  `--mode`/`--continue`/`--claim` flags for continue-claim; it now shows the 2.0
  `subscribe` + `deliver: wait` + `claim` shape. Every workflow block in the docs
  now passes the real validator. (`--model` was suspected and is fine — it is a
  documented alias for `intelligence.model`.)

### Changed (landing page: each idea in one place)

- The MCP/A2A pitch appeared three times — hero, "shape of a run", and its own
  section — so the page repeated itself instead of building. The hero now says
  what agentd *is*, "shape of a run" covers the two-loop architecture, and the
  protocol section owns where capability comes from. The example model id was
  refreshed too.

### Added (`--prompt`: a one-shot job, or a self-setup)

- **`agentd --prompt "…" --intelligence <url>`** asks, answers on stdout, and
  exits — the shape people expect from an agent CLI. `--prompt-file` and
  `AGENTD_AGENT_PROMPT` work too, and `--instruction` still means the standing
  policy: give both and the instruction is the system prompt while the prompt
  is the task.
- **The prompt is delivered as a message into the agent's root context**, not
  as a synthesized workflow step, and that distinction is the feature:
  workflow-authoring tools are root-scoped, so a prompt running as a step could
  never build what it was asked for. A prompt may therefore **set the instance
  up** — "check the queue every 30 seconds from now on" has the agent
  `workflow.create` its own `loop`/`schedule`/`subscribe` workflow.
- **`lifecycle.run_until: auto` now re-reads the live workflow set.** It used
  to decide "job or daemon" once, at startup, from the *configured* workflows —
  so an instance that armed a long-lived workflow at runtime idle-exited out
  from under it moments later. A self-set-up agent now stays up, and a plain
  one-shot still exits.

### Changed (the display clients ship as one package: `@agentd-dev/cli`)

- **Three npm packages became one.** `@agentd/client`, `@agentd/tui` and
  `@agentd/ui` are now a single published package, **`@agentd-dev/cli`**, whose
  `bin` provides both `agentd-tui` and `agentd-ui` and whose library entry point
  is the shared thin-client core. A display client is one install, and the core
  can no longer skew against the UIs that render from it. `interface/` is a
  plain package (`src/{client,tui,ui}`), not a workspace.
- **`agentd tui --inline` works.** The passthrough forwarded only `--debug` and
  `--no-open` to the client, so the documented `--inline` fell through to the
  daemon and died with `unknown argument: --inline`.
- The "cannot start the client" hint and `agentd --help` now name
  `npm install -g @agentd-dev/cli`.

### Added (getting it onto a machine: installer, skill, security policy)

- **`install.sh` is served from the domain it advertises.** The site build
  publishes the repo-root script at `https://agentd.dev/install.sh` (it used to
  404), so `curl -fsSL https://agentd.dev/install.sh | sh` works. The script now
  matches what the release actually builds — it accepts **arm64 Linux** (which
  was refused despite being published) and no longer offers a macOS binary that
  was never built, pointing at a source build instead. It **verifies the
  download against the release `SHA256SUMS`**, takes `--version` / `--dir` /
  `--no-verify` as flags or `AGENTD_*` env vars, and refuses rather than
  half-installing when a checksum mismatches.
- **`skills/agentd/`** — an Agent Skill that teaches an AI coding assistant to
  install, configure, run and debug agentd, with `reference/config.md` and
  `reference/coding-agent.md` for detail. Drop it in `~/.claude/skills/`. (Not
  to be confused with agentd's own `skills:` config, which discovers instruction
  bundles from MCP servers — RFC 0028 §7.)
- **`SECURITY.md`** — private reporting, and an explicit boundary list: what
  counts as a vulnerability here (an `exec` fence escape, a secret in a log, a
  trifecta bypass, unauthenticated access to the A2A listener) versus what does
  not (a model using powers you granted it).

### Added (`-c` as a short `--config`, and `=` value forms)

- **`-c a.yaml`, `-c=a.yaml` and `--config=a.yaml`** now work everywhere
  `--config a.yaml` did, including through the `agentd tui|ui` passthrough.
  Previously only the space-separated long form parsed, so the documented
  `agentd ui -c=code.yml` failed with `unknown argument`.
- **`agentd --help` documents the `tui` and `ui` subcommands**, which were
  implemented but invisible in the help text.

### Changed (TUI renders fullscreen by default)

- `agentd-tui` now takes over the terminal (the **alternate screen**), so the
  layout is stable and the shell is restored on exit. Because that buffer has
  no scrollback, the client owns it: **PgUp/PgDn** scroll a bottom-anchored
  transcript viewport, a hint reports what is above the fold, and new messages
  follow the tail unless you have scrolled up (then your position holds).
- **`--inline`** (or `AGENTD_TUI_INLINE=1`) keeps the previous behavior —
  settled rows ride Ink's `<Static>` into the terminal's real scrollback and
  survive quitting. Non-interactive runs (pipes, CI) degrade to inline
  automatically (Ink gates the alternate screen behind an interactive TTY).

### Added (live activity — RFC 0032 §17)

- **The working row now says what the agent is doing**: `thinking · 12s ·
  1.2k tok · round 2`, `read_file · 3s`, `waiting · subagent · 40s`. The turn
  worker's coarse progress frames (`AgentMsg::Event`) were previously dropped
  by the supervisor; they now fold into a per-unit activity record (phase,
  tool, round, tokens, `started_ms`) published as `activity` /
  `activity.removed` feed events and mirrored in `status.activity`. New
  child-side signals `turn.think` / `turn.tool` (the only way an MCP tool call
  is visible to the supervisor — the child holds its own connections) and
  `turn.round` now carries per-round usage; a deferred tool parks the unit.
- Deliberately coarse: events fire only on a change an operator would notice,
  and elapsed is never streamed (clients tick from `started_ms`), so a long
  think emits nothing and the feed's replay ring stays a record of state.
  `activityLine()` in `@agentd-dev/cli` renders it identically in both UIs.

### Added (human-in-the-loop + steering — RFC 0032 §16, RFC 0029 §5/§7)

- **`ask_human` is real** (was a stub): an ask — the model's tool call, or a
  workflow `human` step — flips the owning A2A task to `input-required` with
  the question as its status message; every attached display client renders an
  answerable gate, and a `SendMessage` carrying the `taskId` resolves the
  suspended asker with the reply (tool result to the model; step output to the
  workflow — later steps template on `steps.<gate>.output`). Answers broadcast
  on the feed; ask + answer are audited. Run-linked gates are rebuilt after a
  restart (durable HITL); turn gates degrade to conversation continuation.
  Cancelling a gate unblocks its asker with an error.
- **`agent.ask_human_fallback`** when no human channel exists (and, for
  `auto`, when a rendered gate times out unanswered): `fail` (default),
  `wait` (park until the ask timeout), or `auto` — an LLM judge answers on
  the operator's behalf (conservative prompt, `UNDECIDED` ⇒ fail), always
  marked as auto in the task/log/audit.
- **Steering command ops now dispatch** (were `UNSUPPORTED_OPERATION`):
  `workflow.signal` (resumes `wait: {on: signal}` steps), `subagent.send`
  (inject into a warm subagent), `subagent.kill`, `subagent.status`,
  `plan.get`.
- **`a2a.pause` / `a2a.resume`** (operator): with `{run}`, flip one run
  between Paused and Running; without, hold the WHOLE instance — intake
  continues (inbox, tasks), no new turns dispatch and no steps schedule until
  resume. Reversible, unlike drain; a paused instance never idle-exits;
  `status.paused` + a `lifecycle` feed event keep every client honest (the
  UIs show PAUSED).
- Clients: `/signal /send /pause /resume /plan` in both UIs (+
  `signal()/subagentSend()/pause()/resume()/planGet()` on the client core).

### Added (the display-client interface & observation plane — RFC 0032, `docs/interface.md`)

- **`interface:` config** (default OFF): `enabled` serves the display-client
  surface on the existing A2A listener; `debug` exposes the extra reads;
  `origins` allowlists hosted web-UI origins (CORS + preflight; loopback
  origins always pass; every other cross-site origin stays 403).
- **`SubscribeToEvents`** — the global observation feed (SSE): a seq-cursored,
  principal-scoped event ring (`hello`/`event`/`goodbye`) carrying task
  transitions (with artifacts), every NL prompt (`message` — the cross-client
  transcript), mutating commands, run/conversation/subagent/child/status
  section deltas (a 4 Hz fingerprint diff in the loop), lifecycle, and (debug)
  audit records. N attached clients converge with no client-to-client sync;
  reconnect resumes from the cursor.
- **Taskless interface reads** (command ops that create no durable task):
  `interface.info` (discovery — the client keys its debug panes off the
  daemon), and under `debug`: `conversation.get` (transcripts with message
  bodies), `run.get` (per-step run detail), `debug.events` (the live log ring,
  revived from RFC 0016 §7.2 and installed when debug is on).
- **`agentd tui` / `agentd ui`** (unix): run the daemon AND its display client
  as one command — forces `--interface.enabled` (argv, reload-safe), redirects
  daemon logs to a file, hands the tty to the client (`AGENTD_TUI_BIN`/
  `AGENTD_UI_BIN` override), ties lifetimes (client exit ⇒ graceful drain).
- **`interface/` — the display clients** (a separate Node package,
  `@agentd-dev/cli`; the Rust 3-dependency moat is untouched): the shared
  thin-client core (wire, task normalization, the event-sourced Mirror, the
  Observation driver with automatic poll fallback), the `agentd-tui` Ink
  terminal UI (chat, tasks, daemon-gated debug screen; degrades to a read-only
  view without a tty), and the `agentd-ui` web UI in the format of the TUI
  (statically hostable, local server with `--open`).
- The agent card advertises `urn:agentd:interface` when enabled;
  `--capabilities` reports the interface block and the extra methods/ops.
- **Pairing-code login** (`interface.pairing`, RFC 0032 §13): the daemon
  derives a 6-digit code per 60 s window (HMAC over a per-process
  `/dev/urandom` seed); an operator reads it (`pairing.code` / the TUI's
  `/pair`), and an UNAUTHENTICATED client exchanges it (`Pair {code}` — the one
  anonymous method) for an in-memory session token (constant-time verify,
  previous-window grace, 5-fail/window lockout, configurable role
  operator|user + TTL, revoked on restart). Clients: `agentd-tui --code`, the
  web connect form's code field. On a non-loopback listener pairing counts as
  client auth (validation + 401→anonymous admission).
- **Daemon-driven client chrome** (`interface.display`, RFC 0032 §12): ordered
  item lists for the top/bottom edges every attached client renders (`name
  version instance model endpoint conn debug draining active turns tokens
  tool_calls runs subagents conversations screen keys clock`); served in
  `interface.info`, defaults preserved, unknown items warn + are skipped.
- **Runtime `config.set`** (operator, RFC 0032 §14): whitelisted knobs only —
  `interface.debug` (live debug toggle; installs the log ring) and
  `interface.display.top|bottom` — echoed as a `config` feed event so every
  client re-shapes at once; everything else names the whitelist and stays with
  the config file + SIGHUP (deliberate: no wire path forks config provenance).
- **`subagent.get {handle}`** (debug): one subagent's drill-down — instruction,
  status, mode, attempts, tokens, truncated result/error, requested_by —
  behind the new subagents screen (TUI: list → Enter → detail → Esc back;
  web: clickable rows → detail → back), fed live by `subagent` events.
- **Composer affordances** (shared client-core rules, both UIs, with
  as-you-type suggestions): `/` system commands **plus every workflow as a
  shortcut**; `@skill` catalogue completion (inline — agentd preloads
  references); leading `#task-…`/`#ctx` message targeting (answer a specific
  input-required gate / address a conversation); `$model $instance $version
  $turns $tokens $tasks` live-value interpolation (`$$` escapes). New TUI
  commands: `/pair`, `/set`, `/config [path]`, `/subagents`; `status_value`
  now carries `model`.

### Added (configuration mechanism — RFC 0017 §3, `docs/configuration.md` §1.1/§12)

- **YAML config files.** `--config <file>` accepts **YAML** (`.yaml`/`.yml`)
  alongside JSON/jsonc (`.json`/`.jsonc`; other extensions are sniffed). YAML is
  read by a hand-rolled, dependency-free subset reader (`config::yaml`) —
  mappings, sequences, flow collections, quoted/plain/block scalars, comments,
  YAML 1.2 core typing — into the same document the JSON path yields, so
  validation, `--config-schema`, `--validate-config` and **hot reload** (SIGHUP
  / `--watch-config`) are format-agnostic. Anchors/aliases, tags, merge keys,
  multi-document streams, tabs and duplicate keys are rejected with a
  line/column error. The default build stays at exactly three direct deps.
- **Path-derived env vars.** Every config-file path is an env var named after
  the path: `limits.max_steps` ⇒ `AGENTD_LIMITS_MAX_STEPS` ›
  `AGENT_LIMITS_MAX_STEPS` › bare `LIMITS_MAX_STEPS` (first present wins);
  values are typed by the schema (integers, enums, `[a, b]` / comma lists,
  `{k: v}` objects). Derived from the config schema, so a changed parameter set
  needs no per-field plumbing. The named `AGENT_*` variables keep working.
- **Generic path flags.** Every config-file path is a flag too —
  `--limits.max-steps 5` (also `--limits-max-steps`, `--limits.max_steps`),
  applied in argument order like any flag; a dotted flag reaches into a
  free-form map (`--intelligence_headers.x-team ops` sets one entry, exact
  spelling kept); `agentd --help` lists the full `CONFIG PATHS` table (path ·
  flag · env). Precedence is unchanged: `built-in < file < env < flag`.
- **Multiple config files.** `--config` is repeatable and `AGENT_CONFIG` takes a
  `:`-separated list; the files compose into one document **in order, a later
  file overriding the earlier ones** (JSON Merge Patch, RFC 7396: objects merge,
  scalars/lists replace, `null` unsets). Each file is type-checked on its own so
  an unknown key names its file; `config.loaded` lists the merged
  `config_files`; `--watch-config` watches every file.
- **Set vs add.** Setting a path from env or a `--<path>` flag *sets* its value
  (a list/map path replaces the files' value); the named repeatable flags
  (`--mcp`, `--subscribe`, `--a2a-peer`) keep adding one element.

### Added (agentd 2.0 track — in development, RFC 0025–0030)

- **Config schema v2** (`config::v2`, RFC 0030): the nested settings document
  (`agent` / `intelligence` / `mcp` / `tools` / `store` / `memory` / `context` /
  `knowledge` / `search` / `skills` / `workflows` / `limits` / `lifecycle` /
  `a2a` / `observability` / `security` / `cluster`) with a hand-written JSON
  Schema (`--config-schema=2`), path-derived env/flags (`AGENTD_INTELLIGENCE_MODEL`,
  `--limits.run.steps`), an alias table for the 1.x quickstart flags, v1/v2
  detection, collected validation (`--validate-config`), and the
  `--instruction` sugar workflow. A v2 document selects the 2.0 runtime (below);
  `--capabilities` for a v2 configuration lands with the A2A v2 phase.
- **Durable state core** (`store`, `state`; RFC 0025): the 4-op remote-store
  contract (`put(key, seq, envelope)` with a seq compare-and-set, `get`, `list`,
  `delete`) with adapters over **MCP tools** (the default checkpointer profile
  `state.put/get/list/delete`, or any server via template/CEL argument and
  result mappings), **HTTP** (templated REST with `Idempotency-Key` and
  secret-ref headers) and an in-process **memory** store; envelope v2 under
  `<prefix>/<instance>/<kind>/<id>`; the entity model (manifest with a live
  index + generation, write-ahead inbox, timers, contexts, runs, subagents,
  tasks, artifacts, memory, audit); the `Durable` façade — per-key sequence
  tracking, a conflict on an owned key is a fatal split-brain signal, debounced
  manifest flush, `store.on_error: halt|degrade`, and the restore protocol
  (manifest → indexed entities → `list` reconciliation → generation bump);
  dependency-free ULIDs. The built-in mock MCP server (`--internal-mock-mcp-http`)
  gained `state.list {prefix}`, `state.delete`, `structuredContent` results
  and `mock.fault`/`mock.ops` for chaos tests; `AGENTD_TEST_KILL_AT=<point>`
  (debug / `internal-mocks` builds) SIGKILLs the process at a named kill point.
- **The 2.0 runtime — agent loop v2** (`runtime`, `registry`, `context`,
  `governor`, `engine`, `jsonschema`; RFC 0026–0028, in development): a v2
  configuration document (or `--config-version 2` / `AGENTD_CONFIG_VERSION=2`
  with the quickstart flags) now runs the **new event loop** — a single-writer
  reactor over durable state with a **flat child tree** of **turn workers**
  (one model turn per child; internal tools round-trip to the supervisor as
  `ToolRequest`/`ToolResult`; budget admission per model call) and subagents.
  Landed: the **tool registry** (every RFC 0028 §3 internal contract with input/
  output JSON Schemas and grants; internal > code > MCP; `tools.overrides` map a
  contract onto any MCP tool with template/CEL args+result mappings, validated at
  startup; `tools.disabled`; knowledge/search profile servers); **contexts**
  (root + per-conversation durable transcripts, structured summaries, the
  conversation **plan** (`plan.*`), **compaction** by a summarizer think,
  **skills** discovered from MCP prompts/resources with `@skill:` preloading,
  **memory** KV with TTL, artifacts); the **conversation preflight**
  (`agent.preflight`) with `status`/`clarify` short-circuits, plan seeding and
  skill preloading; **knowledge auto-context** (`knowledge.auto_context`); the
  **token governor** (`intelligence.budget`: unit-aligned windows incl. calendar
  resets, requests + tokens, sub-budgets per conversation/run, tactics `wait |
  slow | degrade | refuse | fail`, the lifetime ceiling, counters durable in the
  manifest); the **workflow engine core** (dialect-3 model + strict validation
  over the full RFC 0027 catalogue, `{{path | default}}`/`CEL:` templates,
  durable run records, the scheduler with `when` guards and `on_error`
  fail/continue/goto, retries with backoff, `once`/`manual` start nodes, the
  step kinds `noop checkpoint assign transform template validate assert fail
  emit finish sleep tool memory.* artifact.* knowledge.* search.* mcp.tool
  agent think` — the rest of the catalogue lands with the P4 engine); the
  **subagent registry** (`subagent.run` sync/async/detached/warm, caps, the
  trifecta gate, durable records + re-spawn on restore); durable **timers**;
  **restore** of runs (running steps replayed with the same idempotency key),
  contexts, subagents, timers, artifacts and pending inbox events; the
  **lifecycle** (`lifecycle.run_until`: job shape ⇒ idle exit with the finish
  status mapped to the RFC 0011 exit code; daemon ⇒ SIGTERM drain via the kill
  ladder); **hot reload** of the v2 reloadable partition on SIGHUP /
  `lifecycle.watch_config` (intelligence, budgets, instruction, MCP servers,
  registry, skills, workflow definitions — live runs stay pinned to their
  hash; restart-only paths refuse); the instruction as static text or an MCP
  resource (read + subscribed, re-read on update); `context.model_window`.
  Test scaffolding: mock-LLM `file:<playbook.json>` scripts, mock-MCP
  `knowledge.*`/`search.*` profiles + skills as prompts/resources,
  `AGENTD_TEST_INBOX_FILE` (debug builds) to inject inbox events; e2e suites
  `runtime_v2_e2e.rs` (job through the loop, overrides, SIGKILL/restore across
  four lives, preflight+skills+knowledge conversation, status intent +
  subagent delegation, budget `fail` exit 7, compaction + restore) and
  `runtime_v2_reload_e2e.rs` (SIGHUP apply / restart-required / SIGTERM drain).
  A2A v2 intake/commands/principals now land the HTTPS listener (see the A2A v2
  transport binding entry below). Not yet: the mode cut-over (removing the 1.x
  surfaces), `--capabilities` for v2, docs.
- **Workflow engine v3 — the full node catalogue + start-node triggers** (RFC
  0027, in development): the dialect-3 workflow language now executes end to end
  through the 2.0 runtime. Nested bodies — `foreach`/`batch` (bounded
  parallelism, `rate` pacing, per-batch durable progress that resumes after a
  crash, positional `collect`, `on_error: continue` element slots, `batch.by`
  grouping, artifact-backed item lists), `iterate` (`while`/`until`/
  `max_iterations`), `parallel` (fan-in object, `min_success`), `race`
  (first-branch-wins with cancellation + timeout), `subgraph`; `switch`
  routing; the pure data steps `map`/`filter`/`reduce`/`sort`/`dedupe`/
  `chunk`/`parse` (CEL or `{{…}}` element expressions; CSV/YAML/JSON/lines);
  orchestration steps `wait` (on a resource update, a CEL condition, a signal,
  a run, a subagent, a conversation message or a deadline), `join`, `workflow`
  (a child run — `sync`/`async`/`detached` with `cascade`),
  `workflow.signal`/`wait`/`cancel`, `subagent`, `human`, `mcp.resource`
  (read/list/prompt/complete/templates) and `a2a.delegate` (the RFC 0020 client,
  feature-gated); the `think` presets `classify`/`extract`/`summarize`/`judge`/
  `route`; and per-step `cache` (memoized by input hash). Large step outputs
  spill to artifacts (`{"$artifact": id}`) and dereference transparently in
  templates. **Start nodes as triggers**: `loop` (re-run on completion with
  `interval`/`until`/`max_iterations`/backoff), `schedule` (5-field cron /
  `every` / one-shot `at`), `subscribe` (an MCP resource update, notify-then-read,
  `debounce`/`coalesce`/`filter`), `signal` and `event` (`workflow.finished`/
  `failed`) — start-node state (last fired, iteration, next deadline, debounce)
  is durable in the manifest, and the reactor tick is now adaptive to the
  nearest deadline so time-based work fires promptly. The run registry gained
  concurrency policies (`queue`/`drop`/`replace`), pause/resume, cascade
  cancellation, the `workflow.*` tools and `--workflow-schema`; restored runs
  replay their in-flight steps with the same idempotency key.
- **A2A v2 transport binding** (RFC 0029; `--features a2a`) — the 2.0 daemon's
  only external channel. When `a2a.listen` is set, the runtime binds the real
  HTTPS listener and turns A2A JSON-RPC into runtime work: **principals & roles**
  (mTLS / bearer → `operator | user | agent | anonymous`) with a `may` /
  `may_command` authorization matrix; **natural-language messages** become
  conversation turns whose answer lands as the task artifact; **command
  DataParts** (`{"data":{"agentd":{"op":…}}}`) run `status` and `workflow.run` /
  `workflow.status` / `workflow.cancel`; **durable tasks** (`Kind::Task`) that
  survive a restart, with `GetTask` / `ListTasks` / `CancelTask` (ownership
  scoped) and `SendStreamingMessage` / `SubscribeToTask` streaming
  `working`→status/artifact→terminal frames; the operator admin family
  (`a2a.drain` / `lameduck` / `cancel`) and a public `GetAgentCard` (workflows
  advertised as A2A skills). The listener runs off the single-writer loop —
  requests cross as a new loop event and blocking/streaming reads are served
  from a shared task snapshot the loop keeps current, so the loop never stalls.
  A task started by `workflow.run` tracks its run to completion. Built additively
  beside the 1.x surfaces (removed at the P5 cut-over). Current limits: the serve
  framework surfaces only whether a client cert was presented (no SAN/subject),
  so `san`/`sub` principal matchers need a bearer and mTLS conveys *operator*
  until the subject is exposed; command DataParts cover the `status`/`workflow.*`
  subset (the NL path reaches every internal tool); `pause`/`resume` admin is a
  stub. The default build is unaffected (feature-gated; deps unchanged).
- **Audit stream** (plan §3.11) — an append-only *who-did-what* trail:
  `{ts, instance, principal, role, action, target, outcome, request_id, trace}`
  to the configured `observability.audit.sink`s — `log` (a closed-vocabulary
  `audit` log line) and/or `store` (a durable, ULID-keyed, append-only
  `Kind::Audit` record that is never rewritten). Every A2A call is audited with
  its principal, method + command op, and outcome; config reloads and durable
  restores (with the `lost`-entity count) are audited too. Off by default (no
  sink configured ⇒ no overhead).
- **Observability serving in the 2.0 runtime.** The Prometheus `/metrics`
  surface (`observability.metrics_addr`, `metrics` feature) and the health-file
  liveness heartbeat (`observability.health_file`) are now started by the 2.0
  runtime (their 1.x wiring was removed with the mode cut-over).
- **OTEL traces from the 2.0 turn worker** (`otel` feature): a turn opens an
  `invoke_agent` span with a `chat` child span per model call and an
  `execute_tool` child span per tool call, exported as one OTLP trace — matching
  the 1.x agent loop's tracing on the 2.0 path.
- **OTLP logs export** (`otel` feature, `observability.otel.logs`): the JSON-lines
  log surface is mirrored to `<endpoint>/v1/logs` by a bounded background buffer,
  hooked at the logger's single emit point (a no-op when unarmed).
- **Per-child cgroup placement in the 2.0 runtime** (`security.cgroup`): the
  runtime arms the process-tree cgroup at startup, and every spawned child (turn
  workers + subagents) is placed in its own leaf with the configured
  `memory.max`/`pids.max` and `cgroup.kill` atomic teardown on reap.
- **v2 runtime metrics** (plan §3.11): `agent_turns_total{kind}`,
  `agent_steps_total{status}`, `agent_store_ops_total{result}` +
  `agent_store_latency_ms_sum`, and the `agent_inbox_pending` /
  `agent_context_tokens` gauges — bounded closed-label series on the existing
  `/metrics` surface.
- **`agent://` read surface over A2A.** The A2A `status` command already returns
  a comprehensive runtime view (store, workflows, runs, conversations, subagents,
  timers, inbox, budget, tools, skills, counters); added a `config` command that
  returns the effective merged configuration (secret **references**, never
  values), operator-gated.

### Changed

- **The mode cut-over: agentd 2.0 is v2-only.** The 1.x mode drivers and the flat
  v1 schema are gone (~32,000 lines removed). The CLI routes every configuration
  through the 2.0 runtime (`runtime::run`); a 1.x document — the flat schema or a
  `--mode` invocation — is rejected at the gate with a migration hint (exit 2).
  Removed the entire v1 surface: the mode drivers (`once`/`loop`/`reactive`/
  `schedule`/`workflow`), the v1 self-MCP server and its v1 A2A binding (replaced
  by the RFC 0029 A2A v2 listener; the A2A client wire helpers were preserved),
  the v1 capabilities manifest + run-report backends (replaced by `--capabilities`
  over the v2 loader + the durable A2A task model), RFC 0019 cluster sharding, the
  v1 cyclic-workflow graph engine (superseded by the v3 engine), the in-child
  orchestrator + the v1 supervisor reactor/gate/restart/swap, and the v1 lifetime
  budget ledger (superseded by the v2 governor). **Subagents are now RFC 0026
  flat-tree leaves** — a subagent runs a ReAct loop over its granted MCP/code tools
  and reports its result, with no in-child nesting/scheduling/delegation (that is
  the reactor's job). The `serve-mcp` / `serve-https` / `events` build features were
  retired (`a2a` now rides `tls` directly — the v2 listener needs no v1 server);
  `cel` no longer implies `workflow`. **Zero change to v2 behavior** (verified by
  the full v2 e2e suite, incl. subagent spawn/delegation, staying green). The
  black-box conformance suite was reduced to its v2-viable families (supervisor,
  security); a full v2 conformance rebuild (A2A, the durable store, the v3 engine)
  is planned. The now-unreachable v1 `Config` (and `config::Mode` + the vestigial
  `workflow` feature) remain as dead code, slated for a follow-up deletion.
- `config.rs` / `config_file.rs` / `config_watch.rs` moved into a `config/`
  module directory (`config::{file, yaml, paths, watch}`); the public
  `agentd::config` surface is unchanged. Config-layer error messages now name
  their source (`config file` / `env` / the flag).

## v1.4.0 — OpenAI-compatibility fixes + AAuth provider/token validation

Real-provider hardening. Proving the eval harness (RFC 0024) against live OpenAI
surfaced three genuine compatibility bugs in the intelligence dial — all fixed —
and the AAuth agent-identity client gained the provider/token validation the
protocol calls for. The stock binary's behavior is otherwise unchanged; crates
step to `agentd` / `agentd-cli` **1.4.0** (library crates `agentd-mcp` /
`agentd-net` stay **0.3.0** — unchanged).

### Fixed (intelligence dial — OpenAI/Anthropic compatibility)

- **Dotted tool names are sanitized on the wire.** OpenAI/Anthropic reject tool
  names that aren't `^[a-zA-Z0-9_-]+$`, but agentd uses namespaced names
  (`resource.read`, `subagent.spawn`). Each name is now made wire-safe on the
  outbound request (in the tool defs *and* the assistant message-history
  `tool_calls`) and reverse-mapped on the response, so tool-calling against real
  OpenAI works and routing is unaffected. No-op when every name is already legal.
- **Reasoning models use `max_completion_tokens`.** gpt-5 / o-series reject
  `max_tokens`; the request now selects the correct token-limit parameter by
  model, so those models produce tool calls instead of an HTTP 400.
- **Transient `429`/`5xx` are retried before failing.** `complete_once` now
  retries a momentary provider blip on the same endpoint (bounded, short
  backoff) before the error propagates. Previously, `once` mode — which arms no
  higher-level retry loop — surfaced a single transient error as an immediate
  exit 4. A non-transient `4xx` (bad request, auth) still surfaces immediately.

### Added (AAuth [DRAFT], RFC 0023 §7.1 — `--features aauth`)

- **Agent-Provider metadata discovery + issuer validation.** At startup agentd
  fetches `/.well-known/aauth-agent.json` and enforces the AAuth protocol's
  anti-host-poisoning rule (a document whose `issuer` ≠ the configured provider
  aborts enrollment). Best-effort: a provider that publishes no document works.
- **Agent-token claim validation.** The agent token is acted on rather than held
  opaque: agentd refreshes against the token's own `exp`, and fails fast if the
  token's `iss` isn't the configured provider, its `ps` isn't the configured
  Person Server, or its `cnf.jwk` isn't the signing key — each a misconfiguration
  that would otherwise be a silent wall of downstream `401`s.

### Tooling

- **Evaluation harness (RFC 0024, `bench/`).** A dependency-free (stdlib) rig
  that drives the real binary per task and grades it: BFCL tool-calling with a
  faithful AST value-matcher, a τ²-bench-style simulated-user conversation loop,
  an execution-graded coding suite, a sandboxed shell/file environment, and a
  workflow-lift ablation — plus a model×benchmark matrix, run live against
  OpenAI. Not part of the shipped binary.

## v1.3.0 — library split, code-registered tools, AAuth agent identity & lifetime budgets (RFC 0022/0023/0025)

agentd is now consumable as a **library**. The workspace splits into four
publishable crates around one engine; the stock binary is behaviorally
unchanged. Library crates step to `agentd-mcp` **0.3.0** / `agentd-net`
**0.3.0** alongside the `1.3.0` binary.

### Added

- **Crates**: `agentd-core` (the engine — lib name `agentd`), `agentd-cli` (the
  thin binary shell producing the `agentd` command), `agentd-mcp` and
  `agentd-net` (the already-reusable MCP + transport libraries, renamed for
  crates.io; the bare name `agentd` on crates.io belongs to an unrelated
  project). Feature graphs are isomorphic between core and cli; CI gates both
  per matrix row.
- **Code-registered tools** (`agentd::tools`, RFC 0022 §4): an embedder
  registers native Rust tools (`CodeTool::new(name, description, schema,
  handler)`) that join the model's catalogue, are addressable from workflows as
  the reserved server **`code`**, and are callable via the public
  `tools::call`. Dispatch precedence self → code → MCP: the orchestration
  surface is unshadowable and a remote server cannot steal a first-party
  tool's calls (`ToolClass::Code`). The **stock CLI registers nothing** — its
  no-local-code posture holds by construction; the manifest surfaces
  `surfaces.code_tools` only when non-zero.
- The compile-guaranteed embedder reference:
  `crates/agentd/examples/custom-cli.rs` (built by CI, runs offline);
  [docs/embedding.md](docs/embedding.md); RFC 0022 with the three
  API-stability tiers.

### Added (AAuth [DRAFT], RFC 0023 — `--features aauth`)

- Agent-side auth for calling **AAuth-protected MCP servers**: an Ed25519 agent
  identity (`agentd::aauth::AgentKey`), an Agent-Provider enroll + agent-token
  client with cache/refresh (`ApdClient`), and **RFC 9421 HTTP Message
  Signatures** on every outbound MCP request — no shared API key. Wired via a
  dependency-free `RequestSigner` seam in `agentd-mcp` (the crypto stays in
  `agentd-core`; `ring` is a direct edge only under `aauth`, the same crate
  rustls already links). One identity per process tree (rides the spawn
  payload). Config: `--aauth-provider` / `--aauth-key-file` /
  `--aauth-enroll-token` / `--aauth-person-server` (+ `AGENT_AAUTH_*`).
  Manifest: `surfaces.aauth`.
- **Now ships in the release binary and container image** (the `aauth` feature
  joined the default release feature set). Its crypto (`ring`) is already linked
  by the default `tls`/rustls transport, so shipping it adds **no new crate to
  the graph** — unlike `cel`, which stays build-from-source. Still a compile-time
  feature (a trimmed build can drop it) and still `[draft]`.
- The transport runs the full **request reaction loop** (sign → inspect
  `AAuth-Requirement`/`AAuth-Access` → satisfy → re-sign → retry, bounded), so
  **all three access modes run end to end**: **Case A** (identity-based),
  **Case B** (adopt a returned `AAuth-Access` token and replay it), and
  **Case C** (user-scoped — the Person-Server resource-token → user auth-token
  exchange, presented as the `Signature-Key`). Plus **discovery**
  (`/.well-known/aauth-resource.json`), **content-digest** covering when a
  server requires body integrity, and **per-server opt-out** (`aauth: false` on
  a `--mcp` config entry).
- **Federated enrollment** (`--aauth-enroll-assertion-file` /
  `AGENT_AAUTH_ENROLL_ASSERTION_FILE`): the enroll body carries an
  `enrollment_assertion` (e.g. a Kubernetes projected ServiceAccount token),
  **re-read fresh on every enroll** so a rotated token is always current — the
  secret-free fleet path (no shared enrollment secret, no operator key custody).
- **The intelligence dial is signed** (agentctl RFC 0024 §7.1): with an identity
  installed, agentd applies the same RFC 9421 headers to its `--intelligence`
  requests (chat POST + `/v1/models` GET), so a model gateway can attest the
  individual agent by signature instead of source IP. Additive — the bearer, if
  any, still rides alongside.
- Proven by four live-socket e2e tests (`aauth_e2e` Case A; `aauth_flow_e2e`
  Case C over a real `McpClient`; `aauth_enroll_assertion_e2e` federated
  fresh-read; `aauth_intel_sign_e2e` signed model dial). **Draft**: the wire
  tracks the AAuth guide agentd was built against and may shift.
- The `hwk` Signature-Key (enroll + single-key token refresh) presents the raw
  Ed25519 key as **inline `kty`/`crv`/`x` structured-field params** per
  `draft-hardt-httpbis-signature-key` — not a `jwk="<b64url JSON>"` blob, which a
  conformant Agent Provider rejects (`invalid_key`). Verified by driving the real
  binary against a real Agent Provider end to end (the mock-AP unit tests do not
  parse the `hwk` form, so this surfaced only under real integration).

### Added (harness-tracked budgets, RFC 0025)

- **Per-instance lifetime token budget** (`--budget-tokens-lifetime` /
  `AGENT_BUDGET_TOKENS`, config-file `limits.lifetime_tokens`): a cumulative
  token cap across **all** runs/reactions of an instance, distinct from the
  per-run `--max-tokens` box. Bounds a long-lived agent on a path with no
  metering gateway (e.g. an AAuth direct dial). `0`/unset = unbounded (today's
  behaviour). A bounded `once` run folds `min(max_tokens, cap)` and trips
  `EXIT_BUDGET(7)`; a `reactive`/`loop`/`schedule` daemon stops accepting new
  work and **drains cleanly** (exit `0`, or `--budget-exit-code`) with a
  `budget.exhausted` event. Metered where all child tokens converge in the
  supervisor.
- Observability (`metrics_schema` → **1.1**, additive): the gauge
  `agent_budget_tokens_remaining` (the alerting/scaling hook) and the
  `tokens_lifetime` value of `agent_limit_exceeded_total{limit}`; a one-shot
  `limit.threshold` event fires the first time usage crosses 90% of the cap.

### Changed

- `--mcp code=…` is refused (`code` is the reserved code-tools server name).
- Building from source: the binary is now `cargo build -p agentd-cli`
  (release artifacts unchanged).

## v1.2.0 — workflow dialect 2: durable, parallel, human-in-the-loop workflows (RFC 0021)

Workflows now match — and in places exceed — the code-first agent SDKs, while
staying a declarative JSON artifact. Zero new dependencies (the moat holds at 3).
`contract_version` stays `1.0`; feature-detect via `surfaces.workflow.dialect >= 2`.

### Added

- **Human gates over A2A** (`human` node): a workflow suspends and asks a person
  — the served task projects **`TASK_STATE_INPUT_REQUIRED`** with the payload as
  its status message; the reply is a spec-native `SendMessage` carrying the
  `taskId` (the A2A multi-turn shape — no agentd-specific API). Reply /
  `reply_uri` update / timeout race, first wins. Duplicate reply → `-32004`,
  unknown task → `-32001`; degrades to a plain wait without serving.
- **The MCP checkpointer** (`checkpoint` graph policy): per-superstep durable
  run state, with the checkpointer as *any MCP server* implementing
  `state.put`/`state.get`/`state.list` (monotonic-seq guard; a refused put is
  always fatal — the split-brain protection). `--workflow-resume
  <server>:<key>[@seq]` (+ `AGENT_WORKFLOW_RESUME`, `--workflow-resume-force`):
  crash-recovery from the latest envelope (exactly-once for completed nodes,
  at-least-once for the in-flight one), `@seq` under a new run-id = a fork,
  hash-mismatch = refusal (exit `5`). Budgets carry over across resume.
  Envelopes bind the graph by SHA-256 (hand-rolled FIPS 180-4, NIST-vector
  tested).
- **Write reducers** (`writes_mode: overwrite|append|merge|union` on every
  writing node): accumulate instead of clobber; pure, clamp-aware, type
  mismatch → the `error` edge with a readable marker.
- **The `parallel` node**: named heterogeneous branch bodies run concurrently
  on the SAME 8-lane pool `foreach` uses (composition never multiplies
  concurrency); ≤16 branches, step pre-charge, shared token pool, results as
  one object keyed by branch name, `fail_fast|continue`.
- Manifest: `surfaces.workflow.{dialect: 2, checkpoint: true, kinds: [12]}`.

### Changed (fail-closed hardening)

- **Unknown workflow fields are define-time errors** (a typo'd `writes_mode`
  can no longer silently mean overwrite): one strict `parse_graph` front door
  behind `--workflow`, `workflow.define`, and `workflow.patch`. Dialect-1
  graphs are byte-identical on the wire and behaviorally unchanged.
- A2A `SendMessage` now accepts `message.taskId` as a gate-reply continuation
  of an existing task (`-32004` when nothing is waiting).

### Verified

Two new real-process e2e suites: a `--mode workflow` run SIGKILLed mid-node
resumes from its checkpoint on a real HTTP checkpointer and completes with the
pre-crash blackboard; a served A2A task flows WORKING → INPUT_REQUIRED → reply
→ COMPLETED on the wire. 686/686 featured tests (36 new), 384/384 default,
conformance 38/38. RFC 0021 (Implemented) is the normative spec;
[docs/workflows.md](docs/workflows.md) the guide.

## v1.1.0

### Added

- **Bare env spellings for the two required inputs.** `INTELLIGENCE` is now
  accepted alongside `AGENT_INTELLIGENCE` (mirroring the existing bare
  `INSTRUCTION`), so the minimal launch is `INSTRUCTION=… INTELLIGENCE=… agentd`.
  Precedence within the env layer is by specificity — branded `AGENTD_*` >
  neutral `AGENT_*` > bare — so a prefixed spelling always wins over the bare
  one. Additive; no existing spelling changes meaning. `contract_version`
  stays `1.0`.

### Fixed

- **`AGENT_INSTRUCTION` is honoured.** It was silently ignored (de-branded to an
  `AGENTD_INSTRUCTION` nothing read), so following the neutral `AGENT_*`
  convention for the instruction produced a confusing "missing instruction"
  error. It now works like every other `AGENT_*` key.
- **Docs/site consistency sweep** (post-1.0.0-reset): five run modes everywhere
  (the modes page gains the `workflow` mode row); exit `124` correctly
  attributed to the supervisor hard-kill backstop (a self-detected `--deadline`
  is `7`); stale stdio-era claims in `architecture.md` ("MCP servers over
  stdio", "gated `exec`") rewritten to the remote-HTTPS / no-exec reality; one
  stray `agentd://` → `agent://`; wire/log example versions → 1.0.0; the
  landing page's workflow card lists all **ten** node kinds (`join` was
  missing); `use-cases.md` added to the docs index.

## v1.0.0 — first public release

The first public release of **`agentd`**: a small, MCP-native, HTTPS-everywhere
agent runtime built for Kubernetes. It takes an instruction plus tools from remote
MCP servers and runs the agentic loop — as a one-shot, a loop, a schedule, a
reactive daemon, or an agent-authored workflow — supervised, bounded, and
observable.

`agentd` is the **reference implementation of the neutral Agent Control Contract
(ACC 1.0)**. It is named `agentd` (the daemon) but speaks the neutral `agent`
contract, so the agentctl control plane drives it without depending on this binary:
`agent://` resources, the `agent_` Prometheus metric prefix (`metrics_schema` 1.0),
the `AGENT_*` env/config convention, and a `--capabilities` manifest carrying
`contract_version` 1.0.

### Runtime

- **HTTPS everywhere.** Intelligence, the MCP client, the served self-MCP, and the
  A2A / operator control surface are all HTTP(S) over mTLS; plaintext `http://` is a
  loopback-only dev carve-out. There is no unix, vsock, or stdio transport and no
  local execution surface — the only process agentd starts is itself (a
  `current_exe()` re-exec for subagents). TLS (rustls + ring, bundled roots) is a
  default feature.
- **Remote MCP tools.** `--mcp name=<https://host/mcp>` (Streamable HTTP: sessions +
  SSE, multi-version negotiation). Per-server auth is secret-free — header templates
  (`{{secret:NAME}}`), an mTLS client identity, or OAuth 2.1 client-credentials
  (`--features oauth`).
- **Serving requires identity.** `--serve-mcp https://host:port` with
  `--serve-cert`/`--serve-key`; a non-loopback listener MUST authenticate peers
  (`--serve-client-ca` mTLS and/or `--serve-bearer`). Verified identity — never the
  transport — mints the Management origin.
- **Run modes:** once, loop, schedule, reactive daemon, and workflow. Reactive
  subscriptions support content conditions, an in-turn `await_resource` wait, and
  live warm-session tool-catalogue refresh on `tools/list_changed`.

### Workflows

- **Agent-authored workflows** (`--features workflow`, dependency-free): an explicit
  cyclic graph the agent defines and drives — `workflow.define` / `workflow.run`
  (sync or `detach` into a supervised child) / additive `workflow.patch`, or the
  operator-pinned `--mode workflow --workflow <file>`. Ten node kinds (`agent`,
  `tool`, `assign`, `infer`, `branch`, `foreach`, `join`, `subgraph`, `wait`,
  `halt`) with layered, attributed termination (a step budget, a shared token pool,
  a wall-clock deadline, per-node visit caps, and a progress guard).
- **Reactive-daemon workflows** (`--mode reactive --workflow <file>`): waits hold no
  process — the child suspends with its serialized run slice and a fresh child
  resumes on update/timeout, the budget continuing across processes.
- **CEL** (`--features cel`, the one dependency-bearing opt-in): compile-checked,
  fail-closed predicates, computed `assign.expr`, `infer.check` constraints, and
  reactive wake conditions.

### A2A

- Real agent-to-agent interoperability over HTTPS with the **bare PascalCase** method
  binding (`SendMessage`, `GetTask`, `CancelTask`, `ListTasks`,
  `SendStreamingMessage`, `SubscribeToTask`); `SendMessage` returns the
  `{"task": <Task>}` envelope; SSE streaming terminates on the terminal task state
  and stream close. Peer client-auth via bearer header templates and/or a presented
  mTLS identity.
- Operator control is the `a2a.*` method family — `a2a.Drain`, `a2a.LameDuck`,
  `a2a.Pause`, `a2a.Resume`, `a2a.Cancel` — Management-gated JSON-RPC methods
  (refusals as protocol errors).

### Cloud-native contract

- The frozen exit-code table (a clean drain is 0, not 143), the run-outcome report,
  the metrics schema (`metrics_schema` 1.0), the `agent://events` stream,
  liveness/readiness probes, `--budget-exit-code`, horizontal scaling (sharding +
  work-claim leases + standby), and SIGHUP/inotify hot reload of the reloadable
  config subset.

### Security

- The lethal-trifecta (Rule-of-Two) gate as the single `validate()` authority, and
  **structural secret-freedom**: no credential ever reaches the capabilities
  manifest, the config file, or the identity path. The served MCP endpoint is
  hardened (`Origin` validation as a DNS-rebinding defense; a per-`initialize`
  `Mcp-Session-Id`).

### Conformance

- Every contract surface validates against its schema and behaves as specified — see
  `CONFORMANCE.md`.
