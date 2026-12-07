# RFC 0059: Agent ↔ user — A2A Structured Input, an AG-UI door, A2UI surfaces

**Status:** Accepted 2026-12-06. The user took the recommendation on D1–D4 (§10): build Structured Input now, agentd owns AG-UI threads, agentd's own UIs render A2UI (P4), and frontend tools and shared state are in scope (P4). P1 built 2026-12-06 (§3, docs, e2e, conformance). P2 built 2026-12-06 (§4.1–4.3, §4.5; `docs/ag-ui.md`). P3 built 2026-12-07 (§5.1–5.3; `docs/a2ui.md`). P4 built 2026-12-07 (§4.4, §5.4, the §3.3 deferral; `docs/ag-ui.md`, `docs/interface.md`).
**Author:** Andrii Tsok (drafted with Claude)
**Date:** 2026-12-06
**Builds on:** RFC 0032/0043 (interface, principals, sessions), RFC 0054
(workflow nodes for new capabilities), RFC 0058 (routed messages, the
listener's caller auth)

agentd paths are relative to `crates/agentd/src` unless they start with
`crates/`, `docs/` or `interface/`.

## 1. Summary

The user asked for three standards, all for the agent ↔ person edge:

| Standard | Version, status, licence | What agentd gains |
|---|---|---|
| A2A Structured Input extension | `…/experimental-ext-structured-input/tree/main/v1`, spec 1.0.0, **experimental**, Apache-2.0 | a standard, schema-validated `input-required` |
| AG-UI (Agent-User Interaction Protocol) | 1.0 (2026-09-17), normative `spec/1.0/schema.json` + MUST/SHOULD prose, MIT | a second door: any AG-UI frontend (CopilotKit and others) drives agentd |
| A2UI | 1.0 (current, stable), JSON Schema 2020-12, Apache-2.0 | the agent answers with declarative, safe UI (forms, cards, lists) |

The three compose. Structured Input says *what shape* an answer must
have; A2UI says *how to show* a question or a result; AG-UI and A2A are the
two transports that carry both. One engine runs underneath: an AG-UI run
and an A2A message reach the same conversation, the same principal rules,
the same workflow routing (RFC 0058 §6) and the same human gates.

Nothing here is vendor code. No new crate: AG-UI has no official Rust
SDK (official SDKs are TypeScript, Python, .NET), so agentd speaks its
wire format itself, as it does for JWT, age and SigV4; the A2UI and AG-UI
schemas are vendored as data under their licences.

## 2. What exists

- `runtime/human.rs`: a human gate already carries a JSON Schema
  (`ask_human` `args.schema`, the `human` workflow node's `schema`),
  stores it as `Task.ask_schema`, moves the task to `input-required`, and
  validates the answer with `crate::jsonschema` (a bad answer re-asks).
- The schema reaches clients only as agentd's own `askSchema` inside the
  task-annotations extension (`a2a/wire.rs:273`); the web UI and TUI turn
  it into a small form (`interface/src/client/askform.ts`).
- A DataPart answer is flattened to fenced text before validation
  (`a2a/wire.rs:168`), which loses the structure.
- `jsonschema.rs` is a dependency-free 2020-12 subset validator;
  `validate_with` takes multi-file `$ref`s and hand-written `pattern`
  checks.
- Extensions are one registry (`runtime/surface/ext.rs`), negotiated
  from `A2A-Extensions`.
- The listener's caller authentication is inline in
  `a2a/serve/dispatch.rs` `dispatch()`.

## 3. A2A Structured Input

### 3.1 As a server

- The card declares the extension, `params: {"jsonschema_draft":
  "2020-12"}`, `required: false`, whenever anything can ask a person (it
  always can: `ask_human`, the `human` node, approvals).
- A human gate with a schema publishes its `input-required` status message
  with the question as a text part and **one** DataPart: `data` = the
  schema, `mediaType: "application/schema+json"`, metadata
  `{<uri>: {"type": "input_schema", "id": <gate id>}}`. The gate id is
  stable through re-asks (spec §5).
- An answer is the `structured_input` DataPart whose `id` matches. Its
  `data` is validated **as JSON**, not flattened to text (fixes the
  `wire.rs:168` loss for every DataPart answer).
- Invalid → a new `input-required` status with the same schema part and a
  `validation_error` DataPart in the Basic output format
  (`{valid: false, errors: [{keywordLocation, instanceLocation, error}]}`).
  `jsonschema.rs` learns to report `keywordLocation` beside the instance
  pointer it already reports. Wrong `id` → re-ask with a text part, no
  validation error (spec §5).
- Extension-unaware clients: an untagged message with exactly one
  DataPart that validates is the answer; a text answer keeps today's
  behaviour (parsed, then validated). An untagged DataPart that does not
  validate is context, with the errors attached.
- Approvals and policy gates (`policy_answer_schema`), x402, sign-in and
  company gates publish their schemas the same way — one mechanism.
- Declining stays in the schema (`enum: [approve, deny]`), cancelling
  stays `CancelTask`, timeouts stay agentd's gate timeouts: the spec
  defines none of the three.
- `askSchema` is removed from the task-annotations extension; the web UI
  and TUI read the standard part. (No legacy, no second spelling.)

### 3.2 As a client

When a peer agentd calls (`a2a.send` node, delegated agents, the LLM's
peer tool) answers `input-required` with an `input_schema` part:

- the `a2a` / `message` workflow node's output gains
  `input_request: {id, schema, text}`; a follow-up `a2a.send` with
  `reply: {id, data}` sends the tagged `structured_input` part. A
  workflow can answer it itself, or hand it to a `human` node with
  `schema: ${steps.ask_peer.input_request.schema}` — relaying the peer's
  form to agentd's own person, validated at both ends;
- the LLM's peer tool returns the schema and accepts `data` on the
  follow-up call.

### 3.3 As built (P1)

With the decisions the section left open:

- **Request ids** are `ask-<n>`, counted per task (`Task.ask_seq`), so no
  later request on a task reuses one; a re-ask keeps it. A gate with no
  schema publishes no `input_schema` part and keeps today's text form.
- **One reading for every gate.** `Runtime::structured_answer` reads the
  message once the answerer is known to be one the gate takes (addressee,
  approver, the User), so a stranger cannot make a gate re-ask. It serves
  the `human` gate and the x402, Company sign-in, operation-approval and
  MCP sign-in gates; those take the accepted data as its JSON text, which
  their own parsers already read.
- **An untagged DataPart that does not validate** is context: the text
  parts answer if there are any (parsed as before), else the request is
  asked again with the part's errors (spec §6.4 MAY). Two untagged
  DataParts and no text are asked again without errors. agentd's command
  envelope is never an answer.
- **Re-asks** replace the previous refusal's reason in the question rather
  than stacking it; the reason is the spec's "text part" for a wrong id.
- **Basic output** comes from `jsonschema::validate_detailed`: the walk
  carries the keyword location through every `$ref` and applicator
  (`/properties/a/$ref/minLength`); `validate` keeps its one-line form.
- **Activation changes nothing on the wire**: the parts are published to
  every client (spec §5 MAY). `Ext::StructuredInput` sits in the
  extension registry for the card and the echo; `Ext::PUBLISHED` lists the
  four agentd.dev publishes, which this one is not.
- **As a client** the request is read from a peer's raw task (the typed
  reader blanks documents and metadata). `a2a.delegate` returns
  `DelegateOutcome::InputRequest` from the poll, so the stream's recover
  path covers it. `reply` takes the peer's `task` beside `id` and `data`
  (the section's `{id, data}` cannot address a task), and an optional
  `context`. `a2a.send`'s output carries `input_request` whenever the reply
  asks.
- **The LLM's peer tool** is the instance child's `subagent.send`: its
  reply carries `input_request` beside the text, so the model sees the
  schema. Answering it with `data` through that tool is not built: a
  `subagent.send` addresses the child's conversation, not its task.
  Deferred until a send can name the task. *(P4: built — see below.)*
- **As built in P4.** The reply's `input_request` was in fact dropped
  before the model could read it (the record kept the words alone); the
  record now keeps it (`reply_request`) and `subagent.status` carries it as
  `input_request`. `subagent.send` takes `reply: {task, id, data}` — the
  same shape as `a2a.send`'s — and sends the tagged `structured_input` part
  on the child's task, `message` optional beside it; the send's answer names
  the request as `replied_to_request`. `reply` is refused for a child that
  is not an instance child.
- The workflow relay is written `"{{ steps.ask.output.input_request.schema }}"`
  (agentd's template syntax; the section's `${…}` was shorthand).

## 4. The AG-UI door

### 4.1 Endpoint

- `a2a.agui: {enabled: false, path: "/agui"}` (operator-only, restart-only).
  Same listener, same TLS, same CORS.
- `POST <path>`: body `RunAgentInput`, answer `text/event-stream`, one
  event JSON per `data:` line, LF only, `: keep-alive` comments, closed
  after the terminal event. Protobuf (optional in the spec) is out of
  scope.
- `GET <path>`: `AgentCapabilities` (the spec leaves retrieval open; the
  shape is the spec's).
- Auth is the A2A listener's, unchanged: bearer, `inbound_tokens` (all
  profiles, incl. RFC 0058 assertions), mTLS, device and launch grants,
  `a2a.principals`. `dispatch()`'s auth section is extracted into one
  function both routes call. Malformed or refused input is an HTTP error
  with no stream (spec).

As built (P2):

- `authenticate()` in `a2a/serve/dispatch.rs` is the origin gate, the
  failure limit, the content type, the inbound-token check, the resolver,
  the inbound session and the forwarded credentials; `admit()` the rate.
  `POST /` and the door call both. An AG-UI run is `SendStreamingMessage`
  for the method gate, and an instance child's channel is refused it.
- The door changes nothing itself: a new message is a `SendMessage` the
  listener makes as the caller (new task, `contextId` = `threadId`), a
  resume entry one on the gate's task, so token scopes, routed `match`
  grants and a gate's addressee are judged by the runtime exactly as for
  A2A. Two loop reads, not audited, serve the stream: the thread (held
  message ids, open gates) and the view (the tasks, the transcript since
  the run began, a routed run's steps, the subagents).
- Refusals: `400` malformed input (with the processing model: unknown
  members stripped and logged as `a2a.agui.input.stripped`), a major version
  other than 1, a resolved entry without a payload; `401`/`403`/`429` as
  `POST /`; `404` the runtime's not-found; `409` a settled task; `415`.
- `GET` is authenticated like a run. The door's path is refused under
  `/.well-known/` and `/oauth2/`, and a path another route holds is not
  mounted (`a2a.agui.refused`).

### 4.2 Mapping

| AG-UI | agentd |
|---|---|
| `threadId` | the conversation (`contextId`), owned by agentd (§10 D2) |
| `runId` | the run; `RUN_STARTED.protocolVersion` = `"1.0"` |
| `messages` | reconciled by `id`: messages agentd already holds are skipped, new user messages are the turn's input; `MESSAGES_SNAPSHOT` at start when the client's set differs |
| `context[]` | injected into the turn's grounding (prompt template data), each entry tagged as caller-supplied |
| `state` | per-thread JSON document; seen by the turn as data; `STATE_SNAPSHOT`/`STATE_DELTA` (RFC 6902) out (§4.4) |
| `tools[]` | frontend tools (§4.4) |
| `forwardedProps` | opaque, kept with the run; `a2uiAction` read (§5.3) |
| `parentRunId` | recorded |

Events agentd emits, each only when it has the data:

- **Lifecycle:** `RUN_STARTED`, `RUN_FINISHED` (`outcome`, `usage` as
  `TokenUsage` with provider/model, never invented zeros), `RUN_ERROR`;
  `STEP_STARTED`/`STEP_FINISHED` for workflow steps.
- **Text:** `TEXT_MESSAGE_START/CONTENT/END`. agentd does not stream
  tokens (RFC 0032 §19), so `CONTENT` carries a whole message; the shape is
  the spec's either way.
- **Tools:** `TOOL_CALL_START/ARGS/END` + `TOOL_CALL_RESULT` for agentd's
  own (MCP, code, workflow-as-tool) calls.
- **Reasoning:** `REASONING_*` only for reasoning a provider returns as
  displayable summary; encrypted reasoning is never sent.
- **Subagents:** `SUBAGENT_STARTED/FINISHED/ERROR` for subagents and
  delegated peers.
- **Activity:** `ACTIVITY_SNAPSHOT` for A2UI surfaces (§5.3).
- Ordering is the spec's: everything opened is closed before
  `RUN_FINISHED`; a cancelled run ends `{type: "cancelled"}`.

As built (P2), with what the section left open:

- **Reconciliation.** The run's input is the user messages after the last
  message agentd holds (an A2A task's inbound `messageId`) or after the
  last message that is not a user's; they go as one message under the last
  one's id, so the next run finds it held. Earlier client history agentd
  never held is not replayed. A run with nothing new starts and finishes.
- **No `MESSAGES_SNAPSHOT`.** A snapshot declares the complete set and drops
  what the consumer holds outside it; agentd's transcript is compactable
  and keeps no per-message ids for tool calls, so it cannot declare that
  set without deleting the client's material. Only new material streams.
  (Superseded in P5, below: ids are now stable and the snapshot is sent
  only where it drops nothing.)
- **`context[]`** rides as a second text part of the message, introduced as
  information the application supplied, not instructions — not prompt
  template data. `forwardedProps`, `parentRunId`, `threadId` and `runId`
  ride in the message's `metadata.agui`; `state` and `tools` are parsed and
  kept for P4.
- **Text and tools** come from the turn's transcript (agentd's messages
  since the run began, by timestamp), which a turn writes when it ends, so a
  turn's tool calls are told then. Message ids are `<runId>.m<n>`; a tool
  call keeps its provider id; a result is told only for a call this run
  told. (P5: a transcript message's id is the conversation's, below;
  `<runId>.m<n>` is left for a reply told from a task's result.) A routed run's string output is a text message, any other output
  `RUN_FINISHED.result`.
- **Steps** are a routed run's steps, by id, in the order they started; one
  that ended before the run began is not told again; one still running or
  suspended is closed before the terminal event.
- **Subagents** are those the thread's turns or the followed runs spawned
  since the run began (`name` is the template); one still working at the
  end is closed with the `suspended` outcome.
- **Not emitted:** `REASONING_*` (the transcript keeps no reasoning), `usage`
  (no per-run accounting by provider and model exists to report without
  inventing counts), `ACTIVITY_*` (P3). A peer's delegated work is told as
  the tool call it is. (P5 emits reasoning and usage, below.)
- **Failures** after the stream opens are `RUN_ERROR` with `code`
  `failed`, `rejected` or `unauthenticated` (a session revoked mid-run).

As built (P5), reasoning, usage and the snapshot:

- **Stable ids.** A message agentd writes is named by the conversation's
  birth and its position since then: `agentd-<created, hex>-<n>`
  (`ContextState::message_id`). Compaction drops only a prefix and now
  counts it (`ContextState.folded`), so a message keeps its id however much
  is folded later; a conversation forgotten and begun again under the same
  name has another birth, so its ids do not collide with the old one's.
  The view hands each transcript entry its id (`mid`) and the door streams
  it under that id — `TEXT_MESSAGE_*`, a tool call's `parentMessageId`
  (now always set, said or not, so a consumer files the call under that
  message), `TOOL_CALL_RESULT.messageId` — and the thread read declares the
  same ids, so the derivation is one function used in both places. A user
  message keeps its sender's id (`Msg::User.id`, from the A2A
  `messageId`). Reasoning messages are `<id>.r<k>`, their span
  `<id>.reasoning`; a workflow step's are `<runId>.<stepId>.r<k>`.
- **`MESSAGES_SNAPSHOT`.** At run start, before anything else, when every
  message id the client sent is one agentd declares (so replacing its set
  drops nothing) and its ids are not already agentd's, in order. The set is
  the conversation's user, reasoning, assistant and tool messages
  (`agui_messages`): runtime notes and system messages are agentd's own; an
  assistant message that said and called nothing is not told and not
  declared; a user message is declared as its sender wrote it, without the
  `context[]` grounding and the A2UI data models told after it
  (`shown_user_text`, the inverse of the door's and the runtime's own
  encodings). The run's new user messages, when taken, join the end as the
  client sent them. Anything agentd does not hold makes the snapshot unsafe
  and it is not sent: a client's own message, an `activity`/`system`/
  `developer` message, a frontend call's tool message (the application's id,
  never agentd's), several user messages taken as one (kept under the last
  id), a routed run's reply (told from the task, not in a transcript), a
  message deferred behind a gate. Compaction: the snapshot declares only
  what agentd still holds, so a client holding a folded message gets none
  and one re-opening the thread gets the rest.
- **Reasoning.** `ReasoningParts::display` reads only what a provider
  returned readable — an Anthropic `thinking` block's text, a Responses
  `reasoning` item's `summary_text` and `reasoning_text`, a Bedrock
  `reasoningText` — never `redacted_thinking`, `encrypted_content`,
  `redactedContent` or a signature. The worker keeps it with the assistant
  message it preceded (`Msg::Assistant.reasoning`, at most 32 KiB, cut with
  `…`), stripped from the slice a worker is handed and never sent back to a
  model; a step turn's goes on `StepState.reasoning`. The door tells it as
  one span before the message's text and calls, and a step's between its
  `STEP_STARTED` and `STEP_FINISHED`; never `REASONING_ENCRYPTED_VALUE`.
  Responses requests do not ask for a summary (`reasoning.summary`): a
  provider may refuse the request for an organisation it has not verified,
  and a display must not fail the call it describes; a model that returns
  none streams none. The official OpenAI Chat Completions API returns no
  reasoning text — only `completion_tokens_details.reasoning_tokens`, a
  count, which usage reports — so a Chat Completions model streams none:
  a limit of the provider's API, not an agentd gap. Non-standard vendor
  fields some gateways add (`reasoning_content` and the like) are not
  read. `AgentCapabilities.reasoning` is `{supported: true,
  streaming: false}`.
- **Usage.** Every model call a worker makes reports its tokens as it is
  made (`turn.usage` progress: the model that answered, its provider), and
  a subagent's `Usage` frame does too; the runtime keeps them in a bounded
  in-memory ledger under the conversation, run and task they served
  (`runtime::run_usage`): a turn's call under the task its turn answers, a
  side call's (`Think`) under the turn it answers or (a preflight) stages,
  a compaction between turns under its conversation alone, a subagent's under the
  first of its chain of spawners that names a conversation, run or task
  (the spawning work's task is recorded at spawn, `requested_by.task`). The
  view hands a run the entries of its followed tasks and runs since it
  began — never every call of its thread, which another run of the same
  thread may be making at once; the door sums them by provider and
  model into `TokenUsage` on the terminal event (`RUN_ERROR` too). Counting
  per call, not per turn, is what lets a run that resumes an interrupted one
  report only its own calls (the schema's rule) though one turn spans both.
  `provider` is the model's `intelligence.providers` name, else the
  connection's configured `dialect`, else absent; a subagent's entry names
  no model (its frame carries tokens alone). A call that reported no tokens
  is no entry, and no entries is no `usage` — the mock's and a provider's
  missing usage are never zeros. The Anthropic and Bedrock adapters add
  prompt-cache reads and writes into `input_tokens`, as `inputTokens`
  requires — so the governor's budget and the token metrics count them
  too. An emulated decision asked twice sums both calls' `Usage`, every
  part (`Usage::add`). The neutral `Usage` also keeps the parts a provider names, each
  `Option` (unreported is `None`, never zero): `reasoning_tokens` (Chat
  Completions `completion_tokens_details.reasoning_tokens`, Responses
  `output_tokens_details.reasoning_tokens`), `cached_input_tokens` (Chat
  Completions `prompt_tokens_details.cached_tokens`, Responses
  `input_tokens_details.cached_tokens`, Anthropic `cache_read_input_tokens`,
  Bedrock `cacheReadInputTokens`) and `cache_write_input_tokens` (Anthropic
  `cache_creation_input_tokens`, Bedrock `cacheWriteInputTokens`). They ride
  the `turn.usage` frame and a subagent's `Usage` frame into the ledger, and
  `TokenUsage` says them as `reasoningTokens`, `cachedInputTokens` and
  `cacheWriteInputTokens`, each summed over the calls that reported it and
  absent when none did.

### 4.3 Human gates are interrupts

A run that reaches a human gate closes what it opened and ends with
`RUN_FINISHED.outcome = {type: "interrupt", interrupts: [...]}`:
`id` = the gate id, `reason` = `input_required` | `approval` |
`sign_in` | `payment`, `message` = the question, `responseSchema` = the
gate's schema (the same one §3 publishes), `expiresAt` from the gate
timeout. The client resumes with a new run on the same thread whose
`resume[]` holds `{interruptId, status: resolved, payload}` →
`human_answer` (validated as §3), or `status: cancelled` → the gate's
deny path. A gate left uncovered is re-raised, never treated as
success (spec MUST). Consent gates (operator-only) are not resumable
over AG-UI and say so in `message`.

As built (P2): the interrupt `id` is the gate's A2A task id (Structured
Input's gate id, §3, may replace it). `reason` is `approval` for a policy,
Company or consent gate, `payment`, `sign_in` (an `AUTH_REQUIRED` task or
an MCP sign-in), else `input_required`. A run ends with every gate open on
the thread, so an uncovered one is raised again; a new user message sent
while a gate stands is not taken (agentd does not hold it, so the client
sends it again). `resolved` sends the payload as the answer — a string as
it is, any other value as JSON — and a refused answer re-asks, so the run
ends with the same interrupt and the reason in `message`; a sign-in's
`resolved` needs no payload. `cancelled` answers a policy gate `deny`,
`cancel` an MCP sign-in, and cancels any other gate's task (the run ends
`cancelled`). An entry naming no open gate is skipped and logged
(`a2a.agui.resume.unknown`). `human.rs` is unchanged: the door answers gates
the way an A2A caller does.

### 4.4 Frontend tools and shared state (phase P4)

- `RunAgentInput.tools` are offered to the model beside agentd's own,
  marked client-executed and caller-supplied (trifecta: they are
  external output). A call streams `TOOL_CALL_*`, then the run ends
  success with `pendingToolCallIds`; the turn is parked like a human
  gate. The next run's `ToolMessage`s are the results; the turn resumes.
- `state`: a workflow node `ui.state` (`set` | `patch`) writes it and
  emits `STATE_SNAPSHOT`/`STATE_DELTA`; the agent sees it through the
  prompt template.

As built (P4), with the decisions the section left open:

- **How tools reach a turn.** The door puts the run's `tools` in the
  message's `metadata.agui.tools`; the task keeps them per message, as it
  keeps the renderer (`Task.client_tools`), so an A2A client can offer them
  too. `runtime::client_tools::fit_client_tools` adds each to the turn's
  plan as an internal (round-trip) tool whose description starts by saying
  the user's application runs it and its result is data; a workflow `agent`
  step with no `tools:` list is offered them as well.
- **Names: refused, never namespaced.** A frontend tool keeps the name the
  application declared, so `TOOL_CALL_START.toolCallName` is the name the
  application knows. A name that is any tool in agentd's registry, one a
  model cannot call (`[A-Za-z0-9_.-]{1,64}`), a duplicate, or non-object
  `parameters` refuses the run (`400`, checked by the thread read before
  anything is sent) and an A2A message (`INVALID_PARAMS`). Namespacing was
  rejected: the model would call one name and the application see another.
- **Several calls at once.** The worker calls tools one after another, so
  before the first call of a round it names the round's frontend calls
  (`turn.client_calls` progress, with the model's call ids); the task records
  them in call order (`Task.client_calls`), the first call parks the turn
  (`PendingKind::ClientTool`) and the task goes to `input-required`. The door
  tells every unanswered call; the emitter derives `pendingToolCallIds` as
  the calls it told no result of, which the stream check holds to.
- **Not an interrupt.** A task that waits only on the application is no gate
  in the thread read, so the run ends success. Its answers are the next
  run's tool messages, sent on the task as DataParts tagged
  `aguiToolResult` (`{toolCallId, content, error?}`); content parts become
  their text parts, and `error` makes the result the model reads an error.
  A continuing run that leaves a pending call unanswered is a `400`; a new
  user message in a run that answers calls is deferred, as one beside an
  open gate is. The transcript, written when the turn ends, is told without
  the frontend calls and their results (the application has both).
- **Durable like gates.** The calls and their answers are kept on the task.
  A turn's gate is not re-armed after a restart: the inbox replays the turn,
  and its call of the same tool with the same arguments takes the kept
  answer (under the new call's id too, `ClientCall.also`). A parked call
  whose child died is pruned; its answer, when it comes, waits on the task.
- **Trifecta.** No grant, policy, argument schema or result schema of
  agentd's applies to a frontend tool, and it carries no tag. Its answer
  taints the unit it reaches, recorded before the turn reads it, as an
  `untrusted_input` result does.
- **State lives with the conversation** (`ContextState.ui_state`,
  `ui_state_rev`, durable); the operations of the last 64 revisions are kept
  in memory for deltas. A run's input `state` replaces the thread's (a
  write through the thread read, as the caller, in the caller's namespace);
  a run without one leaves it. The consumer's baseline is the input's
  `state` or `{}`: a thread whose state differs is given `STATE_SNAPSHOT`
  first. A `patch` revision is told as `STATE_DELTA` when every revision
  since the consumer's is a kept patch, else the state is told whole; a
  `set` is always a snapshot.
- **The turn reads it** as the prompt template's `ui_state.json`: pretty
  JSON, at most 16 KiB, empty for none or `{}`; the built-in template puts
  it last (most volatile), introduced as data the application supplied.
- **`ui.state`** takes exactly one of `set` and `patch` (RFC 6902, the new
  dependency-free `jsonpatch`, applied atomically; a static patch is checked
  at load); its output is `{state, rev}`. It writes the conversation of the
  run's task, else the run's own; a run with neither fails the step. There
  is no model tool for state: the RFC names the node, and a turn's own
  writes would need their own trust story.

### 4.5 Workflows

No new start node: an AG-UI run becomes the same core message an A2A
send is, so `a2a` start nodes and `match:` (RFC 0058 §6) route it;
`trigger.transport` is `"agui"`. A routed workflow's steps stream as
`STEP_*`, its `human` nodes are interrupts, its `ui` nodes paint surfaces.

As built (P2): `transport` is a field of a `match` start's output
(`steps.<start>.output.transport`) and a variable its condition reads,
`agui` or `a2a`; only the listener sets it, never a message.

As built (P5): a routed run's `agent` and `think` steps tell their readable
reasoning inside the step (`STEP_STARTED`, the reasoning span,
`STEP_FINISHED`), and their model calls — every step's, under the run —
count in the run's `RUN_FINISHED.usage`. No node was added: reasoning is the
step's model's, usage every call's, and both reach the stream without the
workflow saying anything.

## 5. A2UI

### 5.1 Validation

- Vendored: A2UI 1.0 `specification/v1_0/json/*.json` and the basic
  catalog `catalogs/basic/v1/catalog.json` (Apache-2.0, NOTICE kept), plus
  the AG-UI 1.0 schema for tests.
- Every A2UI message agentd sends validates against
  `agent_to_renderer.json` with `anyComponent` bound to the active
  catalog (via `validate_with`; the UAX #31 identifier pattern and the
  restricted regex rules are hand-written checks), plus the structural
  checks the spec requires: one `root`, unique ids, resolvable child
  references, allowed parents/children, `catalogId` on
  `callRendererFunction`.
- Only catalogs agentd knows are offered: the basic catalog, and
  operator-supplied catalog files (`a2ui.catalogs: [path]`). Catalogs are
  never fetched over the network (spec).

### 5.2 Producing surfaces

- **The model:** a code-registered tool `ui.render` taking
  `{messages: [A2UI message…]}`. It is offered only when this turn's
  caller advertised a renderer (§5.3); its description carries the
  catalog's `instructions` and component list. Invalid output returns
  the errors in A2UI's `{code, surfaceId, path, message}` form so the
  model corrects it (the spec's prompt-generate-validate loop).
- **Workflows:** a `ui` node paints a surface from a template
  (`surface`, `components`, `data`, values via `${}`), validated at load
  when static and at run time otherwise, and optionally
  `await: action` — the step waits like a `human` node until an `action`
  on that surface arrives; its output is the action (`name`, `context`,
  `sourceComponentId`). `timeout` and the gate rules of `human` apply.
- **Asks:** a `human` node or `ask_human` with a schema may also carry
  `ui:` — the same question as an A2UI form for renderers that take
  A2UI, with Structured Input as the fallback for those that do not.
  The answer is validated against the schema either way.

### 5.3 Transports

- **A2A:** the card declares `https://a2ui.org/a2a-extension/a2ui/v1.0`
  with `params: {supportedCatalogIds, acceptsInlineCatalogs: false}`
  (P5: `acceptsInlineCatalogs` follows `a2ui.inline_catalogs`, §5.6).
  agentd sends A2UI only to a message whose
  `metadata.a2uiRendererCapabilities` has a `"1.0"` entry naming a
  catalog it knows (capabilities are per turn, spec). Parts are DataParts
  with `data` = the message array, `mediaType` and
  `metadata.mimeType` = `application/a2ui+json` (both, as the official
  a2a-sdk 1.x helper does).
- **AG-UI:** surfaces are `ACTIVITY_SNAPSHOT` with `activityType:
  "a2ui-surface"`, `content: {a2ui_operations: [...]}`, `replace: true`
  (the AG-UI A2UI middleware's convention; the A2UI spec names AG-UI as
  a binding but defines no mapping). The renderer's catalog comes from
  the `context` entry the middleware defines, and only `"1.0"` is
  served.
- **Actions back:** an `action` (A2A DataPart, or AG-UI
  `forwardedProps.a2uiAction.userAction`) resolves the waiting `ui` step
  or gate that owns the surface; with no owner it becomes the next user
  message of the conversation, tagged as a user action. `sendDataModel`
  data models are user input, not instructions. `callAgentFunction` is
  answered `UNKNOWN_FUNCTION` (agent functions are out of scope; P5 built
  them, §5.6–§5.7).
- **Ownership:** a surface belongs to the run, gate or step that created
  it; an action is accepted only from a principal allowed to answer that
  owner (the `HumanChannel` rules of `human.rs`).

### 5.4 agentd's own clients (§10 D3)

The web UI renders A2UI with the official A2UI web renderer
(a2ui-project, Apache-2.0) and answers actions; the TUI shows a text
rendering of the basic catalog (Text, Card, Row/Column, List, Button,
TextField, CheckBox, ChoicePicker) and falls back to the Structured Input
form for the rest.

As built (P4):

- Both clients advertise `a2uiRendererCapabilities` for the basic catalog on
  every message: text, Structured Input answers, commands and actions.
- The client core (`interface/src/client/a2ui.ts`) rebuilds a
  conversation's surfaces from its tasks' A2UI parts, drawing each paint
  once. The person's edits are kept beside the agent's data model, keyed by
  the `createSurface` that made the surface, so a rebuild keeps them.
- The web UI hands each surface to one `@a2ui/web_core` `MessageProcessor`
  as a single `createSurface` and draws it with `@a2ui/react` 0.17.0
  (pinned exactly, with `@a2ui/web_core` 0.17.0 and its peer `zod` 3.25.76;
  `NOTICE`, and `dist/web/third-party-licenses.txt` beside the bundle). It
  repaints only when the agent changed the surface, loads the renderer
  lazily, and gives Text no Markdown renderer.
- The TUI draws the basic catalog as text (any other component is
  `[Name]`), resolves `@path` bindings including inside templates, and
  evaluates no functions.
- An action goes on the painting task while it is not terminal, otherwise
  in its conversation. It is cut to the fields `renderer_to_agent.json`
  defines and shown as the person's turn.
- A gate's surface stands in for its Structured Input choices; the TUI's
  `Ctrl-F` switches between them. Gates without a surface keep their
  choices.
- Not built in P4: catalog functions and `@checks` in the TUI, more than
  one surface at a time in the TUI, and media from other origins in the web
  UI (blocked by the page's CSP). P5 built them:

As built (P5):

- **Functions in the TUI.** `interface/src/client/a2ui-functions.ts`
  evaluates every function of the basic catalog, and the `@index` system
  function inside a list template, following `@a2ui/web_core`'s
  implementation (its messages, its defaults, its `${…}` expression grammar
  for `formatString`). A test runs the same surfaces through `@a2ui/web_core` and
  requires the same text and the same check results. Deliberate
  differences: `numeric` on a value that is not a number says so ("Value must
  be a valid number."), and `required` of a missing value says it is
  required, where the official renderer's argument check reports
  "Validation failed".
- **Unknown functions** (and a call naming another catalog, a call nested
  deeper than 32, an unparsable `formatString`) give no value: the TUI shows
  a marker, `⟨name: reason⟩`, and never throws. A check whose condition gives
  no value fails (with its own `message`, or "not checked: …"), so an action
  is never sent past a check nobody evaluated.
- **`regex`** runs in the A2UI dialect (ECMAScript, `u`, no flags) and
  refuses what the dialect leaves out (backreferences, lookbehind, named
  groups, `\p{…}`), patterns over 256 code points, and — stricter than the
  dialect, since the TUI has no worker to time a match out in — a repeated
  group that holds a repeat or an alternative (`(a+)+`, `(a|a)*`). Values over
  4096 code points fail the check, as in the official renderer. A pattern
  of no nested repeat still backtracks polynomially (`a*a*…a*b`), so
  (P5) each is run only where an upper bound on its steps holds: every
  quantifier that may match more than one count multiplies it by the
  value's length + 1, an alternation by its branches, an unanchored start
  by the length + 1 again, and past 10^7 the check is not evaluated
  (`regexCost`). Each check's outcome is kept per (pattern, value), so a
  draw — which evaluates every check — does not run it again. `email` is
  held to the same 4096.
- **`@checks`** follow the official renderer: a validation result's `valid`,
  or the condition's truth; the rule's `message` before the result's; only
  the `error` severity counts. Every failed message is a line under its
  component. A Button whose own checks fail is disabled: drawn dim, and a
  press reports the messages and sends nothing (the official renderer's
  `disabled`); an input's failed checks do not disable a button by
  themselves, as there.
- **`openUrl`** on a button gives back the URL when it is absolute `http:` or
  `https:` (normalized by the URL parser); the TUI prints it and runs
  nothing. Any other renderer-side call on a button is evaluated and reported,
  and sends nothing.
- **More than one surface.** The TUI stacks every live surface of the
  conversation, oldest first. The one holding the keys (else the newest) is
  `◆`, the others `◇`; it is served rows first out of half the terminal, the
  rest go to the others from the newest down, each windowed or down to its
  title. `↑`/`↓` move across the inputs of every surface, `PgUp`/`PgDn` jump
  to the previous or next surface with an input (while a form has the keys;
  from the composer they still scroll the transcript), and `/help` lists the
  keys. A gate's surface is the one `Ctrl-F` swaps for its choices.
- **Media origins.** `agentd-ui --media-origins` / `AGENTD_UI_MEDIA_ORIGINS`
  (passed through by `agentd ui`) and the same variable for the image name
  https origins for `img-src` and `media-src`; each entry is validated as one
  `https://host[:port]` origin (no path, wildcard, user info or other
  scheme), and a bad entry stops the server. The image's entrypoint step
  (`deploy/agentd-media-origins.sh`) writes them as an nginx variable that
  `nginx.conf` puts in the policy; unset, the policy is the page's own origin
  only (`media-src 'self'` is now explicit, as `default-src 'none'` had
  blocked same-origin media as well).
- **Workflows.** A `ui` step's and `human.ui`'s surfaces with functions and
  checks were run end to end against a real daemon
  (`interface/test/a2ui-workflow.e2e.mjs`): both clients' renderers read the
  same text and block the same button, and the TUI's action answers the
  step. In a configuration file `${…}` is an environment reference, so a
  `formatString` there writes `$${…}`.
- **The rest of the basic catalog in the TUI** (`renderSurface`; only a
  component of another catalog is still a `[Name]` line):
  - *Slider*: a 20-cell bar and the value; `←`/`→` move one step, the
    `steps` division of `max − min`, else 1 (a range input's default step,
    as the official renderer leaves it), clamped to `min` (0 by default) and
    `max`. The value written is a number.
  - *DateTimeInput*: typed text, as `date` (`YYYY-MM-DD`), `time`
    (`HH:MM[:SS]`) or both joined by `T`, by `enableDate`/`enableTime` with
    the official renderer's reading (a date when neither is set). The typed
    text is a draft beside the edits; it is written to the binding only when
    it is empty or a whole, real value — what a browser's date input hands
    its page — so a check or an action never sees half a date. A malformed
    draft and a value outside `min`/`max` (compared as ISO text) show a `✗`
    line; they do not disable a button (only `@checks` do, as there).
  - *Image*, *Video*, *AudioPlayer*: one line with the accessibility label
    (else `description`) and the URL when it parses as absolute `http(s)`,
    normalized; a Video's `posterUrl` too. Nothing is fetched.
  - *Icon*: a one-cell glyph for 40 of the catalog's names, else `:name:`; an
    `svgPath` icon is `◆`.
  - *Tabs*: a focusable tab row; `←`/`→` switch (the renderer's own state,
    as in the official renderer, not the data model), and only the picked
    tab's content is drawn and focusable.
  - *Modal*: the trigger as drawn; a trigger with nothing to press in it is
    pressed as the Modal itself (`⧉` line). Opening — `Enter` on it, or a
    press of a button inside the trigger, which also does what that button
    does, as a click on the official renderer's trigger does — draws the
    content inline in a box and puts the keys on its first input; `Esc` in
    it closes it and puts them back on the trigger.
  - *Divider*: a 32-cell rule, `│` when vertical.
  Every input among them writes its binding as the others do and is
  checked.
- **Locale.** Both clients format in the person's locale, falling back to
  `en-US` for one `Intl` does not know. The TUI reads the terminal's —
  `LC_ALL`, then `LC_MESSAGES`, then `LANG`, codeset and modifier dropped,
  `C`/`POSIX` as `en-US` — at start (`setA2uiLocale`). The web UI hands the
  official renderer a copy of the basic catalog whose functions format in
  `navigator.language` (`basicCatalog.copyWith` with
  `createBasicCatalogFunctions({locale})`, both `@a2ui/web_core` 0.17.0
  exports). A test runs `de-DE`, `fr-FR` and `en-GB` through both and
  requires the same text.
- Not built: nothing of §5.4 is left. Both clients hold the basic catalog
  and no other, so they declare no inline catalog and draw another
  catalog's component as a `[Name]` line: a renderer draws what it
  implements. Data model sync and agent functions in both clients: §5.7.

### 5.5 As built (P3)

With the decisions the section left open:

- **Where it lives.** `a2ui` (the crate's module) holds the vendored A2UI
  1.0 schemas and basic catalog (`src/a2ui/vendor/`, Apache-2.0, `PIN`,
  `NOTICE`; compiled in with `include_str!`), the catalogs, the validation
  and the wire. `runtime::ui` paints. The specification's own schema test
  cases (`tests/a2ui/vendor/cases`, 178 of them) run as a unit test.
- **Validation.** A message is held to its kind's definition
  (`agent_to_renderer.json#/$defs/<Kind>Message`), so a miss is that kind's;
  `jsonschema` learned `unevaluatedProperties` (annotations collected in the
  same walk), `propertyNames`, regex `patternProperties` and `format` through
  the `Resolver`, and walks a discriminated `oneOf` (the catalogs'
  `discriminator`) or a branch a `const` already rules out without the
  others — the difference between one walk and one per catalog member at
  every level of nested functions. UAX #31 identifiers are checked with the
  standard library's Unicode tables (exact over ASCII). `createSurface`
  without `catalogId` is refused (agentd names every surface's catalog), and
  a component `@catalogId` naming another catalog is refused (one catalog
  per surface). Errors' `path` points into the message list
  (`/0/createSurface/components/2`), or into the surface for a structural
  miss (`/components/root/children/1`).
- **What agentd remembers.** The surfaces it painted, per conversation, in
  memory (at most 64 at once): a later message is checked against the tree
  it lands on, and a transport that repaints a surface whole sends it as one
  `createSurface`. A restart forgets them; a gate it rebuilds still knows
  its surface (`Task.ask_surface`, durable).
- **`ui.render` is an internal tool, not a code-registered one.** A code
  tool is the embedder's, runs without the runtime and is empty in every
  stock binary; painting needs the caller's task and renderer, which only
  the runtime holds. Its contract (family `ui`, root and workflows) is in
  the registry; `fit_ui_render` takes it out of a turn's plan unless the
  turn's task has a renderer, and writes the catalogs' components and
  instructions into its description.
- **Capabilities** are the latest caller message's
  (`Task.renderer`, set by `record_inbound`), so a gate answered by a
  message without them paints nothing more. The AG-UI door turns the
  middleware's catalog entry into the same metadata on the message it sends
  (and leaves that entry out of the grounding text).
- **On the wire.** A paint is a new status message
  (`Task::transition_with_a2ui`), so it is a status update on a stream and
  stays in `history` for a blocking caller; a gate's paint is its
  `input-required` status, beside the Structured Input request. A
  `TaskMessage::Status` carries its A2UI messages.
- **The `ui` node** finishes `{surface, painted: false}` when no caller's
  renderer takes its catalog, rather than failing. A surface the
  conversation already holds is deleted and painted anew (A2UI forbids a
  second `createSurface`). `await: action` is a `human` gate whose schema is
  the action's (`a2ui::action_schema`, the Structured Input fallback), with
  `ui` riding `ask_human`'s arguments; no judge answers it (`approval` is
  skipped, `ask_human_fallback: auto` fails). `human.ui`/`ask_human`'s `ui`
  take the action's `context` as the answer.
- **An action that names no task** answers the gate waiting on its surface
  among the tasks the caller can see (in the message's conversation when it
  names one), and the send is still a new task, completed at once, saying
  whether the action answered — A2A gives a message without a `taskId` a
  task of its own. An action on another surface is asked again.
- **AG-UI.** The activity is `a2ui-surface-<surfaceId>`, its operations the
  surface as it stands (empty once deleted), told again only when it changes.
  `userAction`'s fields the middleware leaves optional are filled
  (`timestamp` now, empty `context` and `sourceComponentId`) so it is an
  A2UI `action`. The catalog entry is served when it names a catalog agentd
  holds and declares 1.0 or no version (every catalog agentd holds is 1.0).
- **`callAgentFunction`** is answered on a completed task of its own whose
  status message carries the `agentFunctionResponse`. agentd never sets
  `sendDataModel` and does not read `a2uiRendererDataModel`: a surface's
  values reach it through an action's `context`.
- **`a2ui.catalogs`** is operator-only (host paths, and their
  `instructions` become model text) and reloadable (read by every load);
  relative paths are read from the first configuration file's directory. A
  catalog without `protocolVersion` (A2UI reads it as 0.9) is refused.
- Not built here: inline catalogs, agent functions, data model sync,
  surfaces that outlive a restart — all built in P5 (§5.6). (agentd's own
  UIs render A2UI since P4, §5.4.)

### 5.6 As built (P5)

The four things P3 left out, with the decisions they needed:

- **Surfaces survive a restart.** A conversation's surfaces (and when each
  was last painted, for the AG-UI repaint) are one store record,
  `state::Kind::Surface`, keyed by the conversation, written with every
  paint the way a task is written with every transition, indexed and
  reconciled like the other entity kinds, and restored after the tasks. The
  bound is 64 surfaces and 1 MiB (encoded) per conversation: a paint that
  would pass either is refused in A2UI's error shape until one is deleted.
  A `deleteSurface` takes a surface out, and the record goes when it is
  empty; a conversation that is gone — no context holds it, no task names
  it — takes its record with it, checked whenever terminal tasks are
  evicted and after the restore.
- **Operator catalogs at load.** `a2ui.catalogs` was already read by the
  loader P3 wired in (so by `--validate-config`, startup and every reload),
  not when used; P5 proves it — a unit test of the refusal's wording (the
  file's path and the schema's error) and an e2e reload that a catalog that
  stopped loading refuses (`config.reload.invalid`) while the catalogs in
  force stay. Nothing reads a catalog file at run time.
- **Data model sync.** `send_data_model: true` on a `ui` node, `human.ui` or
  `ask_human`'s `ui` sets `sendDataModel`; the model sets it in its own
  `createSurface`. `metadata.a2uiRendererDataModel` is held to the vendored
  `renderer_data_model.json` (now vendored, `PIN` updated) and 64 KiB, or
  the message is refused (`INVALID_PARAMS`). Only the models of surfaces the
  message's conversation holds and created with `sendDataModel` are taken
  (A2UI's targeted delivery, from the agent's side); a taken model becomes
  the kept surface's data model (A2UI "Convergence"). A turn is told them
  after the message's words, introduced as user-supplied data, never
  instructions; a `ui` step's `await: action` output carries its surface's
  as `dataModel`. A question asked as a form keeps the action's `context`
  as its answer (the gate's schema is its contract). A taken model is kept
  in the conversation's surfaces, under the same 1 MiB a paint is: a
  message whose models would take them past it is refused
  (`INVALID_PARAMS`) before anything is created.
- **Inline catalogs.** `a2ui.inline_catalogs`, **off by default**: an inline
  catalog is the caller's text beside the model and the caller's schemas in
  agentd's validator, and a deployment that wants that should say so; the
  card's `acceptsInlineCatalogs` follows the setting; off, a task keeps
  none (`Task::record_inbound` is told the setting). When on, each is held
  to the catalog-file rules plus: at most 4 per message, 64 KiB each, an id
  agentd does not hold and no other names and not shaped like a handle
  (`inline-<n>`), identifier component and function names of at most 64
  characters, no `$ref` into itself (`#…` or `catalog.json`; the
  validator's work stays bounded by the catalog's size, and no
  `anyOf`-of-self-references can multiply it), and no `$defs.anyComponent`
  or `anyFunction` of its own. A message carrying one that fails is refused.
  The task keeps the inline catalogs of its latest caller message as it
  keeps the renderer (`Task.inline_catalogs`, per message, counted against
  the history's byte bound); they join the catalogs that task paints with
  and no other's. Nothing they say reaches the tool description — not
  their text, their `catalogId` or their names: `ui.render` names each by a
  handle agentd makes (`inline-1`, … in declared order) with a count of its
  components and functions, says the user's app supplied it, and returns a
  definition only as tool output (`ui.render {catalog: "inline-1"}`),
  marked as the app's data. A handle the model writes as a `catalogId` or
  `@catalogId` is made the catalog's id before the surface is checked.
- **Agent functions.** `a2ui.functions: [{name, workflow, catalog?,
  timeout?}]`, operator-only like the rest of `a2ui`. The spec's way to
  advertise an agent function is a schema-only declaration in a catalog the
  renderer holds; so a function must be declared in an `a2ui.catalogs` file
  (which the card lists), its `args` schema is that declaration's, and the
  basic catalog's functions (the renderer's own) and `agentOnly` ones (never
  routed to the agent) are refused at load, as is a workflow the loaded set
  does not hold. A message carries at most 4 calls
  (`a2ui::MAX_FUNCTION_CALLS`; more is `INVALID_PARAMS` before anything is
  created), which bounds a call task's `function_calls`. A call is matched
  by `@call` and `callFunction.catalogId` — absent, the surface's catalog,
  A2UI's default (`common_types.json`); on a surface agentd does not hold,
  no function; its `args` are checked
  (`INVALID_FUNCTION_CALL`), the caller must pass `Runtime::may_run` for the
  workflow as for `workflow.run` and, with an inbound token, reach
  `workflow:<name>` by its scopes, call by call, whether or not the message
  names a task (`PERMISSION_DENIED`; the message itself is not judged
  against `conversation`), and the run is a
  `workflow.run` (inputs = `args`, the caller's taint carried, the task the
  run's). The call's task keeps `Task.function_calls` (durable), completes
  with every `agentFunctionResponse` once each run has finished, and a
  tick answers a call past its timeout (**default 30s, at most 10m**: a
  renderer shows a pending value while it waits) with `TIMEOUT` and cancels
  its run. A run refused at its start answers its call at once:
  `INVALID_FUNCTION_CALL` when the workflow's `inputs` schema refuses the
  args, `UNAVAILABLE` when `on_overflow: drop` drops it or the workflow is
  gone. `CancelTask` cancels the runs. Unknown names stay
  `UNKNOWN_FUNCTION`. The model is told which functions of a catalog the
  agent answers.
- Over the AG-UI door and in agentd's own clients: §5.7.

### 5.7 As built (P5: the AG-UI door, the basic catalog's agent functions, agentd's clients)

- **The AG-UI door.** The A2UI middleware defines only its catalog
  `context[]` entry and `forwardedProps.a2uiAction`; the rest rides
  `forwardedProps` under the names the A2A metadata uses, so one renderer
  speaks both doors alike:
  - `forwardedProps.a2uiRendererCapabilities` — A2UI's own object, inline
    catalogs included — is the run's messages' capabilities, with the
    middleware entry's catalog added to its `supportedCatalogIds`;
  - `forwardedProps.a2uiRendererDataModel` rides every message the run
    sends, checked where an A2A message's is (a bad one is the run's `400`);
  - `forwardedProps.a2uiCallAgentFunction` — a `callAgentFunction` body, or
    a list — is one message of its own, as over A2A. Its answers are told as
    the middleware's own kind of activity, so a client's message processor
    takes them where it takes surfaces: an `ACTIVITY_SNAPSHOT`,
    `activityType: "a2ui-surface"`, `messageId: "a2ui-function-<functionCallId>"`,
    `content.a2ui_operations` the one `agentFunctionResponse`, told once per
    call. The `ag-ui/a2ui-activity-and-action` conformance check holds the
    `UNKNOWN_FUNCTION` answer to this shape.
- **Agent functions of the basic catalog.** A2UI's fallback routing sends
  the agent a function the surface's catalog does not declare, naming that
  catalog. So `a2ui.functions` takes a function no catalog file declares as
  the basic catalog's: `args` (config, default `{type: object}`) is its
  schema; a basic catalog function's name is refused (the renderer runs
  those), as is `args` beside a file's declaration. agentd declares it in
  its own copy of the basic catalog (args any object: what a surface paints
  are bindings, resolved by the renderer), so its surfaces may call it; a
  `ui` node whose static surface calls a function the basic catalog does not
  define is checked when it paints, against that copy. This is how agentd's
  clients, which hold the basic catalog alone, call agent functions.
- **agentd's clients.** A surface's `sendDataModel` is kept
  (`UiSurface.sendDataModel`, and in a repaint's `createSurface`); every
  message a client sends — text, answer, action, call — carries
  `a2uiRendererDataModel` for the surfaces that asked:
  - the TUI: each surface's data model with the person's bound edits
    written at their pointers (`rendererDataModel`);
  - the web UI: `@a2ui/web_core`'s `getRendererDataModel('1.0')`.
  A press of a `functionCall` the renderer does not implement is a call:
  - the TUI: `press` gives `{kind: 'call'}` with the `callAgentFunction`
    (the call's catalog or the surface's, args resolved), and the answer
    or the error is shown as a note;
  - the web UI: the official renderer routes it itself (`MessageProcessor`
    `outboundListener`), the client sends it, and the answer goes back
    through `processMessages`, which settles the renderer's call; it is
    also shown under the surfaces.
  `AgentdClient.callFunction` sends the call in the surface's conversation
  and waits for its task's `agentFunctionResponse` (30s, the renderer's own
  default). A live test runs a daemon with an `a2ui.functions` workflow
  through both clients' paths and a data model into a `ui` step.

## 6. Security

- A2UI carries no code; agentd validates everything it sends and never
  fetches catalogs. `openUrl` and media URLs are the renderer's
  allow-list, but agentd refuses non-`http(s)` `openUrl` and `//host`
  media at validation time too.
- Everything that arrives from a frontend — `context`, `state`, tool
  results, A2UI actions and data models — is caller input with the
  caller's principal, origin-tagged like any user message; none of it
  can widen tools, grants or config.
- AG-UI adds no auth of its own; the listener's is the only one, so an
  AG-UI caller is exactly as able as the same caller over A2A.
- Frontend tools are external output for the trifecta and are never
  `sensitive`-tagged agentd tools.

## 7. Configuration

```yaml
a2a:
  agui: {enabled: true, path: /agui}     # operator-only, restart-only
a2ui:
  catalogs: [catalogs/brand.json]        # beside the basic catalog; reloadable
  inline_catalogs: false                 # a renderer's inlineCatalogs (P5)
  functions:                             # agent functions, each a workflow (P5)
    - {name: checkInventory, workflow: check-inventory, timeout: 10s}
```

Every key is classified (`every_config_path_is_classified`), documented,
and `a2a.agui` is refused in documents.

## 8. Phasing

- **P1 Structured Input** — server and client (§3), DataPart answers kept
  structured, Basic-output errors, `askSchema` removed, the interface
  reads the standard part. e2e + a conformance check.
- **P2 AG-UI door** — endpoint, auth extraction, mapping, interrupts,
  capabilities (§4.1–4.3, §4.5). Tests replay the AG-UI 1.0 conformance
  streams and validate every emitted event against the vendored schema.
- **P3 A2UI** — vendored schemas, validation, `ui.render`, `ui` node,
  `human.ui`, both transports, action routing (§5.1–5.3).
- **P4** — frontend tools and shared state (§4.4); A2UI in agentd's web
  UI and TUI (§5.4).
- **P5** — the AG-UI door complete: reasoning, usage, `MESSAGES_SNAPSHOT`
  with stable message ids (§4.2), and an `ag-ui` conformance family.
- **P5** — A2UI completed in the core: durable surfaces, catalogs checked at
  load, data model sync, inline catalogs, agent functions (§5.6).
- **P5** — agentd's own clients draw the whole basic catalog, with
  functions, `@checks` and locales; the web UI's media origins (§5.4).

## 9. Out of scope

AG-UI protobuf; token streaming; A2UI and AG-UI before 1.0 (A2UI inline
catalogs and agent-side functions were built in P5, §5.6–§5.7); relaying a peer's A2UI surfaces to
agentd's own person (a later RFC); Structured Input's sibling draft
(client-supplied output schemas, A2A issue #2397).

## 10. Decisions

- **D1** Structured Input is experimental (breaking changes possible).
  Build it now and track the spec — recommended — or wait.
- **D2** AG-UI threads: agentd owns history (`threadId` = conversation,
  re-sent messages reconciled by id) — recommended, keeps one history
  for both doors and durable resume — or stateless (the client's
  `messages` is the whole truth each run).
- **D3** agentd's own UIs render A2UI (P4, §5.4) — recommended — or stay
  on Structured Input forms only.
- **D4** Frontend tools and shared state (P4) in scope now, or later.
