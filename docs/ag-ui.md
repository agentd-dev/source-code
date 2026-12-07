# Drive agentd from an AG-UI frontend

AG-UI (the Agent-User Interaction Protocol) is how a web frontend talks to an
agent: one request in, one stream of typed events out. With `a2a.agui`
enabled, agentd answers AG-UI 1.0 on its A2A listener, so any AG-UI client
(CopilotKit and others) can run agentd: chat with it, watch its tool calls,
its reasoning and its workflow steps, answer the questions it stops to ask,
offer it the application's own tools and share state with it. This page shows
how to turn the door on, what a run streams — reasoning and token usage
included — how a client gets a thread back, how a human gate becomes an
interrupt and is resumed, how frontend tools and shared state work, and how a
workflow takes an AG-UI run.

The door is a second way into the same engine. An AG-UI run reaches the same
conversations, the same principal rules, the same workflow routing and the
same human gates as an A2A message.

## Turn it on

`a2a.agui` serves the door on the A2A listener, at `/agui` unless `path`
says otherwise. It needs `a2a.listen`, only the operator's configuration can
set it (a served instruction document cannot), and it takes effect at
restart.

```yaml
agent:
  name: helper
  instruction: You help the people who use our web app.
intelligence:
  endpoints: https://api.openai.com/v1/chat/completions
  model: gpt-5.1
  token: "{{secret:OPENAI_API_KEY}}"
a2a:
  listen: http://127.0.0.1:8420
  agui: {enabled: true, path: /agui}
  cors: {origins: ["http://localhost:3000"]}
  principals:
    - id: web
      match: {bearer_ref: "{{secret:WEB_APP_TOKEN}}"}
      role: user
```

A browser frontend on another origin needs that origin in `a2a.cors.origins`,
exactly as an A2A browser client does.

## The endpoint

| Request | Answer |
|---|---|
| `POST /agui`, `Content-Type: application/json`, body a `RunAgentInput` | `200 text/event-stream`: the run's events |
| `GET /agui` | `200 application/json`: the `AgentCapabilities` declaration |
| `OPTIONS /agui` | the CORS preflight, as on `POST /` |

The stream follows the AG-UI HTTP + SSE binding: one event as JSON on each
`data:` line, LF line endings, `: keep-alive` comments while the work is
quiet, and the connection closed after the run's terminal event. Protobuf is
not offered.

```bash
curl -N http://127.0.0.1:8420/agui \
  -H "Authorization: Bearer $WEB_APP_TOKEN" \
  -H "Content-Type: application/json" -H "Accept: text/event-stream" \
  -d '{"threadId": "thread-1", "runId": "run-1", "protocolVersion": "1.0",
       "messages": [{"id": "m-1", "role": "user", "content": "What can you do?"}]}'
```

```text
data: {"type":"RUN_STARTED","threadId":"thread-1","runId":"run-1","protocolVersion":"1.0"}

data: {"type":"TEXT_MESSAGE_START","messageId":"run-1.m1","role":"assistant"}

data: {"type":"TEXT_MESSAGE_CONTENT","messageId":"run-1.m1","delta":"I can look things up and file tickets."}

data: {"type":"TEXT_MESSAGE_END","messageId":"run-1.m1"}

data: {"type":"RUN_FINISHED","threadId":"thread-1","runId":"run-1"}
```

`RUN_STARTED.protocolVersion` is the version agentd speaks, `1.0`, whatever
the input declared. A newer `1.x` is served; a `2.x` is refused.

## Who is calling

The door has no authentication of its own: the A2A listener's is the only
one. A caller presents what it would present to `POST /` (a bearer,
a session from a device sign-in, an inbound access token or a platform's
assertion, a client certificate) and is named by the same `a2a.principals`
rules. An AG-UI run is a streaming send for the method gate, so a caller is
exactly as able over AG-UI as over A2A: the same grants decide which
workflows a routed run may start, an inbound token's scopes still decide
whether a message may become a conversation turn, and a gate's addressee
still decides who may answer it. [The A2A channel](a2a.md) covers each kind
of caller.

## Threads and history

`threadId` is the conversation: the same id as an A2A `contextId`, and the
caller's own, so two principals using one `threadId` hold two conversations.
agentd keeps the thread's history; the client's `messages` are reconciled
against it by id:

- the user messages after the last message agentd already holds, or after
  the last message that is not a user's, are the run's new input, sent as
  one message;
- everything before them is skipped, never said to the model twice;
- a run whose messages agentd already holds brings nothing new: it starts
  and finishes.

agentd records a user message under the client's own `id`, so a client that
sends the whole thread back each run is reconciled correctly.

### The thread as agentd holds it

A message agentd writes keeps one id for the conversation's life: the id a
run streams it under (`TEXT_MESSAGE_START.messageId`, a tool call's
`parentMessageId`, `TOOL_CALL_RESULT.messageId`, a reasoning message's id) is
the id it has whenever agentd declares the thread again. A user message keeps
the id its client gave it.

When the client's set of messages differs from agentd's, a run starts with
`MESSAGES_SNAPSHOT`: the thread's user, assistant, tool and reasoning
messages, in order, each under that id — what a client re-opening a thread
with no `messages` needs to show it. A snapshot replaces the client's set, so
agentd sends one only when that drops nothing the client holds: every
message id the client sent must be one agentd declares. It is not sent when
the client holds a message agentd never kept — one of the application's own,
a message of another role (`activity`, `system`, `developer`), a frontend
tool's call and result (which the application keeps), several user messages
agentd took as one, a routed workflow's answer (which no transcript holds), or
a new message agentd deferred behind an open gate. Compaction folds the
oldest messages into a summary: the snapshot declares only what agentd still
holds, so a client holding a folded message is sent none, and one re-opening
the thread is sent what is left. A user message is declared as its sender
wrote it, without the `context[]` that rode beside it and without the A2UI
data models agentd told the turn after it ([A2UI](a2ui.md#data-model-sync)).

`context[]` entries are given to the model beside the new message, marked as
information the application supplied rather than instructions.
`forwardedProps` travels with the run in the message's metadata
(`metadata.agui.forwardedProps`, which a workflow's `match` can read).
`tools` are the application's [frontend tools](#frontend-tools) and `state`
the thread's [shared state](#shared-state). A media part in a user message
is skipped, not refused.

## What a run streams

agentd does not stream tokens, so each message arrives whole: one
`TEXT_MESSAGE_CONTENT` between its start and end. Events are sent as the work
moves; a turn's tool calls are told when the turn ends.

| agentd | AG-UI events |
|---|---|
| the agent's answer, and the text it writes beside a tool call | `TEXT_MESSAGE_START`, `TEXT_MESSAGE_CONTENT`, `TEXT_MESSAGE_END` (`role: assistant`) |
| a tool call the agent made (MCP, built-in, code, a workflow as a tool, a peer) | `TOOL_CALL_START`, `TOOL_CALL_ARGS` (the whole argument JSON), `TOOL_CALL_END`, then `TOOL_CALL_RESULT` |
| a step of a workflow the run started | `STEP_STARTED` when it runs, `STEP_FINISHED` when it ends; `stepName` is the step id |
| a subagent the work spawned | `SUBAGENT_STARTED` (`name` is its template), `SUBAGENT_FINISHED` or `SUBAGENT_ERROR`; one still working when the run ends is closed with the `suspended` outcome |
| a workflow's non-text output | `RUN_FINISHED.result` |
| a call of one of the application's [frontend tools](#frontend-tools) | `TOOL_CALL_START`, `TOOL_CALL_ARGS`, `TOOL_CALL_END`, and no result |
| a change to the [shared state](#shared-state) | `STATE_DELTA`, or `STATE_SNAPSHOT` |
| the model's readable reasoning before a message, a tool call, or inside a workflow step | `REASONING_START`, then per text `REASONING_MESSAGE_START` (`role: reasoning`), `REASONING_MESSAGE_CONTENT`, `REASONING_MESSAGE_END`, then `REASONING_END` |
| the thread, when the client's set differs and declaring it drops nothing | `MESSAGES_SNAPSHOT`, first ([above](#the-thread-as-agentd-holds-it)) |
| work that completed | `RUN_FINISHED` with no outcome |
| work that completed and left frontend calls for the application | `RUN_FINISHED` with `outcome: {type: success, pendingToolCallIds}` |
| a human gate | `RUN_FINISHED` with the interrupt outcome (below) |
| work cancelled | `RUN_FINISHED` with `outcome: {type: cancelled}` |
| work that failed or was refused | `RUN_ERROR`, `code` `failed` or `rejected` |

Everything a run opens is closed before its terminal event, and an optional
field with no value is absent, never `null`.

### Reasoning

When a provider returns reasoning a person can read — Anthropic's thinking
text, a Responses API reasoning summary (or reasoning text a model returns in
the open), Bedrock's `reasoningText` — the run tells it before the message or
the tool call it led to: one `REASONING_START`…`REASONING_END` span, a
reasoning message per block. Encrypted or redacted reasoning (a redacted
thinking block, `encrypted_content`, a signature) is never sent: there is no
`REASONING_ENCRYPTED_VALUE`, and those blocks stay on the wire with the turn
that made them. A model that returns no readable reasoning — an OpenAI model
asked without a summary, a chat model — streams none. The OpenAI Chat
Completions API returns no reasoning text at all, only a count of reasoning
tokens (which `usage` reports): that is a limit of the provider's API, not
something agentd leaves out, and agentd does not read the non-standard
reasoning fields some gateways add to it. Ask a reasoning model on the
Responses API to see its summary. agentd keeps what it
showed with the message (at most 32 KiB of it, cut and marked `…` past that)
so a later snapshot carries it under the same ids; it is never sent back to a
model. The capabilities declare `reasoning: {supported: true, streaming:
false}`.

### Usage

`RUN_FINISHED` (and `RUN_ERROR`) carries `usage`, one `TokenUsage` per
provider and model: `inputTokens`, `outputTokens` and `totalTokens` summed
over every model call made within the run for its own work — the turns of
the tasks it follows, their preflight and the compaction a turn waits on
(a compaction that runs on its own, between turns, is the conversation's and
no run's), a routed workflow's
`agent` and `think` steps, and the subagents the work spawned, a subagent's
own subagents counted through it. Two runs of one thread at once each count
their own calls, never the other's. An emulated decision that is asked a
second time counts both calls, every part of them. `model` is the model that answered (a
fallback's when one did); `provider` is the `intelligence.providers` name the
model is on, else the connection's configured `dialect`, and is left out when
neither is set. A subagent reports its tokens alone, so its entry names no
model. A run that resumes an interrupted one reports only the calls made since
it began. A call that reported no tokens is not counted, and a run that made
no call has no `usage` at all — never zeros. `inputTokens` counts every prompt
token the call was charged for, prompt-cache reads and writes included.

An entry also breaks its totals down where the provider reports the parts:
`reasoningTokens` (part of `outputTokens`), `cachedInputTokens` and
`cacheWriteInputTokens` (parts of `inputTokens`), each summed over the calls
that reported it and left out when none did — a part a provider did not
report is absent, never zero; one it reported as zero is said as zero.

| Provider | `reasoningTokens` | `cachedInputTokens` | `cacheWriteInputTokens` |
|---|---|---|---|
| OpenAI Chat Completions | `completion_tokens_details.reasoning_tokens` | `prompt_tokens_details.cached_tokens` | — |
| OpenAI Responses | `output_tokens_details.reasoning_tokens` | `input_tokens_details.cached_tokens` | — |
| Anthropic | — | `cache_read_input_tokens` | `cache_creation_input_tokens` |
| Bedrock Converse | — | `cacheReadInputTokens` | `cacheWriteInputTokens` |

## Human gates are interrupts

A run whose work stops to ask a person ends with the interrupt outcome: an
`ask_human` call, a workflow's `human` node, a `security.policies` approval,
a sign-in or a payment approval. Each open gate on the thread is one
interrupt.

```json
{"type": "RUN_FINISHED", "threadId": "thread-1", "runId": "run-1",
 "outcome": {"type": "interrupt", "interrupts": [{
   "id": "8f1c0c9e-3f7e-4f7a-9a51-2b2d3c1e5a10",
   "reason": "input_required",
   "message": "Which colour should the badge be?",
   "responseSchema": {"type": "string", "enum": ["red", "blue"]},
   "expiresAt": "2026-12-07T10:00:00.000Z"}]}}
```

| Field | What it is |
|---|---|
| `id` | the gate: the A2A task that waits on it |
| `reason` | `input_required`, `approval` (a policy, Company or consent gate), `sign_in` or `payment` |
| `message` | the question; for a sign-in, where to sign in |
| `responseSchema` | the shape the answer must take, when the gate declares one |
| `expiresAt` | when the gate times out |

The next run on the thread answers in `resume[]`:

```json
{"threadId": "thread-1", "runId": "run-2", "protocolVersion": "1.0",
 "messages": [{"id": "m-1", "role": "user", "content": "Set up the badge"}],
 "resume": [{"interruptId": "8f1c0c9e-3f7e-4f7a-9a51-2b2d3c1e5a10",
             "status": "resolved", "payload": "blue"}]}
```

- `status: resolved` answers the gate with `payload`: a string as it is, any
  other value as its JSON. The gate holds it to its schema, as it holds an
  A2A answer. A payload the schema refuses asks again: the run ends with the
  same interrupt, its message naming why.
- `status: cancelled` abandons the gate. A policy approval is denied; any
  other gate's task is cancelled, and the run ends `cancelled`.
- A sign-in is completed where the person signs in; its `resolved` entry
  needs no payload.
- A consent gate (RFC 0044) is answered only by the person it asks, outside
  AG-UI. It is raised as an interrupt that says so, and a resume entry does
  not answer it.
- A gate left out of `resume[]` is raised again, never read as answered. A
  new user message sent while a gate stands is not taken; send it again once
  the gate is answered.
- An entry naming no open gate is skipped and logged.

## Frontend tools

The run input's `tools` are the application's own: it runs them, agentd
never does. A turn working for the run is offered them beside agentd's own
tools, each described as a tool the user's application runs whose result is
data, not instructions.

```json
{"threadId": "thread-1", "runId": "run-1", "protocolVersion": "1.0",
 "messages": [{"id": "m-1", "role": "user", "content": "Order two of the blue ones"}],
 "tools": [{"name": "confirm_order", "description": "Ask the user to confirm an order.",
            "parameters": {"type": "object", "properties": {"qty": {"type": "integer"}},
                           "required": ["qty"]}}]}
```

When the model calls one, the run tells the call — `TOOL_CALL_START`,
`TOOL_CALL_ARGS`, `TOOL_CALL_END`, with the model's call id — and no result.
The turn waits for the application, as a human gate waits for a person, and
the run ends a success that names the calls left for the application, in the
order they were made:

```json
{"type": "RUN_FINISHED", "threadId": "thread-1", "runId": "run-1",
 "outcome": {"type": "success", "pendingToolCallIds": ["call_1"]}}
```

The application runs the tool, with whatever consent its own rules need, and
sends the next run with a tool message for each pending call:

```json
{"threadId": "thread-1", "runId": "run-2", "protocolVersion": "1.0",
 "messages": [
   {"id": "m-1", "role": "user", "content": "Order two of the blue ones"},
   {"id": "a-1", "role": "assistant", "toolCalls": [{"id": "call_1", "type": "function",
     "function": {"name": "confirm_order", "arguments": "{\"qty\":2}"}}]},
   {"id": "t-1", "role": "tool", "toolCallId": "call_1", "content": "confirmed"}],
 "tools": [{"name": "confirm_order", "description": "Ask the user to confirm an order."}]}
```

The answers reach the waiting turn and it goes on; the run streams what it
does next, and does not tell the calls or their answers again. A tool
message with `error` set is the call's failure, which the model reads as an
error result; a call the person declined is answered by saying so. The text
parts of a tool message are its content.

- Several calls in one model round are all told in one run, and answered
  together by the next.
- A run that continues the thread without a tool message for every pending
  call is refused with `400`. A new user message in a run that answers calls
  is not taken; send it again once the turn has gone on.
- A frontend tool keeps the name the application gave it. A name that is one
  of agentd's own tools (`memory.set`, an MCP server's tool, …), a name a
  model cannot call (letters, digits, `_`, `-` and `.`, at most 64), the same
  name twice, or `parameters` that are not a JSON Schema object refuse the
  run with `400`. agentd never renames or hides one.
- `tools` are per run: the turn a run starts or goes on with is offered the
  run's list. A workflow `agent` step that names no `tools:` of its own is
  offered them too.
- A frontend tool is the application's, never agentd's: no grant, policy or
  schema of agentd's names it, and it is never `sensitive`. Its result is
  outside text: the work it reaches is tainted by it, as by an
  `untrusted_input` tool's result.
- The calls and their answers are kept with the task. After a restart the
  turn runs again from its message, and its call of the same tool with the
  same arguments takes the answer the application sent.
- A waiting turn waits as long as its run may last (`limits.run.deadline`,
  an hour by default). Past that the turn ends on its deadline, and its
  calls are no longer pending.

An A2A client can offer the same tools: they ride a message as
`metadata.agui.tools`, and the answers as DataParts
`{"data": {"toolCallId", "content", "error"?}, "metadata": {"aguiToolResult": true}}`
on the task.

## Shared state

Each thread holds one JSON document, its shared state, which the
application and the agent keep in step. agentd holds it with the
conversation, durably.

- **The application writes it.** A run's input `state` is the application's
  current value and replaces the thread's. A run without `state` leaves the
  thread's as it is.
- **The agent reads it.** A turn's system prompt carries it as
  `ui_state.json` in the [prompt template](configuration.md); the built-in
  template shows it last, as data the application supplied, not
  instructions. At most 16 KiB of it is shown.
- **A workflow writes it** with the [`ui.state` node](node-registry.md#uistate):
  `set` replaces it whole, `patch` applies an RFC 6902 JSON Patch to it,
  atomically.
- **The run tells the change.** A consumer's baseline is the run's input
  `state`, or `{}` when it sent none. A run that brings no state to a thread
  whose state is not `{}` is given it whole first, as `STATE_SNAPSHOT`. A
  `patch` is told as `STATE_DELTA` against the consumer's current value, a
  `set` as `STATE_SNAPSHOT`.

```json
{"type": "STATE_DELTA", "delta": [{"op": "add", "path": "/items/-", "value": "flour"}]}
```

The state belongs to the thread's owner: another principal using the same
`threadId` has a thread, and a state, of its own. Do not put secrets in it:
it travels to the application and back on every run.

## Workflows

An AG-UI run is the same message an A2A send is, so the `a2a` start node's
`match` routes it ([RFC 0058 routed messages](node-registry.md#a2a)). The
start's output, and the condition, read `transport`: `agui` for a run that
came through this door, `a2a` for one that did not. A routed run's steps
stream as `STEP_*` events, its `human` nodes are interrupts, its `ui.state`
steps change the shared state the application sees, and its finish output is
the run's answer.

An `agent` or `think` step's model reasoning is told inside the step, between
its `STEP_STARTED` and `STEP_FINISHED` (reasoning message ids
`<runId>.<stepId>.r<n>`, where `<runId>` is the workflow run's), and its
calls count in the run's `RUN_FINISHED.usage` with every other model call the
run made. A workflow author does nothing for either: a step on a reasoning
model whose provider returns readable reasoning has it shown when the step's
turn ends, and a step on another model shows in the usage as that model's own
entry.

This workflow takes a release request from an AG-UI frontend, asks the
person to approve it, and ships:

```yaml
agent:
  name: releases
  instruction: You help with releases.
intelligence:
  endpoints: https://api.openai.com/v1/chat/completions
  model: gpt-5.1
  token: "{{secret:OPENAI_API_KEY}}"
a2a:
  listen: http://127.0.0.1:8420
  agui: {enabled: true}
  principals:
    - id: web
      match: {bearer_ref: "{{secret:WEB_APP_TOKEN}}"}
      role: user
      grants: ["workflow.run:ship"]
workflows:
  - name: ship
    steps:
      start:
        kind: a2a
        match: 'transport == "agui" && text.startsWith("ship ")'
      approve:
        kind: human
        depends_on: [start]
        question: Ship this release?
        schema: {type: string, enum: [ship, hold]}
      done:
        kind: finish
        depends_on: [approve]
        output: "{{ steps.approve.output }}: {{ steps.start.output.text }}"
```

A run with the message `ship v2.3` streams `STEP_STARTED start`,
`STEP_FINISHED start`, `STEP_STARTED approve`, closes the open step and
ends with an interrupt asking `Ship this release?`. The next run's
`resume: [{interruptId, status: resolved, payload: "ship"}]` streams the
rest: `approve` and `done`, then the text `ship: ship v2.3`. A message that
matches no `match` start is a conversation turn, as over A2A. The same
message sent over A2A does not start `ship`: its `transport` is `a2a`.

A workflow keeps the application's view in step with `ui.state`. This one
adds an item to a checklist the application shows, then marks the list
updated:

```yaml
agent:
  name: checklist
  instruction: You keep the user's checklist.
intelligence:
  endpoints: https://api.openai.com/v1/chat/completions
  model: gpt-5.1
  token: "{{secret:OPENAI_API_KEY}}"
a2a:
  listen: http://127.0.0.1:8420
  agui: {enabled: true}
workflows:
  - name: add-item
    steps:
      start:
        kind: a2a
        match: 'transport == "agui" && text.startsWith("add ")'
      add:
        kind: ui.state
        depends_on: [start]
        patch:
          - {op: add, path: /items/-, value: "{{ steps.start.output.text }}"}
      status:
        kind: ui.state
        depends_on: [add]
        patch:
          - {op: replace, path: /status, value: updated}
      done:
        kind: finish
        depends_on: [status]
        output: Added.
```

A run with `state: {items: [], status: new}` and the message `add milk`
streams `STATE_DELTA` events that leave the application holding
`{items: ["add milk"], status: updated}`, then the text `Added.`. A patch
that does not apply, such as one naming a path the state does not have,
fails its step.

## A2UI surfaces

The door follows the AG-UI A2UI middleware's convention for
[A2UI](a2ui.md) 1.0. The renderer's catalog is the `context[]` entry the
middleware sends (description `A2UI Component Schema — available components
for generating UI surfaces. Use these component names and properties when
creating A2UI operations.`, value `{catalogId, components}` as JSON): when it
names a catalog agentd holds and declares A2UI 1.0 or no version, the run's
message carries it as the renderer's capabilities, and the entry is not added
to the model's grounding. Without it, the run has no renderer: the model is
not offered `ui.render` and nothing is painted.

A surface the run's work paints — `ui.render`, a `ui` step, a gate asked as
a form — streams as an `ACTIVITY_SNAPSHOT` whose `messageId` is
`a2ui-surface-<surfaceId>`, `activityType` `a2ui-surface`, `replace: true`,
and `content: {a2ui_operations: [...]}`: the whole surface as it stands, in
one `createSurface`, so a later snapshot replaces it in place.

The user's action arrives on the next run as
`forwardedProps.a2uiAction.userAction`. When a gate open on the thread waits
on its surface, the action answers it — the whole action for a `ui` step's
`await: action`, its `context` for a question asked as a form, held to the
gate's schema — and the run tells the work that follows. Otherwise the action
is the run's new message, said to the model as `A2UI user action:` and the
action as JSON. The run's caller must be one the gate takes, as for any
answer.

Where the middleware defines nothing, `forwardedProps` carries A2UI's own
objects under the names A2A metadata uses: `a2uiRendererCapabilities` (inline
catalogs included, beside the context entry's catalog),
`a2uiRendererDataModel` (sent with every message of the run; a malformed one
is a `400`), and `a2uiCallAgentFunction` (a `callAgentFunction` body or a
list). An agent function's answer streams as an `ACTIVITY_SNAPSHOT` of type
`a2ui-surface` whose `messageId` is `a2ui-function-<functionCallId>` and
whose `a2ui_operations` is the `agentFunctionResponse`
([A2UI over AG-UI](a2ui.md#over-ag-ui)).

## Refusals

A request the door refuses gets an HTTP error and a JSON body, never a
stream: the run did not start.

| Status | When |
|---|---|
| `400` | the body is not a valid `RunAgentInput` (a required member missing, a member of the wrong type, a `null` where a value is omitted, an unknown `resume` status), a resolved entry without a payload, a `protocolVersion` of another major version, a new message with no text, a frontend tool agentd cannot offer under its name, or a run that continues the thread without answering its pending frontend calls |
| `401` | no credential, or one the listener does not accept (with the `WWW-Authenticate` challenge `POST /` sends) |
| `403` | the caller may not send messages, or the routed workflow or the conversation is beyond its grants or its token's scopes |
| `404` | the door is not enabled |
| `415` | the body is not `application/json` |
| `429` | the caller's rate or the source's failed sign-ins are spent |

Once the stream is open, a failure is `RUN_ERROR`. A member of the input
agentd does not recognise is stripped and logged (`a2a.agui.input.stripped`), not
refused.

## Next steps

- [Human in the loop](human-in-the-loop.md): who is asked, and the gate's
  schema.
- [The A2A channel](a2a.md): principals, tokens, CORS.
- [Node registry: `a2a`](node-registry.md#a2a): `match` and its inputs.
- [A2UI surfaces](a2ui.md): forms and cards the agent shows, and the actions
  that come back.
