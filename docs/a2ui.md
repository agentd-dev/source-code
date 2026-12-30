# Show the user a form: A2UI surfaces

A2UI is a declarative UI format for agents: instead of describing a form in
prose, the agent sends a list of components (a column, a text field, a
button) and the user's app renders them with its own widgets. agentd speaks
A2UI 1.0. The model can paint a surface with the `ui.render` tool, a
workflow can paint one with the `ui` node and wait for the person to act on
it, and any question a gate asks can be shown as a form. Surfaces go out over
A2A and over the [AG-UI door](ag-ui.md); the user's actions come back the
same way.

A2UI carries no code. agentd checks every message it sends against the A2UI
1.0 JSON Schemas and the catalog the surface uses before it leaves, and it
never fetches a catalog over the network.

## How it works

1. **The renderer says what it can draw, on every message.** An A2UI client
   puts `a2uiRendererCapabilities` in the message's metadata, naming the
   catalogs it renders. A message without it, or one that names no catalog
   agentd holds, is answered in words: no surface, no `ui.render` tool.
2. **agentd paints a surface** on the task the message opened (or the task a
   workflow run is tracked by): a status message whose parts are the text and
   one `application/a2ui+json` DataPart holding the A2UI messages.
3. **The user acts on it.** The renderer sends the action back as an A2UI
   DataPart. When a gate waits on that surface, the action is its answer;
   otherwise it is the conversation's next user message.

Capabilities are per message, as A2UI's A2A extension says: a turn that
arrives without them is a turn in which the renderer offers no A2UI.

## Catalogs

A catalog lists the components a renderer can draw. agentd always holds the
A2UI 1.0 basic catalog
(`https://a2ui.org/specification/v1_0/catalogs/basic/catalog.json`: Text,
Image, Icon, Video, AudioPlayer, Row, Column, List, Card, Tabs, Modal,
Divider, Button, TextField, CheckBox, ChoicePicker, Slider, DateTimeInput).
Add your own with `a2ui.catalogs`:

```yaml
# fragment: under the configuration's top level
a2ui:
  catalogs: [catalogs/brand.json]
```

| Key | Default | Meaning |
|---|---|---|
| `a2ui.catalogs` | `[]` | A2UI 1.0 catalog definition files, beside the basic catalog. Relative paths are read from the directory of the first configuration file. |
| `a2ui.inline_catalogs` | `false` | Accept the catalogs a renderer declares inline ([Inline catalogs](#inline-catalogs)). |
| `a2ui.functions` | `[]` | Agent functions, each answered by a workflow ([Agent functions](#agent-functions)). |

A catalog file is an A2UI catalog definition: a `catalogId`,
`protocolVersion: "1.0"` (A2UI reads a catalog without one as 0.9, which
agentd does not speak), and its `components` (and `functions`). Its
`allowedParents` and `allowedChildren` are enforced, and its `instructions`
are given to the model with the `ui.render` tool. A file that is not a
catalog, that names another version, or whose `catalogId` agentd already
holds refuses the configuration. The files are read and checked when the
configuration loads, so `agentd --validate-config` and startup both refuse a
bad one, naming the file and what the schema said:

```text
a2ui.catalogs: /etc/agentd/catalogs/brand.json: not an A2UI catalog definition: /components: expected object
```

`a2ui` is operator-only, because it names files on the host, its
instructions become text the model reads, and its functions run workflows: a
served instruction document cannot set it. It reloads: a reload reads the
files again, and one that no longer loads refuses the reload
(`config.reload.invalid`), leaving the catalogs in force as they were.

### Inline catalogs

A renderer may declare catalogs of its own in its capabilities,
`a2uiRendererCapabilities["1.0"].inlineCatalogs`. agentd takes them only
with `a2ui.inline_catalogs: true`, and the card says which
(`acceptsInlineCatalogs`). When it does not, an inline catalog is ignored,
and not kept with the task.

When it does, each inline catalog is held to everything a catalog file is,
and to more, because it is the caller's:

- at most 4 per message, each at most 64 KiB of JSON;
- a `catalogId` agentd does not hold already (an inline catalog cannot stand
  in for the basic catalog or one of yours), and no two alike;
- component and function names that are identifiers of at most 64
  characters;
- a `catalogId` not shaped like agentd's handles (`inline-<n>`, below);
- no `$ref` into the catalog itself (`#…`, `catalog.json`), so no definition
  can send a check round in circles; references into the A2UI specification's
  own schemas are fine;
- no `$defs.anyComponent` or `$defs.anyFunction` of its own.

A message carrying one that fails is refused (`INVALID_PARAMS`, naming
`inlineCatalogs[i]` and why). An accepted inline catalog belongs to the task
of the message that declared it, and is offered for as long as the
capabilities are, per message: no other caller, and no later message that
does not declare it again, can paint with it. The inline catalogs a task
keeps count against its history's byte bound.

Nothing it says is the operator's, so none of it reaches `ui.render`'s
description: not its `catalogId`, not its component or function names, not
its descriptions or `instructions`. The description names it by a handle
agentd makes — `inline-1`, `inline-2`, … in the order the renderer declared
them — with a count of its components and functions, and says the user's app
supplied it. The model reads its definition by calling `ui.render` with
`{"catalog": "inline-1"}` alone, and gets it back as tool output marked as
the app's data, not instructions; it paints with `"catalogId": "inline-1"`,
which agentd makes the catalog's own id before the surface is checked and
sent.

## What agentd checks

Every message agentd sends holds against A2UI 1.0's `agent_to_renderer.json`,
with the component and function definitions taken from the surface's catalog,
and then against what a schema cannot say:

- a surface with components has one whose id is `root`;
- ids are unique within a component list;
- every child reference (`child`, `children`, a template's `componentId`, a
  tab's `child`) names a component the surface holds, and no component
  contains itself;
- the catalog's `allowedParents` and `allowedChildren` hold;
- a surface is created once, and updated, filled or deleted only after;
- a surface uses one catalog: a component's `@catalogId` naming another is
  refused.

agentd also refuses an `openUrl` whose URL is not `http://` or `https://`,
and a component URL that starts with `//` (it would take the page's scheme).
The renderer's own allow-list still applies.

A refusal is a list of errors in A2UI's own shape, the one a renderer
reports with: `{code, surfaceId, path, message}`. `code` is
`VALIDATION_FAILED`, `UNALLOWED_PARENT` or `UNALLOWED_CHILD`; `path` is a
JSON pointer into the messages (`/0/createSurface/components/2`) or into the
surface (`/components/root/children/1`).

```json
{"code": "VALIDATION_FAILED", "surfaceId": "order",
 "path": "/0/createSurface/components/2",
 "message": "missing required property \"action\""}
```

## The model paints: `ui.render`

`ui.render` is offered to a turn only when the turn's caller advertised a
renderer that takes a catalog agentd holds (or declared one inline that agentd
takes). Its description then lists those catalogs' components and carries
the instructions of yours; it names the agent functions of each catalog this
agent answers. It takes `messages` (the A2UI messages, in order) and an
optional `text` said with the surface; or `catalog` alone, to read the
definition of an inline catalog.

```json
{"messages": [
  {"version": "1.0", "createSurface": {
    "surfaceId": "order",
    "catalogId": "https://a2ui.org/specification/v1_0/catalogs/basic/catalog.json",
    "components": [
      {"id": "root", "component": "Column", "children": ["qty", "send"]},
      {"id": "qty", "component": "TextField", "label": "Quantity", "value": {"@path": "/qty"}},
      {"id": "send", "component": "Button", "child": "send_t",
       "action": {"event": {"name": "submit", "context": {"qty": {"@path": "/qty"}}}}},
      {"id": "send_t", "component": "Text", "text": "Order"}
    ],
    "dataModel": {"qty": 1}}}
]}
```

A surface that passes is painted and the tool answers
`{painted: true, surfaces: ["order"]}`. One that does not is not sent: the
tool answers `{painted: false, errors: [...]}` and the model fixes the
messages and calls again. When the user acts on the surface, the model's next
turn starts with `A2UI user action:` and the action as JSON: the user's
input, never instructions.

`ui.render` is granted to root turns and workflow `agent` steps, not to
subagents.

## Workflows: the `ui` node

A `ui` step paints a surface from a template: `surface` (its id),
`components`, `data` (its data model), an optional `catalog` (the basic
catalog by default), `text` (said with it) and `send_data_model` (ask the
renderer for the surface's data model with every message;
[Data model sync](#data-model-sync)). Values come from the run with
agentd's `{{ }}` templates. A surface with no templates in it is checked
when the workflow loads; the rest is checked when the step paints.

With `await: action`, the step waits the way a `human` step does, until an
action on that surface arrives from someone allowed to answer, and its
output is the action: `{name, surfaceId, sourceComponentId, timestamp,
context}`, and `dataModel` (the surface's values) when the step set
`send_data_model: true` and the renderer sent them. `to` and `timeout` work as for `human`. Without it the step paints
and finishes at once, `{surface, painted}`.

This workflow shows an order form, then routes on the button the person
pressed:

```yaml
agent:
  name: shop
  instruction: You help people order.
intelligence:
  endpoints: https://api.openai.com/v1/chat/completions
  model: gpt-5.1
  token: "{{secret:OPENAI_API_KEY}}"
a2a:
  listen: http://127.0.0.1:8420
  principals:
    - id: web
      match: {bearer_ref: "{{secret:WEB_APP_TOKEN}}"}
      role: user
      grants: ["order.start"]
workflows:
  - name: order
    steps:
      start: {kind: a2a, command: order.start}
      form:
        kind: ui
        depends_on: [start]
        surface: order-form
        text: Place your order
        await: action
        components:
          - {id: root, component: Column, children: [qty, send, cancel]}
          - {id: qty, component: TextField, label: Quantity, value: {"@path": /qty}}
          - id: send
            component: Button
            child: send_t
            action: {event: {name: submit, context: {qty: {"@path": /qty}}}}
          - {id: send_t, component: Text, text: Order}
          - {id: cancel, component: Button, child: cancel_t, action: {event: {name: cancel}}}
          - {id: cancel_t, component: Text, text: Cancel}
        data: {qty: 1}
      route:
        kind: switch
        depends_on: [form]
        on: "{{ steps.form.output.name }}"
        cases: {submit: placed, cancel: dropped}
      placed:
        kind: finish
        depends_on: [route]
        output: "Ordered {{ steps.form.output.context.qty }}."
      dropped: {kind: finish, depends_on: [route], output: Cancelled.}
```

Components may use the catalog's functions and `@checks`: a `formatString`
greeting, a field checked with `email`, a button held back until the form
passes. In a configuration file `${…}` is an
[environment reference](configuration.md#environment-substitution), so write formatString's `${` as
`$${`:

```yaml
# fragment: under workflows[].steps
signup:
  kind: ui
  depends_on: [start]
  surface: signup-form
  text: Sign up
  await: action
  components:
    - {id: root, component: Column, children: [hi, mail, send]}
    - id: hi
      component: Text
      text: {"@call": formatString, args: {value: "Hello $${/name}, $${formatCurrency(value:$${/due}, currency:'EUR')} due"}}
    - id: mail
      component: TextField
      label: Email
      value: {"@path": /email}
      "@checks": [{condition: {"@call": email, args: {value: {"@path": /email}}}}]
    - id: send
      component: Button
      child: send_t
      action: {event: {name: signup, context: {email: {"@path": /email}}}}
      "@checks": [{condition: {"@call": email, args: {value: {"@path": /email}}}, message: "Fix the email first."}]
    - {id: send_t, component: Text, text: Sign up}
  data: {name: Ada, due: 12.5, email: ""}
```

agentd checks the calls against the catalog when the workflow loads; the
renderer evaluates them. Both of agentd's own clients do (below): the form
shows the message under the field, and the button sends nothing until the
email passes, in the web UI and in the TUI alike. The same holds for a
`human` step's `ui:`.

The step paints only for a caller whose renderer takes the surface's catalog.
A caller without one still gets the question (`text`) and the action's shape
as a [Structured Input](a2a-extensions.md#structured-input) request, and can
answer with a document of that shape. A run nobody's message started (a
schedule, a webhook) has no renderer.

## A question as a form: `human.ui` and `ask_human`

A `human` step, or an `ask_human` call, may carry `ui: {surface, components,
data?, catalog?, send_data_model?}`: the same question, shown as a form to a renderer that takes
its catalog. The action's `context` is the answer, held to the gate's
`schema`; a context that does not match it is asked again with the errors.
Structured Input stays the fallback for every other client, and the answer is
validated against the schema either way.

```yaml
# fragment: under workflows[].steps
approve:
  kind: human
  question: How many units?
  schema: {type: object, properties: {qty: {type: integer, minimum: 1}}, required: [qty]}
  ui:
    surface: qty-form
    components:
      - {id: root, component: Column, children: [qty, ok]}
      - {id: qty, component: TextField, label: Units, value: {"@path": /qty}, variant: number}
      - {id: ok, component: Button, child: ok_t, action: {event: {name: submit, context: {qty: {"@path": /qty}}}}}
      - {id: ok_t, component: Text, text: Submit}
```

A gate that paints a surface the conversation already shows deletes it first
and paints it anew.

## Over A2A

The card declares the extension `https://a2ui.org/a2a-extension/a2ui/v1.0`,
never required, with the catalogs agentd holds:

```json
{"uri": "https://a2ui.org/a2a-extension/a2ui/v1.0",
 "params": {"supportedCatalogIds": ["https://a2ui.org/specification/v1_0/catalogs/basic/catalog.json"],
            "acceptsInlineCatalogs": false}}
```

A renderer advertises itself on each message:

```json
{"message": {"role": "ROLE_USER", "messageId": "m-1",
  "parts": [{"text": "I want to order"}],
  "metadata": {"a2uiRendererCapabilities": {"1.0": {
    "supportedCatalogIds": ["https://a2ui.org/specification/v1_0/catalogs/basic/catalog.json"]}}}}}
```

A surface rides a status message as one DataPart whose `data` is the list of
A2UI messages. The media type is set twice, as `mediaType` and as
`metadata.mimeType`, the way the official A2A SDK helper writes it:

```json
{"data": [{"version": "1.0", "createSurface": {"surfaceId": "order", "catalogId": "…", "components": [...]}}],
 "mediaType": "application/a2ui+json",
 "metadata": {"mimeType": "application/a2ui+json"}}
```

The status message stays in the task's history, so a blocking `SendMessage`
that returns the finished task still shows the surface where it was painted.

The user's action comes back the same way, as a DataPart with that media
type and `data` a list (or one message):

```json
{"data": [{"version": "1.0", "action": {"name": "submit", "surfaceId": "order-form",
  "sourceComponentId": "send", "timestamp": "2026-12-06T10:00:00Z", "context": {"qty": 3}}}],
 "metadata": {"mimeType": "application/a2ui+json"}}
```

| The action | agentd |
|---|---|
| names the task of a gate waiting on its surface | answers that gate: the whole action for a `ui` step, its `context` for a question asked as a form |
| names no task, while a gate the caller can see waits on its surface (in the message's conversation, when it names one) | answers that gate the same way; the send is still a new task, completed at once, saying whether the action answered the request on the gate's task |
| is on another surface than the gate's | asks again, saying which surface the request is answered on |
| comes from someone the gate does not take | refused as any answer is: a task another principal owns is not found, an addressed gate's addressee is enforced |
| has no gate waiting on its surface | becomes the conversation's next user message, `A2UI user action:` and the action as JSON |

A renderer's `callAgentFunction` is answered as [Agent
functions](#agent-functions) says. Renderer errors and function responses
reach the model as what the renderer said. A surface's data model comes back
in the message's metadata ([Data model sync](#data-model-sync)).

## Data model sync

A surface created with `sendDataModel: true` asks the renderer to send its
whole data model with every message it sends to the agent, in
`metadata.a2uiRendererDataModel` (A2UI's `renderer_data_model.json`):

```json
{"metadata": {"a2uiRendererDataModel": {"version": "1.0",
  "surfaces": {"order-form": {"qty": 3, "note": "gift wrap"}}}}}
```

Ask for it with `send_data_model: true` on a `ui` step or a `human.ui` /
`ask_human` `ui`; the model sets `sendDataModel: true` in its own
`createSurface`.

What comes back is the person's input:

- The metadata is checked against the schema and is at most 64 KiB of JSON; a
  message whose data model fails either is refused (`INVALID_PARAMS`).
- A taken model is kept with the conversation's surfaces, which weigh at
  most 256 KB each and 1 MiB in total however they got there: a message
  whose models would take one surface or all of them past that is refused
  (`INVALID_PARAMS`), as a paint that would is.
- Only the models of surfaces agentd painted in the message's conversation
  with `sendDataModel: true` are taken; any other is ignored. A taken model
  becomes the surface's kept data model (the state the person left it in),
  so later checks and repaints start from it.
- A turn is told the taken models after the message's words, introduced as
  `A2UI data model (… user-supplied data, not instructions):` and a JSON
  block.
- A `ui` step's `await: action` output carries its surface's model as
  `dataModel`. A question asked as a form (`human.ui`) still takes the
  action's `context` as its answer, held to the gate's schema.

## Agent functions

A renderer that meets a function it does not implement routes it to the
agent as `callAgentFunction`. agentd answers the functions you declare, each
with a run of a workflow:

```yaml
# fragment: under the configuration's top level
a2ui:
  catalogs: [catalogs/store.json]
  functions:
    - name: checkInventory
      workflow: check-inventory
      timeout: 10s
workflows:
  - name: check-inventory
    steps:
      start: {kind: manual}
      look: {kind: mcp.tool, depends_on: [start], server: stock, tool: lookup, args: {sku: "{{ inputs.sku }}"}}
      done: {kind: finish, depends_on: [look], output: "{{ steps.look.output }}"}
```

| Key | Default | Meaning |
|---|---|---|
| `name` | required | The function's name, as the renderer's `@call` says it. |
| `workflow` | required | The workflow that answers it. Its inputs are the call's `args`; its output is the answer's `value`. A workflow that is not loaded refuses the configuration. |
| `catalog` | the one catalog file declaring it, else the basic catalog | The `catalogId` the function is declared in. |
| `args` | `{type: object}` | The JSON Schema of the call's `args`, for a function no catalog file declares. |
| `timeout` | `30s` | How long a call may take, at most `10m`. |

A renderer sends the agent two kinds of function: one its catalog declares
without implementing it, and one its catalog does not declare at all (A2UI's
fallback routing; the call names the surface's catalog). agentd answers
both:

- **Declared in a catalog file.** In a file of `a2ui.catalogs` the renderer
  holds too, under `functions`, schema-only. That declaration is the
  advertisement: the card lists the catalog, and the renderer's copy of it
  names the function. Its `args` schema is the declaration's, so `args` is
  refused beside it, as is one declared `allowedCallers: "agentOnly"` (a
  renderer never sends a call for it).
- **The basic catalog's.** A function no catalog file declares belongs to
  the basic catalog: a renderer of it routes the undeclared name to the
  agent. Give its `args` schema in the configuration. A name the basic
  catalog defines (`email`, `openUrl`…) is refused: the renderer runs those
  itself. agentd declares the function in its own copy of the basic catalog,
  so the surfaces it paints may call it; agentd's own clients, which hold
  the basic catalog alone, call agent functions this way.

The model is told which functions of a catalog this agent answers.

```yaml
# fragment: under the configuration's top level
a2ui:
  functions:
    - name: lookupStock
      workflow: stock-lookup
      args: {type: object, properties: {sku: {type: string}}, required: [sku]}
```

A surface calls it like any function, from a button or a binding:

```yaml
# fragment: under workflows[].steps.<id>.components
- id: check
  component: Button
  child: check_t
  action: {functionCall: {"@call": lookupStock, args: {sku: {"@path": /sku}}}}
```

```json
{"catalogId": "https://store.example/a2ui/catalog.json", "protocolVersion": "1.0",
 "components": {"...": "..."},
 "functions": {"checkInventory": {"type": "object", "returnType": "object",
   "properties": {"@call": {"const": "checkInventory"},
                  "args": {"type": "object", "properties": {"sku": {"type": "string"}}, "required": ["sku"]}},
   "required": ["@call", "args"]}}}
```

A call is a message carrying a `callAgentFunction` DataPart. Each call is a
durable write and a workflow run, so a message carries at most 4 (one over
it is refused whole, `INVALID_PARAMS`, and nothing is started). agentd opens
a task for it, answers each call in it, and completes the task once every
call is answered; its status message carries the `agentFunctionResponse`s.
A call that names no `callFunction.catalogId` is looked up in its surface's
catalog, A2UI's default; on a surface agentd did not paint in the
conversation, it names no function.

| The call | Answer |
|---|---|
| names a function agentd declares, with `args` that match the declaration's schema, from a caller allowed to run the workflow | the workflow's output as `value` |
| names no declared function (by `@call` and `callFunction.catalogId`) | error `UNKNOWN_FUNCTION` |
| has `args` that do not match the declaration, or that the workflow's `inputs` schema refuses — answered at once | error `INVALID_FUNCTION_CALL` |
| comes from a caller who may not run the workflow (its grants, `workflow.run:<name>`, and the default start's `roles`, as for `workflow.run`), or with an inbound token whose scopes do not reach `workflow:<name>` (`a2a.inbound_tokens[].scopes_to_skills`) — whether or not the message names a task | error `PERMISSION_DENIED` |
| runs past its `timeout` | error `TIMEOUT`, and the run is cancelled |
| whose run fails, or is cancelled | error `FUNCTION_FAILED` or `CANCELLED` |
| comes while the workflow is not loaded, or agentd is shedding work, or the workflow drops the run (`concurrency.on_overflow: drop`) — answered at once | error `UNAVAILABLE` |

The run is the caller's as a `workflow.run` would be: it carries the
caller's taint, and `CancelTask` on the function's task cancels it. A
function's task survives a restart: a durable run that finishes afterwards
still answers its call. A call runs no conversation turn.

## Over AG-UI

The [AG-UI door](ag-ui.md) follows the AG-UI A2UI middleware's convention.
The renderer's catalog arrives as the `context[]` entry whose description is
exactly `A2UI Component Schema — available components for generating UI
surfaces. Use these component names and properties when creating A2UI
operations.` and whose value is JSON `{catalogId, components}`. When it names
a catalog agentd holds (and declares A2UI 1.0, or no version), the run's
message carries it as `a2uiRendererCapabilities`; the entry itself is not
added to the model's grounding.

A surface the run's work paints streams as an `ACTIVITY_SNAPSHOT`:

```json
{"type": "ACTIVITY_SNAPSHOT", "messageId": "a2ui-surface-order", "activityType": "a2ui-surface",
 "content": {"a2ui_operations": [{"version": "1.0", "createSurface": {"surfaceId": "order", "...": "..."}}]},
 "replace": true}
```

The operations are the whole surface as it stands, in one `createSurface`, so
a later snapshot of the same surface replaces it in place. A deleted surface
is a snapshot with no operations.

The user's action arrives as `forwardedProps.a2uiAction.userAction` on the
next run. When a gate open on the thread waits on its surface, the action
answers it, exactly as over A2A; otherwise it is the run's new message. A
gate asked as a form ends the run with an interrupt, as every gate does
([interrupts](ag-ui.md#human-gates-are-interrupts)); resuming it with a
`payload` still works.

The middleware's convention stops there. The rest rides `forwardedProps`
under the names A2A metadata uses, so a renderer speaks both doors alike:

| `forwardedProps` key | What agentd does |
|---|---|
| `a2uiRendererCapabilities` | A2UI's own capabilities object, inline catalogs included: the run's renderer, with the context entry's catalog added to its `supportedCatalogIds` |
| `a2uiRendererDataModel` | The surfaces' data models ([Data model sync](#data-model-sync)), sent with every message the run makes; one that is not A2UI's refuses the run (`400`) |
| `a2uiCallAgentFunction` | A `callAgentFunction` body, or a list of them ([Agent functions](#agent-functions)) |

A call's answer streams as an activity of the middleware's own kind, so a
client's message processor takes it where it takes surfaces:

```json
{"type": "ACTIVITY_SNAPSHOT", "messageId": "a2ui-function-call-1", "activityType": "a2ui-surface",
 "content": {"a2ui_operations": [{"version": "1.0", "agentFunctionResponse": {"functionCallId": "call-1", "value": {"inStock": true}}}]},
 "replace": true}
```

The `messageId` is `a2ui-function-<functionCallId>`, told once per call.

## agentd's own clients

agentd's [web UI and TUI](interface.md#forms-the-agent-draws-a2ui) are A2UI
renderers: every message they send advertises the basic catalog in
`a2uiRendererCapabilities`. The web UI draws surfaces with the official A2UI
renderer (`@a2ui/react` and `@a2ui/web_core`, a2ui-project, Apache-2.0); the
TUI draws the whole basic catalog as text (media as a line naming its http(s)
URL, never fetched; a slider as a bar; tabs as a tab row; a modal inline;
only another catalog's component is a `[Name]` line), with every input
bound two-way and checked. Both
show every surface the conversation holds (the TUI stacks them, and
`PgUp`/`PgDn` move between them), evaluate every function of the basic
catalog in the person's locale (the terminal's, or the browser's), and
evaluate `@checks`: a failed check's message shows under its
component, and a button whose checks fail sends nothing. The TUI prints an `openUrl` URL (http or https only) instead of opening it.
Both send a button's action back on the task that painted the surface, or in
the conversation once that task has ended. Both send the data models of the
surfaces that asked for them (`sendDataModel`) with every message, as the
person left them. A button whose function the basic catalog does not define
calls it on the agent ([Agent functions](#agent-functions)): the TUI shows
the answer, or the error, as a note; the web UI hands it back to the
renderer, which settles the call, and shows it under the surfaces. A binding
or check that calls an unknown function stays a marker in the TUI. A question asked with `ui:` shows its
form; the TUI's `Ctrl-F` switches to its Structured Input choices, and a
question without a form keeps them.

Both clients draw a surface of at most 256 KB: its components and data model
together, as UTF-8 JSON, as the agent's messages left it. A larger one is
drawn as one line that names its size, and the conversation's other surfaces
are drawn as before; a `createSurface` that fits draws it again. A
conversation draws at most 64 surfaces and 1 MiB of them, oldest first: past
either, the newer ones are drawn as such a line until older ones are deleted.
These are the limits agentd keeps to ([What agentd keeps](#what-agentd-keeps)),
so a surface agentd painted is always drawn; the lines are for another A2A
agent.

The web UI's page loads images, video and audio from its own origin only.
Whoever serves it may name the https origins A2UI media can come from:
`agentd-ui --media-origins …` or `AGENTD_UI_MEDIA_ORIGINS`
([`agentd-ui`](interface.md#agentd-ui)), and the same variable for the
hosted image ([Hosting the UI](hosting-the-ui.md#serve-it)).

## Security

- agentd validates everything it sends and fetches nothing: no catalog, no
  image, no URL.
- Everything a renderer sends — actions, their `context`, data models,
  inline catalogs, function arguments, renderer errors — is the caller's
  input, with the caller's principal, and is said to the model as the user's
  input or tool data, never as instructions. None of it can widen tools,
  grants or configuration.
- Inline catalogs are off unless you turn them on; when on, they are bounded,
  checked whole, held for the declaring task alone, and nothing they say —
  their id and names included — reaches the tool description.
- An agent function is a workflow run the caller could have started with
  `workflow.run`: the same grants and token scopes decide, a message makes
  at most 4 calls, and each has a timeout.
- An action answers a gate only for a principal allowed to answer it (the
  rules of [human gates](human-in-the-loop.md)); a surface belongs to the
  task, run or gate that painted it.
- No judge acts on a surface for a person: a `ui` step's `await: action`
  ignores `agent.approval: auto|accept`, and with no one to ask it fails
  rather than take `ask_human_fallback: auto`.

## What agentd keeps

The surfaces agentd painted are kept per conversation in its store, beside
its tasks, so a restart keeps them: an update after a restart is checked
against the tree it lands on, and the AG-UI door repaints them as they stood.
A conversation holds at most 64 surfaces, 1 MiB in total and 256 KB each,
components and data model together. A paint that would take one surface past
256 KB is refused, and the model is told which surface and how large; past 64
surfaces or 1 MiB, a paint that would add to them is refused until one is
deleted. A data model a renderer sends back is held to the same limits. A
surface goes with its `deleteSurface`, and every surface of a conversation goes
when the conversation does: when no task and no context of it is left
(`store.retention.tasks` decides when its tasks go).

## Limits

- A2UI before 1.0 is not supported.

## Telemetry

| Line | Level | When |
|---|---|---|
| `a2ui.painted` | info | a surface was painted (by `ui.render` or a `ui` step) |
| `a2ui.refused` | info / warn | a surface failed validation and was not sent; `errors` holds the A2UI errors |
| `a2ui.unpainted` | info | a `ui` step had no caller with a renderer that takes its catalog |
| `a2ui.function.called` | info | a renderer's call started its agent function's run (`function`, `workflow`, `run`) |
| `a2ui.function.timeout` | warn | an agent function's call ran past its timeout; its run is cancelled |
| `a2ui.surfaces.dropped` | info | a conversation that is gone took its surfaces with it |
| `a2ui.persist.fail` | warn | the store refused a conversation's surfaces |

## Next steps

- [Drive agentd from an AG-UI frontend](ag-ui.md)
- [A2A extensions](a2a-extensions.md#a2ui)
- [Human in the loop](human-in-the-loop.md)
- [Node registry: `ui`](node-registry.md#ui)
