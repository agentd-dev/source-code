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

A catalog file is an A2UI catalog definition: a `catalogId`,
`protocolVersion: "1.0"` (A2UI reads a catalog without one as 0.9, which
agentd does not speak), and its `components` (and `functions`). Its
`allowedParents` and `allowedChildren` are enforced, and its `instructions`
are given to the model with the `ui.render` tool. A file that is not a
catalog, that names another version, or whose `catalogId` agentd already
holds refuses the configuration.

`a2ui.catalogs` is operator-only, because it names files on the host and its
instructions become text the model reads: a served instruction document
cannot set it. It reloads: a reload reads the files again, and one that no
longer loads refuses the reload. agentd does not accept inline catalogs from
a renderer (`acceptsInlineCatalogs: false`).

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
renderer that takes a catalog agentd holds. Its description then lists those
catalogs' components and carries their instructions. It takes `messages` (the
A2UI messages, in order) and an optional `text` said with the surface.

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
catalog by default) and `text` (said with it). Values come from the run with
agentd's `{{ }}` templates. A surface with no templates in it is checked
when the workflow loads; the rest is checked when the step paints.

With `await: action`, the step waits the way a `human` step does, until an
action on that surface arrives from someone allowed to answer, and its
output is the action: `{name, surfaceId, sourceComponentId, timestamp,
context}`. `to` and `timeout` work as for `human`. Without it the step paints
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
data?, catalog?}`: the same question, shown as a form to a renderer that takes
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

A renderer's `callAgentFunction` is answered at once with an
`agentFunctionResponse` whose error is `UNKNOWN_FUNCTION`: agentd defines no
agent functions. Renderer errors and function responses reach the model as
what the renderer said. agentd never sets `sendDataModel`; a surface's values
reach it through an action's `context`.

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
component, and a button whose checks fail sends nothing. The TUI shows an
unknown function as a marker and fails a check that holds one, and prints
an `openUrl` URL (http or https only) instead of opening it. Both send a
button's action back on the task that painted the surface, or in the
conversation once that task has ended. A question asked with `ui:` shows its
form; the TUI's `Ctrl-F` switches to its Structured Input choices, and a
question without a form keeps them.

The web UI's page loads images, video and audio from its own origin only.
Whoever serves it may name the https origins A2UI media can come from:
`agentd-ui --media-origins …` or `AGENTD_UI_MEDIA_ORIGINS`
([`agentd-ui`](interface.md#agentd-ui)), and the same variable for the
hosted image ([Hosting the UI](hosting-the-ui.md#serve-it)).

## Security

- agentd validates everything it sends and fetches nothing: no catalog, no
  image, no URL.
- Everything a renderer sends — actions, their `context`, renderer errors —
  is the caller's input, with the caller's principal, and is said to the
  model as the user's input. None of it can widen tools, grants or
  configuration.
- An action answers a gate only for a principal allowed to answer it (the
  rules of [human gates](human-in-the-loop.md)); a surface belongs to the
  task, run or gate that painted it.
- No judge acts on a surface for a person: a `ui` step's `await: action`
  ignores `agent.approval: auto|accept`, and with no one to ask it fails
  rather than take `ask_human_fallback: auto`.

## Limits

- The surfaces agentd painted are held in memory, per conversation (at most
  64 at once). After a restart a surface is painted anew; a gate the restart
  rebuilds is still answered by an action on its surface.
- Inline catalogs, agent-side functions and A2UI before 1.0 are not
  supported.

## Telemetry

| Line | Level | When |
|---|---|---|
| `a2ui.painted` | info | a surface was painted (by `ui.render` or a `ui` step) |
| `a2ui.refused` | info / warn | a surface failed validation and was not sent; `errors` holds the A2UI errors |
| `a2ui.unpainted` | info | a `ui` step had no caller with a renderer that takes its catalog |

## Next steps

- [Drive agentd from an AG-UI frontend](ag-ui.md)
- [A2A extensions](a2a-extensions.md#a2ui)
- [Human in the loop](human-in-the-loop.md)
- [Node registry: `ui`](node-registry.md#ui)
