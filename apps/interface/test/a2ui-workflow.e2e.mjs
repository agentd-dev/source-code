// SPDX-License-Identifier: AGPL-3.0-only
// LIVE end-to-end (RFC 0059 §5.4): a workflow's `ui` step paints a surface
// with catalog functions and `@checks` on a real agentd daemon, and both of
// agentd's clients draw it from what the daemon sent — the TUI's text
// renderer and the official renderer core the web UI draws with — with the
// same text and the same blocked button. Once the person fills the form in,
// the TUI's action answers the step and the run finishes on it.
//
// Gated like live.e2e.mjs: AGENTD_E2E_BIN names an agentd built with
// `--features a2a,internal-mocks`.
//   AGENTD_E2E_BIN=../../target/debug/agentd node --test test/a2ui-workflow.e2e.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { MessageProcessor } from '@a2ui/web_core';
import { basicCatalog } from '@a2ui/web_core/catalogs/basic/v1';
import { ComponentContext, GenericBinder } from '@a2ui/web_core/resolution';
import { AgentdClient, TEXT_COMPONENTS, actionTarget, createMessage, edit, focusables, openSession, press, renderSurface, setModal, slide, surfacesOf, switchTab, toggleCheck, typeDate } from '../dist/client/index.js';

const BIN = process.env.AGENTD_E2E_BIN;
const skip = !BIN && !process.env.CI ? 'set AGENTD_E2E_BIN to an agentd built with a2a,internal-mocks' : false;

function freePort() {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

const connects = (port) =>
  new Promise((resolve) => {
    const s = net.connect(port, '127.0.0.1');
    s.once('connect', () => (s.destroy(), resolve(true)));
    s.once('error', () => resolve(false));
  });

async function until(fn, ms, what) {
  const deadline = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > deadline) throw new Error(`timeout waiting for ${typeof what === 'function' ? what() : what}`);
    await new Promise((r) => setTimeout(r, 50));
  }
}

const readOr = (p) => {
  try {
    return readFileSync(p, 'utf8');
  } catch {
    return '';
  }
};

// The surface, as the workflow author writes it: a greeting built with
// formatString and the formatting functions, two checked inputs, and a button
// held back by a check over both. In a configuration file `\${…}` is an
// environment reference, so formatString's own `\${` is written `$\${`.
const WORKFLOW = `
workflows:
  - name: signup
    steps:
      start: {kind: manual}
      form:
        kind: ui
        depends_on: [start]
        surface: signup-form
        text: Sign up
        await: action
        components:
          - {id: root, component: Column, children: [hi, mail, terms, send]}
          - id: hi
            component: Text
            text: {"@call": formatString, args: {value: "Hello $\${/name}, $\${formatCurrency(value:$\${/due}, currency:'EUR')} due $\${formatDate(value:$\${/when}, format:'MMM d, yyyy')}"}}
          - id: mail
            component: TextField
            label: Email
            value: {"@path": /email}
            "@checks": [{condition: {"@call": email, args: {value: {"@path": /email}}}}]
          - id: terms
            component: CheckBox
            label: I agree
            value: {"@path": /agree}
            "@checks": [{condition: {"@path": /agree}, message: Please agree.}]
          - id: send
            component: Button
            child: send_t
            action: {event: {name: signup, context: {email: {"@path": /email}}}}
            "@checks":
              - condition: {"@call": and, args: {values: [{"@call": email, args: {value: {"@path": /email}}}, {"@path": /agree}]}}
                message: Fill in the form first.
          - {id: send_t, component: Text, text: Sign up}
        data: {name: Ada, due: 12.5, when: "2026-01-16", email: ada, agree: false}
      done: {kind: finish, depends_on: [form], output: "signed up {{ steps.form.output.context.email }}"}
  - name: invite
    steps:
      start: {kind: manual}
      ask:
        kind: human
        depends_on: [start]
        question: Who should we invite?
        schema: {type: object, properties: {email: {type: string}}, required: [email]}
        ui:
          surface: invite-form
          components:
            - {id: root, component: Column, children: [count, mail, ok]}
            - id: count
              component: Text
              text: {"@call": pluralize, args: {value: {"@path": /seats}, one: One seat left, other: Some seats left}}
            - id: mail
              component: TextField
              label: Email
              value: {"@path": /email}
              "@checks": [{condition: {"@call": required, args: {value: {"@path": /email}}}}]
            - id: ok
              component: Button
              child: ok_t
              action: {event: {name: submit, context: {email: {"@path": /email}}}}
              "@checks": [{condition: {"@call": email, args: {value: {"@path": /email}}}, message: "An email address, please."}]
            - {id: ok_t, component: Text, text: Invite}
          data: {seats: 1, email: ""}
      done: {kind: finish, depends_on: [ask], output: "invited {{ steps.ask.output.email }}"}
  - name: booking
    steps:
      start: {kind: manual}
      form:
        kind: ui
        depends_on: [start]
        surface: booking-form
        text: Book a table
        await: action
        components:
          - {id: root, component: Column, children: [pic, head, rule, tabs, more, book]}
          - {id: pic, component: Image, url: "https://example.com/room.png", description: The room}
          - {id: head, component: Row, children: [ic, title]}
          - {id: ic, component: Icon, name: event}
          - {id: title, component: Text, text: Your table}
          - {id: rule, component: Divider}
          - {id: tabs, component: Tabs, tabs: [{title: When, child: day}, {title: Guests, child: guests}]}
          - id: day
            component: DateTimeInput
            label: Day
            value: {"@path": /day}
            "@checks": [{condition: {"@call": required, args: {value: {"@path": /day}}}, message: Pick a day.}]
          - {id: guests, component: Slider, label: Guests, min: 1, max: 8, value: {"@path": /guests}}
          - {id: more, component: Modal, trigger: more_t, content: note}
          - {id: more_t, component: Text, text: Add a note}
          - {id: note, component: TextField, label: Note, value: {"@path": /note}}
          - id: book
            component: Button
            child: book_t
            action: {event: {name: book, context: {day: {"@path": /day}, guests: {"@path": /guests}, note: {"@path": /note}}}}
            "@checks": [{condition: {"@call": required, args: {value: {"@path": /day}}}, message: Pick a day first.}]
          - {id: book_t, component: Text, text: Book}
        data: {day: "", guests: 2, note: ""}
      done: {kind: finish, depends_on: [form], output: "booked {{ steps.form.output.context.day }} for {{ steps.form.output.context.guests }}"}
`;

/** What the official renderer (the web UI's) resolves component `id` of `surface` to. */
function webProps(surface, id) {
  const p = new MessageProcessor([basicCatalog], () => {}, {});
  p.processMessages([createMessage(surface)]);
  const web = p.model.getSurface(surface.id);
  const comp = web.componentsModel.get(id);
  const b = new GenericBinder(new ComponentContext(web, id), basicCatalog.components.get(comp.type).schema);
  try {
    return b.snapshot;
  } finally {
    b.dispose();
  }
}

/** A daemon running WORKFLOW, and a client signed in to it as the operator. */
async function daemon(t) {
  const dir = mkdtempSync(join(tmpdir(), 'agentd-live-a2ui-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const playbook = join(dir, 'playbook.json');
  writeFileSync(playbook, JSON.stringify({ turns: [{ content: 'ok' }] }));
  const port = await freePort();
  const TOKEN = `live-a2ui-${process.pid}-${Date.now()}`;
  const cfg = join(dir, 'agentd.yaml');
  writeFileSync(
    cfg,
    [
      'agent:',
      '  name: live-a2ui',
      '  instruction: You are a test agent.',
      '  preflight: never',
      'intelligence:',
      `  endpoints: "mock:file:${playbook}"`,
      '  model: mock',
      'store:',
      '  kind: memory',
      'a2a:',
      `  listen: http://127.0.0.1:${port}`,
      '  bearer: "{{secret:AGENTD_LIVE_A2UI}}"',
      'lifecycle:',
      '  run_until: drained',
      '  drain_timeout: 2s',
      WORKFLOW,
    ].join('\n'),
  );
  const log = join(dir, 'daemon.log');
  const child = spawn(BIN, ['--config', cfg], { stdio: ['ignore', 'ignore', openSync(log, 'w')], env: { ...process.env, AGENTD_LIVE_A2UI: TOKEN } });
  const exited = new Promise((resolve) => child.once('exit', resolve));
  t.after(async () => {
    child.kill('SIGTERM');
    const done = await Promise.race([exited.then(() => true), new Promise((r) => setTimeout(() => r(false), 5000))]);
    if (!done) child.kill('SIGKILL');
  });
  await until(() => connects(port), 20000, () => `the listener (${readOr(log)})`);
  const s = await openSession(`http://127.0.0.1:${port}`, { credential: { token: TOKEN } });
  return { client: new AgentdClient(s.ep, s.caps), log };
}

/** Run `workflow` and wait for its task to ask with a surface. */
async function asked(client, log, workflow) {
  const started = await client.workflowRun(workflow);
  assert.ok(started.task?.id, 'the run has a task');
  return until(
    async () => {
      const task = await client.getTask(started.task.id);
      return task?.state === 'TASK_STATE_INPUT_REQUIRED' && (task.a2ui?.length ?? 0) > 0 ? task : null;
    },
    20000,
    () => `the form (${readOr(log).slice(-2000)})`,
  );
}

/** Wait for task `id` to complete. */
function completed(client, log, id) {
  return until(
    async () => {
      const task = await client.getTask(id);
      return task?.state === 'TASK_STATE_COMPLETED' ? task : null;
    },
    20000,
    () => `the run to finish (${readOr(log).slice(-2000)})`,
  );
}

test('live: a workflow ui step with functions and checks, drawn by both clients, answered by the TUI', { skip }, async (t) => {
  const { client, log } = await daemon(t);
  // `/signup`, as either client runs it: the run's task asks with the form.
  const task = await asked(client, log, 'signup');
  const tasks = new Map([[task.id, task]]);
  const [surface] = surfacesOf(tasks.values(), task.contextId);
  assert.equal(surface?.id, 'signup-form');

  // The TUI's text renderer: functions evaluated, failed checks under their inputs.
  const text = renderSurface(surface).map((l) => l.text).join('\n');
  assert.match(text, /Hello Ada, €12\.50 due Jan 16, 2026/);
  assert.match(text, /Email: ada\n {4}✗ Please enter a valid email address/);
  assert.match(text, /\[ \] I agree\n {4}✗ Please agree\./);
  assert.match(text, /\[ Sign up \]\n {4}✗ Fill in the form first\./);
  // The web UI's renderer reads the same surface the same way.
  assert.equal(webProps(surface, 'hi').text, 'Hello Ada, €12.50 due Jan 16, 2026');
  assert.equal(webProps(surface, 'send').isValid, false);
  assert.deepEqual(webProps(surface, 'terms').validationErrors, ['Please agree.']);

  // The button is held back until the form passes its checks…
  const [mail, terms, send] = focusables(surface);
  assert.deepEqual(press(surface, new Map(), send), { kind: 'blocked', errors: ['Fill in the form first.'] });
  let edits = edit(new Map(), surface, mail, 'ada@example.com');
  assert.equal(press(surface, edits, send).kind, 'blocked', 'still not agreed');
  edits = toggleCheck(edits, surface, terms);
  assert.doesNotMatch(renderSurface(surface, { edits }).map((l) => l.text).join('\n'), /✗/);

  // …then its action answers the step, and the run finishes on it.
  const p = press(surface, edits, send);
  assert.equal(p.kind, 'action');
  assert.deepEqual(p.action.action.context, { email: 'ada@example.com' });
  const to = actionTarget(surface, tasks);
  assert.deepEqual(to, { taskId: task.id }, 'the action goes to the waiting run');
  await client.act(p.action, to);
  const done = await completed(client, log, task.id);
  assert.match(JSON.stringify(done), /signed up ada@example\.com/);
});

test('live: a human step asked with ui: checks its form in the client, and the action\'s context answers it', { skip }, async (t) => {
  const { client, log } = await daemon(t);
  const task = await asked(client, log, 'invite');
  const tasks = new Map([[task.id, task]]);
  const [surface] = surfacesOf(tasks.values(), task.contextId);
  assert.equal(surface?.id, 'invite-form');
  assert.equal(task.inputRequest?.schema?.type, 'object', 'Structured Input stays beside the form');

  const text = renderSurface(surface).map((l) => l.text).join('\n');
  assert.match(text, /^One seat left$/m);
  assert.match(text, /✗ This field is required\./);
  assert.match(text, /✗ An email address, please\./);
  assert.deepEqual(webProps(surface, 'ok').validationErrors, ['An email address, please.']);

  const [mail, ok] = focusables(surface);
  assert.equal(press(surface, new Map(), ok).kind, 'blocked');
  const edits = edit(new Map(), surface, mail, 'grace@example.com');
  const p = press(surface, edits, ok);
  assert.equal(p.kind, 'action');
  await client.act(p.action, actionTarget(surface, tasks));
  const done = await completed(client, log, task.id);
  assert.match(JSON.stringify(done), /invited grace@example\.com/);
});

test('live: every basic catalog component a ui step paints is drawn and bound in the TUI, and agrees with the web renderer', { skip }, async (t) => {
  const { client, log } = await daemon(t);
  const task = await asked(client, log, 'booking');
  const tasks = new Map([[task.id, task]]);
  const [surface] = surfacesOf(tasks.values(), task.contextId);
  assert.equal(surface?.id, 'booking-form');
  const text = renderSurface(surface).map((l) => l.text).join('\n');
  for (const name of TEXT_COMPONENTS) assert.ok(!text.includes(`[${name}]`), `${name}:\n${text}`);
  assert.match(text, /▣ Image: The room · https:\/\/example\.com\/room\.png/);
  assert.match(text, /▦ {2}Your table/);
  assert.match(text, /\[When\] │ {2}Guests/);
  assert.match(text, /Day: YYYY-MM-DD\n {6}✗ Pick a day\./);
  assert.deepEqual(webProps(surface, 'day').validationErrors, ['Pick a day.']);
  assert.equal(webProps(surface, 'book').isValid, false);

  let edits = new Map();
  const find = (id) => focusables(surface, edits).find((f) => f.id === id);
  assert.equal(press(surface, edits, find('book')).kind, 'blocked');
  edits = typeDate(edits, surface, find('day'), '2026-03-07');
  edits = switchTab(edits, surface, find('tabs'), 1);
  edits = slide(slide(edits, surface, find('guests'), 1), surface, find('guests'), 1);
  edits = setModal(edits, surface, 'more', true);
  edits = edit(edits, surface, find('note'), 'by the window');
  edits = setModal(edits, surface, 'more', false);
  const p = press(surface, edits, find('book'));
  assert.equal(p.kind, 'action');
  assert.deepEqual(p.action.action.context, { day: '2026-03-07', guests: 4, note: 'by the window' });
  await client.act(p.action, actionTarget(surface, tasks));
  const done = await completed(client, log, task.id);
  assert.match(JSON.stringify(done), /booked 2026-03-07 for 4/);
});
