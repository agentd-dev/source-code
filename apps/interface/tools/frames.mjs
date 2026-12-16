// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Render real TUI frames for the documentation.
 *
 * The frames are produced by the actual App against a Mirror driven with
 * daemon-shaped events — the same harness the render tests use, and the same
 * fake agent's card (test/fake-a2a.mjs), here declaring agentd's extensions
 * the way agentd's own card does. That matters: a screenshot mocked up by hand
 * drifts from the product the moment either changes, while these are
 * regenerated from the code that ships.
 *
 *   node tools/frames.mjs > ../../docs/_generated/tui-frames.json
 */
import './_force_color.mjs';
import React from 'react';
import { render } from 'ink-testing-library';
import {
  COMMAND_EXTENSION,
  EVENTS_EXTENSION,
  INTROSPECTION_OPS,
  Mirror,
  OPS,
  TASK_ANNOTATIONS_EXTENSION,
  STRUCTURED_INPUT_EXTENSION,
  BASIC_CATALOG_ID,
  capabilitiesOf,
} from '../dist/client/index.js';
import { App } from '../dist/tui/app.js';
import { defaultCard } from '../test/fake-a2a.mjs';

const tick = (ms = 40) => new Promise((r) => setTimeout(r, ms));
const ENDPOINT = 'http://127.0.0.1:8420';
/** An RFC 3339 timestamp `s` seconds into a fixed day. */
const at = (s) => new Date(Date.UTC(2026, 8, 1, 9, 0, s)).toISOString();

/**
 * The ops that answer with a Message — the reads, as the daemon's op table
 * has them. Every other op answers with a Task.
 */
const READS = new Set([
  OPS.status,
  OPS.config,
  OPS.workflowStatus,
  OPS.subagentStatus,
  OPS.planGet,
  ...INTROSPECTION_OPS,
  OPS.authDevicePending,
  OPS.authSessions,
]);

/**
 * The card: the fake agent's, declaring what an agentd with the feed and
 * introspection on declares to its operator.
 */
function card() {
  const c = defaultCard(ENDPOINT);
  c.name = 'agentd';
  const ops = Object.values(OPS).map((op) => ({ op, reply: READS.has(op) ? 'message' : 'task' }));
  c.capabilities.extensions = [
    { uri: COMMAND_EXTENSION, params: { ops, settable: [] } },
    { uri: EVENTS_EXTENSION, params: { ring: 1024, kinds: ['task', 'run', 'step', 'subagent'] } },
    { uri: TASK_ANNOTATIONS_EXTENSION, params: {} },
  ];
  return c;
}

function session() {
  const c = card();
  // Read as an operator's extended card, so the introspection ops are known on.
  const caps = capabilitiesOf(c, c);
  if (!INTROSPECTION_OPS.every((op) => caps.command?.ops.has(op))) throw new Error('the fixture card lost the introspection ops');
  return { cardUrl: `${ENDPOINT}/.well-known/agent-card.json`, card: c, extended: c, ep: { url: `${ENDPOINT}/` }, caps, warnings: [] };
}

/** What the stand-in subagent has answered so far. */
let replied = null;

/** An instance child's own log, as `subagent.log` returns it. */
const LOG = [
  { ts: '2026-09-01T09:00:02.114Z', level: 'info', event: 'proc.start', version: '1.35.0', instance: 'sa-review' },
  { ts: '2026-09-01T09:00:02.161Z', level: 'info', event: 'a2a.listen', addr: 'unix:///run/agentd/sa-review/a2a.sock' },
  { ts: '2026-09-01T09:00:02.170Z', level: 'info', event: 'proc.ready' },
  { ts: '2026-09-01T09:00:03.402Z', level: 'info', event: 'turn.start', conversation: 'parent' },
  { ts: '2026-09-01T09:00:05.977Z', level: 'info', event: 'tool.call', tool: 'git.diff', ms: 212 },
  { ts: '2026-09-01T09:00:09.530Z', level: 'warn', event: 'intel.retry', status: 429, after_ms: 800 },
  { ts: '2026-09-01T09:00:12.018Z', level: 'info', event: 'turn.done', status: 'completed', tokens: 4120 },
].map((l) => JSON.stringify({ run_id: 'r1', agent_id: 'sa-review', agent_path: '0', comp: 'supervisor', pid: 4242, ...l }));

/** A stand-in daemon: the App calls these on user actions. */
const client = {
  subagentGet: async (handle) => ({
    handle,
    status: handle === 'sa-lint' ? 'failed' : 'running',
    mode: handle === 'sa-lint' ? 'detached' : 'supervised',
    attempt: 1,
    tokens: handle === 'sa-lint' ? 260 : 4120,
    instruction: 'Review the diff for correctness regressions and report findings.',
    result: null,
    error: handle === 'sa-lint' ? 'lint server refused the connection' : null,
    requested_by: 'operator',
  }),
  subagentKill: async () => ({ ok: true }),
  subagentSend: async () => {
    replied = 'Starting with auth/: two regressions in session refresh, one in token scope. Details in my result.';
    return { task: 'send-1', data: { ok: true, delivery: 'async' } };
  },
  // The reply names the send it answers: the task that send ran as.
  subagentStatus: async (handle) => ({ handle, status: 'running', mode: 'detached', result: null, ...(replied ? { reply: replied, reply_to: 'send-1' } : {}) }),
  subagentLog: async (handle, lines, after) => ({
    handle,
    source: 'file',
    cursor: 2048,
    lines: after === undefined ? LOG : [],
  }),
  // A prompt typed into the composer opens a task in conversation c1.
  send: async (text) => ({
    task: {
      id: 't-ship', contextId: 'c1', state: 'TASK_STATE_WORKING', artifacts: [], artifactData: [], updated: Date.now(),
      history: [{ messageId: 'typed', role: 'ROLE_USER', text, data: [] }],
    },
    messageId: 'typed',
  }),
};

function boot(cols = 92, rows = 26) {
  const mirror = new Mirror();
  const ui = render(
    React.createElement(App, { configured: ENDPOINT, client, mirror, observe: false }),
    { columns: cols, rows },
  );
  return { mirror, ui };
}

/** The feed's sequence: every event is numbered after the one before it, as the daemon numbers them. */
let seq = 0;
const feed = (m, kind, data) => m.apply({ seq: ++seq, ts: seq, kind, data });

/** A daemon mid-flight: a run stepping, two subagents, one in trouble. */
function populate(mirror) {
  seq = 0;
  mirror.setSession(session());
  mirror.bootstrap({ version: '1.35.0', instance: 'triage-1', model: 'gpt-5.1' });
  mirror.onHello({ seq: 0, resume: 0, resync: false, introspection: true, version: '1.35.0' });
  mirror.setConn('ready');
  feed(mirror, 'run', { id: 'pipeline-01M0C0', workflow: 'pipeline', status: 'running', steps: '3/7' });
  const step = (s, extra = {}) => feed(mirror, 'step', { run: 'pipeline-01M0C0', step: s, ...extra });
  // Durations are measured from the events the client sees, so the fixture has
  // to actually take time — otherwise every step documents itself as `0ms` and
  // the column looks broken rather than fast.
  step('fetch', { kind: 'mcp.tool', phase: 'start' });
  step('triage', { kind: 'extract', phase: 'start', attempt: 1 });
  step('notify', { kind: 'a2a.send', phase: 'start' });
  return mirror;
}

/** Finish the two steps that complete, after real elapsed time. */
async function settle(mirror) {
  const step = (s, extra = {}) => feed(mirror, 'step', { run: 'pipeline-01M0C0', step: s, ...extra });
  await tick(140);
  step('fetch', { phase: 'done', status: 'done', tokens: 0 });
  await tick(900);
  step('triage', { phase: 'done', status: 'done', tokens: 1840 });
  feed(mirror, 'subagent', { handle: 'sa-review', mode: 'detached', status: 'running', tokens: 4120, error: null, updated: Date.now(), template: 'reviewer', tier: 'instance', reports_to: 'cto' });
  feed(mirror, 'subagent', { handle: 'sa-lint', mode: 'detached', status: 'failed', tokens: 260, error: 'lint server refused the connection', updated: Date.now(), template: 'linter', tier: 'instance', reports_to: null });
}

/** Type a line into the composer and send it. */
async function type(ui, line) {
  ui.stdin.write(line);
  await tick();
  ui.stdin.write('\r');
  await tick(80);
}

const frames = {};
async function capture(name, setup, cols = 92, rows = 26) {
  const { mirror, ui } = boot(cols, rows);
  await setup(mirror, ui);
  await tick();
  frames[name] = (ui.lastFrame() ?? '').replace(/\s+$/gm, '');
  ui.unmount();
}

await capture('chat', async (m) => {
  populate(m);
  await settle(m);
  // Another client's prompt, as the task's history carries it.
  feed(m, 'task', { task: {
    id: 't1', contextId: 'c1',
    status: { state: 'TASK_STATE_WORKING', timestamp: at(21) },
    history: [{ role: 'ROLE_USER', messageId: 'm1', parts: [{ text: 'Triage the newest issue' }] }],
  } });
  await tick();
});

await capture('subagents', async (m, ui) => {
  populate(m);
  await settle(m);
  await tick();
  ui.stdin.write('\t');           // chat -> tasks
  await tick();
  ui.stdin.write('\t');           // tasks -> subagents
  await tick();
});

// The detail view, where the control verbs live.
await capture('subagent-detail', async (m, ui) => {
  populate(m);
  await settle(m);
  await tick();
  ui.stdin.write('\t'); await tick();
  ui.stdin.write('\t'); await tick();
  ui.stdin.write('\r'); await tick(120);   // enter -> detail
});

// The same view asking to confirm a stop.
await capture('subagent-stop', async (m, ui) => {
  populate(m);
  await settle(m);
  await tick();
  ui.stdin.write('\t'); await tick();
  ui.stdin.write('\t'); await tick();
  ui.stdin.write('\r'); await tick(120);
  ui.stdin.write('k'); await tick(200);
});

// A message to the subagent from its detail view, and its reply beside it.
await capture('subagent-message', async (m, ui) => {
  replied = null;
  populate(m);
  await settle(m);
  await tick();
  ui.stdin.write('\t'); await tick();
  ui.stdin.write('\t'); await tick();
  ui.stdin.write('\r'); await tick(120);   // enter -> detail
  ui.stdin.write('\r'); await tick();      // enter -> the message field
  ui.stdin.write('Look at the auth changes first.'); await tick();
  ui.stdin.write('\r'); await tick(1800);  // sent; the reply is read back
});

// The child's log, tailed in the detail view.
await capture('subagent-log', async (m, ui) => {
  populate(m);
  await settle(m);
  await tick();
  ui.stdin.write('\t'); await tick();
  ui.stdin.write('\t'); await tick();
  ui.stdin.write('\r'); await tick(120);
  ui.stdin.write('l'); await tick(150);
});

await capture('debug', async (m, ui) => {
  populate(m);
  await settle(m);
  await tick();
  for (let i = 0; i < 3; i++) { ui.stdin.write('\t'); await tick(); }
});

/**
 * A gate in the conversation this console is in: the task the person's prompt
 * opened stops to ask. Stamped after the prompt, as the daemon would.
 */
async function gate(m, ui, text, schema) {
  await type(ui, 'Ship the release?');
  feed(m, 'task', { task: {
    id: 't-ship', contextId: 'c1',
    status: {
      state: 'TASK_STATE_INPUT_REQUIRED',
      timestamp: new Date(Date.now() + 1000).toISOString(),
      // The question, and the schema as its A2A Structured Input part.
      message: { role: 'ROLE_AGENT', messageId: 'ask-1', parts: [
        { text },
        { data: schema, mediaType: 'application/schema+json',
          metadata: { [STRUCTURED_INPUT_EXTENSION]: { type: 'input_schema', id: 'ask-1' } } },
      ] },
    },
    history: [{ role: 'ROLE_USER', messageId: 'typed', parts: [{ text: 'Ship the release?' }] }],
  } });
  await tick(80);
}

// A gate whose schema says "one of these three" — the form, not a text box.
await capture('gate-choice', async (m, ui) => {
  populate(m);
  await settle(m);
  await gate(m, ui, 'Candidate sa-review found 3 regressions. How should I proceed?', {
    type: 'string', enum: ['ship anyway', 'hold for fixes', 'roll back'],
  });
});

// A multi-select with an "other" escape hatch.
await capture('gate-multi', async (m, ui) => {
  populate(m);
  await settle(m);
  await gate(m, ui, 'Which checks should I run before merging?', {
    type: 'array', items: { anyOf: [{ enum: ['unit', 'integration', 'e2e'] }, { type: 'string' }] },
  });
});

// A question asked as a form: the gate's A2UI surface, drawn as text, with
// the person on its quantity field.
await capture('a2ui-surface', async (m, ui) => {
  populate(m);
  await settle(m);
  await type(ui, 'Order more paper');
  feed(m, 'task', { task: {
    id: 't-ship', contextId: 'c1',
    status: {
      state: 'TASK_STATE_INPUT_REQUIRED',
      timestamp: new Date(Date.now() + 1000).toISOString(),
      message: { role: 'ROLE_AGENT', messageId: 'ask-1', parts: [
        { text: 'How many reams?' },
        { data: { type: 'object', properties: { qty: { type: 'integer', minimum: 1 } }, required: ['qty'] },
          mediaType: 'application/schema+json',
          metadata: { [STRUCTURED_INPUT_EXTENSION]: { type: 'input_schema', id: 'ask-1' } } },
        { data: [{ version: '1.0', createSurface: {
          surfaceId: 'order-form',
          catalogId: BASIC_CATALOG_ID,
          components: [
            { id: 'root', component: 'Card', child: 'body' },
            { id: 'body', component: 'Column', children: ['title', 'qty', 'rush', 'size', 'buttons'] },
            { id: 'title', component: 'Text', text: { '@path': '/title' } },
            { id: 'qty', component: 'TextField', label: 'Reams', value: { '@path': '/qty' } },
            { id: 'rush', component: 'CheckBox', label: 'Next-day delivery', value: { '@path': '/rush' } },
            { id: 'size', component: 'ChoicePicker', label: 'Size', options: [{ label: 'A4', value: 'a4' }, { label: 'Letter', value: 'letter' }], value: { '@path': '/size' } },
            { id: 'buttons', component: 'Row', children: ['send', 'cancel'] },
            { id: 'send', component: 'Button', variant: 'primary', child: 'send_t', action: { event: { name: 'submit', context: { qty: { '@path': '/qty' } } } } },
            { id: 'send_t', component: 'Text', text: 'Order' },
            { id: 'cancel', component: 'Button', child: 'cancel_t', action: { event: { name: 'cancel' } } },
            { id: 'cancel_t', component: 'Text', text: 'Cancel' },
          ],
          dataModel: { title: 'Paper for the office', qty: '5', rush: false, size: ['a4'] },
        } }], mediaType: 'application/a2ui+json', metadata: { mimeType: 'application/a2ui+json' } },
      ] },
    },
    history: [{ role: 'ROLE_USER', messageId: 'typed', parts: [{ text: 'Order more paper' }] }],
  } });
  await tick(80);
  // Into the form, up to the quantity, and change it.
  for (let i = 0; i < 5; i++) { ui.stdin.write('\u001B[A'); await tick(); }
  ui.stdin.write('\u007F'); await tick();
  ui.stdin.write('8'); await tick();
}, 92, 30);

// Two surfaces at once: an earlier receipt (formatted by the catalog's
// functions) above a sign-up form whose checks hold its button back, the
// person on the email field.
await capture('a2ui-stack', async (m, ui) => {
  populate(m);
  await settle(m);
  await type(ui, 'Sign me up for the workshop');
  const paint = (id, second, surface, state) => feed(m, 'task', { task: {
    id, contextId: 'c1',
    status: {
      state,
      timestamp: new Date(Date.now() + second * 1000).toISOString(),
      message: { role: 'ROLE_AGENT', messageId: `paint-${id}`, parts: [
        { data: [{ version: '1.0', createSurface: { catalogId: BASIC_CATALOG_ID, ...surface } }], mediaType: 'application/a2ui+json', metadata: { mimeType: 'application/a2ui+json' } },
      ] },
    },
    history: [{ role: 'ROLE_USER', messageId: `u-${id}`, parts: [{ text: 'Sign me up for the workshop' }] }],
  } });
  paint('t-receipt', 1, {
    surfaceId: 'receipt',
    components: [
      { id: 'root', component: 'Column', children: ['what', 'paid'] },
      { id: 'what', component: 'Text', text: { '@call': 'formatString', args: { value: 'Workshop on ${formatDate(value:${/when}, format:\'EEEE, d MMMM\')}' } } },
      { id: 'paid', component: 'Text', variant: 'caption', text: { '@call': 'formatString', args: { value: '${formatCurrency(value:${/price}, currency:\'EUR\')} · ${pluralize(value:${/seats}, one:\'one seat left\', other:\'seats left\')}' } } },
    ],
    dataModel: { when: '2026-01-16', price: 120, seats: 1 },
  }, 'TASK_STATE_COMPLETED');
  paint('t-signup', 2, {
    surfaceId: 'signup',
    components: [
      { id: 'root', component: 'Column', children: ['mail', 'agree', 'send'] },
      { id: 'mail', component: 'TextField', label: 'Email', value: { '@path': '/email' }, '@checks': [{ condition: { '@call': 'email', args: { value: { '@path': '/email' } } } }] },
      { id: 'agree', component: 'CheckBox', label: 'I agree to the terms', value: { '@path': '/agree' }, '@checks': [{ condition: { '@path': '/agree' }, message: 'Please agree to the terms.' }] },
      { id: 'send', component: 'Button', variant: 'primary', child: 'send_t', action: { event: { name: 'signup', context: { email: { '@path': '/email' } } } },
        '@checks': [{ condition: { '@call': 'and', args: { values: [{ '@call': 'email', args: { value: { '@path': '/email' } } }, { '@path': '/agree' }] } }, message: 'Fill in the form first.' }] },
      { id: 'send_t', component: 'Text', text: 'Sign up' },
    ],
    dataModel: { email: '', agree: false },
  }, 'TASK_STATE_INPUT_REQUIRED');
  await tick(80);
  // Into the form, up to the email field, and start typing.
  for (let i = 0; i < 3; i++) { ui.stdin.write('\u001B[A'); await tick(); }
  for (const ch of 'ada@exa') { ui.stdin.write(ch); await tick(5); }
}, 92, 34);

// The rest of the basic catalog: media as a line naming its URL, an icon, a
// rule, tabs with a slider in them, a date, and a modal opened inline.
await capture('a2ui-catalog', async (m, ui) => {
  populate(m);
  await settle(m);
  await type(ui, 'Book a table for Friday');
  feed(m, 'task', { task: {
    id: 't-book', contextId: 'c1',
    status: {
      state: 'TASK_STATE_INPUT_REQUIRED',
      timestamp: new Date(Date.now() + 1000).toISOString(),
      message: { role: 'ROLE_AGENT', messageId: 'paint-book', parts: [
        { data: [{ version: '1.0', createSurface: {
          surfaceId: 'booking', catalogId: BASIC_CATALOG_ID,
          components: [
            { id: 'root', component: 'Column', children: ['pic', 'head', 'rule', 'tabs', 'more', 'book'] },
            { id: 'pic', component: 'Image', url: 'https://example.com/room.png', description: 'The garden room' },
            { id: 'head', component: 'Row', children: ['ic', 'title'] },
            { id: 'ic', component: 'Icon', name: 'event' },
            { id: 'title', component: 'Text', text: 'Friday, 7:30 PM' },
            { id: 'rule', component: 'Divider' },
            { id: 'tabs', component: 'Tabs', tabs: [{ title: 'Guests', child: 'guests' }, { title: 'When', child: 'day' }] },
            { id: 'guests', component: 'Slider', label: 'Guests', min: 1, max: 8, value: { '@path': '/guests' } },
            { id: 'day', component: 'DateTimeInput', label: 'Day', value: { '@path': '/day' } },
            { id: 'more', component: 'Modal', trigger: 'more_t', content: 'note' },
            { id: 'more_t', component: 'Text', text: 'Add a note' },
            { id: 'note', component: 'TextField', label: 'Note', value: { '@path': '/note' } },
            { id: 'book', component: 'Button', variant: 'primary', child: 'book_t', action: { event: { name: 'book' } } },
            { id: 'book_t', component: 'Text', text: 'Book' },
          ],
          dataModel: { guests: 2, day: '2026-01-16', note: '' },
        } }], mediaType: 'application/a2ui+json', metadata: { mimeType: 'application/a2ui+json' } },
      ] },
    },
    history: [{ role: 'ROLE_USER', messageId: 'typed', parts: [{ text: 'Book a table for Friday' }] }],
  } });
  await tick(80);
  // Open the note, type in it, then up to the slider and add two guests.
  ui.stdin.write('\u001B[A'); await tick();
  ui.stdin.write('\u001B[A'); await tick();
  ui.stdin.write('\r'); await tick();
  for (const ch of 'by the window') { ui.stdin.write(ch); await tick(5); }
  ui.stdin.write('\u001B[A'); await tick();
  ui.stdin.write('\u001B[A'); await tick();
  ui.stdin.write('\u001B[C'); await tick();
  ui.stdin.write('\u001B[C'); await tick();
}, 92, 36);

process.stdout.write(JSON.stringify(frames, null, 2));
