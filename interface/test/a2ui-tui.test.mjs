// SPDX-License-Identifier: AGPL-3.0-only
// The TUI draws a gate's A2UI surface as text, takes the person's input on
// it, and sends the button's action on the gate's task; ctrl+f answers the
// same gate with its Structured Input form instead (RFC 0059 §5.4).
import test from 'node:test';
import assert from 'node:assert/strict';
import React from 'react';
import { render } from 'ink-testing-library';
import { BASIC_CATALOG_ID, Mirror, STRUCTURED_INPUT_EXTENSION, capabilitiesOf } from '../dist/client/index.js';
import { App } from '../dist/tui/app.js';

const tick = (ms = 30) => new Promise((r) => setTimeout(r, ms));
const at = (s) => new Date(Date.UTC(2026, 8, 1, 0, 0, s)).toISOString();
const UP = '\u001B[A';
const DOWN = '\u001B[B';
const RIGHT = '\u001B[C';
const CTRL_F = '\u0006';

function session() {
  const card = { name: 'agentd', capabilities: { extensions: [] } };
  return { cardUrl: 'http://127.0.0.1:1/.well-known/agent-card.json', card, extended: null, ep: { url: 'http://127.0.0.1:1/' }, caps: capabilitiesOf(card, null), warnings: [] };
}

const COMPONENTS = [
  { id: 'root', component: 'Column', children: ['q', 'qty', 'gift', 'size', 'img', 'send'] },
  { id: 'q', component: 'Text', text: { '@path': '/question' } },
  { id: 'qty', component: 'TextField', label: 'Quantity', value: { '@path': '/qty' } },
  { id: 'gift', component: 'CheckBox', label: 'Gift wrap', value: false },
  { id: 'size', component: 'ChoicePicker', label: 'Size', options: [{ label: 'S', value: 's' }, { label: 'L', value: 'l' }], value: { '@path': '/size' } },
  { id: 'img', component: 'Image', url: 'https://example.com/x.png' },
  {
    id: 'send',
    component: 'Button',
    variant: 'primary',
    child: 'send_t',
    action: { event: { name: 'submit', context: { qty: { '@path': '/qty' }, size: { '@path': '/size' } } } },
  },
  { id: 'send_t', component: 'Text', text: 'Order' },
];

/** A gate asked with `ui:`: the Structured Input request and the A2UI surface on one status. */
function gateTask() {
  return {
    id: 'g1',
    contextId: 'c1',
    status: {
      state: 'TASK_STATE_INPUT_REQUIRED',
      timestamp: at(2),
      message: {
        role: 'ROLE_AGENT',
        messageId: 'ask-1',
        parts: [
          { text: 'How many units?' },
          {
            data: { type: 'object', properties: { qty: { type: 'string' } }, required: ['qty'] },
            mediaType: 'application/schema+json',
            metadata: { [STRUCTURED_INPUT_EXTENSION]: { type: 'input_schema', id: 'ask-1' } },
          },
          {
            data: [{ version: '1.0', createSurface: { surfaceId: 'qty-form', catalogId: BASIC_CATALOG_ID, components: COMPONENTS, dataModel: { question: 'Your order', qty: '1', size: ['s'] } } }],
            mediaType: 'application/a2ui+json',
            metadata: { mimeType: 'application/a2ui+json' },
          },
        ],
      },
    },
    history: [{ role: 'ROLE_USER', messageId: 'u1', parts: [{ text: 'order please' }] }],
  };
}

test('the TUI draws a gate\'s A2UI surface, edits it, and sends the action on the gate', async () => {
  const mirror = new Mirror();
  const acts = [];
  const client = {
    send: async () => ({ task: { id: 'g1', contextId: 'c1', state: 'TASK_STATE_WORKING', artifacts: [], artifactData: [], history: [], updated: Date.now() }, messageId: 'u1' }),
    act: async (action, to) => {
      acts.push({ action, to });
      return { task: null, messageId: 'act-1' };
    },
  };
  const ui = render(React.createElement(App, { configured: 'http://127.0.0.1:1', client, mirror, observe: false }), { columns: 100, rows: 40 });
  try {
    mirror.setSession(session());
    mirror.setConn('ready');
    await tick();
    ui.stdin.write('order please');
    await tick();
    ui.stdin.write('\r');
    await tick(60);
    mirror.apply({ seq: 1, ts: 1, kind: 'task', data: { task: gateTask() } });
    await tick(60);
    let frame = ui.lastFrame();
    assert.match(frame, /◆ qty-form/);
    assert.match(frame, /Your order/);
    assert.match(frame, /Quantity: 1/);
    assert.match(frame, /\[ \] Gift wrap/);
    assert.match(frame, /Size: \(•\) S {2}\( \) L/);
    assert.match(frame, /▣ Image: https:\/\/example\.com\/x\.png/, 'media is a line naming its URL, never fetched');
    assert.match(frame, /\[ Order \]/);
    assert.match(frame, /↑ to act on it · ctrl\+f answer as a form/);

    // ↑ enters the surface at its last input; ↑ again climbs.
    ui.stdin.write(UP);
    await tick();
    assert.match(ui.lastFrame(), /› \[ Order \]/);
    ui.stdin.write(UP);
    await tick();
    ui.stdin.write(UP);
    await tick();
    ui.stdin.write(UP);
    await tick();
    assert.match(ui.lastFrame(), /› Quantity: 1▌/);
    ui.stdin.write('2');
    await tick();
    assert.match(ui.lastFrame(), /› Quantity: 12▌/);
    ui.stdin.write(DOWN); // the check box
    await tick();
    ui.stdin.write(' ');
    await tick();
    assert.match(ui.lastFrame(), /› \[x\] Gift wrap/);
    ui.stdin.write(DOWN); // the picker
    await tick();
    ui.stdin.write(RIGHT);
    await tick();
    ui.stdin.write(' ');
    await tick();
    assert.match(ui.lastFrame(), /› Size: \( \) S {2}‹\(•\) L›/);
    ui.stdin.write(DOWN); // the button
    await tick();
    ui.stdin.write('\r');
    await tick(60);
    assert.equal(acts.length, 1);
    assert.deepEqual(acts[0].to, { taskId: 'g1' });
    const { action } = acts[0].action;
    assert.equal(acts[0].action.version, '1.0');
    assert.deepEqual(
      { name: action.name, surfaceId: action.surfaceId, sourceComponentId: action.sourceComponentId, context: action.context },
      { name: 'submit', surfaceId: 'qty-form', sourceComponentId: 'send', context: { qty: '12', size: ['l'] } },
    );
    frame = ui.lastFrame();
    assert.match(frame, /▸ submit \{"qty":"12","size":\["l"\]\}/, 'the action shows in the transcript');

    // ctrl+f answers the same gate with its form; ctrl+f again brings the surface back.
    ui.stdin.write(CTRL_F);
    await tick();
    frame = ui.lastFrame();
    assert.doesNotMatch(frame, /◆ qty-form/);
    ui.stdin.write(CTRL_F);
    await tick();
    assert.match(ui.lastFrame(), /◆ qty-form/);
  } finally {
    ui.unmount();
  }
});

test('a gate without a surface keeps its Structured Input form', async () => {
  const mirror = new Mirror();
  const client = {
    send: async () => ({ task: { id: 'g2', contextId: 'c2', state: 'TASK_STATE_WORKING', artifacts: [], artifactData: [], history: [], updated: Date.now() }, messageId: 'u1' }),
  };
  const ui = render(React.createElement(App, { configured: 'http://127.0.0.1:1', client, mirror, observe: false }), { columns: 100, rows: 30 });
  try {
    mirror.setSession(session());
    mirror.setConn('ready');
    await tick();
    ui.stdin.write('ship?');
    await tick();
    ui.stdin.write('\r');
    await tick(60);
    mirror.apply({ seq: 1, ts: 1, kind: 'task', data: { task: {
      id: 'g2', contextId: 'c2',
      status: { state: 'TASK_STATE_INPUT_REQUIRED', timestamp: at(2), message: { role: 'ROLE_AGENT', messageId: 'ask-1', parts: [
        { text: 'Ship it?' },
        { data: { type: 'string', enum: ['yes', 'no'] }, mediaType: 'application/schema+json', metadata: { [STRUCTURED_INPUT_EXTENSION]: { type: 'input_schema', id: 'ask-1' } } },
      ] } },
    } } });
    await tick(60);
    const frame = ui.lastFrame();
    assert.doesNotMatch(frame, /◆/);
    assert.match(frame, /1 \( \) yes/);
  } finally {
    ui.unmount();
  }
});

/** A task of conversation `c3` whose status message paints `messages`. */
function paintTask(id, second, messages, state = 'TASK_STATE_COMPLETED') {
  return {
    id,
    contextId: 'c3',
    status: {
      state,
      timestamp: at(second),
      message: { role: 'ROLE_AGENT', messageId: `m-${id}`, parts: [{ data: messages, mediaType: 'application/a2ui+json', metadata: { mimeType: 'application/a2ui+json' } }] },
    },
    history: [{ role: 'ROLE_USER', messageId: `u-${id}`, parts: [{ text: 'go' }] }],
  };
}

const PGUP = '\u001B[5~';
const PGDN = '\u001B[6~';

test('the TUI stacks every live surface, moves between them, evaluates functions and blocks a button its checks fail', async () => {
  const mirror = new Mirror();
  const acts = [];
  const client = {
    send: async () => ({ task: { id: 't0', contextId: 'c3', state: 'TASK_STATE_WORKING', artifacts: [], artifactData: [], history: [], updated: Date.now() }, messageId: 'u1' }),
    act: async (action, to) => {
      acts.push({ action, to });
      return { task: null, messageId: 'act-1' };
    },
  };
  const ui = render(React.createElement(App, { configured: 'http://127.0.0.1:1', client, mirror, observe: false }), { columns: 110, rows: 44 });
  try {
    mirror.setSession(session());
    mirror.setConn('ready');
    await tick();
    ui.stdin.write('hello');
    await tick();
    ui.stdin.write('\r');
    await tick(60);
    mirror.apply({ seq: 1, ts: 1, kind: 'task', data: { task: paintTask('t1', 1, [{ version: '1.0', createSurface: {
      surfaceId: 'docs', catalogId: BASIC_CATALOG_ID,
      components: [
        { id: 'root', component: 'Column', children: ['n', 'open'] },
        { id: 'n', component: 'Text', text: { '@call': 'pluralize', args: { value: { '@path': '/count' }, one: 'one page', other: 'many pages' } } },
        { id: 'open', component: 'Button', child: 'open_t', action: { functionCall: { '@call': 'openUrl', args: { url: 'https://example.com/guide' } } } },
        { id: 'open_t', component: 'Text', text: 'Read the guide' },
      ],
      dataModel: { count: 3 },
    } }]) } });
    mirror.apply({ seq: 2, ts: 2, kind: 'task', data: { task: paintTask('t2', 2, [{ version: '1.0', createSurface: {
      surfaceId: 'signup', catalogId: BASIC_CATALOG_ID,
      components: [
        { id: 'root', component: 'Column', children: ['hi', 'mail', 'send'] },
        { id: 'hi', component: 'Text', text: { '@call': 'formatString', args: { value: 'Hello ${/name}, ${formatCurrency(value:${/due}, currency:\'USD\')} due' } } },
        { id: 'mail', component: 'TextField', label: 'Email', value: { '@path': '/email' }, '@checks': [{ condition: { '@call': 'email', args: { value: { '@path': '/email' } } }, message: 'An email, please.' }] },
        { id: 'send', component: 'Button', child: 'send_t', action: { event: { name: 'signup', context: { email: { '@path': '/email' } } } },
          '@checks': [{ condition: { '@call': 'email', args: { value: { '@path': '/email' } } }, message: 'Fix the email first.' }] },
        { id: 'send_t', component: 'Text', text: 'Sign up' },
      ],
      dataModel: { name: 'Ada', due: 12.5, email: 'ada' },
    } }]) } });
    await tick(60);
    let frame = ui.lastFrame();
    assert.match(frame, /◇ docs/, 'the older surface is shown too');
    assert.match(frame, /many pages/);
    assert.match(frame, /◆ signup/, 'the newest surface is the active one');
    assert.match(frame, /Hello Ada, \$12\.50 due/);
    assert.match(frame, /✗ An email, please\./);
    assert.match(frame, /✗ Fix the email first\./);
    assert.ok(frame.indexOf('◇ docs') < frame.indexOf('◆ signup'), 'stacked oldest first');
    assert.match(frame, /↑ to act on the forms/);

    // ↑ enters the newest surface at its last input: the disabled button.
    ui.stdin.write(UP);
    await tick();
    assert.match(ui.lastFrame(), /› \[ Sign up \]/);
    assert.match(ui.lastFrame(), /pgup\/pgdn other form/);
    ui.stdin.write('\r');
    await tick(60);
    assert.equal(acts.length, 0, 'a button whose checks fail sends nothing');
    assert.match(ui.lastFrame(), /not sent: Fix the email first\./);

    // Fix the email: both checks pass and their messages go.
    ui.stdin.write(UP);
    await tick();
    ui.stdin.write('@example.com');
    await tick();
    frame = ui.lastFrame();
    assert.match(frame, /› Email: ada@example\.com▌/);
    assert.doesNotMatch(frame, /^ {6}✗ /m, 'no check fails any more');
    assert.doesNotMatch(frame, /An email, please/);

    // PgUp jumps to the older surface; its openUrl button shows the URL.
    ui.stdin.write(PGUP);
    await tick();
    frame = ui.lastFrame();
    assert.match(frame, /◆ docs/);
    assert.match(frame, /◇ signup/);
    assert.match(frame, /› \[ Read the guide \]/);
    ui.stdin.write('\r');
    await tick(60);
    assert.match(ui.lastFrame(), /open in your browser: https:\/\/example\.com\/guide/);
    assert.equal(acts.length, 0, 'openUrl sends nothing to the agent');

    // PgDn goes back; the edit is still there, and the button now sends.
    ui.stdin.write(PGDN);
    await tick();
    assert.match(ui.lastFrame(), /› Email: ada@example\.com▌/);
    ui.stdin.write(DOWN);
    await tick();
    ui.stdin.write('\r');
    await tick(60);
    assert.equal(acts.length, 1);
    assert.deepEqual(acts[0].action.action.context, { email: 'ada@example.com' });
    assert.deepEqual(acts[0].to, { contextId: 'c3' }, 'the painting task ended: the action goes to the conversation');
  } finally {
    ui.unmount();
  }
});

test('/help in the TUI lists the forms\' keys', async () => {
  const mirror = new Mirror();
  const ui = render(React.createElement(App, { configured: 'http://127.0.0.1:1', client: { send: async () => ({}) }, mirror, observe: false }), { columns: 200, rows: 30 });
  try {
    mirror.setSession(session());
    mirror.setConn('ready');
    await tick();
    ui.stdin.write('/help');
    await tick();
    ui.stdin.write('\r');
    await tick(60);
    assert.match(ui.lastFrame(), /forms: ↑ \(empty composer\) enter the newest · ↑\/↓\/tab move · pgup\/pgdn previous\/next form/);
  } finally {
    ui.unmount();
  }
});

test('stacked surfaces share the rows: the active one first, then the newest down', async () => {
  const { stackRows, stackWindows } = await import('../dist/tui/parts/surface.js');
  // Plenty of room: everything shows.
  assert.deepEqual(stackWindows([3, 4], 1, 20), [3, 4]);
  // Tight: the active one (the older here) is served first, the other keeps its title.
  assert.deepEqual(stackWindows([6, 6], 0, 9), [6, 0]);
  // The rest goes to the newest first.
  assert.deepEqual(stackWindows([5, 5, 5], 0, 12), [5, 0, 3]);
  // Never more rows than the budget: titles + hint + lines.
  for (const [counts, active, budget] of [[[10, 10, 10], 2, 12], [[1, 1], 0, 5], [[30], 0, 8]]) {
    const w = stackWindows(counts, active, budget);
    assert.ok(stackRows(w) <= Math.max(budget, counts.length + 2), `${counts} in ${budget}: ${w}`);
  }
  assert.equal(stackRows([]), 0);
});

test('the TUI takes keys on sliders, dates, tabs and modals, and Esc closes a modal', async () => {
  const mirror = new Mirror();
  const acts = [];
  const client = {
    send: async () => ({ task: { id: 't0', contextId: 'c3', state: 'TASK_STATE_WORKING', artifacts: [], artifactData: [], history: [], updated: Date.now() }, messageId: 'u1' }),
    act: async (action, to) => {
      acts.push({ action, to });
      return { task: null, messageId: 'act-1' };
    },
  };
  const ui = render(React.createElement(App, { configured: 'http://127.0.0.1:1', client, mirror, observe: false }), { columns: 110, rows: 50 });
  const LEFT = '\u001B[D';
  const ESC = '\u001B';
  try {
    mirror.setSession(session());
    mirror.setConn('ready');
    await tick();
    ui.stdin.write('book');
    await tick();
    ui.stdin.write('\r');
    await tick(60);
    mirror.apply({ seq: 1, ts: 1, kind: 'task', data: { task: paintTask('t1', 1, [{ version: '1.0', createSurface: {
      surfaceId: 'booking', catalogId: BASIC_CATALOG_ID,
      components: [
        { id: 'root', component: 'Column', children: ['tabs', 'more', 'book'] },
        { id: 'tabs', component: 'Tabs', tabs: [{ title: 'When', child: 'when' }, { title: 'Guests', child: 'guests' }] },
        { id: 'when', component: 'DateTimeInput', label: 'Day', value: { '@path': '/day' } },
        { id: 'guests', component: 'Slider', label: 'Guests', min: 1, max: 6, value: { '@path': '/guests' } },
        { id: 'more', component: 'Modal', trigger: 'more_t', content: 'note' },
        { id: 'more_t', component: 'Text', text: 'Add a note' },
        { id: 'note', component: 'TextField', label: 'Note', value: { '@path': '/note' } },
        { id: 'book', component: 'Button', child: 'book_t', action: { event: { name: 'book', context: { day: { '@path': '/day' }, guests: { '@path': '/guests' }, note: { '@path': '/note' } } } },
          '@checks': [{ condition: { '@call': 'required', args: { value: { '@path': '/day' } } }, message: 'Pick a day.' }] },
        { id: 'book_t', component: 'Text', text: 'Book' },
      ],
      dataModel: { day: '', guests: 2, note: '' },
    } }]) } });
    await tick(60);
    let frame = ui.lastFrame();
    assert.match(frame, /\[When\] │ {2}Guests/);
    assert.match(frame, /Day: YYYY-MM-DD/);
    assert.match(frame, /⧉ Add a note/);
    assert.doesNotMatch(frame, /Note:/, 'the modal is closed');

    // Up to the date and type it.
    for (let i = 0; i < 3; i++) {
      ui.stdin.write(UP);
      await tick();
    }
    assert.match(ui.lastFrame(), /› Day: YYYY-MM-DD▌/);
    for (const ch of '2026-03-0') ui.stdin.write(ch), await tick(5);
    assert.match(ui.lastFrame(), /✗ not a date: YYYY-MM-DD/);
    ui.stdin.write('7');
    await tick();
    assert.doesNotMatch(ui.lastFrame(), /✗/);

    // The tabs: → shows the guests slider; → on it adds one.
    ui.stdin.write(UP);
    await tick();
    ui.stdin.write(RIGHT);
    await tick();
    frame = ui.lastFrame();
    assert.match(frame, /› {2}When {2}│ ‹Guests›/);
    assert.match(frame, /Guests: ━+●─+ 2/);
    ui.stdin.write(DOWN);
    await tick();
    ui.stdin.write(RIGHT);
    await tick();
    ui.stdin.write(RIGHT);
    await tick();
    ui.stdin.write(LEFT);
    await tick();
    assert.match(ui.lastFrame(), /› Guests: ━+●─+ 3/);
    assert.match(ui.lastFrame(), /←\/→ adjust/);

    // The modal: enter opens it with the keys on its field; esc closes it.
    ui.stdin.write(DOWN);
    await tick();
    ui.stdin.write('\r');
    await tick();
    frame = ui.lastFrame();
    assert.match(frame, /╭─ esc closes/);
    assert.match(frame, /› Note: ▌/);
    assert.match(frame, /esc close/);
    for (const ch of 'window') ui.stdin.write(ch), await tick(5);
    ui.stdin.write(ESC);
    await tick(80);
    frame = ui.lastFrame();
    assert.doesNotMatch(frame, /╭─ esc closes/);
    assert.match(frame, /› ⧉ Add a note/, 'the keys go back to the trigger');

    // And the booking carries every value the person set.
    ui.stdin.write(DOWN);
    await tick();
    ui.stdin.write('\r');
    await tick(60);
    assert.equal(acts.length, 1);
    assert.deepEqual(acts[0].action.action.context, { day: '2026-03-07', guests: 3, note: 'window' });
  } finally {
    ui.unmount();
  }
});
