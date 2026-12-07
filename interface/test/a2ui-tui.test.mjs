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
    assert.match(frame, /\[Image\]/, 'a component the TUI does not draw is a placeholder');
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
