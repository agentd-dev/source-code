// SPDX-License-Identifier: AGPL-3.0-only
// A2UI 1.0 surfaces as both clients read them (RFC 0059 §5.4): applying the
// agent's messages, the basic catalog as text, bindings, the action a press
// sends (held to A2UI's own renderer_to_agent.json, the copy agentd vendors),
// and the renderer capabilities every send carries.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import Ajv2020 from 'ajv/dist/2020.js';
import {
  AgentdClient,
  BASIC_CATALOG_ID,
  Mirror,
  actionMessage,
  actionOf,
  actionTarget,
  applyA2ui,
  buttonAction,
  capabilitiesOf,
  createMessage,
  focusables,
  normalizeTask,
  pickOption,
  pointerSet,
  renderSurface,
  resolve,
  setText,
  structuredMessage,
  surfacesOf,
  textOf,
  toggleCheck,
  userMessage,
} from '../dist/client/index.js';
import { startFakeA2a } from './fake-a2a.mjs';

async function fake(t) {
  const f = await startFakeA2a();
  t.after(() => f.close());
  return f;
}

const VENDOR = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', 'apps', 'agentd', 'src', 'a2ui', 'vendor');
const vendored = (name) => JSON.parse(readFileSync(join(VENDOR, name), 'utf8'));

/** renderer_to_agent.json, compiled with ajv against the vendored common types and basic catalog. */
function rendererToAgent() {
  const ajv = new Ajv2020({ allErrors: true, strict: false });
  ajv.addFormat('date-time', /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/i);
  ajv.addSchema(vendored('common_types.json'));
  // The schemas name the active catalog `catalog.json`, beside themselves.
  ajv.addSchema({ ...vendored('basic_catalog.json'), $id: 'https://a2ui.org/specification/v1_0/catalog.json' });
  return ajv.compile(vendored('renderer_to_agent.json'));
}

const V = '1.0';
const create = (surfaceId, components, dataModel) => ({
  version: V,
  createSurface: { surfaceId, catalogId: BASIC_CATALOG_ID, components, ...(dataModel ? { dataModel } : {}) },
});

/** The order form from docs/a2ui.md, plus one of each basic input. */
const ORDER = [
  { id: 'root', component: 'Column', children: ['title', 'qty', 'gift', 'size', 'row'] },
  { id: 'title', component: 'Text', text: { '@path': '/title' } },
  { id: 'qty', component: 'TextField', label: 'Quantity', value: { '@path': '/qty' } },
  { id: 'gift', component: 'CheckBox', label: 'Gift wrap', value: { '@path': '/gift' } },
  {
    id: 'size',
    component: 'ChoicePicker',
    label: 'Size',
    options: [
      { label: 'Small', value: 's' },
      { label: 'Large', value: 'l' },
    ],
    value: { '@path': '/size' },
  },
  { id: 'row', component: 'Row', children: ['send', 'cancel'] },
  {
    id: 'send',
    component: 'Button',
    variant: 'primary',
    child: 'send_t',
    action: { event: { name: 'submit', context: { qty: { '@path': '/qty' }, gift: { '@path': '/gift' }, size: { '@path': '/size' }, via: 'tui' } } },
  },
  { id: 'send_t', component: 'Text', text: 'Order' },
  { id: 'cancel', component: 'Button', child: 'cancel_t', action: { event: { name: 'cancel' } } },
  { id: 'cancel_t', component: 'Text', text: 'Cancel' },
];

function surface(messages) {
  const map = new Map();
  for (const m of messages) applyA2ui(map, m, { taskId: 't1', contextId: 'c1' });
  return map;
}

test('createSurface, updateComponents, updateDataModel and deleteSurface build the surface', () => {
  const map = surface([
    create('order', ORDER, { title: 'Place your order', qty: '1' }),
    { version: V, updateComponents: { surfaceId: 'order', components: [{ id: 'send_t', component: 'Text', text: 'Buy' }] } },
    { version: V, updateDataModel: { surfaceId: 'order', path: '/qty', value: '3' } },
    { version: V, updateDataModel: { surfaceId: 'order', path: '/title', value: null } },
    { version: V, updateDataModel: { surfaceId: 'order', path: '/addr/city', value: 'Kyiv' } },
    // A message on a surface that is not there changes nothing.
    { version: V, updateDataModel: { surfaceId: 'nope', value: { x: 1 } } },
    // Another version is not read.
    { version: '0.9', deleteSurface: { surfaceId: 'order' } },
  ]);
  const s = map.get('order');
  assert.equal(s.catalogId, BASIC_CATALOG_ID);
  assert.equal(s.taskId, 't1');
  assert.deepEqual(s.dataModel, { qty: '3', addr: { city: 'Kyiv' } });
  assert.equal(s.components.get('send_t').text, 'Buy');
  assert.equal(s.components.size, ORDER.length);
  assert.equal(map.has('nope'), false);

  // The whole data model at once.
  applyA2ui(map, { version: V, updateDataModel: { surfaceId: 'order', value: { qty: '9' } } });
  assert.deepEqual(map.get('order').dataModel, { qty: '9' });

  // A surface as one createSurface (how the web renderer is handed it).
  const one = createMessage(map.get('order'));
  assert.equal(one.createSurface.surfaceId, 'order');
  assert.deepEqual(one.createSurface.dataModel, { qty: '9' });
  assert.equal(one.createSurface.components.length, ORDER.length);

  applyA2ui(map, { version: V, deleteSurface: { surfaceId: 'order' } });
  assert.equal(map.has('order'), false);
});

test('a repainted surface is a new generation; the same messages give the same one', () => {
  const a = surface([create('f', ORDER)]).get('f');
  const b = surface([create('f', ORDER)]).get('f');
  assert.equal(a.generation, b.generation, 'a rebuild keeps the person\'s edits');
  const again = surface([create('f', ORDER), { version: V, deleteSurface: { surfaceId: 'f' } }, create('f', ORDER)]).get('f');
  assert.notEqual(again.generation, a.generation);
});

test('pointers: set makes missing objects, null deletes, arrays by index, escapes', () => {
  assert.deepEqual(pointerSet({}, '/a/b', 1), { a: { b: 1 } });
  assert.deepEqual(pointerSet({ a: [1, 2, 3] }, '/a/1', null), { a: [1, 3] });
  assert.deepEqual(pointerSet({ 'x/y': 1 }, '/x~1y', 2), { 'x/y': 2 });
  assert.deepEqual(pointerSet({ a: 1 }, '/', { b: 2 }), { b: 2 });
});

test('bindings resolve literals, paths, relative paths in templates, and edits first', () => {
  const s = surface([create('b', [{ id: 'root', component: 'Text', text: 'x' }], { user: { name: 'Ada' }, items: [{ n: 'one' }, { n: 'two' }] })]).get('b');
  assert.equal(resolve('lit', s), 'lit');
  assert.equal(resolve(4, s), 4);
  assert.equal(resolve({ '@path': '/user/name' }, s), 'Ada');
  assert.equal(resolve({ '@path': 'n' }, s, new Map(), '/items/1'), 'two');
  assert.equal(resolve({ '@path': '/missing' }, s), undefined);
  assert.equal(resolve({ '@call': 'formatString', args: { value: 'Hi ${/user/name}' } }, s), 'Hi Ada', 'catalog functions run');
  assert.equal(resolve({ '@call': 'shout', args: {} }, s), undefined, 'an unknown function gives no value');
});

test('the basic catalog as text: each component, and a placeholder for another catalog\'s', () => {
  const s = surface([
    create(
      'all',
      [
        { id: 'root', component: 'Column', children: ['t', 'cap', 'card', 'list', 'tl', 'img', 'r', 'other'] },
        { id: 't', component: 'Text', text: 'Hello\nworld' },
        { id: 'cap', component: 'Text', text: 'small print', variant: 'caption' },
        { id: 'card', component: 'Card', child: 'ct' },
        { id: 'ct', component: 'Text', text: 'in a card' },
        { id: 'list', component: 'List', children: ['l1', 'l2'] },
        { id: 'l1', component: 'Text', text: 'first' },
        { id: 'l2', component: 'Text', text: 'second' },
        { id: 'tl', component: 'List', children: { componentId: 'item', path: '/items' } },
        { id: 'item', component: 'Text', text: { '@path': 'n' } },
        { id: 'img', component: 'Image', url: 'https://example.com/a.png' },
        { id: 'r', component: 'Row', children: ['x', 'missing'] },
        { id: 'x', component: 'Divider', axis: 'vertical' },
        { id: 'other', component: 'Chart', '@catalogId': 'https://example.com/other.json' },
      ],
      { items: [{ n: 'one' }, { n: 'two' }] },
    ),
  ]).get('all');
  assert.deepEqual(
    renderSurface(s).map((l) => l.text),
    ['Hello', 'world', 'small print', '┌', '│ in a card', '└', '• first', '• second', '• one', '• two', '▣ Image: https://example.com/a.png', '│  [missing missing]', '[Chart]'],
  );
  assert.equal(renderSurface(s)[2].dim, true, 'a caption is secondary text');
});

test('inputs as text, focus, and the edits a person makes', () => {
  const s = surface([create('order', ORDER, { title: 'Place your order', qty: '1', size: ['s'] })]).get('order');
  assert.deepEqual(
    renderSurface(s).map((l) => l.text),
    ['Place your order', '  Quantity: 1', '  [ ] Gift wrap', '  Size: (•) Small  ( ) Large', '  [ Order ]    [ Cancel ]'],
  );
  const fs = focusables(s);
  assert.deepEqual(fs.map((f) => `${f.kind}:${f.id}`), ['TextField:qty', 'CheckBox:gift', 'ChoicePicker:size', 'Button:send', 'Button:cancel']);

  let edits = new Map();
  edits = setText(edits, s, fs[0], '12');
  edits = toggleCheck(edits, s, fs[1]);
  edits = pickOption(edits, s, fs[2], 1);
  assert.equal(textOf(s, edits, fs[0]), '12');
  const focused = renderSurface(s, { edits, focus: 'size', cursor: new Map([['size', 1]]) }).map((l) => l.text);
  assert.deepEqual(focused.slice(1, 4), ['  Quantity: 12', '  [x] Gift wrap', '› Size: ( ) Small  ‹(•) Large›']);
  assert.deepEqual(s.dataModel, { title: 'Place your order', qty: '1', size: ['s'] }, 'the agent\'s data model is not changed');
  assert.equal(renderSurface(s, { focus: 'qty' })[1].text, '› Quantity: 1▌');
  assert.equal(renderSurface(s, { focus: 'send' })[4].button, 'primary');

  // A multiple-selection picker toggles; an obscured field shows dots; an
  // input bound to nothing keeps its edit by itself.
  const m = surface([
    create('m', [
      { id: 'root', component: 'Column', children: ['p', 'pw'] },
      { id: 'p', component: 'ChoicePicker', variant: 'multipleSelection', options: [{ label: 'A', value: 'a' }, { label: 'B', value: 'b' }], value: [] },
      { id: 'pw', component: 'TextField', label: 'Secret', value: '', variant: 'obscured', placeholder: 'type it' },
    ]),
  ]).get('m');
  const mf = focusables(m);
  let me = pickOption(new Map(), m, mf[0], 0);
  me = pickOption(me, m, mf[0], 1);
  me = pickOption(me, m, mf[0], 0);
  assert.deepEqual(renderSurface(m).map((l) => l.text), ['  [ ] A  [ ] B', '  Secret: type it']);
  assert.equal(renderSurface(m).at(1).dim, true, 'a placeholder is secondary text');
  me = setText(me, m, mf[1], 'hunter2');
  assert.deepEqual(renderSurface(m, { edits: me }).map((l) => l.text), ['  [ ] A  [x] B', '  Secret: •••••••']);
});

test('agent text is drawn inert: no escape reaches the terminal', () => {
  const s = surface([create('x', [{ id: 'root', component: 'Text', text: 'hi\u001b[2Jthere' }])]).get('x');
  assert.equal(renderSurface(s)[0].text, 'hi\\u001b[2Jthere');
});

test('a button press builds the A2UI action, held to renderer_to_agent.json', () => {
  const validate = rendererToAgent();
  const s = surface([create('order', ORDER, { qty: '1' })]).get('order');
  const fs = focusables(s);
  let edits = setText(new Map(), s, fs[0], '3');
  edits = toggleCheck(edits, s, fs[1]);
  edits = pickOption(edits, s, fs[2], 1);
  const now = new Date('2026-12-06T10:00:00.000Z');
  const msg = buttonAction(s, edits, fs[3], now);
  assert.deepEqual(msg, {
    version: '1.0',
    action: {
      name: 'submit',
      surfaceId: 'order',
      sourceComponentId: 'send',
      timestamp: '2026-12-06T10:00:00.000Z',
      context: { qty: '3', gift: true, size: ['l'], via: 'tui' },
    },
  });
  assert.ok(validate(msg), JSON.stringify(validate.errors));
  // A button with no context sends an empty one.
  const cancel = buttonAction(s, edits, fs[4], now);
  assert.deepEqual(cancel.action.context, {});
  assert.ok(validate(cancel), JSON.stringify(validate.errors));
  // A button whose action is a renderer-side function sends nothing.
  const local = surface([create('l', [{ id: 'root', component: 'Button', child: 't', action: { functionCall: { '@call': 'openUrl', args: { url: 'https://a2ui.org' } } } }, { id: 't', component: 'Text', text: 'Docs' }])]).get('l');
  assert.equal(buttonAction(local, new Map(), focusables(local)[0], now), null);

  // The official renderer's ActionPayload, cut to what the schema defines.
  const fromWeb = actionOf({ name: 'submit', surfaceId: 'order', sourceComponentId: 'send', timestamp: now.toISOString(), context: { qty: 3 }, catalogId: BASIC_CATALOG_ID });
  assert.deepEqual(fromWeb, { version: '1.0', action: { name: 'submit', surfaceId: 'order', sourceComponentId: 'send', timestamp: now.toISOString(), context: { qty: 3 } } });
  assert.ok(validate(fromWeb), JSON.stringify(validate.errors));
  assert.ok(!validate({ version: '1.0', action: { ...fromWeb.action, catalogId: 'x' }, extra: 1 }), 'the schema is strict about the envelope');

  // The A2A message: one A2UI DataPart, on the task, with capabilities.
  const m = actionMessage(msg, { taskId: 't1', messageId: 'm1' });
  assert.deepEqual(m, {
    role: 'ROLE_USER',
    messageId: 'm1',
    parts: [{ data: [msg], mediaType: 'application/a2ui+json', metadata: { mimeType: 'application/a2ui+json' } }],
    metadata: { a2uiRendererCapabilities: { '1.0': { supportedCatalogIds: [BASIC_CATALOG_ID] } } },
    taskId: 't1',
  });
});

test('every send advertises the A2UI basic catalog', () => {
  const caps = { '1.0': { supportedCatalogIds: [BASIC_CATALOG_ID] } };
  assert.deepEqual(userMessage('hi').metadata.a2uiRendererCapabilities, caps);
  assert.deepEqual(structuredMessage({ a: 1 }, { taskId: 't' }).metadata.a2uiRendererCapabilities, caps);
  assert.deepEqual(actionMessage({}, { contextId: 'c' }).metadata.a2uiRendererCapabilities, caps);
});

test('a task\'s surfaces: history and status message, each painted once; actions are user rows', () => {
  const paint = [create('order', ORDER, { qty: '1' })];
  const part = { data: paint, mediaType: 'application/a2ui+json', metadata: { mimeType: 'application/a2ui+json' } };
  const action = actionOf({ name: 'submit', surfaceId: 'order', sourceComponentId: 'send', timestamp: 'x', context: { qty: '2' } });
  const t = normalizeTask({
    id: 't1',
    contextId: 'c1',
    status: {
      state: 'TASK_STATE_INPUT_REQUIRED',
      timestamp: '2026-12-06T10:00:01Z',
      message: { role: 'ROLE_AGENT', messageId: 's2', parts: [{ text: 'How many?' }, { data: [{ version: V, updateDataModel: { surfaceId: 'order', path: '/qty', value: '5' } }], metadata: { mimeType: 'application/a2ui+json' } }] },
    },
    history: [
      { role: 'ROLE_USER', messageId: 'u1', parts: [{ text: 'order' }] },
      { role: 'ROLE_AGENT', messageId: 's1', parts: [{ text: 'Here' }, part] },
      { role: 'ROLE_USER', messageId: 'u2', parts: [{ data: [action], mediaType: 'application/a2ui+json' }] },
    ],
  });
  assert.deepEqual(t.a2ui.map((b) => b.messageId), ['s1', 's2']);
  assert.deepEqual(t.history[1].data, [], 'an A2UI part is not data for the transcript');
  assert.deepEqual(t.history[2].a2ui, [action]);
  const [s] = surfacesOf([t], 'c1');
  assert.equal(s.id, 'order');
  assert.deepEqual(s.dataModel, { qty: '5' });
  assert.deepEqual(surfacesOf([t], 'other'), []);
  assert.deepEqual(actionTarget(s, new Map([['t1', t]])), { taskId: 't1' }, 'a waiting task takes the action');
  assert.deepEqual(actionTarget(s, new Map([['t1', { ...t, state: 'TASK_STATE_COMPLETED' }]])), { contextId: 'c1' }, 'an ended task\'s surface acts in its conversation');

  // The same message in history and as the status is painted once.
  const twice = normalizeTask({
    id: 't2',
    contextId: 'c1',
    status: { state: 'TASK_STATE_COMPLETED', message: { role: 'ROLE_AGENT', messageId: 's1', parts: [part] } },
    history: [{ role: 'ROLE_AGENT', messageId: 's1', parts: [part] }],
  });
  assert.equal(twice.a2ui.length, 1);
});

test('AgentdClient.act sends the action on the task, with capabilities', async (t) => {
  const f = await fake(t);
  const c = new AgentdClient({ url: f.url }, capabilitiesOf({ capabilities: { streaming: true, extensions: [] } }, null));
  const action = actionOf({ name: 'go', surfaceId: 's', sourceComponentId: 'b', timestamp: '2026-12-06T10:00:00Z' });
  const sent = await c.act(action, { taskId: 'gate-1' });
  assert.ok(sent.messageId);
  const m = f.rpcCalls('SendMessage').at(-1).params.message;
  assert.equal(m.taskId, 'gate-1');
  assert.deepEqual(m.parts[0].data, [action]);
  assert.equal(m.parts[0].mediaType, 'application/a2ui+json');
  assert.deepEqual(m.metadata.a2uiRendererCapabilities['1.0'].supportedCatalogIds, [BASIC_CATALOG_ID]);
});

test("an action in a task's history is the person's turn in the transcript", () => {
  const m = new Mirror();
  const action = actionOf({ name: 'submit', surfaceId: 'order', sourceComponentId: 'send', timestamp: '2026-12-06T10:00:00Z', context: { qty: '8' } });
  m.apply({ seq: 1, ts: 1, kind: 'task', data: { task: {
    id: 'g1', contextId: 'c1', status: { state: 'TASK_STATE_WORKING', timestamp: '2026-12-06T10:00:01Z' },
    history: [{ role: 'ROLE_USER', messageId: 'a1', parts: [{ data: [action], mediaType: 'application/a2ui+json' }] }],
  } } });
  const rows = m.getState().transcript.filter((e) => e.taskId === 'g1');
  assert.deepEqual(rows.map((e) => [e.kind, e.text]), [['user', '▸ submit {"qty":"8"}']]);
});

// ---- the clients' limit on one surface ----------------------------------------

const { MAX_CONVERSATION_SURFACES, MAX_CONVERSATION_SURFACE_BYTES, MAX_SURFACE_BYTES, surfaceBytes, surfacesOf: conversation } = await import('../dist/client/index.js');
const weight = (s) => Number(/too large to draw: (\d+) bytes/.exec(s.refused ?? '')?.[1]);

/** A conversation of one task whose A2UI messages are `messages`. */
const paintedBy = (messages) => [{ id: 't1', contextId: 'c1', state: 'TASK_STATE_INPUT_REQUIRED', created: 1, updated: 1, a2ui: [{ messageId: 'm1', messages }] }];
const createText = (id, text) => ({ version: '1.0', createSurface: { surfaceId: id, catalogId: BASIC_CATALOG_ID, components: [{ id: 'root', component: 'Text', text }], dataModel: {} } });

test('a surface of exactly MAX_SURFACE_BYTES is drawn; one byte more is refused with a line that says so', () => {
  const sized = (n) => conversation(paintedBy([createText('big', 'x'.repeat(n))]), 'c1')[0];
  const pad = MAX_SURFACE_BYTES - surfaceBytes(sized(0));
  const at = sized(pad);
  assert.equal(surfaceBytes(at), MAX_SURFACE_BYTES);
  assert.equal(at.refused, undefined);
  assert.equal(renderSurface(at)[0].text.length, pad, 'the text at the limit is drawn whole');

  const over = sized(pad + 1);
  assert.equal(over.refused, `the agent's surface big is too large to draw: ${MAX_SURFACE_BYTES + 1} bytes; the clients take at most ${MAX_SURFACE_BYTES}`);
  assert.equal(over.components.size, 0, 'nothing of it is kept to draw');
  assert.deepEqual(over.dataModel, {});
  assert.deepEqual(renderSurface(over), [{ text: over.refused, error: true }]);
  assert.deepEqual(focusables(over), [], 'it offers nothing to act on');
});

test('an oversized surface leaves the conversation\'s other surfaces drawn, and a smaller repaint draws again', () => {
  const big = createText('big', 'x'.repeat(MAX_SURFACE_BYTES));
  const [b, small] = conversation(paintedBy([big, createText('small', 'hello')]), 'c1');
  assert.ok(b.refused);
  assert.equal(small.refused, undefined);
  assert.deepEqual(renderSurface(small).map((l) => l.text), ['hello']);

  const [again] = conversation(paintedBy([big, createText('big', 'fits now')]), 'c1');
  assert.equal(again.refused, undefined, 'the last createSurface decides');
  assert.deepEqual(renderSurface(again).map((l) => l.text), ['fits now']);
});

test('many small updates that add up past the limit are refused: what is kept is weighed, not each message', () => {
  const piece = 'y'.repeat(1000);
  const updates = Array.from({ length: 300 }, (_, i) => ({
    version: '1.0',
    updateComponents: { surfaceId: 'grow', components: [{ id: `c${i}`, component: 'Text', text: piece }] },
  }));
  const data = Array.from({ length: 12 }, (_, i) => ({ version: '1.0', updateDataModel: { surfaceId: 'grow', path: `/k${i}`, value: piece } }));
  for (const m of [...updates, ...data]) assert.ok(JSON.stringify(m).length < 2000, 'every message alone is small');

  const [grown] = conversation(paintedBy([createText('grow', 'start'), ...updates]), 'c1');
  assert.ok(weight(grown) > MAX_SURFACE_BYTES, grown.refused);
  assert.equal(renderSurface(grown).length, 1);

  // The data model counts too: about 160 KB of components and 50 KB of data stay under it; 110 KB of data does not.
  const comps = updates.slice(0, 150);
  const under = conversation(paintedBy([createText('grow', 'start'), ...comps, ...data.slice(0, 5).map((m, i) => ({ ...m, updateDataModel: { ...m.updateDataModel, value: 'z'.repeat(10_000) } }))]), 'c1')[0];
  assert.equal(under.refused, undefined, `${surfaceBytes(under)} bytes`);
  const past = conversation(paintedBy([createText('grow', 'start'), ...comps, ...data.slice(0, 11).map((m) => ({ ...m, updateDataModel: { ...m.updateDataModel, value: 'z'.repeat(10_000) } }))]), 'c1')[0];
  assert.ok(weight(past) > MAX_SURFACE_BYTES, 'the data model adds to the weight');
});

test('the weight counts UTF-8 bytes, not characters', () => {
  const [ascii] = conversation(paintedBy([createText('w', 'aa')]), 'c1');
  const [two] = conversation(paintedBy([createText('w', 'éé')]), 'c1');
  const [four] = conversation(paintedBy([createText('w', '😀')]), 'c1');
  assert.equal(surfaceBytes(two) - surfaceBytes(ascii), 2);
  assert.equal(surfaceBytes(four) - surfaceBytes(ascii), 2);
});

test('a conversation draws at most 1 MiB of surfaces: of five of 250 KB, four are drawn and the newest is refused', () => {
  const ids = ['s1', 's2', 's3', 's4', 's5'];
  const surfaces = conversation(paintedBy(ids.map((id) => createText(id, 'x'.repeat(250_000)))), 'c1');
  assert.deepEqual(surfaces.map((s) => s.id), ids, 'oldest first, as painted');
  for (const s of surfaces.slice(0, 4)) assert.equal(s.refused, undefined, `${s.id} is drawn`);
  const fifth = surfaces[4];
  assert.match(fifth.refused, new RegExp(`^the agent's surface s5 is not drawn: with its \\d+ bytes the conversation's surfaces would weigh \\d+; the clients take at most ${MAX_CONVERSATION_SURFACE_BYTES}$`));
  assert.deepEqual(renderSurface(fifth), [{ text: fifth.refused, error: true }]);
  assert.deepEqual(renderSurface(surfaces[0]).map((l) => l.text.length), [250_000], 'the older ones draw whole');

  // Deleting one makes room again.
  const freed = conversation(paintedBy([...ids.map((id) => createText(id, 'x'.repeat(250_000))), { version: '1.0', deleteSurface: { surfaceId: 's1' } }]), 'c1');
  assert.deepEqual(freed.map((s) => [s.id, s.refused === undefined]), [['s2', true], ['s3', true], ['s4', true], ['s5', true]]);
});

test('a conversation draws at most 64 surfaces: the 65th is refused', () => {
  const surfaces = conversation(paintedBy(Array.from({ length: MAX_CONVERSATION_SURFACES + 1 }, (_, i) => createText(`s${i}`, 'hi'))), 'c1');
  assert.equal(surfaces.filter((s) => s.refused === undefined).length, MAX_CONVERSATION_SURFACES);
  assert.equal(surfaces.at(-1).refused, `the agent's surface s${MAX_CONVERSATION_SURFACES} is not drawn: the conversation holds ${MAX_CONVERSATION_SURFACES} surfaces already, the most the clients draw`);
});
