// SPDX-License-Identifier: AGPL-3.0-only
// A2UI data model sync and agent functions in agentd's own clients (RFC 0059
// §5.4, §5.6): the data models a message carries for the surfaces that asked
// for them, held to A2UI's renderer_data_model.json; a press that calls a
// function the renderer does not implement, as the `callAgentFunction` the
// spec defines; and the client's call, answered on a task of its own.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import Ajv2020 from 'ajv/dist/2020.js';
import {
  BASIC_CATALOG_ID,
  actionMessage,
  agentCall,
  applyA2ui,
  callMessage,
  createMessage,
  dataModelOf,
  focusables,
  functionAnswerOf,
  functionAnswerText,
  normalizeTask,
  press,
  rendererDataModel,
  setText,
  structuredMessage,
  userMessage,
} from '../dist/client/index.js';

const VENDOR = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', 'apps', 'agentd', 'src', 'a2ui', 'vendor');
const vendored = (name) => JSON.parse(readFileSync(join(VENDOR, name), 'utf8'));

function ajv() {
  const a = new Ajv2020({ allErrors: true, strict: false });
  a.addFormat('date-time', /^\d{4}-\d{2}-\d{2}T.*$/);
  a.addSchema(vendored('common_types.json'));
  a.addSchema({ ...vendored('basic_catalog.json'), $id: 'https://a2ui.org/specification/v1_0/catalog.json' });
  return a;
}

const V = '1.0';
const FORM = [
  { id: 'root', component: 'Column', children: ['sku', 'check', 'note'] },
  { id: 'sku', component: 'TextField', label: 'SKU', value: { '@path': '/sku' } },
  { id: 'note', component: 'TextField', label: 'Note', value: '' },
  {
    id: 'check',
    component: 'Button',
    child: 'check_t',
    action: { functionCall: { '@call': 'lookupStock', args: { sku: { '@path': '/sku' } } } },
  },
  { id: 'check_t', component: 'Text', text: 'In stock?' },
];

function surfaces(messages) {
  const map = new Map();
  for (const m of messages) applyA2ui(map, m, { taskId: 't1', contextId: 'c1' });
  return map;
}

test('a surface that asks for its data model is sent with it, as the person left it', () => {
  const map = surfaces([
    { version: V, createSurface: { surfaceId: 'stock', catalogId: BASIC_CATALOG_ID, sendDataModel: true, components: FORM, dataModel: { sku: 'A-1' } } },
    { version: V, createSurface: { surfaceId: 'quiet', catalogId: BASIC_CATALOG_ID, components: [{ id: 'root', component: 'Text', text: 'hi' }], dataModel: { x: 1 } } },
  ]);
  const s = map.get('stock');
  assert.equal(s.sendDataModel, true);
  assert.equal(createMessage(s).createSurface.sendDataModel, true, 'a repaint keeps asking');
  const fs = focusables(s);
  let edits = setText(new Map(), s, fs[0], 'B-2');
  edits = setText(edits, s, fs.find((f) => f.id === 'note'), 'unbound');
  assert.deepEqual(dataModelOf(s, edits), { sku: 'B-2' }, 'a bound edit lands at its pointer; an unbound one stays the renderer\'s');
  assert.deepEqual(s.dataModel, { sku: 'A-1' }, 'the agent\'s copy is untouched');
  const dm = rendererDataModel(map.values(), edits);
  assert.deepEqual(dm, { version: '1.0', surfaces: { stock: { sku: 'B-2' } } }, 'only the surface that asked');
  const validate = ajv().compile(vendored('renderer_data_model.json'));
  assert.ok(validate(dm), JSON.stringify(validate.errors));
  assert.equal(rendererDataModel([map.get('quiet')]), undefined, 'none asked: none sent');

  // Every message kind a person sends carries it.
  for (const m of [
    userMessage('hi', { dataModel: dm }),
    actionMessage({}, { contextId: 'c1', dataModel: dm }),
    structuredMessage({ a: 1 }, { taskId: 't', dataModel: dm }),
    callMessage({}, { contextId: 'c1', dataModel: dm }),
  ]) {
    assert.deepEqual(m.metadata.a2uiRendererDataModel, dm);
  }
  assert.equal(userMessage('hi').metadata.a2uiRendererDataModel, undefined);
});

test('a press on a function the renderer does not implement calls the agent', () => {
  const s = surfaces([
    { version: V, createSurface: { surfaceId: 'stock', catalogId: BASIC_CATALOG_ID, components: FORM, dataModel: { sku: 'A-1' } } },
  ]).get('stock');
  const button = focusables(s).find((f) => f.id === 'check');
  const edits = setText(new Map(), s, focusables(s)[0], 'Z-9');
  const p = press(s, edits, button);
  assert.equal(p.kind, 'call');
  assert.equal(p.name, 'lookupStock');
  const body = p.call.callAgentFunction;
  assert.equal(body.surfaceId, 'stock');
  assert.deepEqual(body.callFunction, { '@call': 'lookupStock', catalogId: BASIC_CATALOG_ID, args: { sku: 'Z-9' } }, 'the catalog named, the args resolved');
  assert.match(body.functionCallId, /^ui-call-/);
  // Held to renderer_to_agent.json — with the call's function as any
  // function, since the basic catalog does not declare it.
  const a = ajv();
  a.removeSchema('https://a2ui.org/specification/v1_0/catalog.json');
  a.addSchema({
    $id: 'https://a2ui.org/specification/v1_0/catalog.json',
    $defs: { anyFunction: { type: 'object', properties: { '@call': { type: 'string' }, args: { type: 'object' } }, required: ['@call'] } },
  });
  const validate = a.compile(vendored('renderer_to_agent.json'));
  assert.ok(validate(p.call), JSON.stringify(validate.errors));
  // The basic catalog's own functions stay the renderer's.
  const local = surfaces([
    {
      version: V,
      createSurface: {
        surfaceId: 'l',
        catalogId: BASIC_CATALOG_ID,
        components: [
          { id: 'root', component: 'Button', child: 't', action: { functionCall: { '@call': 'openUrl', args: { url: 'https://a2ui.org' } } } },
          { id: 't', component: 'Text', text: 'Docs' },
        ],
      },
    },
  ]).get('l');
  assert.equal(press(local, new Map(), focusables(local)[0]).kind, 'openUrl');
  // A call names its own catalog when it has one.
  const own = agentCall(s, new Map(), { '@call': 'f', catalogId: 'https://x.example/c.json', args: {} }, '', 'id-1');
  assert.deepEqual(own.callAgentFunction.callFunction.catalogId, 'https://x.example/c.json');
  assert.equal(own.callAgentFunction.functionCallId, 'id-1');
});

test('the answer is read off the task the agent answers on, and said in words', () => {
  const answer = { functionCallId: 'id-1', value: { inStock: true } };
  const t = normalizeTask({
    id: 'tf',
    contextId: 'c1',
    status: {
      state: 'TASK_STATE_COMPLETED',
      timestamp: '2026-12-07T10:00:00Z',
      message: {
        role: 'ROLE_AGENT',
        messageId: 's1',
        parts: [{ text: 'The agent function answered.' }, { data: [{ version: V, agentFunctionResponse: answer }], metadata: { mimeType: 'application/a2ui+json' } }],
      },
    },
  });
  const got = functionAnswerOf(t, 'id-1');
  assert.deepEqual(got, { version: '1.0', agentFunctionResponse: answer });
  assert.equal(functionAnswerOf(t, 'other'), undefined);
  assert.equal(functionAnswerText('lookupStock', got), 'lookupStock → {"inStock":true}');
  assert.equal(
    functionAnswerText('lookupStock', { agentFunctionResponse: { functionCallId: 'x', error: { code: 'TIMEOUT', message: 'late' } } }),
    'lookupStock failed: TIMEOUT — late',
  );
});
