// SPDX-License-Identifier: AGPL-3.0-only
// LIVE end-to-end (RFC 0059 §5.6): a real agentd daemon with an
// `a2ui.functions` workflow. A `ui` step paints a surface that asks for its
// data model and calls an agent function; the TUI's press and the web UI's
// renderer core (`@a2ui/web_core`'s own `callAgentFunction` routing) both
// call it and get the workflow's answer, and the person's values reach the
// step with their action, as the data model the surface asked for.
//
// Gated like live.e2e.mjs: AGENTD_E2E_BIN names an agentd built with
// `--features a2a,internal-mocks`.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { MessageProcessor } from '@a2ui/web_core';
import { basicCatalog } from '@a2ui/web_core/catalogs/basic/v1';
import { AgentdClient, actionTarget, createMessage, edit, focusables, openSession, press, rendererDataModel, surfacesOf } from '../dist/client/index.js';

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

// `lookupStock` is declared nowhere but here: the basic catalog's, which a
// renderer routes to the agent because it does not implement it.
const CONFIG = `
a2ui:
  functions:
    - name: lookupStock
      workflow: stock-lookup
      args: {type: object, properties: {sku: {type: string}}, required: [sku]}
      timeout: 10s
workflows:
  - name: stock-lookup
    steps:
      start: {kind: manual}
      done: {kind: finish, depends_on: [start], output: {inStock: true, sku: "{{ inputs.sku }}"}}
  - name: stock
    steps:
      start: {kind: manual}
      form:
        kind: ui
        depends_on: [start]
        surface: stock-form
        text: Check stock
        await: action
        send_data_model: true
        components:
          - {id: root, component: Column, children: [sku, check, done]}
          - {id: sku, component: TextField, label: SKU, value: {"@path": /sku}}
          - id: check
            component: Button
            child: check_t
            action: {functionCall: {"@call": lookupStock, args: {sku: {"@path": /sku}}}}
          - {id: check_t, component: Text, text: In stock?}
          - id: done
            component: Button
            child: done_t
            action: {event: {name: done}}
          - {id: done_t, component: Text, text: Done}
        data: {sku: A-1}
      finish: {kind: finish, depends_on: [form], output: "kept {{ steps.form.output.dataModel.sku }}"}
`;

async function daemon(t) {
  const dir = mkdtempSync(join(tmpdir(), 'agentd-live-a2ui-sync-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const playbook = join(dir, 'playbook.json');
  writeFileSync(playbook, JSON.stringify({ turns: [{ content: 'ok' }] }));
  const port = await freePort();
  const TOKEN = `live-a2ui-sync-${process.pid}-${Date.now()}`;
  const cfg = join(dir, 'agentd.yaml');
  writeFileSync(
    cfg,
    [
      'agent:',
      '  name: live-a2ui-sync',
      '  instruction: You are a test agent.',
      '  preflight: never',
      'intelligence:',
      `  endpoints: "mock:file:${playbook}"`,
      '  model: mock',
      'store:',
      '  kind: memory',
      'a2a:',
      `  listen: http://127.0.0.1:${port}`,
      '  bearer: "{{secret:AGENTD_LIVE_A2UI_SYNC}}"',
      'lifecycle:',
      '  run_until: drained',
      '  drain_timeout: 2s',
      CONFIG,
    ].join('\n'),
  );
  const log = join(dir, 'daemon.log');
  const child = spawn(BIN, ['--config', cfg], { stdio: ['ignore', 'ignore', openSync(log, 'w')], env: { ...process.env, AGENTD_LIVE_A2UI_SYNC: TOKEN } });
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

test('live: agent functions from both clients, and the data model the surface asked for', { skip }, async (t) => {
  const { client, log } = await daemon(t);
  const started = await client.workflowRun('stock');
  const task = await until(
    async () => {
      const x = await client.getTask(started.task.id);
      return x?.state === 'TASK_STATE_INPUT_REQUIRED' && (x.a2ui?.length ?? 0) > 0 ? x : null;
    },
    20000,
    () => `the form (${readOr(log).slice(-2000)})`,
  );
  const tasks = new Map([[task.id, task]]);
  const [surface] = surfacesOf(tasks.values(), task.contextId);
  assert.equal(surface?.id, 'stock-form');
  assert.equal(surface.sendDataModel, true, 'the surface asks for its data model');

  // The TUI: a press on the function's button is a call, answered by the
  // workflow's run.
  const find = (edits, id) => focusables(surface, edits).find((f) => f.id === id);
  let edits = edit(new Map(), surface, find(new Map(), 'sku'), 'Z-9');
  const p = press(surface, edits, find(edits, 'check'));
  assert.equal(p.kind, 'call');
  const answer = await client.callFunction(p.call, { contextId: surface.contextId });
  assert.deepEqual(answer.agentFunctionResponse.value, { inStock: true, sku: 'Z-9' }, JSON.stringify(answer));
  assert.equal(answer.agentFunctionResponse.functionCallId, p.call.callAgentFunction.functionCallId);
  // A call the declaration refuses is answered with the error.
  const bad = { version: '1.0', callAgentFunction: { ...p.call.callAgentFunction, functionCallId: 'bad-1', callFunction: { '@call': 'lookupStock', catalogId: p.call.callAgentFunction.callFunction.catalogId, args: {} } } };
  const refused = await client.callFunction(bad, { contextId: surface.contextId });
  assert.equal(refused.agentFunctionResponse.error.code, 'INVALID_FUNCTION_CALL');

  // The web UI: the official renderer core routes the function it does not
  // implement through its outbound listener; the client calls the agent and
  // hands the answer back, which settles the renderer's call.
  const web = new MessageProcessor([basicCatalog], () => {}, {
    outboundListener: (m) => {
      if (!m.callAgentFunction) return;
      void client.callFunction(m, { contextId: surface.contextId }).then((a) => web.processMessages([a]));
    },
  });
  web.processMessages([createMessage(surface)]);
  const value = await web.callAgentFunction('stock-form', { '@call': 'lookupStock', catalogId: surface.catalogId, args: { sku: 'W-3' } });
  assert.deepEqual(value, { inStock: true, sku: 'W-3' });
  // …and reports the person's values as the surface asked.
  web.model.getSurface('stock-form').dataModel.set('/sku', 'W-3');
  assert.deepEqual(web.getRendererDataModel('1.0'), { version: '1.0', surfaces: { 'stock-form': { sku: 'W-3' } } });
  web.dispose();

  // The person's values ride the action as the data model, and the step
  // reads them.
  client.rendererDataModel = () => rendererDataModel([surface], edits);
  const done = press(surface, edits, find(edits, 'done'));
  assert.equal(done.kind, 'action');
  await client.act(done.action, actionTarget(surface, tasks));
  const finished = await until(
    async () => {
      const x = await client.getTask(task.id);
      return x?.state === 'TASK_STATE_COMPLETED' ? x : null;
    },
    20000,
    () => `the run to finish (${readOr(log).slice(-2000)})`,
  );
  assert.match(JSON.stringify(finished), /kept Z-9/);
});
