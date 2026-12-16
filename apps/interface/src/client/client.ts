// SPDX-License-Identifier: AGPL-3.0-only
/**
 * `AgentdClient` — agentd's declared extensions on top of the core A2A client.
 *
 * {@link A2aClient} speaks what any A2A 1.0 agent understands. This class adds
 * command (the workload ops, as a DataPart), operator (the control plane and
 * the reads, as methods `agentd.operator/<op>`), events (the observation
 * feed) and task-annotations (agentd's facts about a task) — each only when
 * the card this session was opened from DECLARES it. A call the card does not
 * back is refused here, before anything reaches the wire: a command DataPart
 * sent to an agent that never promised to read one as a command is just a
 * message, and a model on the other end may act on it.
 *
 * Thin by design (RFC 0032): the daemon hosts state, tools and secrets; this
 * class only forwards intent and reads projections.
 */

import { a2uiMessagesOf, functionAnswerOf, isA2uiPart } from './a2ui.js';
import {
  A2uiBlock,
  ClientError,
  ConsentGate,
  Endpoint,
  FeedEvent,
  FeedGoodbye,
  FeedHello,
  HistoryMessage,
  InputRequest,
  Json,
  TaskLink,
  TaskState,
  TaskView,
  TERMINAL_STATES,
} from './types.js';
import { call, CallOptions, rpcStream } from './wire.js';
import { A2aClient, actionMessage, callMessage, commandMessage, ListQuery, MessageTarget, structuredMessage, userMessage } from './a2a.js';
import type { Capabilities } from './discovery.js';
import {
  COMMAND_EXTENSION,
  EVENTS_EXTENSION,
  EVENTS_METHOD,
  OPERATOR_EXTENSION,
  OPERATOR_OPS,
  operatorMethod,
  OPS,
  STRUCTURED_INPUT_EXTENSION,
  TASK_ANNOTATIONS_EXTENSION,
} from './ext.js';
import { requireSecureUrl } from './auth.js';

type Obj = { [k: string]: Json };

function obj(v: Json | undefined): Obj | undefined {
  return v !== null && v !== undefined && typeof v === 'object' && !Array.isArray(v) ? v : undefined;
}

function str(v: Json | undefined): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

/** Epoch ms of an RFC 3339 timestamp (how ProtoJSON spells a Timestamp). */
function epochMs(v: Json | undefined): number | undefined {
  if (typeof v !== 'string') return undefined;
  const ms = Date.parse(v);
  return Number.isNaN(ms) ? undefined : ms;
}

/** The text parts of a part list, joined; its data parts; and its A2UI messages apart. */
function partsOf(parts: Json | undefined): { text: string[]; data: Json[]; a2ui: Json[] } {
  const text: string[] = [];
  const data: Json[] = [];
  for (const raw of Array.isArray(parts) ? parts : []) {
    const p = obj(raw);
    if (!p) continue;
    if (typeof p.text === 'string' && p.text.length > 0) text.push(p.text);
    else if (p.data !== undefined && !isA2uiPart(p)) data.push(p.data);
  }
  return { text, data, a2ui: a2uiMessagesOf(parts) };
}

/**
 * The Structured Input request a status message's parts carry: its one
 * `input_schema` part, and the `validation_error` part beside it after a
 * refused answer. None when no part is tagged as a schema.
 */
export function inputRequestOf(parts: Json | undefined): InputRequest | undefined {
  let request: InputRequest | undefined;
  let errors: Json | undefined;
  for (const raw of Array.isArray(parts) ? parts : []) {
    const p = obj(raw);
    const tag = obj(obj(p?.metadata)?.[STRUCTURED_INPUT_EXTENSION]);
    if (!p || !tag || p.data === undefined) continue;
    if (tag.type === 'input_schema' && request === undefined) {
      request = { schema: p.data };
      const id = str(tag.id);
      if (id !== undefined) request.id = id;
    } else if (tag.type === 'validation_error') {
      errors = p.data;
    }
  }
  if (request && errors !== undefined) request.errors = errors;
  return request;
}

const LINK_KINDS: ReadonlySet<string> = new Set(['run', 'subagent', 'turn']);

/** Read the task-annotations object into the view's annotation fields. */
function annotationsOf(a: Obj): Partial<TaskView> {
  const out: Partial<TaskView> = {};
  const link = obj(a.link);
  const kind = str(link?.kind);
  const id = str(link?.id);
  if (kind !== undefined && LINK_KINDS.has(kind) && id !== undefined) {
    out.link = { kind: kind as TaskLink['kind'], id };
  }
  const principal = str(a.principal);
  if (principal !== undefined) out.principal = principal;
  const command = str(a.command);
  if (command !== undefined) out.command = command;
  const created = epochMs(a.created);
  if (created !== undefined) out.created = created;
  if (Array.isArray(a.statusHistory)) {
    const hist: { state: TaskState; ts: number }[] = [];
    for (const raw of a.statusHistory) {
      const h = obj(raw);
      const state = str(h?.state);
      const ts = epochMs(h?.ts);
      if (state !== undefined && ts !== undefined) hist.push({ state: state as TaskState, ts });
    }
    out.statusHistory = hist;
  }
  const askChannel = str(a.askChannel);
  if (askChannel !== undefined) out.askChannel = askChannel;
  if (a.securityGate === true) out.securityGate = true;
  const gate = obj(a.consentGate);
  const gateId = str(gate?.gate);
  const gateKind = str(gate?.kind);
  if (gateId !== undefined && (gateKind === 'action' || gateKind === 'authorize' || gateKind === 'device')) {
    const g: ConsentGate = { gate: gateId, kind: gateKind };
    const server = str(gate?.server);
    if (server !== undefined) g.server = server;
    const start = str(gate?.start_uri);
    if (start !== undefined && secureLink(start)) g.startUri = start;
    const verify = str(gate?.verification_uri);
    if (verify !== undefined && secureLink(verify)) g.verificationUri = verify;
    const code = str(gate?.user_code);
    if (code !== undefined) g.userCode = code;
    if (typeof gate?.expires_at === 'number') g.expiresAt = gate.expires_at;
    out.consentGate = g;
  }
  // A link the person is told to open: only one on an https origin, or http
  // on loopback, is kept — a `javascript:` URI would run in the UI's origin.
  const sign = obj(a.signIn);
  const startUri = str(sign?.start_uri);
  if (startUri !== undefined && secureLink(startUri)) {
    const s: NonNullable<TaskView['signIn']> = { startUri };
    const idp = str(sign?.idp);
    if (idp !== undefined) s.idp = idp;
    const at = sign?.expires_at;
    if (typeof at === 'number') s.expiresAt = at;
    out.signIn = s;
  }
  return out;
}

function secureLink(uri: string): boolean {
  try {
    requireSecureUrl(uri);
    return true;
  } catch {
    return false;
  }
}

/** How {@link normalizeTask} reads a task. */
export interface NormalizeOptions {
  /**
   * Read `metadata[task-annotations]`. False when the reply showed the
   * extension was not active for the call: what sits under the key then was
   * not written under the extension's contract, so it is not read as such.
   */
  annotations?: boolean;
}

/**
 * Flatten an A2A `Task` into the client view. Core fields come from the Task;
 * agentd's own facts only from `metadata[<task-annotations URI>]`.
 */
export function normalizeTask(t: Json, o: NormalizeOptions = {}): TaskView | null {
  const task = obj(t);
  const id = str(task?.id);
  if (!task || id === undefined) return null;
  const status = obj(task.status);
  const artifacts: string[] = [];
  const artifactData: Json[] = [];
  for (const raw of Array.isArray(task.artifacts) ? task.artifacts : []) {
    const p = partsOf(obj(raw)?.parts);
    artifacts.push(...p.text);
    artifactData.push(...p.data);
  }
  const history: HistoryMessage[] = [];
  const a2ui: A2uiBlock[] = [];
  for (const raw of Array.isArray(task.history) ? task.history : []) {
    const m = obj(raw);
    const role = m?.role;
    const messageId = str(m?.messageId);
    if (!m || messageId === undefined || (role !== 'ROLE_USER' && role !== 'ROLE_AGENT')) continue;
    const p = partsOf(m.parts);
    const h: HistoryMessage = { messageId, role, text: p.text.join('\n'), data: p.data };
    if (p.a2ui.length > 0) {
      h.a2ui = p.a2ui;
      if (role === 'ROLE_AGENT') a2ui.push({ messageId, messages: p.a2ui });
    }
    history.push(h);
  }
  const statusMessage = obj(status?.message);
  const statusParts = partsOf(statusMessage?.parts);
  const message = statusParts.text;
  // The status message is usually in history too (agentd enters every status
  // into the conversation): painted once, not twice.
  const statusId = str(statusMessage?.messageId);
  if (statusParts.a2ui.length > 0 && (statusId === undefined || !history.some((h) => h.messageId === statusId))) {
    a2ui.push({ messageId: statusId ?? '', messages: statusParts.a2ui });
  }
  const view: TaskView = {
    id,
    contextId: str(task.contextId) ?? '',
    state: (str(status?.state) ?? 'TASK_STATE_UNSPECIFIED') as TaskState,
    artifacts,
    artifactData,
    history,
    updated: epochMs(status?.timestamp) ?? 0,
  };
  if (message.length > 0) view.message = message.join('\n');
  if (a2ui.length > 0) view.a2ui = a2ui;
  const request = inputRequestOf(obj(status?.message)?.parts);
  if (request) view.inputRequest = request;
  const ann = o.annotations === false ? undefined : obj(obj(task.metadata)?.[TASK_ANNOTATIONS_EXTENSION]);
  return ann ? { ...view, ...annotationsOf(ann) } : view;
}

/**
 * An op's reply: a read answers with its document (`message`: over the
 * command extension the Message carrying it; over the operator extension
 * `message` is null and `data` is the method's result), work with a Task.
 */
export type CommandReply =
  | { kind: 'message'; message: Json; data: Json | undefined }
  | { kind: 'task'; task: TaskView; data: Json | undefined };

/** The first DataPart's `data` in a part list. */
function firstData(parts: Json | undefined): Json | undefined {
  for (const raw of Array.isArray(parts) ? parts : []) {
    const p = obj(raw);
    if (p && p.data !== undefined) return p.data;
  }
  return undefined;
}

/**
 * Read a command's `SendMessageResponse`, which is exactly one of:
 * - `{message}` — a read op's answer: `data` is its first DataPart;
 * - `{task}` — work: `data` is the first DataPart of THIS task's result
 *   artifact (`<task id>.result`), and nothing else. A task still working has
 *   none yet, and any other artifact (a model's own data, another task's
 *   result) is not the command's answer, so `data` is then undefined.
 * Anything else is not a command reply, and is refused rather than guessed at.
 */
export function commandReply(result: Json, o: NormalizeOptions = {}): CommandReply {
  const r = obj(result);
  const message = obj(r?.message);
  if (message) return { kind: 'message', message, data: firstData(message.parts) };
  const task = normalizeTask(r?.task ?? null, o);
  if (task) {
    const arts = Array.isArray(obj(r?.task)?.artifacts) ? (obj(r?.task)?.artifacts as Json[]) : [];
    const result = arts.map(obj).find((a) => a?.artifactId === `${task.id}.result`);
    return { kind: 'task', task, data: firstData(result?.parts) };
  }
  throw new ClientError('invalid-response', 'command reply is neither a Task nor a Message');
}

/** The message envelope for a natural-language send. */
export interface SendOptions {
  /** Continue this conversation (omit to open a new one). Ignored with `taskId`. */
  contextId?: string;
  /** Answer this task's input-required gate / continue it. */
  taskId?: string;
  /** Client-chosen message id (defaults to a fresh one). */
  messageId?: string;
  /**
   * Hand back the task at once (default true): progress arrives on the feed
   * or a task stream, and a display client must not freeze for a whole turn.
   */
  returnImmediately?: boolean;
}

/** Who `authSessionsRevoke` ends. */
export type RevokeTarget = { sid: string } | { name: string } | { all: true };

export class AgentdClient {
  readonly ep: Endpoint;
  /** What the card this client was opened from declares. */
  readonly caps: Capabilities;
  private readonly a2a: A2aClient;
  /**
   * The renderer's data model to send with every message
   * (`a2uiRendererDataModel`): set by a display client to what its surfaces
   * that asked for it (`sendDataModel`) hold now. Undefined sends none.
   */
  rendererDataModel: (() => Json | undefined) | undefined;

  constructor(ep: Endpoint, caps: Capabilities) {
    this.ep = ep;
    this.caps = caps;
    this.a2a = new A2aClient(ep);
  }

  /**
   * The card offers `op` to this caller: a command op or a workflow's
   * command on the command extension, or an operator op's method.
   */
  offers(op: string): boolean {
    const c = this.caps.command;
    const o = this.caps.operator;
    return (c !== null && (c.ops.has(op) || c.commands.some((x) => x.op === op))) || (o !== null && o.ops.has(op));
  }

  /**
   * task-annotations rides every call that returns tasks, when declared —
   * it is what carries a task's link, principal and gate schema.
   */
  private annotated(): string[] {
    return this.caps.annotations ? [TASK_ANNOTATIONS_EXTENSION] : [];
  }

  /** Options for a core task call: annotations only, depended on by nothing. */
  private core(signal?: AbortSignal): CallOptions {
    return { exts: this.annotated(), signal };
  }

  /**
   * Whether a reply may be read for annotations: yes unless the server
   * echoed `A2A-Extensions` and left the extension out of it. An absent echo
   * is advisory (it is a SHOULD), and then the card governs.
   */
  private annotationsIn(echo: string[] | null): NormalizeOptions {
    return { annotations: this.caps.annotations && (echo === null || echo.includes(TASK_ANNOTATIONS_EXTENSION)) };
  }

  // ---- conversation ------------------------------------------------------

  /**
   * Send a natural-language message. An agent may answer with a task (the
   * usual case) or directly with a message (`reply`).
   */
  async send(
    text: string,
    opts: SendOptions = {},
  ): Promise<{ task: TaskView | null; reply?: Json; messageId: string }> {
    const message = userMessage(text, { ...opts, dataModel: this.rendererDataModel?.() });
    const messageId = message.messageId as string;
    const r = await this.a2a.sendMessage(message, { returnImmediately: opts.returnImmediately ?? true }, this.core());
    const task = r.task ? normalizeTask(r.task, this.annotationsIn(r.echo)) : null;
    return r.message ? { task, reply: r.message, messageId } : { task, messageId };
  }

  /**
   * Answer a task's open Structured Input request with `data`: one
   * `structured_input` DataPart carrying the request's id, marked with the
   * extension. The agent validates it against the request's schema; one it
   * refuses comes back as the task asking again, with the errors.
   */
  async answer(
    taskId: string,
    request: InputRequest,
    data: Json,
  ): Promise<{ task: TaskView | null; reply?: Json; messageId: string }> {
    const message = structuredMessage(data, { taskId, requestId: request.id, dataModel: this.rendererDataModel?.() });
    const messageId = message.messageId as string;
    const r = await this.a2a.sendMessage(message, { returnImmediately: true }, this.core());
    const task = r.task ? normalizeTask(r.task, this.annotationsIn(r.echo)) : null;
    return r.message ? { task, reply: r.message, messageId } : { task, messageId };
  }

  /**
   * Send a user's action on an A2UI surface (an A2UI `action` message, see
   * {@link actionMessage}) to `to`: the task that painted the surface, or
   * its conversation once that task has ended.
   */
  async act(action: Json, to: Pick<MessageTarget, 'taskId' | 'contextId'>): Promise<{ task: TaskView | null; reply?: Json; messageId: string }> {
    const message = actionMessage(action, { ...to, dataModel: this.rendererDataModel?.() });
    const messageId = message.messageId as string;
    const r = await this.a2a.sendMessage(message, { returnImmediately: true }, this.core());
    const task = r.task ? normalizeTask(r.task, this.annotationsIn(r.echo)) : null;
    return r.message ? { task, reply: r.message, messageId } : { task, messageId };
  }

  /**
   * Call an agent function: send the renderer's `callAgentFunction`
   * message (see {@link callMessage}) in the surface's conversation, and
   * wait for the task the agent answers it on to finish. Resolves to the
   * `agentFunctionResponse` message (its `value` or its `error`); rejects
   * when no answer comes within `timeoutMs` (the renderer's own default, 30s).
   */
  async callFunction(call: Json, to: { contextId?: string } = {}, o: { timeoutMs?: number; pollMs?: number } = {}): Promise<Json> {
    const message = callMessage(call, { contextId: to.contextId, dataModel: this.rendererDataModel?.() });
    const id = ((call as { callAgentFunction?: { functionCallId?: Json } }).callAgentFunction?.functionCallId ?? '') as string;
    const deadline = Date.now() + (o.timeoutMs ?? 30_000);
    const r = await this.a2a.sendMessage(message, { returnImmediately: true }, this.core());
    let task = r.task ? normalizeTask(r.task, this.annotationsIn(r.echo)) : null;
    for (;;) {
      const answer = functionAnswerOf(task, id);
      if (answer) return answer;
      if (!task) throw new ClientError('invalid-response', 'the agent answered an agent function call with no task');
      if (TERMINAL_STATES.has(task.state)) throw new ClientError('invalid-response', `the agent function's task ended ${task.state} with no answer`);
      if (Date.now() > deadline) throw new ClientError('timeout', `no answer to the agent function call ${id} in time`);
      await new Promise((res) => setTimeout(res, o.pollMs ?? 150));
      task = await this.getTask(task.id);
    }
  }

  /**
   * Send one command op. Refused locally — no request is made — when the
   * card declares no command extension or does not offer `op`. The call
   * activates the command extension and REQUIRES it: a present echo without it means the
   * agent did not run this as a command, and its answer is not trusted.
   */
  async command(
    op: string,
    args: Obj = {},
    o: { contextId?: string; returnImmediately?: boolean; signal?: AbortSignal } = {},
  ): Promise<CommandReply> {
    if (OPERATOR_OPS.has(op)) return this.operator(op, args, o);
    if (this.caps.command === null) {
      throw new ClientError('extension-not-declared', `${op}: this agent does not declare ${COMMAND_EXTENSION}`);
    }
    if (!this.offers(op)) {
      throw new ClientError('op-not-offered', `${op} is not offered by this agent (its card does not list the op)`);
    }
    const message = commandMessage(op, args, { contextId: o.contextId });
    const r = await this.a2a.sendMessage(
      message,
      { returnImmediately: o.returnImmediately ?? false },
      { exts: [COMMAND_EXTENSION, ...this.annotated()], require: [COMMAND_EXTENSION], signal: o.signal },
    );
    return commandReply(r.task ? { task: r.task } : { message: r.message ?? null }, this.annotationsIn(r.echo));
  }

  /**
   * Call one operator op as its method, `agentd.operator/<op>`. Refused
   * locally — no request is made — when the card declares no operator
   * extension or does not offer `op`. The call activates the extension and
   * REQUIRES it in a present echo. A read's result is its document; work's
   * is the Task it created, followed with GetTask until it stops working
   * unless `returnImmediately`.
   */
  async operator(
    op: string,
    args: Obj = {},
    o: { returnImmediately?: boolean; signal?: AbortSignal } = {},
  ): Promise<CommandReply> {
    const caps = this.caps.operator;
    if (caps === null) {
      throw new ClientError('extension-not-declared', `${op}: this agent does not declare ${OPERATOR_EXTENSION}`);
    }
    if (!caps.ops.has(op)) {
      throw new ClientError('op-not-offered', `${op} is not offered by this agent (its card does not list the op)`);
    }
    const r = await call(this.ep, operatorMethod(op), args, {
      exts: [OPERATOR_EXTENSION, ...this.annotated()],
      require: [OPERATOR_EXTENSION],
      signal: o.signal,
    });
    const annotations = this.annotationsIn(r.echo);
    // A task method answers with a Task — an id, a contextId, a status
    // whose state is a TaskState — and a read with its document, which is
    // none of those.
    const res = obj(r.result);
    const state = str(obj(res?.status)?.state);
    const isTask = str(res?.id) !== undefined && typeof res?.contextId === 'string' && state?.startsWith('TASK_STATE_');
    let task = isTask ? normalizeTask(r.result, annotations) : null;
    if (task === null) return { kind: 'message', message: null, data: r.result };
    let raw: Json = r.result;
    while (!o.returnImmediately && (task.state === 'TASK_STATE_WORKING' || task.state === 'TASK_STATE_SUBMITTED')) {
      await new Promise((res) => setTimeout(res, 250));
      if (o.signal?.aborted) break;
      const g = await this.a2a.getTask(task.id, undefined, this.core(o.signal));
      const next = normalizeTask(g.result, this.annotationsIn(g.echo));
      if (next === null) break;
      raw = g.result;
      task = next;
    }
    return commandReply({ task: raw }, annotations);
  }

  /** An op's structured answer: a read's document, work's result, or null. */
  private async data(op: string, args: Obj = {}): Promise<Json> {
    return (await this.command(op, args)).data ?? null;
  }

  // ---- tasks -------------------------------------------------------------

  async getTask(id: string, historyLength?: number): Promise<TaskView | null> {
    const r = await this.a2a.getTask(id, historyLength, this.core());
    return normalizeTask(r.result, this.annotationsIn(r.echo));
  }

  /** Every page of ListTasks, up to `maxPages` (see {@link A2aClient.listTasks}). */
  async listTasks(q: ListQuery = {}, maxPages?: number): Promise<{ tasks: TaskView[]; truncated: boolean }> {
    const r = await this.a2a.listTasks(q, this.core(), maxPages);
    const tasks = r.tasks.map(({ task, echo }) => normalizeTask(task, this.annotationsIn(echo)));
    return { tasks: tasks.filter((t): t is TaskView => t !== null), truncated: r.truncated };
  }

  async cancelTask(id: string): Promise<TaskView | null> {
    const r = await this.a2a.cancelTask(id, this.core());
    return normalizeTask(r.result, this.annotationsIn(r.echo));
  }

  // ---- reads (Message replies; no task is created) -----------------------

  /** The `status` document (the bootstrap read). */
  async status(): Promise<Json> {
    return this.data(OPS.status);
  }

  /** Each allowance's spend this period (RFC 0057): the operator's alone,
   * and served only where an allowance is declared. */
  async paymentAllowances(): Promise<Json> {
    return this.data(OPS.paymentAllowances);
  }

  /** The effective config (operator). */
  async config(): Promise<Json> {
    return this.data(OPS.config);
  }

  /** A subagent's status (served without introspection, unlike `.get`). */
  async subagentStatus(handle: string): Promise<Json> {
    return this.data(OPS.subagentStatus, { handle });
  }

  /** A conversation's working plan. */
  async planGet(id?: string): Promise<Json> {
    return this.data(OPS.planGet, id ? { id } : {});
  }

  // Introspection: served only while the daemon has it on.

  /** A conversation's stored transcript. */
  async conversationGet(id: string, limit?: number): Promise<Json> {
    return this.data(OPS.conversationGet, limit ? { id, limit } : { id });
  }

  /** A run with per-step detail. */
  async runGet(run: string): Promise<Json> {
    return this.data(OPS.runGet, { run });
  }

  /** One subagent's detail (instruction, result, attempts…). */
  async subagentGet(handle: string): Promise<Json> {
    return this.data(OPS.subagentGet, { handle });
  }

  /**
   * The last `lines` lines of one subagent's log, and the cursor to read on
   * from: pass it back as `after` for only what was written since. The
   * operator's alone, and served whatever introspection says.
   */
  async subagentLog(handle: string, lines?: number, after?: number): Promise<Json> {
    const args: Obj = { handle };
    if (lines !== undefined) args.lines = lines;
    if (after !== undefined) args.after = after;
    return this.data(OPS.subagentLog, args);
  }

  /** The live log ring, cursored. */
  async debugEvents(after = 0, limit = 200, level?: string): Promise<Json> {
    const args: Obj = { after, limit };
    if (level) args.level = level;
    return this.data(OPS.debugEvents, args);
  }

  // ---- work (Task replies) -----------------------------------------------

  /**
   * Run a workflow. It hands back the WORKING task at once: a run can take
   * minutes, and its progress arrives on the feed or a task stream.
   */
  async workflowRun(workflow: string, inputs?: Json): Promise<{ task: TaskView | null }> {
    const r = await this.command(OPS.workflowRun, inputs !== undefined ? { workflow, inputs } : { workflow }, {
      returnImmediately: true,
    });
    return { task: r.kind === 'task' ? r.task : null };
  }

  async workflowCancel(run: string): Promise<Json> {
    return this.data(OPS.workflowCancel, { run });
  }

  /** Fire a named workflow signal (resumes `wait: {on: signal}` steps). */
  async signal(name: string, payload?: Json, run?: string): Promise<Json> {
    const args: Obj = { name };
    if (payload !== undefined) args.payload = payload;
    if (run) args.run = run;
    return this.data(OPS.workflowSignal, args);
  }

  /**
   * Send a message to a warm subagent or an instance child. `task` is the id
   * of the task the send ran as: the child's answer, once recorded, names it
   * as `reply_to` in `subagent.status`, which is how a reply is told to be
   * this message's and not another's.
   */
  async subagentSend(handle: string, message: string): Promise<{ task: string | null; data: Json }> {
    const r = await this.command(OPS.subagentSend, { handle, message });
    return { task: r.kind === 'task' ? r.task.id : null, data: r.data ?? null };
  }

  /**
   * Stop a subagent.
   *
   * The supervisor owns the process group, so this is a real kill rather than
   * a request the child can decline — which is the point of being able to do
   * it from a UI at all.
   */
  async subagentKill(handle: string, reason?: string): Promise<Json> {
    return this.data(OPS.subagentKill, reason ? { handle, reason } : { handle });
  }

  // ---- admin (operator) --------------------------------------------------

  async drain(reason = 'requested from the interface'): Promise<Json> {
    return this.data(OPS.adminDrain, { reason });
  }

  /** Pause one run, or (no arg) hold the whole instance. Reversible. */
  async pause(run?: string): Promise<Json> {
    return this.data(OPS.adminPause, run ? { run } : {});
  }

  /** Resume a paused run / the instance. */
  async resume(run?: string): Promise<Json> {
    return this.data(OPS.adminResume, run ? { run } : {});
  }

  /** Cancel one run by id, whoever started it — a run with no task included. */
  async cancelRun(run: string, reason?: string): Promise<Json> {
    return this.data(OPS.adminCancel, reason ? { run, reason } : { run });
  }

  /**
   * Runtime-set one of the paths the card lists as settable (until the next
   * reload). Answers `{path, value}` as the daemon parsed it.
   */
  async adminSet(path: string, value: Json): Promise<Json> {
    return this.data(OPS.adminSet, { path, value });
  }

  // ---- sign-in administration (operator) ---------------------------------

  /** Device sign-ins waiting for an operator's decision. */
  async authDevicePending(): Promise<Json> {
    return this.data(OPS.authDevicePending);
  }

  /**
   * Approve a device sign-in as `name`. The name is required: it becomes the
   * principal the device acts as (`user:<name>`), and every session approved
   * under one name shares that principal's tasks — so it is chosen on
   * purpose, never defaulted. `scope` raises it to another configured scope.
   */
  async authDeviceApprove(userCode: string, name: string, scope?: string): Promise<Json> {
    if (name.trim() === '') {
      throw new ClientError('invalid-argument', `approving ${userCode} needs the name it signs in as`);
    }
    const args: Obj = { user_code: userCode, as: name };
    if (scope !== undefined) args.scope = scope;
    return this.data(OPS.authDeviceApprove, args);
  }

  /** Refuse one pending device sign-in, or all of them. */
  async authDeviceDeny(target: { userCode: string } | { all: true }): Promise<Json> {
    return this.data(OPS.authDeviceDeny, 'all' in target ? { all: true } : { user_code: target.userCode });
  }

  /** The live browser/terminal sessions (device and launch). */
  async authSessions(): Promise<Json> {
    return this.data(OPS.authSessions);
  }

  /** End one session by id, every session approved under a name, or all. */
  async authSessionsRevoke(target: RevokeTarget): Promise<Json> {
    const args: Obj = 'sid' in target ? { sid: target.sid } : 'name' in target ? { name: target.name } : { all: true };
    return this.data(OPS.authSessionsRevoke, args);
  }

  // ---- companies -----------------------------------------------------------

  /** Each Company the agent acts at for its User, as the agent knows it now. */
  async companyStatus(): Promise<Json> {
    return this.data(OPS.companyStatus);
  }

  /** Forget the User ID one Company knows the User by: it sees a new User. */
  async companyUserIdReset(company: string): Promise<Json> {
    return this.data(OPS.companyUserIdReset, { company });
  }

  /**
   * Ask the User to sign in at a Company. The task is their gate: it shows
   * where to sign in, takes `cancel`, and ends with how the sign-in ended.
   * Only the agent's configured User may.
   */
  async companySignIn(
    company: string,
    opts: { scopes?: string[]; newAccount?: boolean } = {},
  ): Promise<CommandReply> {
    const args: Obj = { company };
    if (opts.scopes) args.scopes = opts.scopes;
    if (opts.newAccount) args.new_account = true;
    return this.command(OPS.companySignIn, args, { returnImmediately: true });
  }

  /** Sign the User out at a Company: its Account Token is revoked. */
  async companySignOut(company: string): Promise<CommandReply> {
    return this.command(OPS.companySignOut, { company }, { returnImmediately: true });
  }

  /**
   * Sign the per-person operator in at an identity provider and keep their
   * delegation grant. The task says where to sign in, and how it ended.
   */
  async delegationEnrol(
    idp: string,
    opts: { grant?: 'device' | 'authorization_code' } = {},
  ): Promise<CommandReply> {
    const args: Obj = { idp };
    if (opts.grant) args.grant = opts.grant;
    return this.command(OPS.delegationEnrol, args, { returnImmediately: true });
  }

  /** The delegation grants held — never a secret — and the open consent gates. */
  async delegationList(): Promise<Json> {
    return this.data(OPS.delegationList);
  }

  /** Approve one consent gate: the call it holds runs. The person's alone. */
  async delegationApprove(gate: string, nonce: string, argsHash: string): Promise<CommandReply> {
    return this.command(
      OPS.delegationApprove,
      { gate, nonce, args_hash: argsHash },
      { returnImmediately: true },
    );
  }

  /** Deny one consent gate: the call it holds is refused, not made. */
  async delegationDeny(gate: string, nonce: string): Promise<CommandReply> {
    return this.command(OPS.delegationDeny, { gate, nonce }, { returnImmediately: true });
  }

  /** Revoke the delegation grants `target` names: a principal, or `idp:<name>#<sub>`. */
  async delegationRevoke(target: string): Promise<CommandReply> {
    return this.command(OPS.delegationRevoke, { target }, { returnImmediately: true });
  }

  /**
   * Erase a person: their grants revoked, then their personal key destroyed,
   * so what it sealed in the audit chain is unreadable from then on.
   */
  async delegationForget(principal: string): Promise<CommandReply> {
    return this.command(OPS.delegationForget, { principal }, { returnImmediately: true });
  }

  /**
   * A person's consent records from the audit chain, the latest first, each
   * with what the gate showed — or `unreadable` once they were forgotten.
   * The caller's own when `principal` is absent.
   */
  async delegationAudit(principal?: string, limit?: number): Promise<Json> {
    const args: Obj = {};
    if (principal !== undefined) args.principal = principal;
    if (limit !== undefined) args.limit = limit;
    return this.data(OPS.delegationAudit, args);
  }

  // ---- streams -----------------------------------------------------------

  /**
   * Attach to the events observation feed. `onHello`/`onEvent` fire as
   * frames land. Resolves with the goodbye — the cursor to resume from and
   * why the server ended the stream — or `undefined` when the stream ended
   * without one. Rejects on a transport or server error (the transport
   * throws both), and locally, with no request, when the card declares no
   * feed.
   */
  async subscribeEvents(
    fromSeq: number,
    onHello: (h: FeedHello) => void,
    onEvent: (e: FeedEvent) => void,
    signal?: AbortSignal,
  ): Promise<FeedGoodbye | undefined> {
    if (this.caps.events === null) {
      throw new ClientError('extension-not-declared', `this agent does not declare ${EVENTS_EXTENSION}`);
    }
    let goodbye: FeedGoodbye | undefined;
    await rpcStream(
      this.ep,
      EVENTS_METHOD,
      { fromSeq },
      (result) => {
        const r = obj(result);
        if (!r) return;
        if (r.hello) onHello(r.hello as unknown as FeedHello);
        else if (r.event) onEvent(r.event as unknown as FeedEvent);
        else if (r.goodbye) {
          const g = obj(r.goodbye);
          if (typeof g?.seq === 'number') goodbye = { seq: g.seq, reason: str(g.reason) ?? '' };
        }
      },
      { signal, exts: [EVENTS_EXTENSION, ...this.annotated()], require: [EVENTS_EXTENSION] },
    );
    return goodbye;
  }

  /**
   * Attach to one task's stream: the task as it is, then its status and
   * artifact frames until it ends. Rejects on an error — a terminal or
   * unknown task is an answer, not an empty stream — and locally when the
   * card does not declare streaming. A lost stream is followed again by
   * subscribing again, which opens with the task as it now is.
   */
  async subscribeTask(id: string, onFrame: (frame: Json) => void, signal?: AbortSignal): Promise<void> {
    if (!this.caps.streaming) {
      throw new ClientError('op-not-offered', 'this agent does not stream (its card leaves capabilities.streaming off)');
    }
    await this.a2a.subscribeToTask(id, onFrame, this.core(signal));
  }
}
