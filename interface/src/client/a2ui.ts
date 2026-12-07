// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A2UI 1.0 surfaces, as both clients read them (RFC 0059 §5.4).
 *
 * An agent paints a surface on a task as a status message whose parts hold an
 * `application/a2ui+json` DataPart: `data` is a list of A2UI agent→renderer
 * messages (`createSurface`, `updateComponents`, `updateDataModel`,
 * `deleteSurface`). This module is the renderer side of that wire with no
 * framework in it:
 *
 * - what every send advertises ({@link rendererCapabilities}): the A2UI basic
 *   catalog, the one both clients render;
 * - the surfaces a conversation holds, rebuilt from its tasks' messages
 *   ({@link surfacesOf});
 * - the basic catalog as text ({@link renderSurface}) with its data bindings
 *   resolved and its functions evaluated (`a2ui-functions.ts`), each
 *   component's failed `@checks` under it, the components a person can act on
 *   ({@link focusables}), and edits held beside the agent's data model
 *   ({@link Edits});
 * - what a pressed button does ({@link press}): nothing while its checks
 *   fail, else the `action` it sends back ({@link buttonAction},
 *   {@link actionOf}, held to A2UI's `renderer_to_agent.json`) or the URL its
 *   `openUrl` names.
 *
 * The web UI draws the surfaces with the official A2UI renderer and uses only
 * the wire and the surface state from here; the TUI uses all of it.
 *
 * Everything a surface says is the agent's text: the TUI shows it inert.
 */
import { inert, TERMINAL_STATES, type Json, type TaskView } from './types.js';
import { absolutePath, checksOf, coerceToString, evaluate, openUrlTarget, Unevaluated, type CheckState, type Scope, type Value } from './a2ui-functions.js';

export { absolutePath, BASIC_FUNCTIONS, Unevaluated, type CheckState } from './a2ui-functions.js';

type Obj = { [k: string]: Json };

/** The A2UI protocol version both clients speak. */
export const A2UI_VERSION = '1.0';
/** The media type of an A2UI DataPart (set as `mediaType` and `metadata.mimeType`). */
export const A2UI_MIME_TYPE = 'application/a2ui+json';
/** The A2UI 1.0 basic catalog: the components both clients render. */
export const BASIC_CATALOG_ID = 'https://a2ui.org/specification/v1_0/catalogs/basic/catalog.json';
/** The message metadata key a renderer advertises itself under (A2UI's A2A extension). */
export const RENDERER_CAPABILITIES_KEY = 'a2uiRendererCapabilities';

/** The basic catalog's components the TUI draws as text; any other is a placeholder. */
export const TEXT_COMPONENTS = ['Text', 'Card', 'Row', 'Column', 'List', 'Button', 'TextField', 'CheckBox', 'ChoicePicker'] as const;

function obj(v: Json | undefined): Obj | undefined {
  return v !== null && v !== undefined && typeof v === 'object' && !Array.isArray(v) ? v : undefined;
}

/**
 * `a2uiRendererCapabilities`: A2UI 1.0 with the basic catalog. Capabilities
 * are per message (the extension's "capability scoping"), so every send
 * carries them, or the agent answers that turn in words.
 */
export function rendererCapabilities(): Obj {
  return { [A2UI_VERSION]: { supportedCatalogIds: [BASIC_CATALOG_ID] } };
}

/** Whether a part (wire form) is an A2UI DataPart. */
export function isA2uiPart(p: Json | undefined): boolean {
  const o = obj(p);
  return !!o && o.data !== undefined && (o.mediaType === A2UI_MIME_TYPE || obj(o.metadata)?.mimeType === A2UI_MIME_TYPE);
}

/** The A2UI messages a part list carries, in order: each A2UI DataPart's list (or one message). */
export function a2uiMessagesOf(parts: Json | undefined): Json[] {
  const out: Json[] = [];
  for (const p of Array.isArray(parts) ? parts : []) {
    if (!isA2uiPart(p)) continue;
    const data = (p as Obj).data;
    if (Array.isArray(data)) out.push(...data);
    else out.push(data);
  }
  return out;
}

/** The DataPart carrying `messages`, as agentd writes it (and the A2A SDK helper). */
export function a2uiPart(messages: Json[]): Obj {
  return { data: messages, mediaType: A2UI_MIME_TYPE, metadata: { mimeType: A2UI_MIME_TYPE } };
}

// ---- JSON pointers -----------------------------------------------------------

function tokens(pointer: string): string[] {
  if (pointer === '' || pointer === '/') return [];
  return pointer
    .replace(/^\//, '')
    .split('/')
    .map((t) => t.replace(/~1/g, '/').replace(/~0/g, '~'));
}

/** The value at `pointer` in `doc`; undefined when it is not there. */
export function pointerGet(doc: Json | undefined, pointer: string): Json | undefined {
  let cur: Json | undefined = doc;
  for (const t of tokens(pointer)) {
    if (Array.isArray(cur)) cur = /^\d+$/.test(t) ? cur[Number(t)] : undefined;
    else if (obj(cur)) cur = Object.prototype.hasOwnProperty.call(cur, t) ? (cur as Obj)[t] : undefined;
    else return undefined;
  }
  return cur;
}

/**
 * `doc` with `value` at `pointer` (a new document; `doc` is not changed).
 * `null` deletes the key (A2UI `updateDataModel`); missing objects are made.
 */
export function pointerSet(doc: Json | undefined, pointer: string, value: Json): Json {
  const ts = tokens(pointer);
  if (ts.length === 0) return value === null ? {} : value;
  const put = (cur: Json | undefined, i: number): Json => {
    const t = ts[i];
    const last = i === ts.length - 1;
    if (Array.isArray(cur) && /^\d+$/.test(t)) {
      const next = cur.slice();
      const n = Number(t);
      if (last) {
        if (value === null) next.splice(n, 1);
        else next[n] = value;
      } else next[n] = put(cur[n], i + 1);
      return next;
    }
    const next: Obj = { ...(obj(cur) ?? {}) };
    if (last) {
      if (value === null) delete next[t];
      else next[t] = value;
    } else next[t] = put(next[t], i + 1);
    return next;
  };
  return put(doc, 0);
}


// ---- surfaces ------------------------------------------------------------------

/** One surface as it stands. */
export interface UiSurface {
  id: string;
  catalogId?: string;
  /** Components by id, as the agent last defined them. */
  components: Map<string, Obj>;
  /** The data model the agent's messages built. */
  dataModel: Json;
  /** The task whose message last painted it: where its actions go. */
  taskId?: string;
  contextId?: string;
  /**
   * Which `createSurface` made it: the painting task and how many times the
   * surface was created so far. A repainted surface starts with fresh edits;
   * the same messages applied again give the same generation.
   */
  generation: string;
}

/** Where a batch of A2UI messages was read from. */
export interface Origin {
  taskId?: string;
  contextId?: string;
}

/** How many times each surface id was created, per surface map. */
const creates = new WeakMap<Map<string, UiSurface>, Map<string, number>>();

/**
 * Apply one agent→renderer message to `surfaces` (changed in place). A
 * message on a surface that is not there is ignored; a second
 * `createSurface` replaces the surface, so a conversation rebuilt from its
 * tasks in a slightly different order still ends where the agent left it.
 */
export function applyA2ui(surfaces: Map<string, UiSurface>, message: Json, origin: Origin = {}): void {
  const m = obj(message);
  if (!m || m.version !== A2UI_VERSION) return;
  const create = obj(m.createSurface);
  if (create && typeof create.surfaceId === 'string') {
    const counts = creates.get(surfaces) ?? new Map<string, number>();
    creates.set(surfaces, counts);
    const n = (counts.get(create.surfaceId) ?? 0) + 1;
    counts.set(create.surfaceId, n);
    const s: UiSurface = {
      id: create.surfaceId,
      components: new Map(),
      dataModel: obj(create.dataModel) ?? {},
      generation: `${origin.taskId ?? ''}/${n}`,
      ...origin,
    };
    if (typeof create.catalogId === 'string') s.catalogId = create.catalogId;
    for (const c of Array.isArray(create.components) ? create.components : []) {
      const co = obj(c);
      if (co && typeof co.id === 'string') s.components.set(co.id, co);
    }
    surfaces.delete(s.id);
    surfaces.set(s.id, s);
    return;
  }
  const update = obj(m.updateComponents);
  if (update && typeof update.surfaceId === 'string') {
    const s = surfaces.get(update.surfaceId);
    if (!s) return;
    for (const c of Array.isArray(update.components) ? update.components : []) {
      const co = obj(c);
      if (co && typeof co.id === 'string') s.components.set(co.id, co);
    }
    Object.assign(s, origin);
    return;
  }
  const data = obj(m.updateDataModel);
  if (data && typeof data.surfaceId === 'string') {
    const s = surfaces.get(data.surfaceId);
    if (!s) return;
    const path = typeof data.path === 'string' ? data.path : '/';
    s.dataModel = pointerSet(s.dataModel, path, data.value === undefined ? null : data.value);
    Object.assign(s, origin);
    return;
  }
  const del = obj(m.deleteSurface);
  if (del && typeof del.surfaceId === 'string') surfaces.delete(del.surfaceId);
}

/** The A2UI messages a task carries, oldest first: its history's, then its status message's. */
export function taskA2ui(t: TaskView): Json[] {
  return (t.a2ui ?? []).flatMap((b) => b.messages);
}

/** When a task started, for ordering a conversation's tasks. */
function startOf(t: TaskView): number {
  return t.statusHistory?.[0]?.ts ?? t.created ?? t.updated;
}

/**
 * The surfaces conversation `contextId` holds, oldest first: every task of
 * the conversation's A2UI messages, applied in the order the tasks started.
 */
export function surfacesOf(tasks: Iterable<TaskView>, contextId: string | undefined): UiSurface[] {
  if (contextId === undefined || contextId === '') return [];
  const mine = [...tasks].filter((t) => t.contextId === contextId && (t.a2ui?.length ?? 0) > 0);
  mine.sort((a, b) => startOf(a) - startOf(b));
  const surfaces = new Map<string, UiSurface>();
  for (const t of mine) {
    for (const m of taskA2ui(t)) applyA2ui(surfaces, m, { taskId: t.id, contextId: t.contextId });
  }
  return [...surfaces.values()];
}

/**
 * The surface as one `createSurface` (components and data model as they
 * stand), the way a renderer is handed a surface it did not see built.
 */
export function createMessage(s: UiSurface): Obj {
  const create: Obj = { surfaceId: s.id, components: [...s.components.values()], dataModel: s.dataModel };
  if (s.catalogId !== undefined) create.catalogId = s.catalogId;
  return { version: A2UI_VERSION, createSurface: create };
}

// ---- what the person changed -----------------------------------------------

/**
 * What the person typed, ticked or picked, keyed by surface generation and
 * then by the data model pointer a bound input writes (or `#<component key>`
 * for an input bound to nothing). Held apart from the agent's data model so
 * the surface can be rebuilt from the tasks on every change and keep them.
 */
export type Edits = ReadonlyMap<string, Json>;

function editKey(s: UiSurface, slot: string): string {
  return `${s.generation}\u0000${slot}`;
}

/** The slot an input writes: its binding's pointer, else the component itself. */
function slotOf(value: Json | undefined, f: { key: string; basePath: string }): string {
  const v = obj(value);
  if (v && typeof v['@path'] === 'string') return absolutePath(v['@path'], f.basePath);
  return `#${f.key}`;
}

/** `edits` with the input `f` set to `value`. */
export function edit(edits: Edits, s: UiSurface, f: Focusable, value: Json): Edits {
  const next = new Map(edits);
  next.set(editKey(s, slotOf(f.component.value, f)), value);
  return next;
}

/** The scope a surface's values are evaluated in: the person's edits over its data model. */
function scopeOf(s: UiSurface, edits: Edits, basePath: string): Scope {
  return {
    basePath,
    read: (p) => {
      const k = editKey(s, p);
      return edits.has(k) ? edits.get(k) : pointerGet(s.dataModel, p);
    },
  };
}

/** A dynamic value evaluated, with a marker where a function gave no value. */
function evaluated(value: Json | undefined, s: UiSurface, edits: Edits, basePath: string): Value {
  return evaluate(value, scopeOf(s, edits, basePath));
}

/**
 * A dynamic value resolved: a literal as it is, `{"@path"}` from the edits
 * or the data model (relative to the template item at `basePath`), a
 * function call to what the basic catalog's function gives — undefined when
 * it gives nothing (an unknown function, `openUrl`).
 */
export function resolve(value: Json | undefined, s: UiSurface, edits: Edits = new Map(), basePath = ''): Json | undefined {
  const v = evaluated(value, s, edits, basePath);
  return v instanceof Unevaluated ? undefined : v;
}

/** A component's `@checks`, evaluated against the person's edits. */
export function checksState(s: UiSurface, edits: Edits, f: { component: Obj; basePath: string }): CheckState {
  return checksOf(f.component, scopeOf(s, edits, f.basePath));
}

/** An input's current value: what the person set, else what it resolves to. */
function inputValue(s: UiSurface, edits: Edits, c: Obj, key: string, basePath: string): Value {
  const local = editKey(s, `#${key}`);
  if (edits.has(local)) return edits.get(local);
  return evaluated(c.value, s, edits, basePath);
}

/** A value as the TUI shows it: an unevaluated call as its marker. */
function text(v: Value): string {
  return coerceToString(v);
}

// ---- the basic catalog as text ----------------------------------------------

/** A component the person can act on, in the order the surface shows them. */
export interface Focusable {
  /** The component's id, and the template item it was drawn for. */
  key: string;
  id: string;
  basePath: string;
  kind: 'Button' | 'TextField' | 'CheckBox' | 'ChoicePicker';
  component: Obj;
}

/** One row of a surface drawn as text. */
export interface SurfaceLine {
  text: string;
  /** The focusable this row draws, when it draws one. */
  focus?: string;
  /** A button's row, `primary` when the agent marked it the main call to action. */
  button?: 'default' | 'primary';
  /** Secondary text (a caption, a placeholder, a disabled button). */
  dim?: boolean;
  /** A failed check's message, under the component it checks. */
  error?: boolean;
}

interface Walk {
  s: UiSurface;
  edits: Edits;
  focus?: string;
  /** Per-ChoicePicker option cursor, by focus key. */
  cursor: ReadonlyMap<string, number>;
  focusables: Focusable[];
  depth: number;
  seen: Set<string>;
}

const MAX_DEPTH = 32;

/** The ids a child list names, expanded over its template's data. */
function childrenOf(w: Walk, list: Json | undefined, basePath: string): { id: string; basePath: string }[] {
  if (Array.isArray(list)) return list.filter((x): x is string => typeof x === 'string').map((id) => ({ id, basePath }));
  const t = obj(list);
  if (t && typeof t.componentId === 'string' && typeof t.path === 'string') {
    const p = absolutePath(t.path, basePath);
    const items = resolve({ '@path': p }, w.s, w.edits);
    const keys = Array.isArray(items) ? items.map((_, i) => String(i)) : obj(items) ? Object.keys(items as Obj) : [];
    const id = t.componentId;
    return keys.map((k) => ({ id, basePath: `${p.replace(/\/$/, '')}/${k.replace(/~/g, '~0').replace(/\//g, '~1')}` }));
  }
  return [];
}

function lines(s: string, extra: Partial<SurfaceLine> = {}): SurfaceLine[] {
  return s.split('\n').map((l) => ({ text: inert(l), ...extra }));
}

function indent(ls: SurfaceLine[], prefix: string): SurfaceLine[] {
  return ls.map((l) => ({ ...l, text: prefix + l.text }));
}

/** A component's rows. */
function draw(w: Walk, id: string, basePath: string): SurfaceLine[] {
  const c = w.s.components.get(id);
  if (!c) return [{ text: `[missing ${inert(id)}]`, dim: true }];
  const key = basePath ? `${id}@${basePath}` : id;
  if (w.depth >= MAX_DEPTH || w.seen.has(key)) return [{ text: `[${inert(id)}]`, dim: true }];
  w.seen.add(key);
  w.depth += 1;
  try {
    return drawComponent(w, c, id, key, basePath);
  } finally {
    w.depth -= 1;
    w.seen.delete(key);
  }
}

function drawComponent(w: Walk, c: Obj, id: string, key: string, basePath: string): SurfaceLine[] {
  const kind = typeof c.component === 'string' ? c.component : '?';
  const r = (v: Json | undefined) => evaluated(v, w.s, w.edits, basePath);
  // A Checkable's failed checks, as lines under it.
  const checked = (ls: SurfaceLine[]): SurfaceLine[] => {
    const st = checksOf(c, scopeOf(w.s, w.edits, basePath));
    return st.valid ? ls : [...ls, ...st.errors.map((m) => ({ text: `    ✗ ${inert(m)}`, error: true }))];
  };
  const focused = w.focus === key;
  const mark = (on: boolean) => (on ? '› ' : '  ');
  switch (kind) {
    case 'Text': {
      const caption = c.variant === 'caption';
      return lines(text(r(c.text)), caption ? { dim: true } : {});
    }
    case 'Column':
      return childrenOf(w, c.children, basePath).flatMap((ch) => draw(w, ch.id, ch.basePath));
    case 'Row': {
      const parts = childrenOf(w, c.children, basePath).map((ch) => draw(w, ch.id, ch.basePath));
      // One row when every child is one line; a child that wraps stacks them.
      if (parts.every((p) => p.length === 1) && parts.length > 0) {
        const focus = parts.find((p) => p[0].focus)?.[0].focus;
        const row: SurfaceLine = { text: parts.map((p) => p[0].text).join('  ') };
        if (focus !== undefined) row.focus = focus;
        const button = parts.find((p) => p[0].button)?.[0].button;
        if (button !== undefined) row.button = button;
        return [row];
      }
      return parts.flat();
    }
    case 'List': {
      const parts = childrenOf(w, c.children, basePath).map((ch) => draw(w, ch.id, ch.basePath));
      return parts.flatMap((p) => p.map((l, i) => ({ ...l, text: (i === 0 ? '• ' : '  ') + l.text })));
    }
    case 'Card': {
      const inner = typeof c.child === 'string' ? draw(w, c.child, basePath) : [];
      return [{ text: '┌', dim: true }, ...indent(inner, '│ '), { text: '└', dim: true }];
    }
    case 'Button': {
      w.focusables.push({ key, id, basePath, kind: 'Button', component: c });
      const label = typeof c.child === 'string' ? draw(w, c.child, basePath).map((l) => l.text.trim()).join(' ') : inert(id);
      // A button whose checks fail is disabled: drawn dim, and pressing it sends nothing.
      const off = !checksOf(c, scopeOf(w.s, w.edits, basePath)).valid;
      const line: SurfaceLine = { text: `${mark(focused)}[ ${label} ]`, focus: key, button: c.variant === 'primary' ? 'primary' : 'default' };
      if (off) line.dim = true;
      return checked([line]);
    }
    case 'TextField': {
      w.focusables.push({ key, id, basePath, kind: 'TextField', component: c });
      const label = text(r(c.label));
      const value = text(inputValue(w.s, w.edits, c, key, basePath));
      const shown = c.variant === 'obscured' ? '•'.repeat(value.length) : value;
      const placeholder = value === '' ? text(r(c.placeholder)) : '';
      const body = placeholder ? placeholder : shown.replace(/\n/g, ' ⏎ ');
      return checked([{ text: `${mark(focused)}${inert(label)}: ${inert(body)}${focused ? '▌' : ''}`, focus: key, ...(placeholder ? { dim: true } : {}) }]);
    }
    case 'CheckBox': {
      w.focusables.push({ key, id, basePath, kind: 'CheckBox', component: c });
      const on = inputValue(w.s, w.edits, c, key, basePath) === true;
      return checked([{ text: `${mark(focused)}[${on ? 'x' : ' '}] ${inert(text(r(c.label)))}`, focus: key }]);
    }
    case 'ChoicePicker': {
      w.focusables.push({ key, id, basePath, kind: 'ChoicePicker', component: c });
      const multi = c.variant === 'multipleSelection';
      const picked = pickedOf(inputValue(w.s, w.edits, c, key, basePath));
      const at = w.cursor.get(key) ?? 0;
      const label = text(r(c.label));
      const opts = optionsOf(c).map((o, i) => {
        const on = picked.includes(o.value);
        const box = multi ? (on ? '[x]' : '[ ]') : on ? '(•)' : '( )';
        const l = `${box} ${inert(text(r(o.label)))}`;
        return focused && i === at ? `‹${l}›` : l;
      });
      return checked([{ text: `${mark(focused)}${label ? `${inert(label)}: ` : ''}${opts.join('  ')}`, focus: key }]);
    }
    default:
      return [{ text: `[${inert(kind)}]`, dim: true }];
  }
}

function optionsOf(c: Obj): { label: Json; value: string }[] {
  const out: { label: Json; value: string }[] = [];
  for (const o of Array.isArray(c.options) ? c.options : []) {
    const oo = obj(o);
    if (oo && typeof oo.value === 'string') out.push({ label: oo.label ?? oo.value, value: oo.value });
  }
  return out;
}

function pickedOf(v: Value): string[] {
  if (Array.isArray(v)) return v.filter((x): x is string => typeof x === 'string');
  return typeof v === 'string' ? [v] : [];
}

/** How a surface is drawn: the focused input and each picker's option cursor. */
export interface DrawState {
  edits?: Edits;
  focus?: string;
  cursor?: ReadonlyMap<string, number>;
}

function walk(s: UiSurface, st: DrawState): { lines: SurfaceLine[]; focusables: Focusable[] } {
  const w: Walk = { s, edits: st.edits ?? new Map(), cursor: st.cursor ?? new Map(), focusables: [], depth: 0, seen: new Set() };
  if (st.focus !== undefined) w.focus = st.focus;
  const out = s.components.has('root') ? draw(w, 'root', '') : [];
  return { lines: out, focusables: w.focusables };
}

/** A surface drawn as text, from its `root`: the basic catalog's rows, any other component a `[Name]` placeholder. */
export function renderSurface(s: UiSurface, st: DrawState = {}): SurfaceLine[] {
  return walk(s, st).lines;
}

/** The inputs and buttons a surface shows, in the order it shows them. */
export function focusables(s: UiSurface, edits: Edits = new Map()): Focusable[] {
  return walk(s, { edits }).focusables;
}

// ---- interacting ---------------------------------------------------------------

/** `edits` with the TextField `f` holding `value`. */
export function setText(edits: Edits, s: UiSurface, f: Focusable, value: string): Edits {
  return edit(edits, s, f, value);
}

/** The TextField's current text. */
export function textOf(s: UiSurface, edits: Edits, f: Focusable): string {
  return text(inputValue(s, edits, f.component, f.key, f.basePath));
}

/** `edits` with the CheckBox `f` flipped. */
export function toggleCheck(edits: Edits, s: UiSurface, f: Focusable): Edits {
  return edit(edits, s, f, inputValue(s, edits, f.component, f.key, f.basePath) !== true);
}

/** How many options a ChoicePicker offers. */
export function optionCount(f: Focusable): number {
  return optionsOf(f.component).length;
}

/** `edits` with option `i` of the ChoicePicker `f` picked (one) or toggled (many). */
export function pickOption(edits: Edits, s: UiSurface, f: Focusable, i: number): Edits {
  const o = optionsOf(f.component)[i];
  if (!o) return edits;
  const cur = pickedOf(inputValue(s, edits, f.component, f.key, f.basePath));
  const multi = f.component.variant === 'multipleSelection';
  const next = multi ? (cur.includes(o.value) ? cur.filter((v) => v !== o.value) : [...cur, o.value]) : [o.value];
  return edit(edits, s, f, next);
}

/**
 * The `action` (renderer→agent) a button press sends: its `event`'s name,
 * the context with every binding resolved against the person's edits and the
 * data model, and `userMessage` when the event has one. Null for a button
 * whose action is a renderer-side function call — nothing goes to the agent.
 */
export function buttonAction(s: UiSurface, edits: Edits, f: Focusable, now: Date = new Date()): Obj | null {
  const event = obj(obj(f.component.action)?.event);
  if (!event || typeof event.name !== 'string') return null;
  const context: Obj = {};
  for (const [k, v] of Object.entries(obj(event.context) ?? {})) {
    const value = resolve(v, s, edits, f.basePath);
    context[k] = value === undefined ? null : value;
  }
  const action: Obj = {
    name: event.name,
    surfaceId: s.id,
    sourceComponentId: f.id,
    timestamp: now.toISOString(),
    context,
  };
  const um = resolve(event.userMessage, s, edits, f.basePath);
  if (typeof um === 'string') action.userMessage = um;
  return { version: A2UI_VERSION, action };
}

/** What pressing a button does. */
export type Press =
  /** Send this A2UI `action` to the agent. */
  | { kind: 'action'; action: Obj }
  /** Nothing: the button's checks fail (their messages). */
  | { kind: 'blocked'; errors: string[] }
  /** `openUrl`: show this http(s) URL; a terminal opens nothing itself. */
  | { kind: 'openUrl'; url: string }
  /** A renderer-side call that did nothing, and why. */
  | { kind: 'local'; note: string };

/**
 * What a press of the button `f` does, as the A2UI basic catalog says: a
 * button whose `@checks` fail is disabled; an `event` becomes the `action`
 * sent to the agent; a `functionCall` runs in the renderer, and of the basic
 * catalog's only `openUrl` does anything there — it gives the URL back, only
 * when it is http(s).
 */
export function press(s: UiSurface, edits: Edits, f: Focusable, now: Date = new Date()): Press {
  const st = checksState(s, edits, f);
  if (!st.valid) return { kind: 'blocked', errors: st.errors };
  const action = buttonAction(s, edits, f, now);
  if (action !== null) return { kind: 'action', action };
  const fn = obj(obj(f.component.action)?.functionCall);
  if (!fn || typeof fn['@call'] !== 'string') return { kind: 'local', note: 'this button has no action' };
  if (fn['@call'] === 'openUrl' && (fn.catalogId === undefined || fn.catalogId === BASIC_CATALOG_ID)) {
    const t = openUrlTarget(fn, scopeOf(s, edits, f.basePath));
    return 'url' in t ? { kind: 'openUrl', url: t.url } : { kind: 'local', note: `openUrl refused: ${t.refused}` };
  }
  const v = evaluated(fn, s, edits, f.basePath);
  return { kind: 'local', note: v instanceof Unevaluated ? `nothing done: ${v.toString()}` : `${fn['@call']} ran in the renderer; nothing is sent to the agent` };
}

/**
 * The A2UI `action` message for what a renderer reports (the official
 * renderer's `ActionPayload`, or {@link buttonAction}'s): only the fields
 * `renderer_to_agent.json` defines.
 */
export function actionOf(p: {
  name: string;
  surfaceId: string;
  sourceComponentId: string;
  timestamp: string;
  context?: Record<string, unknown>;
  userMessage?: string;
}): Obj {
  const action: Obj = {
    name: p.name,
    surfaceId: p.surfaceId,
    sourceComponentId: p.sourceComponentId,
    timestamp: p.timestamp,
    context: JSON.parse(JSON.stringify(p.context ?? {})) as Obj,
  };
  if (typeof p.userMessage === 'string') action.userMessage = p.userMessage;
  return { version: A2UI_VERSION, action };
}

/** How a sent action reads in the transcript: its name and context. */
export function actionText(message: Json): string {
  const a = obj(obj(message)?.action);
  if (!a) return 'A2UI action';
  const ctx = obj(a.context);
  const tail = ctx && Object.keys(ctx).length > 0 ? ` ${JSON.stringify(ctx)}` : '';
  return `${typeof a.userMessage === 'string' ? a.userMessage : `▸ ${text(a.name)}`}${tail}`;
}

/**
 * Where an action on `s` goes: the task that painted it while that task can
 * still take a message (a gate waiting on the surface is answered there),
 * else the surface's conversation, as its next user message.
 */
export function actionTarget(s: UiSurface, tasks: ReadonlyMap<string, TaskView>): { taskId: string } | { contextId: string } | Record<string, never> {
  const t = s.taskId !== undefined ? tasks.get(s.taskId) : undefined;
  if (t && !TERMINAL_STATES.has(t.state)) return { taskId: t.id };
  const ctx = t?.contextId ?? s.contextId;
  return ctx ? { contextId: ctx } : {};
}
