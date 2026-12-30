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
 * - the whole basic catalog as text ({@link renderSurface}) with its data bindings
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
import { absolutePath, BASIC_FUNCTIONS, checksOf, coerceToString, evaluate, openUrlTarget, Unevaluated, type CheckState, type Scope, type Value } from './a2ui-functions.js';

export { absolutePath, BASIC_FUNCTIONS, Unevaluated, setLocale as setA2uiLocale, currentLocale as a2uiLocale, localeFromEnv, type CheckState } from './a2ui-functions.js';

type Obj = { [k: string]: Json };

/** The A2UI protocol version both clients speak. */
export const A2UI_VERSION = '1.0';
/** The media type of an A2UI DataPart (set as `mediaType` and `metadata.mimeType`). */
export const A2UI_MIME_TYPE = 'application/a2ui+json';
/** The A2UI 1.0 basic catalog: the components both clients render. */
export const BASIC_CATALOG_ID = 'https://a2ui.org/specification/v1_0/catalogs/basic/catalog.json';
/** The message metadata key a renderer advertises itself under (A2UI's A2A extension). */
export const RENDERER_CAPABILITIES_KEY = 'a2uiRendererCapabilities';
/** The message metadata key a renderer sends its surfaces' data models under (`sendDataModel`). */
export const RENDERER_DATA_MODEL_KEY = 'a2uiRendererDataModel';

/** The basic catalog's components the TUI draws as text: all of them; a component of another catalog is a placeholder. */
export const TEXT_COMPONENTS = [
  'Text',
  'Image',
  'Icon',
  'Video',
  'AudioPlayer',
  'Row',
  'Column',
  'List',
  'Card',
  'Tabs',
  'Modal',
  'Divider',
  'Button',
  'TextField',
  'CheckBox',
  'ChoicePicker',
  'Slider',
  'DateTimeInput',
] as const;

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
  /** The agent asked for the surface's data model with every message (`sendDataModel`). */
  sendDataModel?: boolean;
  /** The task whose message last painted it: where its actions go. */
  taskId?: string;
  contextId?: string;
  /**
   * Which `createSurface` made it: the painting task and how many times the
   * surface was created so far. A repainted surface starts with fresh edits;
   * the same messages applied again give the same generation.
   */
  generation: string;
  /**
   * Set when the clients do not draw the surface: the line they draw instead.
   * It weighs more than {@link MAX_SURFACE_BYTES}, or it would take the
   * conversation past {@link MAX_CONVERSATION_SURFACES} or
   * {@link MAX_CONVERSATION_SURFACE_BYTES}. The surface is then kept empty.
   */
  refused?: string;
}

/**
 * The most one surface may weigh: its components and its data model together,
 * as UTF-8 JSON. A larger surface is not handed to a renderer. The official
 * renderer's validator spends about 150 bytes of memory per byte of a list
 * whose items fail, so an unbounded surface could take the page down.
 */
export const MAX_SURFACE_BYTES = 256 << 10;
/** The most surfaces one conversation draws: agentd keeps no more. */
export const MAX_CONVERSATION_SURFACES = 64;
/** The most its drawn surfaces weigh together: agentd keeps no more. */
export const MAX_CONVERSATION_SURFACE_BYTES = 1 << 20;

/** The UTF-8 length of `text`, without encoding it. */
function utf8Length(text: string): number {
  let n = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length && (text.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {
      n += 4;
      i++;
    } else n += 3;
  }
  return n;
}

/** What `s` weighs: its components and data model, as UTF-8 JSON. */
export function surfaceBytes(s: UiSurface): number {
  return utf8Length(JSON.stringify({ components: [...s.components.values()], dataModel: s.dataModel }));
}

/** `s` emptied, with the line drawn in its place. */
function refuse(s: UiSurface, line: string): UiSurface {
  return { ...s, components: new Map(), dataModel: {}, refused: line };
}

/**
 * A conversation's surfaces (oldest first) as the clients may draw them.
 * Each is weighed as the messages left it, so many small updates count
 * together; one over {@link MAX_SURFACE_BYTES} is refused. The rest are drawn
 * oldest first while the conversation stays within
 * {@link MAX_CONVERSATION_SURFACES} and {@link MAX_CONVERSATION_SURFACE_BYTES};
 * past either, the newer ones are refused and the older stay drawn.
 */
export function limitSurfaces(surfaces: readonly UiSurface[]): UiSurface[] {
  let count = 0;
  let total = 0;
  return surfaces.map((s) => {
    const bytes = surfaceBytes(s);
    const id = inert(s.id);
    if (bytes > MAX_SURFACE_BYTES) return refuse(s, `the agent's surface ${id} is too large to draw: ${bytes} bytes; the clients take at most ${MAX_SURFACE_BYTES}`);
    if (count + 1 > MAX_CONVERSATION_SURFACES) return refuse(s, `the agent's surface ${id} is not drawn: the conversation holds ${MAX_CONVERSATION_SURFACES} surfaces already, the most the clients draw`);
    if (total + bytes > MAX_CONVERSATION_SURFACE_BYTES) return refuse(s, `the agent's surface ${id} is not drawn: with its ${bytes} bytes the conversation's surfaces would weigh ${total + bytes}; the clients take at most ${MAX_CONVERSATION_SURFACE_BYTES}`);
    count += 1;
    total += bytes;
    return s;
  });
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
    if (create.sendDataModel === true) s.sendDataModel = true;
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
  // Weighed once, as the messages left each surface: linear in what they hold.
  return limitSurfaces([...surfaces.values()]);
}

/**
 * The surface as one `createSurface` (components and data model as they
 * stand), the way a renderer is handed a surface it did not see built.
 */
export function createMessage(s: UiSurface): Obj {
  const create: Obj = { surfaceId: s.id, components: [...s.components.values()], dataModel: s.dataModel };
  if (s.catalogId !== undefined) create.catalogId = s.catalogId;
  if (s.sendDataModel) create.sendDataModel = true;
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
  kind: 'Button' | 'TextField' | 'CheckBox' | 'ChoicePicker' | 'Slider' | 'DateTimeInput' | 'Tabs' | 'Modal';
  component: Obj;
  /** The Modal whose content it is in, by that Modal's key: `Esc` closes it. */
  modal?: string;
  /** The Modal a press of it opens (it is that Modal's trigger, or in it). */
  opens?: string;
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
  /** Inside the content of this Modal. */
  modal?: string;
  /** Inside the trigger of this Modal. */
  opens?: string;
}

/** A focusable as the walk found it: with the Modal it sits in, or opens. */
function focusable(w: Walk, f: Focusable): void {
  if (w.modal !== undefined) f.modal = w.modal;
  if (w.opens !== undefined) f.opens = w.opens;
  w.focusables.push(f);
}

/** The renderer's own state for a component (a tab picked, a modal open, a draft): never the data model's. */
function local(s: UiSurface, edits: Edits, slot: string): Json | undefined {
  return edits.get(editKey(s, `#${slot}`));
}

function setLocal(edits: Edits, s: UiSurface, slot: string, value: Json): Edits {
  const next = new Map(edits);
  next.set(editKey(s, `#${slot}`), value);
  return next;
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
      focusable(w, { key, id, basePath, kind: 'Button', component: c });
      const label = typeof c.child === 'string' ? draw(w, c.child, basePath).map((l) => l.text.trim()).join(' ') : inert(id);
      // A button whose checks fail is disabled: drawn dim, and pressing it sends nothing.
      const off = !checksOf(c, scopeOf(w.s, w.edits, basePath)).valid;
      const line: SurfaceLine = { text: `${mark(focused)}[ ${label} ]`, focus: key, button: c.variant === 'primary' ? 'primary' : 'default' };
      if (off) line.dim = true;
      return checked([line]);
    }
    case 'TextField': {
      focusable(w, { key, id, basePath, kind: 'TextField', component: c });
      const label = text(r(c.label));
      const value = text(inputValue(w.s, w.edits, c, key, basePath));
      const shown = c.variant === 'obscured' ? '•'.repeat(value.length) : value;
      const placeholder = value === '' ? text(r(c.placeholder)) : '';
      const body = placeholder ? placeholder : shown.replace(/\n/g, ' ⏎ ');
      return checked([{ text: `${mark(focused)}${inert(label)}: ${inert(body)}${focused ? '▌' : ''}`, focus: key, ...(placeholder ? { dim: true } : {}) }]);
    }
    case 'CheckBox': {
      focusable(w, { key, id, basePath, kind: 'CheckBox', component: c });
      const on = inputValue(w.s, w.edits, c, key, basePath) === true;
      return checked([{ text: `${mark(focused)}[${on ? 'x' : ' '}] ${inert(text(r(c.label)))}`, focus: key }]);
    }
    case 'ChoicePicker': {
      focusable(w, { key, id, basePath, kind: 'ChoicePicker', component: c });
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
    case 'Slider': {
      focusable(w, { key, id, basePath, kind: 'Slider', component: c });
      const { min, max } = sliderRange(c);
      const v = sliderValue(inputValue(w.s, w.edits, c, key, basePath), min, max);
      const width = 20;
      const at = max > min ? Math.round(((v - min) / (max - min)) * (width - 1)) : 0;
      const bar = `${'━'.repeat(at)}●${'─'.repeat(width - 1 - at)}`;
      const label = text(r(c.label));
      return checked([{ text: `${mark(focused)}${label ? `${inert(label)}: ` : ''}${bar} ${inert(String(v))}`, focus: key }]);
    }
    case 'DateTimeInput': {
      focusable(w, { key, id, basePath, kind: 'DateTimeInput', component: c });
      const mode = dateMode(c);
      const draft = local(w.s, w.edits, `draft:${key}`);
      const value = typeof draft === 'string' ? draft : text(inputValue(w.s, w.edits, c, key, basePath));
      const label = text(r(c.label));
      const shown = value === '' ? DATE_FORMS[mode] : value;
      const out: SurfaceLine[] = [
        { text: `${mark(focused)}${inert(label || DATE_LABELS[mode])}: ${inert(shown)}${focused ? '▌' : ''}`, focus: key, ...(value === '' ? { dim: true } : {}) },
      ];
      if (value !== '') {
        const problem = dateProblem(value, mode, text(r(c.min)), text(r(c.max)));
        if (problem !== undefined) out.push({ text: `    ✗ ${inert(problem)}`, error: true });
      }
      return checked(out);
    }
    case 'Image':
    case 'Video':
    case 'AudioPlayer': {
      const a11y = obj(c['@accessibility']);
      const about = text(r(a11y?.label ?? c.description));
      const url = mediaUrl(r(c.url));
      const what = kind === 'Image' ? '▣ Image' : kind === 'Video' ? '▶ Video' : '♪ Audio';
      const poster = kind === 'Video' && c.posterUrl !== undefined ? mediaUrl(r(c.posterUrl)) : undefined;
      const parts = [about, url ?? '(no http(s) URL)', poster ? `poster ${poster}` : ''].filter((x) => x !== '');
      return [{ text: `${what}: ${inert(parts.join(' · '))}` }];
    }
    case 'Icon': {
      const name = r(c.name);
      if (obj(name as Json) && typeof (name as Obj).svgPath !== 'undefined') return [{ text: '◆' }];
      const n = typeof name === 'string' ? name : text(name);
      return [{ text: ICONS[n] ?? `:${inert(n)}:` }];
    }
    case 'Divider':
      return [{ text: c.axis === 'vertical' ? '│' : '─'.repeat(32), dim: true }];
    case 'Tabs': {
      const tabs = tabsOf(c);
      if (tabs.length === 0) return [];
      focusable(w, { key, id, basePath, kind: 'Tabs', component: c });
      const at = tabIndex(w.s, w.edits, key, tabs.length);
      const titles = tabs.map((t, i) => {
        const title = inert(text(r(t.title)));
        return i === at ? (focused ? `‹${title}›` : `[${title}]`) : ` ${title} `;
      });
      const child = tabs[at].child;
      return [{ text: `${mark(focused)}${titles.join(' │ ')}`, focus: key }, ...(child ? indent(draw(w, child, basePath), '  ') : [])];
    }
    case 'Modal': {
      const was = { modal: w.modal, opens: w.opens };
      const before = w.focusables.length;
      w.opens = key;
      const trigger = typeof c.trigger === 'string' ? draw(w, c.trigger, basePath) : [];
      w.opens = was.opens;
      const open = local(w.s, w.edits, `open:${key}`) === true;
      let head = trigger;
      // A trigger with nothing to press in it (a Text, an Icon) is pressed as the Modal.
      if (w.focusables.length === before) {
        const f: Focusable = { key, id, basePath, kind: 'Modal', component: c };
        if (w.modal !== undefined) f.modal = w.modal;
        w.focusables.splice(before, 0, f);
        const label = trigger.map((l) => l.text.trim()).join(' ') || inert(id);
        head = [{ text: `${mark(focused)}⧉ ${label}`, focus: key }];
      }
      if (!open || typeof c.content !== 'string') return head;
      w.modal = key;
      const content = draw(w, c.content, basePath);
      w.modal = was.modal;
      return [...head, { text: '╭─ esc closes', dim: true }, ...indent(content, '│ '), { text: '╰', dim: true }];
    }
    default:
      return [{ text: `[${inert(kind)}]`, dim: true }];
  }
}

// ---- the rest of the basic catalog ---------------------------------------------

/** The Material icon names the basic catalog lists, as a glyph a terminal draws one cell wide; any other is `:name:`. */
const ICONS: Record<string, string> = {
  accountCircle: '◉',
  add: '+',
  arrowBack: '←',
  arrowForward: '→',
  attachFile: '⎘',
  calendarToday: '▦',
  call: '✆',
  check: '✓',
  close: '✕',
  delete: '⌫',
  download: '↓',
  edit: '✎',
  event: '▦',
  error: '⊗',
  fastForward: '»',
  favorite: '♥',
  favoriteOff: '♡',
  help: '?',
  home: '⌂',
  info: 'ⓘ',
  locationOn: '⌖',
  mail: '✉',
  menu: '≡',
  moreVert: '⋮',
  moreHoriz: '⋯',
  pause: '‖',
  phone: '✆',
  play: '▶',
  print: '⎙',
  refresh: '↻',
  rewind: '«',
  search: '⌕',
  send: '➤',
  skipNext: '⇥',
  skipPrevious: '⇤',
  star: '★',
  starHalf: '⯨',
  starOff: '☆',
  stop: '■',
  upload: '↑',
};

/** An http(s) URL as text (normalized), else undefined: a terminal shows where media is, and fetches nothing. */
function mediaUrl(v: Value): string | undefined {
  if (typeof v !== 'string') return undefined;
  try {
    const u = new URL(v);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.href : undefined;
  } catch {
    return undefined;
  }
}

function tabsOf(c: Obj): { title: Json; child?: string }[] {
  const out: { title: Json; child?: string }[] = [];
  for (const t of Array.isArray(c.tabs) ? c.tabs : []) {
    const o = obj(t);
    if (o) out.push({ title: o.title ?? '', ...(typeof o.child === 'string' ? { child: o.child } : {}) });
  }
  return out;
}

function tabIndex(s: UiSurface, edits: Edits, key: string, n: number): number {
  const v = local(s, edits, `tab:${key}`);
  return typeof v === 'number' && v >= 0 && v < n ? v : 0;
}

/** A Slider's range: `min` (0 by default) to `max`, and the step its `steps` divisions make (else 1, as a range input's). */
function sliderRange(c: Obj): { min: number; max: number; step: number } {
  const min = typeof c.min === 'number' ? c.min : 0;
  const max = typeof c.max === 'number' && c.max >= min ? c.max : Math.max(min, 100);
  const steps = typeof c.steps === 'number' && c.steps > 0 ? c.steps : undefined;
  return { min, max, step: steps !== undefined && max > min ? (max - min) / steps : 1 };
}

function sliderValue(v: Value, min: number, max: number): number {
  const n = typeof v === 'number' ? v : typeof v === 'string' && v.trim() !== '' ? Number(v) : NaN;
  return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : min;
}

type DateMode = 'date' | 'time' | 'datetime';

/** What a DateTimeInput takes, from its enable flags (a date when neither is set, as the official renderer does). */
function dateMode(c: Obj): DateMode {
  const time = c.enableTime === true;
  const date = c.enableDate === true || (c.enableDate === undefined && !time);
  return date && time ? 'datetime' : time ? 'time' : 'date';
}

const DATE_FORMS: Record<DateMode, string> = { date: 'YYYY-MM-DD', time: 'HH:MM', datetime: 'YYYY-MM-DDTHH:MM' };
const DATE_LABELS: Record<DateMode, string> = { date: 'Date', time: 'Time', datetime: 'Date and time' };

function validDate(s: string): boolean {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  if (!m) return false;
  const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
  return d.getUTCFullYear() === Number(m[1]) && d.getUTCMonth() === Number(m[2]) - 1 && d.getUTCDate() === Number(m[3]);
}

function validTime(s: string): boolean {
  const m = /^(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(s);
  return !!m && Number(m[1]) < 24 && Number(m[2]) < 60 && (m[3] === undefined || Number(m[3]) < 60);
}

/** Whether `s` is what the input takes: ISO 8601 `date`, `time` (`HH:MM[:SS]`) or the two joined by `T`. */
export function dateValid(s: string, mode: DateMode): boolean {
  if (mode === 'date') return validDate(s);
  if (mode === 'time') return validTime(s);
  const [d, t, more] = s.split('T');
  return more === undefined && t !== undefined && validDate(d) && validTime(t);
}

/** What is wrong with a typed date, against its form and `min`/`max` (compared as the ISO text they are). */
function dateProblem(v: string, mode: DateMode, min: string, max: string): string | undefined {
  if (!dateValid(v, mode)) return `not a ${mode === 'datetime' ? 'date and time' : mode}: ${DATE_FORMS[mode]}`;
  if (min !== '' && dateValid(min, mode) && v < min) return `on or after ${min}`;
  if (max !== '' && dateValid(max, mode) && v > max) return `on or before ${max}`;
  return undefined;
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
  if (s.refused !== undefined) return { lines: [{ text: s.refused, error: true }], focusables: [] };
  const out = s.components.has('root') ? draw(w, 'root', '') : [];
  return { lines: out, focusables: w.focusables };
}

/** A surface drawn as text, from its `root`: the basic catalog's rows, a component of another catalog a `[Name]` placeholder. */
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

/** The TextField's current text; a DateTimeInput's, as typed so far. */
export function textOf(s: UiSurface, edits: Edits, f: Focusable): string {
  if (f.kind === 'DateTimeInput') {
    const draft = local(s, edits, `draft:${f.key}`);
    if (typeof draft === 'string') return draft;
  }
  return text(inputValue(s, edits, f.component, f.key, f.basePath));
}

/**
 * `edits` with the DateTimeInput `f` typed as `typed`. The text is held as a
 * draft; it reaches the data model (and so a check, or an action's context)
 * only once it is a whole date, time or date-time, or empty — what a
 * browser's date input gives its page.
 */
export function typeDate(edits: Edits, s: UiSurface, f: Focusable, typed: string): Edits {
  const next = setLocal(edits, s, `draft:${f.key}`, typed);
  return typed === '' || dateValid(typed, dateMode(f.component)) ? edit(next, s, f, typed) : next;
}

/** `edits` with the Slider `f` moved one step down (`-1`) or up (`1`), within its range. */
export function slide(edits: Edits, s: UiSurface, f: Focusable, dir: 1 | -1): Edits {
  const { min, max, step } = sliderRange(f.component);
  const cur = sliderValue(inputValue(s, edits, f.component, f.key, f.basePath), min, max);
  const on = Math.round((cur - min) / step) + dir;
  const v = Math.min(max, Math.max(min, Number((min + on * step).toPrecision(12))));
  return edit(edits, s, f, v);
}

/** `edits` with the Tabs `f` on the previous (`-1`) or next (`1`) tab. */
export function switchTab(edits: Edits, s: UiSurface, f: Focusable, dir: 1 | -1): Edits {
  const n = tabsOf(f.component).length;
  if (n === 0) return edits;
  return setLocal(edits, s, `tab:${f.key}`, (tabIndex(s, edits, f.key, n) + dir + n) % n);
}

/** Whether the Modal `key` is open. */
export function modalOpen(s: UiSurface, edits: Edits, key: string): boolean {
  return local(s, edits, `open:${key}`) === true;
}

/** `edits` with the Modal `key` open or closed. */
export function setModal(edits: Edits, s: UiSurface, key: string, open: boolean): Edits {
  return setLocal(edits, s, `open:${key}`, open);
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
  | { kind: 'local'; note: string }
  /** A function the renderer does not implement: send this `callAgentFunction` to the agent. */
  | { kind: 'call'; name: string; call: Obj };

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
  // A function the renderer does not implement runs on the agent (A2UI's
  // fallback routing): the basic catalog's are implemented here, any other
  // is the agent's.
  const inBasic = (typeof fn.catalogId === 'string' ? fn.catalogId : (s.catalogId ?? BASIC_CATALOG_ID)) === BASIC_CATALOG_ID;
  if (!fn['@call'].startsWith('@') && !(inBasic && (BASIC_FUNCTIONS as readonly string[]).includes(fn['@call']))) {
    return { kind: 'call', name: fn['@call'], call: agentCall(s, edits, fn, f.basePath) };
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

// ---- data model sync and agent functions --------------------------------------

/**
 * A surface's data model as the person left it: the agent's, with every
 * bound input's edit written at its pointer (an input bound to nothing keeps
 * its value to itself, as the renderer's own state).
 */
export function dataModelOf(s: UiSurface, edits: Edits): Json {
  let doc: Json = JSON.parse(JSON.stringify(s.dataModel ?? {})) as Json;
  const prefix = `${s.generation}\u0000`;
  for (const [k, v] of edits) {
    if (!k.startsWith(prefix)) continue;
    const slot = k.slice(prefix.length);
    if (slot.startsWith('/')) doc = pointerSet(doc, slot, v);
  }
  return doc;
}

/**
 * The `a2uiRendererDataModel` a message carries (A2UI
 * `renderer_data_model.json`): the data model of every surface that asked for
 * it (`sendDataModel`), as the person left it. Undefined when none asked.
 */
export function rendererDataModel(surfaces: Iterable<UiSurface>, edits: Edits = new Map()): Obj | undefined {
  const out: Obj = {};
  for (const s of surfaces) {
    if (!s.sendDataModel) continue;
    const dm = dataModelOf(s, edits);
    out[s.id] = obj(dm) ?? {};
  }
  return Object.keys(out).length > 0 ? { version: A2UI_VERSION, surfaces: out } : undefined;
}

let nextCall = 1;

/** A fresh `functionCallId`. */
export function newFunctionCallId(): string {
  return `ui-call-${Date.now().toString(36)}-${nextCall++}`;
}

/**
 * The `callAgentFunction` message for a call the renderer does not
 * implement: its catalog the call's own or the surface's (the renderer MUST
 * name it), its arguments resolved against the person's edits and the data
 * model.
 */
export function agentCall(s: UiSurface, edits: Edits, fn: Obj, basePath = '', functionCallId = newFunctionCallId()): Obj {
  const args: Obj = {};
  for (const [k, v] of Object.entries(obj(fn.args) ?? {})) {
    const value = resolve(v, s, edits, basePath);
    args[k] = value === undefined ? null : value;
  }
  const catalogId = typeof fn.catalogId === 'string' ? fn.catalogId : (s.catalogId ?? BASIC_CATALOG_ID);
  return {
    version: A2UI_VERSION,
    callAgentFunction: { surfaceId: s.id, functionCallId, callFunction: { '@call': fn['@call'] as string, catalogId, args } },
  };
}

/** The `agentFunctionResponse` a task carries for call `functionCallId`. */
export function functionAnswerOf(t: TaskView | null | undefined, functionCallId: string): Obj | undefined {
  if (!t) return undefined;
  for (const m of taskA2ui(t)) {
    const r = obj(obj(m)?.agentFunctionResponse);
    if (r && r.functionCallId === functionCallId) return { version: A2UI_VERSION, agentFunctionResponse: r };
  }
  return undefined;
}

/** How an agent function's answer reads: its value, or its error's code and message. */
export function functionAnswerText(name: string, answer: Json | undefined): string {
  const r = obj(obj(answer)?.agentFunctionResponse);
  if (!r) return `${name}: no answer`;
  const e = obj(r.error);
  if (e) return `${name} failed: ${text(e.code as Json)}${typeof e.message === 'string' ? ` — ${e.message}` : ''}`;
  return `${name} → ${JSON.stringify(r.value ?? null)}`;
}
