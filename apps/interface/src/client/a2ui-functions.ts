// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The A2UI 1.0 basic catalog's functions and `@checks`, for a renderer with
 * no framework in it (RFC 0059 §5.4): the TUI evaluates every value it draws
 * here. The web UI does not use this module; the official renderer
 * (`@a2ui/web_core`) evaluates them there, and this follows its behaviour
 * (messages, defaults) so both clients show the same. Numbers, currencies,
 * dates and plurals are formatted in the locale set with {@link setLocale}
 * (the TUI sets its terminal's, {@link localeFromEnv}), `en-US` until then.
 *
 * - validation: `required`, `regex`, `length`, `numeric`, `email` — each a
 *   validation result `{valid, message?}`;
 * - formatting: `formatString` (`${…}` interpolation of paths and calls),
 *   `formatNumber`, `formatCurrency`, `formatDate`, `pluralize`;
 * - logic: `and`, `or`, `not` (a validation result counts as its `valid`);
 * - `openUrl` (a button's renderer-side action: see {@link openUrlTarget});
 * - the `@index` system function inside a list template.
 *
 * A function this module does not know, or a call it cannot evaluate,
 * becomes an {@link Unevaluated} value: shown as a marker, never thrown.
 * Nothing here runs code from the surface: a `regex` pattern is held to the
 * A2UI regex dialect first, and refused when it could backtrack
 * catastrophically.
 */
import type { Json } from './types.js';

type Obj = { [k: string]: Json };

function obj(v: Json | undefined): Obj | undefined {
  return v !== null && v !== undefined && typeof v === 'object' && !Array.isArray(v) ? v : undefined;
}

/** The A2UI 1.0 basic catalog's id (also in `a2ui.ts`; repeated to keep this module a leaf). */
const BASIC = 'https://a2ui.org/specification/v1_0/catalogs/basic/catalog.json';

/** The basic catalog's functions, every one of which this module evaluates. */
export const BASIC_FUNCTIONS = [
  'required',
  'regex',
  'length',
  'numeric',
  'email',
  'formatString',
  'formatNumber',
  'formatCurrency',
  'formatDate',
  'pluralize',
  'openUrl',
  'and',
  'or',
  'not',
] as const;

/** A call that gave no value: an unknown function, or one that could not be evaluated. */
export class Unevaluated {
  constructor(
    /** The function called. */
    readonly fn: string,
    /** Why it gave no value. */
    readonly reason: string,
  ) {}
  /** The marker a text rendering shows in its place. */
  toString(): string {
    return `⟨${this.fn}: ${this.reason}⟩`;
  }
}

/** What evaluating a dynamic value gives. */
export type Value = Json | undefined | Unevaluated;

/** Where a value is evaluated: how a pointer is read, and the template item it is read from. */
export interface Scope {
  /** The value at an absolute JSON pointer (the person's edits over the data model). */
  read(pointer: string): Json | undefined;
  /** The template item's pointer ('' outside a template). */
  basePath: string;
}

/** `path` read from scope `base`: absolute when it starts with `/`, else relative to the template item. */
export function absolutePath(path: string, base = ''): string {
  if (path.startsWith('/')) return path;
  if (path === '' || path === '.') return base || '/';
  return `${base.replace(/\/$/, '')}/${path}`;
}

/** Nested calls deeper than this give no value (a surface is data, not a program). */
const MAX_DEPTH = 32;

/**
 * A dynamic value evaluated: a literal as it is, `{"@path"}` read through the
 * scope, `{"@call"}` called.
 */
export function evaluate(value: Json | undefined, sc: Scope, depth = 0): Value {
  const v = obj(value);
  if (v && typeof v['@path'] === 'string') return sc.read(absolutePath(v['@path'], sc.basePath));
  if (v && typeof v['@call'] === 'string') {
    if (depth >= MAX_DEPTH) return new Unevaluated(v['@call'], 'nested too deep');
    return call(v['@call'], obj(v.args) ?? {}, typeof v.catalogId === 'string' ? v.catalogId : undefined, sc, depth + 1);
  }
  return value;
}

/** A value as text: what the renderer shows for it. */
export function coerceToString(v: Value): string {
  if (v instanceof Unevaluated) return v.toString();
  if (v === null || v === undefined) return '';
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

/** A DynamicBoolean's truth: a boolean, a validation result's `valid`, `"true"`, a non-zero number. */
export function truthy(v: Value): boolean {
  if (typeof v === 'boolean') return v;
  const o = v instanceof Unevaluated ? undefined : obj(v);
  if (o && typeof o.valid === 'boolean') return o.valid;
  if (typeof v === 'string') return v.toLowerCase() === 'true';
  if (typeof v === 'number') return v !== 0 && !Number.isNaN(v);
  return false;
}

function num(v: Value): number | undefined {
  if (v === undefined || v === null || v instanceof Unevaluated) return undefined;
  const n = typeof v === 'number' ? v : typeof v === 'string' && v.trim() !== '' ? Number(v) : NaN;
  return Number.isNaN(n) ? undefined : n;
}

function result(valid: boolean, message: string, extra: Obj = {}): Obj {
  return valid ? { valid } : { valid, message, ...extra };
}

function call(name: string, args: Obj, catalogId: string | undefined, sc: Scope, depth: number): Value {
  // Every surface the clients render is in the basic catalog: a call into any
  // other catalog has no implementation here.
  if (catalogId !== undefined && catalogId !== BASIC) return new Unevaluated(name, 'unknown catalog');
  const arg = (k: string): Value => evaluate(args[k], sc, depth);
  // An argument that could not be evaluated makes the call give no value too.
  const args1 = (...ks: string[]): Value[] | Unevaluated => {
    const out = ks.map(arg);
    return out.find((x): x is Unevaluated => x instanceof Unevaluated) ?? out;
  };
  switch (name) {
    case '@index': {
      const last = sc.basePath.split('/').at(-1) ?? '';
      if (sc.basePath === '' || !/^\d+$/.test(last)) return new Unevaluated(name, 'outside a list template');
      const off = arg('offset');
      if (off instanceof Unevaluated) return off;
      return Number(last) + (num(off) ?? 0);
    }
    case 'required': {
      const v = arg('value');
      if (v instanceof Unevaluated) return v;
      const ok = !(v === null || v === undefined || v === '' || (Array.isArray(v) && v.length === 0));
      return result(ok, 'This field is required.');
    }
    case 'regex': {
      const a = args1('value', 'pattern');
      if (a instanceof Unevaluated) return a;
      const [v, pattern] = a;
      if (typeof pattern !== 'string') return new Unevaluated(name, 'no pattern');
      const re = compileRegex(pattern);
      if (typeof re === 'string') return new Unevaluated(name, re);
      const s = v === null || v === undefined ? '' : coerceToString(v);
      if ([...s].length > MAX_REGEX_VALUE) return result(false, 'Value exceeds the maximum length for pattern matching.');
      const matched = testRegex(pattern, re, s);
      if (typeof matched === 'string') return new Unevaluated(name, matched);
      return result(matched, 'Value does not match required pattern.');
    }
    case 'length': {
      const a = args1('value', 'min', 'max');
      if (a instanceof Unevaluated) return a;
      const [v, min, max] = a;
      const len = typeof v === 'string' || Array.isArray(v) ? v.length : 0;
      const lo = num(min);
      const hi = num(max);
      if (lo !== undefined && len < lo) return result(false, `Minimum length is ${lo}.`);
      if (hi !== undefined && len > hi) return result(false, `Maximum length is ${hi}.`);
      return result(true, '');
    }
    case 'numeric': {
      const a = args1('value', 'min', 'max');
      if (a instanceof Unevaluated) return a;
      const [v, min, max] = a;
      const n = v === null || v === undefined ? NaN : Number(v);
      if (Number.isNaN(n)) return result(false, 'Value must be a valid number.');
      const lo = num(min);
      const hi = num(max);
      if (lo !== undefined && n < lo) return result(false, `Minimum value is ${lo}.`);
      if (hi !== undefined && n > hi) return result(false, `Maximum value is ${hi}.`);
      return result(true, '');
    }
    case 'email': {
      const v = arg('value');
      if (v instanceof Unevaluated) return v;
      const ok = typeof v === 'string' && [...v].length <= MAX_REGEX_VALUE && EMAIL.test(v);
      return result(ok, 'Please enter a valid email address (e.g. user@example.com).', { code: 'INVALID_EMAIL', severity: 'error' });
    }
    case 'formatString': {
      const v = arg('value');
      if (v instanceof Unevaluated) return v;
      return formatString(typeof v === 'string' ? v : coerceToString(v), sc, depth);
    }
    case 'formatNumber': {
      const a = args1('value', 'decimals', 'grouping');
      if (a instanceof Unevaluated) return a;
      const [v, decimals, grouping] = a;
      const n = num(v);
      if (n === undefined) return '';
      try {
        return numberFormat(decimals, grouping).format(n);
      } catch {
        return new Unevaluated(name, 'bad arguments');
      }
    }
    case 'formatCurrency': {
      const a = args1('value', 'currency', 'decimals', 'grouping');
      if (a instanceof Unevaluated) return a;
      const [v, currency, decimals, grouping] = a;
      const n = num(v);
      if (n === undefined) return '';
      return formatCurrency(n, coerceToString(currency).toUpperCase(), decimals === undefined ? 2 : decimals, grouping);
    }
    case 'formatDate': {
      const a = args1('value', 'format');
      if (a instanceof Unevaluated) return a;
      const [v, format] = a;
      return formatDate(v, typeof format === 'string' ? format : '');
    }
    case 'pluralize': {
      const forms = ['zero', 'one', 'two', 'few', 'many', 'other'] as const;
      const a = args1('value', ...forms);
      if (a instanceof Unevaluated) return a;
      const n = num(a[0]) ?? NaN;
      const form = Object.fromEntries(forms.map((f, i) => [f, a[i + 1]]));
      let cat: string;
      if (n === 0 && form.zero !== undefined) cat = 'zero';
      else if (n === 1 && form.one !== undefined) cat = 'one';
      else if (n === 2 && form.two !== undefined) cat = 'two';
      else cat = new Intl.PluralRules(LOCALE).select(n);
      return coerceToString(form[cat] ?? form.other ?? '');
    }
    case 'openUrl':
      // No value; a button runs it (openUrlTarget).
      return undefined;
    case 'and':
    case 'or': {
      const list = args.values;
      if (!Array.isArray(list) || list.length < 2) return new Unevaluated(name, 'needs at least 2 values');
      const vs = list.map((x) => evaluate(x, sc, depth));
      const bad = vs.find((x): x is Unevaluated => x instanceof Unevaluated);
      if (bad) return bad;
      return name === 'and' ? vs.every(truthy) : vs.some(truthy);
    }
    case 'not': {
      const v = arg('value');
      if (v instanceof Unevaluated) return v;
      return !truthy(v);
    }
    default:
      return new Unevaluated(name, 'unknown function');
  }
}

// ---- formatting --------------------------------------------------------------

/** The locale formatting falls back to (the official renderer's default). */
export const DEFAULT_LOCALE = 'en-US';
let LOCALE = DEFAULT_LOCALE;

/** `tag` when `Intl` formats in it, else undefined. */
function supported(tag: string): string | undefined {
  try {
    const [canonical] = Intl.getCanonicalLocales(tag);
    return canonical !== undefined && Intl.NumberFormat.supportedLocalesOf(canonical).length > 0 ? canonical : undefined;
  } catch {
    return undefined;
  }
}

/** Format in `locale` from now on (`en-US` when `Intl` does not know it); the locale in force. */
export function setLocale(locale: string | undefined): string {
  LOCALE = (locale !== undefined ? supported(locale) : undefined) ?? DEFAULT_LOCALE;
  return LOCALE;
}

/** The locale formatting is done in. */
export function currentLocale(): string {
  return LOCALE;
}

/**
 * A terminal's locale, from the POSIX variables in the order they take
 * effect for messages — `LC_ALL`, `LC_MESSAGES`, `LANG` — as a BCP 47 tag:
 * `de_DE.UTF-8` is `de-DE`, `sr_RS@latin` is `sr-RS`. `C`, `POSIX`, unset or
 * a locale `Intl` does not know is `en-US`.
 */
export function localeFromEnv(env: Record<string, string | undefined>): string {
  const raw = [env.LC_ALL, env.LC_MESSAGES, env.LANG].find((v) => v !== undefined && v !== '');
  if (raw === undefined) return DEFAULT_LOCALE;
  const base = raw.split('.')[0].split('@')[0];
  if (base === '' || base === 'C' || base === 'POSIX') return DEFAULT_LOCALE;
  return supported(base.replace(/_/g, '-')) ?? DEFAULT_LOCALE;
}

function numberFormat(decimals: Value, grouping: Value, currency?: string): Intl.NumberFormat {
  const d = num(decimals);
  const digits = d === undefined ? undefined : Math.min(20, Math.max(0, Math.trunc(d)));
  return new Intl.NumberFormat(LOCALE, {
    ...(currency !== undefined ? { style: 'currency', currency } : {}),
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
    ...(grouping === undefined || grouping instanceof Unevaluated ? {} : { useGrouping: truthy(grouping) }),
  });
}

function formatCurrency(n: number, currency: string, decimals: Value, grouping: Value): string {
  try {
    return numberFormat(decimals, grouping, currency).format(n);
  } catch {
    // A malformed code: lay it out as the locale lays out a currency code.
    try {
      const f = new Intl.NumberFormat(LOCALE, {
        style: 'currency',
        currency: 'USD',
        currencyDisplay: 'code',
        minimumFractionDigits: num(decimals),
        maximumFractionDigits: num(decimals),
      });
      return f
        .formatToParts(n)
        .map((p) => (p.type === 'currency' ? currency : p.value))
        .join('');
    } catch {
      return String(n);
    }
  }
}

const DATE_TOKENS = /yyyy|yy|MMMM|MMM|MM|M|EEEE|E|dd|d|HH|H|hh|h|mm|ss|a/g;
const WRITTEN = /^([+-]?\d{4,6})-(\d{2})-(\d{2})(?:[T ](\d{2})(?::(\d{2})(?::(\d{2}))?)?)?/;

/**
 * A timestamp as written (ISO 8601, with or without an offset), its fields
 * kept in the offset it was written in. Null when it is not one, or names a
 * day that does not exist.
 */
function parseTimestamp(value: string): { shifted: Date; instant: Date } | null {
  const hasOffset = /(?:Z|[+-]\d{2}:?\d{2})$/.test(value);
  const instant = new Date(hasOffset ? value : `${value}Z`);
  if (Number.isNaN(instant.getTime())) return null;
  let offset = 0;
  const m = /([+-])(\d{2}):?(\d{2})$/.exec(value);
  if (m) offset = (m[1] === '-' ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3]));
  const shifted = new Date(instant.getTime() + offset * 60_000);
  const w = WRITTEN.exec(value);
  if (!w) return null;
  const f = (i: number) => (w[i] === undefined ? undefined : Number(w[i]));
  const same =
    f(1) === shifted.getUTCFullYear() &&
    f(2) === shifted.getUTCMonth() + 1 &&
    f(3) === shifted.getUTCDate() &&
    (f(4) ?? shifted.getUTCHours()) === shifted.getUTCHours() &&
    (f(5) ?? shifted.getUTCMinutes()) === shifted.getUTCMinutes() &&
    (f(6) ?? shifted.getUTCSeconds()) === shifted.getUTCSeconds();
  return same ? { shifted, instant } : null;
}

function names(opts: Intl.DateTimeFormatOptions, dates: Date[]): string[] {
  const f = new Intl.DateTimeFormat(LOCALE, { ...opts, timeZone: 'UTC' });
  return dates.map((d) => f.format(d));
}
const dateNames = new Map<string, { ml: string[]; ms: string[]; wl: string[]; ws: string[] }>();

function formatDate(value: Value, pattern: string): string {
  if (!value || value instanceof Unevaluated) return '';
  const parsed = parseTimestamp(typeof value === 'string' ? value : coerceToString(value));
  if (!parsed) return '';
  const p = pattern || 'yyyy-MM-dd';
  if (p === 'ISO') return parsed.instant.toISOString();
  const months = Array.from({ length: 12 }, (_, i) => new Date(Date.UTC(2021, i, 15)));
  const days = Array.from({ length: 7 }, (_, i) => new Date(Date.UTC(2021, 2, 1 + i)));
  let n = dateNames.get(LOCALE);
  if (!n) {
    n = {
      ml: names({ month: 'long' }, months),
      ms: names({ month: 'short' }, months),
      wl: names({ weekday: 'long' }, days),
      ws: names({ weekday: 'short' }, days),
    };
    dateNames.set(LOCALE, n);
  }
  const d = parsed.shifted;
  const wd = (d.getUTCDay() + 6) % 7;
  const h = d.getUTCHours();
  const pad = (x: number) => String(x).padStart(2, '0');
  return p.replace(DATE_TOKENS, (t) => {
    switch (t) {
      case 'yyyy':
        return String(d.getUTCFullYear());
      case 'yy':
        return String(d.getUTCFullYear()).slice(-2);
      case 'MMMM':
        return n.ml[d.getUTCMonth()];
      case 'MMM':
        return n.ms[d.getUTCMonth()];
      case 'MM':
        return pad(d.getUTCMonth() + 1);
      case 'M':
        return String(d.getUTCMonth() + 1);
      case 'EEEE':
        return n.wl[wd];
      case 'E':
        return n.ws[wd];
      case 'dd':
        return pad(d.getUTCDate());
      case 'd':
        return String(d.getUTCDate());
      case 'HH':
        return pad(h);
      case 'H':
        return String(h);
      case 'hh':
        return pad(h % 12 || 12);
      case 'h':
        return String(h % 12 || 12);
      case 'mm':
        return pad(d.getUTCMinutes());
      case 'ss':
        return pad(d.getUTCSeconds());
      default:
        return h < 12 ? 'AM' : 'PM';
    }
  });
}

// ---- formatString's `${…}` expressions ----------------------------------------

const MAX_TEMPLATE = 10_000;
const NUMBER = /^[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$/;
const ID_CONTINUE = /^\p{XID_Continue}$/u;

class Bad extends Error {}

/** A `${…}` expression, as the A2UI value it stands for. */
class Parser {
  pos = 0;
  constructor(readonly s: string) {}
  end(): boolean {
    return this.pos >= this.s.length;
  }
  peek(o = 0): string {
    return this.s[this.pos + o] ?? '';
  }
  ws(): void {
    while (!this.end() && /\s/.test(this.peek())) this.pos += 1;
  }
  /** The text up to the `}` closing an interpolation (the `${` already read). */
  block(): string {
    const start = this.pos;
    let depth = 1;
    while (!this.end() && depth > 0) {
      const c = this.s[this.pos++];
      if (c === '{') depth += 1;
      else if (c === '}') depth -= 1;
      else if (c === "'" || c === '"') {
        while (!this.end()) {
          const d = this.s[this.pos++];
          if (d === '\\') this.pos += 1;
          else if (d === c) break;
        }
      }
    }
    if (depth > 0) throw new Bad("unclosed '${'");
    return this.s.slice(start, this.pos - 1);
  }
  expr(depth: number): Json {
    if (depth > MAX_DEPTH) throw new Bad('nested too deep');
    this.ws();
    if (this.end()) return '';
    if (this.s.startsWith('${', this.pos)) {
      this.pos += 2;
      return whole(this.block(), depth + 1);
    }
    const c = this.peek();
    if (c === "'" || c === '"') return this.string();
    if (/[0-9]/.test(c) || ((c === '-' || c === '+' || c === '.') && /[0-9.]/.test(this.peek(1)))) return this.number();
    for (const [kw, v] of [
      ['true', true],
      ['false', false],
      ['null', ''],
    ] as const) {
      if (this.s.startsWith(kw, this.pos) && !ID_CONTINUE.test(this.peek(kw.length))) {
        this.pos += kw.length;
        return v;
      }
    }
    const start = this.pos;
    if (c === '@') this.pos += 1;
    while (!this.end() && (ID_CONTINUE.test(this.peek()) || (c !== '@' && '/.-'.includes(this.peek())))) this.pos += 1;
    const token = this.s.slice(start, this.pos);
    this.ws();
    if (this.peek() === '(') return this.call(token, depth);
    if (token.startsWith('@')) throw new Bad(`'(' expected after ${token}`);
    return token === '' ? '' : { '@path': token };
  }
  call(fn: string, depth: number): Json {
    this.pos += 1;
    this.ws();
    const args: Obj = {};
    while (!this.end() && this.peek() !== ')') {
      const start = this.pos;
      while (!this.end() && ID_CONTINUE.test(this.peek())) this.pos += 1;
      const name = this.s.slice(start, this.pos);
      this.ws();
      if (this.peek() !== ':') throw new Bad(`':' expected after ${name} in ${fn}`);
      this.pos += 1;
      Object.defineProperty(args, name, { value: this.expr(depth + 1), enumerable: true, writable: true, configurable: true });
      this.ws();
      if (this.peek() === ',') {
        this.pos += 1;
        this.ws();
      }
    }
    if (this.peek() !== ')') throw new Bad(`')' expected after the arguments of ${fn}`);
    this.pos += 1;
    return { '@call': fn, args };
  }
  string(): string {
    const q = this.s[this.pos++];
    let out = '';
    while (!this.end()) {
      const c = this.s[this.pos++];
      if (c === '\\') {
        const n = this.s[this.pos++] ?? '';
        out += n === 'n' ? '\n' : n === 't' ? '\t' : n === 'r' ? '\r' : n;
      } else if (c === q) return out;
      else out += c;
    }
    throw new Bad('unclosed string');
  }
  number(): number {
    const start = this.pos;
    if ('+-'.includes(this.peek())) this.pos += 1;
    while (!this.end() && /[0-9.]/.test(this.peek())) this.pos += 1;
    if ('eE'.includes(this.peek()) && this.peek() !== '') {
      this.pos += 1;
      if ('+-'.includes(this.peek()) && this.peek() !== '') this.pos += 1;
      while (!this.end() && /[0-9]/.test(this.peek())) this.pos += 1;
    }
    const t = this.s.slice(start, this.pos);
    const n = Number(t);
    if (!NUMBER.test(t) || !Number.isFinite(n)) throw new Bad(`bad number ${t}`);
    return n === 0 ? 0 : n;
  }
}

/** One whole expression (the inside of a `${…}`). */
function whole(src: string, depth: number): Json {
  const p = new Parser(src.trim());
  const v = p.expr(depth);
  if (!p.end()) throw new Bad(`unexpected ${p.s.slice(p.pos)}`);
  return v;
}

/** A template's parts: text, and the A2UI value of each `${…}` (`\${` is a literal `${`). */
export function parseTemplate(template: string): Json[] {
  if (template.length > MAX_TEMPLATE) throw new Bad('template too long');
  const parts: Json[] = [];
  const p = new Parser(template);
  let text = '';
  while (!p.end()) {
    if (p.s.startsWith('\\${', p.pos)) {
      text += '${';
      p.pos += 3;
    } else if (p.s.startsWith('${', p.pos)) {
      if (text) parts.push(text);
      text = '';
      p.pos += 2;
      parts.push({ '': whole(p.block(), 1) });
    } else text += p.s[p.pos++];
  }
  if (text) parts.push(text);
  return parts;
}

function formatString(template: string, sc: Scope, depth: number): Value {
  let parts: Json[];
  try {
    parts = parseTemplate(template);
  } catch (e) {
    return new Unevaluated('formatString', e instanceof Bad ? e.message : 'bad template');
  }
  let out = '';
  for (const part of parts) {
    if (typeof part === 'string') {
      out += part;
      continue;
    }
    const v = evaluate((part as Obj)[''], sc, depth);
    if (v instanceof Unevaluated) return v;
    out += coerceToString(v);
  }
  return out;
}

// ---- regex -------------------------------------------------------------------

const EMAIL = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
/** The longest pattern, and the longest value a pattern is run on, in code points. */
const MAX_REGEX_PATTERN = 256;
const MAX_REGEX_VALUE = 4096;
const compiled = new Map<string, RegExp | string>();
/**
 * The most backtracking steps a pattern may be allowed to take on a value,
 * bounded from above (see {@link regexCost}): past it, the check is not run.
 */
const MAX_REGEX_STEPS = 1e7;
/** Each check's outcome by pattern and value: a draw does not run it again. */
const tested = new Map<string, boolean | string>();

/**
 * A `regex` pattern compiled in the A2UI dialect (ECMAScript, Unicode mode, no
 * flags), or why it is refused: longer than 256 code points; a backreference,
 * lookbehind, named group or `\p{…}` (outside the dialect); or a repeated
 * group that itself holds a repeat or an alternative — the shape that
 * backtracks catastrophically (`(a+)+`, `(a|a)*`). Refusing is stricter than
 * the dialect: such a check shows as not evaluated rather than hang the
 * terminal.
 */
export function compileRegex(pattern: string): RegExp | string {
  const hit = compiled.get(pattern);
  if (hit !== undefined) return hit;
  const out = compileUncached(pattern);
  if (compiled.size >= 256) compiled.delete(compiled.keys().next().value as string);
  compiled.set(pattern, out);
  return out;
}

function compileUncached(pattern: string): RegExp | string {
  if ([...pattern].length > MAX_REGEX_PATTERN) return 'pattern too long';
  // What the dialect leaves out (outside a class or not, it is refused).
  if (/\\[1-9]|\\k<|\(\?<[=!]|\(\?<[^=!]|\\[pP]\{/.test(pattern)) return 'pattern outside the A2UI regex dialect';
  let re: RegExp;
  try {
    re = new RegExp(pattern, 'u');
  } catch {
    return 'invalid pattern';
  }
  if (backtracks(pattern)) return 'pattern could backtrack catastrophically';
  return re;
}

/**
 * Whether `s` matches `re` (compiled from `pattern`), or why it is not run:
 * a pattern that may backtrack more than {@link MAX_REGEX_STEPS} times on a
 * value this long. Each answer is kept, so a draw — which evaluates every
 * check — runs a check once per pattern and value.
 */
function testRegex(pattern: string, re: RegExp, s: string): boolean | string {
  const key = `${pattern}\u0000${s}`;
  const hit = tested.get(key);
  if (hit !== undefined) return hit;
  const out = regexCost(pattern, [...s].length) > MAX_REGEX_STEPS ? 'pattern too costly to check on a value this long' : re.test(s);
  if (tested.size >= 1024) tested.delete(tested.keys().next().value as string);
  tested.set(key, out);
  return out;
}

/**
 * An upper bound on the backtracking a pattern of no nested repeat (which
 * {@link backtracks} refuses) can do on a value of `n` code points: every
 * choice point multiplies the ways a match can be tried — a quantifier that
 * may match more than one count of its atom (`*`, `+`, `?`, `{m,}`,
 * `{m,k}`) by `n + 1`, an alternation by its number of branches, and an
 * unanchored pattern's start positions by `n + 1` more. So `a*a*…a*b`, whose
 * cost grows with the power of its quantifiers, is never run on a value
 * long enough to hang the terminal, while a pattern of one or two
 * quantifiers runs on any value a person types.
 */
export function regexCost(p: string, n: number): number {
  let cost = p.startsWith('^') ? 1 : n + 1;
  // Per open group: its branches so far.
  const branches: number[] = [1];
  let inClass = false;
  for (let i = 0; i < p.length; i += 1) {
    const c = p[i];
    if (c === '\\') {
      i += 1;
      continue;
    }
    if (inClass) {
      if (c === ']') inClass = false;
      continue;
    }
    if (c === '[') {
      inClass = true;
      continue;
    }
    if (c === '(') {
      branches.push(1);
      // `(?:`, `(?=`, `(?!`: the `?` opens the group, and quantifies nothing.
      if (p[i + 1] === '?') i += 1;
      continue;
    }
    if (c === ')') {
      cost *= branches.pop() ?? 1;
      continue;
    }
    if (c === '|') {
      branches[branches.length - 1] += 1;
      continue;
    }
    let variable = false;
    if (c === '*' || c === '+' || c === '?') variable = true;
    else if (c === '{') {
      const m = /^\{(\d+)(,(\d*))?\}/.exec(p.slice(i));
      if (m) {
        variable = m[2] !== undefined && (m[3] === '' || Number(m[3]) > Number(m[1]));
        i += m[0].length - 1;
      }
    }
    if (variable) {
      cost *= n + 1;
      // A lazy quantifier's `?` is part of it.
      if (p[i + 1] === '?') i += 1;
    }
    if (cost > Number.MAX_SAFE_INTEGER) return Infinity;
  }
  for (const b of branches) cost *= b;
  return cost;
}

/** Whether a repeated group holds a repeat or an alternative (star height above one). */
function backtracks(p: string): boolean {
  // Per open group: whether it holds a repeat or a `|`.
  const stack: boolean[] = [];
  let inClass = false;
  for (let i = 0; i < p.length; i += 1) {
    const c = p[i];
    if (c === '\\') {
      i += 1;
      continue;
    }
    if (inClass) {
      if (c === ']') inClass = false;
      continue;
    }
    if (c === '[') {
      inClass = true;
      continue;
    }
    if (c === '(') {
      stack.push(false);
      continue;
    }
    const repeat = (at: number) => {
      const q = p[at];
      if (q === '*' || q === '+') return true;
      if (q === '{') {
        const m = /^\{(\d+)(,(\d*))?\}/.exec(p.slice(at));
        return !!m && m[2] !== undefined && (m[3] === '' || Number(m[3]) > 1);
      }
      return false;
    };
    if (c === ')') {
      const risky = stack.pop() ?? false;
      if (risky && repeat(i + 1)) return true;
      // The group is inside its parent: a repeated group counts as a repeat there.
      if (stack.length > 0 && (risky || repeat(i + 1))) stack[stack.length - 1] = true;
      continue;
    }
    if (stack.length > 0 && (c === '|' || repeat(i))) stack[stack.length - 1] = true;
  }
  return false;
}

// ---- checks and openUrl ------------------------------------------------------

/** A component's `@checks`, evaluated: whether it passes, and the messages of the failed errors. */
export interface CheckState {
  valid: boolean;
  errors: string[];
}

/**
 * A Checkable component's `@checks`: each rule's condition evaluated (a
 * validation result, or a boolean), its `message` standing in for the
 * result's. Only a failed error counts (a `warning` or `info` severity does
 * not), as in the official renderer; a condition that cannot be evaluated
 * fails, so an action is never sent past a check nobody ran.
 */
export function checksOf(component: Obj, sc: Scope): CheckState {
  const rules = component['@checks'];
  const errors: string[] = [];
  for (const r of Array.isArray(rules) ? rules : []) {
    const rule = obj(r);
    if (!rule) continue;
    const own = typeof rule.message === 'string' ? rule.message : undefined;
    const v = evaluate(rule.condition, sc);
    if (v instanceof Unevaluated) {
      errors.push(own ?? `not checked: ${v.toString()}`);
      continue;
    }
    const o = obj(v);
    if (o && 'valid' in o) {
      const severity = o.severity === 'warning' || o.severity === 'info' ? o.severity : 'error';
      if (!o.valid && severity === 'error') errors.push(own ?? (o.message !== undefined && o.message !== null ? String(o.message) : 'Validation failed'));
    } else if (!v) errors.push(own ?? 'Validation failed');
  }
  return { valid: errors.length === 0, errors };
}

/**
 * The URL an `openUrl` call opens, or why it opens none. Only an absolute
 * `http:` or `https:` URL is given back, normalized; a terminal client
 * prints it and runs nothing.
 */
export function openUrlTarget(fnCall: Obj, sc: Scope): { url: string } | { refused: string } {
  const v = evaluate(obj(fnCall.args)?.url, sc);
  if (v instanceof Unevaluated) return { refused: v.toString() };
  if (typeof v !== 'string') return { refused: 'no URL' };
  let u: URL;
  try {
    u = new URL(v);
  } catch {
    return { refused: 'not an absolute URL' };
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return { refused: `${u.protocol} URLs are not opened` };
  return { url: u.href };
}
