// SPDX-License-Identifier: AGPL-3.0-only
// The A2UI basic catalog's functions and `@checks` in the TUI's text renderer
// (RFC 0059 §5.4). Every case also runs through the official renderer core
// the web UI draws with (`@a2ui/web_core`), so the two clients show the same
// text and block the same buttons.
import test from 'node:test';
import assert from 'node:assert/strict';
import { MessageProcessor } from '@a2ui/web_core';
import { basicCatalog } from '@a2ui/web_core/catalogs/basic/v1';
import { ComponentContext, GenericBinder } from '@a2ui/web_core/resolution';
import { BASIC_CATALOG_ID, BASIC_FUNCTIONS, applyA2ui, checksState, edit, focusables, press, renderSurface, resolve } from '../dist/client/index.js';

const call = (fn, args) => ({ '@call': fn, args });
const path = (p) => ({ '@path': p });

/** A surface as the TUI holds it. */
function tuiOnly(components, dataModel) {
  const surfaces = new Map();
  applyA2ui(surfaces, { version: '1.0', createSurface: { surfaceId: 's', catalogId: BASIC_CATALOG_ID, components, dataModel } }, { taskId: 't1', contextId: 'c1' });
  return surfaces.get('s');
}

/** A surface as both clients hold it: the TUI's, and the official renderer's model of it. */
function both(components, dataModel) {
  const message = { version: '1.0', createSurface: { surfaceId: 's', catalogId: BASIC_CATALOG_ID, components, dataModel } };
  const surfaces = new Map();
  applyA2ui(surfaces, message, { taskId: 't1', contextId: 'c1' });
  const p = new MessageProcessor([basicCatalog], () => {}, {});
  p.processMessages([message]);
  return { tui: surfaces.get('s'), web: p.model.getSurface('s') };
}

/** What the official renderer resolves component `id` to. */
function webProps(web, id) {
  const comp = web.componentsModel.get(id);
  const b = new GenericBinder(new ComponentContext(web, id), basicCatalog.components.get(comp.type).schema);
  try {
    return b.snapshot;
  } finally {
    b.dispose();
  }
}

const DATA = {
  name: 'Ada',
  n: 1234.5,
  zero: 0,
  one: 1,
  many: 5,
  when: '2026-01-16T14:30:05',
  whenZ: '2026-01-16T14:30:05+02:00',
  email: 'ada@example.com',
  bad: 'nope',
  code: 'AB-12',
  empty: '',
  nothing: [],
  t: true,
  f: false,
};

const TEXTS = {
  interp: call('formatString', { value: 'Hi ${/name}!' }),
  nested: call('formatString', { value: 'Total ${formatNumber(value:${/n}, decimals:2)} for ${pluralize(value:${/many}, one:\'item\', other:\'items\')}' }),
  escaped: call('formatString', { value: 'a \\${/name} b' }),
  literals: call('formatString', { value: '${\'quoted\'} ${42} ${true}' }),
  number: call('formatNumber', { value: path('/n') }),
  numberFixed: call('formatNumber', { value: path('/n'), decimals: 0, grouping: false }),
  currency: call('formatCurrency', { value: path('/n'), currency: 'eur' }),
  currencyNoDecimals: call('formatCurrency', { value: path('/n'), currency: 'USD', decimals: 0 }),
  date: call('formatDate', { value: path('/when'), format: 'EEEE, d MMMM yyyy HH:mm:ss' }),
  date12: call('formatDate', { value: path('/when'), format: 'h:mm a, MMM dd yy E' }),
  dateOffset: call('formatDate', { value: path('/whenZ'), format: 'yyyy-MM-dd HH:mm' }),
  dateIso: call('formatDate', { value: path('/whenZ'), format: 'ISO' }),
  dateBad: call('formatDate', { value: '2026-02-30', format: 'yyyy' }),
  pluralZero: call('pluralize', { value: path('/zero'), zero: 'none', one: 'one', other: 'some' }),
  pluralOne: call('pluralize', { value: path('/one'), one: 'one item', other: 'items' }),
  pluralMany: call('pluralize', { value: path('/many'), one: 'one item', other: 'items' }),
  and: call('formatString', { value: '${and(values:[${/t}, ${/f}])}' }),
  logic: call('formatString', { value: '${not(value:${/f})} ${or(values:[${/f}, ${email(value:${/email})}])}' }),
};

test('every basic catalog function is implemented', () => {
  assert.deepEqual(
    [...BASIC_FUNCTIONS].sort(),
    Object.keys(basicCatalog.functions ? Object.fromEntries(basicCatalog.functions) : {}).sort().filter((f) => !f.startsWith('@')),
  );
});

test('formatting functions read as the official renderer reads them', () => {
  const ids = Object.keys(TEXTS);
  const components = [
    { id: 'root', component: 'Column', children: ids },
    ...ids.map((id) => ({ id, component: 'Text', text: TEXTS[id] })),
  ];
  const { tui, web } = both(components, DATA);
  for (const id of ids) {
    const mine = resolve(TEXTS[id], tui);
    const theirs = webProps(web, id).text;
    assert.equal(mine, theirs, `${id}: the TUI reads ${JSON.stringify(mine)}, the web UI ${JSON.stringify(theirs)}`);
  }
  // And a few spelled out, so a shared mistake cannot pass.
  assert.equal(resolve(TEXTS.nested, tui), 'Total 1,234.50 for items');
  assert.equal(resolve(TEXTS.escaped, tui), 'a ${/name} b');
  assert.equal(resolve(TEXTS.date, tui), 'Friday, 16 January 2026 14:30:05');
  assert.equal(resolve(TEXTS.date12, tui), '2:30 PM, Jan 16 26 Fri');
  assert.equal(resolve(TEXTS.currency, tui), '€1,234.50');
  assert.equal(resolve(TEXTS.pluralZero, tui), 'none');
});

const CHECKED = [
  { id: 'root', component: 'Column', children: ['req', 'mail', 'len', 'num', 'pat', 'box', 'pick', 'warn', 'go'] },
  { id: 'req', component: 'TextField', label: 'Name', value: path('/empty'), '@checks': [{ condition: call('required', { value: path('/empty') }) }] },
  { id: 'mail', component: 'TextField', label: 'Email', value: path('/bad'), '@checks': [{ condition: call('email', { value: path('/bad') }) }] },
  { id: 'len', component: 'TextField', label: 'Code', value: path('/code'), '@checks': [{ condition: call('length', { value: path('/code'), min: 6 }) }, { condition: call('length', { value: path('/code'), max: 3 }), message: 'Too long.' }] },
  { id: 'num', component: 'TextField', label: 'Qty', value: path('/bad'), '@checks': [{ condition: call('numeric', { value: path('/n'), max: 100 }) }, { condition: call('numeric', { value: path('/zero'), min: 1 }) }] },
  { id: 'pat', component: 'TextField', label: 'Code', value: path('/code'), '@checks': [{ condition: call('regex', { value: path('/code'), pattern: '^[A-Z]{2}-\\d{2}$' }) }, { condition: call('regex', { value: path('/code'), pattern: '^\\d+$' }), message: 'Digits only.' }] },
  { id: 'box', component: 'CheckBox', label: 'Agree', value: path('/f'), '@checks': [{ condition: path('/f'), message: 'You must agree.' }] },
  { id: 'pick', component: 'ChoicePicker', label: 'Size', options: [{ label: 'S', value: 's' }], value: path('/nothing'), '@checks': [{ condition: call('required', { value: path('/nothing') }) }] },
  { id: 'warn', component: 'TextField', label: 'Note', value: path('/name'), '@checks': [{ condition: call('and', { values: [path('/t'), call('email', { value: path('/email') })] }) }, { condition: call('not', { value: path('/t') }), message: 'Not true.' }] },
  { id: 'go', component: 'Button', child: 'go_t', action: { event: { name: 'go' } }, '@checks': [{ condition: call('required', { value: path('/empty') }), message: 'Fill in your name.' }] },
  { id: 'go_t', component: 'Text', text: 'Go' },
];

test('checks fail and pass as the official renderer says, with the same messages', () => {
  const { tui, web } = both(CHECKED, DATA);
  for (const f of focusables(tui)) {
    const mine = checksState(tui, new Map(), f);
    const theirs = webProps(web, f.id);
    assert.deepEqual({ valid: mine.valid, errors: mine.errors }, { valid: theirs.isValid !== false, errors: theirs.validationErrors ?? [] }, f.id);
  }
  const text = renderSurface(tui).map((l) => l.text).join('\n');
  assert.match(text, /Name: \n {4}✗ This field is required\./);
  assert.match(text, /✗ Please enter a valid email address/);
  assert.match(text, /✗ Minimum length is 6\.\n {4}✗ Too long\./);
  assert.match(text, /✗ Maximum value is 100\.\n {4}✗ Minimum value is 1\./);
  assert.match(text, /✗ Digits only\./);
  assert.match(text, /✗ You must agree\./);
  assert.match(text, /✗ Not true\./);
  const go = renderSurface(tui).find((l) => l.text.includes('[ Go ]'));
  assert.equal(go.dim, true, 'a button whose checks fail is drawn disabled');
  assert.equal(renderSurface(tui).filter((l) => l.error).length, 11);
});

test('numeric reads what a person typed, and says when it is not a number', () => {
  const s = tuiOnly([{ id: 'root', component: 'Text', text: 'x' }], { typed: '12', word: 'twelve' });
  assert.deepEqual(resolve(call('numeric', { value: path('/typed'), min: 10 }), s), { valid: true });
  assert.deepEqual(resolve(call('numeric', { value: path('/word'), min: 10 }), s), { valid: false, message: 'Value must be a valid number.' });
});

test('a button whose checks fail sends nothing; the person\'s edits make it pass', () => {
  const { tui } = both(CHECKED, DATA);
  const go = focusables(tui).find((f) => f.id === 'go');
  const blocked = press(tui, new Map(), go);
  assert.deepEqual(blocked, { kind: 'blocked', errors: ['Fill in your name.'] });
  const name = focusables(tui).find((f) => f.id === 'req');
  const edits = edit(new Map(), tui, name, 'Ada');
  const ok = press(tui, edits, go, new Date(0));
  assert.equal(ok.kind, 'action');
  assert.equal(ok.action.action.name, 'go');
  assert.equal(renderSurface(tui, { edits }).find((l) => l.text.includes('[ Go ]')).dim, undefined);
});

test('an unknown function is a marker, never a crash, and a check it holds fails', () => {
  const { tui } = both(
    [
      { id: 'root', component: 'Column', children: ['a', 'b', 'c', 'go'] },
      { id: 'a', component: 'Text', text: call('shout', { value: 'hi' }) },
      { id: 'b', component: 'Text', text: call('formatString', { value: 'x ${shout(value:\'y\')} z' }) },
      { id: 'c', component: 'Text', text: call('formatString', { value: 'unclosed ${/name' }) },
      { id: 'go', component: 'Button', child: 'c', action: { event: { name: 'go' } }, '@checks': [{ condition: call('shout', {}) }] },
    ],
    DATA,
  );
  const text = renderSurface(tui).map((l) => l.text);
  assert.equal(text[0], '⟨shout: unknown function⟩');
  assert.equal(text[1], '⟨shout: unknown function⟩');
  assert.match(text[2], /⟨formatString: unclosed/);
  const go = focusables(tui)[0];
  assert.deepEqual(press(tui, new Map(), go), { kind: 'blocked', errors: ['not checked: ⟨shout: unknown function⟩'] });
  // A call naming another catalog has no implementation here.
  assert.equal(resolve({ '@call': 'formatString', catalogId: 'https://example.com/other.json', args: { value: 'x' } }, tui), undefined);
});

test('a regex that could backtrack catastrophically is refused, not run', () => {
  const evil = 'a'.repeat(40) + '!';
  for (const pattern of ['^(a+)+$', '^(a|a)*$', '^(a*)*b$', '(?<=a)b', '(\\w)\\1', '\\p{L}', 'x'.repeat(257)]) {
    const { tui } = both(
      [
        { id: 'root', component: 'Column', children: ['f'] },
        { id: 'f', component: 'TextField', label: 'X', value: evil, '@checks': [{ condition: call('regex', { value: evil, pattern }) }] },
      ],
      {},
    );
    const started = Date.now();
    const st = checksState(tui, new Map(), focusables(tui)[0]);
    assert.ok(Date.now() - started < 200, `${pattern} ran`);
    assert.equal(st.valid, false, pattern);
    assert.match(st.errors[0], /not checked: ⟨regex: /, pattern);
  }
  // A plain pattern with a bounded repeat is fine.
  const { tui } = both(
    [
      { id: 'root', component: 'Column', children: ['f'] },
      { id: 'f', component: 'TextField', label: 'X', value: 'ab12', '@checks': [{ condition: call('regex', { value: 'ab12', pattern: '^(ab){1}[0-9]+$' }) }] },
    ],
    {},
  );
  assert.equal(checksState(tui, new Map(), focusables(tui)[0]).valid, true);
});

test('a pattern whose backtracking grows with the power of its quantifiers is not run on a value long enough to hang', () => {
  // Polynomial, not exponential: no repeated group, so the star-height guard
  // passes it; twelve quantifiers in sequence over the same atom.
  const pattern = 'a*a*a*a*a*a*a*a*a*a*a*a*b';
  const value = 'a'.repeat(30);
  const surface = () =>
    tuiOnly(
      [
        { id: 'root', component: 'Column', children: ['f', 'go'] },
        { id: 'f', component: 'TextField', label: 'X', value, '@checks': [{ condition: call('regex', { value, pattern }) }] },
        { id: 'go', component: 'Button', child: 'c', action: { event: { name: 'go' } }, '@checks': [{ condition: call('regex', { value, pattern }) }] },
        { id: 'c', component: 'Text', text: 'Go' },
      ],
      {},
    );
  const tui = surface();
  const started = Date.now();
  // Every draw evaluates every check: a check is run once per pattern and value.
  for (let i = 0; i < 20; i += 1) renderSurface(tui);
  const st = checksState(tui, new Map(), focusables(tui)[0]);
  assert.ok(Date.now() - started < 500, 'the checks ran');
  assert.equal(st.valid, false);
  assert.match(st.errors[0], /not checked: ⟨regex: pattern too costly/);
  // The same pattern on a value short enough to bound is checked.
  const short = tuiOnly(
    [
      { id: 'root', component: 'Column', children: ['f'] },
      { id: 'f', component: 'TextField', label: 'X', value: 'b', '@checks': [{ condition: call('regex', { value: 'b', pattern }) }] },
    ],
    {},
  );
  assert.equal(checksState(short, new Map(), focusables(short)[0]).valid, true);
  // A pattern of a few quantifiers runs on a value a person types.
  const email = '^[^@]+@[^@]+\\.[a-z]{2,}$';
  const typed = 'someone.with.a.long.name@example.co.uk';
  const ok = tuiOnly(
    [
      { id: 'root', component: 'Column', children: ['f'] },
      { id: 'f', component: 'TextField', label: 'X', value: typed, '@checks': [{ condition: call('regex', { value: typed, pattern: email }) }] },
    ],
    {},
  );
  assert.equal(checksState(ok, new Map(), focusables(ok)[0]).valid, true);
});

test('openUrl gives back an http(s) URL to show, and refuses every other scheme', () => {
  const button = (id, url) => ({ id, component: 'Button', child: 'l', action: { functionCall: call('openUrl', { url }) } });
  // Not through the official renderer: it refuses the surface outright for its
  // relative URL, and agentd for its non-http(s) ones (RFC 0059 §6).
  const tui = tuiOnly(
    [
      { id: 'root', component: 'Column', children: ['ok', 'bound', 'js', 'file', 'rel', 'fmt'] },
      { id: 'l', component: 'Text', text: 'Open' },
      button('ok', 'https://example.com/a b?q=1'),
      button('bound', path('/site')),
      button('js', 'javascript:alert(1)'),
      button('file', 'file:///etc/passwd'),
      button('rel', '/relative'),
      { id: 'fmt', component: 'Button', child: 'l', action: { functionCall: call('formatString', { value: 'x' }) } },
    ],
    { site: 'http://example.org/x' },
  );
  const [ok, bound, js, file, rel, fmt] = focusables(tui);
  assert.deepEqual(press(tui, new Map(), ok), { kind: 'openUrl', url: 'https://example.com/a%20b?q=1' });
  assert.deepEqual(press(tui, new Map(), bound), { kind: 'openUrl', url: 'http://example.org/x' });
  assert.deepEqual(press(tui, new Map(), js), { kind: 'local', note: 'openUrl refused: javascript: URLs are not opened' });
  assert.deepEqual(press(tui, new Map(), file), { kind: 'local', note: 'openUrl refused: file: URLs are not opened' });
  assert.deepEqual(press(tui, new Map(), rel), { kind: 'local', note: 'openUrl refused: not an absolute URL' });
  assert.equal(press(tui, new Map(), fmt).kind, 'local');
});

test('@index numbers a list template\'s items', () => {
  const { tui } = both(
    [
      { id: 'root', component: 'List', children: { componentId: 'row', path: '/items' } },
      { id: 'row', component: 'Text', text: call('formatString', { value: '${@index(offset:1)}. ${name}' }) },
    ],
    { items: [{ name: 'one' }, { name: 'two' }] },
  );
  assert.deepEqual(renderSurface(tui).map((l) => l.text), ['• 1. one', '• 2. two']);
  assert.equal(resolve(call('@index', {}), tui), undefined, 'outside a template @index has no value');
});
