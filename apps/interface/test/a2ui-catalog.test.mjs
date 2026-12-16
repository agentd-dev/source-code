// SPDX-License-Identifier: AGPL-3.0-only
// The whole A2UI basic catalog in the TUI's text renderer (RFC 0059 §5.4):
// Slider, DateTimeInput, Image, Video, AudioPlayer, Icon, Tabs, Modal and
// Divider as well as the rest, bound two-way and checked like every input;
// and the locale the catalog's functions format in, the same in both clients.
import test from 'node:test';
import assert from 'node:assert/strict';
import { MessageProcessor } from '@a2ui/web_core';
import { basicCatalog, createBasicCatalogFunctions } from '@a2ui/web_core/catalogs/basic/v1';
import { ComponentContext, GenericBinder } from '@a2ui/web_core/resolution';
import {
  BASIC_CATALOG_ID,
  TEXT_COMPONENTS,
  a2uiLocale,
  applyA2ui,
  checksState,
  focusables,
  localeFromEnv,
  modalOpen,
  press,
  renderSurface,
  resolve,
  setA2uiLocale,
  setModal,
  slide,
  switchTab,
  textOf,
  typeDate,
} from '../dist/client/index.js';

const path = (p) => ({ '@path': p });
const call = (fn, args) => ({ '@call': fn, args });

function surfaceOf(components, dataModel = {}) {
  const surfaces = new Map();
  applyA2ui(surfaces, { version: '1.0', createSurface: { surfaceId: 's', catalogId: BASIC_CATALOG_ID, components, dataModel } }, { taskId: 't', contextId: 'c' });
  return surfaces.get('s');
}
const textOfSurface = (s, st) => renderSurface(s, st).map((l) => l.text);

test('every component of the basic catalog is drawn, none as a placeholder', () => {
  assert.deepEqual([...TEXT_COMPONENTS].sort(), [...basicCatalog.components.keys()].sort());
  const s = surfaceOf([
    { id: 'root', component: 'Column', children: ['t', 'img', 'ic', 'vid', 'aud', 'row', 'list', 'card', 'tabs', 'modal', 'div', 'btn', 'tf', 'cb', 'cp', 'sl', 'dt'] },
    { id: 't', component: 'Text', text: 'text' },
    { id: 'img', component: 'Image', url: 'https://example.com/cat.png', description: 'A cat' },
    { id: 'ic', component: 'Icon', name: 'check' },
    { id: 'vid', component: 'Video', url: 'https://example.com/v.mp4', posterUrl: 'https://example.com/p.png' },
    { id: 'aud', component: 'AudioPlayer', url: 'https://example.com/a.mp3', description: 'Interview' },
    { id: 'row', component: 'Row', children: ['ic2'] },
    { id: 'ic2', component: 'Icon', name: 'favorite' },
    { id: 'list', component: 'List', children: ['t'] },
    { id: 'card', component: 'Card', child: 't' },
    { id: 'tabs', component: 'Tabs', tabs: [{ title: 'One', child: 't' }] },
    { id: 'modal', component: 'Modal', trigger: 'mt', content: 't' },
    { id: 'mt', component: 'Text', text: 'More' },
    { id: 'div', component: 'Divider' },
    { id: 'btn', component: 'Button', child: 't', action: { event: { name: 'go' } } },
    { id: 'tf', component: 'TextField', label: 'Name', value: '' },
    { id: 'cb', component: 'CheckBox', label: 'Ok', value: false },
    { id: 'cp', component: 'ChoicePicker', options: [{ label: 'A', value: 'a' }], value: [] },
    { id: 'sl', component: 'Slider', label: 'Volume', value: 50, max: 100 },
    { id: 'dt', component: 'DateTimeInput', label: 'Day', value: '2026-01-16' },
  ]);
  const text = textOfSurface(s).join('\n');
  for (const name of TEXT_COMPONENTS) assert.ok(!text.includes(`[${name}]`), `${name} is a placeholder:\n${text}`);
  assert.match(text, /▣ Image: A cat · https:\/\/example\.com\/cat\.png/);
  assert.match(text, /^✓$/m);
  assert.match(text, /▶ Video: https:\/\/example\.com\/v\.mp4 · poster https:\/\/example\.com\/p\.png/);
  assert.match(text, /♪ Audio: Interview · https:\/\/example\.com\/a\.mp3/);
  assert.match(text, /^♥$/m);
  assert.match(text, /^ {2}\[One\]$/m);
  assert.match(text, /^ {2}⧉ More$/m);
  assert.match(text, /^─{32}$/m);
  assert.match(text, /Volume: ━━━━━━━━━━●───────── 50/);
  assert.match(text, /Day: 2026-01-16/);
});

test('media shows only an http(s) URL and its alt text, and an icon its glyph or name', () => {
  const s = surfaceOf([
    { id: 'root', component: 'Column', children: ['a', 'b', 'c', 'd', 'e'] },
    { id: 'a', component: 'Image', url: 'javascript:alert(1)', '@accessibility': { label: 'Logo' }, description: 'ignored' },
    { id: 'b', component: 'Image', url: path('/pic') },
    { id: 'c', component: 'Icon', name: 'shoppingCart' },
    { id: 'd', component: 'Icon', name: path('/icon') },
    { id: 'e', component: 'Icon', name: { svgPath: 'M0 0h24v24H0z' } },
  ], { pic: 'http://example.org/x y.png', icon: 'close' });
  assert.deepEqual(textOfSurface(s), ['▣ Image: Logo · (no http(s) URL)', '▣ Image: http://example.org/x%20y.png', ':shoppingCart:', '✕', '◆']);
});

test('a slider moves by its steps within min and max, writes its binding, and is checked', () => {
  const s = surfaceOf([
    { id: 'root', component: 'Column', children: ['vol', 'ok'] },
    { id: 'vol', component: 'Slider', label: 'Volume', min: 10, max: 30, steps: 4, value: path('/vol'),
      '@checks': [{ condition: call('numeric', { value: path('/vol'), min: 20 }), message: 'At least 20.' }] },
    { id: 'ok', component: 'Button', child: 'ok_t', action: { event: { name: 'set', context: { vol: path('/vol') } } } },
    { id: 'ok_t', component: 'Text', text: 'Set' },
  ], { vol: 15 });
  const [vol, ok] = focusables(s);
  assert.equal(vol.kind, 'Slider');
  assert.match(textOfSurface(s)[0], /Volume: ━+●─+ 15$/);
  assert.deepEqual(checksState(s, new Map(), vol).errors, ['At least 20.']);
  let edits = slide(new Map(), s, vol, 1);
  assert.equal(resolve(path('/vol'), s, edits), 20, 'one step is (30-10)/4');
  assert.equal(checksState(s, edits, vol).valid, true);
  for (let i = 0; i < 5; i++) edits = slide(edits, s, vol, 1);
  assert.equal(resolve(path('/vol'), s, edits), 30, 'never past max');
  assert.deepEqual(press(s, edits, ok, new Date(0)).action.action.context, { vol: 30 });
  for (let i = 0; i < 9; i++) edits = slide(edits, s, vol, -1);
  assert.equal(resolve(path('/vol'), s, edits), 10, 'never below min');
  // Without steps a slider moves by 1, like a range input.
  const plain = surfaceOf([{ id: 'root', component: 'Slider', value: 3, max: 5 }]);
  assert.equal(resolve(path('/x'), plain), undefined);
  const e = slide(new Map(), plain, focusables(plain)[0], 1);
  assert.match(textOfSurface(plain, { edits: e })[0], / 4$/);
});

test('a date input takes typed ISO text by its enable flags, writes it only when whole, and is checked', () => {
  const s = surfaceOf([
    { id: 'root', component: 'Column', children: ['d', 't', 'dt'] },
    { id: 'd', component: 'DateTimeInput', label: 'Day', value: path('/day'), min: '2026-01-01', max: '2026-12-31',
      '@checks': [{ condition: call('required', { value: path('/day') }), message: 'Pick a day.' }] },
    { id: 't', component: 'DateTimeInput', enableTime: true, value: path('/time') },
    { id: 'dt', component: 'DateTimeInput', enableDate: true, enableTime: true, value: path('/at') },
  ], { day: '', time: '', at: '' });
  assert.deepEqual(textOfSurface(s), ['  Day: YYYY-MM-DD', '    ✗ Pick a day.', '  Time: HH:MM', '  Date and time: YYYY-MM-DDTHH:MM']);
  const [d, t, dt] = focusables(s);
  let edits = new Map();
  for (const ch of '2026-02-3') edits = typeDate(edits, s, d, textOf(s, edits, d) + ch);
  assert.equal(textOf(s, edits, d), '2026-02-3');
  assert.equal(resolve(path('/day'), s, edits), '', 'a part-typed date does not reach the data model');
  assert.match(textOfSurface(s, { edits }).join('\n'), /Day: 2026-02-3\n {4}✗ not a date: YYYY-MM-DD\n {4}✗ Pick a day\./);
  edits = typeDate(edits, s, d, '2026-02-30');
  assert.equal(resolve(path('/day'), s, edits), '', 'a day that does not exist is not a date');
  edits = typeDate(edits, s, d, '2027-02-03');
  assert.equal(resolve(path('/day'), s, edits), '2027-02-03');
  assert.match(textOfSurface(s, { edits }).join('\n'), /✗ on or before 2026-12-31/);
  edits = typeDate(edits, s, d, '2026-02-03');
  assert.equal(checksState(s, edits, d).valid, true);
  edits = typeDate(edits, s, t, '25:00');
  assert.equal(resolve(path('/time'), s, edits), '');
  edits = typeDate(edits, s, t, '09:30');
  assert.equal(resolve(path('/time'), s, edits), '09:30');
  edits = typeDate(edits, s, dt, '2026-02-03');
  assert.equal(resolve(path('/at'), s, edits), '', 'a date alone is not a date and time');
  edits = typeDate(edits, s, dt, '2026-02-03T09:30:15');
  assert.equal(resolve(path('/at'), s, edits), '2026-02-03T09:30:15');
  assert.doesNotMatch(textOfSurface(s, { edits }).join('\n'), /✗/);
});

test('tabs switch, and only the picked tab\'s inputs are there', () => {
  const s = surfaceOf([
    { id: 'root', component: 'Tabs', tabs: [{ title: 'Profile', child: 'name' }, { title: path('/second'), child: 'agree' }] },
    { id: 'name', component: 'TextField', label: 'Name', value: path('/name') },
    { id: 'agree', component: 'CheckBox', label: 'Agree', value: path('/agree') },
  ], { second: 'Terms', name: 'Ada', agree: false });
  assert.deepEqual(textOfSurface(s), ['  [Profile] │  Terms ', '    Name: Ada']);
  const [tabs, name] = focusables(s);
  assert.deepEqual([tabs.kind, name.kind], ['Tabs', 'TextField']);
  const edits = switchTab(new Map(), s, tabs, 1);
  assert.deepEqual(textOfSurface(s, { edits, focus: 'root' }), ['›  Profile  │ ‹Terms›', '    [ ] Agree']);
  assert.deepEqual(focusables(s, edits).map((f) => f.kind), ['Tabs', 'CheckBox']);
  assert.deepEqual(textOfSurface(s, { edits: switchTab(edits, s, tabs, 1) })[0], '  [Profile] │  Terms ', 'wraps around');
});

test('a modal opens inline from its trigger and its inputs know it', () => {
  const s = surfaceOf([
    { id: 'root', component: 'Column', children: ['m1', 'm2'] },
    { id: 'm1', component: 'Modal', trigger: 'more', content: 'body' },
    { id: 'more', component: 'Text', text: 'Details' },
    { id: 'body', component: 'TextField', label: 'Note', value: '' },
    { id: 'm2', component: 'Modal', trigger: 'open', content: 'info' },
    { id: 'open', component: 'Button', child: 'open_t', action: { event: { name: 'opened' } } },
    { id: 'open_t', component: 'Text', text: 'Help' },
    { id: 'info', component: 'Text', text: 'Some help.' },
  ]);
  assert.deepEqual(textOfSurface(s), ['  ⧉ Details', '  [ Help ]']);
  const [m1, help] = focusables(s);
  assert.equal(m1.kind, 'Modal');
  assert.equal(help.opens, 'm2', 'a button in a trigger opens its modal');
  let edits = setModal(new Map(), s, 'm1', true);
  assert.ok(modalOpen(s, edits, 'm1'));
  assert.deepEqual(textOfSurface(s, { edits }), ['  ⧉ Details', '╭─ esc closes', '│   Note: ', '╰', '  [ Help ]']);
  const note = focusables(s, edits).find((f) => f.id === 'body');
  assert.equal(note.modal, 'm1');
  edits = setModal(edits, s, 'm2', true);
  assert.match(textOfSurface(s, { edits }).join('\n'), /\[ Help \]\n╭─ esc closes\n│ Some help\.\n╰/);
  edits = setModal(edits, s, 'm1', false);
  assert.equal(focusables(s, edits).some((f) => f.id === 'body'), false);
});

test('the terminal\'s locale, from LC_ALL, LC_MESSAGES and LANG', () => {
  assert.equal(localeFromEnv({}), 'en-US');
  assert.equal(localeFromEnv({ LANG: 'C.UTF-8' }), 'en-US');
  assert.equal(localeFromEnv({ LANG: 'POSIX' }), 'en-US');
  assert.equal(localeFromEnv({ LANG: 'de_DE.UTF-8' }), 'de-DE');
  assert.equal(localeFromEnv({ LANG: 'de_DE.UTF-8', LC_MESSAGES: 'fr_FR' }), 'fr-FR');
  assert.equal(localeFromEnv({ LANG: 'de_DE', LC_MESSAGES: 'fr_FR', LC_ALL: 'ja_JP.eucJP' }), 'ja-JP');
  assert.equal(localeFromEnv({ LC_ALL: '', LANG: 'sr_RS@latin' }), 'sr-RS');
  assert.equal(localeFromEnv({ LANG: 'not a locale!' }), 'en-US');
});

test('functions format in the locale set, as the official renderer does in it', () => {
  const texts = {
    n: call('formatNumber', { value: path('/n'), decimals: 2 }),
    cur: call('formatCurrency', { value: path('/n'), currency: 'EUR' }),
    date: call('formatDate', { value: path('/when'), format: 'EEEE, d MMMM yyyy' }),
    many: call('pluralize', { value: path('/k'), one: 'eins', other: 'viele' }),
  };
  const ids = Object.keys(texts);
  const components = [{ id: 'root', component: 'Column', children: ids }, ...ids.map((id) => ({ id, component: 'Text', text: texts[id] }))];
  const data = { n: 1234.5, when: '2026-01-16', k: 3 };
  const s = surfaceOf(components, data);
  try {
    for (const locale of ['de-DE', 'fr-FR', 'en-GB']) {
      assert.equal(setA2uiLocale(locale), locale);
      const catalog = basicCatalog.copyWith({ functions: createBasicCatalogFunctions({ locale }) });
      const p = new MessageProcessor([catalog], () => {}, {});
      p.processMessages([{ version: '1.0', createSurface: { surfaceId: 's', catalogId: BASIC_CATALOG_ID, components, dataModel: data } }]);
      const web = p.model.getSurface('s');
      for (const id of ids) {
        const b = new GenericBinder(new ComponentContext(web, id), catalog.components.get('Text').schema);
        assert.equal(resolve(texts[id], s), b.snapshot.text, `${locale} ${id}`);
        b.dispose();
      }
    }
    setA2uiLocale('de-DE');
    assert.equal(resolve(texts.n, s), '1.234,50');
    assert.equal(resolve(texts.date, s), 'Freitag, 16 Januar 2026');
  } finally {
    setA2uiLocale(undefined);
  }
  assert.equal(a2uiLocale(), 'en-US');
});
