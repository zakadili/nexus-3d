'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const pilot = require('./pilot.js');
const {validate, evaluate, plan} = pilot;
const today = '2026-12-15';
const row = (id = 'a', hours = 2, critical = true) => ({
  id, task: 'Dispatch ' + id, client: 'North', owner: 'Shift lead', critical,
  rto: 30, rpo: 15, work: 'Prepare independent access', hours,
  base: {time: null, age: null}, ready: {time: 17, age: 8}, drills: []
});
const doc = (items = [row()], budget = 8) => ({
  version: 2, scenario: 'Shared sign-in outage', budget, items
});
const drill = overrides => ({
  route: 'ready', date: today, time: 20, age: 5, completed: true, ref: 'R-9', ...overrides
});

test('both browser and CommonJS expose a pure model with clean detached records', () => {
  assert.equal(globalThis.Pilot, pilot);
  const input = doc();
  input.items[0].client = '  Talleres Peña  ';
  input.items[0].task = 'A & B';
  input.items[0].drills.push(drill());
  delete input.items[0].drills[0].ref;
  const before = structuredClone(input);
  const output = validate(input, today);
  assert.equal(output.items[0].client, 'Talleres Peña');
  assert.equal(output.items[0].drills[0].ref, '');
  output.items[0].ready.time = 76;
  output.items[0].drills[0].ref = 'B';
  evaluate(input.items[0], 'ready', today).drill.age = 33;
  plan(input, today);
  assert.deepEqual(input, before);
});

test('schema rejects missing, malformed, overly large and unsupported values', () => {
  for (const edit of [
    d => d.version = '2', d => d.budget = -1, d => d.budget = 0.1, d => d.budget = 161,
    d => d.scenario = ' ', d => d.scenario = 'x'.repeat(81),
    d => d.items[0].hours = 0, d => d.items[0].critical = 1, d => d.items[0].rto = 0,
    d => d.items[0].rpo = 10081, d => d.items[0].base.age = NaN, d => d.items[0].ready.time = '15',
    d => delete d.items[0].ready.age, d => d.items[0].id = 'a'.repeat(41),
    d => d.items[0].drills = Array.from({length: 41}, () => drill()),
    d => d.items[0].drills.push(drill({completed: 'yes'})),
    d => d.items[0].drills.push(drill({route: 'ghost'})),
    d => d.items[0].drills.push(drill({date: '2026-12-16'})),
    d => d.items[0].drills.push(drill({date: '2026-02-29'})),
    d => d.items = Array.from({length: 15}, (_, i) => row(String(i))),
    d => d.items = new Array(1)
  ]) {
    const input = doc();
    edit(input);
    assert.throws(() => validate(input, today), Error, String(edit));
  }
  assert.throws(() => plan(doc(), '2026-02-30'), /date/);
  assert.throws(() => evaluate(row(), 'other', today), /Route/);
});

test('rejects duplicate IDs, case-insensitive client/task pairs and blank fields', () => {
  assert.throws(() => validate(doc([row(), {...row(), task: 'Other'}]), today), /unique/);
  assert.throws(() => validate(doc([row(), {...row('b'), task: ' DISPATCH A ', client: 'north'}]), today), /already/);
  assert.throws(() => validate(doc([{...row(), owner: '   '}]), today), /owner/);
  assert.doesNotThrow(() => validate(doc([row(), {...row('b'), task: 'Dispatch a', client: 'South'}]), today));
});

test('unexpected properties, unsafe IDs, markup, bidi, inherited data and getters are rejected', () => {
  const toxic = JSON.parse('{"__proto__":{"bad":true}}');
  const obj = row();
  let called = false;
  Object.defineProperty(obj, 'client', {get(){called = true; return 'new client';}});
  for (const bad of [obj, Object.create(row()), {...row(), ...toxic},
    {...row(), owner: '<b>who</b>'}, {...row(), owner: 'a\u202eb'},
    {...row(), ready: {...row().ready, custom: true}}, row('constructor'),
    row('__proto__'), row('bad id'), row('prototype')]) {
    assert.throws(() => validate(doc([bad]), today));
  }
  assert.equal(called, false);
  assert.equal({}.bad, undefined);
});

test('inclusive recovery and data-age boundaries, including zero data loss', () => {
  const item = row();
  item.rpo = 0;
  item.ready = {time: item.rto, age: 0};
  assert.deepEqual(evaluate(item, 'ready', today), {
    time: 30, age: 0, pass: true, reason: 'Meets both targets', drill: null, stale: false, due: null
  });
  item.ready.age = 1;
  assert.equal(evaluate(item, 'ready', today).pass, false);
  item.ready = {time: 31, age: 0};
  assert.equal(evaluate(item, 'ready', today).pass, false);
  assert.equal(evaluate(item, 'base', today).pass, false);
});

test('a same-day correction wins, other routes and older entries are isolated', () => {
  const item = row();
  item.drills = [drill(), drill({age: 45}), drill({route: 'base'}), drill({date: '2026-12-14'})];
  const result = evaluate(item, 'ready', today);
  assert.equal(result.age, 45);
  assert.equal(result.pass, false);
  assert.match(result.reason, /old/);
  assert.equal(evaluate(item, 'base', today).pass, true);
  assert.deepEqual(plan(doc([item]), today).ids, []);
});

test('unknowns and incomplete transactions never inherit optimistic model values', () => {
  for (const data of [{time: null}, {age: null}, {completed: false}, {time: 31}, {age: 16}]) {
    const item = row();
    item.drills = [drill(data)];
    const result = evaluate(item, 'ready', today);
    assert.equal(result.pass, false);
    assert.ok(result.drill);
    assert.equal(plan(doc([item]), today).minimum, null);
  }
});

test('calendar review uses 90 days inclusive and still uses stale observations', () => {
  const item = row();
  item.drills.push(drill({date: '2024-02-29', age: 44}));
  const lastDay = evaluate(item, 'ready', '2024-05-29');
  const late = evaluate(item, 'ready', '2024-05-30');
  assert.equal(lastDay.due, '2024-05-29');
  assert.equal(lastDay.stale, false);
  assert.equal(late.stale, true);
  assert.equal(late.age, 44);
  assert.equal(late.pass, false);
  item.drills.push(drill({date: '2024-05-30', age: 5}));
  assert.equal(evaluate(item, 'ready', today).pass, true);
  assert.equal(evaluate(item, 'ready', today).stale, true);
});

test('priority beats total count, minimum can exceed budget, ties break by hours then mask', () => {
  const items = [row('a', 8), row('b', 4, false), row('c', 4, false)];
  assert.deepEqual(plan(doc(items), today), {
    ids: ['a'], hours: 8, passes: 1, criticalPasses: 1, baseline: 0, criticalBaseline: 0,
    considered: 5, minimum: 8
  });
  const result = plan(doc(items, 7), today);
  assert.deepEqual(result.ids, ['b']);
  assert.equal(result.minimum, 8);
  items[2].hours--;
  assert.deepEqual(plan(doc(items, 4), today).ids, ['c']);
  assert.deepEqual(plan(doc(items, 7), today).ids, ['b', 'c']);
});

test('zero budget, no critical tasks, empty and maximum portfolios work', () => {
  const empty = plan(doc([], 0), today);
  assert.deepEqual(empty, {ids: [], hours: 0, passes: 0, criticalPasses: 0,
    baseline: 0, criticalBaseline: 0, considered: 1, minimum: 0});
  assert.equal(plan(doc([row('a', 1, false)], 0), today).minimum, 0);
  const items = Array.from({length: 14}, (_, i) => row(String(i)));
  const all = plan(doc(items, 160), today);
  assert.equal(all.considered, 16384);
  assert.equal(all.passes, 14);
  assert.equal(all.minimum, 28);
  assert.equal(plan(doc(items, 0), today).minimum, 28);
});

test('never spend hours on an already passing workflow, a failed fix or a regression', () => {
  const ready = row('a');
  ready.base = {time: 12, age: 1};
  const failed = row('b');
  failed.ready.age = 18;
  const regression = row('c');
  regression.base = {time: 20, age: 10};
  regression.ready.age = null;
  const result = plan(doc([ready, failed, regression]), today);
  assert.equal(result.baseline, 2);
  assert.equal(result.criticalBaseline, 2);
  assert.equal(result.minimum, null);
  assert.equal(result.hours, 0);
  assert.equal(result.passes, 2);
  assert.deepEqual(result.ids, []);
});
