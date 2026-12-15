'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const pilot = require('./pilot.js');
const review = require('./review.js');
const {capture, restore, score, changes} = review;

const day = '2026-12-15', later = '2026-12-16';
const drill = (overrides = {}) => ({
  route:'ready', date:day, time:18, age:7, completed:true, ref:'Test', ...overrides
});
function fixture() {
  const task = (id, hours, critical) => ({
    id, hours, critical, client:'Alias ' + id, task:'Test ' + id, owner:'Shift lead',
    work:'Prepare reserve queue', rto:30, rpo:15,
    base:{time:17, age:45}, ready:{time:17, age:10}, drills:[]
  });
  return {version:2, scenario:'Login unavailable', budget:5,
    items:[task('z',3,true), task('a',2,false), task('b',4,true)]};
}

test('capture is detached, ordered, serializable and reproducible after import', () => {
  assert.equal(globalThis.CompareLab, review);
  const doc = fixture(), ids = ['a','z'];
  doc.items[0].drills.push(drill());
  const snap = capture(doc,ids,day);
  const saved = JSON.stringify(snap);
  assert.deepEqual(snap.ids,['z','a']);
  assert.deepEqual(ids,['a','z']);
  doc.items[0].drills[0].time = 999;
  ids.pop();
  assert.equal(JSON.stringify(snap), saved);
  const restored = restore(JSON.parse(saved),later);
  assert.deepEqual(restored,snap);
  restored.initial.items[0].ready.age = 33;
  assert.equal(snap.initial.items[0].ready.age,10);
});

test('an explicit no-work plan is valid at zero hours', () => {
  const doc = fixture();
  doc.budget = 0;
  assert.deepEqual(restore(capture(doc,[],day),day).ids,[]);
  assert.equal(score(doc,[],day).hours,0);
  assert.throws(() => capture(doc,undefined,day));
});

test('preview scores over-budget work but recording and reopening reject it', () => {
  const doc = fixture(), ids = ['b','z'];
  assert.equal(score(doc,ids,day).hours,7);
  assert.throws(() => capture(doc,ids,day),/budget/);
  assert.throws(() => restore({initial:doc,ids,date:day},later),/budget/);
});

test('selection must contain only known, distinct string IDs and no extra properties', () => {
  const doc = fixture();
  let called = false;
  const getter = Object.defineProperty([],0,{get(){called=true;return 'a'}});
  for (const bad of [null, 'a', {}, ['a','a'], ['A'], [' z '], [1], ['constructor'],
    new Array(1), getter, Object.assign(['z'],{unexpected:1})]) {
    assert.throws(() => capture(doc,bad,day));
    assert.throws(() => score(doc,bad,day));
  }
  assert.equal(called,false);
});

test('rejects unknown, inherited, missing and accessor fields during restore', () => {
  const snap = capture(fixture(),[],day);
  let called = false;
  const getter = Object.defineProperty({...snap},'initial',{get(){called=true;return snap.initial}});
  for (const obj of [null, [], {...snap,other:1}, {ids:[],date:day}, Object.create(snap),
    {...snap,initial:{...snap.initial,other:true}}, getter,
    {...snap,...JSON.parse('{"__proto__":"bad"}')}]) {
    assert.throws(() => restore(obj,day));
  }
  assert.equal(called,false);
});

test('checks capture dates and historical evidence dates separately from the review date', () => {
  const snap = capture(fixture(),[],day);
  for (const bad of ['0000-01-01','2026-02-29','2026-1-01',later,'',0,null]) {
    assert.throws(() => restore({...snap,date:bad},day));
  }
  assert.throws(() => restore(snap,'2026-13-01'));
  snap.initial.items[0].drills.push(drill({date:later}));
  assert.throws(() => restore(snap,later),/future/);
});

test('score evaluates every task exactly once and mirrors Pilot outcomes', () => {
  const doc = fixture();
  doc.items[2].base = {time:30,age:15};
  doc.items[0].drills.push(drill({completed:false}));
  const result = score(doc,['a','z'],day);
  assert.deepEqual(result, {ids:['z','a'], hours:5, criticalPasses:1, passes:2,
    rows:doc.items.map((item,i) => {
      const route = i===2?'base':'ready';
      return {id:item.id,route,result:pilot.evaluate(item,route,day)};
    })});
  const best = pilot.plan(doc,day);
  assert.equal(score(doc,best.ids,day).passes,best.passes);
  assert.equal(score(doc,best.ids,day).criticalPasses,best.criticalPasses);
});

test('later and same-day drill entries change the current outcome while retaining the original', () => {
  const doc = fixture();
  doc.items[0].drills.push(drill());
  const snap = capture(doc,['z'],day);
  assert.deepEqual(changes(snap,doc,later),{compatible:true,reason:'',extraDrills:0});
  doc.items[0].drills.push(drill({completed:false}));
  doc.items[1].drills.push(drill({route:'base',age:null,date:later}));
  assert.deepEqual(changes(snap,doc,later),{compatible:true,reason:'',extraDrills:2});
  assert.equal(score(snap.initial,snap.ids,snap.date).passes,1);
  assert.equal(score(doc,snap.ids,later).passes,0);
});

test('outage, budget, task definition, order or old evidence changes invalidate comparison', () => {
  const original = fixture();
  original.items[0].drills.push(drill());
  const snap = capture(original,['z'],day);
  for (const edit of [
    d=>d.budget++, d=>d.scenario='Regional outage', d=>d.items.reverse(),
    d=>d.items.pop(),d=>d.items[0].hours++,d=>d.items[1].task='New task',
    d=>d.items[0].base.age++, d=>d.items[0].ready.time++, d=>d.items[1].critical=true,
    d=>d.items[0].rpo++,d=>d.items[0].rto++,d=>d.items[1].owner='Duty manager',
    d=>d.items[0].drills.pop(),d=>d.items[0].drills[0].time++,
    d=>d.items[0].drills[0].completed=false,d=>d.items[0].drills[0].ref='Other',
    d=>d.items[0].drills.push(drill({date:'2026-12-14'}))
  ]) {
    const current = structuredClone(original);
    edit(current);
    const result = changes(snap,current,later);
    assert.equal(result.compatible,false,String(edit));
    assert.ok(result.reason);
    assert.equal(result.extraDrills,0);
  }
  assert.deepEqual(snap.initial,original);
});
