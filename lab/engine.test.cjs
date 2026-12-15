const test = require('node:test');
const assert = require('node:assert/strict');
const RL = require('./engine.js');
const {scenarios, clients, jobs, actions, calculate, optimize} = RL;

test('all modeled entities have stable, unique links', () => {
  assert.equal(globalThis.RL, RL);
  for (const list of [jobs, scenarios, clients, actions]) {
    assert.equal(new Set(list.map(e => e.id)).size, list.length);
  }
  assert.equal(clients.length, 6);
  assert.equal(jobs.length, 12);
  for (const client of clients) assert.equal(jobs.filter(j => j.client === client.id).length,2);
  for (const action of actions) {
    assert.ok(action.hours > 0);
    for (const id of Object.keys(action.routes)) assert.ok(jobs.find(j => j.id === id));
  }
});

test('one common dependency defeats two recovery routes', () => {
  const base = calculate('identity');
  const intake = base.rows.find(j => j.id === 'intake');
  assert.ok(intake.routes.every(r => r.deps.includes('Shared identity')));
  assert.deepEqual(intake.blockedBy,['Shared identity']);
  assert.equal(intake.minutes,null);
  assert.equal(intake.met,false);
  assert.equal(intake.action,null);
  assert.equal(intake.route,null);
  const local = calculate('identity',['local']);
  assert.equal(local.onTime - base.onTime,3);
  assert.deepEqual(local.rows.filter(r => r.action === 'local').map(r => r.id),
    ['intake','dispatch','claims']);
  assert.equal(local.rows[0].minutes,28);
  assert.equal(local.rows[0].met,true);
  assert.equal(local.rows[0].route,actions[0].name);
  assert.equal(calculate('cloud',['local']).onTime, calculate('cloud').onTime);
});

test('documented 8-hour scenarios and residual misses', () => {
  const cases = [
    ['identity',5,7713,10,2075,8,['local','queue'],['stock','forecast']],
    ['cloud',5,8896,10,2012,7,['replica','handoff'],['orders','stock']],
    ['backup',6,8684,11,1825,8,['handoff','copies'],['orders']]
  ];
  for (const [id,before,starting,after,ending,hours,ids,misses] of cases) {
    const b = calculate(id), a = optimize(id,8);
    assert.deepEqual([b.onTime,b.downMinutes],[before,starting]);
    assert.deepEqual([a.onTime,a.downMinutes,a.hours,a.ids,a.considered],[after,ending,hours,ids,31]);
    assert.deepEqual(a.rows.filter(r => !r.met).map(r => r.id),misses);
    assert.deepEqual(calculate(id,ids).rows,a.rows);
  }
});

test('custom jobs, exact deadlines, unavailable routes, no fabricated actions', () => {
  const work = [
    {id:'custom',rto:15,routes:[{name:'nearby',minutes:15,deps:[]}]},
    {id:'empty',rto:3000,routes:[]},
    {id:'constructor',rto:120,routes:[{name:'delayed',minutes:2000,deps:[]}]}
  ];
  const result = optimize('identity',100,work);
  assert.deepEqual(result.ids,[]);
  assert.equal(result.onTime,1);
  assert.equal(result.downMinutes,15+2*RL.capMinutes);
  assert.deepEqual(result.rows.map(r => [r.minutes,r.met]),[[15,true],[null,false],[2000,false]]);
  const custom = structuredClone(jobs);
  custom[0].rto = 27;
  assert.equal(calculate('identity',['local'],custom).rows[0].met,false);
  custom[0].routes[1].deps = ['Independent service'];
  const p = calculate('identity',['local'],custom);
  assert.equal(p.rows[0].minutes,20);
  assert.equal(p.rows[0].met,true);
  assert.equal(p.rows[0].action,null);
  assert.equal(jobs[0].rto,45);
});

test('overlapping actions give just one result per workflow with the quickest viable route', () => {
  const a = calculate('identity',['queue','drill','queue']);
  const b = calculate('identity',['drill','queue']);
  assert.deepEqual(a,b);
  assert.equal(a.rows.find(r => r.id === 'tracking').action,'drill');
  assert.equal(a.rows.length,12);
  assert.equal(a.onTime,8);
});

test('all budgets match a separately ranked exhaustive subset catalog', () => {
  const before = JSON.stringify(RL);
  const sets = actions.reduce((sets,item) => sets.concat(sets.map(set => [...set,item])),[[]]);
  for (const {id} of scenarios) {
    const ranked = sets.map(set => {
      const ids = set.map(a=>a.id);
      const {onTime,downMinutes} = calculate(id,ids);
      return {ids,onTime,downMinutes,hours:set.reduce((sum,a) => sum + a.hours,0)};
    }).sort((a,b) => b.onTime-a.onTime || a.downMinutes-b.downMinutes || a.hours-b.hours);
    for (let budget=0; budget<=actions.reduce((s,a)=>s+a.hours,0); budget++) {
      const eligible = ranked.filter(x=>x.hours<=budget);
      const {ids,onTime,downMinutes,hours,considered} = optimize(id,budget);
      assert.equal(considered,eligible.length);
      assert.deepEqual({ids,onTime,downMinutes,hours},eligible[0]);
    }
  }
  assert.equal(JSON.stringify(RL),before);
});

test('invalid inputs never silently count as successful recovery', () => {
  for (const hours of [NaN,-1,Infinity,'8',null]) assert.throws(()=>optimize('identity',hours));
  assert.throws(()=>calculate('unknown'));
  assert.throws(()=>calculate('backup',['not-modeled']));
  assert.throws(()=>calculate('cloud',[],[jobs[0],jobs[0]]));
  assert.throws(()=>optimize('cloud',4,[{...jobs[0],rto:NaN}]));
  assert.throws(()=>calculate('backup',[],[{...jobs[1],routes:[{name:'bad',deps:[],minutes:-1}]}]));
});
