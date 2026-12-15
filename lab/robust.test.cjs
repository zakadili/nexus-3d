const test=require('node:test'),assert=require('node:assert/strict');
const run=require('./robust.js'),{scenarios,actions,calculate}=require('./engine.js');
const all=ids=>scenarios.map(s=>calculate(s.id,ids));
test('A balanced plan improves worst coverage across separate outages at eight hours',()=>{
 const choice=run(actions,8,all);
 assert.deepEqual(choice.counts,[7,9,8]);assert.deepEqual(choice.ids,['commerce','handoff']);
 assert.deepEqual(all(['local','queue']).map(r=>r.onTime),[10,5,8]);
});
test('Worst coverage never decreases as preparation budget increases',()=>{
 let last=0;
 for(let h=0;h<=31;h++){
  const choice=run(actions,h,all);
  assert.ok(choice.hours<=h);assert.ok(choice.worst>=last);last=choice.worst;
 }
});
test('a late shipment tracking drill changes which tasks the recommended plan covers',()=>{
 const {jobs,optimize}=require('./engine.js');
 const observation=actions.find(a=>a.id==='queue').routes.tracking;
 const before=observation.minutes;
 const missed=best=>best.rows.filter(r=>!r.met).map(r=>r.id);
 try{
  assert.equal(before,49);assert.equal(jobs.find(j=>j.id==='tracking').rto,60);
  assert.deepEqual(missed(optimize('identity',8)),['stock','forecast']);
  observation.minutes=74;
  const best=optimize('identity',8);
  assert.deepEqual(best.ids,['local','drill']);assert.equal(best.onTime,10);
  assert.deepEqual(missed(best),['orders','stock']);
 }finally{observation.minutes=before}
});
