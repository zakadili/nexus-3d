import test from 'node:test';
import assert from 'node:assert/strict';
import {compareSnapshots} from '../console/ui/core.mjs';
const a={generated_at:'2026-10-01T10:00Z',unique_indicators:20,country_counts:{FR:5,US:10,MA:5},feed_status:{a:'ok'}};
const b={generated_at:'2026-10-02T18:00Z',unique_indicators:21,country_counts:{FR:7,US:6,ES:8},feed_status:{a:'unavailable'}};
test('net change is independent of observed country movements',()=>{
  const result=compareSnapshots(b,a);
  assert.equal(result.delta,1);
  assert.deepEqual(result.rows.map(r=>[r.code,r.delta]),[['US',-4],['FR',2]]);
  assert.equal(result.coverageChanged,true);
});
test('missing or reversed snapshots cannot produce changes',()=>{
  for(const other of [null,a,b,{}])assert.equal(compareSnapshots(a,other),null);
  assert.deepEqual(compareSnapshots({...b,country_counts:null},a).rows,[]);
});
