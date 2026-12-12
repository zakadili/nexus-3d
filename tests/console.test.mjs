import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {distribution,filterRecords,parseReport,productKey,priorityLabel,formatProbability} from '../console/ui/core.mjs';
import {createEarth,unwrap} from '../console/ui/earth.mjs';

const read=file=>readFile(new URL('../'+file,import.meta.url),'utf8');

test('interactive release is self-hosted, with no simulation or public sensor listener',async()=>{
  assert.equal(typeof createEarth,'function');
  const html=await read('console/index.html');
  assert.match(html,/connect-src 'self'/);
  assert.match(html,/id="world"/);
  assert.match(html,/type="module" src=".\/ui\/console.js"/);
  assert.doesNotMatch(html,/fictional|demo|<script(?![^>]*src=)/i);
  const js=await read('console/ui/console.js');
  assert.doesNotMatch(js,/WebSocket|EventSource|sendBeacon|\.innerHTML\s*=\s*input\.value/);
  const ids=[...html.matchAll(/\bid="([^"]+)"/g)].map(m=>m[1]);
  assert.equal(ids.length,new Set(ids).size);
});

test('feed filters count mapped addresses separately from unresolved IPs and failures',()=>{
  const ind={unique_indicators:8,countries:[
    {code:'XX',indicators:2,multi_source_count:1,by_source:{dshield:2}},
    {code:'YY',indicators:5,multi_source_count:0,by_source:{other:5}}
  ],source_health:[{id:'dshield',status:'ok',records:3},{id:'down',status:'unavailable'}]};
  const all=distribution(ind,'all');
  assert.equal(all.rows[0].code,'YY');
  assert.equal(all.mapped,7);
  assert.equal(all.total,8);
  assert.equal(distribution(ind,'multi').total,1);
  assert.equal(distribution(ind,'dshield').mapped,2);
  assert.equal(distribution(ind,'dshield').total,3);
  assert.deepEqual(distribution(ind,'down'),{rows:[],mapped:null,total:null});
});

test('filter and sort preserve source order and vendor-specific product identity',()=>{
  const a={id:'CVE-2001-1234',vendor:'First',product:'Suite',added:'2001-02-01',epss:null};
  const b={...a,vendor:'Second',added:'2002-01-01',epss:.25,ransomware:'Known'};
  const records=[a,b];
  assert.deepEqual(filterRecords(records,'suite Second','priority',true),[b]);
  assert.deepEqual(filterRecords(records,'','date',false),[b,a]);
  assert.deepEqual(filterRecords(records,'','epss',false),[b,a]);
  assert.deepEqual(records,[a,b]);
  assert.notEqual(productKey(a),productKey(b));
});

test('decoy import only accepts bounded UTC buckets and exposes aggregates',()=>{
  const row={hour:'2025-01-02T13:00:00Z',get:2,head:1,post:3,other:0};
  const report={schema:'nexus.sensor.v1',generated_at:'2025-01-02T14:00:00Z',started_at:'2025-01-01T10:00:00Z',hours:[row]};
  const parse=hours=>parseReport(JSON.stringify({...report,hours}));
  assert.equal(parse([row]).requests,6);
  assert.equal(parse([]).requests,0);
  assert.deepEqual(parse([{...row,unexpected:'ignored'}]),parse([row]));
  for(const hours of [[row,row],[{...row,hour:'2025-01-01T11:00:00Z'}],[{...row,hour:'2025-01-02T13:01:00Z'}],[{...row,hour:'2025-01-02T16:00:00Z'}],[{...row,get:-1}],[{...row,post:1.5}],[{...row,other:true}]])assert.throws(()=>parse(hours));
  assert.throws(()=>parseReport(' '.repeat(8193)));
});

test('ring segments on either side of the date line remain adjacent',()=>{
  assert.deepEqual(unwrap([[-180,1],[179,1],[180,2],[-179,3]]),[[-180,1],[-181,1],[-180,2],[-179,3]]);
});

test('priority thresholds and probability display preserve meaning',()=>{
  assert.equal(priorityLabel(79.99),'High');assert.equal(priorityLabel(80),'Critical');
  assert.equal(priorityLabel(null),'Unscored');assert.equal(priorityLabel(59.99),'Elevated');
  assert.equal(formatProbability(.999999),'>99.99%');assert.equal(formatProbability(1),'100.00%');
  assert.equal(formatProbability(.000001),'<0.01%');assert.equal(formatProbability(null),'—');
  assert.equal(formatProbability(NaN),'—');assert.equal(formatProbability(.25),'25.00%');
});
test('console preserves published snapshot until successful hydration',async()=>{
  const html=await read('console/index.html');const js=await read('console/ui/console.js');
  assert.match(html,/<!-- NEXUS_STATIC_SNAPSHOT -->/);
  assert.ok(js.indexOf('showLayer();drawSaved();')<js.indexOf('if(fallback)fallback.hidden=true'));
  assert.match(js,/if\(fallback\)fallback.hidden=false/);
  assert.match(js,/controller\.abort\(\)/);
});
