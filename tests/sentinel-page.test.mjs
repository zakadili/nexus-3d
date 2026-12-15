import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {productKey} from '../console/ui/core.mjs';
import {prepare, productList, requestText, isStale, price, service} from '../console/sentinel/weekly.mjs';

const read = file => readFile(new URL('../console/' + file, import.meta.url),'utf8');
const item = (age, name='Product') => ({
  id:'CVE-2000-' + (1000 + age), vendor:'Test', product:name, age_days:age,
  added:new Date(Date.UTC(2026,0,31-age)).toISOString().slice(0,10), score:20
});
const data = {score_as_of:'2026-01-31', generated_at:'2026-01-31T12:00:00Z', epss_date:'2026-01-31',
  records:[item(6),item(0),item(7),item(29),item(30),item(5,'Unselected')]};
const key = productKey(item(0));

test('seven days plus earlier matches through day 30, no overlap, no other products',()=>{
  const plan = prepare(data,[key,key]);
  assert.equal(plan.products.length,1);
  assert.deepEqual(plan.week.rows.map(r => r.age_days), [0,6]);
  assert.deepEqual(plan.earlier.map(r => r.age_days), [7,29]);
  assert.equal(prepare({...data,records:[item(7)]}).week.rows.length,0);
  assert.equal(prepare({...data,records:[item(7)]}).earlier.length,1);
  assert.throws(()=>prepare(data,['other']));
});

test('sample never adds preset products to a real inquiry, cap is ten unique products',()=>{
  const s = {...data, records:Array.from({length:11},(_,i)=>item(0,'Tool '+i))};
  const keys = productList(s);
  assert.throws(()=>prepare(s,keys), RangeError);
  const scope = prepare(s,keys.slice(0,10));
  assert.equal(scope.products.length,10);
  const draft = requestText(scope);
  assert.ok(draft.includes(service) && draft.includes(price));
  assert.match(draft,/subject to agreement/);
  assert.match(draft,/does not authorize a charge/);
  assert.equal(draft.split('\n').filter(l=>l.startsWith('- ')).length,10);
  assert.doesNotMatch(requestText(prepare(s)),/Tool \d/);
});

test('stale or absent source dates trigger a warning',()=>{
  const now=Date.parse('2026-01-31T16:00:00Z');
  assert.equal(isStale(data,now),false);
  assert.equal(isStale({...data,epss_date:null},now),true);
  assert.equal(isStale({...data,epss_date:'2026-01-01'},now),true);
  assert.equal(isStale(data,now+10*3600000),true);
});

test('public entry points, page controls, self-hosted assets and local-only preview',async()=>{
  const [home, builder, page, script, style, report] = await Promise.all(
    ['index.html','report/index.html','sentinel/index.html','sentinel/sentinel.mjs','sentinel/sentinel.css','report/report.mjs'].map(read));
  assert.ok(home.includes('href="./sentinel/"'));
  assert.ok(builder.includes('href="../sentinel/"'));
  assert.ok(page.includes(service) && page.includes(price));
  assert.ok(page.includes('Monday%20patch%20brief%20walkthrough'));
  assert.ok(page.includes('Your username and issue will be public.'));
  assert.doesNotMatch(script,/issues\/new|github\.com/);
  assert.match(page,/form-action 'none'/);
  assert.doesNotMatch(page,/<form\b|<script(?![^>]*src=)/i);
  assert.doesNotMatch(script,/localStorage|sessionStorage|sendBeacon|XMLHttpRequest/);
  assert.equal((script.match(/fetch\(/g)||[]).length,1);
  assert.ok(script.includes("fetch('../data/nexus-priority.json'"));
  for (const [,id] of script.matchAll(/\$\('([\w-]+)'\)/g)) assert.ok(page.includes('id="' + id + '"'),id);
  assert.match(style,/@media print/);
  assert.match(report,/esc\(review\)/);
  assert.match(report,/function loadSelection\(p\) \{\s*\$\('#review'\).value = ''/);
  assert.match(report,/function edit\(\) \{\s*\$\('#review'\).value = ''/);
  assert.match(builder,/id="backlog"/);
  assert.match(builder,/id="review"/);
});
