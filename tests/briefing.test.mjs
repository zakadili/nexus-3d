import test from 'node:test';
import assert from 'node:assert/strict';
import {briefing, profile, recentPreset, validKeys, summary, esc} from '../console/report/briefing.mjs';
import {productKey} from '../console/ui/core.mjs';
const a = {vendor:'Alpha', product:'Server', id:'CVE-2000-1000', added:'2026-01-03', age_days:0, score:60, ransomware:'Known'};
const b = {...a, id:'CVE-2000-1001', added:'2025-12-28', age_days:6, score:80};
const c = {...a, id:'CVE-2000-1002', added:'2025-12-27', age_days:7, score:null};
const d = {...a, vendor:'Beta', id:'CVE-2000-1003'};
const snap = {score_as_of:'2026-01-03', records:[b,a,c,d]};
const key = productKey(a);

test('patch briefing uses inclusive UTC days, exact products and deterministic ordering', () => {
  const report = briefing(snap,profile({products:[key,key]}));
  assert.equal(report.since,'2025-12-28');
  assert.equal(report.total,1);
  assert.deepEqual(report.rows,[b,a]);
  assert.equal(report.ransomware,2);
  assert.match(summary(report),/CVE-2000-1001/);
  assert.deepEqual(briefing(snap,profile({products:[key],days:0})).rows,[b,a,c]);
});

test('missing products and empty selection do not silently include unrelated CVEs', () => {
  const report = briefing(snap,profile({products:['["Beta","Absent"]']}));
  assert.equal(report.missing.length,1);
  assert.equal(report.rows.length,0);
  assert.match(summary(report), /No catalog entries/);
  assert.match(summary(briefing(snap,profile({}))), /Choose products/);
});

test('malformed local profiles do not become catalog filters or active markup', () => {
  assert.deepEqual(validKeys([false,'bad','{}','[1,2]',key]),[key]);
  assert.equal(profile({client:[],days:-2}).days,7);
  assert.equal(esc('<script>"&'), '&lt;script&gt;&quot;&amp;');
});

test('the published selection preset adapts when a week is quiet', () => {
  assert.equal(recentPreset([c]).days,0);
  assert.equal(recentPreset(snap.records).days,7);
  assert.deepEqual(recentPreset(snap.records).products,[key,productKey(d)]);
});
