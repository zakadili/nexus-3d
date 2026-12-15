import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
const load = name => readFile(new URL('../'+name,import.meta.url),'utf8');

test('home, company login and local tester are real pages', async()=>{
 const [home,login,lab]=await Promise.all(['index.html','login/index.html','lab/index.html'].map(load));
 for(const page of [home,login,lab]){
  assert.match(page,/Recovery Lab/);
  assert.doesNotMatch(page,/http-equiv="refresh"|<script(?![^>]*src=)[^>]*>\s*\S|type="password"/i);
 }
 assert.match(home,/href="\.\/lab\/"/);
 assert.match(home,/href="\.\/login\/"/);
 assert.match(home,/href="\.\/tester\/"/);
 assert.match(login,/href="\.\.\/tester\/"/);
 assert.match(lab,/id="chooser"/);
 assert.match(lab,/id="comparisonPanel"/);
 assert.match(home,/data-hours="9"/);
 assert.match(login,/href="https:\/\/nexus-sentinel\.breezyfreesia6\.chatgpt\.site\/signin-with-chatgpt\?return_to=%2Faccount" target="_top"/);
 assert.match(lab,/Decision desk/);
 assert.match(lab,/Simulator/);
 assert.match(lab,/href="\.\.\/login\/"/);
 assert.match(lab,/connect-src 'none'/);
 const files=[...lab.matchAll(/<script src="\.\.\/lab\/([^"]+)"/g)].map(m=>m[1]);
 assert.deepEqual(files,['engine.js','robust.js','app.js','pilot.js','review.js','desk.js','hosted.js']);
 for(const file of files)assert.doesNotMatch(await load('lab/'+file),/fetch\(|sendBeacon|XMLHttpRequest|recovery_testers|localStorage/);
});
