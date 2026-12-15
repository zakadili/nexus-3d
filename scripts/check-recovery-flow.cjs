// Run after the Pages overlay. Serve only the packaged files in memory.
// Browser requests that leave the fixture are blocked and fail the run.
const {chromium}=require('playwright-core'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
(async()=>{
 const b=await chromium.launch({executablePath:process.env.CHROMIUM_PATH || undefined});
 try{
  const p=await b.newPage({offline:true,viewport:{width:1200,height:960}});
  const failures=[];p.setDefaultTimeout(10000);p.on('pageerror',err=>failures.push(err.message));
  p.on('console',m=>{if(m.type()==='error')failures.push(m.text())});
  const base='https://zakadili.github.io/nexus-3d/';
  await p.route('**/*',async r=>{
    const url=r.request().url();
    if(!url.startsWith(base)){failures.push(url);return r.abort()}
    const f=url.split(/[?#]/)[0].slice(base.length);
    const file=path.resolve('.site-dist',f.endsWith('/')||!f?f+'index.html':f);
    if(!file.startsWith(path.resolve('.site-dist')+path.sep)||!fs.existsSync(file)){failures.push(file);return r.abort()}
    await r.fulfill({path:file});
  });
  const click=selector=>p.locator(selector).first().click();
  p.on('dialog',d=>d.accept());
  const $=s=>p.locator(s);
  const read=async s=>(await $(s).first().textContent()).replace(/\s+/g,' ').trim();
  const pick=id=>$('input.manual[value="'+id+'"]');
  const out=name=>path.join('.qa','recovery',name);
  fs.mkdirSync(out(''),{recursive:true});
  async function visit(route){
    await p.goto(base+route+'/');
    await p.evaluate(()=>document.fonts.ready);
  }
  async function download(button){
    const [file]=await Promise.all([p.waitForEvent('download'),click(button)]);
    return fs.readFileSync(await file.path());
  }
  async function report(client,button='#reportDrawer'){
    await click(button);
    await $('#d_alias').selectOption({label:client});
    const html=(await download('#apply')).toString('utf8');
    assert.ok(html.includes('<h1>'+client+'</h1>'));
    assert.doesNotMatch(html,/LAB-04|LAB-12|LAB-21|QA-REF|of 6 tasks|<script\b/i);
    assert.match(html,/FICTIONAL EXERCISE/);
    return html;
  }
  const desktop={width:1440,height:1000};
  async function layout(state){
    for(const width of [1440,1200,1024,900,768,552,420,390,360,320]){
      await p.setViewportSize({width,height:width===1440?1000:840});
      await p.mouse.move(1,1);
      await p.evaluate(()=>window.scrollTo(0,0));
      await p.waitForTimeout(80);
      const overflow=await p.evaluate(()=>document.documentElement.scrollWidth-window.innerWidth);
      if(overflow>1)failures.push({state,width,overflow});
      if(width===1440||(width===320&&state==='guide')){
        await p.screenshot({path:out(width===320?'narrow.png':state+'.png'),fullPage:true,animations:'disabled'});
      }
    }
    await p.setViewportSize(desktop);
  }
  async function scores(title,team,nexus){
    assert.equal(await read('#comparisonTitle'),title);
    assert.equal(await $('.resultCard').count(),2);
    const numbers=await $('.resultCard .comparisonStats strong').allTextContents();
    assert.deepEqual(numbers.map(n=>n.replace(/\s+/g,'')),[...team,...nexus]);
    assert.match(await read('#comparisonPanel .resultFoot'),/forecasts/i);
  }
  async function original(){
    const history=await read('#comparisonPanel .evidenceRows');
    assert.match(history,/Your plan · 2 critical · 4 total · 8 h/);
    assert.match(history,/NEXUS plan · 2 critical · 5 total · 8 h/);
    assert.match(history,/Rehearse alternate intake/);
    assert.match(history,/Test a regional queue/);
    return history;
  }
  async function updated(){
    await scores('Updated comparison',['1/3','3/6','0/6'],['2/3','4/6','1/6']);
    assert.match(await read('.freshDrill'),/1 new drill entry/);
    assert.equal(await $('#comparisonPanel .criticalLoss').count(),0);
    assert.equal(await original(),history);
  }
  async function blind(){
    assert.ok(await $('#chooser').isVisible());
    assert.ok(await $('#desk').isHidden());
    assert.equal(await $('.manual').count(),6);
    assert.equal(await $('#summary, #commitments, #comparisonPanel').evaluateAll(nodes=>nodes.reduce((n,x)=>n+x.childElementCount,0)),0);
    assert.equal(await $('.resultCard, .kpis:visible').count(),0);
    assert.equal(await read('#startTitle'),'How would you spend 8 hours?');
  }

  await visit('lab');
  await $('#plusOne').waitFor();
  assert.equal(await read('.kpis strong'),'2 / 3');
  await click('#plusOne');
  assert.equal(await read('.kpis strong'),'3 / 3');
  await click('#less');
  await click('#compare');
  await blind();
  await click('#cancelPick');
  assert.ok(await $('#desk').isVisible());
  assert.equal(await read('.kpis strong'),'2 / 3');

  await visit('tester');
  await $('#startTitle').waitFor();
  await blind();
  assert.ok(await $('#keep').isDisabled());
  assert.equal(await $('.manual:checked').count(),0);
  await layout('guide');
  for(const id of ['fleet','care','order','sale'])await pick(id).check();
  assert.ok(await $('#omitWork').isDisabled());
  assert.ok(await $('#keep').isDisabled());
  assert.match(await read('#pickedHours'),/2 h over budget/);
  await pick('sale').uncheck();
  assert.match(await read('#pickedHours'),/8 \/ 8 h\s*0 h left/);
  assert.ok(await $('#keep').isEnabled());
  await blind();
  await click('#keep');

  const team=['2/3','4/6','0/6'],nexus=['2/3','5/6','1/6'];
  await scores('Plan comparison',team,nexus);
  assert.match(await read('#comparisonPanel .criticalLoss'),/Critical trade-off.*Vale Health · Register a patient \(critical\)/);
  assert.match(await read('.changeCols > div:first-child'),/Lumen Stores · Take a payment/);
  assert.match(await read('.changeCols > div:first-child'),/North Freight · Send a tracking update/);
  assert.match(await read('.changeCols > div:last-child'),/Vale Health · Register a patient/);
  const history=await original();
  await layout('result');
  const vale=await report('Vale Health');
  assert.match(vale,/Register a patient/);
  assert.match(vale,/View lab results/);
  assert.match(vale,/Team worklist.*NEXUS plan/);
  assert.match(vale,/Critical trade-off/);
  assert.doesNotMatch(vale,/North Freight|Lumen Stores|Fleet lead|Retail lead|Take a payment|Dispatch a truck|Send a tracking update|Confirm an order|Test a regional queue|Prepare a local register/i);
  assert.match(vale,/Team worklist · 2 of 2 in target · 4 h/);
  assert.match(vale,/NEXUS plan · 1 of 2 in target · 0 h/);
  fs.writeFileSync(out('example.html'),vale);

  await click('#drillFromResult');
  await $('#d_id').selectOption('fleet');
  await $('#d_route').selectOption('ready');
  await $('#inside [name=time]').fill('19');
  await $('#inside [name=age]').fill('10');
  await $('#d_outcome').selectOption('no');
  await $('#inside [name=ref]').fill('QA-REF');
  await click('#apply');
  assert.match(await read('#inside'),/work plan changed/i);
  await click('#close');
  await updated();
  const north=await report('North Freight');
  assert.match(north,/Team worklist · 0 of 2 in target · 3 h/);
  assert.match(north,/Dispatch a truck/);
  assert.match(north,/Team worklist/);
  assert.doesNotMatch(north,/Vale Health|Lumen Stores|Clinic lead|Retail lead|Register a patient|View lab results|Take a payment|Critical trade-off/i);

  await click('#files');
  const buffer=await download('#saveFile');
  const saved=JSON.parse(buffer.toString('utf8'));
  assert.deepEqual(saved.comparison.ids,['fleet','care','order']);
  assert.equal(saved.comparison.initial.items[0].drills.length,1);
  assert.equal(saved.portfolio.items[0].drills.length,2);
  assert.equal(saved.portfolio.items[0].drills[1].ref,'QA-REF');
  assert.equal(saved.portfolio.items[0].drills[1].completed,false);
  await visit('lab');
  assert.ok(await $('#comparisonPanel').isHidden());
  await click('#files');
  await $('#openfile').setInputFiles({name:'saved.json',mimeType:'application/json',buffer});
  await click('#approve');
  await updated();
  await click('#plusOne');
  await scores('Original comparison',team,nexus);
  assert.match(await read('#comparisonPanel .criticalLoss'),/Inputs have changed.*budget changed/i);
  assert.equal(await $('#drillFromResult, #reportDrawer').count(),0);
  const stale=await report('Vale Health','#clientOut');
  assert.doesNotMatch(stale,/Team worklist|Critical trade-off|North Freight|Lumen Stores/i);
  await click('#less');
  await updated();
  await click('#removeCompare');
  await click('#approve');
  assert.ok(await $('#comparisonPanel').isHidden());
  await click('#files');
  const cleared=JSON.parse((await download('#saveFile')).toString('utf8'));
  assert.ok(!Object.hasOwn(cleared,'comparison'));
  assert.deepEqual(cleared.portfolio,saved.portfolio);

  await p.setViewportSize({width:320,height:820});
  await visit('tester');
  await blind();
  assert.ok(await $('#keep').isDisabled());
  await $('#omitWork').check();
  assert.ok(await $('#keep').isEnabled());
  await click('#keep');
  await scores('Plan comparison',['0/3','1/6','0/6'],nexus);
  await click('#restartCompare');
  assert.ok(await $('#omitWork').isChecked());
  await pick('fleet').check();
  assert.ok(!await $('#omitWork').isChecked());
  await click('#cancelPick');
  await scores('Plan comparison',['0/3','1/6','0/6'],nexus);
  await p.setViewportSize(desktop);
  await p.goto(base);
  await click('[data-hours="9"]');assert.equal(await read('#score'),'3 / 3');
  await click('a[href="./login/"]');
  assert.equal(await $('a[target="_top"]').getAttribute('href'),'https://nexus-sentinel.breezyfreesia6.chatgpt.site/signin-with-chatgpt?return_to=%2Faccount');
  await click('a[href="../tester/"]');await $('#startTitle').waitFor();await blind();
  const openFile=async obj=>{
    const [chooser]=await Promise.all([p.waitForEvent('filechooser'),click('#openGuide')]);
    await chooser.setFiles({name:'qa.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(obj))});
  };
  const broken=structuredClone(saved);broken.comparison.ids.push('unknown');
  await openFile(broken);await $('#fileError').waitFor();
  assert.match(await read('#fileError'),/unknown task/i);await click('#close');await blind();
  await openFile({example:true,portfolio:saved.comparison.initial});
  await click('#approve');await blind();
  await openFile(saved);await click('#approve');await updated();
  const pdfPage=await b.newPage({offline:true});
  await pdfPage.setContent(vale);
  await pdfPage.pdf({path:out('client.pdf'),printBackground:true,preferCSSPageSize:true});
  await pdfPage.close();
  assert.deepEqual(failures,[]);
  console.log('PASS /lab/, blind /tester/, 10 viewport widths, zero and over-budget choices, forecasts, critical warning, drill, private exports, comparison save/reload, budget mismatch and clear');
 }finally{await b.close()}
})().catch(err=>{console.error(err);process.exitCode=1});
