// Separate local portfolio. The simulator remains a fixed teaching exercise.
;(()=>{
'use strict';
const P=globalThis.Pilot, e=esc;
const today=()=>new Date().toISOString().slice(0,10);
const ago=n=>new Date(Date.now()-n*86400000).toISOString().slice(0,10);
const sample=()=>{
 const task=(id,client,task,owner,critical,rto,rpo,work,hours,time,age,t,a,drills=[])=>({id,client,task,owner,critical,rto,rpo,work,hours,base:{time,age},ready:{time:t,age:a},drills});
 const drill=(route,date,time,age,completed,ref)=>({route,date:ago(date),time,age,completed,ref});
 return {version:2,scenario:'Shared sign-in outage',budget:8,items:[
  task('fleet','North Freight','Dispatch a truck','Fleet lead',true,30,15,'Prepare a dispatch queue',3,17,5,21,5,[drill('base',6,17,45,true,'LAB-12')]),
  task('care','Vale Health','Register a patient','Clinic lead',true,45,10,'Rehearse alternate intake',4,null,null,28,5),
  task('sale','Lumen Stores','Take a payment','Retail lead',true,20,5,'Prepare a local register',2,27,6,12,2,[drill('ready',18,14,2,true,'LAB-21')]),
  task('track','North Freight','Send a tracking update','Dispatch lead',false,60,30,'Test a regional queue',2,82,20,48,20),
  task('order','Lumen Stores','Confirm an order','Order desk',false,90,30,'Refresh the order feed',1,59,45,62,20),
  task('lab','Vale Health','View lab results','Lab lead',false,90,30,'Rehearse a secondary viewer',3,70,20,48,15,[drill('base',104,67,15,true,'LAB-04')])
 ]};
};
let doc=P.validate(sample(),today()),example=true,plan,dirty=false;
const pick=(item,p=plan)=>p.ids.includes(item.id)?'ready':'base';
const check=(item,route=pick(item))=>P.evaluate(item,route,today());
const critical=()=>doc.items.filter(t=>t.critical).length;
const byId=id=>doc.items.find(t=>t.id===id);
const label=t=>e(t.client)+' · '+e(t.task);
const routeName=r=>r==='ready'?'After preparation':'Current route';
const minutes=n=>n==null?'—':n+'m';
const pair=v=>minutes(v.time)+' / '+minutes(v.age);
const evidence=r=>!r.drill?'Estimate':r.stale?'Retest overdue':'Logged drill';
const statusText=r=>r.pass?(r.stale?'Retest overdue':r.drill?'Reported pass':'Forecast pass'):r.reason;
const nextStep=(t,r)=>!r.pass?'Review the gap and retest after changes':!r.drill?'Schedule the first exercise':r.stale?'Repeat the exercise now':'Review by '+r.due;
function switchView(desk){
 if(selecting)return endSelection();
 document.body.classList.toggle('planning',desk);
 $('deskTab').classList.toggle('active',desk);$('homeTab').classList.toggle('active',!desk);
 window.scrollTo(0,0);if(!desk)render();else paint();
}
$('deskTab').onclick=()=>switchView(true);$('homeTab').onclick=()=>switchView(false);

const rowResult=(t,p)=>check(t,pick(t,p)).pass;
function differences(a,b,items=doc.items){
 const gains=[],losses=[];
 for(const t of items){
  const was=rowResult(t,a),will=rowResult(t,b);
  if(was!==will)(will?gains:losses).push(label(t));
 }
 return (gains.length?'<p class="teal"><b>Gains</b> &nbsp;'+gains.join(' · ')+'</p>':'')+(losses.length?'<p class="danger"><b>Gives up</b> &nbsp;'+losses.join(' · ')+'</p>':'')+(!gains.length&&!losses.length?'<p>No change in which tasks meet both targets.</p>':'');
}
function changeBudget(n){
 if(!Number.isInteger(n)||n<0||n>160)return;
 doc.budget=n;dirty=true;paint();
}
function paint(){
 const d=today(),b=doc.budget,items=doc.items,n=items.length,k=critical();
 plan=P.plan(doc,d);
 const {hours:h,criticalPasses:cp,passes:q,baseline,criticalBaseline:cb,minimum}=plan;
 const chart=[],start=Math.max(0,Math.min(148,b-8));
 for(let j=start;j<=start+12;j++)chart.push(j===b?plan:P.plan({...doc,budget:j},d));
 const plus=b<160?chart[b-start+1]:null;
 const gap=minimum===null?'A critical task has no viable route':minimum>b?'All critical targets require '+minimum+' h':k?'All critical targets covered in the model':'No critical tasks marked';
 const status=!n?'Add a task to begin':gap;
 const recent=items.filter(t=>{const r=check(t);return r.pass&&r.drill&&!r.stale}).length;
 $('deskState').innerHTML='<span></span>'+(example?'Illustrative data':'Local file')+(dirty?' • Unsaved':'');
 $('subtitle').innerHTML=`<button class="scenarioLink" id="settings">${e(doc.scenario)} &nbsp;·&nbsp; Edit</button> &nbsp;·&nbsp; ${new Set(items.map(t=>t.client)).size} clients &nbsp;·&nbsp; One preparation budget`;
 $('summary').innerHTML=`<div class="topdeck">
  <article class="panel forecast">
  <div class="flex split"><div class="eyebrow"><span class="marker"></span> Preparation hours</div>
  <div class="adjust flex"><button aria-label="Remove one hour" id="less" ${b===0?'disabled':''}>−</button><label><input id="limit" type="number" aria-label="Preparation hours" min="0" max="160" step="1" value="${b}"> h</label><button aria-label="Add one hour" id="more" ${b===160?'disabled':''}>+</button></div></div>
  <div class="kpis"><div><strong>${cp}<small> / ${k}</small></strong><p>Critical tasks in target</p></div><div><strong>${q}<small> / ${n}</small></strong><p>All tasks in target</p></div>
  <div><strong>${recent}<small> / ${n}</small></strong><p>Recent drill passes</p></div></div>
  <div class="chartHead flex split"><span>Forecast by hours available</span><div class="legendD"><span>Critical</span><span>Other</span></div></div>
  <div class="chartD" aria-label="Choose a preparation budget in hours">${chart.map((v,i)=>`<button data-budget="${start+i}" title="${start+i} hours · ${v.criticalPasses} critical and ${v.passes} total" aria-label="${start+i} hours, ${v.criticalPasses} critical and ${v.passes} total" aria-pressed="${start+i===b}"><span class="stick"><b style="height:${100*(v.passes-v.criticalPasses)/(n||1)}%"></b><i style="height:${100*v.criticalPasses/(n||1)}%"></i></span><span>${start+i}</span></button>`).join('')}</div>
  <div class="strip">With no preparation, ${cb} of ${k} critical tasks and ${baseline} of ${n} total meet both targets. A recent pass needs a successful drill entry within 90 days.</div>
  </article>
  <article class="panel next">
   <div class="flex split"><span class="eyebrow">Recommended work</span><span class="measure">${h} / ${b} h</span></div>
   <h2 class="${cp<k?'amber':'teal'}">${status}</h2>
   <div class="funds">${plan.ids.map(id=>{const t=byId(id);return `<button data-review="${id}"><span>${e(t.work)}<small>${e(t.client)} · ${e(t.owner)}</small></span><b>${t.hours} h</b></button>`}).join('')||'<p>No preparation selected at this budget.</p>'}</div>
   <div class="trade"><div class="flex split"><b>${plus?'One more hour':'Budget limit'}</b>${plus?`<button id="plusOne">Try ${b+1} h &nbsp;</button>`:''}</div>
   ${plus?differences(plan,plus):'<p>Maximum budget is 160 hours.</p>'}</div>
  </article></div>`;
 $('more').onclick=()=>changeBudget(b+1);$('less').onclick=()=>changeBudget(b-1);
 $('limit').onchange=ev=>{const x=ev.target;if(x.value&&x.checkValidity())changeBudget(x.valueAsNumber);else x.value=b};
 $('limit').onkeydown=ev=>{if(ev.key==='Enter')ev.target.blur()};
 if(plus)$('plusOne').onclick=()=>changeBudget(b+1);
 $('settings').onclick=settings;
 $('size').textContent=n+' / 14';
 $('addTask').disabled=n>=14;
 for(const id of ['compare','exercise','clientOut'])$(id).disabled=!n;
 $('commitments').innerHTML=!n?'<button id="first" class="outline">Add your first client task</button>':`<div class="taskline colHead"><span>Task / client</span><span>Target</span><span>Current</span><span>Selected</span><span>Decision / owner</span><span>Outcome</span><span></span></div>`+items.map(t=>{
  const r=check(t),cur=check(t,'base'),sel=pick(t)==='ready';
  return `<button class="taskline" data-review="${t.id}"><span>${t.critical?'<b title="Critical" class="diamond">◆</b> ':''}${e(t.task)}<small>${e(t.client)}</small></span>
   <span><em>Target</em>${t.rto}m / ${t.rpo}m<small>Time / data age</small></span>
   <span><em>Current</em>${pair(cur)}<small class="${cur.pass?'':'amber'}">${cur.pass?evidence(cur):cur.reason}</small></span>
   <span><em>Selected</em>${pair(r)}<small>${evidence(r)}</small></span>
   <span><em>Decision</em>${sel?'Fund '+t.hours+' h':r.pass?'Keep current':check(t,'ready').pass?'Deferred':'Revise route'}<small>${e(t.owner)}</small></span>
   <span class="${r.pass&&!r.stale?'teal':r.pass?'amber':'danger'}">${statusText(r)}<small>${nextStep(t,r)}</small></span><span>›</span></button>`;
 }).join('')+'<p class="footnote"><b class="diamond">◆</b> Critical task &nbsp; · &nbsp; All times in minutes. A dash means blocked or unknown. Select a row to inspect both routes.</p>';
 if($('first'))$('first').onclick=()=>edit();
 showComparison();
}
$('desk').addEventListener('click',ev=>{
 const btn=ev.target.closest('button');
 if(!btn)return;
 if(btn.dataset.budget)changeBudget(Number(btn.dataset.budget));
 if(btn.dataset.review)inspect(byId(btn.dataset.review));
});
function confirmAction(title,note,cta,yes){
 show(title,`<p>${note}</p><button class="cta" id="approve">${cta}</button>`);
 $('approve').onclick=()=>{close();yes()};
}
function form(title,body,button,handle){
 show(title,`<form id="editForm">${body}<p role="alert" id="formError" class="danger"></p><button id="apply" class="cta">${button}</button></form>`);
 $('editForm').onsubmit=ev=>{
  ev.preventDefault();const fd=new FormData(ev.target);
  const str=k=>String(fd.get(k)??'').trim();
  const num=k=>str(k)===''?null:Number(str(k));
  try{handle(str,num)}catch(err){$('formError').textContent=err.message}
 };
}
const field=(key,label,value='',attrs='required')=>`<label>${label}<input name="${key}" maxlength="80" type="text" ${attrs} value="${e(value??'')}"></label>`;
const num=(key,label,value,min=0,max=10080,req=true)=>`<label>${label}<input name="${key}" type="number" step="1" min="${min}" max="${max}" ${req?'required':''} value="${e(value??'')}"></label>`;
const select=(key,label,options,selected)=>`<label>${label}<select name="${key}" id="d_${key}">${options.map(([id,text])=>`<option value="${id}" ${id===selected?'selected':''}>${text}</option>`).join('')}</select></label>`;
const clients=()=>[...new Set(doc.items.map(t=>t.client))];
function apply(next){
 const valid=P.validate(next,today());doc=valid;dirty=true;close();paint();
}
function settings(){
 form('Exercise settings','<p>Use one outage per portfolio. For another event, create a new file. The outage is locked once a drill is recorded.</p>'+field('scenario','Outage description',doc.scenario,doc.items.some(t=>t.drills.length)?'readonly':'required')+num('budget','Hours available',doc.budget,0,160),'Update portfolio',(s,n)=>apply({...doc,scenario:s('scenario'),budget:n('budget')}));
}
function blank(){
 form('New portfolio','<p>This replaces the open portfolio. Save it first from Files. Use aliases only. Each portfolio covers one outage and up to 14 tasks.</p>'+field('scenario','Outage, e.g. primary region offline')+num('budget','Preparation hours',8,0,160),'Start a blank portfolio',(s,n)=>{
  const fresh=P.validate({version:2,scenario:s('scenario'),budget:n('budget'),items:[]},today());example=false;comparisonSnapshot=null;apply(fresh);
 });
}
function edit(t){
 const route=(prefix,cap)=>`<h3>${cap}</h3><div class="twice">${num(prefix+'time','Recovery time',t?.[prefix].time,0,10080,false)}${num(prefix+'age','Data age at outage',t?.[prefix].age,0,10080,false)}</div>`;
 const lock=t?.drills.length?'readonly':'required';
 form(t?'Edit task':'Add a service commitment',`<p>Use aliases and roles only. Enter all recovery targets and estimates in minutes. Leave time empty for a blocked route and age empty if unknown.</p>
 ${t?.drills.length?'<p class="amber">Logged tasks retain their identity and preparation action. Add a new task for a different exercise.</p>':''}
 <div class="twice">${field('client','Client alias',t?.client,lock+' list="aliasList"')}${field('owner','Owner role',t?.owner)}</div>
 <datalist id="aliasList">${clients().map(c=>`<option value="${e(c)}"></option>`).join('')}</datalist>
 ${field('task','Business task',t?.task,lock)}
 <label class="choice"><input name="critical" type="checkbox" ${t?.critical?'checked':''}>Critical to the client</label>
 <div class="twice">${num('rto','Recovery deadline',t?.rto,1)}${num('rpo','Max. data age',t?.rpo)}</div>
 ${route('base','Current route')}
 <h3>One independent improvement</h3>${field('work','Preparation action',t?.work,lock)}${num('hours','Effort in hours',t?.hours,1,160)}
 ${route('ready','Route after preparation')}`,'Save task',(s,n)=>{
  const entry={id:t?.id||'t'+Date.now(),client:s('client'),task:s('task'),owner:s('owner'),work:s('work'),critical:!!s('critical'),rpo:n('rpo'),rto:n('rto'),hours:n('hours'),drills:t?.drills||[]};
  for(const key of ['base','ready'])entry[key]={time:n(key+'time'),age:n(key+'age')};
  apply({...doc,items:t?doc.items.map(x=>x===t?entry:x):[...doc.items,entry]});
 });
}
$('addTask').onclick=()=>edit();$('newDesk').onclick=blank;
function inspect(t){
 const routeCard=k=>{
  const r=check(t,k),log=t.drills.filter(l=>l.route===k).sort((a,b)=>a.date.localeCompare(b.date)).reverse();
  return `<div class="box"><div class="flex split"><strong>${routeName(k)}</strong><span class="pill">${pick(t)===k?'SELECTED':'ALTERNATIVE'}</span></div>
  <p>${k==='ready'?e(t.work)+' · '+t.hours+' h<br>':''}Estimate &nbsp; ${pair(t[k])}</p>
  <p class="${r.pass&&!r.stale?'teal':'amber'}">${statusText(r)} · ${pair(r)}</p>
  <p>${evidence(r)} · ${nextStep(t,r)}</p>
  ${log.length?`<details><summary>Drill history (${log.length})</summary>${log.map(l=>`<p>${l.date} &nbsp; ${pair(l)} · ${l.completed?'Completed':'Incomplete'} ${l.ref?'· '+e(l.ref):''}</p>`).join('')}</details>`:''}
  <button class="text wide" id="record${k}">+ Log a drill on this route</button></div>`;
 };
 show(e(t.task),`<p>${e(t.client)} · ${e(t.owner)} · ${t.critical?'Critical':'Standard'}</p><p>Time limit ${t.rto}m · maximum data age ${t.rpo}m. Each pair below shows elapsed time / data age.</p>${routeCard('base')}${routeCard('ready')}
 <div class="flex split"><button class="outline" id="editItem">Edit task</button><button class="text danger" id="removeItem">Remove task</button></div>`);
 for(const r of ['base','ready'])$('record'+r).onclick=()=>logDrill(t,r);
 $('editItem').onclick=()=>edit(t);
 $('removeItem').onclick=()=>confirmAction('Remove task?','This removes its drill history and clears any saved comparison in this tab. The saved file stays unchanged.','Remove this task',()=>{
  comparisonSnapshot=null;
  apply({...doc,items:doc.items.filter(i=>i!==t)});
 });
}
function logDrill(t=doc.items[0],route=pick(t)){
 form('Record an exercise',`<p>Enter the results of an authorized, isolated test. These are self-reported. The newest entry for each route replaces its estimate, including incomplete exercises.</p>
 ${select('id','Client and task',doc.items.map(t=>[t.id,label(t)]),t.id)}
 ${select('route','Route tested',[['base','Current route'],['ready','After preparation']],route)}
 <div class="dialogStatus" id="hint"></div>
 <div class="twice">${num('time','Elapsed minutes',null,0,10080,false)}${num('age','Data age in minutes',null,0,10080,false)}</div>
 <p class="dim">Leave elapsed time blank if blocked. Leave age blank if unknown. Data age is the gap between the last recoverable data and the outage.</p>
 ${select('outcome','Did the operator complete the task?',[['','Choose an outcome'],['yes','Yes, completed'],['no','No, incomplete']],'')}
 <div class="twice"><label>Drill date (UTC)<input name="date" type="date" value="${today()}" max="${today()}" required></label>${field('ref','Reference (optional)','','')}</div>
 <p class="dim">Use a non-sensitive ticket alias only. Each task holds up to 40 entries across both routes.</p>`,'Record and replan',(s,n)=>{
  const item=byId(s('id')),previous=plan,oldItems=doc.items;
  if(!s('outcome'))throw new Error('Choose whether the task was completed.');
  if(s('outcome')==='yes'&&n('time')===null)throw new Error('Enter the observed elapsed time for a completed task.');
  const entry={date:s('date'),route:s('route'),time:n('time'),age:n('age'),ref:s('ref'),completed:s('outcome')==='yes'};
  apply({...doc,items:doc.items.map(i=>i===item?{...i,drills:[...i.drills,entry]}:i)});
  const saved=byId(item.id),result=check(saved,entry.route);
  const updated=previous.ids.join()!==plan.ids.join();
  const changed=oldItems.filter((x,i)=>rowResult(x,previous)!==rowResult(doc.items[i],plan));
  show(updated?'The work plan changed':'Exercise recorded',`<p>${label(item)} · ${routeName(entry.route)}</p>
   <div class="box">Recorded &nbsp; ${pair(entry)} · ${entry.completed?'Completed':'Incomplete'}<p>${entry.date<result.drill.date?'An entry from a later date still sets the forecast. ':''}Latest result on this route &nbsp; ${statusText(result)}</p></div>
   <p>Critical tasks in target &nbsp; ${previous.criticalPasses} → ${plan.criticalPasses}<br>All tasks in target &nbsp; ${previous.passes} → ${plan.passes}</p>
   ${changed.map(x=>`<p class="${rowResult(x,previous)?'danger':'teal'}">${label(x)} · ${rowResult(x,previous)?'Now misses':'Now meets'} targets</p>`).join('')}
   <p>Owner &nbsp; ${e(item.owner)} · ${nextStep(saved,result)}</p><button class="cta" id="backDesk">Review the task</button>`);
  $('backDesk').onclick=()=>inspect(saved);
 });
 const refresh=()=>{
  const item=byId($('d_id').value),r=$('d_route').value;
  $('hint').textContent=(r==='ready'?item.work+' · ':'')+'Estimate '+pair(item[r])+' · Limit '+item.rto+'m / '+item.rpo+'m';
 };
 $('d_id').onchange=()=>{$('d_route').value=pick(byId($('d_id').value));refresh()};
 $('d_route').onchange=refresh;refresh();
}
$('exercise').onclick=()=>logDrill();
// Compare the provider's original selections with a recommendation for the
// same inputs. Captures contain local aliases only and never leave the device.
const comparisonModel=globalThis.CompareLab;
let comparisonSnapshot=null, selecting=false;
const guidedRoute=()=>location.pathname.replace(/\/index\.html$/,'/').endsWith('/tester/')||new URLSearchParams(location.search).get('test')==='1';
function endSelection(){
 selecting=false;
 document.body.classList.remove('selecting');
 $('chooser').hidden=true;
 $('chooser').replaceChildren();
 $('desk').hidden=false;
 window.scrollTo(0,0);
 paint();
}
function comparison(){
 if(!doc.items.length)return;
 if($('modal').open)close();
 selecting=true;
 document.body.classList.add('selecting','planning');
 $('desk').hidden=true;
 $('summary').replaceChildren();$('commitments').replaceChildren();$('comparisonPanel').replaceChildren();
 const before=comparisonSnapshot,keepOld=before&&comparisonModel.changes(before,doc,today()).compatible;
 const b=doc.budget,picks=new Set(keepOld?before.ids:[]);
 $('chooser').hidden=false;
 const option=t=>{
  const base=check(t,'base'),ready=check(t,'ready');
  const times=(v,term)=>`<span class="timePair"><small>${term}</small><b>${pair(v)}</b></span>`;
  const detail=v=>evidence(v)+(v.drill?' · '+v.drill.date:'')+(v.drill&&!v.drill.completed?' · incomplete':'');
  return `<label class="proposal"><input type="checkbox" class="manual" value="${t.id}" ${picks.has(t.id)?'checked':''}>
   <span class="desc"><strong>${e(t.work)}</strong><small>${label(t)}</small>${t.critical?'<span class="criticalTag">Critical</span>':''}</span>
   <span class="pairGroup">${times({time:t.rto,age:t.rpo},'Limits')}${times(base,'Current')}${times(ready,'Prepared')}</span>
   <span class="effort">${t.hours} h</span>
   ${base.drill||ready.drill?`<span class="obsDetail">Current · ${detail(base)} &nbsp; / &nbsp; Prepared · ${detail(ready)}</span>`:''}</label>`;
 };
 $('chooser').innerHTML=`<div class="guideHead"><div class="eyebrow"><span class="marker"></span> ${example?'Fictional exercise':'Local exercise'} &nbsp; / &nbsp; ${e(doc.scenario)}</div>
  <h1 tabindex="-1" id="startTitle">How would you spend ${b} ${b===1?'hour':'hours'}?</h1>
  <p>Pick the preparation work your team would fund. You’ll see the NEXUS plan after you choose.</p></div>
  <a class="skipBudget" id="budgetJump" href="#pickedHours">Review picks</a><div class="guideLayout">
   <section class="panel pickList"><div class="guideIntro"><h2>Choose your worklist</h2>
   <p>Each pair shows <b>recovery time / data age</b> in minutes. Both must be within the limits and the task must finish. A dash means blocked or unknown. Logged drills override estimates.</p></div>
   ${doc.items.map(option).join('')}</section>
   <aside class="guideAside panel"><div class="eyebrow">Your preparation budget</div>
    <div id="pickedHours" tabindex="-1" aria-live="polite"></div><div class="guideMeter"><i id="meterValue"></i></div>
    <div id="pickedList"></div>
    <label class="noWork"><input id="omitWork" type="checkbox" ${keepOld&&!picks.size?'checked':''}>Keep all current routes without new work</label>
    ${before?'<p class="priorNote">Comparing again replaces the previous worklist in this tab. The saved file stays unchanged.</p>':''}
    <button class="cta" id="keep">Compare the plans</button>
    <button class="text wide" id="cancelPick">${before?'Keep previous comparison':'Open the decision desk'}</button>
    <button class="text wide" id="openGuide">Open a saved portfolio</button>
    <p class="fineGuide">This exercise runs in your browser. The planner makes no changes to any system.</p>
   </aside></div>`;
 const none=$('omitWork');
 const redraw=()=>{
  const selected=doc.items.filter(t=>picks.has(t.id)),h=selected.reduce((sum,t)=>sum+t.hours,0);
  $('pickedHours').innerHTML=`<strong>${h} <small>/ ${b} h</small></strong><span class="${h>b?'danger':'teal'}">${h>b?(h-b)+' h over budget':(b-h)+' h left'}</span>`;
  $('meterValue').style.width=Math.min(100,h*100/(b||1))+'%';
  $('meterValue').style.background=h>b?'var(--orange)':'var(--mint)';
  $('pickedList').innerHTML=selected.map(t=>`<div>${e(t.work)} <b>${t.hours} h</b></div>`).join('')||`<p>${none.checked?'You’ll compare the current routes with the proposed work.':'Choose an action on the list or keep the current routes.'}</p>`;
  none.disabled=!!picks.size;
  $('budgetJump').textContent=h+' / '+b+' h · '+(h>b?'Over budget':'Review picks');
  $('keep').disabled=h>b||(!picks.size&&!none.checked);
 };
 document.querySelectorAll('.manual').forEach(el=>el.onchange=()=>{
  if(el.checked){picks.add(el.value);none.checked=false}else picks.delete(el.value);
  redraw();
 });
 none.onchange=redraw;
 $('cancelPick').onclick=endSelection;
 $('openGuide').onclick=()=>$('openfile').click();
 $('keep').onclick=()=>{
  if($('keep').disabled)return;
  comparisonSnapshot=comparisonModel.capture(doc,[...picks],today());dirty=true;
  endSelection();$('comparisonTitle').focus({preventScroll:true});
 };
 redraw();
 $('startTitle').focus({preventScroll:true});window.scrollTo(0,0);
}
function comparisonFacts(){
 if(!comparisonSnapshot)return null;
 const {initial,ids:teamIds,date}=comparisonSnapshot,now=today();
 const change=comparisonModel.changes(comparisonSnapshot,doc,now);
 const proposed=P.plan(initial,date);
 const score=(record,ids,when)=>comparisonModel.score(record,ids,when);
 const originalTeam=score(initial,teamIds,date),originalNexus=score(initial,proposed.ids,date);
 const team=change.compatible?score(doc,teamIds,now):originalTeam;
 const nexus=change.compatible?score(doc,plan.ids,now):originalNexus;
 return {change,initial,date,originalTeam,originalNexus,team,nexus};
}
function outcomeDelta(record,team,nexus){
 const gained=[],lost=[],criticalLost=[];
 record.items.forEach((t,i)=>{
  const was=team.rows[i].result.pass,now=nexus.rows[i].result.pass;
  if(was===now)return;
  const name=label(t)+(t.critical?' (critical)':'');
  if(now)gained.push(name);
  else {lost.push(name);if(t.critical)criticalLost.push(name)}
 });
 return {gained,lost,criticalLost};
}
function showComparison(){
 const host=$('comparisonPanel'),f=comparisonFacts();
 if(!f){host.innerHTML='';host.hidden=true;return}
 const {change,team,nexus,initial,date,originalTeam,originalNexus}=f;
 const record=change.compatible?doc:initial,total=record.items.length,k=record.items.filter(t=>t.critical).length;
 const {gained,lost,criticalLost}=outcomeDelta(record,team,nexus);
 const number=(n,t)=>`<strong>${n}<small> / ${t}</small></strong>`;
 const card=(title,s)=>{
  const recent=s.rows.filter(row=>row.result.pass&&row.result.drill&&!row.result.stale).length;
  return `<article class="resultCard"><div class="flex split"><h3>${title}</h3><span class="measure">${s.hours} h</span></div>
  <div class="comparisonStats"><div>${number(s.criticalPasses,k)}<small>Critical</small></div><div>${number(s.passes,total)}<small>All tasks</small></div><div>${number(recent,total)}<small>Recent passes</small></div></div></article>`;
 };
 const names=list=>list.map(x=>`<li>${x}</li>`).join('');
 const changes=`${criticalLost.length?'<div class="criticalLoss"><b>Critical trade-off</b><p>The suggested plan would lose coverage for '+criticalLost.join(', ')+'. Confirm priorities with the client before switching.</p></div>':''}
 <div class="changeCols"><div><b class="teal">Gained with NEXUS</b><ul>${names(gained)||'<li>No additional tasks</li>'}</ul></div><div><b class="amber">No longer covered</b><ul>${names(lost)||'<li>No tasks lost</li>'}</ul></div></div>`;
 const selection=p=>initial.items.filter(t=>p.ids.includes(t.id)).map(t=>e(t.client)+' / '+e(t.work)).join(' · ')||'No additional work';
 const originalRow=(name,score)=>`<p><b>${name} · ${score.criticalPasses} critical · ${score.passes} total · ${score.hours} h</b><br>${selection(score)}</p>`;
 const revised=change.compatible&&change.extraDrills;
 const intent=change.compatible?(revised?'Updated comparison':'Plan comparison'):'Original comparison';
 const drillEvidence=revised?`<p class="freshDrill">${change.extraDrills} new drill ${change.extraDrills===1?'entry':'entries'}. Your choices are fixed. NEXUS has replanned using the latest drills.</p>`:'';
 host.hidden=false;
 host.innerHTML=`<section class="panel reportPanel">
 <div class="reportHead"><div><div class="eyebrow">${e(initial.scenario)} &nbsp; / &nbsp; ${initial.budget} h limit</div>
 <h2 tabindex="-1" id="comparisonTitle">${intent}</h2></div><div class="reportButtons"><button id="restartCompare" class="outline">Choose again</button>
 <button id="removeCompare" class="text">Clear comparison</button></div></div>
 ${change.compatible?'':`<div class="criticalLoss"><b>Inputs have changed.</b> ${e(change.reason)} These results use the original inputs only. The decision desk below uses the new inputs.</div>`}
 ${drillEvidence}<div class="comparisonCards">${card('Your plan',team)}${card('NEXUS plan',nexus)}</div>
 ${changes}
 <details class="evidenceRows"><summary>Original worklists · ${date}</summary>${originalRow('Your plan',originalTeam)}${originalRow('NEXUS plan',originalNexus)}</details>
 <div class="resultFoot"><p>Task counts are forecasts. Recent passes require a successful, self-reported drill on the chosen route within 90 days. Save under Files to keep this comparison.</p>
 <div class="reportButtons">${change.compatible?'<button class="outline" id="reportDrawer">Client review</button><button class="cta" id="drillFromResult">Log a drill</button>':''}</div></div>
 </section>`;
 $('restartCompare').onclick=comparison;
 $('removeCompare').onclick=()=>confirmAction('Clear the comparison?','This removes the original worklists and their evidence from the open portfolio. Current tasks and drills stay in place.','Clear comparison',()=>{comparisonSnapshot=null;dirty=true;paint()});
 if(change.compatible){
  $('reportDrawer').onclick=()=>$('clientOut').click();
  $('drillFromResult').onclick=()=>logDrill();
 }
}
$('compare').onclick=comparison;
function download(file,body,type){
 const u=URL.createObjectURL(new Blob([body],{type})),a=document.createElement('a');
 a.href=u;a.download=file;a.click();setTimeout(()=>URL.revokeObjectURL(u),4000);
}
function files(){
 show('Local files',`<p>Save before closing or switching portfolios. The file contains all task details and drill references in plain text. Keep it private. The file includes any comparison, its original tasks and drill history. Clear the comparison first to omit those originals. The separate simulator stays in this tab.</p>
 <button class="cta" id="saveFile">Save portfolio · JSON</button>
 <button class="outline wideBtn" id="loadFile">Open a saved portfolio</button>
 <button class="outline wideBtn" id="startOver">Start a blank portfolio</button>
 <button class="text wide" id="resetDemo">Restore illustrative portfolio</button>
 <p id="fileError" role="alert" class="danger"></p>`);
 $('saveFile').onclick=()=>{
  download('NEXUS-'+(example?'sample-':'portfolio-')+today()+'.json',JSON.stringify({example,portfolio:doc,...(comparisonSnapshot?{comparison:comparisonSnapshot}:{})},null,2),'application/json');
  dirty=false;close();paint();
 };
 $('loadFile').onclick=()=>$('openfile').click();$('startOver').onclick=blank;
 $('resetDemo').onclick=()=>confirmAction('Replace portfolio?','Unsaved changes in this tab will be lost.','Restore illustrative portfolio',()=>{doc=sample();comparisonSnapshot=null;example=true;dirty=false;paint()});
}
$('files').onclick=files;
$('openfile').onchange=async ev=>{
 const f=ev.target.files[0];ev.target.value='';if(!f)return;
 try{
  if(f.size>1000000)throw new Error('File exceeds the 1 MB limit.');
  const z=JSON.parse(await f.text());
  if(!z||typeof z.example!=='boolean'||Object.keys(z).some(k=>!['example','portfolio','comparison'].includes(k))||!Object.hasOwn(z,'portfolio'))throw new Error('Choose a saved NEXUS v2 portfolio.');
  const clean=P.validate(z.portfolio,today());
  const restored=Object.hasOwn(z,'comparison')?comparisonModel.restore(z.comparison,today()):null;
  confirmAction('Replace the open portfolio?',`${e(clean.scenario)} · ${clean.items.length} tasks · ${z.example?'Illustrative data':'Local file'}. Unsaved changes in the open portfolio will be lost.`,'Open portfolio',()=>{doc=clean;comparisonSnapshot=restored;example=z.example;dirty=false;
   if(!selecting)paint();
   else if(restored||!doc.items.length)endSelection();
   else comparison();
  });
 }catch(err){
  if(selecting)show('Cannot open portfolio','<p id="fileError" role="alert" class="danger"></p>');
  else if(!$('fileError'))files();
  $('fileError').textContent=err instanceof SyntaxError?'Unable to read JSON. Choose a valid saved file.':err.message;
 }
};
$('guide').onclick=()=>show('How decisions are made',`<p>This desk runs in your browser. Save a file before navigating away. No recovery runs here. The separate Simulator tab explores fictional outages and has its own data.</p>
<h3>One outage at a time</h3><p>Each portfolio holds up to 14 tasks. Enter an alias, responsible role and one independent preparation action for each task. Where several tasks share work, cost it separately outside this model to avoid double counting.</p>
<h3>Two targets and a finished task</h3><p>RTO is the longest acceptable recovery time. RPO is the maximum data loss expressed in minutes before the outage. Time and data age must both be within their limits. An unknown value or incomplete drill fails the check. A forecast assumes completion.</p>
<h3>Critical work first</h3><p>We check every action combination. ${plan.considered} fit this budget. We maximize critical tasks in target, then total tasks in target, then minimize hours used. Exact ties follow input order. The selected plan can sacrifice a routine task as the budget grows. Confirm priorities with the client.</p>
<h3>Evidence has a date</h3><p>The latest dated entry on each route wins. On the same day the last entry wins. Older results still inform the model, with a retest warning after 90 days. Only a selected route with a recent successful entry counts as a recent drill pass. This interval is a working assumption. All entries are self-reported and use UTC dates.</p>
<h3>Review before sharing</h3><p>All files are local. A client review includes only that alias’s tasks, estimates and latest relevant outcomes. It compares both plans when the inputs still match. It omits free-text drill references and other clients. Review aliases and descriptions for sensitive content. Never forward the full portfolio file.</p>`);

function reviewHTML(client){
 const items=doc.items.filter(t=>t.client===client);
 const n=items.length,h=items.reduce((hours,t)=>hours+(pick(t)==='ready'?t.hours:0),0);
 const total=items.filter(t=>check(t).pass).length,count=items.filter(t=>{const r=check(t);return r.pass&&r.drill&&!r.stale}).length;
 const facts=comparisonFacts();
 const teamRows=facts?.change.compatible?items.map(t=>facts.team.rows[doc.items.indexOf(t)]):null;
 const teamSummary=teamRows?`<br>Team worklist · ${teamRows.filter(row=>row.result.pass).length} of ${n} in target · ${items.reduce((sum,t,i)=>sum+(teamRows[i].route==='ready'?t.hours:0),0)} h of preparation`:'';
 function taskComparison(t){
  if(!facts?.change.compatible)return '';
  const i=doc.items.indexOf(t);
  const a=facts.team.rows[i],b=facts.nexus.rows[i];
  const outcome=row=>routeName(row.route)+' · '+statusText(row.result);
  const lost=t.critical&&a.result.pass&&!b.result.pass;
  return `<p><b>Team worklist</b> &nbsp; ${outcome(a)}<br><b>NEXUS plan</b> &nbsp; ${outcome(b)}</p>
  ${lost?'<aside><b>Critical trade-off.</b> Only the team worklist meets both limits for this task. Review the proposed change with the owner.</aside>':''}`;
 }
 function values(t,path){
  const r=check(t,path);
  return `<tr><td>${routeName(path)}${pick(t)===path?' • NEXUS':''}</td><td>${pair(t[path])}</td><td>${r.drill?pair(r)+' · '+r.drill.date:'No entry'}</td><td>${statusText(r)}</td></tr>`;
 }
 return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>NEXUS | Client review</title>
 <style>*{box-sizing:border-box}body{max-width:980px;margin:auto;padding:5%;font:15px/1.5 system-ui,sans-serif;color:#142841;overflow-wrap:anywhere}header{color:#00634c;border-bottom:2px solid;padding-bottom:12px;letter-spacing:1.6px;font:13px monospace}h1{font-size:36px;margin:18px 0 0;letter-spacing:-.04em}h2{font-size:19px;margin:0}section{border-top:1px solid #acb9bf;padding:18px 0;break-inside:avoid}p{margin:8px 0 14px}small{font-size:13px;color:#425673}aside{border-left:4px solid #c24516;padding:8px 12px;color:#91350e}article{padding:14px 18px;background:#e4f6f1;border-left:4px solid #008768;margin:15px 0;color:#004e42}table{width:100%;font-size:13px;text-align:left;border-collapse:collapse;table-layout:fixed}td,th{padding:6px;border-bottom:1px solid #dfe7ed}footer{margin-top:13px;font-size:12px;color:#435568}@page{size:A4;margin:15mm}@media print{body{padding:0;font-size:10pt}h1{font-size:23pt}table,small{font-size:9pt}section{padding:9px 0}p{margin:6px 0 8px}article{margin:8px 0;padding:10px 13px}body{line-height:1.4}h1{margin-top:11px}footer{font-size:9pt;margin-top:8px}}@media(max-width:480px){table{font-size:11px}td,th{padding:3px}}</style>
 <header>NEXUS &nbsp; / &nbsp; RECOVERY LAB &nbsp; • &nbsp; ${today()} &nbsp; • &nbsp; ${example?'FICTIONAL EXERCISE':'PRIVATE PLANNING REVIEW'}</header>
 <h1>${e(client)}</h1><p>${e(doc.scenario)} · ${n} ${n===1?'task':'tasks'} under review</p>
 <article><b>NEXUS plan · ${total} of ${n} in target · ${h} h of preparation</b>${teamSummary}<br>Recent self-reported drill passes on the NEXUS routes · ${count} of ${n}</article>
 <p>Each pair shows elapsed time / data age, in minutes. A dash indicates a blocked task or unknown data age. The latest drill overrides the estimate for that route.</p>
 ${items.map(t=>{const r=check(t);return `<section><h2>${e(t.task)} ${t.critical?' · Critical':''}</h2><p>Owner &nbsp; ${e(t.owner)} &nbsp; / &nbsp; Recovery deadline ${t.rto}m &nbsp; / &nbsp; Data age limit ${t.rpo}m</p>
 <table><tr><th>Route</th><th>Forecast</th><th>Latest drill</th><th>Outcome</th></tr>${values(t,'base')}${values(t,'ready')}</table>
 <p><b>${pick(t)==='ready'?'Proposed work':r.pass?'Optional work':'Unfunded option'}</b> &nbsp; ${e(t.work)} · ${t.hours} h</p>
 <small>${nextStep(t,r)}. ${r.stale?'The entry is over 90 days old. ':''}${!r.pass&&!check(t,'ready').pass?'Neither route meets the targets. Review alternatives with the owner.':''}</small>${taskComparison(t)}</section>`}).join('')}
 <footer>All results are estimates or self-reported exercises. A completed task must meet both limits. Recent means no more than 90 days old. The model assumes independent work. No live checks, service guarantees or compliance certification. Review the proposed work with the owner before acting.</footer></html>`;
}
$('clientOut').onclick=()=>{
 const list=clients();
 form('Client review',`<p>Download a printable report for one client alias. Other rows, portfolio totals and drill references are omitted. ${comparisonSnapshot?(comparisonFacts().change.compatible?'Includes both plans for this client.':'The original comparison is omitted because the inputs changed.'):''} Check all remaining free text before sharing.</p>${select('alias','Client alias',list.map((c,i)=>[String(i),e(c)]),'0')}<p class="dim">Open the downloaded HTML and use Print to save a PDF. No message is sent.</p>`,'Download client review',(s,n)=>{download('NEXUS-client-review-'+today()+'.html',reviewHTML(list[n('alias')]),'text/html;charset=utf-8');close()});
};
window.nexusUnsaved=()=>dirty;
if(guidedRoute())comparison();else paint();
})();
