const $=id=>document.getElementById(id);
const {clients,actions,jobs,scenarios,calculate,optimize}=RL;
const initial=JSON.stringify([jobs,actions]);
const icons={
 identity:'M5 10V7a7 7 0 0 1 14 0v3M5 10h14a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2ZM12 15v2',
 cloud:'M6 19a5 5 0 1 1 0-10 7 7 0 0 1 13 1 4.5 4.5 0 1 1 0 9Z',
 backup:'M3 5a9 3 0 1 0 18 0 9 3 0 1 0-18 0M3 5v14a9 3 0 0 0 18 0V5M3 12a9 3 0 0 0 18 0',
 down:'m6 9 6 6 6-6',out:'M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4',reset:'M4 9a9 9 0 1 1 0 7M4 4v5h5',
 plus:'M5 12h14M12 5v14',cross:'m5 5 14 14m0-14L5 19',arrow:'M3 12h18m-7-7 7 7-7 7',
 orbit:'M12 3a9 9 0 1 1-9 9m2-6 7 6 6-7M3 4a2 2 0 1 0 4 0 2 2 0 1 0-4 0M10 12a2 2 0 1 0 4 0 2 2 0 1 0-4 0',
 vale:'M3 8h5V3h8v5h5v8h-5v5H8v-5H3z',north:'M2 5h12v12H7M3 17H2V5m12 4h4l4 4v4h-2m-6 0h2M3 17a2 2 0 1 0 4 0 2 2 0 1 0-4 0m13 0a2 2 0 1 0 4 0 2 2 0 1 0-4 0',
 lumen:'M4 7h16l1 14H3L4 7Zm5 3V6a3 3 0 1 1 6 0v4',
 forge:'M3 21V4h4l1 8 6-4v4l7-4v13zM7 17h1m3 0h1m3 0h1',
 tide:'M14 2 4 14h7l-1 8 10-12h-7z',pine:'m12 2 9 4v6q-1 7-9 10-8-3-9-10V6Z M8 12l3 3 5-6'
};
const svg=n=>'<svg viewBox="0 0 24 24" aria-hidden="true"><path d="'+icons[n]+'"/></svg>';
const icon=n=>'<i>'+svg(n)+'</i>';
document.querySelectorAll('i[data-i]').forEach(i=>i.innerHTML=svg(i.dataset.i));
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let scenario='identity',hours=8,view='now',custom=[],log=[],baseline,best,current,ids,observed=true;
const action=id=>actions.find(x=>x.id===id);
const cost=list=>list.reduce((v,k)=>v+action(k).hours,0);
const cli=id=>clients.find(x=>x.id===id);
const job=id=>jobs.find(x=>x.id===id);
const eventData=()=>scenarios.find(s=>s.id===scenario);
const status=r=>r.met?'good':r.minutes===null?'bad':'late';
const mark=s=>'<span class="signal '+s+'"></span>'+({good:'On time',late:'Late',bad:'Blocked'}[s]);
const time=r=>r.minutes===null?'No route':r.minutes+' min';
const linkNames=list=>list.map(x=>action(x).name).join(' + ');
function restoreInputs(){
 const [stock,opts]=JSON.parse(initial);
 jobs.forEach((j,i)=>j.routes=stock[i].routes);
 actions.forEach((a,i)=>a.routes=opts[i].routes);
 if(observed)for(const e of log)if(e.scenario===scenario){
  const r=e.action?action(e.action).routes[e.job]:job(e.job).routes[e.index];
  r.minutes=e.minutes;
 }
}
function drawMap(){
 const w=matchMedia('(max-width:550px)').matches;
 const coords=w?[[184,78],[716,78],[742,260],[716,442],[184,442],[158,260]]:[[232,82],[668,82],[754,260],[668,438],[232,438],[146,260]];
 const ring=[101,131,175,218,250,302,355].map((r,i)=>'<circle cx="450" cy="260" r="'+r+'" fill="none" stroke="#799abb" opacity="'+(i===2?.21:.12)+'" stroke-dasharray="'+(i%2?'3 7':'0')+'"/>').join('');
 let paths=ring, cards='';
 clients.forEach((c,i)=>{
  const rows=current.rows.filter(r=>r.client===c.id),met=rows.filter(r=>r.met).length;
  const [x,y]=coords[i];
  const sx=x>450?1:-1,sy=y>260?1:-1,center=y===260;
  const d=center?'M450 260L'+x+' '+y:'M450 260 L'+(450+sx*65)+' '+(260+sy*65)+' Q'+(450+sx*87)+' '+(260+sy*87)+' '+(450+sx*114)+' '+(260+sy*87)+' L'+(x-sx*27)+' '+(260+sy*87)+' Q'+x+' '+(260+sy*87)+' '+x+' '+(260+sy*118)+' L'+x+' '+y;
  const col=met===2?'#79ecc8':rows.some(r=>r.minutes==null)?'#ff826d':'#ffce87';
  paths+='<path d="'+d+'" stroke="'+col+'" stroke-width="1.25" fill="none" opacity=".34"/><path class="ray" d="'+d+'" stroke="'+col+'" stroke-width="2.3" fill="none" opacity=".85"/>';
  cards+='<button class="client" style="top:'+y/5.2+'%;left:'+x/9+'%" data-client="'+c.id+'"><span class="clabel">'+icon(c.id)+c.name+'</span><span class="dots">'+rows.map(r=>'<b class="'+status(r)+'"></b>').join('')+'</span><span class="count">'+met+' / 2 on time</span></button>';
 });
 $('paths').innerHTML=paths;
 $('clients').innerHTML=cards;
 $('centericon').innerHTML=svg(scenario);$('sicon').innerHTML=svg(scenario);$('dep').textContent=eventData().down[0];
}
function core(){
 let s='<defs><radialGradient id="fire"><stop offset="0" stop-color="#6e342e"/><stop offset=".72" stop-color="#452929"/><stop offset="1" stop-color="#ff745c" stop-opacity=".04"/></radialGradient></defs><circle cx="90" cy="90" r="87" fill="#121d25"/><circle cx="90" cy="90" r="87" fill="url(#fire)"/>';
 for(let a=0;a<120;a++)s+='<path transform="rotate('+3*a+' 90 90)" d="M90 2v'+(a%5?3:7)+'" stroke="#ff956e" opacity="'+(a%5?.4:.9)+'"/>';
 for(let i=0;i<18;i++)s+='<ellipse cx="90" cy="90" rx="'+(62+9*Math.sin(i/3))+'" ry="'+(51+5*Math.sin(i/2))+'" fill="none" stroke="#ff855f" stroke-opacity=".38" stroke-width=".75" transform="rotate('+(10*i)+' 90 90)"/>';
 $('core').innerHTML=s+'<circle cx="90" cy="90" r="41" fill="#39282b" stroke="#f1856a"/>';
}
function render(){
 restoreInputs();baseline=calculate(scenario);best=optimize(scenario,hours);
 ids=view==='now'?[]:view==='best'?best.ids:custom;
 current=calculate(scenario,ids);const delta=current.onTime-baseline.onTime;
 const block=current.rows.filter(r=>r.minutes==null).length,late=12-current.onTime-block;
 $('now').setAttribute('aria-pressed',view==='now');$('proposed').setAttribute('aria-pressed',view==='best');
 $('label').textContent=view==='now'?'Current plan':view==='best'?'Optimized plan':'Custom plan';
 $('metric').innerHTML='<div class="number">'+current.onTime+'<small> / 12</small>'+(delta?'<span class="delta">+'+delta+' on time</span>':'')+'</div><div class="what">workflows meet their deadlines</div>';
 const order={good:0,late:1,bad:2};
 $('bars').innerHTML=current.rows.map(status).sort((a,b)=>order[a]-order[b]).map(s=>'<b class="'+s+'"></b>').join('');
 $('assessment').textContent=block+' blocked · '+late+' late. '+(view==='now'?eventData().description:'The current plan gets '+baseline.onTime+' of 12 workflows back on time.');
 $('hours').value=hours;$('hours').style.setProperty('--pct',100*hours/24+'%');$('out').textContent=hours+' h';
 $('proposals').innerHTML=view==='now'?'<strong>'+best.considered+' feasible '+(best.considered===1?'plan':'plans')+'</strong><p>Compare every combination of preparation tasks within your budget.</p>':'<strong>'+cost(ids)+' of '+hours+' h allocated</strong>'+(ids.length?ids.map(id=>'<button class="fix" data-action="'+id+'">'+action(id).name+'<span>'+action(id).hours+' h</span></button>').join(''):'<p>No extra preparation selected.</p>');
 $('solve').innerHTML=(view==='best'?'Compare with current plan':'Find the best plan');
 $('rows').innerHTML='<div class="r head"><span>Client</span><span>Workflow</span><span>Target</span><span>Fastest route</span><span>Recovery</span><span>Outcome</span></div>'+current.rows.map(r=>{
 const obs=observed&&log.some(l=>l.job===r.id&&l.scenario===scenario&&l.route===r.route);
 return '<div class="r"><span>'+cli(r.client).name+'</span><span><button class="text" style="text-align:left;color:inherit" data-job="'+r.id+'">'+r.name+'</button></span><span class="mono"><input aria-label="'+r.name+' deadline in minutes" type="number" step="1" min="1" max="1440" data-id="'+r.id+'" value="'+r.rto+'"> m</span><span>'+ (r.route||'Unavailable')+'</span><span class="mono">'+time(r)+(obs?'<small class="teal"> · drill</small>':'')+'</span><span>'+mark(status(r))+'</span></div>';
 }).join('');
 $('logCount').textContent=log.length;
 drawMap();
}
function show(title,body){
 $('inside').innerHTML='<div class="flex split"><h2 id="modalHeading">'+title+'</h2><button class="outline" aria-label="Close dialog" id="close">'+icon('cross')+'</button></div>'+body;
 $('close').onclick=()=>$('modal').close();
 if(!$('modal').open)$('modal').showModal();$('modal').scrollTop=0;
}
const close=()=>$('modal').close();
function detail(id){
 const c=cli(id),rows=current.rows.filter(r=>r.client===id);
 show(c.name,'<p>'+c.sector+' &nbsp; / &nbsp; '+eventData().name+'</p>'+rows.map(r=>{
  const all=r.routes.concat(ids.flatMap(i=>action(i).routes[r.id]?[action(i).routes[r.id]]:[]));
  return '<div class="box"><div class="flex split"><strong>'+r.name+'</strong><span>'+mark(status(r))+'</span></div><p>Deadline '+r.rto+' min · '+time(r)+'</p>'+all.map(rt=>{
   const missing=rt.deps.filter(d=>eventData().down.includes(d));
   return '<hr><strong>'+rt.name+'</strong><p>'+rt.deps.join(' + ')+'</p><p class="'+(missing.length?'danger':'teal')+'">'+(missing.length?'Unavailable because it needs '+missing.join(', '):rt.minutes+' min to recover')+'</p>';
  }).join('')+'<button class="text wide" data-drill="'+r.id+'">Log a timing for this workflow</button></div>';
 }).join('')+'<p>All restarts run in parallel in this model. Real recovery may have a queue.</p>');
}
function build(){
 let picks=new Set(ids);
 show('Build a custom plan','<p>Choose the work you would do first. Compare your forecast against the highest on-time count under the same budget.</p><div id="actionSum"></div>'+actions.map(a=>'<label class="choice"><input type="checkbox" class="pick" value="'+a.id+'" '+(picks.has(a.id)?'checked':'')+'><div><strong>'+a.name+' · '+a.hours+' h</strong><span>'+a.description+'</span></div></label>').join('')+'<button class="cta" id="use">Apply custom plan</button>');
 function update(){
  const v=[...picks], h=cost(v);
  $('actionSum').textContent=h+' / '+hours+' h · '+calculate(scenario,v).onTime+' on time · best possible '+best.onTime;
  $('use').disabled=h>hours;
 }
 document.querySelectorAll('.pick').forEach(el=>el.onchange=()=>{el.checked?picks.add(el.value):picks.delete(el.value);update()});
 $('use').onclick=()=>{custom=[...picks];view='custom';close();render()};update();
}
function explain(id){
 const a=action(id);
 show(a.name,'<p>'+a.description+'</p><h3>'+a.hours+' hours of preparation</h3>'+Object.entries(a.routes).map(([k,r])=>'<div class="box"><strong>'+cli(job(k).client).name+' · '+job(k).name+'</strong><p>'+r.deps.join(' + ')+'</p><p>'+r.minutes+' min on this route · target '+job(k).rto+' min</p><button class="text wide" data-drill="'+k+'" data-route="'+id+'">Log an observed time</button></div>').join('')+'<p>These are estimates for a fictional exercise. No changes were made to any systems.</p>');
}
function report(){
 show('How the comparison works','<h3>One outage, twelve restarts</h3><p>Each client has two workflows. Every route needs all its listed services. A workflow takes the fastest available route. A missing route is blocked. A restart past its target is late.</p><h3>What does “best” mean?</h3><p>We enumerate all 256 subsets of eight preparation actions. '+best.considered+' fit the current budget. Each on-time workflow counts once. Ties favor fewer total workflow minutes offline, capped at 24 hours per workflow, then fewer preparation hours. Exact ties follow the list order.</p><h3>Boundaries</h3><p>Preparation happens before the outage. Restarts are concurrent. The exercise assumes no staff contention and no other failures. It does not estimate breach probability, economic loss or safety. A missed critical task can matter more than several routine ones.</p><h3>Test a prediction</h3><p>Find the best plan for shared sign-in with eight hours. Open Independent order queue. Log a 74-minute shipment tracking drill against the 60-minute target. See which plan wins next.</p><h3>Privacy</h3><p>All six clients, service routes, costs and timings are illustrative. A drill entry is a self-reported time, never an attestation. All calculations stay in the tab. Reloading clears entries. Export the plan before closing.</p>');
}
function drill(id='tracking',aid=''){
 const previous=best, active=job(id);
 show('Log a recovery drill','<p>'+eventData().name+' · Enter the time it took to complete the business task during a controlled exercise. Use only non-sensitive observations.</p><form id="observe"><label>Business task<select id="task">'+jobs.map(j=>'<option value="'+j.id+'" '+(id===j.id?'selected':'')+'>'+cli(j.client).name+' / '+j.name+'</option>').join('')+'</select></label><label>Route tested<select id="route"></select></label><div class="dialogStatus" id="expected"></div><label style="display:block;margin-top:16px">Observed completion time in minutes<input type="number" step="1" min="1" max="1440" id="actual" required placeholder="Enter whole minutes"></label><p class="dim">This entry replaces the selected route’s timing for this outage only. It stays in this tab. The simulation cannot independently verify an exercise.</p><button class="cta" id="submit">Recalculate the best plan</button></form>');
 let options=[];
 function fill(){
  const target=job($('task').value);
  options=target.routes.map((route,index)=>({route,index,action:null})).concat(actions.filter(a=>Object.hasOwn(a.routes,target.id)).map(a=>({route:a.routes[target.id],index:null,action:a.id}))).filter(o=>!o.route.deps.some(d=>eventData().down.includes(d)));
  $('route').innerHTML=options.map((o,i)=>'<option value="'+i+'">'+o.route.name+'</option>').join('');
  const chosen=options.findIndex(o=>o.action===(aid||current.rows.find(r=>r.id===target.id).action));
  if(chosen>=0)$('route').selectedIndex=chosen;
  $('submit').disabled=!options.length;
  summary();
 }
 function summary(){
   const o=options[$('route').selectedIndex];
   $('expected').textContent=o?'Model time '+o.route.minutes+' min · deadline '+job($('task').value).rto+' min':'No available route in this scenario.';
 }
 $('task').onchange=fill;$('route').onchange=summary;fill();
 $('observe').onsubmit=e=>{
   e.preventDefault();const o=options[$('route').selectedIndex],m=$('actual').valueAsNumber,j=job($('task').value);
   if(!o||!Number.isInteger(m)||m<1||m>1440)return;
   log.push({scenario,job:j.id,index:o.index,action:o.action,route:o.route.name,estimated:o.route.minutes,minutes:m,target:j.rto});
   observed=true;view='best';render();
   const changed=previous.ids.join()!==best.ids.join();
   show(changed?'The recommendation changed':'The comparison is updated','<p>'+j.name+' took '+m+' minutes against a '+j.rto+'-minute deadline. The original model assumed '+o.route.minutes+' minutes on this route.</p><h3>Before the entry</h3><p>'+(linkNames(previous.ids)||'No added work')+' · '+previous.onTime+' on time</p><h3>After the entry</h3><p>'+(linkNames(best.ids)||'No added work')+' · '+best.onTime+' on time</p><p class="dim">The model rechecked '+best.considered+' feasible combinations. A tie on workflows favors fewer capped minutes offline across the portfolio, then lower effort.</p><button id="back" class="cta">Review plan</button>');$('back').onclick=close;
 };
}
function logBook(){
 const rows=log.map((l,i)=>'<div class="box"><strong>'+job(l.job).name+' · '+l.minutes+' min</strong><p>'+scenarios.find(s=>s.id===l.scenario).name+' / '+l.route+'</p><p>Estimate '+l.estimated+' min · deadline at entry '+l.target+' min</p></div>').reverse().join('');
 show('Drill log','<p>Only the latest recorded time for a route in this scenario affects the forecast. All entries are self-reported.</p><button class="cta" id="newDrill">Log a drill</button><button class="text wide" id="guided">Try the 74-minute example</button>'+(log.length?'<hr><label class="choice"><input id="include" type="checkbox" '+(observed?'checked':'')+'>Use recorded timings in the model</label>'+rows:'<div class="box">No observations yet. Log a drill to challenge the timing assumptions.</div>'));
 $('newDrill').onclick=()=>drill();
 $('guided').onclick=()=>{setScenario('identity');hours=8;view='best';render();drill('tracking','queue');$('actual').value=74;};
 if(log.length)$('include').onchange=()=>{observed=$('include').checked;render()};
}
function setScenario(v){scenario=v;$('scenario').value=v;render()}
function reset(){view='now';custom=[];hours=8;setScenario('identity')}
$('reset').onclick=()=>{reset();if(log.length||jobs.some((j,i)=>j.rto!==JSON.parse(initial)[0][i].rto))show('Plan reset','<p>Your drill log and edited deadlines are still available. Use Clear exercise data to return to the original sample.</p>')};
$('erase').onclick=()=>{show('Clear the exercise?','<p>This restores all original deadlines and estimates and removes the drill log from the current tab.</p><button class="cta" id="confirm">Clear exercise data</button>');$('confirm').onclick=()=>{log=[];observed=true;JSON.parse(initial)[0].forEach((j,i)=>jobs[i].rto=j.rto);reset();close()}};
$('hours').oninput=e=>{hours=Number(e.target.value);if(view==='custom'&&cost(custom)>hours){custom=[];view='now'}render()};
$('scenario').onchange=e=>setScenario(e.target.value);
$('now').onclick=()=>{view='now';render()};
$('proposed').onclick=()=>{view='best';render()};
$('solve').onclick=()=>{view=view==='best'?'now':'best';render()};
$('rows').addEventListener('change',e=>{const el=e.target;if(el.dataset.id){const j=job(el.dataset.id);if(el.checkValidity()&&el.value)j.rto=el.valueAsNumber;else el.value=j.rto;render()}});
$('how').onclick=report;$('homeTab').onclick=()=>window.scrollTo(0,0);
$('logTab').onclick=logBook;$('record').onclick=()=>drill();$('own').onclick=build;
document.addEventListener('click',e=>{
 const b=e.target.closest('button');if(!b)return;
 const d=b.dataset;
 if(d.client)detail(d.client);
 if(d.job)detail(job(d.job).client);
 if(d.action)explain(d.action);
 if(d.drill)drill(d.drill,d.route);
});
$('export').onclick=()=>{
 const lines=['NEXUS   /   RECOVERY LAB','Illustrative exercise, fictional portfolio, simulated estimates. No customer validation.','',eventData().name,'Budget '+hours+' h  |  Selected '+cost(ids)+' h  |  '+best.considered+' feasible plans','Current '+baseline.onTime+'/12  |  Selected '+current.onTime+'/12  |  Best '+best.onTime+'/12 on time', 'Selected actions','', ...ids.map(i=>action(i).name+' ('+action(i).hours+' h) — '+action(i).description),'','Workflow review','',...current.rows.map(r=>cli(r.client).name+' / '+r.name+' — '+time(r)+' vs target '+r.rto+' min — '+(r.met?'on time':r.minutes===null?'blocked':'late')+' — '+(r.route||'no route')),'','All self-reported timings in this tab (latest applicable entry per route '+(observed?'used':'ignored')+')',...log.map(l=>l.scenario+' / '+job(l.job).name+' / '+l.route+' — '+l.minutes+' min vs estimate '+l.estimated+' min'),'','Assumptions','Concurrent recovery attempts. Fastest available route wins. Maximize workflows meeting their deadlines, then minimize total downtime capped at 24 h per workflow, then preparation hours.'];
 const url=URL.createObjectURL(new Blob([lines.join('\n')],{type:'text/plain;charset=utf-8'}));const a=document.createElement('a');a.href=url;a.download='NEXUS-rehearsal-'+scenario+'.txt';a.click();setTimeout(()=>URL.revokeObjectURL(url),4000);
};
window.addEventListener('resize',drawMap);
core();render();
function stress(){
 const savedScenario=scenario;
 const evaluate=(chosen)=>scenarios.map(s=>{scenario=s.id;restoreInputs();return calculate(s.id,chosen)});
 let choice,actual;
 try{
  choice=robustPlan(actions,hours,evaluate);
  actual=evaluate(ids);
 }finally{scenario=savedScenario;restoreInputs()}
 const lowest=Math.min(...actual.map(r=>r.onTime));
 show('What if the outage is different?',
  '<p>Compare the selected plan with the one that protects the most workflows in its weakest scenario. Same '+hours+'-hour budget. Each outage happens separately.</p>'+
  '<div class="strategies"><div>Selected plan<b>'+lowest+' / 12</b><small>Worst case</small><small>'+(linkNames(ids)||'Current preparation')+'</small></div><div>Balanced plan<b class="teal">'+choice.worst+' / 12</b><small>Worst case</small><small>'+(linkNames(choice.ids)||'Current preparation')+'</small></div></div>'+
  '<h3>Workflows on time</h3><div class="comparison dim"><span>Outage</span><span>Selected</span><span>Balanced</span></div>'+
  scenarios.map((s,i)=>'<div class="comparison"><span>'+s.down[0]+'</span><span>'+actual[i].onTime+'</span><span class="'+(actual[i].onTime===choice.counts[i]?'':actual[i].onTime<choice.counts[i]?'teal':'danger')+'">'+choice.counts[i]+'</span></div>').join('')+
  '<p class="dim">We maximize the lowest on-time count across the three scenarios. Ties favor a higher total count, then fewer capped minutes offline and lower effort. No outage probabilities are assumed.</p>'+
  '<button class="cta" id="balanced">Use balanced plan · '+choice.hours+' h</button>');
 $('balanced').onclick=()=>{custom=choice.ids.slice();view='custom';close();render()};
}
$('stress').onclick=stress;
