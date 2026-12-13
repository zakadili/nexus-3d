import {d3,topo} from '../assets/map-vendor.js';
import {createEarth,stars} from './earth.mjs';
import {compareSnapshots,distribution,filterRecords,productKey,parseReport,priorityLabel,formatProbability} from './core.mjs?v=2';

const $=s=>document.querySelector(s);
const $$=s=>[...document.querySelectorAll(s)];
const icon=name=>`<svg class="icon" aria-hidden="true"><use href="./ui/icons.svg#${name}"></use></svg>`;
$$('[data-icon]').forEach(i=>i.outerHTML=icon(i.dataset.icon));
const esc=x=>String(x??'').replace(/[<>"'&]/g,c=>({'<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;','&':'&amp;'}[c]));
const fmt=x=>Number.isFinite(x)?x.toLocaleString('en-US'):'—';
const pct=formatProbability;
const regions=new Intl.DisplayNames('en',{type:'region'});
const country=code=>/^[A-Z]{2}$/.test(code)?regions.of(code):'Unknown';
const flag=code=>/^[A-Z]{2}$/.test(code)?`<img class="flag" width="21" height="15" loading="lazy" src="./ui/flags/${code.toLowerCase()}.svg" alt="">`:'';
const stamp=t=>new Date(t).toLocaleString('en-GB',{day:'numeric',month:'short',hour:'2-digit',minute:'2-digit',timeZone:'UTC'})+' UTC';
const stale=(time,hours=12)=>!Number.isFinite(Date.parse(time))||Math.abs(Date.now()-Date.parse(time))>hours*3600000;
const panel=$('#panel'),details=$('#details'),layer=$('#layer');
let overview,intel,earth,active,view,toastTimer,watch=new Set(),limited=false;
const storageKey='nexus.watch.products.v1',reviewKey='nexus.reviews.v1';
let reviews={};
function persist(){
  try{
    localStorage.setItem(storageKey,JSON.stringify([...watch]));
    localStorage.setItem(reviewKey,JSON.stringify(reviews));
    limited=false;
  }catch{limited=true}
}
try{
  const savedReviews=JSON.parse(localStorage.getItem(reviewKey)||'{}');
  reviews=Object.fromEntries(Object.entries(savedReviews).filter(([id,time])=>/^CVE-\d{4}-\d+$/.test(id)&&typeof time==='string'&&Number.isFinite(Date.parse(time))));
  const products=JSON.parse(localStorage.getItem(storageKey)||'[]');
  watch=new Set(products.filter(p=>{const pair=JSON.parse(p);return Array.isArray(pair)&&pair.length===2&&pair.every(s=>typeof s==='string')}));
}catch{limited=true}
function notify(text){
  clearTimeout(toastTimer);$('#toast').textContent=text;
  toastTimer=setTimeout(()=>$('#toast').textContent='',3600);
}
function modal(title,html){
  $('#dialog-title').textContent=title;
  panel.classList.remove('country-panel');
  details.innerHTML=html;details.scrollTop=0;
  if(!panel.open)panel.showModal();
  $('#close').focus({preventScroll:true});
}
$('#close').onclick=()=>panel.close();
panel.onclick=e=>{if(e.target===panel&&e.clientX!==0){
  const b=panel.getBoundingClientRect();
  if(e.clientX<b.left||e.clientX>b.right||e.clientY<b.top||e.clientY>b.bottom)panel.close();
}};
function spark(history){
  const vals=history.map(h=>h.unique_indicators);
  if(vals.length<2||!vals.every(Number.isFinite))return '';
  const min=Math.min(...vals),span=Math.max(...vals)-min||1;
  const points=vals.map((n,i)=>[i*126/(vals.length-1),32-(n-min)/span*27].join(',')).join(' ');
  return `<svg class="spark" viewBox="0 0 128 40" role="img" aria-label="Listed IPs over the last ${vals.length} snapshots, from ${fmt(vals[0])} to ${fmt(vals.at(-1))}"><defs><linearGradient id="fill" x1="0" x2="0" y1="0" y2="1"><stop stop-color="#329aff" stop-opacity=".42"/><stop offset="1" stop-color="#329aff" stop-opacity="0"/></linearGradient></defs><polygon points="0,40 ${points} 126,40" fill="url(#fill)"/><polyline points="${points}" stroke="#53b8ff" fill="none" stroke-width="1.7" stroke-linejoin="round"/></svg>`;
}
function rankings(rows){
  const max=active.rows[0]?.count||1;
  return rows.map(r=>`<button class="rank" data-country="${esc(r.code)}">${flag(r.code)}<span>${esc(country(r.code))}</span><b>${fmt(r.count)}</b>
    <svg viewBox="0 0 100 2" preserveAspectRatio="none" aria-hidden="true"><rect width="${100*r.count/max}" height="2" rx="1"/></svg>
    </button>`).join('')||'<p class="muted">No mapped indicators for this layer.</p>';
}
const signed=n=>(n>0?'+':'')+fmt(n);
function comparisons(){
  const history=overview.history||[],latest=history.at(-1);
  if(latest?.generated_at!==overview.generated_at)return [];
  return history.slice(0,-1).reverse().filter(h=>Number.isSafeInteger(h.unique_indicators)&&Date.parse(h.generated_at)<Date.parse(latest.generated_at));
}
function showChanges(index=0){
  const options=comparisons(),latest=overview.history.at(-1);
  if(!options.length)return;
  modal('Snapshot changes',`
    <p>All feeds · ${stamp(latest.generated_at)}<br>Compare the latest collection with an earlier one.</p>
    <label class="baseline">Earlier collection
      <select id="baseline">${options.map((h,i)=>`<option value="${i}">${stamp(h.generated_at)} · ${fmt(h.unique_indicators)} IPs</option>`).join('')}</select>
    </label>
    <div id="movement" aria-live="polite"></div>`);
  const select=$('#baseline');
  select.value=String(index);
  function draw(){
    const earlier=options[Number(select.value)];
    const {delta,rows,coverageChanged}=compareSnapshots(latest,earlier);
    $('#movement').innerHTML=`
      <p class="big">${signed(delta)} <small>net change in listed IPs</small></p>
      ${coverageChanged?'<p class="amber">Feed availability changed between collections. This may affect the comparison.</p>':''}
      <h3>Largest country changes</h3>
      <p>Only countries present in both snapshots are compared. Totals include unmapped IPs.</p>
      ${rows.slice(0,10).map(r=>`<button class="pair movement-row" data-country="${r.code}">
        ${flag(r.code)}<span>${esc(country(r.code))}</span><small>${fmt(r.before)} → ${fmt(r.count)}</small>
        <b>${signed(r.delta)}</b></button>`).join('')||'<p>No changes among comparable country counts.</p>'}
      <p>Counts reflect list additions and removals. They do not measure attack volume.</p>`;
  }
  select.onchange=draw;draw();
}

function showLayer(){
  const ind=overview.indicators,all=layer.value==='all';
  active=distribution(ind,layer.value);
  const {rows,total,mapped}=active;
  earth?.update(rows);
  $('#stats').innerHTML=`
    <div><h3>${icon('network')}${layer.value==='multi'?'Multi-source IPs':'Listed IPs'}</h3>
      <strong>${fmt(total)}</strong>${all?spark(overview.history):''}</div>
    <div><h3>${icon('earth')}Countries & regions</h3><strong>${total==null?'—':fmt(rows.length)}</strong></div>
    <div><h3>${icon(all?'layers':'scan-line')}${all?'Multi-source IPs':layer.value==='multi'?'Share of mapped IPs':'Mapped IPs'}</h3><strong>${layer.value==='multi'?pct(ind.resolved_indicators>0?mapped/ind.resolved_indicators:null):fmt(all?distribution(ind,'multi').mapped:total==null?null:mapped)}</strong></div>`;
  const previous=all&&comparisons()[0];
  if(previous){
    const delta=ind.unique_indicators-previous.unique_indicators;
    $('#stats').insertAdjacentHTML('beforeend',`<button id="changes" class="link" aria-haspopup="dialog"><b>${signed(delta)} IP${Math.abs(delta)===1?'':'s'}</b>Compare snapshots ${icon('arrow-right')}</button>`);
    $('#changes').onclick=()=>showChanges();
  }
  $('#leaders').innerHTML=total==null?'<p class="amber">Feed unavailable during this collection.</p>':rankings(rows.slice(0,7));
  $('#countries').disabled=!rows.length;
}
layer.onchange=showLayer;
function showCountries(){
  modal('Countries & regions',`<p>${esc(layer.selectedOptions[0].text)} · ${fmt(active.mapped)} mapped IPs</p>
    <label class="search">${icon('search')}<input type="search" placeholder="Search countries or codes" aria-label="Search countries or codes"></label>
    <div id="all-ranks">${rankings(active.rows)}</div>`);
  const input=$('#details input');input.focus();
  input.oninput=()=>{
    const q=input.value.trim().toLowerCase();
    const matches=active.rows.filter(r=>country(r.code).toLowerCase().includes(q)||r.code.toLowerCase()===q);
    $('#all-ranks').innerHTML=matches.length?rankings(matches):'<p role="status">No matching countries in this layer. Try another name or country code.</p>';
  };
}
$('#countries').onclick=showCountries;
function showCountry(code){
  const r=active.rows.find(c=>c.code===code);
  if(!r)return;
  const located=earth?.focus(code);
  const sources=overview.indicators.source_health;
  const prev=overview.history.at(-2);
  const delta=compareSnapshots(overview.history.at(-1),prev)?.rows.find(row=>row.code===code)?.delta;
  const trend=layer.value==='all'&&overview.history.at(-1)?.generated_at===overview.generated_at&&delta!=null?
    `<div class="pair"><span>All feeds since ${stamp(prev.generated_at)}</span><b>${signed(delta)} IPs</b></div>`:'';
  const backIndex=$('#baseline')?.value;
  modal(country(code),`<div class="country-title">${flag(code)}${esc(code)} · ${esc(layer.selectedOptions[0].text)}</div>
    <p class="big">${fmt(r.count)} <small>listed IPs</small></p>
    <p>${pct(r.count/active.mapped)} of mapped IPs in this layer. ${located?'':'No globe marker is available for this region.'}</p>
    <h3>All feeds in this country</h3>
    ${sources.map(f=>`<div class="pair"><span>${esc(f.name)}</span><b>${f.status==='ok'?fmt(r.by_source[f.id]||0):'Unavailable'}</b></div>`).join('')}
    <div class="pair"><span>Unique IPs</span><b>${fmt(r.indicators)}</b></div>
    <div class="pair"><span>Listed by two or more feeds</span><b>${fmt(r.multi_source_count)}</b></div>
    ${trend}
    <p>Feeds can overlap. DB-IP approximates address allocation. The country does not establish who operates an address or where an attack originated.</p>
    ${backIndex!=null?'<button class="btn" id="back-changes">Back to changes</button>':''}
    <button class="btn" id="back-countries">${icon('arrow-left')} All countries</button>`);
  panel.classList.add('country-panel');
  if(backIndex!=null)$('#back-changes').onclick=()=>showChanges(Number(backIndex));
  $('#back-countries').onclick=showCountries;
}
function sources(){
  const feeds=intel.geo.health;
  modal('Data sources',`<p>Last IP collection · ${stamp(overview.generated_at)}${stale(overview.generated_at)?' · Stale':''}. Refreshes are scheduled every six hours. Some sources may be unavailable.</p>
    <h3>Indicator feeds & enrichment</h3>
    ${feeds.map(f=>`<div class="source"><div class="pair"><strong>${esc(f.name)}</strong><span class="${f.status==='ok'?'green':'amber'}">${f.status==='ok'?fmt(f.records)+' records':esc(f.status)}</span></div><p>${esc(f.meaning)}</p></div>`).join('')}
    <h3>Geography</h3><p>Markers sit at country centroids, colored by listed IP count. Some small regions only appear in the table. ${fmt(overview.indicators.unresolved_indicators)} IPs lack a country. Multi-source totals count mapped IPs in at least two primary feeds. The trend shows successive snapshots, which may have different coverage and time intervals.</p>
    <p>Country allocations from <a href="https://db-ip.com/">DB-IP Lite</a> (CC BY 4.0). Location does not identify an attacker. One IP can represent many users.</p>
    <h3>Vulnerability research</h3>
    <p><a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA KEV</a> · ${esc(intel.kev_version)} · ${fmt(intel.records.length)} records<br>
    <a href="https://www.first.org/epss/">FIRST EPSS</a> · ${esc(intel.epss_date)} ${stale(intel.epss_date,72)?'· Stale':''}</p>
    <p>Priority ranks known exploited vulnerabilities for review. The IP map and CVE catalog are independent. Neither establishes that your systems are affected.</p>
    <a class="link" href="./methodology/">Scoring & methodology ${icon('arrow-right')}</a>`);
}
$('#about-map').onclick=sources;
$('#sources').onclick=sources;

function spinState(state){
  const button=$('[data-control=spin]');
  button.setAttribute('aria-pressed',String(state));
  button.innerHTML=icon(state?'pause':'play');
}
function hover(hit){
  const tip=$('#tip');tip.hidden=!hit;
  if(hit){
    tip.textContent=country(hit.row.code)+' · '+fmt(hit.row.count);
    tip.style.left=Math.max(95,Math.min(hit.x,$('#world').clientWidth-95))+'px';
    tip.style.top=Math.max(45,hit.y)+'px';
  }
}
function expand(){
  const full=document.body.classList.toggle('expanded');
  const btn=$('[data-control=expand]');
  for(const el of $$('.site-header,.priority,footer,.skip'))el.inert=full;
  btn.focus({preventScroll:true});
  btn.innerHTML=icon(full?'minimize':'maximize');
  btn.title=full?'Exit expanded map':'Expand map';btn.setAttribute('aria-label',btn.title);
}
$$('[data-control]').forEach(b=>b.onclick=()=>b.dataset.control==='expand'?expand():earth?.control(b.dataset.control));
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!panel.open&&document.body.classList.contains('expanded'))expand()});
function score(r){
  const level=priorityLabel(r.score);
  return `<span class="score ${level}">${level} ${r.score==null?'':r.score.toFixed(2)}</span>`;
}
function bookmark(r){
  const saved=watch.has(productKey(r)),label=saved?'Remove from watchlist':'Watch product';
  return `<button class="bare bookmark" data-save="${esc(r.id)}" aria-pressed="${saved}" title="${label}" aria-label="${label} · ${esc(r.vendor)} ${esc(r.product)}">${icon(saved?'bookmark-check':'bookmark')}</button>`;
}
function table(records){
  if(!records.length)return '<p class="empty">No results. Try a different product or clear your filters.</p>';
  return `<div class="table box"><div class="row labels"><span>CVE ID</span><span>Vendor / product</span><span>Priority</span><span>EPSS</span><span>Ransomware use</span><span>Added to KEV</span></div>
    ${records.map(r=>`<div class="table-line">
      <button class="row" data-cve="${esc(r.id)}">
        <span class="id">${reviews[r.id]?'<span class="green" aria-label="Reviewed">'+icon('check')+'</span> ':''}${esc(r.id)}</span>
        <span class="product">${esc(r.vendor)} <span>/</span> ${esc(r.product)}</span>
        <span>${score(r)}</span>
        <span>${pct(r.epss)}</span><span>${esc(r.ransomware)}</span><span>${esc(r.added)}</span>
      </button>${bookmark(r)}</div>`).join('')}</div>`;
}
function showCve(r){
  const saved=watch.has(productKey(r));
  modal(r.id,`<div class="country-title">${score(r)} <span>Research priority</span></div>
    <h3 class="record-title">${esc(r.name)}</h3>
    <p>${esc(r.description)}</p>
    <button class="btn accent" data-save="${esc(r.id)}">${icon(saved?'bookmark-check':'bookmark')}${saved?'Unwatch':'Watch'} ${esc(r.vendor)} / ${esc(r.product)}</button>
    <h3>Review status</h3>
    <p>${reviews[r.id]?'Reviewed '+stamp(reviews[r.id])+'. This records a review only. Patch verification is separate.':'Mark this item once you have checked whether it applies. Saved in this browser.'}</p>
    <button class="btn" id="review">${icon(reviews[r.id]?'rotate-ccw':'check')}${reviews[r.id]?'Reopen for review':'Mark reviewed'}</button>
    <h3>Evidence</h3>
    <div class="pair">CISA KEV added <b>${esc(r.added)}</b></div>
    <div class="pair">Known ransomware use <b>${esc(r.ransomware)}</b></div>
    <div class="pair">30-day EPSS estimate · ${esc(intel.epss_date)} <b>${pct(r.epss)}</b></div>
    <p>${r.score==null?'No EPSS estimate available for scoring.':`Score components · ${fmt(r.components.epss)} EPSS + ${fmt(r.components.ransomware)} ransomware + ${fmt(r.components.recency)} recency. This ranks items for review independently of your inventory and CVSS severity.`}</p>
    <h3>Recommended action</h3><p>${esc(r.action)}</p>
    <p>CISA due date · ${esc(r.due||'Unavailable')} (covered US federal agencies). Check the affected versions against your inventory and follow your own patch policy.</p>
    <div class="actions"><a class="link" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(r.id)}">NVD record ${icon('arrow-up-right')}</a>
    <a class="link" href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${encodeURIComponent(r.id)}">CISA KEV ${icon('arrow-up-right')}</a></div>`);
  $('#review').onclick=()=>{
    if(reviews[r.id])delete reviews[r.id];else reviews[r.id]=new Date().toISOString();
    persist();drawSaved();showCve(r);
  };
  if(limited)$('#review').after(' Session only.');
}
function drawSaved(){
  $('#saved').textContent=watch.size||'';
  $('#priorities').innerHTML=table(intel.records.slice(0,5));
  if(view==='watchlist'||view==='vulnerabilities')drawCatalog();
}
function toggle(key){
  const saved=watch.has(key);
  if(saved)watch.delete(key);else watch.add(key);
  persist();
  drawSaved();
  notify((saved?'Product removed':'Product added to watchlist')+(limited?' · This session only':''));
}
document.addEventListener('click',e=>{
  const btn=e.target.closest('button');
  if(!btn)return;
  const {country:code,cve,save,remove}=btn.dataset;
  if(code)showCountry(code);
  if(remove)toggle(remove);
  if(cve||save){
    const r=intel.records.find(r=>r.id===(cve||save));
    if(!r)return;
    const inside=panel.open;
    if(save)toggle(productKey(r));
    if(cve||inside)showCve(r);
  }
});
const filters={q:'',sort:'priority',ransom:false,pending:false,page:0};
function renderCatalogTime(){
  $('#catalog-time').textContent='CISA KEV · '+intel.kev_version+'   /   FIRST EPSS · '+intel.epss_date+
    (stale(intel.generated_at)||stale(intel.epss_date,72)?' · Stale data':'');
}
function catalog(){
  const personal=view==='watchlist';
  $('#catalog').innerHTML=`
    <h1>${personal?'Watchlist':'Vulnerabilities'}</h1>
    <p>${personal?'Bookmark a product to match all its entries in CISA’s catalog. '+(limited?'Storage unavailable. Changes last for this session.':'Saved only in this browser.'):'Known exploited vulnerabilities ranked for patch review. Check versions against your own inventory.'}</p>
    <div class="meta" id="catalog-time"></div>
    <div class="actions"><a class="btn accent" href="./report/${personal?'?scope=watchlist':''}">${icon('download')} ${personal?'Create watchlist brief':'Build a patch brief'}</a></div>
    <div id="chips"></div>
    <div id="filters">
      <label class="search">${icon('search')}<input id="query" type="search" placeholder="Search CVE, vendor or product" aria-label="Search CVE, vendor or product"></label>
      <select id="sort" aria-label="Sort vulnerabilities"><option value="priority">Highest priority</option><option value="date">Recently added</option><option value="epss">Highest EPSS</option></select>
      <label class="check"><input id="pending" type="checkbox">Needs review</label>
      <label class="check"><input id="ransom" type="checkbox">Known ransomware use</label>
    </div>
    <div id="results"></div>`;
  renderCatalogTime();
  const update=()=>{
    filters.q=$('#query').value;filters.sort=$('#sort').value;filters.ransom=$('#ransom').checked;filters.pending=$('#pending').checked;filters.page=0;
    drawCatalog();
  };
  $('#query').oninput=update;$('#sort').onchange=update;$('#ransom').onchange=update;$('#pending').onchange=update;
  drawCatalog();
}
function drawCatalog(){
  const personal=view==='watchlist',size=25;
  $('#chips').innerHTML=personal?[...watch].map(key=>`<button class="btn" data-remove="${esc(key)}" title="Remove product">${esc(JSON.parse(key).join(' / '))} ${icon('x')}</button>`).join(''):'';
  $('#filters').hidden=personal&&!watch.size;
  if(personal&&!watch.size){
    $('#results').innerHTML=`<div class="box empty">${icon('bookmark')}<h2>No products saved</h2><p>Select the bookmark beside a vulnerability to follow the product.</p><a class="btn accent" href="#vulnerabilities">Browse vulnerabilities ${icon('arrow-right')}</a></div>`;return;
  }
  const scope=intel.records.filter(r=>(!personal||watch.has(productKey(r)))&&(!filters.pending||!reviews[r.id]));
  const matches=filterRecords(scope,filters.q,filters.sort,filters.ransom);
  const pages=Math.max(1,Math.ceil(matches.length/size));
  filters.page=Math.min(pages-1,filters.page);
  const start=filters.page*size;
  $('#results').innerHTML=`<div class="heading"><span role="status">${fmt(matches.length)} matching records</span>
      <button class="link" id="export" ${matches.length?'':'disabled'}>${icon('download')} Export JSON</button></div>
      ${table(matches.slice(start,start+size))}
      <div class="pagination"><button class="btn" id="previous" ${start?'':'disabled'}>Previous</button> ${filters.page+1} / ${pages} <button class="btn" id="next" ${filters.page+1===pages?'disabled':''}>Next</button></div>`;
  for(const [id,diff] of [['previous',-1],['next',1]])$('#'+id).onclick=()=>{filters.page+=diff;drawCatalog();$('#results').scrollIntoView()};
  $('#export').onclick=()=>{
    const blob=new Blob([JSON.stringify({generated_at:intel.generated_at,kev_version:intel.kev_version,epss_date:intel.epss_date,records:matches.map(r=>({...r,reviewed_at:reviews[r.id]||null}))},null,2)],{type:'application/json'});
    const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='nexus-'+view+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),10000);
  };
}
function renderDShield(){
  const d=distribution(overview.indicators,'dshield');
  const sample=(overview.indicators.dshield_sample||[]).filter(s=>Number.isFinite(s.reports));
  const reports=sample.reduce((sum,s)=>sum+s.reports,0);
  const container=$('#dshield');
  container.innerHTML=`<h2>${icon('radio')}SANS ISC / DShield</h2>
      <p class="meta">${stamp(overview.generated_at)} ${stale(overview.generated_at)?' · Stale':''}</p>
`;
  if(d.total==null){
    container.insertAdjacentHTML('beforeend','<p class="amber">DShield unavailable during this collection. No activity estimate is available.</p>');
    return;
  }
  container.insertAdjacentHTML('beforeend',`<strong class="big">${fmt(d.total)}</strong> source IPs
      <p>Top addresses reported by participating sensors. ${fmt(d.mapped)} mapped across ${d.rows.length} countries and regions. Counts are separate from your decoy.</p>
      <button class="btn accent" id="dshield-map">Show on globe ${icon('arrow-right')}</button>
      ${sample.length?`<h3>Report volume</h3><p>${fmt(reports)} reports for the published sample of ${fmt(sample.length)} IPs. Reports can repeat for the same source. This sample covers only part of the feed.</p>`:''}
      <h3>Top allocations</h3><div id="sensor-leaders"></div>`);
  $('#sensor-leaders').innerHTML=d.rows.slice(0,5).map(r=>`<div class="pair"><span>${flag(r.code)} ${esc(country(r.code))}</span><b>${fmt(r.count)}</b></div>`).join('');
  $('#dshield-map').onclick=()=>{layer.value='dshield';showLayer();location.hash='map'};
}
function sensors(){
  $('#sensors').innerHTML=`
    <h1>Sensor observations</h1>
    <p>Compare public reporting with counts from your own HTTP decoy. Requests may include crawlers or benign scans.</p>
    <div class="cards">
      <section class="box" id="dshield"></section>
      <section class="box"><h2>${icon('server')}Your HTTP decoy</h2>
      <p>Run the optional counter on an isolated Linux host you control. No listener runs on this website. The counter keeps only hourly totals by request method.</p>
      <a class="link" href="https://github.com/zakadili/nexus-3d/tree/main/sensor" target="_blank" rel="noopener">Setup guide ${icon('arrow-up-right')}</a>
      <h3>Import a private report</h3><p>Paste the output of <code>python3 sensor/decoy.py report</code>. Your report stays in memory on this tab and clears when you leave Sensors.</p>
      <textarea id="report" maxlength="8192" placeholder="Paste report JSON" aria-label="Decoy report JSON" spellcheck="false" autocomplete="off"></textarea>
      <div class="actions"><button id="analyze" class="btn accent">View report</button><button class="btn" id="clear">Clear</button></div>
      <div id="analysis" role="status"></div></section>
    </div>`;
  renderDShield();
  $('#clear').onclick=()=>{$('#report').value='';$('#analysis').textContent=''};
  $('#analyze').onclick=()=>{
    try{
      const data=parseReport($('#report').value);
      $('#analysis').innerHTML=`<h3>${fmt(data.requests)} requests</h3>
      <p>Latest 24 UTC clock hours through ${stamp(data.end)}. Counter started ${stamp(data.start)}. Only active hours shown.</p>
      <div class="pair meta"><span>UTC</span><span>GET / HEAD / POST / OTHER</span></div>
      ${data.counts.map(row=>`<div class="pair"><b>${row.hour.slice(5,13).replace('T',' ')}h</b><span>${row.values.map(fmt).join(' / ')}</span></div>`).join('')}`;
      $('#report').value='';
    }catch{$('#analysis').textContent='Invalid report. Paste the complete JSON from the running decoy and check its UTC clock.'}
  };
}

function route(){
  if(!intel)return;
  const target=location.hash.slice(1);
  if(target==='main'&&view)return;
  view=['vulnerabilities','watchlist','sensors'].includes(target)?target:'map';
  if(panel.open)panel.close();
  if(document.body.classList.contains('expanded'))expand();
  $$('nav a').forEach(a=>a.hash==='#'+view?a.setAttribute('aria-current','page'):a.removeAttribute('aria-current'));
  $('#map').hidden=view!=='map';$('#sensors').hidden=view!=='sensors';$('#catalog').hidden=!['watchlist','vulnerabilities'].includes(view);
  if(view!=='map')earth?.stop();
  $('#sensors').replaceChildren();$('#catalog').replaceChildren();
  if(view==='sensors')sensors();
  else if(view!=='map'){Object.assign(filters,{page:0,q:'',sort:'priority',pending:false,ransom:false});catalog()}
  document.title='NEXUS — '+$('nav a[aria-current]').textContent.replace(/\d+$/,'');
  window.scrollTo(0,0);
}
function tick(){
  $('#clock').textContent=new Date().toISOString().slice(11,19)+' UTC';

  if(overview){
    const outdated=stale(overview.generated_at);
    if($('#fresh').classList.contains('old')===outdated&&$('#updated').dataset.time===overview.generated_at)return;
    $('#updated').dataset.time=overview.generated_at;
    $('#fresh').classList.toggle('old',outdated);
    $('#updated').textContent=(outdated?'Stale · ':'Updated ')+stamp(overview.generated_at);
  }
}
tick();setInterval(tick,1000);
async function read(path){
  const controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),12000);
  try{
    const res=await fetch('./'+path,{cache:'no-cache',signal:controller.signal});
    if(!res.ok)throw Error('Missing '+path);
    return await res.json();
  }finally{clearTimeout(timer)}
}
async function load(refresh=false){
  $('#refresh').disabled=true;$('#sources').disabled=true;
  try{
    let [o,i]=await Promise.all([read('data/overview.json'),read('data/nexus-priority.json')]);
    // During a Pages release, edge caches may briefly serve different generations.
    if(o.generated_at!==i.geo?.observed_at){
      [o,i]=await Promise.all([read('data/overview.json'),read('data/nexus-priority.json')]);
    }
    if(o.schema!==2||i.schema!==1||!i.records?.length||!o.indicators?.countries||o.generated_at!==i.geo.observed_at)throw Error('Incomplete collection');
    if(refresh&&Date.parse(o.generated_at)<Date.parse(overview.generated_at))throw Error('Older snapshot');
    const changed=intel?.generated_at!==i.generated_at;
    overview=o;intel=i;tick();
    $('#status').hidden=true;
    if(!refresh)route();
    if(!refresh||changed){showLayer();drawSaved()}
    const fallback=$('#published-snapshot');
    if(fallback)fallback.hidden=true;
    if(refresh){
      if(changed){
        if(panel.open)panel.close();
        if(view==='sensors')renderDShield();
        if(view==='watchlist'||view==='vulnerabilities')renderCatalogTime();
      }
      notify(changed?'Snapshot updated':'Already on the latest published snapshot');
    }
  }catch(err){
    if(refresh)notify('Refresh failed. Showing the previous snapshot.');
    else {
      $('#map').hidden=true;$('#catalog').hidden=true;$('#sensors').hidden=true;
      const fallback=$('#published-snapshot');if(fallback)fallback.hidden=false;
      $('#status').hidden=false;
      $('#status').innerHTML='Interactive data unavailable. The published snapshot remains below. <button class="link" id="retry">Try again</button>';
    }
    if($('#retry'))$('#retry').onclick=()=>load();
  }finally{$('#refresh').disabled=false;$('#sources').disabled=!intel}
}
$('#refresh').onclick=()=>load(true);
window.addEventListener('hashchange',route);
new ResizeObserver(()=>stars($('#stars'))).observe($('.space'));
load();
Promise.all([read('assets/countries-110m.json'),read('assets/country-codes.json')]).then(([world,codes])=>{
  earth=createEarth($('#world'),world,codes,{d3,topo,hover,select:showCountry,spinState});
  if(active)earth.update(active.rows);
}).catch(()=>{
  $('.stage').innerHTML='<p class="empty">Globe unavailable. Use the country list to explore allocations.</p>';
});
