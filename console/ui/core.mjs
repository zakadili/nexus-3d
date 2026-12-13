export function distribution(ind,layer){
  const rows=ind.countries.map(c=>({
    ...c,count:layer==='all'?c.indicators:layer==='multi'?c.multi_source_count:c.by_source[layer]
  })).filter(c=>c.count>0).sort((a,b)=>b.count-a.count);
  const mapped=rows.reduce((n,c)=>n+c.count,0);
  const feed=ind.source_health.find(f=>f.id===layer);
  const total=layer==='all'?ind.unique_indicators:layer==='multi'?mapped:feed?.status==='ok'?feed.records:null;
  return total==null?{rows:[],mapped:null,total:null}:{rows,mapped,total};
}
export function filterRecords(records,q,sort,onlyRansom){
  const terms=q.trim().toLowerCase().split(/\s+/);
  const result=records.filter(r=>{
    if(onlyRansom&&r.ransomware!=='Known')return false;
    const value=[r.id,r.vendor,r.product,r.name].join(' ').toLowerCase();
    return terms.every(t=>value.includes(t));
  });
  if(sort==='date')result.sort((a,b)=>b.added.localeCompare(a.added));
  if(sort==='epss')result.sort((a,b)=>(b.epss??-1)-(a.epss??-1));
  return result;
}
export function productKey(record){return JSON.stringify([record.vendor,record.product])}
export function parseReport(input){
  function check(ok){if(!ok)throw new Error('Invalid NEXUS sensor report')}
  function utc(stamp){
    check(typeof stamp==='string'&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(stamp));
    const time=Date.parse(stamp);
    check(Number.isFinite(time)&&new Date(time).toISOString().replace('.000Z','Z')===stamp);
    return time;
  }
  check(input.length<=8192);
  const report=JSON.parse(input);
  check(report?.schema==='nexus.sensor.v1'&&Array.isArray(report.hours)&&report.hours.length<=24);
  const start=utc(report.started_at),end=utc(report.generated_at);
  check(start<=end&&end<=Date.now()+300000);
  const unit=3600000,first=Math.max(Math.floor(start/unit),Math.floor(end/unit)-23);
  let prev=first-1,requests=0;
  const counts=report.hours.map(row=>{
    const time=utc(row.hour)/unit;
    check(Number.isInteger(time)&&time>prev&&time<=end/unit);
    prev=time;
    const values=['get','head','post','other'].map(k=>row[k]);
    check(values.every(v=>Number.isInteger(v)&&v>=0&&v<=2147483647));
    const total=values.reduce((sum,n)=>sum+n,0);
    check(total>0);requests+=total;
    return {hour:row.hour,values,total};
  });
  return {start,end,counts,requests};
}

// The published score has two decimals; preserve that precision in the UI.
export function priorityLabel(value){
  return value==null?'Unscored':value>=80?'Critical':value>=60?'High':value>=40?'Elevated':'Standard';
}
export function formatProbability(value){
  if(!Number.isFinite(value)||value<0||value>1)return '—';
  if(value<1&&Number((100*value).toFixed(2))===100)return '>99.99%';
  if(value>0&&Number((100*value).toFixed(2))===0)return '<0.01%';
  return (100*value).toFixed(2)+'%';
}

// Compare observed counts only. Missing country rows are not measured zeroes.
export function compareSnapshots(current,previous){
  if(!Number.isSafeInteger(current?.unique_indicators)||!Number.isSafeInteger(previous?.unique_indicators)||
     !(Date.parse(previous.generated_at)<Date.parse(current.generated_at)))return null;
  const rows=[];
  for(const [code,count] of Object.entries(current.country_counts||{})){
    const before=previous.country_counts?.[code];
    if(/^[A-Z]{2}$/.test(code)&&Number.isSafeInteger(count)&&Number.isSafeInteger(before)&&count!==before)
      rows.push({code,count,before,delta:count-before});
  }
  rows.sort((a,b)=>Math.abs(b.delta)-Math.abs(a.delta)||a.code.localeCompare(b.code));
  const feeds=new Set([...Object.keys(current.feed_status||{}),...Object.keys(previous.feed_status||{})]);
  return {delta:current.unique_indicators-previous.unique_indicators,rows,
    coverageChanged:[...feeds].some(id=>current.feed_status?.[id]!==previous.feed_status?.[id])};
}
