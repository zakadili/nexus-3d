// Treat the three outages as alternative scenarios, never simultaneous failures.
function robustPlan(options,budget,evaluate) {
  function evaluateAll(ids) {
    const results=evaluate(ids);
    const counts=results.map(r=>r.onTime);
    return {worst:Math.min(...counts),total:counts.reduce((x,y)=>x+y,0),loss:results.reduce((x,r)=>x+r.downMinutes,0),counts};
  }
  let winner;
  for(let mask=0;mask<2**options.length;mask++) {
    const set=options.filter((_,i)=>mask&(1<<i));
    const hours=set.reduce((v,k)=>v+k.hours,0);
    if(hours>budget)continue;
    const ids=set.map(a=>a.id);
    const item={ids,hours,...evaluateAll(ids)};
    const cmp=winner?(item.worst-winner.worst || item.total-winner.total || winner.loss-item.loss || winner.hours-item.hours):1;
    if(cmp>0)winner=item;
  }
  return winner;
}
if(typeof module!=='undefined')module.exports=robustPlan;
