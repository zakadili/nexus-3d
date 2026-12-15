/*
 * Synthetic continuity exercise. Each workflow needs a restart while the
 * selected service is unavailable. Routes are independent alternatives, and
 * every dependency on a given route must be available. All times are scenario
 * inputs. Restarts are concurrent, with no modeled contention for staff.
 */
(function (root) {
  'use strict';
  const capMinutes = 24 * 60;
  const I = 'Shared identity', C = 'Primary region', B = 'Backup control';
  const scenarios = [
    {id:'identity', name:'Identity disruption', down:[I],
      description:'Shared sign-in is unavailable during recovery. Some alternate routes depend on that same sign-in.'},
    {id:'cloud', name:'Cloud region outage', down:[C],
      description:'The primary region is unavailable during recovery. Only routes outside it can run.'},
    {id:'backup', name:'Backup control outage', down:[B],
      description:'A restore is needed while the shared backup service is unavailable. Independent copies can still be used.'}
  ];
  const clients = [
    ['vale','Vale Health','Healthcare'], ['north','North Freight','Logistics'],
    ['lumen','Lumen Stores','Retail'], ['forge','Forge Works','Manufacturing'],
    ['tide','Tide Power','Energy'], ['pine','Pine Mutual','Insurance']
  ].map(([id,name,sector]) => ({id,name,sector}));

  const path = (name, minutes, ...deps) => ({name,minutes,deps});
  const restart = minutes => path('Standard restart',minutes,I,C);
  const restore = minutes => path('Standard restore',minutes,I,C,B);
  const jobs = [
    ['intake','vale','Patient intake',45, restart(8), path('Alternate clinic portal',20,I,B)],
    ['labs','vale','Lab results',90, restore(12), path('Lab archive',65,C,B)],
    ['dispatch','north','Fleet dispatch',30, restart(5), path('Reserve dispatch portal',22,I,B)],
    ['tracking','north','Shipment tracking',60, restore(14), path('Regional rebuild',82,C,B)],
    ['checkout','lumen','Store checkout',15, restart(7), path('Offline register',12,'Store devices')],
    ['orders','lumen','Online orders',90, restore(18), path('Alternate storefront',120,I,B)],
    ['scheduling','forge','Production scheduling',120, restore(15), path('Local scheduler',90,C,B)],
    ['stock','forge','Stock control',60, restart(9), path('Archive dashboard',35,I,C,B)],
    ['forecast','tide','Demand forecasts',90, restore(16), path('Regional rebuild',140,C,B)],
    ['field','tide','Field work orders',45, restart(8), path('Offline work queue',28,'Crew devices')],
    ['claims','pine','Claims intake',60, restart(7), path('Secondary claims portal',54,I,B)],
    ['payouts','pine','Claims payments',120, restore(20), path('Settlement archive',96,C,B)]
  ].map(([id,client,name,rto,...routes]) => ({id,client,name,rto,routes}));

  // Illustrative preparation hours, separate from elapsed recovery minutes.
  // Readiness work adds alternatives keyed by the exact modeled workflow.
  function change(id,name,hours,description,deps,times) {
    const routes = Object.fromEntries(Object.entries(times).map(([key,time]) =>
      [key,path(name,time,...deps)]));
    return {id,name,hours,description,routes};
  }
  const actions = [
    change('local','Independent sign-in',5,
      'Prepare a separate continuity login for intake, fleet dispatch and claims.',
      [C,'Continuity identity'], {intake:28, dispatch:17, claims:35}),
    change('drill','Regional restore drill',3,
      'Rehearse a shorter regional rebuild for shipment tracking and demand forecasts.',
      [C,B], {tracking:44,forecast:83}),
    change('commerce','Standby commerce site',5,
      'Stage orders and stock control outside the primary region with independent access.',
      [B,'Standby region'], {orders:70, stock:51}),
    change('replica','Off-region replicas',4,
      'Prepare secondary copies of lab results, production schedules and payments in a second region.',
      [I,B,'Standby region'], {labs:49,scheduling:80,payouts:65}),
    change('handoff','Cross-region handoff',3,
      'Prepare shipment tracking and demand forecasts to use a separate regional service.',
      [I,'Standby region'], {tracking:45,forecast:77}),
    change('copies','Independent recovery copies',5,
      'Stage separate copies for lab results, production schedules and payments outside shared backup control.',
      [I,C,'Independent archive'], {labs:57,scheduling:84,payouts:78}),
    change('queue','Independent order queue',3,
      'Prepare a separate queue for incoming orders and shipment updates in the primary region.',
      [C,'Local queue'], {tracking:49,orders:75}),
    change('reserve','Reserve workstations',3,
      'Rehearse restoring stock control and payments on reserve devices.',
      [B,'Reserve devices'], {stock:38,payouts:77})
  ];

  function context(scenarioId, work) {
    const scenario = scenarios.find(s => s.id === scenarioId);
    if (!scenario) throw new RangeError('Unknown scenario');
    if (!Array.isArray(work)) throw new TypeError('Expected an array of workflows');
    const ids = new Set();
    for (const job of work) {
      if (!job || typeof job.id !== 'string' || !job.id || ids.has(job.id) ||
        !Number.isFinite(job.rto) || job.rto < 0 || !Array.isArray(job.routes)) {
        throw new TypeError('Workflows require unique IDs, non-negative deadlines and routes');
      }
      ids.add(job.id);
      for (const route of job.routes) {
        if (!route || typeof route.name !== 'string' || !route.name ||
          !Number.isFinite(route.minutes) || route.minutes < 0 ||
          !Array.isArray(route.deps) || route.deps.some(d => typeof d !== 'string')) {
          throw new TypeError('Invalid recovery route');
        }
      }
    }
    return {work,down:new Set(scenario.down)};
  }

  function run({work,down}, plan) {
    let onTime = 0, downMinutes = 0;
    const rows = work.map(job => {
      let best = null, action = null;
      const blocked = new Set();
      function check(route, source) {
        const unavailable = route.deps.filter(dep => down.has(dep));
        for (const dep of unavailable) blocked.add(dep);
        if (!unavailable.length && (!best || route.minutes < best.minutes)) {
          best = route;
          action = source;
        }
      }
      for (const route of job.routes) check(route,null);
      for (const option of plan) {
        if (Object.hasOwn(option.routes,job.id)) check(option.routes[job.id],option.id);
      }
      const minutes = best ? best.minutes : null;
      const met = minutes !== null && minutes <= job.rto;
      if (met) onTime++;
      // Sum workflow-minutes over a one-day window. An unavailable route is
      // not an ETA: keep null in the row, only use the cap for comparisons.
      downMinutes += Math.min(minutes ?? capMinutes,capMinutes);
      return {...job,minutes,met,route:best?.name ?? null,blockedBy:[...blocked],action};
    });
    return {onTime,downMinutes,rows};
  }

  function calculate(scenarioId,actionIds=[],work=jobs) {
    if (!Array.isArray(actionIds) || actionIds.some(id => !actions.some(a => a.id === id)))
      throw new RangeError('Unknown readiness action');
    return run(context(scenarioId,work),actions.filter(a => actionIds.includes(a.id)));
  }

  // Every feasible subset, including doing nothing. Compare on-time count
  // descending, capped downtime ascending, hours ascending. Exact ties use
  // the first mask in the fixed action order. Existing routes win time ties.
  function optimize(scenarioId,budget,work=jobs) {
    if (!Number.isFinite(budget) || budget < 0) throw new RangeError('Invalid budget');
    const ctx = context(scenarioId,work);
    let winner, considered = 0;
    for (let mask=0; mask < 2**actions.length; mask++) {
      const plan = actions.filter((_,i) => mask & (1 << i));
      const hours = plan.reduce((sum,a) => sum + a.hours,0);
      if (hours > budget) continue;
      considered++;
      const result = run(ctx,plan);
      if (!winner || result.onTime > winner.onTime ||
        (result.onTime === winner.onTime && (result.downMinutes < winner.downMinutes ||
        (result.downMinutes === winner.downMinutes && hours < winner.hours)))) {
        winner = {...result,hours,ids:plan.map(a => a.id)};
      }
    }
    return {...winner,considered};
  }

  const api = {scenarios,clients,jobs,actions,capMinutes,calculate,optimize};
  root.RL = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(globalThis);
