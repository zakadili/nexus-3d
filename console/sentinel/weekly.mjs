import {productKey} from '../ui/core.mjs';
import {briefing, productName, recentPreset} from '../report/briefing.mjs';

export const limit = 10;
export const service = 'NEXUS Sentinel';
export const price = 'US$99/month';

export function productList(snapshot) {
  return [...new Set(snapshot.records.map(productKey))]
    .sort((a,b) => productName(a).localeCompare(productName(b),'en'));
}

export function prepare(snapshot, chosen = []) {
  const keys = [...new Set(chosen)];
  if (keys.length > limit) throw RangeError('Choose up to 10 products.');
  const sample = keys.length === 0;
  const products = sample ? recentPreset(snapshot.records).products : keys;
  const week = briefing(snapshot, {products,days:7});
  if (week.missing.length) throw Error('A product is no longer in the public catalog.');
  const month = briefing(snapshot, {products,days:30});
  const earlier = month.rows.filter(row => row.added < week.since);
  return {sample, products, week, earlier, monthStart:month.since};
}

export function requestText(plan) {
  // A sample must never silently become a prospect's requested scope.
  const scope = plan.sample ? 'Please help me choose the products for this pilot.' :
    'Proposed public products\n' + plan.products.map(key => '- ' + productName(key)).join('\n');
  return ['I’d like to discuss a ' + service + ' pilot for one client.',
    'Please confirm the scope, start date, billing and cancellation terms before activation.',
    'I’m interested in the manually prepared Monday PDF by email for up to 10 software products at ' + price + ', subject to agreement.',
    scope, 'This inquiry does not authorize a charge.'].join('\n\n');
}

export function isStale(snapshot, now = Date.now()) {
  const generated = Date.parse(snapshot.generated_at);
  const epss = Date.parse(snapshot.epss_date);
  return !Number.isFinite(generated) || !Number.isFinite(epss) ||
    Math.abs(now-generated) > 12*3600000 || Math.abs(now-epss) > 72*3600000;
}
