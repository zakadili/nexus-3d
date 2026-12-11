import { productKey } from '../ui/core.mjs';

export const windows = [7, 30, 90, 0];
export const esc = value => String(value ?? '').replace(/[<>"'&]/g,
  char => ({'<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;', '&':'&amp;'}[char]));

export function validKeys(values) {
  if (!Array.isArray(values)) return [];
  return [...new Set(values.filter(key => {
    try {
      if (typeof key !== 'string') return false;
      const pair = JSON.parse(key);
      return Array.isArray(pair) && pair.length === 2 &&
        pair.every(value => typeof value === 'string') && JSON.stringify(pair) === key;
    } catch { return false; }
  }))];
}

export function profile(data) {
  const clean = value => typeof value === 'string' ? value.trim().slice(0, 64) : '';
  return {
    organization: clean(data?.organization), client: clean(data?.client),
    days: windows.includes(data?.days) ? data.days : 7,
    products: validKeys(data?.products)
  };
}

export function productName(key) {
  const [vendor, product] = JSON.parse(key);
  return vendor === product ? vendor : vendor + ' / ' + product;
}

export function recentPreset(records) {
  // Start with the highest-ranked products among the latest 7 days.
  const sorted = [...records].sort((a,b) => b.added.localeCompare(a.added));
  const recent = records.filter(r => r.age_days >= 0 && r.age_days < 7);
  const sample = recent.length ? recent : sorted;
  const keys = [...new Set(sample.map(productKey))].slice(0, 5);
  return profile({days: recent.length ? 7 : 0, products: keys});
}

export function briefing(snapshot, selection) {
  const keys = new Set(selection.products);
  const products = new Set(snapshot.records.map(productKey));
  const through = snapshot.score_as_of;
  const since = selection.days
    ? new Date(Date.parse(through) - (selection.days - 1) * 86400000).toISOString().slice(0,10)
    : null;
  const rows = snapshot.records.filter(r => keys.has(productKey(r)) &&
    r.added <= through && (!since || r.added >= since));
  rows.sort((a,b) => (b.score ?? -1) - (a.score ?? -1) ||
    b.added.localeCompare(a.added) || a.id.localeCompare(b.id));
  const ransomware = rows.filter(r => r.ransomware === 'Known').length;
  const highest = rows.find(r => r.score != null);
  const missing = [...keys].filter(k => !products.has(k));
  return {rows, through, since, missing, ransomware, highest,
    covered: new Set(rows.map(productKey)).size, total: keys.size};
}

export function summary(data) {
  const {rows, highest, covered, ransomware, total} = data;
  if (!total) return 'Choose products to build a briefing.';
  if (!rows.length) return 'No catalog entries match this selection and reporting period. Check vendor advisories for older issues and vulnerabilities outside this catalog.';
  const first = highest || rows[0];
  const evidence = ransomware === 0
    ? 'CISA lists ransomware use as unknown for these entries.'
    : 'CISA reports ransomware use for ' + ransomware + (ransomware === 1 ? ' entry.' : ' entries.');
  return covered + ' of ' + total + ' selected ' + (total === 1 ? 'product has' : 'products have') +
    ' matching entries. ' + evidence + ' Start by checking ' + productName(productKey(first)) +
    ' against the advisory for ' + first.id + '.';
}
