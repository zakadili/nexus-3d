import {productKey, formatProbability} from '../ui/core.mjs';
import {esc, productName} from '../report/briefing.mjs';
import {isStale, limit, prepare, productList, requestText} from './weekly.mjs';

const $ = id => document.getElementById(id);
const chosen = new Set();
const date = value => new Intl.DateTimeFormat('en-GB',
  {day:'numeric', month:'short', year:'numeric', timeZone:'UTC'}).format(new Date(value));

function queue(rows, empty) {
  if (!rows.length) return '<p>' + empty + '</p>';
  const entries = rows.map(r => {
    const href = 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(r.id);
    const risk = r.ransomware === 'Known' ? ' · Known ransomware use' : '';
    return '<li><strong>' + esc(productName(productKey(r))) + '</strong>' +
      '<a href="' + href + '" target="_blank" rel="noopener noreferrer">' + esc(r.id) +
      '</a><span> · ' + date(r.added) + ' · EPSS ' + esc(formatProbability(r.epss)) + risk + '</span></li>';
  });
  const first = '<ul>' + entries.slice(0,3).join('') + '</ul>';
  if (entries.length <= 3) return first;
  return first + '<details><summary>Show ' + (entries.length - 3) +
    ' more</summary><ul>' + entries.slice(3).join('') + '</ul></details>';
}

function render(data) {
  const plan = prepare(data, [...chosen]);
  const {week,earlier,products,sample} = plan;
  const first = week.rows[0] || earlier[0];
  const advice = first ? 'Check the installed version of ' + esc(productName(productKey(first))) +
    ' against the vendor advisory for ' + esc(first.id) +
    '. If affected, assign an owner and verify the fix.' :
    'Check the vendor advisories and existing tickets before closing the review.';
  $('kind').textContent = sample ? 'Sample' : 'Your sample';
  $('report').innerHTML = [
    '<p>' + date(week.since) + ' – ' + date(week.through) + ' · ' + products.length +
      (products.length === 1 ? ' product' : ' products') + '</p>',
    isStale(data) ? '<p class="warning">Older data. Recheck CISA and FIRST before acting.</p>' : '',
    '<p class="check">' + advice + '</p>',
    '<h3>New catalog matches · ' + week.rows.length + '</h3>',
    queue(week.rows, 'No new matches for this selection in the seven days shown.'),
    '<h3>Earlier in the last 30 days · ' + earlier.length + '</h3>',
    queue(earlier, 'No earlier matches within this window.'),
    '<p class="fine"><strong>Scope</strong> · ' + products.map(k => esc(productName(k))).join(' · ') + '</p>',
    '<p class="fine">CISA KEV ' + esc(data.kev_version) + ' · EPSS ' + date(data.epss_date) +
      ' · Review window starts ' + date(plan.monthStart) + '</p>'
  ].join('');
  $('request').value = requestText(plan);
  $('notice').textContent = '';
  $('count').textContent = chosen.size + ' of ' + limit + ' selected. ' +
    (sample ? 'The preset is for illustration only.' : 'Sample and draft updated.');
  $('products').replaceChildren();
  for (const key of chosen) {
    const item = document.createElement('li');
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.textContent = 'Remove';
    remove.setAttribute('aria-label','Remove ' + productName(key));
    remove.onclick = () => { chosen.delete(key); render(data); $('filter').focus(); };
    item.append(productName(key), remove);
    $('products').append(item);
  }
  $('filter').oninput();
}

function controls(data) {
  const list = productList(data);
  $('filter').oninput = () => {
    const words = $('filter').value.toLowerCase().trim().split(/\s+/);
    const matches = list.filter(key => !chosen.has(key) &&
      words.every(word => productName(key).toLowerCase().includes(word)));
    $('options').replaceChildren(...matches.map(k => new Option(productName(k),k)));
    if (!matches.length) $('options').add(new Option('No matching products',''));
    $('options').disabled = $('add').disabled = !matches.length || chosen.size >= limit;
  };
  $('add').onclick = () => {
    const key = $('options').value;
    if (chosen.size >= limit || !list.includes(key)) return;
    chosen.add(key);
    $('filter').value = '';
    render(data);
    $('filter').focus();
  };
  render(data);
  $('load').hidden = true;
  $('preview').hidden = $('picker').hidden = false;
}

$('copy').onclick = async () => {
  const field = $('request');
  try {
    await navigator.clipboard.writeText(field.value);
    $('notice').textContent = 'Copied. Review before sharing. Nothing has been sent.';
  } catch {
    field.focus();
    field.select();
    $('notice').textContent = 'Text selected. Use your device’s Copy command.';
  }
};
$('save').onclick = () => {
  const file = new Blob([$('request').value], {type:'text/plain;charset=utf-8'});
  const link = document.createElement('a');
  link.href = URL.createObjectURL(file);
  link.download = 'pilot-inquiry.txt';
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 30000);
  $('notice').textContent = 'Download requested. Nothing has been sent.';
};
$('tools').hidden = false;
$('print').onclick = () => window.print();
let collapsed = [];
window.addEventListener('beforeprint', () => {
  collapsed = [...document.querySelectorAll('#report details:not([open])')];
  collapsed.forEach(el => { el.open = true; });
});
window.addEventListener('afterprint', () => collapsed.forEach(el => { el.open = false; }));

async function load() {
  const response = await fetch('../data/nexus-priority.json', {cache:'no-cache'});
  if (!response.ok) throw Error();
  const data = await response.json();
  if (data.schema !== 1 || !data.records?.length) throw Error();
  controls(data);
}
load().catch(() => {
  $('load').innerHTML = 'Sample unavailable. <a href="./">Reload</a> or check the <a href="../briefings/">weekly archive</a>. You can still prepare a scope inquiry below.';
});
