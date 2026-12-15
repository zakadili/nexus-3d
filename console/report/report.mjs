import {productKey} from '../ui/core.mjs';
import {briefing, esc, productName, profile, recentPreset, summary, validKeys} from './briefing.mjs';

const $ = selector => document.querySelector(selector);
const store = 'nexus.briefing.clients.v1';
const fmt = new Intl.DateTimeFormat('en-GB',{day:'numeric', month:'short', year:'numeric', timeZone:'UTC'});
const date = day => fmt.format(new Date(day));
const label = key => esc(productName(key));
const say = message => $('#feedback').textContent = message;
let snapshot, catalog, selected = [], draft, profiles = [];

function watchlist() {
  try {
    return validKeys(JSON.parse(localStorage.getItem('nexus.watch.products.v1') || '[]'));
  } catch { return []; }
}

function getSelection() {
  return profile({
    organization: $('#org').value, client: $('#client').value,
    days: Number($('#period').value), products: selected
  });
}

function row(r) {
  const url = 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(r.id);
  const priority = r.score === null ? 'Unscored' : r.score.toFixed(2);
  const epss = r.epss === null ? 'Unknown' : (r.epss * 100).toFixed(2) + '%';
  return `<tr>
    <th scope="row"><a href="${url}" rel="noopener" target="_blank">${esc(r.id)}</a><span>${label(productKey(r))}</span></th>
    <td>${date(r.added)}</td><td><strong>${priority}</strong></td><td>${epss}</td>
    <td>${r.ransomware === 'Known' ? '<b class="known">Known</b>' : 'Unknown'}</td>
  </tr>`;
}

function render() {
  const p = getSelection();
  const data = briefing(snapshot, p);
  const review = $('#review').value.trim();
  const backlog = $('#backlog');
  backlog.disabled = p.days !== 7;
  if (backlog.disabled) backlog.checked = false;
  const earlier = backlog.checked ? briefing(snapshot,{...p,days:30}).rows
    .filter(r => r.added < data.since) : [];
  const {rows, since, through, missing, ransomware, total} = data;
  const stale = Math.abs(Date.now() - Date.parse(snapshot.generated_at)) > 12 * 3600000;
  const oldEpss = Math.abs(Date.now() - Date.parse(snapshot.epss_date)) > 72 * 3600000;
  const high = rows.filter(r => r.score >= 60).length;
  $('#print').disabled = total === 0;
  $('#paper').innerHTML = `
    <div class="line letterhead"><strong>${esc(p.organization) || 'NEXUS'}</strong>
      <span>${since ? date(since) + ' – ' : 'Through '}${date(through)}</span>
    </div>
    <h2>Patch priorities</h2>
    <p class="recipient">${p.client ? 'Prepared for <strong>' + esc(p.client) + '</strong> · ' : ''}CISA Known Exploited Vulnerabilities</p>
    ${stale || oldEpss ? '<p class="warning">Older data. Check CISA and FIRST for updates before acting.</p>' : ''}
    <div class="numbers">
      <div><strong>${rows.length}</strong><span>Matching CVEs</span></div>
      <div><strong>${high}</strong><span>Priority ≥ 60</span></div>
      <div><strong>${ransomware}</strong><span>Known ransomware use</span></div>
    </div>
    <section>
      <h3>Executive summary</h3>
      <p>${esc(summary(data))}</p>
      ${missing.length ? '<p class="warning">Outside the current catalog · ' + missing.map(label).join(', ') + '</p>' : ''}
    </section>
    ${review ? `<section><h3>Analyst note</h3><p class="analyst">${esc(review)}</p></section>` : ''}
    ${rows.length ? `
      <section>
        <h3>Review queue</h3>
        <table>
          <caption>CVEs ordered by NEXUS priority. Each ID links to its NVD record.</caption>
          <thead><tr><th scope="col">CVE &amp; product</th><th scope="col">Added</th><th scope="col">Priority</th><th scope="col">EPSS</th><th scope="col">Ransomware</th></tr></thead>
          <tbody>${rows.map(row).join('')}</tbody>
        </table>
      </section>
      <section class="next">
        <h3>Recommended actions</h3>
        <p>Compare installed versions with vendor advisories. For affected systems, assign an owner and test the recommended fix or mitigation. Verify the change and record the result.</p>
      </section>` : ''}
    ${backlog.checked ? `
      <section>
        <h3>Earlier matches in the past 30 days</h3>
        <p>These are outside the seven-day totals above. Check open tickets for each product.</p>
        ${earlier.length ? `<table>
          <caption>Added before ${date(since)} · ${earlier.length} earlier matches</caption>
          <thead><tr><th scope="col">CVE &amp; product</th><th scope="col">Added</th><th scope="col">Priority</th><th scope="col">EPSS</th><th scope="col">Ransomware</th></tr></thead>
          <tbody>${earlier.map(row).join('')}</tbody></table>` : '<p>No earlier matches in this window.</p>'}
      </section>` : ''}
    <section class="method">
      <h3>Scope &amp; evidence</h3>
      <p>${selected.map(label).join(' · ') || 'No products selected'}</p>
      <p>Matches use vendor and product names only. This report does not verify installed versions or confirm exposure. Unknown ransomware use means CISA has no confirmed designation.</p>
      <p>Priority = 60 × EPSS probability + 20 for known ransomware use + up to 15 for recency, declining linearly to zero at 90 days. Missing EPSS leaves priority unscored. EPSS estimates exploitation over the next 30 days.</p>
      <p><a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA KEV</a> ${esc(snapshot.kev_version)} · <a href="https://www.first.org/epss/">FIRST EPSS</a> ${date(snapshot.epss_date)} · <a href="../methodology/">NEXUS methodology</a></p>
    </section>`;
}

function productControls() {
  $('#count').textContent = 'Products (' + selected.length + ')';
  $('#chosen').innerHTML = selected.map((key,i) => `<li><span>${label(key)}</span>
    <button class="link" data-remove="${i}" aria-label="Remove ${label(key)}"><svg aria-hidden="true"><use href="../ui/icons.svg#x"/></svg></button></li>`).join('');
  render();
}

function loadSelection(p) {
  $('#review').value = '';
  $('#backlog').checked = false;
  $('#org').value = p.organization;
  $('#client').value = p.client;
  $('#period').value = String(p.days);
  selected = [...p.products];
  productControls();
}

function edit() {
  $('#review').value = '';
  $('#profiles').value = '';
  $('#delete').disabled = true;
  say('');
}

function clientMenu(index = -1) {
  $('#saved').hidden = !profiles.length;
  $('#profiles').innerHTML = '<option value="">Select a saved client</option>' +
    profiles.map((p,i) => `<option value="${i}">${esc(p.client)}</option>`).join('');
  $('#profiles').value = index >= 0 ? String(index) : '';
  $('#delete').disabled = index < 0;
}

function persist(next,index,message) {
  try {
    localStorage.setItem(store,JSON.stringify(next));
    profiles = next;
    clientMenu(index);
    say(message);
  } catch { say('Could not save in this browser. You can still print this report.'); }
}

function saveProfile() {
  const p = getSelection();
  if (!p.client) {
    say('Name the client or team before saving.');
    $('#client').focus();
    return;
  }
  if (!p.products.length) return say('Choose at least one product before saving.');
  let index = profiles.findIndex(item => item.client.toLowerCase() === p.client.toLowerCase());
  if (index >= 0 && !confirm('Replace the saved profile for ' + profiles[index].client + '?')) return;
  const next = [...profiles];
  if (index === -1) index = next.length;
  next[index] = p;
  persist(next,index,'Client profile saved in this browser.');
}

function pickerCount() {
  $('#apply').textContent = 'Apply (' + draft.size + ')';
}

function options() {
  const words = $('#search').value.toLowerCase().trim().split(/\s+/);
  const visible = catalog.filter(key => words.every(word => productName(key).toLowerCase().includes(word)));
  visible.sort((a,b) => Number(draft.has(b)) - Number(draft.has(a)));
  $('#match-count').textContent = visible.length + ' matching products';
  $('#options').innerHTML = visible.map(key => `<label><input type="checkbox" value="${esc(key)}" ${draft.has(key) ? 'checked' : ''}>${label(key)}</label>`).join('') ||
    '<p>No products found in this catalog.</p>';
  pickerCount();
}

function events() {
  $('#profiles').onchange = e => {
    const index = e.target.value;
    $('#delete').disabled = !index;
    if (index) {
      loadSelection(profiles[Number(index)]);
      say('Loaded client profile.');
    }
  };
  $('#delete').onclick = () => {
    const index = Number($('#profiles').value);
    if (!confirm('Delete the saved profile for ' + profiles[index].client + '?')) return;
    persist(profiles.filter((_,i) => i !== index),-1,'Profile deleted. This report is still open.');
  };
  $('#save').onclick = saveProfile;
  $('#review').oninput = $('#backlog').onchange = render;
  $('#print').onclick = () => window.print();
  $('#org').oninput = $('#client').oninput = $('#period').onchange = () => { edit(); render(); };
  $('#reset').onclick = () => {
    const sample = recentPreset(snapshot.records);
    edit();
    selected = sample.products;
    $('#period').value = String(sample.days);
    productControls();
    say('Showing a selection of products from the public catalog.');
  };
  $('#watch').onclick = () => {
    const keys = watchlist();
    if (!keys.length) return say('Your watchlist is empty. Bookmark products in Vulnerabilities first.');
    selected = keys;
    edit();
    productControls();
    say('Using a copy of your watchlist.');
  };
  $('#chosen').onclick = e => {
    const button = e.target.closest('button');
    if (!button) return;
    const index = Number(button.dataset.remove);
    selected.splice(index,1);
    edit();
    productControls();
    ($('#chosen').querySelectorAll('button')[index] || $('#choose')).focus();
  };
  const dialog = $('dialog');
  $('#choose').onclick = () => {
    draft = new Set(selected);
    $('#search').value = '';
    options();
    dialog.showModal();
    $('#search').focus();
  };
  $('#search').oninput = options;
  $('#clear').onclick = () => { draft.clear(); options(); };
  $('#options').onchange = e => {
    const {value,checked} = e.target;
    if (checked) draft.add(value);
    else draft.delete(value);
    pickerCount();
  };
  $('#cancel').onclick = $('#close').onclick = () => dialog.close();
  $('#apply').onclick = () => {
    selected = [...draft];
    dialog.close();
    edit();
    productControls();
  };
}

async function start() {
  const response = await fetch('../data/nexus-priority.json',{cache:'no-cache'});
  if (!response.ok) throw Error();
  snapshot = await response.json();
  if (snapshot.schema !== 1 || !snapshot.records?.length) throw Error();
  catalog = [...new Set(snapshot.records.map(productKey))].sort((a,b) => productName(a).localeCompare(productName(b)));
  try {
    const raw = JSON.parse(localStorage.getItem(store) || '[]');
    profiles = raw.map(profile).filter(p => p.client && p.products.length);
  } catch { say('Saved client profiles are unavailable in this browser.'); }
  clientMenu();
  events();
  const watch = new URLSearchParams(location.search).get('scope') === 'watchlist';
  if (watch) {
    loadSelection(profile({products:watchlist(),days:30}));
    say(selected.length ? 'Using a copy of your watchlist.' : 'Your watchlist is empty. Choose products or use the preset.');
  } else {
    loadSelection(recentPreset(snapshot.records));
    say('Preset from the latest public catalog. Choose products to personalize your report.');
  }
  $('#status').hidden = true;
  $('.layout').hidden = false;
}

start().catch(() => {
  $('#status').innerHTML = 'The published snapshot could not be loaded. <a class="link" href="./">Reload the builder</a>';
});
