"""Render a useful first paint from the exact published datasets; no scripts required."""
from html import escape
from datetime import datetime, timezone
import re

MARKER = '<!-- NEXUS_STATIC_SNAPSHOT -->'

def e(value):
    return escape(str(value), quote=True)

def stamp(value):
    return datetime.fromisoformat(value.replace('Z', '+00:00')).astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')

def num(value):
    return f'{value:,}' if isinstance(value, int) else 'Unavailable'

def render(overview, priority):
    if overview['generated_at'] != priority['geo']['observed_at']:
        raise ValueError('Snapshot timestamps differ')
    ind = overview['indicators']
    countries = sorted((r for r in ind['countries'] if r['indicators'] > 0), key=lambda r: (-r['indicators'], r['code']))
    if not countries or not priority['records']:
        raise ValueError('Empty published snapshot')
    rows = ''.join(f'<li><span>{e(r["code"])}</span><strong>{num(r["indicators"])}</strong></li>' for r in countries[:7])
    cves = []
    for r in priority['records'][:5]:
        ident = r['id']
        if not re.fullmatch(r'CVE-\d{4}-\d{4,}', ident):
            raise ValueError('Invalid CVE identifier')
        score = 'Unscored' if r['score'] is None else format(r['score'], '.2f')
        cves.append(f'<tr><td><a href="./cve/{e(ident)}/">{e(ident)}</a></td><td>{e(r["vendor"])} / {e(r["product"])}</td><td>{e(score)}</td></tr>')
    healthy = sum(r.get('status') == 'ok' for r in ind.get('source_health', []))
    all_feeds = len(ind.get('source_health', []))
    return f'''<section id="published-snapshot" class="snapshot container" aria-labelledby="snapshot-heading">
      <h1 id="snapshot-heading">Global threat map</h1>
      <p>Published IP snapshot: <time datetime="{e(overview['generated_at'])}">{stamp(overview['generated_at'])}</time> · Scheduled every six hours; verify the timestamp before use.</p>
      <div class="snapshot-grid">
        <div class="snapshot-panel"><h2>Global intelligence</h2><dl class="snapshot-metrics">
          <div><dt>Listed IPs</dt><dd>{num(ind['unique_indicators'])}</dd></div>
          <div><dt>Mapped countries &amp; regions</dt><dd>{len(countries)}</dd></div>
          <div><dt>Unmapped IPs</dt><dd>{num(ind['unresolved_indicators'])}</dd></div>
          <div><dt>Primary feeds healthy</dt><dd>{healthy}/{all_feeds}</dd></div>
        </dl></div>
        <div class="snapshot-panel"><h2>Geographic distribution</h2><img class="snapshot-globe" src="./nexus-assets/globe.svg" alt="Published country-level IP allocation visualization"><p>IP allocation is not attacker location.</p><a href="./globe/">Explore the full country table</a></div>
        <div class="snapshot-panel"><h2>Top countries / regions (codes)</h2><ol class="snapshot-list">{rows}</ol><p>Counts represent listed addresses, not confirmed attacks.</p></div>
      </div>
      <h2>Priority vulnerabilities</h2><p>Vulnerability collection: {stamp(priority['generated_at'])} · EPSS date: {e(priority['epss_date'])}. Scores are research priorities, not exposure assessments.</p>
      <div class="snapshot-panel"><table class="snapshot-table"><thead><tr><th scope="col">CVE</th><th scope="col">Vendor / product</th><th scope="col">Priority</th></tr></thead><tbody>{''.join(cves)}</tbody></table></div>
      <div class="snapshot-links"><a class="btn accent" href="./report/">Build a patch brief</a><a class="btn" href="./vulnerabilities/">Browse all CVEs</a><a class="btn" href="./briefings/">Weekly briefings</a><a class="btn" href="./methodology/">Scoring &amp; provenance</a></div>
    </section>'''

def inject(template, overview, priority):
    if template.count(MARKER) != 1:
        raise ValueError('Expected exactly one snapshot marker')
    return template.replace(MARKER, render(overview, priority))
