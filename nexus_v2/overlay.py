from pathlib import Path
import hashlib
import shutil
import json
from render_console_snapshot import inject
root=Path(__file__).resolve().parents[1]; src=root/'public-v2'; dist=root/'.site-dist'
assert (src/'index.html').is_file() and (src/'nexus-assets/globe.svg').is_file() and (root/'data/nexus-priority.json').is_file(), 'Run the collection/build workflow first'
for name in ('collaborator-demo.html','collaborator-demo.js','collaborator-demo.css'):
    (dist/name).unlink(missing_ok=True)
shutil.copytree(src,dist,dirs_exist_ok=True)
assert (dist/'nexus-assets/three.module.js').is_file(), 'Missing pinned Three.js module'

# The interactive console owns the homepage across all scheduled regenerations.
# Keep the static catalog, country table and existing article permalinks intact.
shutil.copytree(root/'console', dist, dirs_exist_ok=True)
shutil.copyfile(root/'collaborator-demo.html', dist/'collaborator-demo.html')

# Fail the deployment before upload if the two published collections diverge.
overview = json.loads((dist / 'data/overview.json').read_text())
priority = json.loads((dist / 'data/nexus-priority.json').read_text())
assert overview['generated_at'] == priority['geo']['observed_at'], 'Snapshot timestamps differ'
assert priority['records'] and overview['indicators']['countries'], 'Incomplete intelligence'
index = dist / 'index.html'
index.write_text(inject(index.read_text(encoding='utf-8'), overview, priority), encoding='utf-8')
for path in ('ui/console.js', 'ui/console.css', 'ui/earth.mjs', 'ui/core.mjs',
             'ui/icons.svg', 'assets/map-vendor.js', 'assets/countries-110m.json',
             'assets/country-codes.json'):
    assert (dist / path).is_file(), f'Missing console asset: {path}'

# Give each release a consistent module graph even on returning visits.
ui = dist / 'ui'
def versioned(name):
    digest = hashlib.sha256((ui / name).read_bytes()).hexdigest()[:12]
    return f'{name}?v={digest}'

entry = ui / 'console.js'
script = entry.read_text(encoding='utf-8')
for module in ('core.mjs', 'earth.mjs'):
    script = script.replace(f"'./{module}'", f"'./{versioned(module)}'")
entry.write_text(script, encoding='utf-8')
html = index.read_text(encoding='utf-8')
for asset in ('console.js', 'console.css'):
    html = html.replace(f'"./ui/{asset}"', f'"./ui/{versioned(asset)}"')
index.write_text(html, encoding='utf-8')
