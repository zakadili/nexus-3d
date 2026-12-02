from pathlib import Path
import shutil
root=Path(__file__).resolve().parents[1]; src=root/'public-v2'; dist=root/'.site-dist'
assert (src/'index.html').is_file() and (src/'nexus-assets/globe.svg').is_file() and (root/'data/nexus-priority.json').is_file(), 'Run the collection/build workflow first'
for name in ('collaborator-demo.html','collaborator-demo.js','collaborator-demo.css'):
    (dist/name).unlink(missing_ok=True)
shutil.copytree(src,dist,dirs_exist_ok=True)
assert (dist/'nexus-assets/three.module.js').is_file(), 'Missing pinned Three.js module'
