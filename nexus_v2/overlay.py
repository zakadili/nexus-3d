"""Release the interactive GitHub Pages app and preserve older bookmarks.

Sign-in transfers to the existing company service. No account data or
credentials are built into the public application.
"""
import shutil
from pathlib import Path

root = Path(__file__).resolve().parents[1]
dist = root / ".site-dist"
target = "https://nexus-sentinel.breezyfreesia6.chatgpt.site/"
routes = {Path(p) for p in (
    "404.html", "pilot/index.html", "report/index.html",
    "sentinel/index.html", "collaborator-demo.html", "login/index.html",
    "lab/index.html", "account/index.html", "privacy/index.html",
)}
for tree in (dist, root / "public-v2", root / "console"):
    routes.update(p.relative_to(tree) for p in tree.rglob("*.html") if p.is_file())

# Keep the real homepage, login and local tester on every rebuild.
live = {Path(p) for p in ("index.html", "login/index.html", "lab/index.html", "tester/index.html")}
routes.difference_update(live)
for page in live:
    source = Path("lab/index.html") if page.parts[0] == "tester" else page
    (dist / page).parent.mkdir(exist_ok=True, parents=True)
    shutil.copyfile(root / source, dist / page)
    html = (dist / page).read_text(encoding="utf-8")
    if 'http-equiv="refresh"' in html or 'Recovery Lab' not in html:
        raise RuntimeError(f"Invalid Recovery Lab page at {page}")
for asset in (root / "lab").iterdir():
    if asset.suffix in (".js", ".css"):
        shutil.copyfile(asset, dist / "lab" / asset.name)

for route in ("lab", "tester"):
    shell = dist / route / "index.html"
    if 'id="chooser"' not in shell.read_text(encoding="utf-8"):
        raise RuntimeError(f"Missing comparison UI in {route}")
    for script in ("pilot.js", "review.js", "desk.js"):
        if (dist / "lab" / script).read_bytes() != (root / "lab" / script).read_bytes():
            raise RuntimeError(f"Incorrect lab script in Pages build: {script}")

for path in sorted(routes):
    page = dist / path
    if not page.resolve().is_relative_to(dist.resolve()):
        raise RuntimeError("Invalid Pages path")
    destination = target
    if path.as_posix() == "account/index.html":
        destination += "login"
    elif path.as_posix() == "privacy/index.html":
        destination += "privacy"
    page.parent.mkdir(exist_ok=True, parents=True)
    page.write_text(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="refresh" content="0;url={destination}">
<link rel="canonical" href="{destination}">
<title>NEXUS Recovery Lab</title>
<style>body{{margin:12vh auto;max-width:38rem;padding:1.6rem;background:#090f15;color:#f2f7fa;font:1.1rem/1.6 system-ui}}a{{color:#79ecc8}}</style>
</head><body><main><h1>NEXUS Recovery Lab</h1>
<p>Compare recovery plans for your clients and test which tasks can resume in time.</p>
<a href="{destination}" rel="noreferrer">Open NEXUS Recovery Lab</a>
</main></body></html>
""", encoding="utf-8")

for path in routes:
    html = (dist / path).read_text(encoding="utf-8")
    if 'http-equiv="refresh"' not in html or target not in html:
        raise RuntimeError(f"Missing Recovery Lab entry at {path}")
print(f"Verified {len(routes)} Recovery Lab entry points")
