# NEXUS — Global threat intelligence

[Open the threat map](https://zakadili.github.io/nexus-3d/) · [Vulnerabilities](https://zakadili.github.io/nexus-3d/#vulnerabilities) · [Watchlist](https://zakadili.github.io/nexus-3d/#watchlist) · [Sensors](https://zakadili.github.io/nexus-3d/#sensors)

NEXUS helps defenders interpret public IP reports and decide which known exploited vulnerabilities to review for the software they use.

## Explore the globe

Drag the globe or use the arrow keys to rotate. Use + and − to zoom. Select a marker or search the country list for per-source counts and the change in total listed IPs since the preceding available observation. Use the layer selector for individual feeds and multi-source matches.

The globe uses country centroids. Colors represent listed address counts. Approximate IP allocation does not locate an attacker or a victim. Unmapped countries remain in the table. The mapped multi-source count covers addresses found in at least two primary feeds. Source coverage and collection intervals can change between snapshots.

## Prioritize reviews

Search CISA's Known Exploited Vulnerabilities catalog by product, vendor or CVE. Review FIRST EPSS, known ransomware use, CISA recommendations and the [scoring methodology](https://zakadili.github.io/nexus-3d/methodology/). The console uses scoring specification v1.0: 60 × EPSS + 20 for known ransomware use + up to 15 for KEV recency (linear decay over 90 UTC days). The public vendor bonus is zero (maximum 95); an exact local vendor match may contribute up to 5 in the local model. Missing EPSS is unscored. Scores are displayed to two decimals and labels use the published thresholds (80/60/40). The globe and vulnerability catalog are independent datasets.

Bookmark any row to follow that vendor and product. Choose **Needs review** to see outstanding records. Marking a CVE reviewed records a timestamp for that ID, even if its advisory changes later. Review status does not establish that a patch was installed. Watchlists and reviews use this browser's local storage. Export JSON includes the current filtered results and review dates.

## Patch briefings and alerts

[Preview the managed Monday PDF](https://zakadili.github.io/nexus-3d/sentinel/) for a single client and up to 10 public software products. The US$99/month pilot is subject to agreement. Prepare an inquiry locally and review the sample before sharing. The preview does not submit data, subscribe anyone or collect a payment.

The free report builder supports an optional analyst note and an earlier-matches section for the seven-day view. Add the note after choosing a client and products. Scope changes clear it. It appears in the printed PDF and stays out of saved profiles.

[Create a patch briefing](https://zakadili.github.io/nexus-3d/report/) using recent public data or [start from your watchlist](https://zakadili.github.io/nexus-3d/report/?scope=watchlist). Choose products, set a date window and print a PDF. Named profiles stay in browser storage, so use client aliases on a private device. Reports indicate which products merit review. Always verify affected versions independently.

The [optional delivery tool](alerts/README.md) runs privately on a separate operator host. It supports consented email and Telegram delivery, duplicate suppression and optional local AI selection of evidence-backed highlights. Default previews are offline. GitHub Pages sends no notifications.

## Sensors

The DShield layer shows SANS ISC observations, which can include benign scanning. The aggregate report count uses only the labeled sample. The [optional HTTP decoy](sensor/README.md) runs separately on infrastructure you control. It returns an empty 404 and keeps hourly counters in memory. Paste its report into Sensors for local analysis. The website has no public collection endpoint.

## Build and test

Use Node.js 22+ and Python 3.10+ from the repository root. The committed snapshot is sufficient for a local build.

```sh
node --test tests/*.test.mjs
node scripts/check-site.mjs
python3 -m unittest discover -s sensor -v
python3 -m unittest discover -s nexus_v2 -v
node scripts/package-site.mjs
python3 nexus_v2/overlay.py
mkdir -p .qa
ln -sfn ../.site-dist .qa/nexus-3d
python3 -m http.server 8144 --bind 127.0.0.1 --directory .qa
```

Open http://127.0.0.1:8144/nexus-3d/ to match the production project path. Publish only the assembled `.site-dist` directory. The working tree includes older prototypes and server-side tools.

- `console/` contains the production homepage. The final overlay publishes this directory after the generated articles, static catalog, country table and weekly RSS feed, and injects a first-paint snapshot from the same validated JSON generation. The snapshot remains usable without JavaScript or if interactive data cannot load. The repository root HTML is a legacy development fixture.
- `.github/workflows/intelligence.yml` schedules collection every six hours. Runs can be delayed. The console reports the collection time and flags snapshots older than 12 hours. The last successful publication stays online after collection failures.
- `.github/workflows/pages.yml` tests and deploys the site on main pushes and successful snapshot workflows. Keep changes outside the generated `public-v2/` directory.
- Geography uses [DB-IP Lite](https://db-ip.com/) under CC BY 4.0, Natural Earth geometry, D3 and TopoJSON. See [asset notes](assets/README.md) and bundled licenses in `console/ui/` for Inter, Lucide and flag-icons.

See the [security policy](SECURITY.md), [responsible use](docs/RESPONSIBLE-USE.md) and [legacy project description](docs/LEGACY-OVERVIEW.md).
