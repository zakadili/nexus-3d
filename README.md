# NEXUS Recovery Lab

[Homepage](https://zakadili.github.io/nexus-3d/) · [Open the tester](https://zakadili.github.io/nexus-3d/lab/) · [Company sign in](https://zakadili.github.io/nexus-3d/login/)

NEXUS helps managed IT providers decide what to prepare before an outage. Compare an engineering worklist against a fixed budget, check recovery time and data age separately, and change the plan when an exercise fails.

## Try it in two minutes

1. Open the tester and select **Dispatch a truck**. The fictional recovery takes 17 minutes, but the data are 45 minutes old. The allowed gap is 15 minutes.
2. Select **Try 9 h**. Three critical tasks now meet both limits. Two routine tasks are deferred.
3. Choose **Compare my plan** or log a drill, then export a single **Client review**.

The figures are illustrative. No live recovery, scanning, or automatic verification takes place.

## Privacy and sign-in

GitHub Pages hosts the interactive homepage, sign-in screen and local tester. Use fictional data or aliases. The tester works in the current tab. Files are plain text. Save your work under **Files** before leaving. Local files can be reopened in the signed-in workspace.

The sign-in button opens the NEXUS service to authenticate with ChatGPT. Tester accounts, contact preferences and feedback stay on the service. No personal data, credentials or customer files belong in this repository.

## Development

Run the following checks with Node 22 or newer and Python 3.12 from the repository root.

    node --test tests/*.test.mjs lab/*.test.cjs
    node scripts/check-site.mjs
    node scripts/package-site.mjs
    python3 nexus_v2/overlay.py

The final step publishes the root, login and lab files to the local Pages staging directory and creates links for older bookmarks. The legacy dashboard and original documentation are preserved in the archive for reference.
