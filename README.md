# NEXUS Recovery Lab

[Homepage](https://zakadili.github.io/nexus-3d/) · [Test your plan](https://zakadili.github.io/nexus-3d/tester/) · [Decision desk](https://zakadili.github.io/nexus-3d/lab/) · [Company sign in](https://zakadili.github.io/nexus-3d/login/)

NEXUS helps managed IT providers decide what to prepare before an outage. Compare an engineering worklist against a fixed budget, check recovery time and data age separately, and change the plan when an exercise fails.

## Try it in two minutes

1. Choose **Test your plan**. With eight hours, try preparing a dispatch queue, rehearsing alternate intake and refreshing the order feed. Choose **Compare the plans**.
2. Both plans cover two critical tasks. NEXUS covers five tasks overall to the team’s four, but gives up patient registration. Confirm that trade-off before changing the worklist.
3. Choose **Client review** and select Vale Health. Open the downloaded HTML and print to PDF. Check the alias and free text before sharing.
4. Choose **Log a drill**. Record an incomplete dispatch exercise on the prepared route. Review how each plan changes. Open **Original worklists** to see the initial scores.
5. Under **Files**, save the portfolio to reopen it later. The JSON includes the original comparison and drill references. Keep it private. Changing the budget or task definitions marks the comparison as historical. Select **Choose again** to start a new comparison.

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

The final step copies the root, login and lab files to the local Pages staging directory and creates links for older bookmarks. The legacy dashboard and original documentation are preserved in the archive for reference.

For the offline browser check, install the development dependencies with `npm ci`. Set `CHROMIUM_PATH` to an installed Chromium executable and run `node scripts/check-recovery-flow.cjs` after packaging. The check covers ten screen widths, client report isolation, evidence updates and file compatibility. It writes fictional examples to `.qa/recovery/`.
