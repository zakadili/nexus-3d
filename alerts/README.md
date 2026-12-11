# NEXUS private delivery operator

Use this Linux CLI with Python 3.10+ to prepare a weekly digest or a short alert from CISA KEV and FIRST EPSS. It runs separately from GitHub Pages. No scheduler, delivery provider or model is enabled by installing the code.

## Preview

Run from the repository root. No network request or local profile is needed.

```sh
python3 alerts/digest.py --product Microsoft ".NET Framework"
python3 -m unittest discover -s alerts -v
```

Repeat `--product` to watch multiple products. Use exact, case-sensitive vendor/product pairs from the public catalog. A missing pair stops processing to catch typos. Existing product matches cannot establish which deployed versions are vulnerable.

- Weekly covers the seven UTC calendar days ending on the snapshot date. It summarizes every matched addition, lists the top five, and includes quiet weeks.
- Alert covers the snapshot date and the preceding UTC date. It sends at most five unsent matches per run. It skips empty runs and can miss entries if collection or delivery stalls. Weekly summaries cover a longer period.
- A preview ignores delivery history. The CLI flags stale previews and blocks delivery when the collection is older than 12 hours or the EPSS day is older than 72 hours.
- Append `--latest-public` for the latest NEXUS snapshot over HTTPS. This sends a fixed, public catalog request without client names, watchlists or credentials. The default reads the local checkout.

## One private profile per customer

Get the intended recipient's explicit consent to the channels and frequency. Verify ownership separately, document the consent and give them a direct way to opt out. On a private Linux host under an unprivileged user, create `~/.config/nexus-alerts` with permissions 0700, outside any repository. Keep one owner-only 0600 JSON file per customer, e.g. `team-a.json`. Use opaque profile names. This example starts with all channels off.

```json
{
  "products": [["Microsoft", ".NET Framework"], ["Apache", "Struts"]],
  "channels": {}
}
```

To enable delivery, add only the consented channel under `channels` using this shape. Replace every placeholder with verified data. No credential belongs in this file. Remove the channel on withdrawal.

```json
{
  "email": {
    "target": "recipient@example.invalid",
    "consent_at": "<recorded consent timestamp in UTC>",
    "modes": ["weekly"]
  },
  "telegram": {
    "target": "<positive private chat ID>",
    "consent_at": "<recorded consent timestamp in UTC>",
    "modes": ["alert"]
  }
}
```

Use timestamps like `2026-01-02T03:04:05Z`. The channels expose the selected public products and vulnerability matches to their respective providers. Never include client assets, IP inventories, passwords or sensitive hostnames. Product names can still reveal sensitive choices. Keep preview output, provider logs and configuration private.

## Delivery

Preview first with `python3 alerts/digest.py --profile team-a --latest-public`. Set delivery secrets in an isolated runtime secret store. For email use `NEXUS_FROM` (a monitored reply address), `NEXUS_SMTP_HOST`, `NEXUS_SMTP_USER` and `NEXUS_SMTP_PASSWORD`. SMTP uses certificate-verified TLS on port 465. For Telegram use `NEXUS_TELEGRAM_BOT_TOKEN` and a private chat where the recipient has started and opted into the bot. Monitor replies and unsubscribe requests separately.

These commands **send externally** when configured and consented. Run only for authorized customers. For automation, schedule the weekly command once each Monday UTC and the alert command after each successful collection using a private operator scheduler. Retry failed runs after checking provider acceptance. Keep sensitive output out of scheduler logs.

```sh
python3 alerts/digest.py --profile team-a --mode weekly --latest-public --deliver email
python3 alerts/digest.py --profile team-a --mode alert --latest-public --deliver telegram
```

Each profile, channel and mode has a separate file lock and an atomic history of up to 256 recipient-specific hashes. Weekly sends once per ISO week. Alerts suppress previously accepted CVE IDs. Provider acceptance does not guarantee receipt. A crash between acceptance and history persistence can cause a repeat. Inspect provider records before retrying uncertain deliveries. Disable jobs before deleting a customer's profile, lock and history at the end of retention.

## Optional local AI assistance

Default summaries use deterministic counts. With an already installed, offline Ollama model, add `--local-model MODEL_NAME` to select one or two relevant facts. Only aggregate count sentences go to the local loopback endpoint. The tool accepts valid fact indexes and renders the original evidence sentences. It discards generated prose. Failed selections revert to the deterministic summary. Only use this with a trusted, network-isolated local model and private logs.
