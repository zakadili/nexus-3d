# NEXUS passive HTTP decoy

Use this optional, low-volume counter on isolated Linux infrastructure you control. It returns an empty 404 response to ordinary HTTP/1 requests and counts requests per hour by method. It serves no content, offers no sign-in page and makes no outbound network requests. GitHub Pages cannot host the process.

## Run locally

Use Python 3.10+ and an unprivileged account with a private home directory. There are no package dependencies. From the repository root, start the listener in a terminal.

```sh
python3 sensor/decoy.py serve
```

The listener is restricted to `127.0.0.1:8787`. Pass `--port 9876` to change the port. Only local clients can connect unless a separate service forwards traffic. For a local check, run the following in a second terminal under the same account. The request itself adds one GET to this run.

```sh
curl -i http://127.0.0.1:8787/
python3 sensor/decoy.py report
```

Copy the JSON line into NEXUS's sensor report form. A report is a snapshot. Run the command again for updated counts. Press Ctrl+C to stop the listener. Restarting starts a new observation interval.

## Interpreting a report

- The `nexus.sensor.v1` report has UTC `started_at`, `generated_at` and `hours`. Each populated UTC hour has an `hour` timestamp and four counts covering GET, HEAD, POST and other accepted methods. The latest 24 clock hours include the current partial hour.
- A request could come from a crawler, a mistyped link, a health check or unsolicited probing. Counts alone cannot confirm an attack, distinguish visitors, establish origin or predict a compromise. A quiet sensor gives no assurance of safety.
- The process handles one connection at a time, reads at most 8 KiB to find the HTTP header boundary and uses a one-second read deadline. Oversized, malformed, incomplete or dropped requests may go uncounted. Clocks moving backwards reset the interval.
- Only aggregate counters are retained, in memory. The process does not log client addresses, paths, headers, credentials or message bodies. It exposes reports only over `~/.nexus-decoy/report.sock` inside a private directory. Other programs under the same account can access it. Treat exported reports as private and unsigned.

## Before accepting external traffic

Keep the listener on loopback. Use only a dedicated, approved decoy hostname behind an existing hardened, rate-limited reverse proxy on the same isolated host. Review consent, privacy, web server logging and retention first. Disable request logging there, strip credentials and unnecessary headers, drop request bodies, impose connection and size limits and keep health checks separate. Isolate the host from production networks, secrets and customer traffic. Block unnecessary egress. Never expose the local report socket. If these conditions are unavailable, keep testing local.

## Tests

```sh
python3 -m unittest discover -s sensor -v
NEXUS_TEST_LOOPBACK=1 python3 -m unittest discover -s sensor -v
```

The second command includes the temporary loopback integration test.
