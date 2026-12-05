# BenX Sentinel

BenX Sentinel is a Linux network observability and incident investigation workspace for authorized local telemetry. The demo includes a deterministic incident, an interactive projected 3D and 2D topology, a fixed-window replay, an evidence-backed analyst and operator-approved firewall simulation. The app ships with the Python standard library and bundled browser assets.

## Demo quick start

From the Sentinel checkout, use Linux, Python 3.11 or later and a modern browser.

```sh
python3 -m sentinel.server serve --mode demo
```

Open the local demo URL printed in the terminal. Its session token is generated at startup. The browser removes it from the address bar and keeps it in session storage. A restarted demo issues a new token. Local data defaults to `sentinel-data/workspace.sqlite3`.

1. Select the flagged TCP connection to **203.0.113.77:4444** and inspect the process and both heuristic indicators.
2. Scrub the timeline before the alert and ask **What changed?**. Use **Jump to next alert** to return to the evidence.
3. Open **Response**, draft a simulation, approve it with a reason and roll it back. The actions and outcomes appear in the audit trail.
4. Bookmark the interval or export a redacted JSON report. Use the timeline clock to choose an explicit UTC window.

The demo fixture uses documentation IPs for the incident. Live and fixture evidence occupy separate datasets. Replay freezes the query window while collection can continue recording into the live dataset. Traffic estimates derive from recorded byte counts in the selected interval, with logarithmic edge widths for legibility. The SVG graph caps the view at 19 devices and 36 connections, retaining flagged and selected connections first. The **Flows** view shares the topology's filters and selection and shows the first 100 matching connections. The event query returns up to 1,600 recent records in the requested window and reports truncation. Filter or shorten the window to inspect noisy traffic.

## Authorized Linux capture

Install Python 3 and iproute2 from your distribution if needed (Debian and Ubuntu use `sudo apt-get install python3 iproute2`). Run the web app and collector in separate terminals under your own account. Store the tokens printed at initialization securely. A role token identifies the shared local role in the audit trail. Use a separate credential file per deployment.

```sh
install -d -m 700 sentinel-data
python3 -m sentinel.server init --credentials sentinel-data/roles.json
python3 -m sentinel.server serve --mode live \
  --credentials sentinel-data/roles.json \
  --collector-socket sentinel-data/collector.sock
```

In another terminal, start the least-privileged source:

```sh
python3 -m sentinel.collector --backend sockets --socket sentinel-data/collector.sock
```

Open `http://127.0.0.1:8765/` and enter the token for your role. The standalone collector uses a user-owned, mode-0700 directory and mode-0600 Unix socket. The receiver checks Linux peer credentials and accepts the web app's UID or root. Start one collector per socket. Use an explicit `--exclude-port` if you move the app off port 8765.

| Source | Requirements and semantics |
|---|---|
| **sockets** | Linux iproute2 `ss`. Samples connected local sockets roughly once a second. Short-lived connections can be missed. Tuple and process start time support inferred attribution. Direction and byte counters are unavailable. |
| **tshark** | Install tshark and configure its packaged unprivileged `dumpcap` capture access. Start with `python3 -m sentinel.collector --backend tshark --interface YOUR_INTERFACE --socket sentinel-data/collector.sock`. Use only an authorized interface. Sends visible IPs, ports, frame lengths and allowlisted DNS/SNI domain labels. A short snapshot length can limit name visibility. Packet capture privileges belong to dumpcap, and the web app runs as an ordinary user. |
| **ebpf** | Requires bpftrace, kernel BTF, and permission to attach a kernel probe. Start the separate collector with `python3 -m sentinel.collector --backend ebpf --socket sentinel-data/collector.sock` under an account provisioned for tracing. It traces successful IPv4 `tcp_v4_connect` initiation, which precedes any handshake confirmation. It reports kernel-observed PID, process start ticks, addresses and the destination port. Byte counters are unavailable. The web app stays unprivileged. |

The UI exposes collector health and reported drops. Drop counters cover capture losses the tool reports, rejected ingestion and bounded send failures. The socket snapshot also counts entries omitted by its sample limit. PID and process start ticks plus boot ID distinguish PID reuse. If a unique verified match is unavailable the inspector displays **Unknown process**.

## Access, storage and response

| Role | Access |
|---|---|
| Viewer | Read the topology, incident indicators and replay. |
| Analyst | Viewer access plus bounded evidence queries, bookmarks, redacted export, dismissal and simulated rule previews. |
| Operator | Analyst access plus confirmed simulation apply and rollback. |

The service defaults to loopback. For network deployment, put explicit listening behind a TLS proxy with its own access controls and request limits. Store the SQLite database and credential hashes in a private directory. Rotate role tokens by generating a fresh credentials file and restarting. Persist both the database and active WAL when backing up a running deployment, or use SQLite's backup API. The `--retention-days` default is seven. Retention removes live events and associated alerts, while bookmarks and action reports have their own durable records.

Port and entropy signals are heuristics. The live defaults are ports 2323, 4444, 5555 and 6667 and first-label entropy at 3.85 bits per character. Use `--alert-ports` and `--entropy-threshold` to tune them. Matching destination IP, port and protocol deduplicate within five minutes in the same dataset. An analyst can dismiss with a reason and suppress that same scope for one hour in the UI.

Live storage uses an allowlist of observation fields. Packet payloads, command-line arguments and URL paths and query parameters are excluded. Export uses local aliases in place of addresses and omits domains, process names, and PIDs. Timestamps, ports, event IDs and role audit context may still need care when sharing.

The deterministic analyst works without credentials for a model. Its claims cite events and show the available window and uncertainty. To enable an optional local OpenAI-compatible triage adapter, start Sentinel with `--model-endpoint http://127.0.0.1:PORT/v1/chat/completions --model-name YOUR_MODEL`. The **Ask local model** button sends only evidence IDs, timestamps, observation source, protocol, port, attribution class and indicator types to that loopback endpoint. The adapter follows no redirects and accepts a bounded suggestion from a fixed set. There is no model tool access.

Containment runs through a durable SQLite simulation. The review shows the typed target, evidence, expiry, expected effect and rollback. Confirmation records the role, rule target, reason, time and outcome. Approval, rollback and their audit entries commit together, and retries use request IDs. The shipped simulation changes no host firewall configuration.

## Build and uninstall

```sh
PYTHONPATH=. python3 scripts/build-sentinel.py --out sentinel-dist
tar -xzf sentinel-dist/benx-sentinel-0.1.0.tar.gz
./benx-sentinel-0.1.0/bin/benx-sentinel serve --mode demo
```

The release archive is deterministic and self-contained for Python 3.11+. The launcher also accepts `init` and `collect`; use `collect` with the collector flags above. Build into a separate directory to compare SHA-256 checksums. To uninstall, stop the two processes and remove the extracted version directory. Keep or remove the separate data directory according to your retention needs.

## Verification and research attribution

```sh
python3 -m unittest discover -s sentinel_checks -v
SENTINEL_BROWSER=/usr/bin/chromium python3 -m unittest discover -s sentinel_checks -v
PYTHONPATH=. python3 scripts/benchmark-sentinel.py --chromium /usr/bin/chromium
```

The last two commands require Playwright and a compatible Chromium binary. See [the audit](docs/PROTOTYPE-AUDIT.md) for the prototype findings and [benchmark results](docs/BENCHMARK.md) for the measured environment and test scope.

The existing GraphIDS research implementation, its Apache 2.0 license, `CITATION.cff`, training workflow and published benchmarks remain available. Published GraphIDS scores belong to the original research, and Sentinel reports its own software measurements separately. See [upstream GraphIDS documentation](docs/GRAPHIDS.md). Geist is distributed under its bundled SIL Open Font License.
