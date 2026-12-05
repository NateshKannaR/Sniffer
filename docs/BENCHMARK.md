# Sentinel 0.1.0 verification

The product increment was exercised on a managed Linux x86-64 workspace with three Xeon Platinum 8573C virtual CPUs, kernel 6.18.64, Python 3.12.14 and headless Chromium 156.0.8078.79. The browser workflow used a fresh SQLite fixture and a local service. The desktop viewport was 1440×900 and the narrow viewport was 390×844.

## Measured fixture run

```sh
PYTHONPATH=. python3 scripts/benchmark-sentinel.py --chromium /usr/bin/chromium
```

A local sender injected 12 bursts of 100 synthetic metadata records, one burst every five seconds, over the same Unix datagram intake used by a collector. The fixture has 10 remote endpoints and one TCP port. Ingest-to-UI latency runs from the first datagram send in each burst until the browser displays the accumulated traffic. It includes the one-second browser polling schedule. Replay timing is a warm loopback HTTP query and JSON decode at the midpoint of the recorded window, sampled 25 times. RSS samples cover only the web/SQLite process after each completed burst.

| Measure | Result |
|---|---:|
| Event arrival during the 60-second run | 1,200 sent · 1,200 recorded |
| Reported event drops | 0 |
| Ingest-to-UI median / slowest | 808.5 ms / 821.7 ms |
| Replay HTTP median, 700 events | 9.68 ms |
| Web process RSS at start / end / peak sample | 17,804 / 22,136 / 22,136 KiB |

These figures characterize the fixture and the measured host. They provide no packet-capture throughput or multi-hour memory estimates.

## Capability status

| Capability | Status | Evidence |
|---|---|---|
| Digital twin | Verified | Chromium selected a flagged edge using the keyboard, retained selection in 2D and searched by process at 390 px. |
| Incident Time Machine | Verified | Browser scrubbing excluded later evidence, jumped to an alert and exported the selected window. Service tests verified stable order, dataset separation and bookmarks. |
| Linux socket fallback | Verified | A real loopback connection reached SQLite via the separate collector with the correct inferred PID. |
| tshark metadata capture | Implemented, unverified on a live interface here | Fixture parsing and health tests passed. The Cloud host has no tshark or privileged capture access. |
| eBPF TCP initiation | Implemented, unverified on the kernel here | Fixture parsing and process identity checks passed. The host lacks bpftrace and visible kernel BTF or tracing privileges. |
| Evidence analyst | Verified | Chromium checked before/after evidence and selectable citations. The adapter was exercised against a loopback test peer. |
| Defensive response | Verified in simulation | Browser verified approval and rollback. Service tests checked expiry, duplicate requests, concurrent approval and transactional rollback when an audit write fails. |
| Host firewall adapter | Pending, optional | The shipped adapter is a simulation. |
| GraphIDS model training | Preserved | The upstream GPU-oriented training environment and its separate CI remain intact. Three existing prototype dissector, synthetic fixture and flow tests ran directly. |
