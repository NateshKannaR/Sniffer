# Sniffer baseline audit

Reviewed `main` at `0d1fb9b` before making changes. The working tree was clean. The research runner, model, datasets, dependency lock and attribution stay in place.

| Component | Baseline behavior | Sentinel use |
|---|---|---|
| `prototype/server.py` and `prototype/static/index.html` | The process starts capture during import and polls an unauthenticated HTTP API. The legacy surface includes source changes, packet crafting, scanning and IPS actions. The frontend depends on external runtime assets. | The Sentinel entry point serves bundled assets and a role-protected API, defaults to loopback and starts with a deterministic fixture. The historical launcher forwards to that demo and imports no longer start collection. |
| `packet_engine.py` | The Linux sniffer uses tshark fields, including packet payload and raw HTTP URI. The module also contains dissector and synthetic generator code. | Reuse the tshark capture strategy, with a separate metadata field set and no payload or URI fields. |
| `process_tracker.py` | Combines ss and procfs, but maps by one port and may read command lines. A port alone cannot disambiguate socket ownership or PID reuse. | Use the ss/procfs approach for exact tuple correlation, with process start-time validation and no command-line reads. |
| `flow_aggregator.py` and `graph_engine.py` | Provide in-memory directional flow accounting and a PyG training/inference representation. Graph history is bounded while the IP index can grow. | Production summaries fold interval events by stable flow identity with explicit read and visualization bounds. Preserve the training representation. |
| `inference_runner.py` | The prototype can initialize a randomly weighted model or use a fallback. Those scores do not provide validated confidence for Sentinel. | Keep research inference separate. Sentinel shows individual heuristic indicators and evidence. |
| `blue_team_engine.py` | Contains posture inspection, reconnaissance detection, threat classification and incident handling. The prototype classifier checks unusual ports, domain entropy and sensitive query parameters. | Reuse the entropy calculation on allowlisted domain metadata. Keep posture actions, traffic generation and active reconnaissance outside the Sentinel service. |
| Existing tests and dependency files | Research tests use the pinned PyTorch/PyG stack and GPU-oriented wheel index. The prototype tests also cover synthetic traffic, a packet builder and LAN and posture functions. | Provide standard-library product tests and a browser test using a temporary SQLite fixture. The research CI remains separately configured. |

Read the archived upstream setup and paper results in [GRAPHIDS.md](GRAPHIDS.md).
