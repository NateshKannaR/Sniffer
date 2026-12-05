"""The allowed metadata fields and deterministic training-free indicators."""

import hashlib
import ipaddress
import json
import re
from datetime import UTC, datetime

from prototype.blue_team_engine import ThreatIntelligenceClassifier

DEMO_START = 1789568640000  # 2026-09-16 14:24:00 UTC
DEMO_END = DEMO_START + 240000
PROTOCOLS = {"TCP", "UDP", "ICMP", "IP"}
SOURCES = {"fixture", "tshark", "ebpf", "sockets"}
PORTS = {2323, 4444, 5555, 6667}
ENTITY = re.compile(r"[a-zA-Z0-9:_.%-]{1,96}\Z")
DOMAIN = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z")
NAME = re.compile(r"[\w .+@-]{1,45}\Z", re.ASCII)


def utc(ms):
    return (
        datetime.fromtimestamp(ms / 1000, tz=UTC)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def identity(*items):
    return hashlib.blake2s(
        json.dumps(items, separators=(",", ":")).encode(), digest_size=8
    ).hexdigest()


def normalize(raw):
    source = raw["source"]
    protocol = raw["protocol"]
    if source not in SOURCES or protocol not in PROTOCOLS:
        raise ValueError("Unsupported event source or protocol")
    src, dst = (str(ipaddress.ip_address(raw[key])) for key in ("src", "dst"))
    timestamp, port, size = (int(raw[key]) for key in ("ms", "port", "bytes"))
    if not (
        0 < timestamp < 4102444800000 and 0 <= port <= 65535 and 0 <= size <= 2**31 - 1
    ):
        raise ValueError("Invalid event timestamp, port or size")
    mode = "demo" if source == "fixture" else "live"
    peer = raw.get("peer")
    local = raw.get("local", "")
    if local and local not in (src, dst):
        raise ValueError("Local endpoint must be on the connection")
    domain = str(raw.get("domain", "")).lower().rstrip(".")
    domain = domain if DOMAIN.fullmatch(domain) and ".." not in domain else ""
    process = raw.get("process") or {}
    pid, started, label = (
        process.get("pid"),
        process.get("start"),
        process.get("name", ""),
    )
    attribution = process.get("confidence")
    if (
        type(pid) is int
        and 0 < pid < 2**31
        and type(started) is int
        and started > 0
        and NAME.fullmatch(label)
        and attribution in ("observed", "inferred")
    ):
        process = {
            "pid": pid,
            "start": started,
            "name": label,
            "confidence": attribution,
            "id": "p-"
            + identity(mode, str(raw.get("boot", "fixture"))[:80], pid, started),
        }
    else:
        process = {
            "confidence": "unknown",
            "reason": "No unique local socket owner with a verified process start time.",
        }
    service = (
        peer
        if mode == "demo" and isinstance(peer, str) and ENTITY.fullmatch(peer)
        else "n-" + dst
    )
    local_id = "local" if local else "n-" + src
    remote = dst if dst != local else src
    if mode == "live" and local:
        service = "n-" + remote
    flow = "f-" + identity(mode, local_id, service, protocol, port)
    event_key = str(raw["key"])
    if not ENTITY.fullmatch(event_key):
        raise ValueError("Invalid event key")
    return {
        "id": "ev-" + identity(source, event_key, timestamp, src, dst, port, protocol),
        "ms": timestamp,
        "utc": utc(timestamp),
        "source": source,
        "mode": mode,
        "src": src,
        "dst": dst,
        "remote": remote,
        "local": local,
        "port": port,
        "protocol": protocol,
        "bytes": size,
        "domain": domain,
        "process": process,
        "a": local_id,
        "b": service,
        "flow": flow,
        "confidence": "observed",
        "direction": "unknown"
        if source == "sockets" or not local
        else ("outbound" if src == local else "inbound"),
    }


def indicators(event, ports=PORTS, entropy_threshold=3.85):
    found = []
    if event["port"] in ports and event["direction"] == "outbound":
        found.append(
            {
                "kind": "Unusual outbound port",
                "detail": f"Destination port {event['port']} matches a configured heuristic.",
            }
        )
    domain = event["domain"]
    entropy = ThreatIntelligenceClassifier.calculate_domain_entropy(domain)
    if len(domain.split(".")[0]) >= 12 and entropy >= entropy_threshold:
        found.append(
            {
                "kind": "High domain label entropy",
                "detail": f"{entropy:.2f} bits per character (threshold {entropy_threshold:.2f}).",
            }
        )
    return found


DEMO_NODES = {
    "local": ("sentinel-host", "Monitored workstation", "host"),
    "gateway": ("Gateway", "192.168.1.1", "gateway"),
    "dns": ("DNS Resolver", "1.1.1.1", "dns"),
    "updates": ("Package registry", "104.16.26.34", "cloud"),
    "docs": ("Workspace CDN", "198.51.100.18", "cloud"),
    "storage": ("Backup storage", "192.168.1.24", "database"),
    "laptop": ("Build runner", "192.168.1.32", "device"),
    "external": ("Unknown endpoint", "203.0.113.77", "alert"),
}


def demo_fixture():
    peers = [
        ("gateway", 443, "TCP", "systemd-network", 504),
        ("dns", 53, "UDP", "systemd-resolve", 662),
        ("updates", 443, "TCP", "package-helper", 1554),
        ("docs", 443, "TCP", "firefox", 1713),
        ("storage", 22, "TCP", "backup-agent", 1901),
        ("laptop", 443, "TCP", "build-agent", 2338),
    ]
    for index in range(36):
        peer, port, protocol, name, pid = peers[index % len(peers)]
        yield {
            "key": f"base-{index}",
            "ms": DEMO_START + 4000 + index * 6500,
            "source": "fixture",
            "src": "192.168.1.42",
            "local": "192.168.1.42",
            "dst": DEMO_NODES[peer][1],
            "peer": peer,
            "port": port,
            "protocol": protocol,
            "bytes": (index * 2753) % 53600 + 800,
            "process": {
                "pid": pid,
                "start": pid * 27,
                "confidence": "observed",
                "name": name,
            },
        }
    for index, second, size in [(0, 147, 2240), (1, 161, 25120), (2, 188, 6381)]:
        yield {
            "key": f"incident-{index}",
            "ms": DEMO_START + second * 1000,
            "source": "fixture",
            "src": "192.168.1.42",
            "local": "192.168.1.42",
            "dst": "203.0.113.77",
            "peer": "external",
            "port": 8443 if index == 0 else 4444,
            "protocol": "TCP",
            "bytes": size,
            "domain": "q4x9z7v2k8w5m1r6.demo.invalid" if index else "",
            "process": {
                "pid": 4821,
                "start": 291210,
                "confidence": "observed",
                "name": "node",
            },
        }
