"""Separate Linux metadata collector for BenX Sentinel."""

import argparse
import ipaddress
import json
import os
import re
import secrets
import selectors
import socket
import subprocess
import time
from contextlib import suppress
from pathlib import Path

from prototype.packet_engine import tshark_fields

from .events import identity
from .store import now_ms

FIELDS = (
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "frame.len",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "dns.qry.name",
    "tls.handshake.extensions_server_name",
)
OWNER = re.compile(r'\("([^"]+)",pid=(\d+)')
BOOT_PATH = Path("/proc/sys/kernel/random/boot_id")
PROBE = Path(__file__).with_name("tcp_connect.bt")
SAMPLE_LIMIT = 4096


def endpoint(text):
    host, _, port = text.rpartition(":")
    if not host or not port.isdecimal():
        raise ValueError("Not a connected socket endpoint")
    address = ipaddress.ip_address(host.strip("[]").split("%")[0])
    return str(getattr(address, "ipv4_mapped", None) or address), int(port)


def start_time(pid):
    try:
        stat = Path(f"/proc/{int(pid)}/stat").read_text()
        return int(stat.rsplit(")", 1)[1].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def read_sockets(protocol):
    result = subprocess.run(
        ["ss", "-H", "-tnp" if protocol == "TCP" else "-unp"],
        check=True,
        capture_output=True,
        text=True,
        timeout=3,
    )
    sockets = {}
    for line in result.stdout.splitlines()[:SAMPLE_LIMIT]:
        columns = line.split(maxsplit=5)
        if len(columns) < 5 or columns[0] in ("LISTEN", "UNCONN", "TIME-WAIT"):
            continue
        try:
            local, sport = endpoint(columns[3])
            remote, port = endpoint(columns[4])
        except ValueError:
            continue
        candidates = OWNER.findall(columns[5]) if len(columns) == 6 else []
        proc = None
        if len(candidates) == 1:
            name, pid = candidates[0]
            started = start_time(pid)
            if started:
                proc = {
                    "pid": int(pid),
                    "start": started,
                    "name": name,
                    "confidence": "inferred",
                }
        sockets[local, sport, remote, port] = proc
    return sockets, max(0, len(result.stdout.splitlines()) - SAMPLE_LIMIT)


class SocketSnapshot:
    def __init__(self):
        self.data = {}
        self.dropped = 0
        self.next = 0

    def sample(self):
        if time.monotonic() >= self.next:
            self.next = time.monotonic() + 1
            for protocol in ("TCP", "UDP"):
                self.data[protocol], drops = read_sockets(protocol)
                self.dropped += drops
        return self.data

    def attribution(self, protocol, first, second, timestamp):
        rows = self.sample().get(protocol, {})
        forward, reverse = rows.get((*first, *second)), rows.get((*second, *first))
        if forward and reverse and forward != reverse:
            return None
        proc = forward or reverse
        if proc and proc["start"] == start_time(proc["pid"]):
            boot_ns = time.time_ns() - time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            process_ms = (
                boot_ns + proc["start"] * 10**9 // os.sysconf("SC_CLK_TCK")
            ) // 10**6
            if process_ms <= timestamp:
                return proc
        return None


def interfaces(name):
    result = subprocess.run(
        ["ip", "-j", "address", "show", "dev", name],
        check=True,
        capture_output=True,
        text=True,
        timeout=3,
    )
    return {
        address["local"]
        for row in json.loads(result.stdout)
        for address in row["addr_info"]
    }


def tshark_record(line, key, local_ips, sockets, boot):
    fields = line.rstrip("\r\n").split("\t")
    if len(fields) != len(FIELDS):
        return None
    (
        stamp,
        ipv4a,
        ipv4b,
        ipv6a,
        ipv6b,
        size,
        tsport,
        tdport,
        usport,
        udport,
        dns,
        sni,
    ) = fields
    src, dst = ipv4a or ipv6a, ipv4b or ipv6b
    if not src or not dst:
        return None
    ms = int(float(stamp) * 1000)
    protocol = "TCP" if tsport else "UDP" if usport else "IP"
    sport, port = int(tsport or usport or 0), int(tdport or udport or 0)
    local = src if src in local_ips else dst if dst in local_ips else ""
    process = None
    if local and protocol != "IP":
        with suppress(OSError, subprocess.SubprocessError):
            process = sockets.attribution(protocol, (src, sport), (dst, port), ms)
    return {
        "key": key,
        "source": "tshark",
        "ms": ms,
        "src": src,
        "dst": dst,
        "local": local,
        "port": port if src == local or not local else sport,
        "bytes": int(size),
        "protocol": protocol,
        "domain": sni or dns,
        "process": process,
        "boot": boot,
    }


def ebpf_record(line, key, boot, offset):
    if not line.startswith("connect\t"):
        return None
    _, timestamp, pid, started, src, dst, port, name = line.rstrip("\n").split("\t", 7)
    ticks = int(started) * os.sysconf("SC_CLK_TCK") // 10**9
    return {
        "key": key,
        "source": "ebpf",
        "ms": (int(timestamp) + offset) // 10**6,
        "src": src,
        "dst": dst,
        "local": src,
        "port": int(port),
        "protocol": "TCP",
        "bytes": 0,
        "process": {
            "pid": int(pid),
            "start": ticks,
            "name": name,
            "confidence": "observed",
        },
        "boot": boot,
    }


class Sender:
    def __init__(self, path, source):
        self.path = os.fspath(path)
        self.source = source
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.socket.settimeout(0.2)
        self.drops = 0

    def send(self, data):
        try:
            self.socket.sendto(
                json.dumps(data, separators=(",", ":")).encode(), self.path
            )
        except OSError:
            self.drops += len(data.get("events", []))

    def health(self, state, reason, sample_drops=0):
        self.send(
            {
                "health": {
                    "source": self.source,
                    "state": state,
                    "reason": reason,
                    "drops": self.drops + sample_drops,
                }
            }
        )


def collect_sockets(sender, exclude, boot):
    tracker = SocketSnapshot()
    previous = set()
    sender.health("waiting", "Waiting for the first ss sample.")
    while True:
        timestamp = now_ms()
        current = set()
        batch = []
        for protocol, sockets in tracker.sample().items():
            for (src, sport, dst, port), process in sockets.items():
                if exclude in (sport, port):
                    continue
                owner = (process["pid"], process["start"]) if process else ()
                marker = (protocol, src, sport, dst, port, owner)
                current.add(marker)
                if marker not in previous:
                    batch.append(
                        {
                            "key": identity(boot, timestamp, marker),
                            "source": "sockets",
                            "ms": timestamp,
                            "src": src,
                            "dst": dst,
                            "local": src,
                            "port": port,
                            "protocol": protocol,
                            "bytes": 0,
                            "process": process,
                            "boot": boot,
                        }
                    )
        for index in range(0, len(batch), 32):
            sender.send({"events": batch[index : index + 32]})
        previous = current
        sender.health(
            "ready",
            "Connected socket snapshots from ss. Direction and byte counts are unavailable.",
            tracker.dropped,
        )
        time.sleep(1.05)


def collect_stream(sender, cmd, parser):
    drops = 0
    capture = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    run = secrets.token_hex(6)
    state, reason = "waiting", "Waiting for the Linux capture program."
    index, pending, heartbeat = 0, b"", 0.0
    try:
        with selectors.DefaultSelector() as reader:
            reader.register(capture.stdout, selectors.EVENT_READ)
            while True:
                captured = reader.select(timeout=0.5)
                now = time.monotonic()
                if now - heartbeat >= 1:
                    sender.health(state, reason, drops)
                    heartbeat = now
                if not captured:
                    continue
                chunk = os.read(capture.stdout.fileno(), 16384)
                if not chunk:
                    break
                pending += chunk
                lines = pending.split(b"\n")
                pending = lines.pop()
                if len(pending) > 8192:
                    drops += 1
                    pending = b""
                for item in lines:
                    line = item.decode(errors="replace")
                    lower = line.casefold()
                    if any(
                        word in lower
                        for word in (
                            "permission denied",
                            "operation not permitted",
                            "don't have permission",
                        )
                    ):
                        sender.health(
                            "denied",
                            "Linux denied capture permissions. Check collector privileges.",
                            drops,
                        )
                        return
                    loss = re.search(r"lost (\d+) events|(\d+) packets? dropped", lower)
                    if loss:
                        drops += int(loss[1] or loss[2])
                        continue
                    if line.startswith(("Capturing on", "Attaching ")):
                        state, reason = "ready", "Collector started."
                        continue
                    index += 1
                    try:
                        record = parser(line, f"{run}-{index}")
                    except (ValueError, KeyError, OSError, subprocess.SubprocessError):
                        drops += 1
                        continue
                    if record:
                        sender.send({"events": [record]})
                        state, reason = "ready", "Receiving Linux metadata."
        sender.health(
            "error", "Capture program exited. See the collector prerequisites.", drops
        )
    finally:
        if capture.poll() is None:
            capture.terminate()
            try:
                capture.wait(timeout=3)
            except subprocess.TimeoutExpired:
                capture.kill()
        capture.wait()
        capture.stdout.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--backend", choices=("sockets", "tshark", "ebpf"), default="sockets"
    )
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--interface")
    parser.add_argument("--exclude-port", type=int, default=8765)
    args = parser.parse_args()
    if not 1 <= args.exclude_port <= 65535:
        parser.error("Invalid excluded TCP/UDP port")
    if args.backend == "tshark" and not args.interface:
        parser.error("Specify an interface you are authorized to monitor")
    boot = BOOT_PATH.read_text().strip()
    sender = Sender(args.socket, args.backend)
    try:
        if args.backend == "sockets":
            collect_sockets(sender, args.exclude_port, boot)
        elif args.backend == "tshark":
            addresses = interfaces(args.interface)
            sockets = SocketSnapshot()
            cmd = tshark_fields(
                args.interface,
                FIELDS,
                capture_options=(
                    "-n",
                    "-p",
                    "-s",
                    "256",
                    "-E",
                    "occurrence=f",
                    "-f",
                    f"not port {args.exclude_port}",
                ),
            )
            collect_stream(
                sender,
                cmd,
                lambda line, key: tshark_record(line, key, addresses, sockets, boot),
            )
        else:
            offset = time.time_ns() - time.monotonic_ns()
            collect_stream(
                sender,
                ["bpftrace", "-q", "-B", "line", str(PROBE), str(args.exclude_port)],
                lambda line, key: ebpf_record(line, key, boot, offset),
            )
    except PermissionError:
        sender.health("denied", "The collector could not access its Linux source.")
        raise
    except (FileNotFoundError, subprocess.SubprocessError):
        sender.health(
            "error",
            "Collector dependency missing or the selected Linux source is unavailable.",
        )
        raise
    except KeyboardInterrupt:
        sender.health("off", "Collector stopped.")
    finally:
        sender.socket.close()


if __name__ == "__main__":
    main()
