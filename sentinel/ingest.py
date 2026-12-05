"""Local, bounded Unix datagram intake for the standalone Linux collector."""

import json
import os
import socket
import sqlite3
import stat
import struct
import threading
import time
from pathlib import Path

from .events import SOURCES, normalize
from .store import now_ms

PEER = struct.Struct("3i")
HEALTH = {"waiting", "ready", "denied", "error", "off"}


class Receiver:
    def __init__(self, path, store):
        self.path = Path(path)
        self.store = store
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        parent = self.path.parent.stat()
        if parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) & 0o077:
            raise ValueError(
                "Collector socket requires a private user-owned directory (chmod 700)"
            )
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        self.socket.settimeout(0.4)
        try:
            self.socket.bind(os.fspath(self.path))
        except OSError:
            self.socket.close()
            raise
        self.path.chmod(0o600)
        self.identity = self.path.stat().st_ino
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.drops = 0
        self.heard = 0.0
        self.report = {
            "state": "waiting",
            "source": "collector",
            "drops": 0,
            "reason": "Start the standalone Linux collector on this socket.",
        }
        self.worker = threading.Thread(target=self.consume, daemon=True)

    def start(self):
        self.worker.start()

    def close(self):
        self.stop.set()
        self.worker.join(timeout=3)
        self.socket.close()
        if self.path.exists() and self.path.stat().st_ino == self.identity:
            self.path.unlink()

    def health(self):
        with self.lock:
            report = {**self.report, "drops": self.report["drops"] + self.drops}
            if (
                self.heard
                and time.monotonic() - self.heard > 5
                and report["state"] in ("ready", "waiting")
            ):
                report.update(state="error", reason="Collector heartbeat timed out.")
            return report

    def consume(self):
        while not self.stop.is_set():
            try:
                payload, ancillary, flags, _ = self.socket.recvmsg(
                    65536, socket.CMSG_SPACE(PEER.size)
                )
            except TimeoutError:
                continue
            except OSError:
                break
            trusted = any(
                level == socket.SOL_SOCKET
                and kind == socket.SCM_CREDENTIALS
                and PEER.unpack(data[: PEER.size])[1] in (0, os.getuid())
                for level, kind, data in ancillary
                if len(data) >= PEER.size
            )
            if not trusted or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                with self.lock:
                    self.drops += 1
                continue
            try:
                packet = json.loads(payload)
                if not isinstance(packet, dict):
                    raise ValueError("Invalid envelope")
                self.accept(packet)
            except (
                ValueError,
                TypeError,
                KeyError,
                UnicodeError,
                OverflowError,
                sqlite3.Error,
            ):
                with self.lock:
                    self.drops += 1

    def accept(self, packet):
        if "health" in packet:
            health = packet["health"]
            state, source = health["state"], health["source"]
            reason, drops = health["reason"], health["drops"]
            if (
                state not in HEALTH
                or source not in SOURCES - {"fixture"}
                or type(drops) is not int
                or not 0 <= drops <= 2**63 - 1
                or type(reason) is not str
                or len(reason) > 220
            ):
                raise ValueError("Invalid health report")
            with self.lock:
                self.heard = time.monotonic()
                self.report = {
                    "state": state,
                    "source": source,
                    "reason": reason,
                    "drops": drops,
                }
        if "events" in packet:
            batch = packet["events"]
            if not isinstance(batch, list) or len(batch) > 32:
                raise ValueError("Invalid batch size")
            accepted = []
            for raw in batch:
                try:
                    event = normalize(raw)
                    if (
                        event["mode"] != "live"
                        or not now_ms() - 86400000 <= event["ms"] <= now_ms() + 30000
                    ):
                        raise ValueError("Out-of-range collector event")
                    accepted.append(event)
                except (ValueError, TypeError, KeyError, OverflowError, AttributeError):
                    with self.lock:
                        self.drops += 1
            if accepted:
                self.store.record_normalized(accepted)
