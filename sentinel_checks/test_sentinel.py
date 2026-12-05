"""Product checks with the standard library, a test database, and local sockets."""

import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from sentinel.analysis import export_report, investigate
from sentinel.collector import Sender, ebpf_record, read_sockets, tshark_record
from sentinel.events import DEMO_END, DEMO_START, demo_fixture, normalize
from sentinel.ingest import Receiver
from sentinel.model import LocalModel
from sentinel.server import WebServer, digest, generate_credentials
from sentinel.store import ConflictError, Store, now_ms


class StoreChecks(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.clock = [now_ms()]
        self.db = Path(self.folder.name) / "db.sqlite"
        self.store = Store(self.db, clock=lambda: self.clock[0], retention_days=1)
        self.store.seed()

    def snapshot(self, end=DEMO_END):
        return self.store.state("demo", DEMO_START, end)

    def test_idempotence_replay_and_retention(self):
        self.store.seed()
        before = self.snapshot(DEMO_START + 150000)
        after = self.snapshot()
        self.assertFalse(before["alerts"])
        self.assertEqual(len(after["alerts"]), 1)
        self.assertEqual(len(after["events"]), 39)
        self.assertEqual(
            after["events"],
            sorted(after["events"], key=lambda event: (event["ms"], event["id"])),
        )
        self.assertTrue(all(event["ms"] < before["end"] for event in before["events"]))
        self.assertFalse(self.store.state("live", DEMO_START, DEMO_END)["events"])
        self.store.record(
            [
                {
                    **next(demo_fixture()),
                    "source": "tshark",
                    "ms": self.clock[0] - 90000000,
                }
            ]
        )
        self.store.prune()
        with self.store.session() as db:
            self.assertEqual(
                db.execute("SELECT count(*) FROM events WHERE mode='live'").fetchone()[
                    0
                ],
                0,
            )
        self.assertEqual(len(self.snapshot()["events"]), 39)

    def test_export_and_local_analyst_redaction(self):
        raw = {
            **next(demo_fixture()),
            "payload": "payload-secret",
            "url": "https://host/?password=secret",
            "domain": "bad?q=another-secret",
            "process": {
                "pid": 22,
                "start": 44,
                "name": "node",
                "cmdline": "--token=secret",
                "confidence": "observed",
            },
        }
        event = self.store.record([raw])[0]
        self.assertEqual(event["domain"], "")
        dump = json.dumps(self.snapshot())
        for sensitive in (
            "password=secret",
            "--token",
            "payload-secret",
            "another-secret",
        ):
            self.assertNotIn(sensitive, dump)
        alert = self.snapshot()["alerts"][0]
        report = export_report(self.snapshot(), alert["flow"])
        self.assertEqual(len(report["events"]), 2)
        for sensitive in ("203.0.113.77", "192.168.1.42", "demo.invalid", "4821"):
            self.assertNotIn(sensitive, json.dumps(report))
        claims = investigate(self.snapshot(), alert["flow"], "changes")["claims"]
        self.assertTrue(
            all(
                claim["event"] in {event["id"] for event in report["events"]}
                for claim in claims
            )
        )
        self.assertIn(
            "No matching event",
            investigate(self.snapshot(DEMO_START + 120000), alert["flow"], "changes")[
                "missing"
            ],
        )

    def test_dismissal_scoped_suppression(self):
        fixture = list(demo_fixture())[-2]
        alert = self.snapshot()["alerts"][0]
        self.store.dismiss(alert["id"], "analyst", "Expected in the lab", 3600)
        self.assertEqual(self.snapshot()["alerts"][0]["dismissed_by"], "analyst")
        self.store.record([{**fixture, "key": "repeat", "ms": fixture["ms"] + 650000}])
        result = self.store.state("demo", DEMO_START, DEMO_END + 650000)
        self.assertEqual(len(result["alerts"]), 1)
        self.store.record(
            [
                {
                    **fixture,
                    "key": "different-peer",
                    "dst": "203.0.113.78",
                    "ms": fixture["ms"] + 650000,
                }
            ]
        )
        self.assertEqual(
            len(self.store.state("demo", DEMO_START, DEMO_END + 650000)["alerts"]), 2
        )

    def test_simulation_atomic_expiry_rollback_and_retry(self):
        alert = self.snapshot()["alerts"][0]
        rule = self.store.preview(
            alert["id"], "analyst", 5, DEMO_START, DEMO_END, "demo"
        )
        with self.assertRaises(ValueError):
            self.store.transition(
                rule["id"], "apply", "operator", "reason", "req0", False
            )
        apply = (rule["id"], "apply", "operator", "reason", "req1", True)
        self.assertEqual(self.store.transition(*apply)["state"], "active")
        self.assertEqual(self.store.transition(*apply)["state"], "active")
        self.assertEqual(len(self.store.rules("demo")["audit"]), 2)
        second = self.store.preview(
            alert["id"], "analyst", 5, DEMO_START, DEMO_END, "demo"
        )
        with self.assertRaises(ConflictError):
            self.store.transition(
                second["id"], "apply", "operator", "reason", "req1", True
            )
        self.assertEqual(
            self.store.preview(alert["id"], "analyst", 5, DEMO_START, DEMO_END, "demo")[
                "id"
            ],
            second["id"],
        )
        with self.assertRaises(ConflictError):
            self.store.transition(
                second["id"], "apply", "operator", "reason", "req2", True
            )
        self.clock[0] += 6000
        self.assertEqual(
            self.store.transition(
                second["id"], "apply", "operator", "reason", "req3", True
            )["state"],
            "active",
        )
        self.assertEqual(
            self.store.transition(
                second["id"], "rollback", "operator", "done", "req4", True
            )["state"],
            "rolled_back",
        )
        reopened = Store(self.db, clock=lambda: self.clock[0])
        self.assertEqual(
            {row["state"] for row in reopened.rules("demo")["rules"]},
            {"expired", "rolled_back"},
        )
        actions = [row["action"] for row in reopened.rules("demo")["audit"]]
        self.assertEqual(actions.count("expire"), 1)
        self.assertEqual(actions.count("rollback"), 1)
        self.assertEqual(reopened.rules("live")["rules"], [])

    def test_audit_write_failure_rolls_back_rule(self):
        rule = self.store.preview(
            self.snapshot()["alerts"][0]["id"],
            "analyst",
            60,
            DEMO_START,
            DEMO_END,
            "demo",
        )
        with self.store.session() as db:
            db.execute("""CREATE TRIGGER fail_audit BEFORE INSERT ON audit WHEN NEW.action='apply'
                BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END;""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.transition(
                rule["id"], "apply", "operator", "test", "failure", True
            )
        self.assertEqual(self.store.rules("demo")["rules"][0]["state"], "draft")
        self.assertEqual(len(self.store.rules("demo")["audit"]), 1)

    def test_parallel_approval_serializes_and_audits_rejection(self):
        rule = self.store.preview(
            self.snapshot()["alerts"][0]["id"],
            "analyst",
            60,
            DEMO_START,
            DEMO_END,
            "demo",
        )
        barrier = threading.Barrier(2)
        outcomes = []

        def approve(request):
            barrier.wait()
            try:
                self.store.transition(
                    rule["id"], "apply", "operator", "triage", request, True
                )
                outcomes.append("active")
            except ConflictError:
                outcomes.append("conflict")

        threads = [
            threading.Thread(target=approve, args=(request,))
            for request in ("first", "second")
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(6)
        self.assertCountEqual(outcomes, ["active", "conflict"])
        self.assertCountEqual(
            [row["outcome"] for row in self.store.rules("demo")["audit"]],
            ["draft", "active", "rejected: active"],
        )


class EndpointChecks(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name)
        self.store = Store(path / "events.sqlite")
        self.store.seed()
        self.tokens = generate_credentials(path / "credentials.json")
        self.assertEqual((path / "credentials.json").stat().st_mode & 0o777, 0o600)
        self.assertTrue(
            all(
                value not in (path / "credentials.json").read_text()
                for value in self.tokens.values()
            )
        )
        server = WebServer(
            ("127.0.0.1", 0),
            self.store,
            {role: digest(token) for role, token in self.tokens.items()},
            mode="demo",
        )
        self.url = f"http://127.0.0.1:{server.server_port}"
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        self.addCleanup(server.server_close)
        self.addCleanup(worker.join)
        self.addCleanup(server.shutdown)

    def request(self, route, role=None, data=None):
        headers = {"Authorization": "Bearer " + self.tokens[role]} if role else {}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = Request(
            self.url + route,
            headers=headers,
            data=json.dumps(data).encode() if data is not None else None,
        )
        try:
            with urlopen(req, timeout=3) as response:
                return response.status, json.load(response)
        except HTTPError as error:
            return error.code, json.load(error)

    def test_server_side_roles_and_unknown_legacy_routes(self):
        self.assertEqual(self.request("/api/state")[0], 401)
        self.assertEqual(self.request("/api/export", "viewer")[0], 403)
        self.assertEqual(self.request("/api/analyst", "viewer", {})[0], 403)
        self.assertEqual(self.request("/api/transition", "analyst", {})[0], 403)
        self.assertEqual(self.request("/api/craft", "operator", {})[0], 404)
        self.assertEqual(self.request("/api/lan", "viewer")[0], 404)
        snapshot = self.request("/api/state", "viewer")[1]
        alert = snapshot["alerts"][0]
        self.assertEqual(
            self.request(
                "/api/preview", "analyst", {"alert": alert["id"], "cursor": DEMO_START}
            )[0],
            404,
        )
        self.assertEqual(
            self.request("/api/preview", "analyst", {"alert": alert["id"]})[0], 200
        )
        self.assertEqual(
            self.request("/api/bookmark", "analyst", {"entity": alert["flow"]})[0], 200
        )
        self.assertEqual(len(self.request("/api/bookmarks", "analyst")[1]), 1)
        self.assertEqual(len(self.request("/api/bookmarks", "viewer")[1]), 0)


class CollectorChecks(unittest.TestCase):
    def test_datagram_modes_and_tshark_ebpf_parsers(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        path = Path(folder)
        store = Store(path / "events.sqlite")
        receiver = Receiver(path / "collector.sock", store)
        receiver.start()
        self.addCleanup(receiver.close)
        sender = Sender(receiver.path, "tshark")
        self.addCleanup(sender.socket.close)
        sender.health("denied", "Capture permission denied.")
        timestamp = now_ms()
        line = (
            "\t".join(
                [
                    str(timestamp / 1000),
                    "192.0.2.10",
                    "203.0.113.77",
                    "",
                    "",
                    "120",
                    "50123",
                    "4444",
                    "",
                    "",
                    "",
                    "www.example.test",
                ]
            )
            + "\n"
        )
        parsed = tshark_record(
            line,
            "capture-test",
            {"192.0.2.10"},
            type("NoSocket", (), {"attribution": lambda *_args: None})(),
            "boot",
        )
        bpf = ebpf_record(
            "connect\t1000000\t22\t2000000000\t192.0.2.10\t203.0.113.77\t4444\tnode",
            "bpf-test",
            "boot",
            (timestamp - 1) * 1000000,
        )
        self.assertEqual(normalize(bpf)["process"]["confidence"], "observed")
        sender.send({"events": [parsed, bpf, next(demo_fixture()), {}]})
        for _ in range(50):
            result = store.state("live", timestamp - 1000, timestamp + 1500)
            if len(result["events"]) == 2:
                break
            time.sleep(0.02)
        self.assertEqual(len(result["events"]), 2)
        self.assertEqual(len(result["alerts"]), 1)
        self.assertEqual(receiver.health()["state"], "denied")
        self.assertEqual(receiver.health()["drops"], 2)
        self.assertEqual(store.state("demo", DEMO_START, DEMO_END)["events"], [])

    @unittest.skipUnless(Path("/usr/bin/ss").exists(), "ss unavailable")
    def test_real_local_socket_attribution(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            with socket.create_connection(listener.getsockname()) as client:
                peer, _ = listener.accept()
                with peer:
                    records, _ = read_sockets("TCP")
                    key = (*client.getsockname(), *client.getpeername())
                    self.assertEqual(records[key]["pid"], os.getpid())
                    self.assertEqual(records[key]["confidence"], "inferred")

    @unittest.skipUnless(Path("/usr/bin/ss").exists(), "ss unavailable")
    def test_standalone_live_fallback_records_local_connection(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        store = Store(folder / "events.sqlite")
        receiver = Receiver(folder / "capture.sock", store)
        receiver.start()
        self.addCleanup(receiver.close)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            with socket.create_connection(listener.getsockname()) as client:
                peer, _ = listener.accept()
                with (
                    peer,
                    subprocess.Popen(
                        [
                            sys.executable,
                            "-m",
                            "sentinel.collector",
                            "--socket",
                            str(receiver.path),
                        ],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    ) as collector,
                ):
                    try:
                        stamp = now_ms()
                        found = []
                        for _ in range(60):
                            snapshot = store.state(
                                "live", stamp - 1000, now_ms() + 1000
                            )
                            found = [
                                item
                                for item in snapshot["events"]
                                if item["port"] == client.getpeername()[1]
                            ]
                            if found and receiver.health()["state"] == "ready":
                                break
                            time.sleep(0.05)
                        self.assertEqual(receiver.health()["source"], "sockets")
                        self.assertEqual(receiver.health()["state"], "ready")
                        self.assertTrue(found)
                        self.assertEqual(found[0]["process"]["pid"], os.getpid())
                        self.assertEqual(found[0]["direction"], "unknown")
                    finally:
                        collector.terminate()

    def test_loopback_model_receives_only_allowlisted_fields(self):
        requests = []

        class Peer(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                requests.append(
                    json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                )
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"choices":[{"message":{"content":"review"}}]}')

        with HTTPServer(("127.0.0.1", 0), Peer) as peer:
            worker = threading.Thread(target=peer.serve_forever)
            worker.start()
            try:
                store = Store(
                    Path(self.enterContext(tempfile.TemporaryDirectory()))
                    / "model.sqlite"
                )
                store.seed()
                snapshot = store.state("demo", DEMO_START, DEMO_END)
                summary = investigate(
                    snapshot, snapshot["alerts"][0]["flow"], "changes"
                )
                model = LocalModel(
                    f"http://127.0.0.1:{peer.server_port}/v1/chat/completions",
                    "fixture",
                )
                self.assertEqual(
                    model.suggest(snapshot, summary),
                    "Review the cited connection and its process attribution.",
                )
            finally:
                peer.shutdown()
                worker.join()
        evidence = json.loads(requests[0]["messages"][1]["content"])
        self.assertTrue(evidence["events"])
        self.assertEqual(
            set(evidence["events"][0]),
            {"id", "utc", "source", "protocol", "port", "attribution"},
        )
        self.assertEqual(set(evidence), {"events", "indicator_kinds"})
        self.assertNotIn("tools", requests[0])

    def test_model_endpoint_never_leaves_loopback(self):
        for location in (
            "https://127.0.0.1:8787/v1/chat/completions",
            "http://example.test:8765/v1/chat/completions",
            "http://127.0.0.1:8765/redirect",
            "http://proxy@127.0.0.1:8765/v1/chat/completions",
        ):
            with self.assertRaises(ValueError):
                LocalModel(location, "fixture")


if __name__ == "__main__":
    unittest.main()
