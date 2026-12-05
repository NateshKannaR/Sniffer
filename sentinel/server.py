"""Unprivileged HTTP service. Every API route authenticates a local role."""

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import threading
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import __version__, analysis
from .events import DEMO_END, DEMO_START, PORTS, utc
from .ingest import Receiver
from .model import LocalModel
from .store import ConflictError, Store, now_ms

WEB = Path(__file__).with_name("web")
ROLES = {"viewer": 0, "analyst": 1, "operator": 2}
MAX_BODY = 8192
ID = re.compile(r"[a-zA-Z0-9:_.%-]{1,110}\Z")


class DeniedError(ValueError):
    pass


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def generate_credentials(path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tokens = {role: secrets.token_urlsafe(32) for role in ROLES}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as output:
        json.dump({role: digest(token) for role, token in tokens.items()}, output)
    return tokens


def range_for(query):
    mode = query.get("mode", "demo")
    end_default = DEMO_END if mode == "demo" else now_ms()
    start_default = DEMO_START if mode == "demo" else end_default - 240000
    start = int(query.get("start", start_default))
    end = int(query.get("end", end_default))
    cursor = int(query.get("cursor", end))
    if (
        mode not in ("live", "demo")
        or not start <= cursor <= end
        or end - start > 86400000
    ):
        raise ValueError("Invalid dataset or cursor")
    return mode, start, end, cursor


def text_field(data, key, *, size=180):
    value = data.get(key)
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > size
        or not value.isprintable()
    ):
        raise ValueError(f"Provide a valid {key}")
    return value.strip()


def identifier(data, key, *, empty=False):
    value = data.get(key, "")
    if not isinstance(value, str) or not (ID.fullmatch(value) or empty and not value):
        raise ValueError(f"Invalid {key}")
    return value


class WebServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, store, credentials, *, mode, health=None, model=None):
        super().__init__(address, Handler)
        self.store = store
        self.credentials = credentials
        self.mode = mode
        self.model = model
        self.health = health or (
            lambda: {
                "state": "off",
                "source": "none",
                "drops": 0,
                "reason": "No live collector is configured.",
            }
        )


class Handler(BaseHTTPRequestHandler):
    server_version = "BenX-Sentinel"

    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def log_message(self, *_args):
        pass

    def send(self, body, *, status=200, content="application/json", attachment=False):
        payload = (
            json.dumps(body, ensure_ascii=False).encode()
            if content == "application/json"
            else body
        )
        self.send_response(status)
        self.send_header("Content-Type", content)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        )
        if attachment:
            self.send_header(
                "Content-Disposition", 'attachment; filename="sentinel-incident.json"'
            )
        self.end_headers()
        self.wfile.write(payload)

    def actor(self):
        scheme, _, token = self.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not 30 <= len(token) <= 90:
            return None
        hashed = digest(token)
        return next(
            (
                role
                for role, secret in self.server.credentials.items()
                if hmac.compare_digest(hashed, secret)
            ),
            None,
        )

    def body(self):
        if self.headers.get_content_type() != "application/json":
            raise ValueError("Content-Type must be application/json")
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length <= MAX_BODY:
            raise ValueError("Request body exceeds the accepted size")
        data = json.loads(self.rfile.read(length))
        if not isinstance(data, dict):
            raise ValueError("Expected a JSON object")
        return data

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def route(self, method):
        url = urlsplit(self.path)
        content = {
            "/": ("index.html", "text/html; charset=utf-8"),
            "/style.css": ("style.css", "text/css; charset=utf-8"),
            "/app.js": ("app.js", "text/javascript; charset=utf-8"),
            "/topology.js": ("topology.js", "text/javascript; charset=utf-8"),
            "/geist.woff2": ("geist.woff2", "font/woff2"),
        }
        if method == "GET" and url.path in content:
            file, media_type = content[url.path]
            self.send((WEB / file).read_bytes(), content=media_type)
            return
        if not url.path.startswith("/api/"):
            self.send({"error": "Route not found"}, status=404)
            return
        actor = self.actor()
        if not actor:
            self.send({"error": "A workspace access token is required"}, status=401)
            return
        try:
            query = {
                key: values[-1]
                for key, values in parse_qs(url.query, max_num_fields=15).items()
            }
            results = (
                self.read(url.path, query, actor)
                if method == "GET"
                else self.write(url.path, self.body(), actor)
            )
            self.send(results, attachment=url.path == "/api/export")
        except DeniedError as error:
            self.send({"error": str(error)}, status=403)
        except LookupError as error:
            self.send({"error": str(error)}, status=404)
        except ConflictError as error:
            self.send({"error": str(error)}, status=409)
        except (ValueError, TypeError, OverflowError) as error:
            self.send(
                {
                    "error": str(error)
                    if type(error) is ValueError
                    else "Invalid request"
                },
                status=400,
            )

    @staticmethod
    def require(actor, minimum):
        if ROLES[actor] < ROLES[minimum]:
            raise DeniedError(f"This action requires the {minimum} role")

    def read(self, path, query, actor):
        store = self.server.store
        if path == "/api/session":
            return {
                "role": actor,
                "mode": self.server.mode,
                "demo": {"start": DEMO_START, "end": DEMO_END},
                "version": __version__,
                "health": self.server.health(),
                "model": bool(self.server.model),
            }
        if path == "/api/bookmarks":
            return store.bookmarks(actor)
        mode, start, end, cursor = range_for(query)
        if path == "/api/state":
            return {
                **store.state(mode, start, cursor),
                "range_end": end,
                "health": self.server.health(),
                "cursor": cursor,
                "utc": utc(cursor),
            }
        if path == "/api/rules":
            self.require(actor, "analyst")
            return store.rules(mode)
        if path == "/api/export":
            self.require(actor, "analyst")
            return analysis.export_report(
                store.state(mode, start, cursor),
                identifier(query, "entity", empty=True),
            )
        raise LookupError("Route not found")

    def write(self, path, data, actor):
        self.require(actor, "analyst")
        store = self.server.store
        if path == "/api/transition":
            self.require(actor, "operator")
            return store.transition(
                identifier(data, "rule"),
                identifier(data, "action"),
                actor,
                text_field(data, "reason"),
                identifier(data, "request"),
                data.get("confirm"),
            )
        mode, start, end, cursor = range_for(data)
        if path == "/api/analyst":
            question = data.get("question", "changes")
            if question not in ("changes", "process"):
                raise ValueError("Select a supported investigation question")
            snapshot = store.state(mode, start, cursor)
            summary = analysis.investigate(
                snapshot, identifier(data, "entity", empty=True), question
            )
            if self.server.model and data.get("model") is True:
                summary["model_note"] = self.server.model.suggest(snapshot, summary)
            return summary
        if path == "/api/preview":
            return store.preview(
                identifier(data, "alert"),
                actor,
                int(data.get("duration", 300)),
                start,
                cursor,
                mode,
            )
        if path == "/api/bookmark":
            return {
                "id": store.bookmark(
                    actor, mode, start, cursor, identifier(data, "entity", empty=True)
                )
            }
        if path == "/api/dismiss":
            seconds = int(data.get("suppress_seconds", 0))
            if not 0 <= seconds <= 86400:
                raise ValueError("Suppression must be between 0 and 86400 seconds")
            store.dismiss(
                identifier(data, "alert"), actor, text_field(data, "reason"), seconds
            )
            return {"status": "dismissed"}
        raise LookupError("Route not found")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="Create role credentials")
    init.add_argument("--credentials", type=Path, required=True)
    serve = commands.add_parser("serve", help="Serve the investigation workspace")
    serve.add_argument("--mode", choices=("demo", "live"), default="demo")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--credentials", type=Path)
    serve.add_argument("--collector-socket", type=Path)
    serve.add_argument("--model-endpoint")
    serve.add_argument("--model-name", default="sentinel-local")
    serve.add_argument(
        "--db", type=Path, default=Path("sentinel-data/workspace.sqlite3")
    )
    serve.add_argument(
        "--retention-days", type=int, choices=range(1, 31), default=7, metavar="1–30"
    )
    serve.add_argument("--entropy-threshold", type=float, default=3.85)
    serve.add_argument("--alert-ports", default=",".join(map(str, sorted(PORTS))))
    args = parser.parse_args(argv)
    if args.command == "init":
        for role, token in generate_credentials(args.credentials).items():
            print(f"{role}: {token}")
        return
    if args.credentials is None:
        if args.mode != "demo" or args.host not in ("127.0.0.1", "localhost"):
            parser.error("Configure --credentials for live or non-loopback access")
        tokens = {role: secrets.token_urlsafe(32) for role in ROLES}
        credentials = {role: digest(token) for role, token in tokens.items()}
    else:
        if args.credentials.stat().st_mode & 0o077:
            parser.error("Credentials file must be private (chmod 600)")
        credentials = json.loads(args.credentials.read_text())
        if set(credentials) != set(ROLES) or not all(
            isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value)
            for value in credentials.values()
        ):
            parser.error("Initialize credentials with the init command")
        tokens = {}
    if args.collector_socket and args.mode != "live":
        parser.error("Configure --collector-socket in live mode")
    ports = {int(value) for value in args.alert_ports.split(",") if value}
    if not (0 <= args.entropy_threshold <= 8) or any(
        not 1 <= port <= 65535 for port in ports
    ):
        parser.error("Invalid alert threshold or port")
    try:
        model = (
            LocalModel(args.model_endpoint, args.model_name)
            if args.model_endpoint
            else None
        )
    except ValueError as error:
        parser.error(str(error))
    store = Store(
        args.db,
        retention_days=args.retention_days,
        ports=ports,
        entropy=args.entropy_threshold,
    )
    store.seed()
    stop = threading.Event()

    def maintenance():
        while not stop.wait(1):
            store.prune()

    def interrupt(*_args):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    with ExitStack() as stack:
        receiver = (
            Receiver(args.collector_socket, store) if args.collector_socket else None
        )
        if receiver:
            receiver.start()
            stack.callback(receiver.close)
        server = stack.enter_context(
            WebServer(
                (args.host, args.port),
                store,
                credentials,
                mode=args.mode,
                health=receiver.health if receiver else None,
                model=model,
            )
        )
        threading.Thread(target=maintenance, daemon=True).start()
        url = f"http://{args.host}:{server.server_port}/"
        print(f"BenX Sentinel {__version__} · {url}", flush=True)
        if "operator" in tokens:
            print(
                f"Open this local demo URL: {url}#token={tokens['operator']}",
                flush=True,
            )
        try:
            server.serve_forever(poll_interval=0.25)
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()


if __name__ == "__main__":
    main()
