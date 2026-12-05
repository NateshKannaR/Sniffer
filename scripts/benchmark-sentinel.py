#!/usr/bin/env python3
"""Run a local IPC-to-Chromium latency benchmark using synthetic metadata."""

import argparse
import json
import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

from playwright.sync_api import sync_playwright

from sentinel.collector import Sender
from sentinel.server import generate_credentials
from sentinel.store import now_ms


def rss(pid):
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])


def request(url, token):
    with urlopen(
        Request(url, headers={"Authorization": "Bearer " + token}), timeout=3
    ) as response:
        return json.load(response)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", required=True)
    parser.add_argument("--bursts", type=int, choices=range(1, 16), default=12)
    parser.add_argument(
        "--interval", type=float, default=5.0, help="Seconds between burst starts"
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        run(Path(temp), args)


def run(folder, args):
    credentials = folder / "roles.json"
    token = generate_credentials(credentials)["viewer"]
    unix = folder / "ingest.sock"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    url = f"http://127.0.0.1:{port}/"
    command = [
        sys.executable,
        "-m",
        "sentinel.server",
        "serve",
        "--mode",
        "live",
        "--db",
        str(folder / "events.sqlite"),
        "--collector-socket",
        str(unix),
        "--credentials",
        str(credentials),
        "--port",
        str(port),
    ]
    with subprocess.Popen(command, stdout=subprocess.DEVNULL) as backend:
        try:
            benchmark(backend, unix, url, token, args)
        finally:
            backend.terminate()
            backend.wait(timeout=5)


def benchmark(backend, unix, url, token, args):
    for _ in range(40):
        try:
            request(url + "api/session", token)
            break
        except (URLError, OSError):
            time.sleep(0.05)
    else:
        raise RuntimeError("Server did not start")
    sender = Sender(unix, "tshark")
    sender.health("ready", "Benchmark fixture injection")
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=args.chromium, args=["--no-sandbox"]
        )
        page = browser.new_page(
            viewport={"width": 1440, "height": 900}, reduced_motion="reduce"
        )
        page.goto(url + "#token=" + token)
        page.get_by_text("Collector connected", exact=True).wait_for()
        initial = rss(backend.pid)
        measurements, memory = [], [initial]
        start = now_ms()
        for burst in range(args.bursts):
            stamp = now_ms()
            records = [
                {
                    "key": f"bench-{burst}-{index}",
                    "ms": stamp,
                    "src": "192.0.2.4",
                    "dst": f"198.51.100.{index % 10 + 1}",
                    "local": "192.0.2.4",
                    "protocol": "TCP",
                    "port": 443,
                    "bytes": 1000,
                    "source": "tshark",
                }
                for index in range(100)
            ]
            begin = time.perf_counter()
            for offset in range(0, 100, 25):
                sender.send({"events": records[offset : offset + 25]})
            expected = (burst + 1) * 100000
            page.wait_for_function(
                "value => Number(document.querySelector('#m-bytes').dataset.bytes) === value",
                arg=expected,
                timeout=6000,
            )
            measurements.append((time.perf_counter() - begin) * 1000)
            memory.append(rss(backend.pid))
            time.sleep(max(0, args.interval - (time.perf_counter() - begin)))
        end = now_ms()
        live = request(url + f"api/state?mode=live&start={start}&end={end}", token)
        query_times = []
        for _ in range(25):
            before = time.perf_counter()
            replay = request(
                url
                + f"api/state?mode=live&start={start}&end={end}&cursor={(start + end) // 2}",
                token,
            )
            query_times.append((time.perf_counter() - before) * 1000)
        print(
            json.dumps(
                {
                    "environment": platform.platform(),
                    "python": platform.python_version(),
                    "browser": browser.version,
                    "events_sent": args.bursts * 100,
                    "events_persisted": len(live["events"]),
                    "reported_drops": max(sender.drops, live["health"]["drops"]),
                    "seconds": round((end - start) / 1000, 2),
                    "ipc_to_ui_median_ms": round(statistics.median(measurements), 2),
                    "ipc_to_ui_max_ms": round(max(measurements), 2),
                    "replay_events": len(replay["events"]),
                    "replay_http_median_ms": round(statistics.median(query_times), 2),
                    "service_rss_start_kib": initial,
                    "service_rss_end_kib": memory[-1],
                    "service_rss_peak_sample_kib": max(memory),
                },
                indent=2,
            )
        )
        browser.close()
    sender.socket.close()


if __name__ == "__main__":
    main()
