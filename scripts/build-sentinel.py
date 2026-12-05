#!/usr/bin/env python3
"""Build a deterministic Linux tarball with the app, collector, and docs."""

import argparse
import gzip
import io
import tarfile
from pathlib import Path

from sentinel import __version__

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = b"""#!/bin/sh
set -eu
app_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
export PYTHONPATH="$app_dir${PYTHONPATH:+:$PYTHONPATH}"
if [ "${1:-}" = collect ]; then
    shift
    exec python3 -m sentinel.collector "$@"
fi
exec python3 -m sentinel.server "$@"
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(exist_ok=True, parents=True)
    name = f"benx-sentinel-{__version__}"
    destination = args.out / (name + ".tar.gz")
    files = [
        ROOT / filename
        for filename in (
            "README.md",
            "LICENSE",
            "CITATION.cff",
            "prototype/packet_engine.py",
            "prototype/blue_team_engine.py",
            "docs/GRAPHIDS.md",
            "docs/PROTOTYPE-AUDIT.md",
            "docs/BENCHMARK.md",
            "figures/full_pipeline.png",
        )
    ]
    files.extend(
        path
        for path in (ROOT / "sentinel").rglob("*")
        if path.is_file() and "__pycache__" not in path.parts
    )
    with (
        destination.open("wb") as output,
        gzip.GzipFile(fileobj=output, filename="", mode="wb", mtime=0) as zipped,
        tarfile.open(fileobj=zipped, mode="w", format=tarfile.USTAR_FORMAT) as archive,
    ):
        for file in sorted(files):
            write(
                archive,
                name + "/" + file.relative_to(ROOT).as_posix(),
                file.read_bytes(),
                0o644,
            )
        write(archive, name + "/bin/benx-sentinel", LAUNCHER, 0o755)
    print(destination)


def write(archive, path, data, mode):
    info = tarfile.TarInfo(path)
    info.size = len(data)
    info.mode = mode
    archive.addfile(info, io.BytesIO(data))


if __name__ == "__main__":
    main()
