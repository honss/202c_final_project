"""Benign I/O-heavy workload: repeated file read/write (high disk, lower CPU)."""
from __future__ import annotations

import argparse
import os
import tempfile
import time


def run_io_workload(duration_sec: int, chunk_mb: int) -> None:
    chunk = os.urandom(max(1, chunk_mb) * 1024 * 1024)
    deadline = time.time() + duration_sec
    with tempfile.TemporaryDirectory(prefix="benign_io_sim_") as tmp:
        path = os.path.join(tmp, "scratch.bin")
        while time.time() < deadline:
            with open(path, "wb") as f:
                f.write(chunk)
            with open(path, "rb") as f:
                _ = f.read()


def main() -> None:
    p = argparse.ArgumentParser(description="Benign I/O-heavy workload (benign_io_sim)")
    p.add_argument("--duration-sec", type=int, default=60)
    p.add_argument("--chunk-mb", type=int, default=8)
    args = p.parse_args()
    run_io_workload(duration_sec=args.duration_sec, chunk_mb=args.chunk_mb)


if __name__ == "__main__":
    main()
