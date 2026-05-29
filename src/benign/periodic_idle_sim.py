"""Benign periodic workload: light CPU bursts with long sleeps (not memory probing)."""
from __future__ import annotations

import argparse
import time


def run_periodic_idle(duration_sec: int, burst_ms: int, sleep_ms: int) -> None:
    deadline = time.time() + duration_sec
    sink = 0
    while time.time() < deadline:
        burst_deadline = time.perf_counter_ns() + int(burst_ms * 1_000_000)
        while time.perf_counter_ns() < burst_deadline:
            sink = (sink + 1) % 10_000
        time.sleep(sleep_ms / 1000.0)


def main() -> None:
    p = argparse.ArgumentParser(description="Benign periodic idle workload (benign_periodic_sim)")
    p.add_argument("--duration-sec", type=int, default=60)
    p.add_argument("--burst-ms", type=int, default=30)
    p.add_argument("--sleep-ms", type=int, default=400)
    args = p.parse_args()
    run_periodic_idle(
        duration_sec=args.duration_sec,
        burst_ms=args.burst_ms,
        sleep_ms=args.sleep_ms,
    )


if __name__ == "__main__":
    main()
