from __future__ import annotations

import argparse
import time


def periodic_cache_probe(
    rounds: int,
    buffer_size_mb: int,
    stride_bytes: int,
    round_ms: int,
    sleep_ms: int,
    duration_sec: int,
) -> None:
    """
    Prototype “cache probing-like” workload (Windows telemetry friendly):
    - Tight CPU loop that repeatedly scans a large memory buffer with a stride.
    - Periodic phases (compute then sleep) to create a regular time pattern
      observable in CPU-percent time series.
    - Not a real Prime+Probe implementation; it produces correlated endpoint
      behavior proxies for the detector.
    """
    buf_len = max(1, buffer_size_mb * 1024 * 1024)
    buf = bytearray(buf_len)
    step = max(1, stride_bytes)

    sink = 0
    deadline = time.time() + duration_sec if duration_sec > 0 else None
    loops_done = 0
    while True:
        if deadline is not None and time.time() >= deadline:
            break
        if deadline is None and loops_done >= rounds:
            break
        loops_done += 1

        round_deadline = time.perf_counter_ns() + int(round_ms * 1_000_000)
        while time.perf_counter_ns() < round_deadline:
            # Regular access pattern (probe-like stride walk).
            for i in range(0, buf_len, step):
                v = buf[i]
                sink ^= v
                buf[i] = (v + 1) & 0xFF
        # Keep Python from optimizing away sink (best-effort).
        if sink == 256:
            sink = 0

        if sleep_ms > 0:
            time.sleep(sleep_ms / 1000.0)


def main() -> None:
    p = argparse.ArgumentParser(description="Simulated cache probing attacker")
    p.add_argument("--rounds", type=int, default=200)
    p.add_argument("--buffer-mb", type=int, default=32)
    p.add_argument("--stride", type=int, default=64)
    p.add_argument("--round-ms", type=int, default=50)
    p.add_argument("--sleep-ms", type=int, default=150)
    p.add_argument(
        "--duration-sec",
        type=int,
        default=0,
        help="If >0, run for this many seconds (overrides --rounds).",
    )
    args = p.parse_args()

    periodic_cache_probe(
        rounds=args.rounds,
        buffer_size_mb=args.buffer_mb,
        stride_bytes=args.stride,
        round_ms=args.round_ms,
        sleep_ms=args.sleep_ms,
        duration_sec=args.duration_sec,
    )

    # Exit naturally; run in terminal A while monitor runs.


if __name__ == "__main__":
    main()

