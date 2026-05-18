from __future__ import annotations

import argparse
import os
import time
from typing import List


def cpu_heavy_probe(iterations: int, buffer_size_mb: int, stride: int) -> None:
    # Prototype “probe”: tight loop with timing measurements and regular
    # access strides. This does not implement a real cache side-channel
    # extraction yet; it gives us a process we can correlate in telemetry.
    buf_len = (buffer_size_mb * 1024 * 1024) // 8
    buf: List[int] = [0] * int(max(buf_len, 1))

    stride_idx = max(1, stride // 8)

    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        s = 0
        # Regular access pattern.
        for i in range(0, len(buf), stride_idx):
            s ^= buf[i]
            buf[i] = (buf[i] + 1) & 0xFFFFFFFF
        _ = s
        t1 = time.perf_counter_ns()
        _ = t1 - t0


def main() -> None:
    p = argparse.ArgumentParser(description="Simulated cache probing attacker")
    p.add_argument("--iterations", type=int, default=10_000)
    p.add_argument("--buffer-mb", type=int, default=32)
    p.add_argument("--stride", type=int, default=64)
    args = p.parse_args()

    # Make the process name obvious for the collector heuristics.
    # (On many OSes the command line is what we can observe reliably.)
    os.environ["SIMULATED_ATTACKER"] = "cache_probe_sim"

    cpu_heavy_probe(
        iterations=args.iterations,
        buffer_size_mb=args.buffer_mb,
        stride=args.stride,
    )

    # Exit naturally; run in terminal A while monitor runs.


if __name__ == "__main__":
    main()

