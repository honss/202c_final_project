"""Benign high-CPU workload: dense matrix multiply (not probe-like stride access)."""
from __future__ import annotations

import argparse
import random
import time


def run_matrix_workload(duration_sec: int, size: int) -> None:
    deadline = time.time() + duration_sec
    rng = random.Random(42)
    while time.time() < deadline:
        a = [[rng.random() for _ in range(size)] for _ in range(size)]
        b = [[rng.random() for _ in range(size)] for _ in range(size)]
        c = [[0.0] * size for _ in range(size)]
        for i in range(size):
            for j in range(size):
                for k in range(size):
                    c[i][j] += a[i][k] * b[k][j]
        _ = c[0][0]


def main() -> None:
    p = argparse.ArgumentParser(description="Benign CPU-heavy matrix workload (benign_matrix_sim)")
    p.add_argument("--duration-sec", type=int, default=60)
    p.add_argument("--matrix-size", type=int, default=40)
    args = p.parse_args()
    run_matrix_workload(duration_sec=args.duration_sec, size=args.matrix_size)


if __name__ == "__main__":
    main()
