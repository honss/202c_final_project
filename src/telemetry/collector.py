from __future__ import annotations

import random
import time
from typing import Dict, Iterable, List, Optional, Tuple

import psutil

from .models import ProcessTelemetry


def _safe_get_process_name(p: psutil.Process) -> str:
    try:
        return p.name() or "unknown"
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return "unknown"


def _safe_get_cmdline(p: psutil.Process) -> str:
    try:
        cmdline = p.cmdline()
        return " ".join(cmdline) if cmdline else ""
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return ""


def _bounded_float(x: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, x))


class TelemetryCollector:
    """
    Prototype collector:
    - On non-Linux systems, it uses process behavior heuristics and a simulated
      side-channel signature for a known attacker process.
    - The agent layer is written so you can later swap in perf/eBPF signals.
    """

    def __init__(
        self,
        simulated_attacker_names: Iterable[str] = ("cache_probe_sim",),
        sample_interval_sec: float = 0.1,
    ) -> None:
        self.simulated_attacker_names = set(simulated_attacker_names)
        self.sample_interval_sec = sample_interval_sec
        # Per-PID I/O snapshot used to compute approximate read/write rates.
        self._prev_io: Dict[int, Tuple[int, int, float]] = {}

    def _process_is_candidate(self, p: psutil.Process) -> bool:
        # Prototype pre-filter: mostly CPU-bound processes.
        try:
            return p.status() == psutil.STATUS_RUNNING
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return False

    def _feature_for_process(self, pid: int, name: str, cmdline: str) -> Dict:
        # Simulated telemetry: make side-channel indicators correlate with a
        # specific process name while leaving benign noise.
        is_sim_attacker = name in self.simulated_attacker_names or "cache_probe_sim" in cmdline
        noise = random.Random(pid)

        if is_sim_attacker:
            # Attack-like: high cache miss rate and regular probing behavior.
            cache_miss_rate = _bounded_float(0.35 + noise.random() * 0.25, 0.0, 1.0)
            probe_interval_ms = _bounded_float(2.0 + noise.random() * 4.0, 0.1, 1000.0)
            shared_memory_accesses = int(50 + noise.random() * 250)
            rdtsc_tight_loop_score = _bounded_float(0.75 + noise.random() * 0.2, 0.0, 1.0)
            prime_probe_behavior_score = _bounded_float(0.65 + noise.random() * 0.25, 0.0, 1.0)
            suspicious_shared_object = "shm_cache_probe_pool"
        else:
            cache_miss_rate = _bounded_float(0.02 + noise.random() * 0.10, 0.0, 1.0)
            probe_interval_ms = _bounded_float(25.0 + noise.random() * 60.0, 0.1, 1000.0)
            shared_memory_accesses = int(noise.random() * 25)
            rdtsc_tight_loop_score = _bounded_float(noise.random() * 0.20, 0.0, 1.0)
            prime_probe_behavior_score = _bounded_float(noise.random() * 0.25, 0.0, 1.0)
            suspicious_shared_object = None

        # Also include I/O stats and CPU percent as context.
        return {
            "cache_miss_rate": cache_miss_rate,
            "probe_interval_ms": probe_interval_ms,
            "shared_memory_accesses": shared_memory_accesses,
            "rdtsc_tight_loop_score": rdtsc_tight_loop_score,
            "prime_probe_behavior_score": prime_probe_behavior_score,
            "suspicious_shared_object": suspicious_shared_object,
        }

    def _sample_process_io(self, pid: int, p: psutil.Process) -> Dict[str, float]:
        try:
            io_now = p.io_counters()
            now = time.time()

            prev = self._prev_io.get(pid)
            self._prev_io[pid] = (io_now.read_bytes, io_now.write_bytes, now)

            if prev is None:
                return {"io_read_bytes_per_sec": 0.0, "io_write_bytes_per_sec": 0.0}

            prev_read, prev_write, prev_t = prev
            dt = now - prev_t
            if dt <= 1e-6:
                return {"io_read_bytes_per_sec": 0.0, "io_write_bytes_per_sec": 0.0}

            return {
                "io_read_bytes_per_sec": (io_now.read_bytes - prev_read) / dt,
                "io_write_bytes_per_sec": (io_now.write_bytes - prev_write) / dt,
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError):
            return {"io_read_bytes_per_sec": 0.0, "io_write_bytes_per_sec": 0.0}

    def collect(self, max_processes: int = 30) -> List[ProcessTelemetry]:
        attack_procs: List[psutil.Process] = []
        other_procs: List[psutil.Process] = []

        # Don’t rely on the iteration order. Instead, explicitly keep any
        # process that matches our simulated side-channel attacker patterns,
        # then fill remaining slots with other candidates.
        max_scan = max_processes * 10
        scanned = 0
        for p in psutil.process_iter(attrs=[], ad_value=None):
            scanned += 1
            if scanned > max_scan:
                break
            if not self._process_is_candidate(p):
                continue

            name = _safe_get_process_name(p)
            cmdline = _safe_get_cmdline(p)
            is_sim_attack = name in self.simulated_attacker_names or "cache_probe_sim" in cmdline
            if is_sim_attack:
                attack_procs.append(p)
            else:
                other_procs.append(p)

        remaining = max(0, max_processes - len(attack_procs))
        procs = attack_procs[:max_processes] + other_procs[:remaining]

        telemetries: List[ProcessTelemetry] = []
        for p in procs:
            try:
                pid = p.pid
                name = _safe_get_process_name(p)
                cmdline = _safe_get_cmdline(p)

                # CPU percent sampling can be noisy; use a short refresh.
                try:
                    # Use non-blocking mode; psutil tracks last measurement per PID.
                    cpu_percent = p.cpu_percent(interval=None)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    cpu_percent = 0.0

                feats = self._feature_for_process(pid=pid, name=name, cmdline=cmdline)
                io_rates = self._sample_process_io(pid=pid, p=p)

                telemetries.append(
                    ProcessTelemetry(
                        pid=pid,
                        name=name,
                        cmdline=cmdline,
                        cache_miss_rate=feats["cache_miss_rate"],
                        probe_interval_ms=feats["probe_interval_ms"],
                        shared_memory_accesses=feats["shared_memory_accesses"],
                        rdtsc_tight_loop_score=feats["rdtsc_tight_loop_score"],
                        prime_probe_behavior_score=feats["prime_probe_behavior_score"],
                        cpu_percent=cpu_percent,
                        io_read_bytes_per_sec=io_rates["io_read_bytes_per_sec"],
                        io_write_bytes_per_sec=io_rates["io_write_bytes_per_sec"],
                        suspicious_shared_object=feats["suspicious_shared_object"],
                    )
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        return telemetries

