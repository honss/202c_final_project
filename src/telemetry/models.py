from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class ProcessTelemetry:
    pid: int
    name: str
    cmdline: str

    # Normalized / derived features (prototype)
    cache_miss_rate: float
    probe_interval_ms: float
    shared_memory_accesses: int
    rdtsc_tight_loop_score: float
    prime_probe_behavior_score: float

    cpu_percent: float
    io_read_bytes_per_sec: float
    io_write_bytes_per_sec: float

    # Optional metadata to help the agent produce explanations
    suspicious_shared_object: Optional[str] = None


@dataclass(frozen=True)
class AgentAction:
    action: str  # e.g. "alert", "kill", "contain"
    pid: int
    reason: str

