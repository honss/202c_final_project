from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, List, Optional, Tuple

import psutil

from src.telemetry.collector import TelemetryCollector
from src.telemetry.models import ProcessTelemetry

from .llm_decider import llm_choose_action
from .response import respond


class SecurityAgent:
    """
    Prototype “agentic” security loop:
    - Tool-like methods (implemented as Python functions here)
    - Correlates multiple telemetry signals into a threat score
    - Chooses a response policy
    - Re-checks after mitigation

    Later you can replace the deterministic scorer with an LLM-based agent while
    preserving the same tool interface.
    """

    def __init__(
        self,
        collector: TelemetryCollector,
        incident_dir: str = "logs",
        high_threshold: float = 0.60,
        mid_threshold: float = 0.35,
    ) -> None:
        self.collector = collector
        self.incident_dir = incident_dir
        self.high_threshold = high_threshold
        self.mid_threshold = mid_threshold

    def _score_threat(self, t: ProcessTelemetry) -> Tuple[float, str]:
        # Simple weighted scorer for the prototype; you can replace with a more
        # elaborate ruleset or LLM tool calls later.
        cache = t.cache_miss_rate  # 0..1
        rdtsc = t.rdtsc_tight_loop_score  # 0..1
        prime = t.prime_probe_behavior_score  # 0..1
        shm = min(1.0, t.shared_memory_accesses / 300.0)

        # Probe interval: smaller interval => more suspicious.
        # Map interval in [0, 100] to a 0..1 suspicion curve.
        interval_susp = 0.0
        # On Windows we infer periodicity from coarse sampling, so treat
        # larger intervals as still suspicious.
        if t.probe_interval_ms <= 500.0:
            interval_susp = 1.0 - (t.probe_interval_ms / 500.0)

        score = (
            0.34 * cache
            + 0.26 * prime
            + 0.24 * rdtsc
            + 0.10 * shm
            + 0.06 * interval_susp
        )
        reason = (
            f"score={score:.3f} "
            f"(cache_miss_rate={cache:.3f}, prime={prime:.3f}, rdtsc_loop={rdtsc:.3f}, "
            f"shared_mem={shm:.3f}, probe_interval_ms={t.probe_interval_ms:.1f})"
        )
        return score, reason

    def _pick_target(self, telemetry: List[ProcessTelemetry]) -> Optional[ProcessTelemetry]:
        best: Optional[ProcessTelemetry] = None
        best_score = -1.0
        for t in telemetry:
            score, _ = self._score_threat(t)
            if score > best_score:
                best_score = score
                best = t
        return best

    def _choose_action(self, score: float) -> str:
        if score >= self.high_threshold:
            return "kill"
        if score >= self.mid_threshold:
            return "contain"
        return "alert"

    def _inc_path(self) -> str:
        os.makedirs(self.incident_dir, exist_ok=True)
        ts = int(time.time())
        return os.path.join(self.incident_dir, f"incident_{ts}.json")

    def analyze_and_respond(self) -> Optional[Dict[str, Any]]:
        """
        Observe -> Reason -> Act -> Verify (prototype).
        """
        # Keep runtime reasonable on Windows by limiting process scan/ranking.
        telemetry = self.collector.collect(max_processes=5)
        if not telemetry:
            return None

        # Score all candidates so we can explain/debug why a target was chosen.
        scored_candidates: List[Dict[str, Any]] = []
        for t in telemetry:
            score, scoring_reason = self._score_threat(t)
            scored_candidates.append(
                {
                    "pid": t.pid,
                    "name": t.name,
                    "score": score,
                    "scoring_reason": scoring_reason,
                    "probe_interval_ms": t.probe_interval_ms,
                    "cpu_percent": t.cpu_percent,
                    "cache_miss_rate": t.cache_miss_rate,
                    "rdtsc_tight_loop_score": t.rdtsc_tight_loop_score,
                    "prime_probe_behavior_score": t.prime_probe_behavior_score,
                }
            )
        scored_candidates.sort(key=lambda x: x["score"], reverse=True)

        target = self._pick_target(telemetry)
        if target is None:
            return None

        score, scoring_reason = self._score_threat(target)
        rule_action = self._choose_action(score)
        action = rule_action
        decision_source = "rules"
        llm_rationale = ""

        capture_exchange = os.getenv("CAPTURE_LLM_EXCHANGE", "").strip() in ("1", "true", "yes")
        llm_decision = llm_choose_action(
            scored_candidates=scored_candidates,
            default_action=rule_action,
            include_exchange=capture_exchange,
        )
        if llm_decision is not None:
            action = llm_decision["action"]
            if llm_decision.get("fallback"):
                decision_source = "rules_fallback"
            else:
                decision_source = "llm"
            llm_rationale = llm_decision["rationale"]
            if "llm_exchange" in llm_decision:
                agent_plan_exchange = llm_decision["llm_exchange"]
            else:
                agent_plan_exchange = None
        else:
            agent_plan_exchange = None

        pid = target.pid
        cmdline_preview = target.cmdline[:140]

        agent_plan = {
            "event": "agent_decision",
            "timestamp": time.time(),
            "target": {
                "pid": pid,
                "name": target.name,
                "cmdline": cmdline_preview,
            },
            "top_candidates": scored_candidates[:8],
            "telemetry": {
                "cache_miss_rate": target.cache_miss_rate,
                "probe_interval_ms": target.probe_interval_ms,
                "shared_memory_accesses": target.shared_memory_accesses,
                "rdtsc_tight_loop_score": target.rdtsc_tight_loop_score,
                "prime_probe_behavior_score": target.prime_probe_behavior_score,
                "cpu_percent": target.cpu_percent,
            },
            "score": score,
            "scoring_reason": scoring_reason,
            "rule_action": rule_action,
            "chosen_action": action,
            "decision_source": decision_source,
        }
        if llm_rationale:
            agent_plan["llm_rationale"] = llm_rationale
        if agent_plan_exchange is not None:
            agent_plan["llm_exchange"] = agent_plan_exchange

        # Act
        acted = respond(action=action, pid=pid)
        agent_plan["act_result"] = acted

        # Verify (best-effort): re-collect briefly and re-score if still present.
        verify_result: Dict[str, Any] = {"pid_present": False}
        try:
            still_running = psutil.pid_exists(pid)
            verify_result["pid_present"] = bool(still_running)
            if still_running:
                verify_telemetry = self.collector.collect(max_processes=6)
                verify_target = next((t for t in verify_telemetry if t.pid == pid), None)
                if verify_target is not None:
                    verify_score, _ = self._score_threat(verify_target)
                    verify_result["verify_score"] = verify_score
        except Exception:
            # Verification shouldn't fail the whole agent loop.
            pass
        agent_plan["verify_result"] = verify_result

        # Persist an incident artifact for the report/demo.
        try:
            with open(self._inc_path(), "w", encoding="utf-8") as f:
                json.dump(agent_plan, f, indent=2)
        except OSError:
            pass

        return agent_plan

