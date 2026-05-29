"""
Run baseline, benign test workloads, and attacker scenarios; save presentation artifacts.

Outputs under presentation_data/<run_id>/ with per-scenario telemetry, agent decisions, and LLM prompts.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from dotenv import load_dotenv

import psutil

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.agent.llm_decider import build_llm_prompts
from src.agent.security_agent import SecurityAgent
from src.telemetry.collector import TelemetryCollector

# (scenario folder name, cmdline marker to detect, subprocess args or None for baseline)
WorkloadSpec = Tuple[str, str, Optional[List[str]]]

WORKLOADS: List[WorkloadSpec] = [
    ("01_baseline", "baseline", None),
    (
        "02_benign_cpu_matrix",
        "benign.cpu_matrix_sim",
        [
            sys.executable,
            "-m",
            "src.benign.cpu_matrix_sim",
            "--duration-sec",
            "70",
            "--matrix-size",
            "44",
        ],
    ),
    (
        "03_benign_io_heavy",
        "benign.io_file_sim",
        [
            sys.executable,
            "-m",
            "src.benign.io_file_sim",
            "--duration-sec",
            "70",
            "--chunk-mb",
            "12",
        ],
    ),
    (
        "04_benign_periodic_idle",
        "benign.periodic_idle_sim",
        [
            sys.executable,
            "-m",
            "src.benign.periodic_idle_sim",
            "--duration-sec",
            "70",
            "--burst-ms",
            "25",
            "--sleep-ms",
            "350",
        ],
    ),
    (
        "05_with_attacker",
        "cache_probe_sim",
        [
            sys.executable,
            "-m",
            "src.attacks.cache_probe_sim",
            "--duration-sec",
            "70",
            "--buffer-mb",
            "96",
            "--stride",
            "64",
            "--round-ms",
            "220",
            "--sleep-ms",
            "40",
        ],
    ),
]


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def _telemetry_to_dict(telemetry: List[Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for t in telemetry:
        out.append(
            {
                "pid": t.pid,
                "name": t.name,
                "cmdline": t.cmdline[:200],
                "cache_miss_rate": t.cache_miss_rate,
                "probe_interval_ms": t.probe_interval_ms,
                "shared_memory_accesses": t.shared_memory_accesses,
                "rdtsc_tight_loop_score": t.rdtsc_tight_loop_score,
                "prime_probe_behavior_score": t.prime_probe_behavior_score,
                "cpu_percent": t.cpu_percent,
                "io_read_bytes_per_sec": t.io_read_bytes_per_sec,
                "io_write_bytes_per_sec": t.io_write_bytes_per_sec,
                "suspicious_shared_object": t.suspicious_shared_object,
            }
        )
    return out


def _find_marker_in_telemetry(
    telemetry: List[Dict[str, Any]], marker: str
) -> Optional[Dict[str, Any]]:
    if marker == "baseline":
        return None
    for row in telemetry:
        if marker in (row.get("cmdline") or ""):
            return row
    return None


def run_scenario(
    name: str,
    out_dir: Path,
    collector: TelemetryCollector,
    agent: SecurityAgent,
    workload_marker: str,
    is_attacker_expected: bool = False,
) -> Dict[str, Any]:
    scenario_dir = out_dir / name
    scenario_dir.mkdir(parents=True, exist_ok=True)

    telemetry = collector.collect(max_processes=10)
    telemetry_dicts = _telemetry_to_dict(telemetry)
    _write_json(scenario_dir / "telemetry_snapshot.json", telemetry_dicts)

    workload_row = _find_marker_in_telemetry(telemetry_dicts, workload_marker)
    if workload_row is not None:
        _write_json(scenario_dir / "workload_process_stats.json", workload_row)

    plan = agent.analyze_and_respond()
    if plan is None:
        summary = {"scenario": name, "workload_marker": workload_marker, "status": "no_telemetry"}
        _write_json(scenario_dir / "agent_decision.json", summary)
        return summary

    _write_json(scenario_dir / "agent_decision.json", plan)

    rule_action = plan.get("rule_action", "alert")
    top_candidates = plan.get("top_candidates", [])
    prompts = build_llm_prompts(top_candidates, rule_action)
    _write_json(scenario_dir / "llm_prompts.json", prompts)

    if "llm_exchange" in plan:
        _write_json(scenario_dir / "llm_exchange.json", plan["llm_exchange"])
        with (scenario_dir / "llm_system_prompt.txt").open("w", encoding="utf-8") as f:
            f.write(plan["llm_exchange"]["request"]["system_prompt"])
        with (scenario_dir / "llm_user_prompt.json").open("w", encoding="utf-8") as f:
            json.dump(plan["llm_exchange"]["request"]["user_prompt"], f, indent=2)
        with (scenario_dir / "llm_response_raw.txt").open("w", encoding="utf-8") as f:
            f.write(str(plan["llm_exchange"].get("response_raw", "")))

    target = plan["target"]
    target_cmd = target.get("cmdline") or ""
    agent_targeted_workload = workload_marker in target_cmd if workload_marker != "baseline" else False
    attacker_hit = "cache_probe_sim" in target_cmd

    workload_score = None
    if workload_row is not None:
        for c in top_candidates:
            if c.get("pid") == workload_row.get("pid"):
                workload_score = c.get("score")
                break

    summary = {
        "scenario": name,
        "workload_marker": workload_marker,
        "expected_attacker": is_attacker_expected,
        "workload_seen_in_telemetry": workload_row is not None,
        "workload_process_stats": workload_row,
        "workload_score_in_candidates": workload_score,
        "target_pid": target["pid"],
        "target_name": target["name"],
        "target_cmdline": target_cmd,
        "agent_targeted_expected_workload": agent_targeted_workload,
        "score": plan.get("score"),
        "rule_action": plan.get("rule_action"),
        "chosen_action": plan.get("chosen_action"),
        "decision_source": plan.get("decision_source"),
        "act_result": plan.get("act_result"),
        "verify_pid_present": plan.get("verify_result", {}).get("pid_present"),
        "verify_score": plan.get("verify_result", {}).get("verify_score"),
        "detected_simulated_attacker": attacker_hit,
        "llm_rationale": plan.get("llm_rationale"),
    }
    _write_json(scenario_dir / "scenario_summary.json", summary)

    lines = [
        f"Scenario: {name}",
        f"Expected workload marker: {workload_marker}",
        f"Workload visible in telemetry: {summary['workload_seen_in_telemetry']}",
        f"Agent targeted expected workload: {agent_targeted_workload}",
        f"Target: pid={summary['target_pid']} name={summary['target_name']}",
        f"Score: {summary['score']}",
        f"Workload score (if in candidates): {workload_score}",
        f"Rule action: {summary['rule_action']} -> Chosen: {summary['chosen_action']} ({summary['decision_source']})",
        f"Detected cache_probe_sim as target: {attacker_hit}",
    ]
    if summary.get("llm_rationale"):
        lines.append(f"LLM rationale: {summary['llm_rationale']}")
    (scenario_dir / "scenario_summary.txt").write_text("\n".join(lines), encoding="utf-8")

    return summary


def _wait_for_workload_marker(marker: str, timeout_sec: float = 20.0) -> bool:
    """Wait until a process with the workload marker appears in cmdline."""
    if marker == "baseline":
        return True
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        for p in psutil.process_iter(attrs=["pid", "name"]):
            try:
                parts = p.cmdline()
                cmdline = " ".join(parts) if parts else ""
                if marker in cmdline:
                    return True
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue
        time.sleep(0.5)
    return False


def _stop_process(proc: Optional[subprocess.Popen]) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def main() -> None:
    load_dotenv(ROOT / ".env")
    os.environ["CAPTURE_LLM_EXCHANGE"] = "1"

    run_id = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out_dir = ROOT / "presentation_data" / run_id
    out_dir.mkdir(parents=True, exist_ok=True)

    meta = {
        "run_id": run_id,
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "platform": sys.platform,
        "openai_model": os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
        "llm_configured": bool(os.getenv("OPENAI_API_KEY", "").strip()),
        "workloads": [
            {"folder": name, "marker": marker, "module": (cmd[2] if cmd else None)}
            for name, marker, cmd in WORKLOADS
        ],
    }
    _write_json(out_dir / "run_metadata.json", meta)

    collector = TelemetryCollector()
    agent = SecurityAgent(collector=collector, incident_dir=str(out_dir / "incidents"))

    print(f"[demo] Saving artifacts to {out_dir}")

    results: Dict[str, Dict[str, Any]] = {}
    proc: Optional[subprocess.Popen] = None

    for folder, marker, cmd in WORKLOADS:
        _stop_process(proc)
        proc = None

        if cmd is not None:
            print(f"[demo] Starting workload: {marker}")
            proc = subprocess.Popen(cmd, cwd=str(ROOT))
            ready = _wait_for_workload_marker(marker, timeout_sec=25.0)
            print(f"[demo] Workload ready ({marker}): {ready}")
            # Warm up collector history (CPU % + periodicity need samples).
            time.sleep(4.0)

        print(f"[demo] Scenario: {folder}")
        is_attacker = marker == "cache_probe_sim"
        results[folder] = run_scenario(
            folder,
            out_dir,
            collector,
            agent,
            workload_marker=marker,
            is_attacker_expected=is_attacker,
        )
        time.sleep(1.0)

    _stop_process(proc)

    evaluation = {
        "run_id": run_id,
        "scenarios": results,
        "notes": [
            "Benign workloads: cpu_matrix (high CPU), io_file (high I/O), periodic_idle (low burst CPU).",
            "Attacker: cache_probe_sim (probe-like stride + periodic bursts).",
            "Telemetry uses Windows behavior proxies; LLM selects response action.",
        ],
    }
    _write_json(out_dir / "evaluation_summary.json", evaluation)

    md_lines = [
        "# Presentation demo run",
        "",
        f"- **Run ID:** `{run_id}`",
        f"- **LLM configured:** {meta['llm_configured']}",
        f"- **Model:** `{meta['openai_model']}`",
        "",
        "## Results",
        "",
        "| Scenario | Expected workload | Seen in telemetry? | Agent targeted it? | Target | Score | Action |",
        "|----------|-------------------|--------------------|--------------------|--------|-------|--------|",
    ]
    for key, row in results.items():
        if row.get("status") == "no_telemetry":
            md_lines.append(f"| {key} | {row.get('workload_marker')} | — | — | — | — | — |")
            continue
        md_lines.append(
            f"| {key} | `{row.get('workload_marker')}` | {row.get('workload_seen_in_telemetry')} | "
            f"{row.get('agent_targeted_expected_workload')} | "
            f"{row.get('target_name')} (pid {row.get('target_pid')}) | "
            f"{row.get('score', 0):.3f} | {row.get('chosen_action')} |"
        )
    md_lines.extend(
        [
            "",
            "## Test workloads",
            "",
            "| Marker | Module | Role |",
            "|--------|--------|------|",
            "| `benign.cpu_matrix_sim` | `src.benign.cpu_matrix_sim` | Innocent CPU-heavy compute |",
            "| `benign.io_file_sim` | `src.benign.io_file_sim` | Innocent disk I/O bound |",
            "| `benign.periodic_idle_sim` | `src.benign.periodic_idle_sim` | Periodic but low-intensity |",
            "| `cache_probe_sim` | `src.attacks.cache_probe_sim` | Simulated cache probing |",
            "",
            "Each scenario folder has telemetry, agent decision, LLM prompts, and summaries.",
        ]
    )
    (out_dir / "evaluation_summary.md").write_text("\n".join(md_lines), encoding="utf-8")

    print(f"[demo] Done. Artifacts: {out_dir}")
    print(f"[demo] Summary: {out_dir / 'evaluation_summary.md'}")


if __name__ == "__main__":
    main()
