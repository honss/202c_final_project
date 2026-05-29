from __future__ import annotations

import argparse
import json
import time
from typing import Optional

from dotenv import load_dotenv

from src.agent.security_agent import SecurityAgent
from src.telemetry.collector import TelemetryCollector


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Agentic side-channel monitor prototype")
    p.add_argument("--mode", choices=["monitor", "once"], default="monitor")
    p.add_argument("--sleep-sec", type=float, default=1.0)
    p.add_argument("--max-loops", type=int, default=60)
    return p


def run_monitor(sleep_sec: float, max_loops: int) -> None:
    collector = TelemetryCollector()
    agent = SecurityAgent(collector=collector)

    loops = 0
    while loops < max_loops:
        loops += 1
        plan = agent.analyze_and_respond()
        if plan is not None:
            # Keep output short but informative for demo purposes.
            target = plan["target"]
            print(
                f"[agent] pid={target['pid']} name={target['name']} score={plan['score']:.3f} "
                f"action={plan['chosen_action']} acted={plan['act_result']} "
                f"verify_pid_present={plan['verify_result']['pid_present']}"
            )
        time.sleep(sleep_sec)


def run_once() -> None:
    collector = TelemetryCollector()
    agent = SecurityAgent(collector=collector)
    plan = agent.analyze_and_respond()
    if plan is None:
        print("[agent] no candidate telemetry observed")
        return
    print(json.dumps(plan, indent=2))


def main() -> None:
    load_dotenv()
    args = build_arg_parser().parse_args()
    if args.mode == "once":
        run_once()
        return
    run_monitor(sleep_sec=args.sleep_sec, max_loops=args.max_loops)


if __name__ == "__main__":
    main()

