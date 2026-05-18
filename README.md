# Agentic Side-Channel Monitor (Endpoint Demo)

This project demonstrates **agentic AI for endpoint security** by building a small system that:

- **observes** endpoint signals (process behavior + simulated side-channel indicators for the initial prototype)
- **reasons** about whether a process looks like a side-channel probing activity
- **responds** by alerting and (optionally) containing/killing the suspicious process
- **verifies** by re-checking telemetry after a response

## Current prototype (baseline)

The initial scaffold includes:

- A **telemetry collector** that enumerates processes and produces a compact telemetry vector.
- A **security agent** that turns telemetry into a threat score + recommended action.
- A **simulated cache-timing attacker** process you can run to trigger detections.

The initial implementation is designed to be **demo-friendly** on your local machine. Later you can replace the simulated indicators with real signals (e.g., `perf` / eBPF counters on Linux or WSL2).

## Quick start

### 1) Setup

```bash
python -m venv .venv
.venv\\Scripts\\activate
pip install -r requirements.txt
```

### 2) Terminal A: run the simulated attacker

```bash
python -m src.attacks.cache_probe_sim
```

### 3) Terminal B: run the monitor

```bash
python -m src.main --mode monitor
```

You should see the agent:
- identify the attacker process as suspicious
- recommend a response

## Next steps (when you’re ready)

- Replace simulated telemetry with real cache/perf counter signals (Linux/WSL2).
- Add an incident report artifact (JSON) and a simple web/CLI view.
- Add an optional “contain only” mode (priority capping / cgroup-like behavior).

