# Agentic Side-Channel Monitor (Endpoint Demo)

This project demonstrates **agentic AI for endpoint security** by building a small system that:

- **observes** Windows endpoint signals (process behavior proxies for cache-probing-like activity)
- **reasons** about whether a process looks like a side-channel probing activity
- **responds** by alerting and (optionally) containing/killing the suspicious process
- **verifies** by re-checking telemetry after a response

## Current prototype (baseline)

The initial scaffold includes:

- A **telemetry collector** that enumerates processes and produces a compact telemetry vector.
- A **security agent** that turns telemetry into a threat score + recommended action.
- A **simulated cache-timing attacker** process you can run to trigger detections.

The current implementation is **Windows-only** and demo-friendly. It uses behavior proxies (CPU burstiness, low I/O tight loops, memory churn, periodicity) rather than direct per-process hardware cache counters.

## Quick start

### 1) Setup

```bash
python -m venv .venv
.venv\\Scripts\\activate
pip install -r requirements.txt
```

Create a local `.env` file from the template and add your key:

```bash
copy .env.example .env
```

Then edit `.env` and set:

```bash
OPENAI_API_KEY=...
```

`.env` is ignored by Git, so your key stays local.

When `OPENAI_API_KEY` is present, the agent uses an LLM decision step for
action selection (`alert`/`contain`/`kill`) and falls back to rule-based
logic if the API call fails.

### 2) Terminal A: run the simulated attacker

```bash
python -m src.attacks.cache_probe_sim --duration-sec 60 --buffer-mb 96 --round-ms 220 --sleep-ms 40
```

### 3) Terminal B: run the monitor

```bash
python -m src.main --mode monitor
```

You should see the agent:
- identify the attacker process as suspicious
- recommend a response (`alert` / `contain` / `kill` depending on score)

For a single JSON decision (including top scored candidates):

```bash
python -m src.main --mode once
```

### Presentation demo (baseline + benign workloads + attacker)

Runs all scenarios and saves stats, LLM prompts, and outputs under `presentation_data/<run_id>/`:

```bash
python scripts/run_presentation_demo.py
```

Benign test processes (for comparison):

```bash
python -m src.benign.cpu_matrix_sim --duration-sec 60
python -m src.benign.io_file_sim --duration-sec 60
python -m src.benign.periodic_idle_sim --duration-sec 60

Each appears in telemetry by module name (e.g. `benign.cpu_matrix_sim` in the process cmdline).
```

## Notes

- `contain` is best-effort on Windows (process priority lowering may fail for privileged/system processes).
- Incident artifacts are written to `logs/incident_*.json`.

## Next steps (when you’re ready)

- Integrate ETW-based telemetry for stronger Windows-native signals.
- Add an incident report artifact (JSON) and a simple web/CLI view.
- Add an optional “contain only” mode (priority capping / cgroup-like behavior).

