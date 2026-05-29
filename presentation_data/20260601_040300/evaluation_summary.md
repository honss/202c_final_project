# Presentation demo run

- **Run ID:** `20260601_040300`
- **LLM configured:** True
- **Model:** `gpt-4o-mini`

## Results

| Scenario | Target | Score | Action | Source | Detected attacker? |
|----------|--------|-------|--------|--------|--------------------|
| baseline | chrome.exe (pid 13784) | 0.111 | contain | llm | False |
| with_attacker_run1 | python.exe (pid 12692) | 0.523 | contain | llm | True |
| with_attacker_run2 | python.exe (pid 12692) | 0.525 | contain | llm | True |

## Artifact folders

- `01_baseline/` — no attacker
- `02_with_attacker_run1/`, `03_with_attacker_run2/` — attacker active

Each folder contains: `telemetry_snapshot.json`, `agent_decision.json`,
`llm_prompts.json`, `llm_exchange.json` (if API succeeded), and summaries.