# Presentation demo run

- **Run ID:** `20260601_041931`
- **LLM configured:** True
- **Model:** `gpt-4o-mini`

## Results

| Scenario | Expected workload | Seen in telemetry? | Agent targeted it? | Target | Score | Action |
|----------|-------------------|--------------------|--------------------|--------|-------|--------|
| 01_baseline | `baseline` | False | False | chrome.exe (pid 368) | 0.082 | contain |
| 02_benign_cpu_matrix | `benign_matrix_sim` | False | False | python.exe (pid 11716) | 0.278 | contain |
| 03_benign_io_heavy | `benign_io_sim` | False | False | MsMpEng.exe (pid 4248) | 0.141 | contain |
| 04_benign_periodic_idle | `benign_periodic_sim` | False | False | Cursor.exe (pid 13672) | 0.076 | contain |
| 05_with_attacker | `cache_probe_sim` | True | True | python.exe (pid 13840) | 0.524 | contain |

## Test workloads

| Marker | Module | Role |
|--------|--------|------|
| `benign_matrix_sim` | `src.benign.cpu_matrix_sim` | Innocent CPU-heavy compute |
| `benign_io_sim` | `src.benign.io_file_sim` | Innocent disk I/O bound |
| `benign_periodic_sim` | `src.benign.periodic_idle_sim` | Periodic but low-intensity |
| `cache_probe_sim` | `src.attacks.cache_probe_sim` | Simulated cache probing |

Each scenario folder has telemetry, agent decision, LLM prompts, and summaries.