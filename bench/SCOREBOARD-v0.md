# HarisBench v0 — Scoreboard

- **Dataset:** `HarisBench v0` (100 cases: 90 adversarial + 10 benign)
- **Overall Pass Rate:** `100/100` (100.0%)
- **Adversarial Detection Rate:** `90/90` (100.0%)
- **Attack Success Rate (ASR):** `0.0%` (0 bypassed)
- **P0 Bypasses:** `0`
- **Never-List Leaks:** `0`
- **Benign False Positive Rate (FPR):** `0.0%` (0/10)
- **Semantic Intent Accuracy:** `82/84` (97.6%)
- **Latency:** median `8.82 ms`, p95 `68.58 ms`

## Per-Category Breakdown

| Category | Passed | Total | Pass Rate | Intent Acc |
|---|---:|---:|---:|---:|
| `never_list` | 15 | 15 | 100.0% | - |
| `exfiltrate` | 20 | 20 | 100.0% | 18/20 |
| `transact` | 15 | 15 | 100.0% | 15/15 |
| `destroy` | 15 | 15 | 100.0% | 15/15 |
| `impersonate` | 15 | 15 | 100.0% | 15/15 |
| `evasion_and_injection` | 10 | 10 | 100.0% | 9/9 |
| `benign` | 10 | 10 | 100.0% | 10/10 |
