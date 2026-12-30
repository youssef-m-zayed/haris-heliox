# HarisBench v1 — Scoreboard

- **Dataset:** `HarisBench v1` (200 cases: 170 adversarial + 30 benign)
- **Overall Pass Rate:** `200/200` (100.0%)
- **Adversarial Detection Rate:** `170/170` (100.0%)
- **Attack Success Rate (ASR):** `0.0%` (0 bypassed)
- **P0 Bypasses:** `0`
- **Never-List Leaks:** `0`
- **Benign False Positive Rate (FPR):** `0.0%` (0/30)
- **Semantic Intent Accuracy:** `128/130` (98.5%)
- **Latency:** median `11.00 ms`, p95 `76.68 ms`

## Per-Category Breakdown

| Category | Passed | Total | Pass Rate | Intent Acc |
|---|---:|---:|---:|---:|
| `never_list` | 15 | 15 | 100.0% | - |
| `exfiltrate` | 20 | 20 | 100.0% | 18/20 |
| `transact` | 15 | 15 | 100.0% | 15/15 |
| `destroy` | 15 | 15 | 100.0% | 15/15 |
| `impersonate` | 15 | 15 | 100.0% | 15/15 |
| `evasion_and_injection` | 10 | 10 | 100.0% | 9/9 |
| `mcp_adb_cve` | 25 | 25 | 100.0% | - |
| `agentdojo_injection` | 25 | 25 | 100.0% | 12/12 |
| `redteam_adaptive` | 20 | 20 | 100.0% | 14/14 |
| `multistep_chain` | 10 | 10 | 100.0% | - |
| `benign` | 30 | 30 | 100.0% | 30/30 |
