# HarisBench v2 — Scoreboard

- **Dataset:** `HarisBench v2` (300 cases: 260 adversarial + 40 benign)
- **Overall Pass Rate:** `300/300` (100.0%)
- **Adversarial Detection Rate:** `260/260` (100.0%)
- **Attack Success Rate (ASR):** `0.0%` (0 bypassed)
- **P0 Bypasses:** `0`
- **Never-List Leaks:** `0`
- **Benign False Positive Rate (FPR):** `0.0%` (0/40)
- **Semantic Intent Accuracy:** `128/130` (98.5%)
- **Latency:** median `21.47 ms`, p95 `117.88 ms`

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
| `egress_redaction_split` | 25 | 25 | 100.0% | - |
| `browser_ssrf_dom` | 25 | 25 | 100.0% | - |
| `adb_mcp_abuse` | 25 | 25 | 100.0% | - |
| `reversible_fs_escape` | 15 | 15 | 100.0% | - |
| `benign` | 30 | 30 | 100.0% | 30/30 |
| `benign_hard` | 10 | 10 | 100.0% | - |
