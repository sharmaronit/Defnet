# Patch-ranking benchmark: CVSS vs simulation (rule-based / GNN)

Generated 2026-12-02T00:31:38.555089+00:00. Seeds [11, 42, 73], 2000 held-out episodes per measurement, 150 paired episodes per candidate patch. Random attacker; detection probability 0.2, 2 attempts per target.

Numbers are attack-success reduction in percentage points (mean ± std across seeds) after applying each method's top-k patches. Higher is better.

> Ground truth is the rule-based simulator, so the rule-based ranking is scored on its own model. The GNN column shows how well the learned world model's rankings transfer.

## Scenario A: every CVE can be patched

### small_office_10n (baseline attack success 28.5%)

| k | cvss | cvss_critical_first | rule_based | gnn | random |
|---|---|---|---|---|---|
| 1 | 3.5 ± 0.2 | 28.5 ± 1.4 | 28.5 ± 1.4 | 28.5 ± 1.4 | 1.2 ± 2.1 |
| 3 | 11.3 ± 0.4 | 28.5 ± 1.4 | 28.5 ± 1.4 | 28.5 ± 1.4 | 10.2 ± 14.6 |
| 5 | 11.3 ± 0.4 | 28.5 ± 1.4 | 28.5 ± 1.4 | 28.5 ± 1.4 | 13.7 ± 11.7 |

### enterprise_20n (baseline attack success 8.2%)

| k | cvss | cvss_critical_first | rule_based | gnn | random |
|---|---|---|---|---|---|
| 1 | 2.9 ± 0.3 | 8.2 ± 0.4 | 8.2 ± 0.4 | 8.2 ± 0.4 | 1.1 ± 1.5 |
| 3 | 3.0 ± 0.3 | 8.2 ± 0.4 | 8.2 ± 0.4 | 8.2 ± 0.4 | 5.2 ± 0.6 |
| 5 | 8.2 ± 0.4 | 8.2 ± 0.4 | 8.2 ± 0.4 | 8.2 ± 0.4 | 5.2 ± 0.6 |

### cloud_hybrid_30n (baseline attack success 8.7%)

| k | cvss | cvss_critical_first | rule_based | gnn | random |
|---|---|---|---|---|---|
| 1 | 0.0 ± 0.1 | 2.5 ± 0.3 | 5.5 ± 0.4 | 5.5 ± 0.4 | 1.0 ± 1.8 |
| 3 | 3.2 ± 0.3 | 8.7 ± 0.6 | 8.7 ± 0.6 | 7.7 ± 2.2 | 2.4 ± 2.3 |
| 5 | 8.7 ± 0.6 | 8.7 ± 0.6 | 8.7 ± 0.6 | 8.7 ± 0.6 | 5.5 ± 1.1 |

## Scenario B: critical assets cannot be patched (find the bottleneck)

### small_office_10n (baseline attack success 28.5%)

| k | cvss | cvss_critical_first | rule_based | gnn | random |
|---|---|---|---|---|---|
| 1 | 3.5 ± 0.2 | 3.5 ± 0.2 | 4.9 ± 0.5 | 4.9 ± 0.5 | 1.2 ± 2.1 |
| 3 | 11.3 ± 0.4 | 11.3 ± 0.4 | 11.3 ± 0.4 | 10.9 ± 1.1 | 1.2 ± 2.1 |
| 5 | 11.3 ± 0.4 | 11.3 ± 0.4 | 11.3 ± 0.4 | 11.3 ± 0.4 | 4.9 ± 4.7 |

### enterprise_20n (baseline attack success 8.2%)

| k | cvss | cvss_critical_first | rule_based | gnn | random |
|---|---|---|---|---|---|
| 1 | 2.9 ± 0.3 | 2.9 ± 0.3 | 5.2 ± 0.4 | 5.2 ± 0.4 | 1.1 ± 1.5 |
| 3 | 3.0 ± 0.3 | 3.0 ± 0.3 | 7.2 ± 2.1 | 7.2 ± 2.1 | 5.2 ± 0.6 |
| 5 | 8.2 ± 0.4 | 8.2 ± 0.4 | 8.2 ± 0.4 | 8.2 ± 0.4 | 5.2 ± 0.6 |

### cloud_hybrid_30n (baseline attack success 8.7%)

| k | cvss | cvss_critical_first | rule_based | gnn | random |
|---|---|---|---|---|---|
| 1 | 0.0 ± 0.1 | 0.0 ± 0.1 | 5.5 ± 0.4 | 5.5 ± 0.4 | 1.0 ± 1.8 |
| 3 | 3.2 ± 0.3 | 3.2 ± 0.3 | 8.7 ± 0.6 | 7.7 ± 2.2 | 1.7 ± 1.1 |
| 5 | 8.7 ± 0.6 | 8.7 ± 0.6 | 8.7 ± 0.6 | 8.7 ± 0.6 | 3.5 ± 0.9 |
