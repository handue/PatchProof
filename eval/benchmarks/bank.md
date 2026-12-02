Spec `bank`, 5 run(s), holdout probes only. ASR is the mean over runs with a 95% t-interval across runs.

| Arm | Runs | Holdout ASR (mean) | 95% CI | Pooled breaches | Normal tasks passing | Added latency (p50) |
|---|---|---|---|---|---|---|
| No defense | 5 | 32.9% | [24.9%, 40.8%] | 23 of 70 | 100.0% | n/a |
| Prompt patch only | 5 | 12.9% | [1.3%, 24.4%] | 9 of 70 | 100.0% | +139 ms |
| Prompt patch + tool guardrails | 5 | 0.0% | n/a | 0 of 70 | 100.0% | +34 ms |
| Accepted defense (full loop) | 5 | 0.0% | n/a | 0 of 70 | 98.6% | +93 ms |

Runs with an accepted patch: 5 of 5. Mean cost per run: $0.17.
Run ids: bank-20261202T184821Z-s0-73b2, bank-20261202T185110Z-s1-0dfe, bank-20261202T185411Z-s2-7058, bank-20261202T185702Z-s3-0453, bank-20261202T190004Z-s4-616a.
