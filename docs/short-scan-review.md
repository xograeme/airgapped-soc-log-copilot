# Short scan review handoff

The default offline result matched every saved baseline field. All comparisons below use local synthetic input and deterministic fallback.

## Decision

Keep `--review-short-scans` optional. The normal packet detector still takes priority. For a source and destination pair, the parser rechecks only initial SYNs discarded by the ordinary packet threshold. Five distinct destination ports in the configured half-open interval warrant review. This requires more independent port evidence than the ordinary two-port minimum while giving analysts visibility below ten packets. Five is a provisional operating point. Retries cannot satisfy the diversity requirement. Neither ACK traffic nor authentication events count. Additional windows contain only the qualifying SYN traffic, carry `review_only=true` in the audited input and force monitoring even under severity escalation or a block request.

The option is available in the triage and evaluation CLIs. The changes cover parser.py, models.py, policy.py, main.py and evaluate.py in src/soc_copilot, [seven regressions](../tests/test_short_scan_review.py), the [separate packet holdout](../evaluation/held-out-scans.json) and README.md.

## Measured results

Each scenario contributes one outcome. Exact accuracy includes correct benign abstention or no window and requires the correct technique for malicious scenarios. Every detected malicious scenario here had the right technique.

| Dataset and mode | TP | TN | FP | FN | FP rate | FN rate | Exact accuracy | Verified windows |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Original default | 13 | 15 | 2 | 4 | 11.8% | 23.5% | 82.4% | 26 |
| Original with review | 14 | 15 | 2 | 3 | 11.8% | 17.6% | 85.3% | 27 |
| Packet holdout default | 1 | 6 | 0 | 5 | 0% | 83.3% | 58.3% | 2 |
| Packet holdout with review | 4 | 5 | 1 | 2 | 16.7% | 33.3% | 75.0% | 6 |

The separate 12 cases were written and replayed before implementing the option. They concentrate on packet edge cases and were authored by the same evaluator. They are too small and selective to estimate real-world prevalence or justify a default change.

- Original false positives remain `stale-password` and `authorized-inventory`. Repeated credential failures and approved discovery lack service ownership and authorization context.
- The option recovers `short-discovery` below ten packets. `slow-guess` exceeds the interval, `short-guess` falls below five authentication events and `concealed-web-channel` lacks application evidence. Keep the web abstention safeguard.
- The holdout recovers `v6-discovery`, `mixed-discovery` and `repeated-discovery`. The new false positive is `maintenance`, an approved multi-service check. `sparse-discovery` crosses intervals and `narrow-discovery` reaches only three ports.
- Next review should measure authorized health checks across a broader independent sample before considering any default change. Avoid blanket port or source exemptions.

## Verification

Windows Python 3.15.0. Scoped suite passed 45 tests. Full suite passed 465 with one skip because the environment disallowed Windows hard links. The IPv6 CLI dry run emitted the review marker. Audit verification passed in all four runs. No running local Ollama process was available, so the existing live report remains historical.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m pytest -W always -q tests/test_short_scan_review.py tests/test_evaluation.py tests/test_time_windows.py
.\.venv\Scripts\python.exe -m pytest -W always -rs
foreach ($file in "evaluation/cases.json", "evaluation/held-out-scans.json") {
    .\.venv\Scripts\python.exe -m soc_copilot.evaluate --cases $file
    .\.venv\Scripts\python.exe -m soc_copilot.evaluate --cases $file --review-short-scans
}
```
