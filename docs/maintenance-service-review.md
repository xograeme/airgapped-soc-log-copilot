# Authorized maintenance and service accounts

**Recommendation: keep short-scan review opt-in.** It caught eight more malicious scenarios at the cost of ten new false positives and 21 additional windows. All new alerts were monitor-only. The extra detections may justify the review workload during a focused investigation. The results do not justify enabling it by default.

## Offline results

[192 synthetic cases](../evaluation/maintenance-service.json) · [Default decisions](../evaluation/maintenance-default.json) · [Short-scan decisions](../evaluation/maintenance-review.json)

| Cohort and mode | TP | FP | TN | FN | FP rate | FN rate | Exact accuracy |
|---|---:|---:|---:|---:|---:|---:|---:|
| All, default | 37 | 46 | 82 | 27 | 35.9% | 42.2% | 62.0% |
| All, short scans | 45 | 56 | 72 | 19 | 43.8% | 29.7% | 60.9% |
| Maintenance, default | 19 | 19 | 45 | 13 | 29.7% | 40.6% | 66.7% |
| Maintenance, short scans | 27 | 29 | 35 | 5 | 45.3% | 15.6% | 64.6% |
| Service accounts, either mode | 18 | 27 | 37 | 14 | 42.2% | 43.8% | 57.3% |

Recall rose from 57.8% to 70.3%. Precision was 44.6% in both modes after rounding. The detector assigned the correct primary ATT&CK ID in every detected malicious case. Counting all malicious cases, including misses, technique accuracy was 37/64 and 45/64 respectively.

**Decision rule.** Each case contributes one decision regardless of how many windows qualify. Any final supported technique counts as detection. No window or only abstentions count as no detection. Exact accuracy requires the labelled technique alone for a malicious case and no technique for a benign case. A false positive here is a classification requiring review. It does not imply a containment action. Rates use 128 benign and 64 malicious cases overall, split evenly between the two cohorts.

## Findings

- **Maintenance.** All eight approved inventories and six of eight authorized diagnostic captures triggered in both modes. The ten new false positives came from five post-upgrade checks, four periodic checks and one repeat check. The eight new true positives came from five unapproved checks and three discovery cases mixed with established traffic. The remaining five maintenance misses were two short checks, one interleaved scan and two brief captures. None generated a qualifying window.
- **Service accounts.** All 96 decisions were identical across modes. False positives came from seven rollout failures, six stale credentials, six successful rotations following failures, five sudo permission changes and three retry schedules. Six malicious cases were below threshold. All eight stolen-key scenarios produced successful logins without corroborating failures and correctly triggered abstention under the current evidence policy. They count as misses against the scenario owner's ground truth.
- **Workload.** Verified windows rose from 121 to 142. Eighteen case decisions changed, all from negative to positive. Window totals and case counts differ because a case can contain multiple bursts.

## What the records can establish

The corpus uses 24 scenario families with eight variants each, varying IP version, timing, volume, identities, endpoints and port diversity. The maintenance cohort includes network checks and host capture activity. The service cohort includes job authentication and sudo activity. No case IDs or complete record sequences overlap the earlier 34-case or 12-case corpora. The new fixtures were fixed before replay. No thresholds, labels or production code changed during this evaluation.

There are **152 distinct input sequences**. Forty pairs deliberately share exactly the same lines under opposite labels. They cover probes, inventory, diagnostic capture, stale credentials versus guessing, and rotation versus compromise. Authorization exists only in the scenario rationale. The detector made identical decisions within all 40 pairs, so it can get at most one case per pair right from these records alone. Removing all pairs as a sensitivity check leaves 112 cases. Exact accuracy still fell from 79/112 (70.5%) to 77/112 (68.8%) with short-scan review.

These are independently constructed synthetic scenarios, with repeated templates and a deliberately high concentration of difficult cases. They are neither an external validation dataset nor a representative sample of operational traffic. The earlier 34-case accuracy is not directly comparable.

**Next test.** Add synthetic, independently supplied change approvals scoped to operator, host, activity and expiry. Test matching, expired, missing and wrong-host approvals against the paired cases. Evaluate job ownership, rotation times and key provenance separately. Preserve the underlying evidence and avoid blanket service-account exemptions.

## Family breakdown

Numbers are classified cases out of eight for each ID prefix. They are false positives for benign rows and true positives for malicious rows. The linked JSON reports retain every prediction, window count and abstention.

| Case prefix | Ground truth | Default | Short scans |
|---|---|---:|---:|
| `maint-probes` | Benign | 1 | 6 |
| `maint-inventory` | Benign | 8 | 8 |
| `maint-capture` | Benign | 6 | 6 |
| `maint-fanout` | Benign | 0 | 0 |
| `maint-reconnect` | Benign | 0 | 0 |
| `maint-scheduled` | Benign | 0 | 4 |
| `maint-established` | Benign | 0 | 0 |
| `maint-recheck` | Benign | 4 | 5 |
| `maint-unapproved` | T1046 | 1 | 6 |
| `maint-rogue-inventory` | T1046 | 8 | 8 |
| `maint-rogue-capture` | T1040 | 6 | 6 |
| `maint-interleaved` | T1046 | 4 | 7 |
| `svc-renew` | Benign | 0 | 0 |
| `svc-stale` | Benign | 6 | 6 |
| `svc-rotation` | Benign | 6 | 6 |
| `svc-rollout` | Benign | 7 | 7 |
| `svc-backoff` | Benign | 3 | 3 |
| `svc-workers` | Benign | 0 | 0 |
| `svc-permissions` | Benign | 5 | 5 |
| `svc-failover` | Benign | 0 | 0 |
| `svc-guesses` | T1110.001 | 6 | 6 |
| `svc-takeover` | T1078 | 6 | 6 |
| `svc-spray` | T1110.003 | 6 | 6 |
| `svc-stolen-key` | T1078 | 0 | 0 |

## Verification and handoff

- Used deterministic fallback, five auth events, ten packets, 300-second windows and a 1,800-second session lifetime. Only the review flag varied. Each run verified its isolated temporary audit database. No local Ollama process was running, so these results cover offline behavior only.
- Replayed all 384 case-mode combinations separately through the parser and fallback classifier. Checked IDs, input overlap, matching labels and predictions, scenario counts, abstentions, outcomes, accuracy, precision and both error rates. Confirmed all 21 extra windows had the review-only flag.
- Corpus SHA-256 after LF normalization is `3034e7c97c1503d0f7ff38ebc108f4ffa38116fa245f05b140eabb695d7d779c`.
- Windows Python 3.15.0 and pytest 9.2.0 yielded **465 passed, one skipped**. The sandbox disallowed the Windows hard-link test.

Run from the repository root in PowerShell. Both evaluation commands print JSON. Use `--output` with a new path to save a separate replay.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m soc_copilot.evaluate --cases evaluation/maintenance-service.json
.\.venv\Scripts\python.exe -m soc_copilot.evaluate --cases evaluation/maintenance-service.json --review-short-scans
.\.venv\Scripts\python.exe -m pytest -W always -rs
```
