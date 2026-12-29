# Maintenance approvals and service-account ownership

**Keep every detection visible.** In this synthetic replay, even the strictest approval match covered one malicious case for each benign case. Use owner and ticket information to route an investigation. Do not automatically close, downgrade, delay or suppress a finding based on those fields.

[Study code and calendar](../evaluation/approval_study.py) · [Case-level results](../evaluation/approval-results.json) · [Synthetic corpus](../evaluation/maintenance-service.json) · [Earlier benchmark](maintenance-service-review.md) · [Controls](../tests/test_approval_study.py)

## What changed

Only the offline study, its tests and review artifacts were added in this step. The study calls the existing pipeline and compares every result against the saved [default](../evaluation/maintenance-default.json) and [short-scan](../evaluation/maintenance-review.json) reports. It annotates classified windows after detection, outside the production package. Neither model prompts nor the policy receive ownership or approval data. No allowlist, exemption, severity adjustment or action override was added.

The corpus contains 128 benign and 64 malicious cases. Both modes processed the same 192 cases. Each case counts once, and all classified windows in a case must satisfy the relevant match. Cases with no classification never qualify for a match. A **benign match** is an existing false positive with matching context. A **malicious match** is an existing true positive that would be lost if the match were used to dismiss the case.

| Mode | Context test | Benign matches | Malicious matches | All matched cases |
|---|---|---:|---:|---:|
| Default | Current registration | 28 of 46 | 25 of 37 | 53 |
| Default | Registration and scoped ticket | 15 of 46 | 15 of 37 | 30 |
| Short-scan review | Current registration | 38 of 56 | 33 of 45 | 71 |
| Short-scan review | Registration and scoped ticket | 20 of 56 | 20 of 45 | 40 |

### Where the matches occurred

| Cohort | Mode | Registered benign / malicious | Scoped benign / malicious |
|---|---|---:|---:|
| Maintenance | Default | 13 / 13 | 9 / 9 |
| Maintenance | Short-scan review | 23 / 21 | 14 / 14 |
| Service accounts | Both modes, per run | 15 / 12 | 6 / 6 |

- **Maintenance.** Eight inventory pairs and one post-upgrade probe pair matched in default mode. Short-scan review added five probe pairs. Paired authorized and unauthorized activity had the same observable source, target, ports and timestamps. A registered scanner address cannot authenticate the operator.
- **Service accounts.** Six stale-credential retries and six malicious guessing cases matched the same tickets. The registry identified the owner responsible for follow-up, but could not establish who initiated a login. Six legitimate rotations and six takeovers matched registration alone. The scoped check rejected both because a successful login followed the failures. Multi-account attempts and unattributed sudo activity did not qualify.
- **Previously missed activity.** Context did not create new evidence. All eight stolen-key cases still lacked a classification. Ownership of a service account does not establish key provenance.

## Actual outcomes and hypothetical suppression

| Mode | TP | FP | TN | FN | Recall | Exact classification accuracy |
|---|---:|---:|---:|---:|---:|---:|
| Default, unchanged | 37 | 46 | 82 | 27 | 57.8% | 62.0% |
| Short-scan review, unchanged | 45 | 56 | 72 | 19 | 70.3% | 60.9% |

If every strictly matched alert had been dismissed, default recall would have dropped to **22/64 (34.4%)** and short-scan recall to **25/64 (39.1%)**. These are counterfactual counts only. All 83 default and 101 short-scan classified cases remain visible. No analyst handling-time savings were measured.

## Design and limitations

The [manifest function](../evaluation/approval_study.py) models eight days, 16 daily owner bindings and 32 five-minute tickets. The synthetic calendar was constructed to overlap activity in the existing benchmark. It is an intentionally challenging scenario, not an independent estimate of real authorization rates. The original labels, case identifiers and rationales are unavailable to the matching functions. The calendar was designed with knowledge of the scenario schedule. Forty pairs in the original corpus have identical lines and opposite intent, so the observed 50% malicious share among strict matches must not be generalized to a real SOC.

1. One current binding must match the exact source, destination and, for SSH, a single service account. Packet records use an asset registration without asserting an operator identity. A valid owner must cover the full observed interval.
2. The stronger check requires one non-revoked matching ticket for that owner, endpoint pair, account and activity. It must cover every observed port. Only pure initial SYN activity or single-account SSH failures qualify. SSH failure indicators group several authentication methods. This is not a check of an individual key or credential.
3. The first event may occur at the start. The last must occur strictly before expiry. Missing time, synthetic years, injection alerts, unknown sources and ambiguous identities do not qualify. Scope is evaluated on the classified window, not all surrounding traffic.
4. This synthetic exercise assumes trusted registry and ticket records. It does not establish the authenticity of a real change system. No private logs, identity directories or external ticket services were accessed by the study.

**Next decision.** If adding context to the analyst view, show the owner, ticket reference, expiry and any discrepancies alongside the unchanged finding. Measure review time and missed malicious cases in a blinded exercise with independent job-run or operator attestations before considering changes to queue priority.

## Verification and reproduction

Deterministic offline inference used five auth records, ten packets, 300-second windows and a 1,800-second session lifetime. Both isolated audit chains verified, covering 121 and 142 windows. All 384 case-mode decisions, window counts and abstention counts matched their saved baselines. An independent recount checked the corpus hash, retained alerts, match counts, paired tickets and hypothetical recall.

The 23 scoped tests passed, including exact expiry, partial overlap, revocation, ambiguous ownership, wrong source, account, target, owner, activity and ports. The full Windows suite passed 488 tests with one skip because hard-link creation was unavailable. No live model was used.

Run in PowerShell from the project root. The first command after setting the source path prints the JSON results. The saved report contains case identifiers and ticket references without the raw input lines.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m evaluation.approval_study
.\.venv\Scripts\python.exe -m pytest -W always -q tests/test_approval_study.py
.\.venv\Scripts\python.exe -m pytest -W always -rs
```
