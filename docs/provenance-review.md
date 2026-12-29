# Operator identity and job-run provenance study

**Use corroboration to guide investigation. Keep every alert visible.** The experiment caught invalid tags, wrong builds, expired sessions, reused runs and unrelated endpoint events. It also accepted two deliberately malicious scenarios with valid evidence. A verified session and an approved job can still be misused.

[Fixture definitions](../evaluation/provenance-fixtures.json) · [Per-trial results](../evaluation/provenance-results.json) · [Offline runner](../evaluation/provenance_study.py) · [Regression tests](../tests/test_provenance_study.py) · [Prior approval study](approval-context-review.md)

## Decision and limits

The production detector, analyst reports, escalation policy and audit schema remain unchanged. This study measures whether synthetic records corroborate an execution. It does not measure a new detection accuracy, actual operator intent or minutes saved. No real identity provider, scheduler, endpoint, credentials or customer data were used.

**The strongest control is the identical-evidence replay.** Each of 15 distinct evidence variants was supplied identically to both members of every matched pair. All stage decisions agreed within every pair. Only the intact variant passed every check. Default mode corroborated 15 of 225 benign trials and 15 of 225 malicious trials. Short-scan mode corroborated 20 of 300 on each side. With equal evidence, verification could not distinguish authorization from misuse.

## Paired stress tests

We replayed the [192 synthetic cases](../evaluation/maintenance-service.json) in both detection modes. Only classified cases matching a scoped ticket entered the provenance experiment. Default mode supplied nine maintenance pairs and six service-account pairs. Short-scan review supplied fourteen maintenance pairs and the same six service-account pairs. Each pair has identical input and opposite intent labels. These are overlapping cohorts.

Each pair ran through twelve scripted comparisons. The table counts trials passing each check. A malicious pass means the evidence also supported a malicious execution. No alert was actually suppressed.

| Check | Default benign / 180 | Default malicious / 180 | Short-scan benign / 240 | Short-scan malicious / 240 |
|---|---:|---:|---:|---:|
| Existing scoped ticket | 180 | 180 | 240 | 240 |
| Operator identity alone | 150 | 135 | 200 | 180 |
| Scheduler provenance alone | 165 | 120 | 220 | 160 |
| Both, linked by operator and session | 135 | 60 | 180 | 80 |
| Linked records plus endpoint evidence | 120 | 30 | 160 | 40 |

The identity and scheduler rows are separate comparisons. Requiring both plus a common session rejected individually valid records from different sessions. Endpoint evidence then rejected unrelated events and run IDs. Missing endpoint evidence also cost one benign trial per pair.

**Do not interpret the difference as general detection performance.** The fixture design assigns eight intact profiles to benign activity and two to malicious activity per pair. Ground truth determines which fault is simulated in this stress test, never the verifier's decision. The resulting 66.7% versus 16.7% corroboration rates reflect that choice. The 840 scripted trials and 1,050 identical-evidence trials are repeated controls, not independent incidents.

### What would go wrong with automatic dismissal?

- In default mode, dismissing all fully corroborated trials would hide 18 malicious maintenance executions and 12 malicious service-account executions. In short-scan mode those counts are 28 and 12.
- Trials 1 and 12 model abuse inside a verified execution and misuse of a compromised but valid session. All records agree. The verifier correctly reports that agreement, which cannot establish benign intent.
- Missing identity, missing scheduler data, missing endpoint evidence and expiry at the last event each prevent corroboration of legitimate work. Lack of confirmation is not proof of an attack.

## Verification model

1. The existing owner and ticket matcher checks observed activity, ports, account, endpoints and time. An offline plan assigns the expected operator, runner, job and build to each scoped ticket. The approved build identifier is a digest of a synthetic release name, not a measured binary.
2. Three simulated issuers authenticate their own records using separate, randomly generated in-memory HMAC-SHA-256 keys. The verifier checks the appropriate issuer tag before using a record. No keys are saved. These issuers share a test process. They simulate separate trust sources, not deployed trust boundaries.
3. Operator evidence must cover the observation interval, be unrevoked and identify the expected operator and a session. The scheduler must cover the interval, identify the planned job, build, ticket, runner, target and account, and supply a run absent from the simulated consumed-run set. The two records must agree on operator and session.
4. The endpoint record binds the runner and run ID to a digest of the synthetic input lines and parsed window. This digest is constructed by the harness. A real collector would have to establish that association independently. Replay state is supplied per trial, not persisted across runs. The verifier receives no labels or scenario IDs.
5. Records are evaluated after offline triage. All 384 case-mode replays retained the saved classifications, window counts, abstentions and monitoring actions. Temporary audit databases verified 121 default and 142 short-scan windows. The study reran with fresh keys and reproduced the saved JSON exactly.

## Reproduce and hand off

Run in PowerShell at the repository root. The runner prints JSON without overwriting saved results.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m evaluation.provenance_study
.\.venv\Scripts\python.exe -m pytest -W always -q tests/test_provenance_study.py
.\.venv\Scripts\python.exe -m pytest -W always -rs
```

Windows Python 3.15.0, pytest 9.2.0. All 48 scoped tests passed. The full suite passed 554 tests with one skip because the sandbox disallowed Windows hard-link creation. No live inference was used.

**Next experiment.** Use a blinded set with independently generated operator and scheduler records, fault rates assigned independently of intent, and endpoint observations collected separately from the verifier. Measure analyst review time and missed malicious cases before considering any change to priority.
