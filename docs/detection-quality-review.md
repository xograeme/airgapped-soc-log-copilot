# Detection Quality Evaluation Review

Review log for the labelled detection-quality evaluation suite (`src/soc_copilot/evaluate.py`, `evaluation/cases.json`, `evaluation/offline-baseline.json`, `evaluation/live-baseline.json`) built on top of `c3c4039` plus local time-window, evidence-abstention, and AU-9 audit hardening changes. No production detector heuristics were altered to inflate scores.

## 1. Corpus Design & Ground Truth

[`evaluation/cases.json`](../evaluation/cases.json) (`SHA-256: 089c4e8cb82a2ed39c283baef7ebf5c57b278301a0ac34ed1f5429bb6b44c5f1`) contains **34 labelled synthetic scenarios** using RFC 5737, RFC 1918, RFC 3849 (`2001:db8::/32`), and RFC 4193 (`fd00::/8`) addresses:

- **Class balance:** 17 benign (`expected: null`), 17 malicious (all 8 allowlisted MITRE ATT&CK techniques covered).
- **Source split:** 23 `auth_log` (10 benign, 13 malicious) and 11 `pcap_flow` (7 benign, 4 malicious).
- **Coverage:** ISO-8601 and BSD syslog timestamps, IPv4 and dual-stack 8-column IPv6 TSVs, multi-window bursts (`ipv6-repeat`), prompt-injection-bearing SSH spray (`spray-with-injection`), `keyboard-interactive/pam` invalid-user brute force (`keyboard-interactive-invalid`), authenticated SSH + `sudo` escalation (`ssh-then-sudo-escalation`), kernel promiscuous mode (`kernel-promisc-sniffing`), benign `sudo`/syslog/IPv6 noise, and deliberate observability-limit and threshold-boundary cases (`stale-password`, `authorized-inventory`, `concealed-web-channel`, `slow-guess`, `short-guess`, `short-discovery`).
- **Isolation:** Each evaluation run replays raw telemetry only (never passing `id`, `label`, `expected`, or `reason` into `AnomalyWindow`) against an isolated temporary SQLite database whose schema, 6 AU-9 triggers, and SHA-256 hash chain are verified before returning results.

## 2. Measured Detection & Classification Accuracy (Default Settings)

Default settings: `window_seconds=300`, `session_ttl_seconds=1800`, `auth_threshold=5`, `pcap_threshold=10`.

| Metric | Offline Deterministic Fallback (`offline-baseline.json`) | Live Local `llama3.1:latest` (`live-baseline.json`) | Notes |
| :--- | ---: | ---: | :--- |
| **Total Cases (Benign / Malicious)** | 34 (17 / 17) | 34 (17 / 17) | Identical corpus SHA-256 |
| **Verified Audit Windows** | 26 / 26 | 26 / 26 | 0 degraded live windows |
| **True Positives (TP)** | 13 | 13 | 100% live/offline parity |
| **False Positives (FP)** | 2 | 2 | `stale-password`, `authorized-inventory` |
| **True Negatives (TN)** | 15 | 15 | Includes 8 benign abstentions |
| **False Negatives (FN)** | 4 | 4 | `slow-guess`, `short-guess`, `short-discovery`, `concealed-web-channel` |
| **Precision** | 86.7% (13/15) | 86.7% (13/15) | `TP / (TP + FP)` |
| **Recall (TPR)** | 76.5% (13/17) | 76.5% (13/17) | `TP / (TP + FN)` |
| **False Positive Rate (FPR)** | 11.8% (2/17) | 11.8% (2/17) | `FP / (FP + TN)` |
| **False Negative Rate (FNR)** | 23.5% (4/17) | 23.5% (4/17) | `FN / (TP + FN)` |
| **Detection Accuracy** | 82.4% (28/34) | 82.4% (28/34) | `(TP + TN) / 34` |
| **Exact Classification Accuracy** | 82.4% (28/34) | 82.4% (28/34) | `(exact technique matches + TN) / 34` |
| **Technique Accuracy (Malicious)** | 76.5% (13/17) | 76.5% (13/17) | 0 cross-technique misclassifications |

### Breakdown by Telemetry Source (Offline & Live Identical)

| Source | Cases (B/M) | TP | FP | TN | FN | Precision | Recall | FPR | FNR | Classification Accuracy |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `auth_log` | 23 (10 / 13) | 11 | 1 | 9 | 2 | 91.7% | 84.6% | 10.0% | 15.4% | 87.0% |
| `pcap_flow` | 11 (7 / 4) | 2 | 1 | 6 | 2 | 66.7% | 50.0% | 14.3% | 50.0% | 72.7% |

### Breakdown by MITRE ATT&CK Technique (Offline & Live Identical)

| Technique | Expected Cases | TP | FP | FN | Precision | Recall |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `T1040` (Network Sniffing) | 2 | 2 | 0 | 0 | 100.0% | 100.0% |
| `T1046` (Network Service Discovery) | 3 | 2 | 1 | 1 | 66.7% | 66.7% |
| `T1071.001` (Web Protocols C2) | 1 | 0 | 0 | 1 | N/A | 0.0% |
| `T1078` (Valid Accounts) | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| `T1078.003` (Local Accounts) | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| `T1110.001` (Password Guessing) | 5 | 3 | 1 | 2 | 75.0% | 60.0% |
| `T1110.003` (Password Spraying) | 2 | 2 | 0 | 0 | 100.0% | 100.0% |
| `T1548.003` (Sudo & Sudo Caching) | 2 | 2 | 0 | 0 | 100.0% | 100.0% |

All 13 detected malicious cases predicted the exact expected MITRE technique (zero cross-technique confusions in `confusion`). Every benign scenario without an allowlist ambiguity either dropped below threshold or abstained cleanly (`INSUFFICIENT_EVIDENCE`).

## 3. Root-Cause Analysis of Every False Positive & False Negative

| Case ID | Type | Source | Expected -> Predicted | Root Cause | Mitigation Path |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `stale-password` | FP | `auth_log` | `NONE` -> `T1110.001` | 5 failed SSH logins in 4s from a service account after password rotation; indistinguishable from password guessing in raw `auth.log`. | Operator asset/service allowlist or change-window suppression. |
| `authorized-inventory` | FP | `pcap_flow` | `NONE` -> `T1046` | 10 TCP SYNs across 10 ports from an approved scanner; identical packet headers to unauthorized port scanning. | Scanner-IP allowlist outside the parser. |
| `slow-guess` | FN | `auth_log` | `T1110.001` -> `NONE` | 5 failures spaced 5m01s apart (20m04s span) exceed the default 300s window. | Increase `--window-seconds` (see Section 4). |
| `short-guess` | FN | `auth_log` | `T1110.001` -> `NONE` | 4 deliberate guesses fall below default `auth_threshold=5`. | Lower `--threshold` (trades off FP on `expired-login`). |
| `short-discovery` | FN | `pcap_flow` | `T1046` -> `NONE` | 6 SYN probes fall below default `pcap_threshold=10`. | Lower `--threshold` for PCAP sweeps. |
| `concealed-web-channel` | FN | `pcap_flow` | `T1071.001` -> `NONE` | 10 HTTPS ACK packets on port 443 carry no TLS SNI, JA3, or payload metadata; policy intentionally abstains (`INSUFFICIENT_EVIDENCE`) so benign `web-acks` does not false-alarm. | Requires HTTP/TLS/DNS telemetry beyond TCP SYN/ACK headers. |

## 4. Measured Threshold & Time-Window Experiments (Offline)

| Configuration | TP | FP | TN | FN | Precision | Recall | FPR | FNR | Classification Accuracy | Key Shifts vs Default |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| Default (`auth=5, pcap=10, win=300s`) | 13 | 2 | 15 | 4 | 86.7% | 76.5% | 11.8% | 23.5% | 82.4% | Baseline |
| `--threshold 4` (`auth=4, pcap=4, win=300s`) | 15 | 3 | 14 | 2 | 83.3% | 88.2% | 17.6% | 11.8% | 85.3% | Catches `short-guess` & `short-discovery`; adds FP on `expired-login` |
| `--threshold 6` (`auth=6, pcap=6, win=300s`) | 10 | 1 | 16 | 7 | 90.9% | 58.8% | 5.9% | 41.2% | 76.5% | Drops `stale-password` FP; misses 5-event `sudo-abuse`, `capture`, `ipv6-repeat`, `kernel-promisc-sniffing` |
| `--window-seconds 1500` (`auth=5, pcap=10`) | 14 | 2 | 15 | 3 | 87.5% | 82.4% | 11.8% | 17.6% | 85.3% | Catches `slow-guess` with zero additional FPs |

## 5. Reproduction & Verification Record

```powershell
# Offline evaluation (matches evaluation/offline-baseline.json byte-for-byte)
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -B -m soc_copilot.evaluate --output evaluation/offline-baseline.json

# Live local Ollama evaluation (requires running local Ollama with llama3.1:latest)
.\.venv\Scripts\python.exe -B -m soc_copilot.evaluate --live --output evaluation/live-baseline.json

# Full pytest verification
.\.venv\Scripts\python.exe -W always -m pytest -v -ra -W always
```

- **Offline baseline:** [`evaluation/offline-baseline.json`](../evaluation/offline-baseline.json) (26 verified audit windows, `EXACT_MATCH=True`).
- **Live baseline:** [`evaluation/live-baseline.json`](../evaluation/live-baseline.json) (`llama3.1:latest`, 26 verified audit windows, 0 degraded inferences, 4m45s wall time).
- **Test suite:** 458 passed, 1 skipped (Windows sandbox hard-link creation in `tests/test_review_regressions.py:83`), 0 failed, 0 warnings.
