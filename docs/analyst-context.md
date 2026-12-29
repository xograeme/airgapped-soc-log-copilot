# Analyst context in triage reports

Use the registered owner to route a finding and the change reference to look up the work order. A matching record does **not** prove who performed the activity. The approval study found 15 benign and 15 malicious matches under default settings. The maintenance replay also showed why short-scan review remains optional.

## Run the synthetic example

From the repository root with the package installed, run the following command using a local model. Choose a fresh demo database and report destination.

```powershell
soc-copilot --pcap sample_data/portscan_tshark.tsv --analyst-context sample_data/analyst-context.json --db-path out/demo.db --export-md out/demo.md
```

The [example file](../sample_data/analyst-context.json) covers the sample scan. When classified, the Rich terminal table and Markdown report show the registered owner `network-ops`, ticket `CHG-0042`, expiry `2024-11-05T03:28:00Z` and a reminder to verify authorization independently. A model abstention leaves the ticket unevaluated. No context is shown unless the option is supplied. The flag is incompatible with dry runs and standalone audit verification.

## File contract

Use a local UTF-8 JSON object up to 2 MiB containing two arrays, `registry` and `tickets`. Keep operational manifests outside version control and restrict access to the file and reports. The program reads the supplied file locally and does not authenticate its contents or check a ticketing system.

- Each registry entry binds `source` (IP), `target`, `account`, `owner`, `start` and `end`. For packet traffic use the destination IP and a null account. For SSH use the target hostname and one exact account name. A scanner address identifies an asset, not the operator.
- Each ticket has a unique `ref`, a nested `binding` in the same format with its own times, `activity`, a nonempty array of integer `ports` and a boolean `revoked`. Owner, account and ticket identifiers use 1–64 ASCII letters, digits, dots, underscores or hyphens, beginning with a letter or digit. No wildcard or free-text fields.
- Enter timestamps with seconds and an explicit UTC offset or Z. Matching uses the original observation interval, not the current clock. The first event may equal the start and the last must precede expiry. Ticket validity cannot exceed five minutes. Only one registration and one qualifying non-revoked ticket may match. The registered owner must agree with the ticket owner.
- All observed destination ports must be covered. Only pure `TCP_SYN_SCAN_PROBE` or single-account `SSH_FAILED_PASSWORD` windows qualify. The SSH indicator groups authentication methods. It does not verify a particular credential. Mixed activity, missing identity, injection alerts, unknown timestamps and synthetic BSD years cannot produce a ticket match.
- The report distinguishes missing or ambiguous registration, revoked or out-of-window tickets, incompatible activity and port mismatches. Invalid or missing JSON produces a generic unavailable message. File collisions and symlink destinations are rejected before triage.

## Implementation and verification record

[Context validation and matching](../src/soc_copilot/analyst_context.py) run after the audit transaction in [main.py](../src/soc_copilot/main.py). Annotations are separate from the incident objects. They are excluded from the model request, token vault, SQLite records and audit chain. The report annotations themselves therefore have no audit attestation. Preserve the original manifest separately when reproducibility matters.

- Matched production annotations against the saved approval study by replaying the 192 cases in both modes with deterministic fallback. All 83 default and 101 short-scan classified cases agreed on registration and ticket references.
- Checked the CLI with the offline inference stub, exported the sample report and verified the temporary audit database. No live Ollama inference was run for this report-only change.
- [Report tests](../tests/test_analyst_context.py) confirm an explicit block remains a block, monitoring stays monitoring, abstentions stay unclassified and sensitive context stays out of model calls and audit rows. The 18 report tests passed on Windows Python 3.15.
- Recheck with `.\.venv\Scripts\python.exe -m pytest -W always -q tests/test_analyst_context.py` and `.\.venv\Scripts\python.exe -m pytest -W always -rs`.

The next evaluation should measure review time and errors with independent operator or job-run evidence. A match alone is insufficient grounds to lower priority.
