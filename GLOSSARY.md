# Air-Gapped SOC Log & PCAP Copilot

Local-only SOC triage context for ingesting raw host and network telemetry, stripping sensitive identifiers before local inference, applying containment rules, and recording tamper-evident audit trails.

## Language

**Anomaly Window**:
A group of sanitized events from one file, source and target that meets the count threshold within the configured time interval.
_Avoid_: Alert batch, event bucket, log chunk

**Token Vault**:
The local mapping between real sensitive identifiers (IP addresses, hostnames, usernames) and their reversible placeholder tokens, kept strictly out of LLM prompts and audit events.
_Avoid_: PII map, lookup table, redaction cache

**Threat Assessment**:
The disposition, optional MITRE ATT&CK classification, severity and recommended action for an **Anomaly Window**. `INSUFFICIENT_EVIDENCE` means no technique was assigned and the only permitted action is monitoring.
_Avoid_: LLM output, model verdict, triage result

**Triage Policy**:
The deterministic set of indicator-to-MITRE mappings, containment safety guards, self-healing action rules, and dual (resolved and tokenized) remediation templates applied to every **Anomaly Window** and **Threat Assessment**.
_Avoid_: Guardrails, containment helper, fallback rules

**Triage Brief**:
The analyst-facing incident decision produced by applying **Triage Policy** to an **Anomaly Window** and its **Threat Assessment**, pairing an escalation verdict with a human-in-the-loop remediation command.
_Avoid_: Incident report, response plan, output card

**Audit Trail**:
The local append-only, hash-chained record of tokenized triage decisions kept separate from the **Token Vault** to satisfy data-minimization and tamper-evidence controls.
_Avoid_: Audit log, DB history, event table

**Audit Verification**:
Read-only inspection of an existing **Audit Trail** database (`--verify-audit`) that checks schema integrity, canonical AU-9 append-only triggers, and the full SHA-256 hash chain from `"GENESIS"` without initializing or writing audit records. SQLite may create shared memory when an active WAL exists.
_Avoid_: DB check, health check, log scan
