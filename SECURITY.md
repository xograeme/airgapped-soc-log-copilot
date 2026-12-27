# Security Policy

## Supported Versions

Security fixes are maintained for the current release branch:

| Version | Supported |
| :--- | :--- |
| `1.0.x` | Yes |
| `< 1.0` | No |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately using GitHub's **Private Vulnerability Reporting** feature:

1. Open the repository's **Security** tab on GitHub.
2. Select **Advisories** and click **Report a vulnerability**.

**Do not open a public GitHub Issue for security vulnerabilities.**

**Do not attach sensitive operational data**—including real `auth.log` files, `.pcap`/`.tsv` captures, `soc_audit.db` (which contains the local `token_vault`), or exported `--export-md` triage reports containing de-tokenized values. Reproduce issues strictly with synthetic RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 1918 (`10.0.0.0/8`), RFC 3849 (`2001:db8::/32`), or RFC 4193 ULA (`fd00::/8`) test data.

Helpful details to include in a report:
- Affected module or file path and Python / OS version
- Minimal synthetic input that reproduces the issue
- Expected vs. observed behavior and security impact (e.g., air-gap egress bypass, PII leakage into LLM prompts or `audit_events`, prompt-injection/fence escape, or audit-chain tampering)

## Threat Model & Security Boundaries

This tool is designed as an air-gapped, human-in-the-loop (HITL) SOC triage copilot aligned with CCCS `ITSP.80.101` and `ITSP.10.033 / ITSG-33` (`AU-2`, `AU-3`, `AU-6`, `AU-9`, `SI-4`, `SI-12`):

- **Air-Gap & Loopback Enforcement (`src/soc_copilot/core/config.py`, `src/soc_copilot/core/llm_client.py`, `src/soc_copilot/parser.py`):**
  - `OLLAMA_HOST` is strictly restricted to loopback hosts (`127.0.0.1`, `localhost`, `::1`) over lowercase `http`/`https` with valid ports and no embedded credentials, paths, queries, fragments, or control characters.
  - `LocalLLMClient` disables proxy environment variables and HTTP redirects (`trust_env=False`, `follow_redirects=False`). Also disable cloud features on the Ollama daemon and enforce isolation at the host or network boundary.
  - `tshark` PCAP extraction runs with `-n` (no DNS resolution), `shell=False`, and explicit dual-stack fields (`ip.src`/`ip.dst` and `ipv6.src`/`ipv6.dst`).
- **Pre-Inference Sanitization & `OWASP LLM01` Defense (`src/soc_copilot/core/sanitizer.py`, `src/soc_copilot/core/llm_client.py`):**
  - Tokenizes IPv4/IPv6 addresses (including IPv4-mapped, zone-scoped, and private/loopback 6to4), usernames, and syslog hostnames and redacts Luhn-verified Canadian SINs prior to prompt construction.
  - Strips ANSI/CSI/OSC (7-bit and 8-bit C1)/DCS/ISO-2022/control/format characters, neutralizes raw-line token spoofing, and scans NFKC + combining-mark-stripped + homoglyph-folded shadow copies for prompt/shell injection markers.
  - Sanitizes untrusted JSON values (including `Cc`/`Mn` tag-evasion characters) before `ensure_ascii=True` serialization and fences telemetry inside `<untrusted_telemetry>` with linear $O(L)$ tag/comment/CDATA neutralization.
- **Deterministic Remediation & Audit Integrity (`src/soc_copilot/models.py`, `src/soc_copilot/policy.py`, `src/soc_copilot/main.py`, `src/soc_copilot/core/db_logger.py`):**
  - The model can return a null technique. Python checks the selected technique against the current window before resolving targets. Unsupported and declined classifications always remain `MONITOR_ONLY`, including during degraded inference and severity escalation.
  - SSH attribution expires at the configured lifetime or on a session close. It is a correlation heuristic. Validate session identity and clock accuracy before acting.
  - LLM output is schema-constrained to a nullable 8-technique MITRE ATT&CK allowlist and 4 action enums (`models.py`). `policy.py` (`build_remediation()`, `build_triage_brief()`) validates IPv4/IPv6/username targets (rejecting reserved, loopback, unspecified, link-local, site-local, multicast, broadcast, 6to4-embedded reserved, RFC 5180, ORCHID, and zone-scoped IPv6 targets) and synthesizes advisory-only `ufw`/`usermod` commands without auto-executing them.
  - `AuditLogger.record_triage_run()` commits run-specific vault mappings and chained audit events before display. Update, delete and insert-conflict guards protect both tables. Every write transaction checks these definitions. The first writable initialization adds the two insert guards to older databases. The verifier reports missing guards until that upgrade.
  - `soc-copilot --verify-audit [--db-path PATH]` checks the schema, trigger definitions, integer scores and chained events in read-only mode. It never initializes the database. SQLite can create shared memory for an active WAL. Cleanly closed databases without sidecars use immutable read-only mode.
- **Detection-Quality Evaluation Isolation (`src/soc_copilot/evaluate.py`, `evaluation/`):**
  - The evaluation corpus (`evaluation/cases.json`) contains strictly synthetic RFC 5737 / RFC 1918 / RFC 3849 / RFC 4193 telemetry and never injects ground-truth labels into `AnomalyWindow`.
  - `soc_copilot.evaluate` writes only to an isolated temporary SQLite database (never touching production `soc_audit.db`), verifies all AU-9 triggers and hash-chain rows before reporting, and enforces `AppConfig` loopback validation in `--live` mode.
- **Sensitive Local Artifacts (`soc_audit.db` & `--export-md`):**
  - Dry-run output, `token_vault` and Markdown reports contain local identifiers. Free text in audit samples can retain sensitive values. All these artifacts are sensitive and must be treated as **local-only / Protected B equivalent**.
  - On POSIX, the logger requests owner-only permissions for the database and its sidecars. Markdown exports use a private temporary file and atomic replacement. The pipeline rejects symlink destinations and collisions with inputs, companion TSVs, the database and its sidecars.
  - On Windows (where POSIX `chmod` bits do not enforce multi-user ACLs), operators should apply restrictive NTFS ACLs to the working/output directories, enable full-disk encryption (BitLocker / LUKS / FileVault), and forward audit events to an off-box WORM/SIEM collector in production.

## Out of Scope & Operational Responsibilities

The following are outside this repository's software trust boundary:
- **Compromised Local Host or OS:** A privileged local user with filesystem write access can modify or delete `soc_audit.db` or drop SQLite triggers out-of-band.
- **Upstream Runtime & Dependency Vulnerabilities:** Vulnerabilities in Ollama, local LLM weights, `tshark`/Wireshark, Python, or third-party packages should be reported to their upstream maintainers.
- **Operator Containment Execution:** All synthesized `ufw` and `usermod` commands are human-in-the-loop advisories; operators remain responsible for reviewing commands before execution (including revoking `~/.ssh/authorized_keys`, expiring accounts via `chage -E 0`, and terminating active sessions when locking SSH-key accounts).
