"""CLI entrypoint and end-to-end orchestrator for the Air-Gapped SOC Log & PCAP Copilot."""

from __future__ import annotations

import argparse
from dataclasses import replace
from datetime import datetime, timezone
import ipaddress
import os
from pathlib import Path
import re
import sqlite3
import sys
from typing import Protocol, Sequence

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from soc_copilot.core.config import AppConfig, load_config
from soc_copilot.core.db_logger import AuditLogger
from soc_copilot.core.llm_client import LocalLLMClient
from soc_copilot.core.sanitizer import LogSanitizer
from soc_copilot.models import (
    MITRE_CATALOG,
    SAFE_ACCOUNT_RE,
    THIS_NETWORK_IPV4,
    AllowedAction,
    AllowedMitreID,
    AnomalyWindow,
    LLMIncidentAssessment,
    TriageBrief,
    build_ufw_remediation,
)
from soc_copilot.parser import parse_auth_log, parse_pcap_or_tsv


def _configure_utf8_stdio() -> None:
    """Ensure UTF-8 output on Windows PowerShell (cp1252) and WSL2 terminals."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


console = Console()


def _is_syn_port_scan(window: AnomalyWindow) -> bool:
    """Return True when a window shows genuine TCP SYN port-scan evidence (not a lone handshake SYN)."""
    syn_count = window.event_breakdown.get("TCP_SYN_SCAN_PROBE", 0)
    return syn_count >= 5 or (syn_count >= 2 and len(window.dst_ports) >= 2)


def _ip_block_unsafe(window: AnomalyWindow) -> bool:
    """Return True when blocking the window's offending IP would be a self-inflicted outage.

    Applies to pcap_flow windows without genuine TCP SYN scan evidence: an internal source is
    ordinary outbound web traffic, and an external source talking to an internal host on web
    ports is ordinary inbound client traffic, not containable C2.
    """
    if window.source_type != "pcap_flow" or _is_syn_port_scan(window):
        return False
    if window.offending_ip_token.startswith("[INTERNAL_HOST_"):
        return True
    return (
        window.target_host_token.startswith("[INTERNAL_HOST_")
        and "WEB_PROTOCOL_C2_FLOW" in window.event_breakdown
    )


def _is_blockable_ipv4(ip_str: str) -> bool:
    """Return True when ip_str is a valid non-reserved, non-loopback IPv4 address safe for UFW."""
    try:
        ip_obj = ipaddress.IPv4Address(ip_str)
    except ipaddress.AddressValueError:
        return False
    return not (
        ip_obj.is_loopback
        or ip_obj.is_unspecified
        or ip_obj in THIS_NETWORK_IPV4
        or ip_obj.is_multicast
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or str(ip_obj) == "255.255.255.255"
    )


def _lockable_user_tokens(window: AnomalyWindow, sanitizer: LogSanitizer) -> list[str]:
    """Return [USER_N] tokens that resolve to a safe, non-root account (LOCK_USER candidates)."""
    return [
        t
        for t in window.target_user_tokens
        if t.startswith("[USER_")
        and (u := sanitizer.resolve_token(t))
        and u.lower() != "root"
        and SAFE_ACCOUNT_RE.match(u) is not None
    ]


def build_triage_brief(
    window: AnomalyWindow,
    assessment: LLMIncidentAssessment,
    sanitizer: LogSanitizer,
    incident_id: str = "SOC-001",
    escalate_threshold: int | None = None,
) -> TriageBrief:
    """Deterministically resolve tokens, self-heal LLM action/token mismatches, and build TriageBrief."""
    action: AllowedAction = assessment.recommended_action
    chosen_token = assessment.target_token
    resolved_target = "NONE"

    # Optional policy escalation: only override MONITOR_ONLY to BLOCK_IP when escalate_threshold is configured
    if (
        action == "MONITOR_ONLY"
        and escalate_threshold is not None
        and assessment.severity_score >= escalate_threshold
    ):
        action = "BLOCK_IP"
        chosen_token = window.offending_ip_token

    if action == "MONITOR_ONLY":
        chosen_token = "NONE"
        resolved_target = "NONE"

    elif action in ("BLOCK_IP", "RATE_LIMIT_SSH"):
        # An IP block/rate-limit may only ever target the window's offending source, never the
        # victim (target_host_token) the LLM might name by swapping source and destination.
        chosen_token = window.offending_ip_token
        if _ip_block_unsafe(window):
            action = "MONITOR_ONLY"
            chosen_token = "NONE"
            resolved_target = "NONE"
        else:
            candidate_ip = sanitizer.resolve_token(chosen_token) or ""
            if _is_blockable_ipv4(candidate_ip):
                resolved_target = candidate_ip
            else:
                # When offending_ip_token is [UNKNOWN_SESSION_IP] or resolves to an un-blockable
                # address (e.g. loopback 127.0.0.1, link-local, or IPv6), prefer locking a valid
                # non-root user if available, otherwise fall back to passive monitoring.
                clean_users = _lockable_user_tokens(window, sanitizer)
                if clean_users:
                    action = "LOCK_USER"
                    chosen_token = clean_users[0]
                    resolved_target = sanitizer.resolve_token(chosen_token) or ""
                else:
                    action = "MONITOR_ONLY"
                    chosen_token = "NONE"
                    resolved_target = "NONE"

    elif action == "LOCK_USER":
        clean_users = _lockable_user_tokens(window, sanitizer)
        if chosen_token in clean_users:
            resolved_target = sanitizer.resolve_token(chosen_token) or ""
        elif clean_users:
            chosen_token = clean_users[0]
            resolved_target = sanitizer.resolve_token(chosen_token) or ""
        else:
            candidate_ip = sanitizer.resolve_token(window.offending_ip_token) or ""
            if not _ip_block_unsafe(window) and _is_blockable_ipv4(candidate_ip):
                action = "BLOCK_IP"
                chosen_token = window.offending_ip_token
                resolved_target = candidate_ip
            else:
                action = "MONITOR_ONLY"
                chosen_token = "NONE"
                resolved_target = "NONE"

    remediation_cmd = build_ufw_remediation(action, resolved_target, incident_id=incident_id)

    mitre_meta = MITRE_CATALOG[assessment.mitre_attack_id]
    summary = assessment.attack_summary.strip()
    if window.log_injection_detected and "[ALERT: OWASP LLM01" not in summary:
        prefix = "[ALERT: OWASP LLM01 Log-Injection Payload Neutralized] "
        combined = f"{prefix}{summary}"
        summary = combined if len(combined) <= 400 else combined[:397] + "..."

    return TriageBrief(
        incident_id=incident_id,
        attack_summary=summary,
        mitre_attack_id=assessment.mitre_attack_id,
        mitre_name=mitre_meta["name"],
        mitre_tactic=mitre_meta["tactic"],
        mitre_url=mitre_meta["url"],
        severity_score=assessment.severity_score,
        confidence=assessment.confidence,
        recommended_action=action,
        target_token=chosen_token,
        resolved_target=resolved_target,
        event_count=window.event_count,
        log_injection_alert=window.log_injection_detected,
        ufw_remediation_command=remediation_cmd,
    )


DEGRADED_SUMMARY_PREFIX = "[DEGRADED: LOCAL LLM INFERENCE UNAVAILABLE]"
DEGRADED_SUMMARY_MAX_CHARS = 400


class TriageClient(Protocol):
    """Minimal inference contract the orchestrator depends on (LocalLLMClient or a test fake)."""

    def assess_anomaly(
        self,
        window: AnomalyWindow,
        correction_hint: str | None = None,
    ) -> LLMIncidentAssessment: ...


# Deterministic fallback classification, used only when local inference fails. The mapping
# mirrors the guidance in build_soc_system_prompt() and is derived purely from parser event
# indicators, so a degraded brief is still reviewable instead of blocking the whole batch.
_FALLBACK_INDICATOR_RULES: tuple[tuple[tuple[str, ...], AllowedMitreID, int], ...] = (
    (("SUDO_UNAUTHORIZED_USER", "SUDO_INCORRECT_PASSWORD", "SUDO_PAM_AUTH_FAILURE"), "T1548.003", 8),
    (("NETWORK_SNIFFING_TOOL_OR_PROMISC",), "T1040", 8),
    (("SSH_ACCEPTED_LOCAL_SYSTEM_ACCOUNT",), "T1078.003", 8),
)

_SSH_FAILURE_EVENTS = ("SSH_FAILED_INVALID_USER", "SSH_FAILED_PASSWORD", "SSH_INVALID_USER")


def build_degraded_assessment(window: AnomalyWindow, error: str) -> LLMIncidentAssessment:
    """Classify a window deterministically when local inference is unavailable.

    Never invents an attribution: the technique is selected from parser event indicators using
    the same rules the system prompt gives the model, confidence is pinned to "Low", and the
    action is MONITOR_ONLY so a failed inference can never trigger containment.
    """
    mitre_id: AllowedMitreID = "T1078"
    severity = 5
    for indicators, candidate_id, candidate_severity in _FALLBACK_INDICATOR_RULES:
        if any(window.event_breakdown.get(name) for name in indicators):
            mitre_id, severity = candidate_id, candidate_severity
            break
    else:
        ssh_failures = sum(window.event_breakdown.get(name, 0) for name in _SSH_FAILURE_EVENTS)
        distinct_users = sum(
            1
            for token in window.target_user_tokens
            if token.startswith(("[USER_", "[SUSPICIOUS_USER_PAYLOAD_"))
        )
        if _is_syn_port_scan(window):
            mitre_id, severity = "T1046", 6
        elif window.event_breakdown.get("WEB_PROTOCOL_C2_FLOW"):
            mitre_id, severity = "T1071.001", 6
        elif ssh_failures:
            mitre_id = "T1110.003" if distinct_users > 1 else "T1110.001"
            severity = 7
        elif window.event_breakdown.get("SSH_ACCEPTED_LOGIN"):
            mitre_id, severity = "T1078", 6
        elif window.source_type == "pcap_flow" and (
            window.event_breakdown.get("TCP_FLOW_PACKET")
            or window.event_breakdown.get("TCP_SYN_SCAN_PROBE")
        ):
            mitre_id, severity = "T1046", 5

    breakdown = ", ".join(f"{name}={count}" for name, count in sorted(window.event_breakdown.items()))
    summary = (
        f"{DEGRADED_SUMMARY_PREFIX} {window.event_count} correlated {window.source_type} events "
        f"({breakdown}) classified by deterministic fallback rules because local inference failed "
        f"({error[:100]}). Manual Tier-2 validation required."
    )
    if len(summary) > DEGRADED_SUMMARY_MAX_CHARS:
        summary = summary[: DEGRADED_SUMMARY_MAX_CHARS - 3] + "..."

    return LLMIncidentAssessment(
        attack_summary=summary,
        mitre_attack_id=mitre_id,
        severity_score=severity,
        confidence="Low",
        recommended_action="MONITOR_ONLY",
        target_token="NONE",
    )


def assess_window(
    client: TriageClient,
    window: AnomalyWindow,
) -> tuple[LLMIncidentAssessment, str | None]:
    """Triage one window without letting a single bad response abort the batch.

    Returns ``(assessment, degraded_reason)``. A schema violation gets exactly one retry with a
    correction hint (temperature=0 makes an unmodified retry reproduce the same output), while
    an inference failure (daemon down, timeout) degrades immediately so a 60s timeout is not
    paid twice for the same window.
    """
    try:
        return client.assess_anomaly(window), None
    except ValueError as exc:
        first_error = str(exc)
        try:
            return client.assess_anomaly(window, correction_hint=first_error), None
        except (ValueError, RuntimeError) as retry_exc:
            return build_degraded_assessment(window, str(retry_exc)), f"schema retry failed: {retry_exc}"
    except RuntimeError as exc:
        return build_degraded_assessment(window, str(exc)), str(exc)


def _escape_md_cell(value: str) -> str:
    """Escape a string for safe rendering inside a Markdown table inline-code cell."""
    return (
        value.replace("\\", "\\\\")
        .replace("`", "'")
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _sanitize_md_prose(value: str) -> str:
    """Neutralize raw HTML and Markdown image/link/heading/fence injection without mangling normal prose."""
    cleaned = re.sub(r"[\r\n]+", " ", value).strip()
    cleaned = cleaned.replace("<", "&lt;").replace(">", "&gt;")
    cleaned = cleaned.replace("```", "'''").replace("~~~", "'''")
    cleaned = cleaned.replace("![", "\\![")
    cleaned = cleaned.replace("](", "]\\(")
    cleaned = re.sub(r"^(#+)(?=\s|$)", r"\\\1", cleaned)
    return cleaned


def _write_private_markdown(path: Path, content: str) -> None:
    """Write an exported Markdown report with owner-only (0o600) permissions on POSIX."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        fh = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
    except Exception:
        os.close(fd)
        raise
    with fh:
        fh.write(content)


def format_markdown_report(
    windows: Sequence[AnomalyWindow],
    briefs: Sequence[TriageBrief],
    sanitizer: LogSanitizer,
    model_name: str = "llama3.1:latest",
    ollama_host: str = "http://127.0.0.1:11434",
) -> str:
    """Format TriageBriefs (or dry-run AnomalyWindows) and the token vault into Markdown."""
    ts_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    safe_host = _escape_md_cell(ollama_host)
    safe_model = _escape_md_cell(model_name)
    lines = [
        "# Air-Gapped SOC Log & PCAP Copilot — Incident Triage Report",
        "",
        "> **[HANDLING NOTICE: LOCAL-ONLY / PROTECTED B EQUIVALENT]**",
        "> This exported report includes resolved target indicators and the de-tokenized Pre-Inference Sanitization Vault for local Tier-2 SOC analyst action. Retain strictly on the air-gapped workstation (`ITSP.10.033 SI-12`).",
        "",
        f"- **Generated:** `{ts_utc}`",
        "- **Classification / Handling:** `LOCAL-ONLY / PROTECTED B EQUIVALENT`",
        f"- **Inference Endpoint:** `{safe_host}` (Loopback Air-Gap Enforced)",
        f"- **Local Model:** `{safe_model}` (`temperature=0.0`, Grammar-Constrained JSON Schema)",
        "- **Compliance Alignment:** CCCS `ITSP.80.101`, `ITSP.10.033 / ITSG-33` (`AU-2`, `AU-3`, `AU-6`, `AU-9`, `SI-4`, `SI-12`), TBS *Guide on Generative AI* (FASTER)",
        "",
    ]

    if not briefs and windows:
        lines.append("## Dry-Run Sanitized Anomaly Windows (No LLM Inference Invoked)")
        lines.append("")
        for idx, win in enumerate(windows, start=1):
            # Escape triple backticks as valid JSON Unicode escapes so untrusted log text cannot break out of the fence
            safe_json = win.model_dump_json(indent=2).replace("```", "\\u0060\\u0060\\u0060")
            lines.extend(
                [
                    f"### Window #{idx} (`{_escape_md_cell(win.source_type)}` — `{_escape_md_cell(win.offending_ip_token)}`)",
                    "```json",
                    safe_json,
                    "```",
                    "",
                ]
            )

    for brief in briefs:
        safe_incident_id = _escape_md_cell(brief.incident_id)
        safe_mitre_id = _escape_md_cell(brief.mitre_attack_id)
        safe_mitre_name = _escape_md_cell(brief.mitre_name)
        safe_mitre_tactic = _escape_md_cell(brief.mitre_tactic)
        safe_confidence = _escape_md_cell(brief.confidence)
        safe_target_token = _escape_md_cell(brief.target_token)
        safe_resolved_target = _escape_md_cell(brief.resolved_target)
        safe_action = _escape_md_cell(brief.recommended_action)
        safe_summary = _sanitize_md_prose(brief.attack_summary)
        safe_cmd = brief.ufw_remediation_command.replace("```", "'''")
        lines.extend(
            [
                f"## Incident `{safe_incident_id}` — {safe_mitre_id}: {safe_mitre_name}",
                "",
            ]
        )
        if brief.log_injection_alert:
            lines.extend(
                [
                    "> **[ALERT: OWASP LLM01 Log-Injection Payload Neutralized]** "
                    "Adversarial prompt/shell injection markers were detected in raw telemetry "
                    "and neutralized/tokenized prior to LLM ingestion.",
                    "",
                ]
            )
        if brief.degraded_inference:
            lines.extend(
                [
                    "> **[DEGRADED INFERENCE]** Local Ollama inference failed for this window. "
                    "The classification below was produced by deterministic Python fallback rules, "
                    "carries `Low` confidence, and was not auto-escalated to containment. "
                    "Manual Tier-2 validation is required.",
                    "",
                ]
            )
        lines.extend(
            [
                "| Field | Value |",
                "| :--- | :--- |",
                f"| **Incident ID** | `{safe_incident_id}` |",
                f"| **MITRE ATT&CK ID** | [`{safe_mitre_id}`]({brief.mitre_url}) — {safe_mitre_name} |",
                f"| **Tactic** | {safe_mitre_tactic} |",
                f"| **Severity Score** | **{brief.severity_score}/10** (Confidence: {safe_confidence}) |",
                f"| **Correlated Events** | {brief.event_count} |",
                f"| **Target (Token -> Local Resolution)** | `{safe_target_token}` -> `{safe_resolved_target}` |",
                f"| **Recommended Action** | `{safe_action}` |",
                f"| **OWASP LLM01 Alert** | `{brief.log_injection_alert}` |",
                "",
                "### Executive Attack Summary",
                f"{safe_summary}",
                "",
                "### Deterministic Containment Command (Human-in-the-Loop Advisory)",
                "```bash",
                f"{safe_cmd}",
                "```",
                "",
            ]
        )
        if brief.recommended_action == "LOCK_USER":
            lines.extend(
                [
                    f"> **SSH Public-Key & Session Caveat (`LOCK_USER`):** `sudo usermod -L {safe_resolved_target}` only locks the `/etc/shadow` password hash (`!` prefix) and does **not** block SSH public-key authentication (`~/.ssh/authorized_keys`) or terminate active TTY sessions. To fully contain key-authenticated accounts, pair with `sudo chage -E 0 {safe_resolved_target}`, revoke/comment `~/.ssh/authorized_keys`, and terminate active sessions (`sudo loginctl terminate-user {safe_resolved_target}`).",
                    "",
                ]
            )

    lines.extend(
        [
            "## Pre-Inference Sanitization Vault (Run-Scoped Local Token Mapping — Persisted in SQLite token_vault)",
            "",
            "| Token Sent to Local LLM | Original Value (Retained Locally Only) |",
            "| :--- | :--- |",
        ]
    )
    for token, real_val in sanitizer.token_to_real.items():
        safe_tok = _escape_md_cell(token)
        safe_val = _escape_md_cell(real_val)
        lines.append(f"| `{safe_tok}` | `{safe_val}` |")

    lines.append("")
    return "\n".join(lines)


def render_rich_brief(brief: TriageBrief, out_console: Console = console) -> None:
    """Render a TriageBrief to the terminal using ASCII-safe Rich panels and tables."""
    if brief.log_injection_alert:
        out_console.print(
            Panel(
                "[bold yellow][ALERT: OWASP LLM01 Log-Injection Payload Neutralized][/bold yellow]\n"
                "Suspicious instruction/shell markers in log fields were stripped before LLM inference.",
                border_style="yellow",
            )
        )

    table = Table(
        title=Text(f"Incident Triage Brief [{brief.incident_id}]"),
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Field", style="bold")
    table.add_column("Value")
    table.add_row(
        "MITRE ATT&CK",
        escape(f"{brief.mitre_attack_id} - {brief.mitre_name} ({brief.mitre_tactic})"),
    )
    table.add_row("MITRE Reference", escape(brief.mitre_url))
    table.add_row("Severity", escape(f"{brief.severity_score}/10 (Confidence: {brief.confidence})"))
    table.add_row("Event Count", str(brief.event_count))
    table.add_row("Recommended Action", escape(brief.recommended_action))
    if brief.degraded_inference:
        table.add_row(
            "Analysis Mode",
            "[bold yellow]DEGRADED - deterministic fallback (local inference failed)[/bold yellow]",
        )
    table.add_row("Target (Token -> Real)", escape(f"{brief.target_token} -> {brief.resolved_target}"))
    table.add_row("Attack Summary", escape(brief.attack_summary))
    table.add_row("HITL Containment Cmd", f"[bold green]{escape(brief.ufw_remediation_command)}[/bold green]")
    if brief.recommended_action == "LOCK_USER":
        table.add_row(
            "LOCK_USER Caveat",
            f"[yellow]usermod -L locks password hash only; pair with 'sudo chage -E 0 {escape(brief.resolved_target)}' & revoke ~/.ssh/authorized_keys to block SSH key logins.[/yellow]",
        )
    out_console.print(table)


def _normalize_paths(item: Path | str | Sequence[Path | str] | None) -> list[Path]:
    if item is None:
        return []
    if isinstance(item, (str, Path)):
        return [Path(item)]
    return [Path(p) for p in item]


def run_pipeline(
    *,
    auth_log: Path | str | Sequence[Path | str] | None = None,
    pcap: Path | str | Sequence[Path | str] | None = None,
    threshold: int | None = None,
    escalate_threshold: int | None = None,
    dry_run: bool = False,
    export_md: Path | str | None = None,
    config: AppConfig | None = None,
    llm_client: TriageClient | None = None,
    db_logger: AuditLogger | None = None,
    out_console: Console = console,
) -> tuple[list[AnomalyWindow], list[TriageBrief], LogSanitizer]:
    """Execute the end-to-end parsing, sanitization, LLM triage, and SQLite audit pipeline."""
    cfg = config if config is not None else load_config()
    sanitizer = LogSanitizer()
    windows: list[AnomalyWindow] = []

    auth_thresh = threshold if threshold is not None else cfg.alert_threshold
    pcap_thresh = threshold if threshold is not None else max(cfg.alert_threshold, 10)
    eff_escalate = escalate_threshold if escalate_threshold is not None else cfg.escalate_threshold

    for log_path in _normalize_paths(auth_log):
        windows.extend(parse_auth_log(log_path, sanitizer, threshold=auth_thresh))
    for pcap_path in _normalize_paths(pcap):
        windows.extend(parse_pcap_or_tsv(pcap_path, sanitizer, threshold=pcap_thresh))

    if dry_run:
        for idx, win in enumerate(windows, start=1):
            out_console.print(
                Panel(
                    Text(win.model_dump_json(indent=2)),
                    title=f"Dry-Run Sanitized AnomalyWindow #{idx}",
                    border_style="cyan",
                )
            )
        vault_table = Table(title="Run-Scoped Local Token Vault (Dry-Run Proof)", header_style="bold magenta")
        vault_table.add_column("Token")
        vault_table.add_column("Original Value")
        for tok, val in sanitizer.token_to_real.items():
            vault_table.add_row(Text(tok), Text(val))
        out_console.print(vault_table)

        if export_md is not None:
            _write_private_markdown(
                Path(export_md),
                format_markdown_report(
                    windows, [], sanitizer, model_name=cfg.ollama_model, ollama_host=cfg.ollama_host
                ),
            )
        return windows, [], sanitizer

    if not windows:
        out_console.print("[dim]No anomaly windows met the configured threshold.[/dim]")
        if export_md is not None:
            _write_private_markdown(
                Path(export_md),
                format_markdown_report(
                    [], [], sanitizer, model_name=cfg.ollama_model, ollama_host=cfg.ollama_host
                ),
            )
        return [], [], sanitizer

    client = llm_client if llm_client is not None else LocalLLMClient(cfg)
    logger = db_logger if db_logger is not None else AuditLogger(cfg.db_path)
    logger.save_token_mappings(sanitizer.token_to_real)
    briefs: list[TriageBrief] = []
    degraded_count = 0

    for idx, win in enumerate(windows, start=1):
        incident_id = f"SOC-{idx:03d}"
        assessment, degraded_reason = assess_window(client, win)
        brief = build_triage_brief(
            win,
            assessment,
            sanitizer,
            incident_id=incident_id,
            # A degraded assessment must never be auto-escalated into active containment.
            escalate_threshold=None if degraded_reason else eff_escalate,
        )
        if degraded_reason:
            degraded_count += 1
            brief = brief.model_copy(update={"degraded_inference": True})
            out_console.print(
                Panel(
                    f"Local inference failed for {incident_id}; emitting a deterministic "
                    f"fallback classification instead of aborting the batch.\n"
                    f"[dim]{escape(degraded_reason)}[/dim]",
                    title="[bold yellow]DEGRADED INFERENCE[/bold yellow]",
                    border_style="yellow",
                )
            )

        # Store tokenized telemetry in audit_events (SI-12) alongside tokenized containment command;
        # post-incident resolution is supported via the companion token_vault table (AU-3)
        if brief.recommended_action == "BLOCK_IP":
            tokenized_cmd = (
                f"sudo ufw insert 1 deny from {brief.target_token} to any comment '{brief.incident_id}'"
            )
        elif brief.recommended_action == "RATE_LIMIT_SSH":
            tokenized_cmd = (
                f"sudo ufw limit from {brief.target_token} to any port 22 proto tcp comment '{brief.incident_id}'"
            )
        elif brief.recommended_action == "LOCK_USER":
            tokenized_cmd = f"sudo usermod -L {brief.target_token}"
        else:
            tokenized_cmd = brief.ufw_remediation_command

        tokenized_audit_details = {
            "incident_id": brief.incident_id,
            "run_id": logger.run_id,
            "source_type": win.source_type,
            "offending_ip_token": win.offending_ip_token,
            "target_host_token": win.target_host_token,
            "target_user_tokens": win.target_user_tokens,
            "target_token": brief.target_token,
            "recommended_action": brief.recommended_action,
            "tokenized_remediation_command": tokenized_cmd,
            "mitre_attack_id": brief.mitre_attack_id,
            "mitre_name": brief.mitre_name,
            "confidence": brief.confidence,
            "event_count": brief.event_count,
            "log_injection_alert": brief.log_injection_alert,
            "degraded_inference": brief.degraded_inference,
        }
        logger.log_event(
            event_type=brief.mitre_attack_id,
            raw_input=win.model_dump_json(),
            risk_score=brief.severity_score,
            action_taken=f"{brief.recommended_action}: {tokenized_cmd}",
            details=tokenized_audit_details,
            run_id=logger.run_id,
        )
        render_rich_brief(brief, out_console=out_console)
        briefs.append(brief)

    if degraded_count:
        out_console.print(
            f"[bold yellow]{degraded_count}/{len(windows)} window(s) used deterministic fallback "
            f"classification because local inference failed. Manual triage is required.[/bold yellow]"
        )

    if export_md is not None:
        _write_private_markdown(
            Path(export_md),
            format_markdown_report(
                windows, briefs, sanitizer, model_name=cfg.ollama_model, ollama_host=cfg.ollama_host
            ),
        )

    return windows, briefs, sanitizer


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Air-Gapped SOC Log & PCAP Copilot (CCCS ITSP.80.101 / ITSP.10.033 aligned)"
    )
    parser.add_argument(
        "--auth-log",
        type=Path,
        action="extend",
        nargs="+",
        help="Path(s) to static Linux auth.log file(s)",
    )
    parser.add_argument(
        "--pcap",
        type=Path,
        action="extend",
        nargs="+",
        help="Path(s) to static tshark .tsv or .pcap file(s)",
    )
    parser.add_argument("--threshold", type=int, help="Minimum event count threshold")
    parser.add_argument(
        "--escalate-threshold",
        type=int,
        help="Optional severity threshold (1-10) to auto-escalate MONITOR_ONLY to BLOCK_IP",
    )
    parser.add_argument("--model", type=str, help="Override local Ollama model name")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Sanitize and print windows without calling Ollama",
    )
    parser.add_argument("--export-md", type=Path, help="Export Markdown triage report to file")
    args = parser.parse_args(argv)
    if not args.auth_log and not args.pcap:
        parser.error("Provide at least one input via --auth-log or --pcap.")
    if args.threshold is not None and not (1 <= args.threshold <= 10000):
        parser.error("--threshold must be between 1 and 10000.")
    if args.escalate_threshold is not None and not (1 <= args.escalate_threshold <= 10):
        parser.error("--escalate-threshold must be between 1 and 10.")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_stdio()
    try:
        args = parse_args(argv)
        cfg = load_config()
        if args.model is not None:
            cfg = replace(cfg, ollama_model=args.model)
        if args.escalate_threshold is not None:
            cfg = replace(cfg, escalate_threshold=args.escalate_threshold)

        run_pipeline(
            auth_log=args.auth_log,
            pcap=args.pcap,
            threshold=args.threshold,
            escalate_threshold=args.escalate_threshold,
            dry_run=args.dry_run,
            export_md=args.export_md,
            config=cfg,
        )
        return 0
    except KeyboardInterrupt:
        Console(stderr=True).print("\n[yellow]Interrupted.[/yellow]")
        return 130
    except (ValueError, RuntimeError, OSError, sqlite3.Error) as exc:
        Console(stderr=True).print(f"[bold red]Error:[/bold red] {escape(str(exc))}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
