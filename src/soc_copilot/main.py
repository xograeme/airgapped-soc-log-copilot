"""CLI entrypoint and end-to-end orchestrator for the Air-Gapped SOC Log & PCAP Copilot."""

from __future__ import annotations

import argparse
from dataclasses import replace
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
from typing import Protocol, Sequence

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from soc_copilot.analyst_context import AnalystNote, annotate, load_manifest
from soc_copilot.core.config import AppConfig, load_config
from soc_copilot.core.db_logger import AuditLogger
from soc_copilot.core.llm_client import LocalLLMClient
from soc_copilot.core.sanitizer import LogSanitizer
from soc_copilot.models import (
    AnomalyWindow,
    LLMIncidentAssessment,
    TriageBrief,
)
from soc_copilot.parser import parse_auth_log, parse_pcap_or_tsv
from soc_copilot.policy import (
    build_degraded_assessment,
    build_triage_brief,
    enforce_evidence,
    format_lock_user_caveat,
)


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


class TriageClient(Protocol):
    """Minimal inference contract the orchestrator depends on (LocalLLMClient or a test fake)."""

    def assess_anomaly(self, window: AnomalyWindow) -> LLMIncidentAssessment: ...


def assess_window(
    client: TriageClient,
    window: AnomalyWindow,
) -> tuple[LLMIncidentAssessment, str | None]:
    """Triage one window, falling back to deterministic assessment on inference failure.

    Returns ``(assessment, degraded_reason)``. Schema-violation retry now lives inside
    LocalLLMClient, so any inference or validation failure here degrades cleanly instead of
    aborting the batch.
    """
    try:
        return enforce_evidence(window, client.assess_anomaly(window)), None
    except (ValueError, RuntimeError) as exc:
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
    """Publish only complete reports, with a private temporary file on the same filesystem."""
    path.parent.mkdir(parents=True, exist_ok=True)
    report = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False
    )
    staging = Path(report.name)
    try:
        with report:
            report.write(content)
        os.replace(staging, path)
    finally:
        staging.unlink(missing_ok=True)


def format_markdown_report(
    windows: Sequence[AnomalyWindow],
    briefs: Sequence[TriageBrief],
    sanitizer: LogSanitizer,
    model_name: str = "llama3.1:latest",
    ollama_host: str = "http://127.0.0.1:11434",
    audit_run_id: str | None = None,
    audit_row_ids: Sequence[int] | None = None,
    analyst_notes: Sequence[AnalystNote] | None = None,
) -> str:
    """Format TriageBriefs (or dry-run AnomalyWindows) and the token vault into Markdown."""
    if audit_row_ids is not None and len(audit_row_ids) != len(briefs):
        raise ValueError("audit_row_ids must have the same length as briefs")
    if analyst_notes is not None and len(analyst_notes) != len(briefs):
        raise ValueError("analyst_notes must have the same length as briefs")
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
    ]
    if audit_run_id:
        lines.append(f"- **Audit Run ID:** `{_escape_md_cell(audit_run_id)}`")
    lines.extend(
        [
            f"- **Inference Endpoint:** `{safe_host}` (Loopback Air-Gap Enforced)",
            f"- **Local Model:** `{safe_model}` (`temperature=0.0`, Grammar-Constrained JSON Schema)",
            "- **Compliance Alignment:** CCCS `ITSP.80.101`, `ITSP.10.033 / ITSG-33` (`AU-2`, `AU-3`, `AU-6`, `AU-9`, `SI-4`, `SI-12`), TBS *Guide on Generative AI* (FASTER)",
            "",
        ]
    )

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

    for idx, brief in enumerate(briefs, start=1):
        safe_incident_id = _escape_md_cell(brief.incident_id)
        safe_mitre_id = _escape_md_cell(brief.mitre_attack_id or "")
        safe_mitre_name = _escape_md_cell(brief.mitre_name or "")
        safe_mitre_tactic = _escape_md_cell(brief.mitre_tactic or "")
        heading = f"{safe_mitre_id}: {safe_mitre_name}" if safe_mitre_id else "Insufficient evidence"
        safe_confidence = _escape_md_cell(brief.confidence)
        safe_target_token = _escape_md_cell(brief.target_token)
        safe_resolved_target = _escape_md_cell(brief.resolved_target)
        safe_action = _escape_md_cell(brief.recommended_action)
        safe_summary = _sanitize_md_prose(brief.attack_summary)
        safe_cmd = brief.ufw_remediation_command.replace("```", "'''")
        lines.extend(
            [
                f"## Incident `{safe_incident_id}` — {heading}",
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
        table_lines = [
            "| Field | Value |",
            "| :--- | :--- |",
            f"| **Incident ID** | `{safe_incident_id}` |",
        ]
        if audit_row_ids is not None and idx - 1 < len(audit_row_ids):
            table_lines.append(f"| **Audit Row ID** | `{audit_row_ids[idx - 1]}` |")
        table_lines.append(f"| **Disposition** | `{brief.disposition}` |")
        if analyst_notes is not None:
            for label, value in analyst_notes[idx - 1].rows():
                table_lines.append(f"| **{label}** | `{_escape_md_cell(value)}` |")
        if brief.first_seen:
            table_lines.append(f"| **Observation interval** | {_escape_md_cell(_interval(brief))} |")
        if brief.mitre_attack_id:
            table_lines.extend([
                f"| **MITRE ATT&CK ID** | [`{safe_mitre_id}`]({brief.mitre_url}) — {safe_mitre_name} |",
                f"| **Tactic** | {safe_mitre_tactic} |",
            ])
        table_lines.extend(
            [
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
        lines.extend(table_lines)
        if brief.recommended_action == "LOCK_USER":
            lines.extend(
                [
                    format_lock_user_caveat(_escape_md_cell(brief.resolved_target)),
                    "",
                ]
            )

    vault_heading = (
        "## Pre-Inference Sanitization Vault (Run-Scoped Local Token Mapping — Persisted in SQLite token_vault)"
        if audit_run_id is not None
        else "## Token Vault (Sanitized Mapping — Not Persisted)"
    )
    lines.extend([vault_heading, ""])
    if sanitizer.token_to_real:
        lines.extend(
            [
                "| Token Sent to Local LLM | Original Value (Retained Locally Only) |",
                "| :--- | :--- |",
            ]
        )
        for token, real_val in sanitizer.token_to_real.items():
            safe_tok = _escape_md_cell(token)
            safe_val = _escape_md_cell(real_val)
            lines.append(f"| `{safe_tok}` | `{safe_val}` |")
    else:
        lines.append("_No sensitive tokens recorded in this run._")

    lines.append("")
    return "\n".join(lines)


def _interval(brief: TriageBrief) -> str:
    basis = "synthetic year for BSD syslog" if brief.synthetic_year else "UTC"
    return f"{brief.first_seen} to {brief.last_seen} ({basis}, window {brief.window_seconds}s)"


def render_rich_brief(
    brief: TriageBrief, out_console: Console = console, *, analyst_note: AnalystNote | None = None
) -> None:
    """Render a TriageBrief to the terminal using Rich panels and tables."""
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
    table.add_column("Value", overflow="fold")
    table.add_row("Disposition", brief.disposition)
    if analyst_note is not None:
        for label, value in analyst_note.rows():
            table.add_row(label, Text(value))
    if brief.first_seen:
        table.add_row("Observation interval", escape(_interval(brief)))
    if brief.mitre_attack_id:
        table.add_row(
            "MITRE ATT&CK",
            escape(f"{brief.mitre_attack_id} - {brief.mitre_name} ({brief.mitre_tactic})"),
        )
        table.add_row("MITRE Reference", escape(brief.mitre_url or ""))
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
            format_lock_user_caveat(escape(brief.resolved_target), compact=True),
        )
    out_console.print(table)


def _normalize_paths(item: Path | str | Sequence[Path | str] | None) -> list[Path]:
    if item is None:
        return []
    if isinstance(item, (str, Path)):
        return [Path(item)]
    return [Path(p) for p in item]


def _check_report_path(
    report: Path, db_path: Path, inputs: Sequence[Path], *, role: str = "Report destination"
) -> None:
    """Keep the report, context, evidence and SQLite files distinct."""
    if report.is_symlink():
        raise ValueError(f"{role} must not be a symbolic link")
    protected = list(inputs)
    for path in inputs:
        if path.suffix.lower() in {".pcap", ".pcapng"}:
            protected.extend((path.with_suffix(".tsv"), path.with_name(f"{path.stem}_tshark.tsv")))
    for db in {db_path, db_path.resolve()}:
        protected.extend(Path(f"{db}{suffix}") for suffix in ("", "-wal", "-shm", "-journal"))
    destination = report.resolve()
    for path in protected:
        if destination == path.resolve() or (report.exists() and path.exists() and report.samefile(path)):
            raise ValueError(f"{role} conflicts with an input or the audit database")


def run_pipeline(
    *,
    auth_log: Path | str | Sequence[Path | str] | None = None,
    pcap: Path | str | Sequence[Path | str] | None = None,
    threshold: int | None = None,
    review_short_scans: bool = False,
    window_seconds: int | None = None,
    session_ttl_seconds: int | None = None,
    escalate_threshold: int | None = None,
    dry_run: bool = False,
    export_md: Path | str | None = None,
    analyst_context: Path | str | None = None,
    config: AppConfig | None = None,
    llm_client: TriageClient | None = None,
    db_logger: AuditLogger | None = None,
    out_console: Console = console,
) -> tuple[list[AnomalyWindow], list[TriageBrief], LogSanitizer]:
    """Execute the end-to-end parsing, sanitization, LLM triage, and SQLite audit pipeline."""
    if threshold is not None and (type(threshold) is not int or not 1 <= threshold <= 10000):
        raise ValueError("threshold must be >= 1 and <= 10000 (integer)")
    if escalate_threshold is not None and (
        type(escalate_threshold) is not int or not 1 <= escalate_threshold <= 10
    ):
        raise ValueError("escalate_threshold must be an integer between 1 and 10")
    cfg = config if config is not None else load_config()
    if window_seconds is not None:
        cfg = replace(cfg, window_seconds=window_seconds)
    if session_ttl_seconds is not None:
        cfg = replace(cfg, session_ttl_seconds=session_ttl_seconds)
    auth_paths = _normalize_paths(auth_log)
    pcap_paths = _normalize_paths(pcap)
    inputs = auth_paths + pcap_paths
    db_path = Path(db_logger.db_path if db_logger is not None else cfg.db_path)
    context_path = Path(analyst_context) if analyst_context is not None else None
    notes: list[AnalystNote] | None = None
    if context_path is not None:
        if dry_run:
            raise ValueError("Analyst context requires a triage report")
        if str(context_path).startswith(("\\\\", "//")):
            raise ValueError("Analyst context requires a local file")
        _check_report_path(context_path, db_path, inputs, role="Analyst context")
        inputs.append(context_path)
    if export_md is not None:
        _check_report_path(Path(export_md), db_path, inputs)
    sanitizer = LogSanitizer()
    windows: list[AnomalyWindow] = []

    auth_thresh = threshold if threshold is not None else cfg.alert_threshold
    pcap_thresh = threshold if threshold is not None else max(cfg.alert_threshold, 10)
    eff_escalate = escalate_threshold if escalate_threshold is not None else cfg.escalate_threshold

    def _export_markdown(
        export_briefs: Sequence[TriageBrief],
        *,
        audit_run_id: str | None = None,
        audit_row_ids: Sequence[int] | None = None,
    ) -> None:
        if export_md is None:
            return
        _write_private_markdown(
            Path(export_md),
            format_markdown_report(
                windows,
                export_briefs,
                sanitizer,
                model_name=cfg.ollama_model,
                ollama_host=cfg.ollama_host,
                audit_run_id=audit_run_id,
                audit_row_ids=audit_row_ids,
                analyst_notes=notes,
            ),
        )

    for log_path in auth_paths:
        windows.extend(parse_auth_log(
            log_path, sanitizer, threshold=auth_thresh, window_seconds=cfg.window_seconds,
            session_ttl_seconds=cfg.session_ttl_seconds,
        ))
    for pcap_path in pcap_paths:
        windows.extend(parse_pcap_or_tsv(
            pcap_path, sanitizer, threshold=pcap_thresh, window_seconds=cfg.window_seconds,
            review_short_scans=review_short_scans,
        ))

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
        vault_table.add_column("Original Value", overflow="fold")
        for tok, val in sanitizer.token_to_real.items():
            vault_table.add_row(Text(tok), Text(val))
        out_console.print(vault_table)

        _export_markdown([])
        return windows, [], sanitizer

    if not windows:
        out_console.print("[dim]No anomaly windows met the configured threshold.[/dim]")
        _export_markdown([])
        return [], [], sanitizer

    client = llm_client if llm_client is not None else LocalLLMClient(cfg)
    logger = db_logger if db_logger is not None else AuditLogger(cfg.db_path)
    briefs: list[TriageBrief] = []
    audit_records: list[tuple[AnomalyWindow, TriageBrief]] = []
    degraded_panels: list[tuple[str, str]] = []
    degraded_count = 0

    for idx, win in enumerate(windows, start=1):
        incident_id = f"SOC-{idx:03d}"
        assessment, degraded_reason = assess_window(client, win)
        is_degraded = degraded_reason is not None
        brief = build_triage_brief(
            win,
            assessment,
            sanitizer,
            incident_id=incident_id,
            escalate_threshold=eff_escalate,
            degraded_inference=is_degraded,
        )
        if is_degraded:
            degraded_count += 1
            degraded_panels.append((incident_id, degraded_reason or ""))

        audit_records.append((win, brief))
        briefs.append(brief)

    audit_run_id = logger.claim_run_id()
    audit_row_ids = logger.record_triage_run(sanitizer.token_to_real, audit_records, run_id=audit_run_id)

    for incident_id, degraded_reason in degraded_panels:
        out_console.print(
            Panel(
                f"Local inference failed for {incident_id}; emitting a deterministic "
                f"fallback classification instead of aborting the batch.\n"
                f"[dim]{escape(degraded_reason)}[/dim]",
                title="[bold yellow]DEGRADED INFERENCE[/bold yellow]",
                border_style="yellow",
            )
        )

    # Read the optional context only after the complete run has been committed.
    if context_path is not None:
        manifest = load_manifest(context_path)
        notes = [
            annotate(win, sanitizer, manifest) if brief.mitre_attack_id
            else AnalystNote("No classification. Ticket scope was not evaluated.")
            for win, brief in audit_records
        ]

    for index, brief in enumerate(briefs):
        render_rich_brief(
            brief, out_console=out_console, analyst_note=notes[index] if notes is not None else None
        )

    if degraded_count:
        out_console.print(
            f"[bold yellow]{degraded_count}/{len(windows)} window(s) used deterministic fallback "
            f"classification because local inference failed. Manual triage is required.[/bold yellow]"
        )

    _export_markdown(
        briefs,
        audit_run_id=audit_run_id,
        audit_row_ids=audit_row_ids,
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
        help="Path(s) to static tshark .tsv, .pcap, or .pcapng file(s)",
    )
    parser.add_argument(
        "--analyst-context", type=Path, metavar="FILE",
        help="Annotate triage reports with local JSON owner and change-ticket context",
    )
    parser.add_argument("--window-seconds", type=int, help="Detection window in seconds (default 300)")
    parser.add_argument("--session-ttl-seconds", type=int, help="SSH attribution lifetime in seconds (default 1800)")
    parser.add_argument(
        "--review-short-scans", action="store_true",
        help="Review otherwise unreported initial SYNs across five or more ports (monitor only)",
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
    parser.add_argument(
        "--export-md",
        type=Path,
        help="Export local-only Markdown triage report with Token Vault (0o600 on POSIX)",
    )
    parser.add_argument(
        "--verify-audit",
        action="store_true",
        help="Verify SQLite audit_events schema, AU-9 triggers, and SHA-256 hash chain read-only (uses --db-path or DB_PATH) and exit 0/1.",
    )
    parser.add_argument(
        "--db-path",
        type=Path,
        help="Path to SQLite audit database (overrides DB_PATH for triage and --verify-audit).",
    )
    args = parser.parse_args(argv)
    if args.verify_audit:
        if (
            args.auth_log
            or args.pcap
            or args.dry_run
            or args.analyst_context is not None
            or args.export_md
            or args.window_seconds is not None
            or args.session_ttl_seconds is not None
            or args.review_short_scans
            or args.threshold is not None
            or args.escalate_threshold is not None
            or args.model is not None
        ):
            parser.error("--verify-audit cannot be combined with triage input/export flags.")
    elif not args.auth_log and not args.pcap:
        parser.error("Provide at least one input via --auth-log or --pcap.")
    if args.dry_run and args.analyst_context is not None:
        parser.error("--analyst-context cannot be combined with --dry-run.")
    if args.window_seconds is not None and not 1 <= args.window_seconds <= 86400:
        parser.error("--window-seconds must be between 1 and 86400.")
    if args.session_ttl_seconds is not None and not 1 <= args.session_ttl_seconds <= 604800:
        parser.error("--session-ttl-seconds must be between 1 and 604800.")
    if args.threshold is not None and not (1 <= args.threshold <= 10000):
        parser.error("--threshold must be between 1 and 10000.")
    if args.escalate_threshold is not None and not (1 <= args.escalate_threshold <= 10):
        parser.error("--escalate-threshold must be between 1 and 10.")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_stdio()
    try:
        args = parse_args(argv)
        if args.verify_audit:
            db_path = args.db_path if args.db_path is not None else load_config().db_path
            result = AuditLogger.verify_database(db_path)
            if result.ok:
                console.print(f"[bold green]{escape(result.reason)}[/bold green]")
                return 0
            Console(stderr=True).print(f"[bold red]Error:[/bold red] {escape(result.reason)}")
            return 1
        cfg = load_config()
        if args.db_path is not None:
            cfg = replace(cfg, db_path=args.db_path)
        if args.model is not None:
            cfg = replace(cfg, ollama_model=args.model)
        if args.escalate_threshold is not None:
            cfg = replace(cfg, escalate_threshold=args.escalate_threshold)

        run_pipeline(
            auth_log=args.auth_log,
            pcap=args.pcap,
            threshold=args.threshold,
            review_short_scans=args.review_short_scans,
            window_seconds=args.window_seconds,
            session_ttl_seconds=args.session_ttl_seconds,
            dry_run=args.dry_run,
            export_md=args.export_md,
            analyst_context=args.analyst_context,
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
