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
    AnomalyWindow,
    LLMIncidentAssessment,
    TriageBrief,
)
from soc_copilot.parser import parse_auth_log, parse_pcap_or_tsv
from soc_copilot.policy import (
    build_degraded_assessment,
    build_remediation,
    build_triage_brief,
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

    def assess_anomaly(
        self,
        window: AnomalyWindow,
        correction_hint: str | None = None,
    ) -> LLMIncidentAssessment: ...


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
                    format_lock_user_caveat(_escape_md_cell(brief.resolved_target)),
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
            format_lock_user_caveat(escape(brief.resolved_target), compact=True),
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
        tokenized_cmd = build_remediation(
            brief.recommended_action,
            brief.resolved_target,
            incident_id=brief.incident_id,
            target_token=brief.target_token,
        ).tokenized_command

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
