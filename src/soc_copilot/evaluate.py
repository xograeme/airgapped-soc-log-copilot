"""Replay labelled synthetic cases through the production pipeline in isolation."""

from __future__ import annotations

import argparse
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, model_validator
from rich.console import Console

from soc_copilot.core.config import AppConfig
from soc_copilot.core.db_logger import AuditLogger
from soc_copilot.core.llm_client import LocalLLMClient
from soc_copilot.main import TriageClient, run_pipeline
from soc_copilot.models import AllowedMitreID, AnomalyWindow, LLMIncidentAssessment


class Case(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    id: str = Field(pattern=r"^[a-z0-9-]+$")
    label: Literal["benign", "malicious"]
    expected: AllowedMitreID | None
    reason: str = Field(min_length=1)
    source: Literal["auth_log", "pcap_flow"]
    lines: list[str] = Field(min_length=1)

    @model_validator(mode="after")
    def check_truth(self) -> Case:
        if (self.expected is None) != (self.label == "benign"):
            raise ValueError("Only benign cases have a null expected technique")
        if any(not line.strip() or len(line.splitlines()) != 1 for line in self.lines):
            raise ValueError("Each telemetry record must contain one nonempty line")
        return self


class Offline:
    """Exercise the same deterministic fallback as an unavailable local model."""

    def assess_anomaly(self, window: AnomalyWindow) -> LLMIncidentAssessment:
        raise RuntimeError("Intentional offline evaluation")


def outcome(row: dict) -> str:
    if row["expected"] is None:
        return "fp" if row["predicted"] else "tn"
    return "tp" if row["predicted"] else "fn"


def metrics(rows: list[dict]) -> dict:
    counts = dict.fromkeys(("tp", "fp", "tn", "fn"), 0)
    correct = 0
    for row in rows:
        counts[outcome(row)] += 1
        if row["expected"] and set(row["predicted"]) == {row["expected"]}:
            correct += 1

    def rate(n: int, d: int) -> float | None:
        return n / d if d else None

    tp, fp, tn, fn = (counts[k] for k in ("tp", "fp", "tn", "fn"))
    return {
        **counts,
        "precision": rate(tp, tp + fp),
        "recall": rate(tp, tp + fn),
        "false_positive_rate": rate(fp, fp + tn),
        "false_negative_rate": rate(fn, tp + fn),
        "detection_accuracy": rate(tp + tn, len(rows)),
        "classification_accuracy": rate(correct + tn, len(rows)),
        "technique_accuracy": rate(correct, tp + fn),
    }


def technique_metrics(rows: list[dict]) -> dict[str, dict]:
    tids = sorted(
        {row["expected"] for row in rows if row["expected"]}
        | {tid for row in rows for tid in row["predicted"]}
    )
    result: dict[str, dict] = {}
    for tid in tids:
        tp = fp = fn = 0
        for row in rows:
            predicted = set(row["predicted"])
            if row["expected"] == tid:
                if tid in predicted:
                    tp += 1
                else:
                    fn += 1
            elif tid in predicted:
                fp += 1
        result[tid] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
        }
    return result


def confusion_counts(rows: list[dict]) -> dict[str, dict[str, int]]:
    result: dict[str, dict[str, int]] = {}
    for row in rows:
        expected = row["expected"] or "NONE"
        predicted = sorted(set(row["predicted"]))
        predicted_key = "+".join(predicted) if predicted else "NONE"
        bucket = result.setdefault(expected, {})
        bucket[predicted_key] = bucket.get(predicted_key, 0) + 1
    return result


def evaluate(
    path: Path,
    config: AppConfig,
    *,
    live: bool = False,
    threshold: int | None = None,
    review_short_scans: bool = False,
) -> dict:
    if threshold is not None and (
        isinstance(threshold, bool)
        or not isinstance(threshold, int)
        or not 1 <= threshold <= 10000
    ):
        raise ValueError("threshold must be an integer between 1 and 10000")
    raw = path.read_bytes()
    cases = TypeAdapter(list[Case]).validate_json(raw)
    if not cases or len({case.id for case in cases}) != len(cases):
        raise ValueError("Expected a nonempty corpus with unique case IDs")
    client: TriageClient = LocalLLMClient(config) if live else Offline()
    rows = []
    with TemporaryDirectory() as directory:
        root = Path(directory)
        cfg = replace(config, db_path=root / "evaluation.db")
        for case in cases:
            auth = case.source == "auth_log"
            source = root / ("input.log" if auth else "input.tsv")
            source.write_text("\n".join(case.lines) + "\n", encoding="utf-8")
            windows, briefs, _ = run_pipeline(
                auth_log=source if auth else None,
                pcap=None if auth else source,
                threshold=threshold,
                review_short_scans=review_short_scans,
                config=cfg,
                llm_client=client,
                out_console=Console(quiet=True),
            )
            if live and any(b.degraded_inference for b in briefs):
                raise RuntimeError(f"Live inference degraded on {case.id}. No mixed score reported.")
            predicted = sorted({b.mitre_attack_id for b in briefs if b.mitre_attack_id})
            technique_match = (
                case.expected is None and not predicted
            ) or (
                case.expected is not None and set(predicted) == {case.expected}
            )
            row = {
                "id": case.id, "source": case.source, "label": case.label,
                "expected": case.expected,
                "predicted": predicted,
                "technique_match": technique_match,
                "windows": len(windows),
                "abstentions": sum(b.disposition == "INSUFFICIENT_EVIDENCE" for b in briefs),
            }
            rows.append({**row, "outcome": outcome(row)})
        total = sum(row["windows"] for row in rows)
        if total:
            verification = AuditLogger.verify_database(cfg.db_path)
            if not verification.ok or verification.row_count != total:
                raise RuntimeError("Evaluation audit verification failed")
        elif live:
            raise RuntimeError("No windows reached live inference")
    return {
        "mode": "live" if live else "offline",
        "model": config.ollama_model if live else None,
        "corpus_sha256": hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest(),
        "window_seconds": cfg.window_seconds,
        "session_ttl_seconds": cfg.session_ttl_seconds,
        "auth_threshold": threshold if threshold is not None else cfg.alert_threshold,
        "pcap_threshold": threshold if threshold is not None else max(10, cfg.alert_threshold),
        **({"review_short_scans": True} if review_short_scans else {}),
        "verified_windows": total,
        "metrics": metrics(rows),
        "by_source": {
            source: metrics([row for row in rows if row["source"] == source])
            for source in sorted({case.source for case in cases})
        },
        "by_technique": technique_metrics(rows),
        "confusion": confusion_counts(rows),
        "cases": rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=Path, default=Path("evaluation/cases.json"))
    parser.add_argument("--live", action="store_true", help="Require successful local Ollama inference")
    parser.add_argument("--model", default="llama3.1:latest")
    parser.add_argument("--host", default="http://127.0.0.1:11434")
    parser.add_argument("--window-seconds", type=int, default=300)
    parser.add_argument("--session-ttl-seconds", type=int, default=1800)
    parser.add_argument("--alert-threshold", type=int, default=5)
    parser.add_argument("--review-short-scans", action="store_true", help="Include monitor-only SYN reviews")
    parser.add_argument("--threshold", type=int, default=None, help="Override both auth and PCAP thresholds")
    parser.add_argument("--output", type=Path, default=None, help="Write JSON report to PATH")
    args = parser.parse_args()
    try:
        config = AppConfig(
            ollama_model=args.model, ollama_host=args.host,
            window_seconds=args.window_seconds, session_ttl_seconds=args.session_ttl_seconds,
            alert_threshold=args.alert_threshold,
        )
        result = evaluate(
            args.cases, config, live=args.live, threshold=args.threshold,
            review_short_scans=args.review_short_scans,
        )
        rendered = json.dumps(result, indent=2)
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            with args.output.open("w", encoding="utf-8", newline="\n") as handle:
                handle.write(rendered + "\n")
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        parser.error(str(exc))
    print(rendered)


if __name__ == "__main__":
    main()
