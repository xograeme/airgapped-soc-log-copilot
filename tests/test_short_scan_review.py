"""Independent packet holdout and policy checks for opt-in short scan review."""

import json
from pathlib import Path
from unittest.mock import Mock

import pytest
from rich.console import Console

from soc_copilot.core.config import AppConfig
from soc_copilot.core.db_logger import AuditLogger
from soc_copilot.core.sanitizer import LogSanitizer
from soc_copilot.evaluate import evaluate
from soc_copilot.main import run_pipeline
from soc_copilot.models import LLMIncidentAssessment
from soc_copilot.parser import parse_pcap_or_tsv

DATA = Path(__file__).resolve().parents[1] / "evaluation"


def test_independent_packet_holdout():
    path = DATA / "held-out-scans.json"
    baseline = evaluate(path, AppConfig())
    review = evaluate(path, AppConfig(), review_short_scans=True)
    assert baseline["corpus_sha256"] == review["corpus_sha256"]
    assert review["review_short_scans"]
    assert review["metrics"]["tp"] > baseline["metrics"]["tp"]
    assert review["metrics"]["fp"] <= 1
    outcomes = {case["id"]: case["outcome"] for case in review["cases"]}
    assert set(k for k, v in outcomes.items() if v == "tp") >= {
        "wide-discovery", "mixed-discovery", "v6-discovery", "repeated-discovery",
    }
    assert all(outcomes[name] == "tn" for name in (
        "retransmits", "browser", "sparse", "paired-retries", "long-session",
    ))


def test_standard_corpus_unchanged_by_default():
    before = json.loads((DATA / "offline-baseline.json").read_text(encoding="utf-8"))
    default = evaluate(DATA / "cases.json", AppConfig())
    assert default["cases"] == before["cases"]
    review = evaluate(DATA / "cases.json", AppConfig(), review_short_scans=True)
    for old, new in zip(default["cases"], review["cases"], strict=True):
        if old["source"] == "auth_log" or old["windows"]:
            assert new == old
    assert review["metrics"]["fn"] < default["metrics"]["fn"]
    assert review["metrics"]["fp"] == default["metrics"]["fp"]


def write_packets(path, packets):
    path.write_text("".join(
        f"{at}\t203.0.113.31\t10.1.1.2\t{port}\t1\t0\n" for at, port in packets
    ), encoding="utf-8")


@pytest.mark.parametrize("action", ["BLOCK_IP", "MONITOR_ONLY", "LOCK_USER"])
def test_extra_review_cannot_trigger_containment_or_escalation(tmp_path, action):
    path = tmp_path / "short.tsv"
    write_packets(path, [(i, 7000 + i) for i in range(5)])
    cfg = AppConfig(db_path=tmp_path / "audit.db", escalate_threshold=1)
    client = Mock()
    client.assess_anomaly.return_value = LLMIncidentAssessment(
        attack_summary="Observed probes across several ports from the same source.",
        mitre_attack_id="T1046", severity_score=10, confidence="High",
        recommended_action=action, target_token="[EXTERNAL_IP_1]",
    )
    (window,), (brief,), _ = run_pipeline(
        pcap=path, config=cfg, llm_client=client, review_short_scans=True,
        out_console=Console(quiet=True),
    )
    assert window.review_only and window.syn_port_count == 5
    assert brief.mitre_attack_id == "T1046"
    assert brief.recommended_action == "MONITOR_ONLY"
    assert brief.target_token == brief.resolved_target == "NONE"
    assert brief.ufw_remediation_command.startswith("#")
    row, = AuditLogger(cfg.db_path).fetch_recent_events()
    assert json.loads(row["canonical_input_json"])["review_only"]
    assert AuditLogger.verify_database(cfg.db_path).ok


def test_expired_candidates_do_not_consume_primary_window(tmp_path):
    path = tmp_path / "bursts.tsv"
    write_packets(path, [(i, 100 + i) for i in range(5)] + [(300 + i, 200 + i) for i in range(10)])
    primary, = parse_pcap_or_tsv(path, LogSanitizer())
    review, normal = parse_pcap_or_tsv(path, LogSanitizer(), review_short_scans=True)
    assert primary == normal
    assert review.review_only and review.event_count == 5
    assert review.last_seen < normal.first_seen


def test_half_open_boundary_and_retries(tmp_path):
    path = tmp_path / "edge.tsv"
    write_packets(path, [(0, 21), (1, 22), (2, 23), (3, 24), (300, 25)])
    assert not parse_pcap_or_tsv(path, LogSanitizer(), review_short_scans=True)
    write_packets(path, [(0, 22)] * 4 + [(299, 22)] + [(300, p) for p in range(23, 27)])
    review, = parse_pcap_or_tsv(path, LogSanitizer(), review_short_scans=True)
    assert review.review_only and review.syn_port_count == 5
    assert review.event_count == 5
