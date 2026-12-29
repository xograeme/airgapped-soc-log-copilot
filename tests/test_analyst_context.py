"""Report-only context must preserve the evidence, policy decision and audit trail."""

import io
import json
from pathlib import Path
from unittest.mock import Mock

import pytest
from rich.console import Console

from soc_copilot.analyst_context import Manifest, annotate, load_manifest
from soc_copilot.core.config import AppConfig
from soc_copilot.core.db_logger import AuditLogger
from soc_copilot.core.sanitizer import LogSanitizer
from soc_copilot.main import parse_args, run_pipeline
from soc_copilot.models import LLMIncidentAssessment
from soc_copilot.parser import parse_auth_log, parse_pcap_or_tsv

DATA = Path(__file__).resolve().parents[1] / "sample_data"
FLOW = DATA / "portscan_tshark.tsv"
CONTEXT = DATA / "analyst-context.json"


@pytest.fixture
def document():
    return json.loads(CONTEXT.read_text(encoding="utf-8"))


def test_enrichment_only_after_audit_and_never_in_prompts(tmp_path, monkeypatch):
    client = Mock()
    client.assess_anomaly.return_value = LLMIncidentAssessment(
        attack_summary="Initial TCP SYN probes reached twenty distinct destination ports.",
        mitre_attack_id="T1046", confidence="High", severity_score=9,
        recommended_action="BLOCK_IP", target_token="[EXTERNAL_IP_1]",
    )
    cfg = AppConfig(db_path=tmp_path / "audit.db")
    report = tmp_path / "result.md"
    stream = io.StringIO()
    args = dict(pcap=FLOW, config=cfg, llm_client=client, out_console=Console(file=stream, width=150))
    plain = run_pipeline(**args)
    assert "Analyst context" not in stream.getvalue()

    def after_commit(path):
        check = AuditLogger.verify_database(cfg.db_path)
        assert check.ok and check.row_count == 2
        return load_manifest(path)

    monkeypatch.setattr("soc_copilot.main.load_manifest", after_commit)
    enriched = run_pipeline(**args, export_md=report, analyst_context=CONTEXT)
    assert enriched[:2] == plain[:2]
    assert enriched[1][0].recommended_action == "BLOCK_IP"
    assert enriched[2].token_to_real == plain[2].token_to_real
    assert client.assess_anomaly.call_count == 2
    for rendered in (stream.getvalue(), report.read_text(encoding="utf-8")):
        for text in ("network-ops", "CHG-0042", "2024-11-05T03:28:00Z", "Verify authorization independently"):
            assert text in rendered
    for private in ("network-ops", "CHG-0042"):
        assert private not in str(client.assess_anomaly.call_args_list)
        assert private not in str(AuditLogger(cfg.db_path).fetch_recent_events())


@pytest.mark.parametrize("change,reason", [
    ({"revoked": True}, "revoked"),
    ({"ports": [22]}, "Ports"),
    ({"activity": "SSH_FAILED_PASSWORD"}, "activity"),
    ({"binding": {"owner": "someone-else"}}, "owner"),
    ({"binding": {"target": "10.0.0.12"}}, "scope"),
    ({"binding": {"start": "2024-11-05T03:23:20.001Z"}}, "interval"),
    ({"binding": {"end": "2024-11-05T03:23:20.019Z"}}, "interval"),
    ({"binding": {"end": "2024-11-05T03:30:00Z"}}, "five minutes"),
])
def test_mismatch_never_claims_a_ticket(document, change, reason):
    ticket = document["tickets"][0]
    if "binding" in change:
        ticket["binding"].update(change["binding"])
    else:
        ticket.update(change)
    vault = LogSanitizer()
    window, = parse_pcap_or_tsv(FLOW, vault)
    note = annotate(window, vault, Manifest.model_validate(document))
    assert note.owner == "network-ops" and reason in note.status and note.ticket is None


def test_service_binding_requires_exact_account_and_reliable_telemetry(tmp_path, document):
    path = tmp_path / "auth.log"
    path.write_text("2024-11-05T03:23:00Z node sshd[7]: Failed password for backup "
                    "from 198.51.100.77 port 50000 ssh2\n" * 5)
    vault = LogSanitizer()
    window, = parse_auth_log(path, vault)
    ticket = document["tickets"][0]
    ticket.update(ports=[22], activity="SSH_FAILED_PASSWORD")
    for binding in (document["registry"][0], ticket["binding"]):
        binding.update(target="node", account="backup")
    manifest = Manifest.model_validate(document)
    assert annotate(window, vault, manifest).ticket == "CHG-0042"
    for fields in (
        {"log_injection_detected": True}, {"synthetic_year": True},
        {"target_user_tokens": ["[USER_1]", "[USER_2]"]}, {"first_seen": None},
        {"offending_ip_token": "[UNKNOWN_SESSION_IP]"},
        {"event_breakdown": {"SSH_FAILED_PASSWORD": 4, "SSH_ACCEPTED_LOGIN": 1}},
    ):
        assert annotate(window.model_copy(update=fields), vault, manifest).ticket is None
    document["registry"][0]["account"] = "other"
    assert annotate(window, vault, Manifest.model_validate(document)).owner is None


def test_ambiguous_or_expired_registration_and_ticket(document):
    vault = LogSanitizer()
    window, = parse_pcap_or_tsv(FLOW, vault)
    document["tickets"].append(document["tickets"][0] | {"ref": "CHG-2"})
    assert "Multiple" in annotate(window, vault, Manifest.model_validate(document)).status
    document["registry"] *= 2
    assert "Ambiguous" in annotate(window, vault, Manifest.model_validate(document)).status
    document["registry"][0]["end"] = "2024-11-05T03:23:20Z"
    assert annotate(window, vault, Manifest.model_validate(document)).owner is None


@pytest.mark.parametrize("payload", [
    '{"registry":[],"registry":[],"tickets":[]}', "not JSON",
    '{"registry":[],"tickets":[],"unexpected":true}', None,
])
def test_bad_context_preserves_fallback_and_never_echoes_values(tmp_path, payload):
    path = tmp_path / "context.json"
    if payload is not None:
        path.write_text(payload)
    client = Mock()
    client.assess_anomaly.side_effect = RuntimeError("offline")
    stream = io.StringIO()
    _, (brief,), _ = run_pipeline(
        pcap=FLOW, analyst_context=path, config=AppConfig(db_path=tmp_path / "db"),
        llm_client=client, out_console=Console(file=stream, width=150),
    )
    assert brief.degraded_inference and brief.recommended_action == "MONITOR_ONLY"
    assert "Context unavailable" in stream.getvalue()
    if payload:
        assert payload not in stream.getvalue()


def test_invalid_metadata_and_duplicate_refs(tmp_path, document):
    path = tmp_path / "invalid.json"
    for field, value in (("owner", "[red]"), ("owner", "*"), ("start", "2024-11-05T00:00:00")):
        path.write_text(json.dumps(document | {"registry": [document["registry"][0] | {field: value}]}))
        assert load_manifest(path) is None
    document["tickets"] *= 2
    path.write_text(json.dumps(document))
    assert load_manifest(path) is None


def test_flag_and_file_collisions(tmp_path):
    flags = ["--analyst-context", str(CONTEXT)]
    assert parse_args(["--pcap", str(FLOW), *flags]).analyst_context == CONTEXT
    for run in (["--verify-audit"], ["--dry-run", "--pcap", str(FLOW)]):
        with pytest.raises(SystemExit):
            parse_args([*run, *flags])
    context = tmp_path / "context.json"
    context.write_text("{}")
    for db, report in ((context, None), (tmp_path / "audit.db", context)):
        with pytest.raises(ValueError, match="conflicts"):
            run_pipeline(pcap=FLOW, analyst_context=context, config=AppConfig(db_path=db), export_md=report)
    assert context.read_text() == "{}"


def test_model_abstention_keeps_matching_ticket_out_of_report(tmp_path):
    client = Mock()
    client.assess_anomaly.return_value = LLMIncidentAssessment(
        attack_summary="Insufficient evidence to classify the observed packet activity.",
        mitre_attack_id=None, severity_score=1, confidence="Low",
        recommended_action="MONITOR_ONLY", target_token="NONE",
    )
    report = tmp_path / "result.md"
    _, (brief,), _ = run_pipeline(
        pcap=FLOW, analyst_context=CONTEXT, export_md=report,
        config=AppConfig(db_path=tmp_path / "db", escalate_threshold=1),
        llm_client=client, out_console=Console(quiet=True),
    )
    assert brief.disposition == "INSUFFICIENT_EVIDENCE"
    assert brief.recommended_action == "MONITOR_ONLY"
    rendered = report.read_text(encoding="utf-8")
    assert "Ticket scope was not evaluated" in rendered
    assert "CHG-0042" not in rendered
