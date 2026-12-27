"""Evidence gates across inference, fallback, reporting and the audit trail."""

import io
import json
from unittest.mock import Mock

import pytest
from pydantic import ValidationError
from rich.console import Console

from soc_copilot.core.config import AppConfig
from soc_copilot.core.db_logger import AuditLogger
from soc_copilot.core.sanitizer import LogSanitizer
from soc_copilot.main import assess_window, run_pipeline
from soc_copilot.models import LLMIncidentAssessment
from soc_copilot.parser import parse_auth_log
from soc_copilot.policy import build_degraded_assessment, build_triage_brief, eligible_techniques


def _proposal(**fields):
    return LLMIncidentAssessment.model_validate(dict(
        attack_summary="Unsubstantiated conclusion that must be removed by the evidence gate.",
        mitre_attack_id="T1046",
        severity_score=10,
        confidence="High",
        recommended_action="BLOCK_IP",
        target_token="[EXTERNAL_IP_1]",
    ) | fields)


def test_nullable_classification_contract():
    abstention = _proposal(mitre_attack_id=None)
    assert abstention.disposition == "INSUFFICIENT_EVIDENCE"
    assert (abstention.recommended_action, abstention.target_token) == ("MONITOR_ONLY", "NONE")
    payload = abstention.model_dump(exclude_none=True)
    assert LLMIncidentAssessment.model_validate(payload) == abstention
    assert _proposal().disposition == "CLASSIFIED"
    with pytest.raises(ValidationError):
        _proposal(disposition="INSUFFICIENT_EVIDENCE")
    with pytest.raises(ValidationError):
        _proposal(disposition="CLASSIFIED", mitre_attack_id=None)


@pytest.mark.parametrize("offline", [True, False])
def test_unsupported_technique_never_reaches_reports_or_audit(tmp_path, offline):
    path = tmp_path / "web.tsv"
    path.write_text("1700000000.25\t203.0.113.5\t10.0.0.10\t443\t0\t1\n" * 10)
    report = tmp_path / "report.md"
    cfg = AppConfig(db_path=tmp_path / "audit.db", escalate_threshold=1)
    client = Mock()
    if offline:
        client.assess_anomaly.side_effect = RuntimeError("offline")
    else:
        client.assess_anomaly.return_value = _proposal(mitre_attack_id="T1071.001")
    output = io.StringIO()
    (window,), (brief,), _ = run_pipeline(
        pcap=path, config=cfg, llm_client=client, export_md=report,
        out_console=Console(file=output, width=140), window_seconds=42,
    )
    assert window.window_seconds == brief.window_seconds == 42
    assert window.event_breakdown == {"WEB_PORT_ACK": 10}
    assert brief.degraded_inference is offline
    assert brief.disposition == "INSUFFICIENT_EVIDENCE"
    assert brief.mitre_attack_id is brief.mitre_url is brief.mitre_name is brief.mitre_tactic is None
    assert brief.recommended_action == "MONITOR_ONLY"
    assert brief.target_token == brief.resolved_target == "NONE"
    assert brief.ufw_remediation_command.startswith("#")
    for rendered in (report.read_text(encoding="utf-8"), output.getvalue()):
        assert "INSUFFICIENT_EVIDENCE" in rendered
        assert "Unsubstantiated" not in rendered
        assert "attack.mitre.org" not in rendered
        assert "T1071.001" not in rendered
        assert "None" not in rendered
        assert window.first_seen in rendered
    row, = AuditLogger(cfg.db_path).fetch_recent_events()
    details = json.loads(row["details_json"])
    assert row["event_type"] == details["disposition"] == brief.disposition
    assert details["mitre_attack_id"] is None
    assert details["mitre_name"] is None
    assert details["degraded_inference"] is offline
    assert json.loads(row["canonical_input_json"])["window_seconds"] == 42
    assert AuditLogger.verify_database(cfg.db_path).ok


def _ssh_window(tmp_path, events):
    path = tmp_path / "evidence.log"
    path.write_text("".join(
        f"Jan 01 00:00:{i:02} host sshd[1]: {verb} password for {user} from 203.0.113.7 port 4096 ssh2\n"
        for i, (verb, user) in enumerate(events)
    ))
    sanitizer = LogSanitizer()
    window, = parse_auth_log(path, sanitizer, threshold=1)
    return window, sanitizer


@pytest.mark.parametrize("user, technique", [("root", "T1078.003"), ("alex", "T1078")])
def test_login_requires_prior_same_account_failures(tmp_path, user, technique):
    failures = [("Failed", user)] * 2
    window, _ = _ssh_window(tmp_path, failures + [("Accepted", user)])
    assert technique in eligible_techniques(window)
    assert build_degraded_assessment(window, "offline").mitre_attack_id == technique
    for events in ([("Accepted", user)] + failures, failures + [("Accepted", "different")]):
        window, _ = _ssh_window(tmp_path, events)
        assert eligible_techniques(window) == ["T1110.001"]


@pytest.mark.parametrize("id_proposed", [None, "T1046", "T1110.003"])
def test_unsupported_or_declined_classification_cannot_be_escalated(tmp_path, id_proposed):
    window, sanitizer = _ssh_window(tmp_path, [("Failed", "alex")] * 5)
    client = Mock()
    proposal = _proposal(mitre_attack_id=id_proposed)
    client.assess_anomaly.return_value = proposal
    decision, error = assess_window(client, window)
    assert error is None and decision.mitre_attack_id is None
    brief = build_triage_brief(window, proposal, sanitizer, escalate_threshold=1)
    assert brief.disposition == "INSUFFICIENT_EVIDENCE"
    assert brief.recommended_action == "MONITOR_ONLY"
    assert "Unsubstantiated" not in brief.attack_summary


def test_model_cannot_report_a_failure_subtotal_as_the_window_total(tmp_path):
    window, sanitizer = _ssh_window(tmp_path, [("Failed", "alex")] * 17 + [("Accepted", "bob")])
    brief = build_triage_brief(window, _proposal(
        attack_summary="Observed 17 correlated SSH authentication events from [EXTERNAL_IP_1].",
        mitre_attack_id="T1110.001",
    ), sanitizer)
    assert brief.event_count == 18
    assert "18 correlated events" in brief.attack_summary
    assert "SSH_FAILED_PASSWORD=17" in brief.attack_summary
    assert "SSH_ACCEPTED_LOGIN=1" in brief.attack_summary
