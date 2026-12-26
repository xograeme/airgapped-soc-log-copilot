"""Unit tests for Pydantic MITRE ATT&CK allowlist and assessment validation."""

import pytest
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from soc_copilot.models import (
    LLMIncidentAssessment,
    MITRE_CATALOG,
    AnomalyWindow,
    TriageBrief,
)


def test_valid_llm_incident_assessment() -> None:
    assessment = LLMIncidentAssessment(
        attack_summary="Repeated SSH password guessing attempts against a single account.",
        mitre_attack_id="T1110.001",
        severity_score=8,
        confidence="High",
        recommended_action="BLOCK_IP",
        target_token="[EXTERNAL_IP_1]",
    )
    assert assessment.mitre_attack_id in MITRE_CATALOG
    assert assessment.severity_score == 8


def test_hallucinated_mitre_id_is_rejected() -> None:
    with pytest.raises(ValidationError):
        LLMIncidentAssessment(
            attack_summary="Hallucinated technique test across 10 failed login attempts.",
            mitre_attack_id="T9999.999",  # type: ignore[arg-type]
            severity_score=5,
            confidence="Low",
            recommended_action="MONITOR_ONLY",
            target_token="NONE",
        )


def test_short_label_echo_attack_summary_is_rejected() -> None:
    with pytest.raises(ValidationError):
        LLMIncidentAssessment(
            attack_summary="Privilege Escalation",
            mitre_attack_id="T1548.003",
            severity_score=8,
            confidence="High",
            recommended_action="LOCK_USER",
            target_token="[USER_1]",
        )


def test_whitespace_padded_attack_summary_cannot_satisfy_min_length() -> None:
    with pytest.raises(ValidationError):
        LLMIncidentAssessment(
            attack_summary=" " * 40,
            mitre_attack_id="T1046",
            severity_score=5,
            confidence="Low",
            recommended_action="MONITOR_ONLY",
            target_token="NONE",
        )
    ok = LLMIncidentAssessment(
        attack_summary="  Port scan against internal host across twenty ports.  ",
        mitre_attack_id="T1046",
        severity_score=5,
        confidence="Low",
        recommended_action="MONITOR_ONLY",
        target_token="NONE",
    )
    assert ok.attack_summary == ok.attack_summary.strip()


def test_target_token_rejects_unicode_digits_and_newline_pattern() -> None:
    pattern = LLMIncidentAssessment.model_json_schema()["properties"]["target_token"]["pattern"]
    assert pattern.endswith("$")
    assert not pattern.endswith(r"\z")

    class _StrictTokenModel(BaseModel):
        model_config = ConfigDict(str_strip_whitespace=False)
        token: str = Field(..., pattern=pattern)

    with pytest.raises(ValidationError):
        _StrictTokenModel(token="[USER_1]\n")
    assert _StrictTokenModel(token="[USER_1]").token == "[USER_1]"

    base = dict(
        attack_summary="Repeated SSH password guessing attempts against a single account.",
        mitre_attack_id="T1110.001",
        severity_score=5,
        confidence="Low",
        recommended_action="MONITOR_ONLY",
    )
    for bad_token in ("[EXTERNAL_IP_\u0661]", "[USER_\uff11]"):
        with pytest.raises(ValidationError):
            LLMIncidentAssessment(**base, target_token=bad_token)


def test_anomaly_window_and_triage_brief_reject_invalid_counts_and_samples() -> None:
    with pytest.raises(ValidationError):
        AnomalyWindow(
            source_type="auth_log",
            offending_ip_token="[EXTERNAL_IP_1]",
            target_host_token="[HOST_1]",
            event_count=0,
        )
    with pytest.raises(ValidationError):
        AnomalyWindow(
            source_type="auth_log",
            offending_ip_token="[EXTERNAL_IP_1]",
            target_host_token="[HOST_1]",
            event_count=1,
            sample_sanitized_lines=["line"] * 6,
        )

    brief_kwargs = dict(
        incident_id="SOC-001",
        attack_summary="TCP SYN port scan across twenty ports against [HOST_1].",
        mitre_attack_id="T1046",
        mitre_name="Network Service Discovery",
        mitre_tactic="Discovery",
        mitre_url="https://attack.mitre.org/techniques/T1046/",
        severity_score=6,
        confidence="High",
        recommended_action="MONITOR_ONLY",
        target_token="NONE",
        resolved_target="NONE",
        event_count=20,
        ufw_remediation_command="# No automated containment required; continue monitoring",
    )
    assert TriageBrief(**brief_kwargs).event_count == 20
    with pytest.raises(ValidationError):
        TriageBrief(**{**brief_kwargs, "event_count": 0})
