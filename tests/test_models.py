"""Unit tests for Pydantic MITRE ATT&CK allowlist and assessment validation."""

import pytest
from pydantic import ValidationError

from soc_copilot.models import LLMIncidentAssessment, MITRE_CATALOG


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
