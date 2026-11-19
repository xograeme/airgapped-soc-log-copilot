"""Unit tests for Pydantic MITRE ATT&CK allowlist and deterministic UFW builder."""

import ipaddress
import pytest
from pydantic import ValidationError

from soc_copilot.models import LLMIncidentAssessment, MITRE_CATALOG, build_ufw_remediation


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


def test_build_ufw_remediation_valid_ip() -> None:
    cmd = build_ufw_remediation("BLOCK_IP", "203.0.113.45", "INC-01")
    assert cmd == "sudo ufw insert 1 deny from 203.0.113.45 to any comment 'INC-01'"

    limit_cmd = build_ufw_remediation("RATE_LIMIT_SSH", "203.0.113.45", "INC-02")
    assert limit_cmd == "sudo ufw limit from 203.0.113.45 to any port 22 proto tcp comment 'INC-02'"


def test_build_ufw_remediation_rejects_command_injection() -> None:
    with pytest.raises(ipaddress.AddressValueError):
        build_ufw_remediation("BLOCK_IP", "203.0.113.45; rm -rf /", "INC-01")


def test_build_ufw_remediation_rejects_loopback_ip() -> None:
    with pytest.raises(ValueError, match="Refusing to block reserved/loopback"):
        build_ufw_remediation("BLOCK_IP", "127.0.0.1", "INC-01")


def test_build_ufw_remediation_lock_user_and_root_guard() -> None:
    assert build_ufw_remediation("LOCK_USER", "dev_alex") == "sudo usermod -L dev_alex"

    with pytest.raises(ValueError, match="Refusing to generate account lockout command for root"):
        build_ufw_remediation("LOCK_USER", "root")

    with pytest.raises(ValueError, match="Unsafe username characters"):
        build_ufw_remediation("LOCK_USER", "dev_alex; whoami")


def test_safe_account_allows_dotted_names_and_rejects_leading_dash_or_dot() -> None:
    assert build_ufw_remediation("LOCK_USER", "john.doe") == "sudo usermod -L john.doe"
    for bad in ("-f", ".hidden", "a b", ""):
        with pytest.raises(ValueError, match="Unsafe username characters"):
            build_ufw_remediation("LOCK_USER", bad)


@pytest.mark.parametrize("ip", ["169.254.1.1", "255.255.255.255", "240.0.0.1", "224.0.0.1", "0.0.0.0"])
def test_build_ufw_remediation_rejects_reserved_ranges(ip: str) -> None:
    with pytest.raises(ValueError, match="Refusing to block reserved"):
        build_ufw_remediation("BLOCK_IP", ip, "INC-01")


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


def test_build_ufw_remediation_rejects_trailing_newlines() -> None:
    with pytest.raises(ValueError, match="Unsafe username characters"):
        build_ufw_remediation("LOCK_USER", "dev_alex\n")
    with pytest.raises(ValueError, match="Invalid incident_id format"):
        build_ufw_remediation("BLOCK_IP", "203.0.113.45", "SOC-001\n")


def test_build_ufw_remediation_rejects_this_network_ipv4_and_unknown_action() -> None:
    with pytest.raises(ValueError, match="Refusing to block reserved/loopback"):
        build_ufw_remediation("BLOCK_IP", "0.1.2.3", "INC-01")

    assert (
        build_ufw_remediation("MONITOR_ONLY", "NONE", "INC-01")
        == "# No automated containment required; continue monitoring"
    )

    with pytest.raises(ValueError, match="Unsupported remediation action"):
        build_ufw_remediation("BLOCK_HOST", "203.0.113.45", "INC-01")  # type: ignore[arg-type]
