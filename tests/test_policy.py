"""Unit tests for pure policy helpers: remediation builder and prompt/caveat formatters."""

import ipaddress

import pytest

from soc_copilot.core.sanitizer import LogSanitizer
from soc_copilot.models import AnomalyWindow, LLMIncidentAssessment
from soc_copilot.policy import (
    build_degraded_assessment,
    build_remediation,
    build_triage_brief,
    format_lock_user_caveat,
    format_prompt_mapping_guidance,
)


def test_build_remediation_valid_ip() -> None:
    remediation = build_remediation("BLOCK_IP", "203.0.113.45", "INC-01", "[EXTERNAL_IP_1]")
    assert remediation.command == (
        "sudo ufw insert 1 deny from 203.0.113.45 to any comment 'INC-01'"
    )
    assert remediation.tokenized_command == (
        "sudo ufw insert 1 deny from [EXTERNAL_IP_1] to any comment 'INC-01'"
    )

    limit = build_remediation("RATE_LIMIT_SSH", "203.0.113.45", "INC-02", "[EXTERNAL_IP_2]")
    assert limit.command == (
        "sudo ufw limit from 203.0.113.45 to any port 22 proto tcp comment 'INC-02'"
    )
    assert limit.tokenized_command == (
        "sudo ufw limit from [EXTERNAL_IP_2] to any port 22 proto tcp comment 'INC-02'"
    )


def test_build_remediation_rejects_command_injection() -> None:
    with pytest.raises(ipaddress.AddressValueError):
        build_remediation("BLOCK_IP", "203.0.113.45; rm -rf /", "INC-01")


def test_build_remediation_rejects_loopback_ip() -> None:
    with pytest.raises(ValueError, match="Refusing to block reserved/loopback"):
        build_remediation("BLOCK_IP", "127.0.0.1", "INC-01")


def test_build_remediation_lock_user_and_root_guard() -> None:
    remediation = build_remediation("LOCK_USER", "dev_alex", "INC-01", "[USER_1]")
    assert remediation.command == "sudo usermod -L dev_alex"
    assert remediation.tokenized_command == "sudo usermod -L [USER_1]"

    with pytest.raises(ValueError, match="Refusing to generate account lockout command for root"):
        build_remediation("LOCK_USER", "root")

    with pytest.raises(ValueError, match="Unsafe username characters"):
        build_remediation("LOCK_USER", "dev_alex; whoami")


def test_safe_account_allows_dotted_names_and_rejects_leading_dash_or_dot() -> None:
    remediation = build_remediation("LOCK_USER", "john.doe", "INC-01", "[USER_2]")
    assert remediation.command == "sudo usermod -L john.doe"
    assert remediation.tokenized_command == "sudo usermod -L [USER_2]"

    for bad in ("-f", ".hidden", "a b", ""):
        with pytest.raises(ValueError, match="Unsafe username characters"):
            build_remediation("LOCK_USER", bad)


@pytest.mark.parametrize("ip", ["169.254.1.1", "255.255.255.255", "240.0.0.1", "224.0.0.1", "0.0.0.0"])
def test_build_remediation_rejects_reserved_ranges(ip: str) -> None:
    with pytest.raises(ValueError, match="Refusing to block reserved"):
        build_remediation("BLOCK_IP", ip, "INC-01")


@pytest.mark.parametrize("incident_id", ["SOC 001", "SOC-001; rm -rf /", "", "A" * 33])
def test_build_remediation_rejects_invalid_incident_id(incident_id: str) -> None:
    with pytest.raises(ValueError, match="Invalid incident_id format"):
        build_remediation("BLOCK_IP", "203.0.113.45", incident_id)


@pytest.mark.parametrize(
    "target_token", ["203.0.113.45", "dev_alex", "[EXTERNAL_IP_1]\n", "x; id"]
)
def test_build_remediation_rejects_raw_pii_or_shell_target_token(target_token: str) -> None:
    with pytest.raises(ValueError, match="Invalid target_token format"):
        build_remediation("BLOCK_IP", "203.0.113.45", "INC-01", target_token)


def test_build_remediation_rejects_trailing_newlines() -> None:
    with pytest.raises(ValueError, match="Unsafe username characters"):
        build_remediation("LOCK_USER", "dev_alex\n")
    with pytest.raises(ValueError, match="Invalid incident_id format"):
        build_remediation("BLOCK_IP", "203.0.113.45", "SOC-001\n")


def test_build_remediation_rejects_this_network_ipv4_and_unknown_action() -> None:
    with pytest.raises(ValueError, match="Refusing to block reserved/loopback"):
        build_remediation("BLOCK_IP", "0.1.2.3", "INC-01")

    monitor = build_remediation("MONITOR_ONLY", "NONE", "INC-01")
    assert monitor.command == "# No automated containment required; continue monitoring"
    assert monitor.tokenized_command == "# No automated containment required; continue monitoring"

    with pytest.raises(ValueError, match="Unsupported remediation action"):
        build_remediation("BLOCK_HOST", "203.0.113.45", "INC-01")  # type: ignore[arg-type]


def test_build_remediation_supports_global_ipv6_and_rejects_reserved_or_zone_ipv6() -> None:
    block = build_remediation("BLOCK_IP", "2001:0db8::0042", "INC-06", "[EXTERNAL_IP_1]")
    assert block.command == (
        "sudo ufw insert 1 deny from 2001:db8::42 to any comment 'INC-06'"
    )
    assert block.tokenized_command == (
        "sudo ufw insert 1 deny from [EXTERNAL_IP_1] to any comment 'INC-06'"
    )

    limit = build_remediation("RATE_LIMIT_SSH", "2001:db8::42", "INC-07", "[EXTERNAL_IP_1]")
    assert limit.command == (
        "sudo ufw limit from 2001:db8::42 to any port 22 proto tcp comment 'INC-07'"
    )
    assert limit.tokenized_command == (
        "sudo ufw limit from [EXTERNAL_IP_1] to any port 22 proto tcp comment 'INC-07'"
    )

    for ip in ("::1", "::", "fe80::1", "fec0::1", "ff02::1", "::ffff:127.0.0.1"):
        with pytest.raises(ValueError, match="Refusing to block reserved/loopback"):
            build_remediation("BLOCK_IP", ip, "INC-06", "[EXTERNAL_IP_1]")

    with pytest.raises(ipaddress.AddressValueError):
        build_remediation("BLOCK_IP", "fe80::1%eth0", "INC-06", "[EXTERNAL_IP_1]")


def test_format_prompt_mapping_guidance_includes_rules() -> None:
    guidance = format_prompt_mapping_guidance()
    assert guidance.strip()
    for expected in (
        "SUDO_UNAUTHORIZED_USER",
        "T1548.003",
        "T1110.001",
        "T1110.003",
        "T1078",
        "T1078.003",
        "TCP_SYN_SCAN_PROBE",
        "T1046",
        "NETWORK_SNIFFING_TOOL_OR_PROMISC",
        "T1040",
    ):
        assert expected in guidance
    c2_line = next(line for line in guidance.splitlines() if "WEB_PORT_ACK" in line)
    assert "INSUFFICIENT_EVIDENCE" in c2_line
    assert "MONITOR_ONLY" in c2_line


def test_format_lock_user_caveat_markdown_and_compact() -> None:
    markdown = format_lock_user_caveat("dev_alex")
    assert "SSH Public-Key & Session Caveat" in markdown
    assert "sudo usermod -L dev_alex" in markdown
    assert "sudo chage -E 0 dev_alex" in markdown
    assert "sudo loginctl terminate-user dev_alex" in markdown
    assert "authorized_keys" in markdown

    compact = format_lock_user_caveat("dev_alex", compact=True)
    assert compact.startswith("[yellow]")
    assert compact.endswith("[/yellow]")
    assert "usermod -L" in compact
    assert "sudo chage -E 0 dev_alex" in compact
    assert "authorized_keys" in compact


@pytest.mark.parametrize(
    "ip",
    [
        "2002:7f00:0001::1",
        "2002:0000:0000::1",
        "2002:a9fe:0101::1",
        "2002:e000:0001::1",
        "2002:ffff:ffff::1",
        "2001:2::1",
        "2001:10::1",
        "2001:20::1",
    ],
)
def test_build_remediation_rejects_6to4_rfc5180_and_orchid_ipv6(ip: str) -> None:
    with pytest.raises(ValueError, match="Refusing to block reserved/loopback"):
        build_remediation("BLOCK_IP", ip, "INC-08", "[EXTERNAL_IP_1]")


def _policy_window(
    *,
    source_type: str = "auth_log",
    offending_ip_token: str = "[EXTERNAL_IP_1]",
    target_host_token: str = "[HOST_1]",
    target_user_tokens: list[str] | None = None,
    event_count: int = 5,
    event_breakdown: dict[str, int] | None = None,
    dst_ports: list[int] | None = None,
    log_injection_detected: bool = False,
) -> AnomalyWindow:
    return AnomalyWindow(
        source_type=source_type,  # type: ignore[arg-type]
        offending_ip_token=offending_ip_token,
        target_host_token=target_host_token,
        target_user_tokens=target_user_tokens or [],
        event_count=event_count,
        event_breakdown=event_breakdown or {"SSH_FAILED_PASSWORD": event_count},
        dst_ports=dst_ports or [],
        sample_sanitized_lines=["sample"],
        log_injection_detected=log_injection_detected,
    )


def _policy_assessment(
    *,
    action: str = "MONITOR_ONLY",
    token: str = "NONE",
    mitre: str = "T1110.001",
    severity: int = 8,
    summary: str = "Observed repeated suspicious events from [EXTERNAL_IP_1] against the target host.",
) -> LLMIncidentAssessment:
    return LLMIncidentAssessment(
        attack_summary=summary,
        mitre_attack_id=mitre,  # type: ignore[arg-type]
        severity_score=severity,
        confidence="High",
        recommended_action=action,  # type: ignore[arg-type]
        target_token=token,
    )


def test_build_triage_brief_degraded_flag_injection_truncation_and_escalation() -> None:
    sanitizer = LogSanitizer()
    ip_tok = sanitizer.sanitize_ip("203.0.113.5")
    base_win = _policy_window(offending_ip_token=ip_tok)

    monitor = _policy_assessment(action="MONITOR_ONLY", token="NONE", severity=5)
    degraded = build_triage_brief(base_win, monitor, sanitizer, degraded_inference=True)
    assert degraded.degraded_inference is True

    long_assessment = _policy_assessment(
        action="MONITOR_ONLY",
        token="NONE",
        summary="A" * 400,
    )
    inject_win = _policy_window(offending_ip_token=ip_tok, log_injection_detected=True)
    injected = build_triage_brief(inject_win, long_assessment, sanitizer)
    assert len(injected.attack_summary) == 400
    assert injected.attack_summary.startswith("[ALERT: OWASP LLM01")
    assert injected.attack_summary.endswith("...")

    below = build_triage_brief(
        base_win,
        _policy_assessment(action="MONITOR_ONLY", token="NONE", severity=5),
        sanitizer,
        escalate_threshold=7,
    )
    assert below.recommended_action == "MONITOR_ONLY"
    assert below.target_token == "NONE"
    assert below.resolved_target == "NONE"


def test_build_triage_brief_escalation_guard_for_ipv6_internal_zone_and_zero_c2() -> None:
    sanitizer = LogSanitizer()
    internal_v6 = sanitizer.sanitize_ip("fd00::10")
    external_v6 = sanitizer.sanitize_ip("2001:db8::1")
    monitor = _policy_assessment(action="MONITOR_ONLY", token="NONE", severity=8)

    internal_pcap = _policy_window(
        source_type="pcap_flow",
        offending_ip_token=internal_v6,
        target_host_token=external_v6,
        event_count=15,
        event_breakdown={"WEB_PORT_ACK": 15},
        dst_ports=[443],
    )
    internal_brief = build_triage_brief(
        internal_pcap, monitor, sanitizer, escalate_threshold=7
    )
    assert internal_brief.recommended_action == "MONITOR_ONLY"
    assert internal_brief.target_token == "NONE"

    zone_tok = sanitizer.sanitize_ip("2001:db8:42::1%eth0")
    zone_win = _policy_window(offending_ip_token=zone_tok)
    zone_brief = build_triage_brief(zone_win, monitor, sanitizer, escalate_threshold=7)
    assert zone_brief.recommended_action == "MONITOR_ONLY"
    assert zone_brief.resolved_target == "NONE"

    ext_v4 = sanitizer.sanitize_ip("203.0.113.5")
    int_v4 = sanitizer.sanitize_ip("10.0.0.10")
    zero_c2_win = _policy_window(
        source_type="pcap_flow",
        offending_ip_token=ext_v4,
        target_host_token=int_v4,
        event_count=1,
        event_breakdown={"WEB_PORT_ACK": 0},
        dst_ports=[443],
    )
    zero_c2_brief = build_triage_brief(
        zero_c2_win,
        _policy_assessment(action="BLOCK_IP", token=ext_v4, severity=8),
        sanitizer,
    )
    # An empty counter supplies no affirmative evidence for a block.
    assert zero_c2_brief.recommended_action == "MONITOR_ONLY"
    assert zero_c2_brief.resolved_target == "NONE"

    inbound_v6_win = _policy_window(
        source_type="pcap_flow",
        offending_ip_token=external_v6,
        target_host_token=internal_v6,
        event_count=15,
        event_breakdown={"WEB_PORT_ACK": 15},
        dst_ports=[443],
    )
    inbound_brief = build_triage_brief(
        inbound_v6_win,
        _policy_assessment(action="BLOCK_IP", token=external_v6, severity=8),
        sanitizer,
    )
    assert inbound_brief.recommended_action == "MONITOR_ONLY"
    assert inbound_brief.ufw_remediation_command.startswith("# No automated containment")


def test_build_degraded_assessment_truncates_summary_and_dedups_users() -> None:
    duplicate_users = _policy_window(
        target_user_tokens=["[USER_1]", "[USER_1]"],
        event_breakdown={"SSH_FAILED_PASSWORD": 5},
    )
    degraded = build_degraded_assessment(duplicate_users, "inference failed")
    assert degraded.mitre_attack_id == "T1110.001"
    assert degraded.confidence == "Low"
    assert degraded.recommended_action == "MONITOR_ONLY"

    huge_breakdown = {f"VERY_LONG_EVENT_INDICATOR_{i:02d}": 1 for i in range(30)}
    huge_breakdown["SSH_FAILED_PASSWORD"] = 3
    huge_win = _policy_window(event_count=33, event_breakdown=huge_breakdown)
    truncated = build_degraded_assessment(huge_win, "x" * 100)
    assert len(truncated.attack_summary) == 400
    assert truncated.attack_summary.endswith("...")
