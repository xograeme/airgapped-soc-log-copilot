"""Unit tests for pure policy helpers: remediation builder and prompt/caveat formatters."""

import ipaddress

import pytest

from soc_copilot.policy import (
    build_remediation,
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
    c2_line = next(line for line in guidance.splitlines() if "WEB_PROTOCOL_C2_FLOW" in line)
    assert "T1071.001" in c2_line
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
