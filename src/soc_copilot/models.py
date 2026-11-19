"""Pydantic data contracts, 8-ID MITRE ATT&CK allowlist, and deterministic UFW builder."""

from __future__ import annotations

import ipaddress
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

AllowedMitreID = Literal[
    "T1110.001",  # Brute Force: Password Guessing
    "T1110.003",  # Brute Force: Password Spraying
    "T1078",      # Valid Accounts
    "T1078.003",  # Valid Accounts: Local Accounts
    "T1548.003",  # Abuse Elevation Control Mechanism: Sudo and Sudo Caching
    "T1046",      # Network Service Discovery
    "T1040",      # Network Sniffing
    "T1071.001",  # Application Layer Protocol: Web Protocols
]

AllowedAction = Literal["BLOCK_IP", "RATE_LIMIT_SSH", "LOCK_USER", "MONITOR_ONLY"]

MITRE_CATALOG: dict[str, dict[str, str]] = {
    "T1110.001": {
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/001/",
    },
    "T1110.003": {
        "name": "Brute Force: Password Spraying",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/003/",
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactic": "Initial Access / Persistence",
        "url": "https://attack.mitre.org/techniques/T1078/",
    },
    "T1078.003": {
        "name": "Valid Accounts: Local Accounts",
        "tactic": "Initial Access / Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1078/003/",
    },
    "T1548.003": {
        "name": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
        "tactic": "Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1548/003/",
    },
    "T1046": {
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "url": "https://attack.mitre.org/techniques/T1046/",
    },
    "T1040": {
        "name": "Network Sniffing",
        "tactic": "Credential Access / Discovery",
        "url": "https://attack.mitre.org/techniques/T1040/",
    },
    "T1071.001": {
        "name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "url": "https://attack.mitre.org/techniques/T1071/001/",
    },
}

SAFE_ACCOUNT_RE = re.compile(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,31}\Z")
SAFE_INCIDENT_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}\Z")
THIS_NETWORK_IPV4 = ipaddress.IPv4Network("0.0.0.0/8")


class AnomalyWindow(BaseModel):
    """Sanitized, pre-aggregated telemetry summary sent to the local LLM."""

    source_type: Literal["auth_log", "pcap_flow"]
    offending_ip_token: str
    target_host_token: str
    target_user_tokens: list[str] = Field(default_factory=list)
    event_count: int = Field(..., ge=1)
    event_breakdown: dict[str, int] = Field(default_factory=dict)
    dst_ports: list[int] = Field(default_factory=list)
    sample_sanitized_lines: list[str] = Field(default_factory=list, max_length=5)
    log_injection_detected: bool = False


class LLMIncidentAssessment(BaseModel):
    """Grammar-constrained JSON schema returned by local Ollama."""

    # Strip before length checks so whitespace padding cannot satisfy min_length.
    model_config = ConfigDict(str_strip_whitespace=True)

    attack_summary: str = Field(
        ...,
        min_length=30,
        max_length=400,
        description="Concise 2-3 sentence technical summary of the observed anomaly citing event counts and tokens.",
    )
    mitre_attack_id: AllowedMitreID = Field(
        ...,
        description="Verified MITRE ATT&CK Enterprise technique ID from the allowed list.",
    )
    severity_score: int = Field(
        ...,
        ge=1,
        le=10,
        description="Severity rating from 1 (low) to 10 (critical).",
    )
    confidence: Literal["Low", "Medium", "High"]
    recommended_action: AllowedAction
    target_token: str = Field(
        ...,
        pattern=r"^(\[EXTERNAL_IP_\d+\]|\[INTERNAL_HOST_\d+\]|\[UNKNOWN_SESSION_IP\]|\[HOST_\d+\]|\[USER_\d+\]|\[SUSPICIOUS_USER_PAYLOAD_\d+\]|\[SUSPICIOUS_HOST_PAYLOAD_\d+\]|NONE)$",
    )


class TriageBrief(LLMIncidentAssessment):
    """Final incident triage report enriched with deterministic Python checks."""

    incident_id: str
    mitre_name: str
    mitre_tactic: str
    mitre_url: str
    resolved_target: str
    event_count: int
    log_injection_alert: bool = False
    degraded_inference: bool = False
    ufw_remediation_command: str


def build_ufw_remediation(
    action: AllowedAction,
    resolved_target: str,
    incident_id: str = "SOC-001",
) -> str:
    """Deterministically build an advisory containment command after strict input validation.

    Defends against OWASP LLM10:2026 (Improper Output Handling) and LLM03:2026 (Excessive Agency)
    by validating IPs via Python's ipaddress module rather than trusting LLM-generated shell syntax.
    """
    if not SAFE_INCIDENT_ID_RE.match(incident_id):
        raise ValueError(f"Invalid incident_id format: {incident_id!r}")

    if action in ("BLOCK_IP", "RATE_LIMIT_SSH"):
        ip_obj = ipaddress.IPv4Address(resolved_target)
        if (
            ip_obj.is_loopback
            or ip_obj.is_unspecified
            or ip_obj in THIS_NETWORK_IPV4
            or ip_obj.is_multicast
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or str(ip_obj) == "255.255.255.255"
        ):
            raise ValueError(f"Refusing to block reserved/loopback IPv4 address: {ip_obj}")
        if action == "BLOCK_IP":
            return f"sudo ufw insert 1 deny from {ip_obj} to any comment '{incident_id}'"
        return f"sudo ufw limit from {ip_obj} to any port 22 proto tcp comment '{incident_id}'"

    if action == "LOCK_USER":
        if not SAFE_ACCOUNT_RE.match(resolved_target):
            raise ValueError(f"Unsafe username characters detected in {resolved_target!r}")
        if resolved_target.lower() == "root":
            raise ValueError("Refusing to generate account lockout command for root")
        return f"sudo usermod -L {resolved_target}"

    if action == "MONITOR_ONLY":
        return "# No automated containment required; continue monitoring"

    raise ValueError(f"Unsupported remediation action: {action!r}")
