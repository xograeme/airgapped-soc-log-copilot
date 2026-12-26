"""Pydantic data contracts and 8-ID MITRE ATT&CK allowlist."""

from __future__ import annotations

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
        pattern=r"^(\[EXTERNAL_IP_[0-9]+\]|\[INTERNAL_HOST_[0-9]+\]|\[UNKNOWN_SESSION_IP\]|\[HOST_[0-9]+\]|\[USER_[0-9]+\]|\[SUSPICIOUS_USER_PAYLOAD_[0-9]+\]|\[SUSPICIOUS_HOST_PAYLOAD_[0-9]+\]|NONE)$",
    )


class TriageBrief(LLMIncidentAssessment):
    """Final incident triage report enriched with deterministic Python checks."""

    incident_id: str
    mitre_name: str
    mitre_tactic: str
    mitre_url: str
    resolved_target: str
    event_count: int = Field(..., ge=1)
    log_injection_alert: bool = False
    degraded_inference: bool = False
    ufw_remediation_command: str
