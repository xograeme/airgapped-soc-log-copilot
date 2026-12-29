"""Pydantic data contracts and 8-ID MITRE ATT&CK allowlist."""

from __future__ import annotations

from typing import Literal
import unicodedata

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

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


class WindowTiming(BaseModel):
    """Timing attached to parser output and carried through to analyst reports."""

    first_seen: str | None = None
    last_seen: str | None = None
    window_seconds: int | None = Field(default=None, ge=1, le=86400)
    session_ttl_seconds: int | None = Field(default=None, ge=1, le=604800)
    synthetic_year: bool = False


class AnomalyWindow(WindowTiming):
    """Sanitized, pre-aggregated telemetry summary sent to the local LLM."""

    source_type: Literal["auth_log", "pcap_flow"]
    offending_ip_token: str
    target_host_token: str
    target_user_tokens: list[str] = Field(default_factory=list)
    event_count: int = Field(..., ge=1)
    event_breakdown: dict[str, int] = Field(default_factory=dict)
    dst_ports: list[int] = Field(default_factory=list)
    review_only: bool = Field(default=False, exclude_if=lambda value: not value)
    syn_port_count: int | None = Field(default=None, ge=0, le=65535)
    failed_user_count: int | None = Field(default=None, ge=0)
    login_after_failures: bool = False
    local_login_after_failures: bool = False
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
    disposition: Literal["CLASSIFIED", "INSUFFICIENT_EVIDENCE"] = "CLASSIFIED"
    mitre_attack_id: AllowedMitreID | None = Field(
        ...,
        description="Evidence-supported allowlisted technique, or null for INSUFFICIENT_EVIDENCE.",
    )
    severity_score: int = Field(
        ...,
        strict=True,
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

    @model_validator(mode="before")
    @classmethod
    def normalize_disposition(cls, data: object) -> object:
        if isinstance(data, dict):
            data = dict(data)
            if data.get("disposition") == "INSUFFICIENT_EVIDENCE":
                data.setdefault("mitre_attack_id", None)
            if "mitre_attack_id" in data and data["mitre_attack_id"] is None:
                data.setdefault("disposition", "INSUFFICIENT_EVIDENCE")
                data.update(recommended_action="MONITOR_ONLY", target_token="NONE")
        return data

    @model_validator(mode="after")
    def validate_classification(self) -> LLMIncidentAssessment:
        if (self.disposition == "CLASSIFIED") != (self.mitre_attack_id is not None):
            raise ValueError("Disposition must agree with the presence of a MITRE technique")
        return self

    @field_validator("attack_summary")
    @classmethod
    def require_visible_summary(cls, value: str) -> str:
        # Count visible text without letting controls or combining marks pad a short response.
        visible = "".join(ch for ch in value if unicodedata.category(ch)[0] not in "CM")
        if len(" ".join(visible.split())) < 30:
            raise ValueError("Summary must contain at least 30 characters of visible prose")
        return value


class TriageBrief(LLMIncidentAssessment, WindowTiming):
    """Final incident triage report enriched with deterministic Python checks."""

    incident_id: str
    mitre_name: str | None = None
    mitre_tactic: str | None = None
    mitre_url: str | None = None
    resolved_target: str
    event_count: int = Field(..., ge=1)
    log_injection_alert: bool = False
    degraded_inference: bool = False
    ufw_remediation_command: str
