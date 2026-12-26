"""Deep pure in-process policy: indicator rules, remediation builder, triage and fallback logic."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re

from soc_copilot.core.sanitizer import (
    EXISTING_USER_TOKEN_RE,
    SAFE_USERNAME_RE,
    TOKEN_RE,
    LogSanitizer,
)
from soc_copilot.models import (
    MITRE_CATALOG,
    AllowedAction,
    AllowedMitreID,
    AnomalyWindow,
    LLMIncidentAssessment,
    TriageBrief,
)

EVENT_SSH_FAILED_INVALID_USER = "SSH_FAILED_INVALID_USER"
EVENT_SSH_FAILED_PASSWORD = "SSH_FAILED_PASSWORD"
EVENT_SSH_INVALID_USER = "SSH_INVALID_USER"
EVENT_SSH_ACCEPTED_LOGIN = "SSH_ACCEPTED_LOGIN"
EVENT_SSH_ACCEPTED_LOCAL_SYSTEM_ACCOUNT = "SSH_ACCEPTED_LOCAL_SYSTEM_ACCOUNT"
EVENT_SUDO_UNAUTHORIZED_USER = "SUDO_UNAUTHORIZED_USER"
EVENT_SUDO_INCORRECT_PASSWORD = "SUDO_INCORRECT_PASSWORD"
EVENT_SUDO_PAM_AUTH_FAILURE = "SUDO_PAM_AUTH_FAILURE"
EVENT_NETWORK_SNIFFING_TOOL_OR_PROMISC = "NETWORK_SNIFFING_TOOL_OR_PROMISC"
EVENT_TCP_SYN_SCAN_PROBE = "TCP_SYN_SCAN_PROBE"
EVENT_WEB_PROTOCOL_C2_FLOW = "WEB_PROTOCOL_C2_FLOW"
EVENT_TCP_FLOW_PACKET = "TCP_FLOW_PACKET"

SAFE_INCIDENT_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}\Z")
SAFE_TARGET_TOKEN_RE = re.compile(
    rf"^(?:NONE|{TOKEN_RE.pattern}|\[UNKNOWN_SESSION_IP\])\Z"
)
THIS_NETWORK_IPV4 = ipaddress.IPv4Network("0.0.0.0/8")
_IPV6_RESERVED_NETWORKS = (
    ipaddress.IPv6Network("2001:2::/48"),
    ipaddress.IPv6Network("2001:10::/28"),
    ipaddress.IPv6Network("2001:20::/28"),
)

_SSH_FAILURE_EVENTS = (
    EVENT_SSH_FAILED_INVALID_USER,
    EVENT_SSH_FAILED_PASSWORD,
    EVENT_SSH_INVALID_USER,
)

DEGRADED_SUMMARY_PREFIX = "[DEGRADED: LOCAL LLM INFERENCE UNAVAILABLE]"
DEGRADED_SUMMARY_MAX_CHARS = 400


@dataclass(frozen=True)
class IndicatorRule:
    """Single rule driving both LLM prompt mapping guidance and deterministic degraded fallback."""

    indicators: tuple[str, ...]
    prompt_line: str | None
    mitre_id: AllowedMitreID
    fallback_severity: int
    fallback_kind: str = "any"
    fallback_priority: int = 0


INDICATOR_RULES: tuple[IndicatorRule, ...] = (
    IndicatorRule(
        indicators=(
            EVENT_SUDO_UNAUTHORIZED_USER,
            EVENT_SUDO_INCORRECT_PASSWORD,
            EVENT_SUDO_PAM_AUTH_FAILURE,
        ),
        prompt_line=(
            "   - If event_breakdown contains SUDO_UNAUTHORIZED_USER, SUDO_INCORRECT_PASSWORD, "
            "or SUDO_PAM_AUTH_FAILURE -> ALWAYS select T1548.003 (recommended_action: LOCK_USER)"
        ),
        mitre_id="T1548.003",
        fallback_severity=8,
        fallback_priority=10,
    ),
    IndicatorRule(
        indicators=_SSH_FAILURE_EVENTS,
        prompt_line=(
            "   - SSH brute-force against 1 username -> T1110.001 "
            "(recommended_action: BLOCK_IP or RATE_LIMIT_SSH)"
        ),
        mitre_id="T1110.001",
        fallback_severity=7,
        fallback_kind="ssh_single",
        fallback_priority=60,
    ),
    IndicatorRule(
        indicators=_SSH_FAILURE_EVENTS,
        prompt_line=(
            "   - SSH brute-force across multiple usernames -> T1110.003 "
            "(recommended_action: BLOCK_IP)"
        ),
        mitre_id="T1110.003",
        fallback_severity=7,
        fallback_kind="ssh_multi",
        fallback_priority=55,
    ),
    IndicatorRule(
        indicators=(EVENT_SSH_ACCEPTED_LOGIN,),
        prompt_line=(
            "   - Successful login after brute-force failures (when no SUDO_* failures exist) -> "
            "T1078 or T1110.003 (recommended_action: BLOCK_IP)"
        ),
        mitre_id="T1078",
        fallback_severity=6,
        fallback_priority=70,
    ),
    IndicatorRule(
        indicators=(EVENT_SSH_ACCEPTED_LOCAL_SYSTEM_ACCOUNT,),
        prompt_line=(
            "   - SSH_ACCEPTED_LOCAL_SYSTEM_ACCOUNT (root/system account login) -> T1078.003 "
            "(recommended_action: BLOCK_IP)"
        ),
        mitre_id="T1078.003",
        fallback_severity=8,
        fallback_priority=30,
    ),
    IndicatorRule(
        indicators=(EVENT_TCP_SYN_SCAN_PROBE,),
        prompt_line=(
            "   - Multi-port TCP SYN scan (TCP_SYN_SCAN_PROBE) -> T1046 "
            "(recommended_action: BLOCK_IP)"
        ),
        mitre_id="T1046",
        fallback_severity=6,
        fallback_kind="syn_scan",
        fallback_priority=40,
    ),
    IndicatorRule(
        indicators=(EVENT_NETWORK_SNIFFING_TOOL_OR_PROMISC,),
        prompt_line=(
            "   - NETWORK_SNIFFING_TOOL_OR_PROMISC (tcpdump/tshark/promiscuous mode) -> T1040 "
            "(recommended_action: LOCK_USER or BLOCK_IP)"
        ),
        mitre_id="T1040",
        fallback_severity=8,
        fallback_priority=20,
    ),
    IndicatorRule(
        indicators=(EVENT_WEB_PROTOCOL_C2_FLOW,),
        prompt_line=(
            "   - WEB_PROTOCOL_C2_FLOW (high-volume web port 80/443/8080/8443 flow) -> T1071.001 "
            "(recommended_action: MONITOR_ONLY)"
        ),
        mitre_id="T1071.001",
        fallback_severity=6,
        fallback_priority=45,
    ),
    IndicatorRule(
        indicators=(EVENT_TCP_FLOW_PACKET, EVENT_TCP_SYN_SCAN_PROBE),
        prompt_line=None,
        mitre_id="T1046",
        fallback_severity=5,
        fallback_kind="pcap_flow",
        fallback_priority=80,
    ),
)


@dataclass(frozen=True, slots=True)
class Remediation:
    """Resolved containment command paired with its SI-12 tokenized audit command."""

    command: str
    tokenized_command: str


def format_prompt_mapping_guidance() -> str:
    """Return the exact mapping-guidance bullet lines derived from INDICATOR_RULES."""
    return "\n".join(rule.prompt_line for rule in INDICATOR_RULES if rule.prompt_line is not None)


def _is_syn_port_scan(window: AnomalyWindow) -> bool:
    """Return True when a window shows genuine TCP SYN port-scan evidence (not a lone handshake SYN)."""
    syn_count = window.event_breakdown.get(EVENT_TCP_SYN_SCAN_PROBE, 0)
    return syn_count >= 5 or (syn_count >= 2 and len(window.dst_ports) >= 2)


def _ip_block_unsafe(window: AnomalyWindow) -> bool:
    """Return True when blocking the window's offending IP would be a self-inflicted outage.

    Applies to pcap_flow windows without genuine TCP SYN scan evidence: an internal source is
    ordinary outbound web traffic, and an external source talking to an internal host on web
    ports is ordinary inbound client traffic, not containable C2.
    """
    if window.source_type != "pcap_flow" or _is_syn_port_scan(window):
        return False
    if window.offending_ip_token.startswith("[INTERNAL_HOST_"):
        return True
    return (
        window.target_host_token.startswith("[INTERNAL_HOST_")
        and window.event_breakdown.get(EVENT_WEB_PROTOCOL_C2_FLOW, 0) > 0
    )


def _is_reserved_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return (
            ip_obj.is_loopback
            or ip_obj.is_unspecified
            or ip_obj in THIS_NETWORK_IPV4
            or ip_obj.is_multicast
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or str(ip_obj) == "255.255.255.255"
        )
    if ip_obj.ipv4_mapped is not None:
        return _is_reserved_ip(ip_obj.ipv4_mapped)
    if ip_obj.sixtofour is not None:
        return _is_reserved_ip(ip_obj.sixtofour)
    return (
        ip_obj.is_loopback
        or ip_obj.is_unspecified
        or ip_obj.is_link_local
        or ip_obj.is_site_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or any(ip_obj in net for net in _IPV6_RESERVED_NETWORKS)
    )


def _is_blockable_ip(ip_str: str) -> bool:
    """Return True when ip_str is a valid non-reserved IPv4/IPv6 address safe for UFW."""
    if "%" in ip_str:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not _is_reserved_ip(ip_obj)


def _lockable_user_tokens(window: AnomalyWindow, sanitizer: LogSanitizer) -> list[str]:
    """Return [USER_N] tokens that resolve to a safe, non-root account (LOCK_USER candidates)."""
    return [
        t
        for t in window.target_user_tokens
        if t.startswith("[USER_")
        and (u := sanitizer.resolve_token(t))
        and u.lower() != "root"
        and SAFE_USERNAME_RE.match(u) is not None
    ]


def build_remediation(
    action: AllowedAction,
    resolved_target: str,
    incident_id: str = "SOC-001",
    target_token: str = "NONE",
) -> Remediation:
    """Validate inputs once and build both resolved and SI-12 tokenized containment commands.

    Defends against OWASP LLM10:2026 (Improper Output Handling) and LLM03:2026 (Excessive Agency)
    by validating IPs via Python's ipaddress module rather than trusting LLM-generated shell syntax.
    """
    if not SAFE_INCIDENT_ID_RE.match(incident_id):
        raise ValueError(f"Invalid incident_id format: {incident_id!r}")
    if not SAFE_TARGET_TOKEN_RE.match(target_token):
        raise ValueError(f"Invalid target_token format: {target_token!r}")

    if action in ("BLOCK_IP", "RATE_LIMIT_SSH"):
        if "%" in resolved_target:
            raise ipaddress.AddressValueError(
                f"Zone-scoped IPv6 address not permitted for UFW: {resolved_target!r}"
            )
        try:
            ip_obj = ipaddress.ip_address(resolved_target)
        except ValueError as exc:
            raise ipaddress.AddressValueError(str(exc)) from exc
        if _is_reserved_ip(ip_obj):
            raise ValueError(f"Refusing to block reserved/loopback IP address: {ip_obj}")
        if action == "BLOCK_IP":
            return Remediation(
                command=f"sudo ufw insert 1 deny from {ip_obj} to any comment '{incident_id}'",
                tokenized_command=(
                    f"sudo ufw insert 1 deny from {target_token} to any comment '{incident_id}'"
                ),
            )
        return Remediation(
            command=f"sudo ufw limit from {ip_obj} to any port 22 proto tcp comment '{incident_id}'",
            tokenized_command=(
                f"sudo ufw limit from {target_token} to any port 22 proto tcp comment '{incident_id}'"
            ),
        )

    if action == "LOCK_USER":
        if not SAFE_USERNAME_RE.match(resolved_target):
            raise ValueError(f"Unsafe username characters detected in {resolved_target!r}")
        if resolved_target.lower() == "root":
            raise ValueError("Refusing to generate account lockout command for root")
        return Remediation(
            command=f"sudo usermod -L {resolved_target}",
            tokenized_command=f"sudo usermod -L {target_token}",
        )

    if action == "MONITOR_ONLY":
        command = "# No automated containment required; continue monitoring"
        return Remediation(command=command, tokenized_command=command)

    raise ValueError(f"Unsupported remediation action: {action!r}")


def format_lock_user_caveat(target: str, *, compact: bool = False) -> str:
    """Return the LOCK_USER caveat text for Markdown (compact=False) or Rich tables (compact=True)."""
    if compact:
        return (
            "[yellow]usermod -L locks password hash only; pair with 'sudo chage -E 0 "
            f"{target}' & revoke ~/.ssh/authorized_keys to block SSH key logins.[/yellow]"
        )
    return (
        "> **SSH Public-Key & Session Caveat (`LOCK_USER`):** "
        f"`sudo usermod -L {target}` only locks the `/etc/shadow` password hash (`!` prefix) and "
        "does **not** block SSH public-key authentication (`~/.ssh/authorized_keys`) or terminate "
        "active TTY sessions. To fully contain key-authenticated accounts, pair with "
        f"`sudo chage -E 0 {target}`, revoke/comment `~/.ssh/authorized_keys`, and terminate active "
        f"sessions (`sudo loginctl terminate-user {target}`)."
    )


def build_triage_brief(
    window: AnomalyWindow,
    assessment: LLMIncidentAssessment,
    sanitizer: LogSanitizer,
    incident_id: str = "SOC-001",
    escalate_threshold: int | None = None,
    degraded_inference: bool = False,
) -> TriageBrief:
    """Deterministically resolve tokens, self-heal LLM action/token mismatches, and build TriageBrief."""
    action: AllowedAction = assessment.recommended_action
    chosen_token = assessment.target_token
    resolved_target = "NONE"

    # Optional policy escalation: only override MONITOR_ONLY to BLOCK_IP when escalate_threshold is configured
    if (
        action == "MONITOR_ONLY"
        and escalate_threshold is not None
        and assessment.severity_score >= escalate_threshold
    ):
        action = "BLOCK_IP"
        chosen_token = window.offending_ip_token

    if action == "MONITOR_ONLY":
        chosen_token = "NONE"
        resolved_target = "NONE"

    elif action in ("BLOCK_IP", "RATE_LIMIT_SSH"):
        # An IP block/rate-limit may only ever target the window's offending source, never the
        # victim (target_host_token) the LLM might name by swapping source and destination.
        chosen_token = window.offending_ip_token
        if _ip_block_unsafe(window):
            action = "MONITOR_ONLY"
            chosen_token = "NONE"
            resolved_target = "NONE"
        else:
            candidate_ip = sanitizer.resolve_token(chosen_token) or ""
            if _is_blockable_ip(candidate_ip):
                resolved_target = candidate_ip
            else:
                # When offending_ip_token is [UNKNOWN_SESSION_IP] or resolves to an un-blockable
                # address (e.g. loopback, link-local, reserved, or zone-scoped IPv6), prefer
                # locking a valid non-root user if available, otherwise fall back to monitoring.
                clean_users = _lockable_user_tokens(window, sanitizer)
                if clean_users:
                    action = "LOCK_USER"
                    chosen_token = clean_users[0]
                    resolved_target = sanitizer.resolve_token(chosen_token) or ""
                else:
                    action = "MONITOR_ONLY"
                    chosen_token = "NONE"
                    resolved_target = "NONE"

    elif action == "LOCK_USER":
        clean_users = _lockable_user_tokens(window, sanitizer)
        if chosen_token in clean_users:
            resolved_target = sanitizer.resolve_token(chosen_token) or ""
        elif clean_users:
            chosen_token = clean_users[0]
            resolved_target = sanitizer.resolve_token(chosen_token) or ""
        else:
            candidate_ip = sanitizer.resolve_token(window.offending_ip_token) or ""
            if not _ip_block_unsafe(window) and _is_blockable_ip(candidate_ip):
                action = "BLOCK_IP"
                chosen_token = window.offending_ip_token
                resolved_target = candidate_ip
            else:
                action = "MONITOR_ONLY"
                chosen_token = "NONE"
                resolved_target = "NONE"

    remediation = build_remediation(
        action,
        resolved_target,
        incident_id=incident_id,
        target_token=chosen_token,
    )

    mitre_meta = MITRE_CATALOG[assessment.mitre_attack_id]
    summary = assessment.attack_summary.strip()
    if window.log_injection_detected and "[ALERT: OWASP LLM01" not in summary:
        prefix = "[ALERT: OWASP LLM01 Log-Injection Payload Neutralized] "
        combined = f"{prefix}{summary}"
        summary = (
            combined
            if len(combined) <= DEGRADED_SUMMARY_MAX_CHARS
            else combined[: DEGRADED_SUMMARY_MAX_CHARS - 3] + "..."
        )

    return TriageBrief(
        incident_id=incident_id,
        attack_summary=summary,
        mitre_attack_id=assessment.mitre_attack_id,
        mitre_name=mitre_meta["name"],
        mitre_tactic=mitre_meta["tactic"],
        mitre_url=mitre_meta["url"],
        severity_score=assessment.severity_score,
        confidence=assessment.confidence,
        recommended_action=action,
        target_token=chosen_token,
        resolved_target=resolved_target,
        event_count=window.event_count,
        log_injection_alert=window.log_injection_detected,
        degraded_inference=degraded_inference,
        ufw_remediation_command=remediation.command,
    )


def _rule_matches(window: AnomalyWindow, rule: IndicatorRule) -> bool:
    if rule.fallback_kind == "any":
        return any(window.event_breakdown.get(name) for name in rule.indicators)
    if rule.fallback_kind == "syn_scan":
        return _is_syn_port_scan(window)
    if rule.fallback_kind == "pcap_flow":
        return window.source_type == "pcap_flow" and any(
            window.event_breakdown.get(name) for name in rule.indicators
        )
    ssh_failures = sum(window.event_breakdown.get(name, 0) for name in _SSH_FAILURE_EVENTS)
    if ssh_failures <= 0:
        return False
    distinct_users = len(
        {
            token
            for token in window.target_user_tokens
            if EXISTING_USER_TOKEN_RE.match(token) is not None
        }
    )
    if rule.fallback_kind == "ssh_multi":
        return distinct_users > 1
    if rule.fallback_kind == "ssh_single":
        return distinct_users <= 1
    return False


def build_degraded_assessment(window: AnomalyWindow, error: str) -> LLMIncidentAssessment:
    """Classify a window deterministically when local inference is unavailable.

    Never invents an attribution: the technique is selected from parser event indicators using
    the same rules the system prompt gives the model, confidence is pinned to "Low", and the
    action is MONITOR_ONLY so a failed inference can never trigger containment.
    """
    mitre_id: AllowedMitreID = "T1078"
    severity = 5
    for rule in sorted(INDICATOR_RULES, key=lambda r: r.fallback_priority):
        if _rule_matches(window, rule):
            mitre_id, severity = rule.mitre_id, rule.fallback_severity
            break

    breakdown = ", ".join(f"{name}={count}" for name, count in sorted(window.event_breakdown.items()))
    summary = (
        f"{DEGRADED_SUMMARY_PREFIX} {window.event_count} correlated {window.source_type} events "
        f"({breakdown}) classified by deterministic fallback rules because local inference failed "
        f"({error[:100]}). Manual Tier-2 validation required."
    )
    if len(summary) > DEGRADED_SUMMARY_MAX_CHARS:
        summary = summary[: DEGRADED_SUMMARY_MAX_CHARS - 3] + "..."

    return LLMIncidentAssessment(
        attack_summary=summary,
        mitre_attack_id=mitre_id,
        severity_score=severity,
        confidence="Low",
        recommended_action="MONITOR_ONLY",
        target_token="NONE",
    )
