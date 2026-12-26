"""Static Linux auth.log and tshark PCAP/TSV anomaly parsers and aggregators."""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
from pathlib import Path
import re
import subprocess
from typing import Iterable
import warnings

from soc_copilot.core.sanitizer import (
    IPV4_RE,
    IPV6_CANDIDATE_RE,
    SYSLOG_HEADER_HOST_RE,
    LogSanitizer,
)
from soc_copilot.models import AnomalyWindow
from soc_copilot.policy import (
    EVENT_NETWORK_SNIFFING_TOOL_OR_PROMISC,
    EVENT_SSH_ACCEPTED_LOCAL_SYSTEM_ACCOUNT,
    EVENT_SSH_ACCEPTED_LOGIN,
    EVENT_SSH_FAILED_INVALID_USER,
    EVENT_SSH_FAILED_PASSWORD,
    EVENT_SSH_INVALID_USER,
    EVENT_SUDO_INCORRECT_PASSWORD,
    EVENT_SUDO_PAM_AUTH_FAILURE,
    EVENT_SUDO_UNAUTHORIZED_USER,
    EVENT_TCP_FLOW_PACKET,
    EVENT_TCP_SYN_SCAN_PROBE,
    EVENT_WEB_PROTOCOL_C2_FLOW,
)

MAX_LINE_LENGTH = 300
MAX_PARSE_LINE_LENGTH = 4096
MAX_SAMPLE_LINES = 5
UNKNOWN_SESSION_IP = "[UNKNOWN_SESSION_IP]"

_SSHD_PREFIX = r"sshd(?:-session)?\[\d+\]:\s+"
SSH_FAILED_INVALID_RE = re.compile(
    _SSHD_PREFIX
    + r"Failed (?:password|publickey) for invalid user\s+(\S+)\s+from\s+(\S+)"
)
SSH_FAILED_VALID_RE = re.compile(
    _SSHD_PREFIX
    + r"Failed (?:password|publickey|keyboard-interactive(?:/pam)?) for\s+(?!invalid user\s)(\S+)\s+from\s+(\S+)"
)
SSH_INVALID_USER_STANDALONE_RE = re.compile(
    _SSHD_PREFIX + r"Invalid user\s+(\S+)\s+from\s+(\S+)"
)
SSH_ACCEPTED_RE = re.compile(
    _SSHD_PREFIX
    + r"Accepted (?:password|publickey|keyboard-interactive(?:/pam)?) for\s+(\S+)\s+from\s+(\S+)"
)
SUDO_NOT_SUDOERS_RE = re.compile(r"sudo:\s+(\S+)\s+:\s+user NOT in sudoers")
SUDO_INCORRECT_PW_RE = re.compile(
    r"sudo:\s+(\S+)\s+:\s+\d+\s+incorrect password attempts?"
)
SUDO_PAM_FAIL_RE = re.compile(
    r"sudo:\s+pam_unix\(sudo:auth\):\s+authentication failure;.*?\bruser=(\S+)\s+rhost=(\S*)"
)
SNIFFING_LOG_RE = re.compile(
    r"(?:sudo:\s+(\S+)\s+:.*?\bCOMMAND=[^\n]*\b(?:tcpdump|tshark|wireshark|dumpcap|ettercap)\b"
    r"|kernel:.*?device\s+(\S+)\s+entered promiscuous mode)",
    re.IGNORECASE,
)

LOCAL_SYSTEM_ACCOUNTS = {
    "root",
    "daemon",
    "bin",
    "sys",
    "sync",
    "www-data",
    "backup",
    "nobody",
    "sshd",
    "postgres",
    "mysql",
    "ubuntu",
    "debian",
}
WEB_C2_PORTS = {80, 443, 8080, 8443}
EPOCH_RE = re.compile(r"^\d+(?:\.\d+)?\Z")
HEADER_FIELD_RE = re.compile(r"^[a-z0-9_.]+\Z")

SYN_TRUE_VALUES = {"1", "true", "0x00000001", "0x01", "set"}
ACK_TRUE_VALUES = {"1", "true", "0x00000001", "0x01", "set"}


@dataclass
class _AggregationBucket:
    """Internal accumulator for grouping events per offending source IP and target host."""

    offending_ip_token: str
    target_host_token: str
    target_user_tokens: list[str] = field(default_factory=list)
    user_event_counts: dict[str, int] = field(default_factory=dict)
    event_count: int = 0
    event_breakdown: dict[str, int] = field(default_factory=dict)
    dst_ports: set[int] = field(default_factory=set)
    sample_sanitized_lines: list[str] = field(default_factory=list)
    sample_slot_pairs: list[tuple[str, str]] = field(default_factory=list)
    seen_event_user_pairs: set[tuple[str, str]] = field(default_factory=set)
    log_injection_detected: bool = False
    injection_sample_slots: set[int] = field(default_factory=set)
    next_evict_slot: int = 1

def _canonicalize_ip(ip_str: str) -> str | None:
    """Return the canonical compressed IPv4/IPv6 string, or None if invalid."""
    candidate = ip_str.strip()
    if len(candidate) >= 2 and candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _extract_valid_ips(text: str) -> list[str]:
    """Return canonical valid IPv4/IPv6 addresses found in text."""
    ips: list[str] = []
    for cand in IPV4_RE.findall(text):
        if (ip := _canonicalize_ip(cand)) is not None:
            ips.append(ip)
    for cand in IPV6_CANDIDATE_RE.findall(text):
        stripped = cand[:-1] if cand.endswith(":") and not cand.endswith("::") else cand
        if (ip := _canonicalize_ip(stripped)) is not None:
            ips.append(ip)
    return ips


def parse_auth_log(
    log_path: Path | str,
    sanitizer: LogSanitizer,
    threshold: int = 5,
) -> list[AnomalyWindow]:
    """Parse a static Linux auth.log file and aggregate security events by source IP and target host."""
    if isinstance(threshold, bool) or threshold < 1:
        raise ValueError("threshold must be >= 1")
    path = Path(log_path)
    if not path.is_file():
        raise FileNotFoundError(f"Auth log file not found: {path}")

    # Session IPs are learned chronologically and scoped per (host, user) ONLY from authenticated
    # SSH logins or PAM rhost= (never from unauthenticated SSH password failures, which would let
    # an external attacker spoof an active session IP for local sudo commands). A login that
    # appears later in the file, or on a different host, never retroactively attributes earlier
    # sudo events.
    user_session_ip: dict[tuple[str, str], str] = {}
    host_last_session_ip: dict[str, str] = {}

    buckets: dict[tuple[str, ...], _AggregationBucket] = {}
    poisoned_ips: set[str] = set()
    unattributed_injection_hosts: set[str] = set()

    # Single streaming forward pass: extract events, sanitize PII/IPs, and aggregate per (ip_token, target_host)
    with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
        for raw_line in handle:
            full_line = sanitizer.strip_control_chars(raw_line.strip())
            if not full_line:
                continue
            parse_line = full_line[:MAX_PARSE_LINE_LENGTH]
            host_match = SYSLOG_HEADER_HOST_RE.match(parse_line)
            raw_host = host_match.group(2) if host_match else "unknown-host"

            # Scan the full untruncated line for prompt-injection phrases before slicing
            line_has_prompt_injection = sanitizer.scan_line(full_line)

            event_type: str | None = None
            username: str | None = None
            src_ip: str | None = None
            is_sudo_event = False
            is_kernel_promisc = False

            if m := SSH_FAILED_INVALID_RE.search(parse_line):
                event_type = EVENT_SSH_FAILED_INVALID_USER
                username, src_ip = m.group(1), _canonicalize_ip(m.group(2))
            elif m := SSH_FAILED_VALID_RE.search(parse_line):
                event_type = EVENT_SSH_FAILED_PASSWORD
                username, src_ip = m.group(1), _canonicalize_ip(m.group(2))
            elif m := SSH_INVALID_USER_STANDALONE_RE.search(parse_line):
                event_type = EVENT_SSH_INVALID_USER
                username, src_ip = m.group(1), _canonicalize_ip(m.group(2))
            elif m := SSH_ACCEPTED_RE.search(parse_line):
                username, src_ip = m.group(1), _canonicalize_ip(m.group(2))
                event_type = (
                    EVENT_SSH_ACCEPTED_LOCAL_SYSTEM_ACCOUNT
                    if username.lower() in LOCAL_SYSTEM_ACCOUNTS
                    else EVENT_SSH_ACCEPTED_LOGIN
                )
                if src_ip:
                    user_session_ip[(raw_host, username)] = src_ip
                    host_last_session_ip[raw_host] = src_ip
            elif m := SUDO_NOT_SUDOERS_RE.search(parse_line):
                event_type = EVENT_SUDO_UNAUTHORIZED_USER
                username = m.group(1)
                src_ip = user_session_ip.get((raw_host, username), UNKNOWN_SESSION_IP)
                is_sudo_event = True
            elif m := SUDO_INCORRECT_PW_RE.search(parse_line):
                event_type = EVENT_SUDO_INCORRECT_PASSWORD
                username = m.group(1)
                src_ip = user_session_ip.get((raw_host, username), UNKNOWN_SESSION_IP)
                is_sudo_event = True
            elif m := SUDO_PAM_FAIL_RE.search(parse_line):
                event_type = EVENT_SUDO_PAM_AUTH_FAILURE
                username = m.group(1)
                rhost = _canonicalize_ip(m.group(2))
                if rhost:
                    src_ip = rhost
                    user_session_ip[(raw_host, username)] = rhost
                    host_last_session_ip[raw_host] = rhost
                else:
                    src_ip = user_session_ip.get((raw_host, username), UNKNOWN_SESSION_IP)
                is_sudo_event = True
            elif m := SNIFFING_LOG_RE.search(parse_line):
                event_type = EVENT_NETWORK_SNIFFING_TOOL_OR_PROMISC
                sudo_user = m.group(1)
                if sudo_user:
                    username = sudo_user
                    src_ip = user_session_ip.get((raw_host, username), UNKNOWN_SESSION_IP)
                else:
                    # Kernel promiscuous-mode lines carry no user: prefer the host's most recent
                    # session before falling back to root, without polluting the vault with "root".
                    is_kernel_promisc = True
                    username = None
                    src_ip = (
                        host_last_session_ip.get(raw_host)
                        or user_session_ip.get((raw_host, "root"))
                        or UNKNOWN_SESSION_IP
                    )
                is_sudo_event = True

            if not event_type:
                if line_has_prompt_injection:
                    line_ips = _extract_valid_ips(full_line)
                    if line_ips:
                        poisoned_ips.update(line_ips)
                    else:
                        unattributed_injection_hosts.add(sanitizer.sanitize_hostname(raw_host))
                continue
            if not src_ip or (not username and not is_kernel_promisc):
                if line_has_prompt_injection:
                    unattributed_injection_hosts.add(sanitizer.sanitize_hostname(raw_host))
                continue
            if src_ip != UNKNOWN_SESSION_IP and _canonicalize_ip(src_ip) is None:
                if line_has_prompt_injection:
                    unattributed_injection_hosts.add(sanitizer.sanitize_hostname(raw_host))
                continue
            if line_has_prompt_injection and src_ip != UNKNOWN_SESSION_IP:
                poisoned_ips.add(src_ip)

            result = sanitizer.sanitize_line(
                parse_line,
                host=raw_host,
                username=username,
                ip=None if src_ip == UNKNOWN_SESSION_IP else src_ip,
            )
            target_host = result.host_token
            user_token = result.user_token
            ip_token = UNKNOWN_SESSION_IP if src_ip == UNKNOWN_SESSION_IP else result.ip_token
            sanitized_line = result.text[:MAX_LINE_LENGTH]

            # True only when THIS specific line carried an injection/suspicious payload, not merely
            # because an earlier line from the same IP poisoned the bucket.
            line_itself_had_injection = result.injection_detected or line_has_prompt_injection

            bucket_key: tuple[str, ...] = (
                (ip_token, target_host, user_token or "[KERNEL]")
                if ip_token == UNKNOWN_SESSION_IP
                else (ip_token, target_host)
            )
            bucket = buckets.get(bucket_key)
            if bucket is None:
                bucket = _AggregationBucket(
                    offending_ip_token=ip_token,
                    target_host_token=target_host,
                )
                buckets[bucket_key] = bucket

            bucket.event_count += 1
            bucket.event_breakdown[event_type] = bucket.event_breakdown.get(event_type, 0) + 1
            if not is_sudo_event:
                bucket.dst_ports.add(22)

            if username and not (is_sudo_event and username.lower() == "root") and user_token:
                bucket.user_event_counts[user_token] = bucket.user_event_counts.get(user_token, 0) + 1
                if user_token not in bucket.target_user_tokens:
                    bucket.target_user_tokens.append(user_token)

            if line_itself_had_injection or src_ip in poisoned_ips:
                bucket.log_injection_detected = True

            # Prioritize diverse (event_type, user_token) pairs within the 5-line sample cap.
            # Slots holding an injection-bearing line are never overwritten by later clean lines.
            pair_key = (event_type, user_token)
            if len(bucket.sample_sanitized_lines) < MAX_SAMPLE_LINES:
                if line_itself_had_injection:
                    bucket.injection_sample_slots.add(len(bucket.sample_sanitized_lines))
                bucket.sample_sanitized_lines.append(sanitized_line)
                bucket.sample_slot_pairs.append(pair_key)
                bucket.seen_event_user_pairs.add(pair_key)
            elif pair_key not in bucket.seen_event_user_pairs or line_itself_had_injection:
                pair_counts: dict[tuple[str, str], int] = {}
                for existing_pair in bucket.sample_slot_pairs:
                    pair_counts[existing_pair] = pair_counts.get(existing_pair, 0) + 1

                # Prefer replacing a non-injection slot whose (event_type, user_token) is duplicated.
                slot = next(
                    (
                        i
                        for i in range(1, MAX_SAMPLE_LINES)
                        if i not in bucket.injection_sample_slots
                        and pair_counts.get(bucket.sample_slot_pairs[i], 0) > 1
                    ),
                    None,
                )
                if slot is None:
                    # Fall back to round-robin over non-injection slots 1..MAX_SAMPLE_LINES-1.
                    span = MAX_SAMPLE_LINES - 1
                    for offset in range(span):
                        candidate = ((bucket.next_evict_slot - 1 + offset) % span) + 1
                        if candidate not in bucket.injection_sample_slots:
                            slot = candidate
                            bucket.next_evict_slot = (candidate % span) + 1
                            break

                if slot is not None:
                    bucket.sample_sanitized_lines[slot] = sanitized_line
                    bucket.sample_slot_pairs[slot] = pair_key
                    if line_itself_had_injection:
                        bucket.injection_sample_slots.add(slot)
                bucket.seen_event_user_pairs.add(pair_key)

    windows: list[AnomalyWindow] = []
    for bucket in buckets.values():
        if bucket.event_count >= threshold:
            raw_bucket_ip = sanitizer.resolve_token(bucket.offending_ip_token)
            ranked_users = [
                u
                for _, u in sorted(
                    enumerate(bucket.target_user_tokens),
                    key=lambda item: (-bucket.user_event_counts.get(item[1], 0), item[0]),
                )
            ]
            windows.append(
                AnomalyWindow(
                    source_type="auth_log",
                    offending_ip_token=bucket.offending_ip_token,
                    target_host_token=bucket.target_host_token,
                    target_user_tokens=ranked_users,
                    event_count=bucket.event_count,
                    event_breakdown=bucket.event_breakdown,
                    dst_ports=sorted(bucket.dst_ports),
                    sample_sanitized_lines=bucket.sample_sanitized_lines[:MAX_SAMPLE_LINES],
                    log_injection_detected=(
                        bucket.log_injection_detected
                        or (raw_bucket_ip in poisoned_ips if raw_bucket_ip else False)
                        or (bucket.target_host_token in unattributed_injection_hosts)
                    ),
                )
            )
    return windows


def extract_pcap_to_tsv(
    pcap_path: Path | str,
    timeout_seconds: int = 10,
) -> str:
    """Run tshark -r <pcap_path> -T fields with shell=False and return TSV text."""
    path = Path(pcap_path)
    proc = subprocess.run(
        [
            "tshark",
            "-n",
            "-r",
            str(path),
            "-T",
            "fields",
            "-E",
            "header=y",
            "-E",
            "separator=/t",
            "-e",
            "frame.time_epoch",
            "-e",
            "ip.src",
            "-e",
            "ip.dst",
            "-e",
            "ipv6.src",
            "-e",
            "ipv6.dst",
            "-e",
            "tcp.dstport",
            "-e",
            "tcp.flags.syn",
            "-e",
            "tcp.flags.ack",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_seconds,
        check=True,
        shell=False,
    )
    return proc.stdout


def _parse_tsv_lines(
    raw_lines: Iterable[str],
    sanitizer: LogSanitizer,
    threshold: int,
) -> list[AnomalyWindow]:
    """Stream-parse tshark TSV lines into aggregated flow AnomalyWindows."""
    if isinstance(threshold, bool) or threshold < 1:
        raise ValueError("threshold must be >= 1")
    buckets: dict[tuple[str, str], _AggregationBucket] = {}
    poisoned_ips: set[str] = set()
    header_seen = False
    header_has_ipv6 = False

    def _first_valid_ip(cell: str) -> str | None:
        for seg in cell.split(","):
            if (ip := _canonicalize_ip(seg)) is not None:
                return ip
        return None

    for raw_line in raw_lines:
        cleaned_line = sanitizer.strip_control_chars(raw_line.rstrip("\r\n"))
        if not cleaned_line.strip():
            continue

        # Split on tabs before slicing display sample text so long IPv6 rows keep trailing columns
        parts = cleaned_line.split("\t")

        # Scan the full untruncated row for prompt-injection phrases before 300-char slicing
        line_had_injection = sanitizer.scan_line(cleaned_line)
        if (
            parts
            and parts[0].strip() == "frame.time_epoch"
            and all(HEADER_FIELD_RE.match(part.strip()) for part in parts)
            and not line_had_injection
        ):
            header_seen = True
            header_has_ipv6 = "ipv6.src" in {c.strip() for c in parts}
            continue

        use_8col = len(parts) >= 8 and (
            (header_seen and header_has_ipv6)
            or (
                not header_seen
                and (
                    any(_first_valid_ip(p) is not None for p in parts[3:5])
                    or (not parts[3].strip() and not parts[4].strip())
                )
            )
        )

        src_ip: str | None = None
        dst_ip: str | None = None
        if use_8col:
            ts_str = parts[0].strip()
            src_ip = _first_valid_ip(parts[1]) or _first_valid_ip(parts[3])
            dst_ip = _first_valid_ip(parts[2]) or _first_valid_ip(parts[4])
            dst_port_str = parts[5].strip()
            syn_str = parts[6].strip().lower()
            ack_str = parts[7].strip().lower()
        elif len(parts) >= 6:
            ts_str = parts[0].strip()
            src_ip = _first_valid_ip(parts[1])
            dst_ip = _first_valid_ip(parts[2])
            dst_port_str = parts[3].strip()
            syn_str = parts[4].strip().lower()
            ack_str = parts[5].strip().lower()

        if line_had_injection:
            if src_ip:
                poisoned_ips.add(src_ip)
            elif len(parts) >= 3:
                for col in ((1, 3) if use_8col else (1,)):
                    if len(parts) > col and (cand := _first_valid_ip(parts[col])):
                        poisoned_ips.add(cand)
            else:
                poisoned_ips.update(_extract_valid_ips(cleaned_line))

        if not use_8col and len(parts) < 6:
            continue

        # The timestamp is echoed into LLM-bound sample lines, so it must be a plain numeric epoch
        if not EPOCH_RE.match(ts_str):
            continue
        if not src_ip or not dst_ip:
            continue
        try:
            dst_port = int(dst_port_str)
            if not (1 <= dst_port <= 65535):
                continue
        except ValueError:
            continue

        is_syn = syn_str in SYN_TRUE_VALUES
        is_ack = ack_str in ACK_TRUE_VALUES
        if is_syn and not is_ack:
            event_type = EVENT_TCP_SYN_SCAN_PROBE
        elif not is_syn and is_ack and dst_port in WEB_C2_PORTS:
            event_type = EVENT_WEB_PROTOCOL_C2_FLOW
        else:
            event_type = EVENT_TCP_FLOW_PACKET

        src_token = sanitizer.sanitize_ip(src_ip)
        dst_token = sanitizer.sanitize_ip(dst_ip)
        key = (src_token, dst_token)

        bucket = buckets.get(key)
        if bucket is None:
            bucket = _AggregationBucket(
                offending_ip_token=src_token,
                target_host_token=dst_token,
            )
            buckets[key] = bucket

        bucket.event_count += 1
        bucket.event_breakdown[event_type] = bucket.event_breakdown.get(event_type, 0) + 1
        bucket.dst_ports.add(dst_port)
        if line_had_injection:
            bucket.log_injection_detected = True
        sample_text = (
            f"{ts_str} {src_token} -> {dst_token} tcp_dstport={dst_port} syn={int(is_syn)} ack={int(is_ack)}"
        )
        is_high_signal = line_had_injection or event_type in (
            EVENT_TCP_SYN_SCAN_PROBE,
            EVENT_WEB_PROTOCOL_C2_FLOW,
        )
        protect_slot = line_had_injection or (
            is_high_signal and bucket.event_breakdown[event_type] == 1
        )
        if len(bucket.sample_sanitized_lines) < MAX_SAMPLE_LINES:
            if protect_slot:
                bucket.injection_sample_slots.add(len(bucket.sample_sanitized_lines))
            bucket.sample_sanitized_lines.append(sample_text)
        elif is_high_signal and sample_text not in bucket.sample_sanitized_lines:
            span = MAX_SAMPLE_LINES - 1
            for offset in range(span):
                candidate = ((bucket.next_evict_slot - 1 + offset) % span) + 1
                if candidate not in bucket.injection_sample_slots:
                    slot = candidate
                    bucket.next_evict_slot = (candidate % span) + 1
                    bucket.sample_sanitized_lines[slot] = sample_text
                    if protect_slot:
                        bucket.injection_sample_slots.add(slot)
                    break

    windows: list[AnomalyWindow] = []
    for bucket in buckets.values():
        if bucket.event_count >= threshold:
            raw_src_ip = sanitizer.resolve_token(bucket.offending_ip_token)
            windows.append(
                AnomalyWindow(
                    source_type="pcap_flow",
                    offending_ip_token=bucket.offending_ip_token,
                    target_host_token=bucket.target_host_token,
                    target_user_tokens=[],
                    event_count=bucket.event_count,
                    event_breakdown=bucket.event_breakdown,
                    dst_ports=sorted(bucket.dst_ports),
                    sample_sanitized_lines=bucket.sample_sanitized_lines[:MAX_SAMPLE_LINES],
                    log_injection_detected=(
                        bucket.log_injection_detected
                        or (raw_src_ip in poisoned_ips if raw_src_ip else False)
                    ),
                )
            )
    return windows


def parse_pcap_or_tsv(
    input_path: Path | str,
    sanitizer: LogSanitizer,
    threshold: int = 10,
    fallback_tsv_path: Path | str | None = None,
) -> list[AnomalyWindow]:
    """Parse a tshark TSV export or .pcap capture into aggregated flow AnomalyWindows."""
    if isinstance(threshold, bool) or threshold < 1:
        raise ValueError("threshold must be >= 1")
    path = Path(input_path)
    if not path.is_file():
        raise FileNotFoundError(f"PCAP/TSV file not found: {path}")

    if path.suffix.lower() in {".pcap", ".pcapng"}:
        try:
            raw_text = extract_pcap_to_tsv(path)
        except (FileNotFoundError, subprocess.SubprocessError, OSError) as exc:
            # Check explicit fallback or companion .tsv files
            candidates = []
            if fallback_tsv_path is not None:
                candidates.append(Path(fallback_tsv_path))
            candidates.append(path.with_suffix(".tsv"))
            candidates.append(path.with_name(f"{path.stem}_tshark.tsv"))

            resolved_fallback = next((c for c in candidates if c.is_file()), None)
            if resolved_fallback is not None:
                warnings.warn(
                    f"tshark failed on {path} ({exc}); falling back to companion TSV {resolved_fallback}",
                    RuntimeWarning,
                    stacklevel=2,
                )
                with resolved_fallback.open("r", encoding="utf-8-sig", errors="replace") as handle:
                    return _parse_tsv_lines(handle, sanitizer, threshold)
            raise RuntimeError(
                f"tshark execution failed on {path} and no companion .tsv fallback found: {exc}"
            ) from exc
        return _parse_tsv_lines(raw_text.splitlines(), sanitizer, threshold)

    with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
        return _parse_tsv_lines(handle, sanitizer, threshold)
