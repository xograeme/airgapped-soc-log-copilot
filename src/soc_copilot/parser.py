"""Static Linux auth.log and tshark PCAP/TSV anomaly parsers and aggregators."""

from __future__ import annotations

from bisect import bisect_right
from collections import deque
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
from soc_copilot.event_time import AuthClock, epoch_us, format_utc
from soc_copilot.event_time import EPOCH_RE as EPOCH_RE  # Preserve the parser module API.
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
    EVENT_WEB_PORT_ACK,
)

MAX_LINE_LENGTH = 300
MAX_PARSE_LINE_LENGTH = 4096
MAX_SAMPLE_LINES = 5
UNKNOWN_SESSION_IP = "[UNKNOWN_SESSION_IP]"

_SSHD_PREFIX = r"sshd(?:-session)?\[\d+\]:\s+"
SSH_FAILED_INVALID_RE = re.compile(
    _SSHD_PREFIX
    + r"Failed (?:password|publickey|keyboard-interactive(?:/pam)?) for invalid user\s+(\S+)\s+from\s+(\S+)"
)
SSH_FAILED_VALID_RE = re.compile(
    _SSHD_PREFIX
    + r"Failed (?:password|publickey|keyboard-interactive(?:/pam)?) for\s+(?!invalid user\s)(\S+)\s+from\s+(\S+)"
)
SSH_INVALID_USER_STANDALONE_RE = re.compile(
    _SSHD_PREFIX + r"Invalid user\s+(\S+)\s+from\s+(\S+)"
)
SSH_CLOSE_RE = re.compile(_SSHD_PREFIX + r"(?:pam_unix\(sshd:session\):\s+)?session closed for user\s+(\S+)")
SSH_ACCEPTED_RE = re.compile(
    _SSHD_PREFIX
    + r"Accepted (?:password|publickey|keyboard-interactive(?:/pam)?) for\s+(\S+)\s+from\s+(\S+)"
)
SUDO_NOT_SUDOERS_RE = re.compile(r"sudo:\s+(\S+)\s+:\s+user NOT in sudoers")
SUDO_INCORRECT_PW_RE = re.compile(
    r"sudo:\s+(\S+)\s+:\s+\d+\s+incorrect password attempts?"
)
SUDO_PAM_FAIL_RE = re.compile(
    r"sudo:\s+pam_unix\(sudo:auth\):\s+authentication failure;.*?\bruser=(\S+?);?\s+rhost=([^\s;]*)"
)
SUDO_COMMAND_RE = re.compile(r"sudo:\s+(\S+)\s+:.*?\bCOMMAND=(\S+)", re.IGNORECASE)
KERNEL_PROMISC_RE = re.compile(
    r"kernel:.*?device\s+(\S+)\s+entered promiscuous mode", re.IGNORECASE
)
SNIFFING_TOOL_BASENAMES = {"tcpdump", "tshark", "wireshark", "dumpcap", "ettercap"}
DAEMON_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:\[\d+\])?:$")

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
WEB_PORTS = {80, 443, 8080, 8443}
PORT_RE = re.compile(r"^[0-9]{1,5}\Z")
TSV_IPV4_FIELDS = ("frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport", "tcp.flags.syn", "tcp.flags.ack")
TSV_DUAL_FIELDS = (*TSV_IPV4_FIELDS[:3], "ipv6.src", "ipv6.dst", *TSV_IPV4_FIELDS[3:])
_IPV4_COLUMNS = {name: idx for idx, name in enumerate(TSV_IPV4_FIELDS)}
_DUAL_COLUMNS = {name: idx for idx, name in enumerate(TSV_DUAL_FIELDS)}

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
    syn_ports: set[int] = field(default_factory=set)
    sample_sanitized_lines: list[str] = field(default_factory=list)
    sample_slot_pairs: list[tuple[str, str]] = field(default_factory=list)
    seen_event_user_pairs: set[tuple[str, str]] = field(default_factory=set)
    log_injection_detected: bool = False
    injection_sample_slots: set[int] = field(default_factory=set)
    next_evict_slot: int = 1
    review_only: bool = False
    undated: bool = False
    first_us: int = 0
    last_us: int = 0
    synthetic_year: bool = False
    failures: dict[str, int] = field(default_factory=dict)
    login_after_failures: bool = False
    local_login_after_failures: bool = False


@dataclass(frozen=True, slots=True)
class _Observation:
    at: int
    kind: str
    sample: str
    injection: bool
    port: int | None
    user: str = ""
    rank_user: bool = False
    synthetic_year: bool = False


SHORT_SCAN_MIN_PORTS = 5


class _WindowBuffer:
    """Slide until the threshold is met, then finish that half-open window once."""

    def __init__(self, threshold: int, seconds: int, *, review_short_scans: bool = False) -> None:
        if type(seconds) is not int or not 1 <= seconds <= 86400:
            raise ValueError("window_seconds must be between 1 and 86400")
        self.duration = seconds * 1_000_000
        self.threshold = threshold
        self.pending: dict[tuple[str, ...], deque[_Observation]] = {}
        self.active: dict[tuple[str, ...], _AggregationBucket] = {}
        self.buckets: list[_AggregationBucket] = []
        # Only inspect records discarded by the primary detector. A review
        # must never split or consume a normally qualifying window.
        self.review = _WindowBuffer(SHORT_SCAN_MIN_PORTS, seconds) if review_short_scans else None
        self.recent_ports: dict[tuple[str, ...], dict[int, int]] = {}

    def _discard(self, key: tuple[str, ...], item: _Observation) -> None:
        if self.review is not None and item.kind == EVENT_TCP_SYN_SCAN_PROBE:
            # Keep sliding until distinct ports qualify. Retransmissions alone
            # must not anchor a window that splits a later burst.
            assert item.port is not None
            ports = self.recent_ports.setdefault(key, {})
            ports[item.port] = item.at
            for port, last in list(ports.items()):
                if item.at - last >= self.duration:
                    del ports[port]
            for bucket, probe in self.review.push(
                key, item, can_start=len(ports) >= SHORT_SCAN_MIN_PORTS
            ):
                ports.clear()
                bucket.review_only = True
                _add_flow(bucket, probe)

    def finish_flows(self) -> None:
        if self.review is None:
            return
        for key, pending in self.pending.items():
            for item in pending:
                self._discard(key, item)
        self.buckets.extend(self.review.buckets)
        self.buckets.sort(key=lambda bucket: bucket.first_us)

    def push(
        self, key: tuple[str, ...], event: _Observation, *, can_start: bool = True
    ) -> Iterable[tuple[_AggregationBucket, _Observation]]:
        current = self.active.get(key)
        if current is not None:
            if current.last_us <= event.at < current.first_us + self.duration:
                current.last_us = event.at
                yield current, event
                return
            del self.active[key]

        pending = self.pending.setdefault(key, deque())
        if pending and event.at < pending[-1].at:
            for item in pending:
                self._discard(key, item)
            pending.clear()
            if self.review is not None:
                self.recent_ports.pop(key, None)
                self.review.active.pop(key, None)
                self.review.pending.pop(key, None)
        while pending and event.at - pending[0].at >= self.duration:
            self._discard(key, pending.popleft())
        pending.append(event)
        if not can_start or len(pending) < self.threshold:
            return

        bucket = _AggregationBucket(
            key[0], key[1], first_us=pending[0].at, last_us=event.at,
            synthetic_year=event.synthetic_year,
        )
        self.buckets.append(bucket)
        self.active[key] = bucket
        del self.pending[key]
        for item in pending:
            yield bucket, item


class _Sessions:
    """Only accepted SSH logins establish a time-limited source for later events."""

    def __init__(self, seconds: int) -> None:
        if type(seconds) is not int or not 1 <= seconds <= 604800:
            raise ValueError("session_ttl_seconds must be between 1 and 604800")
        self.ttl = seconds * 1_000_000
        self.hosts: dict[str, dict[str, dict[str, int]]] = {}

    def login(self, host: str, user: str, ip: str, at: int) -> None:
        self.hosts.setdefault(host, {}).setdefault(user, {})[ip] = at

    def close(self, host: str, user: str) -> None:
        self.hosts.get(host, {}).pop(user, None)

    def lookup(self, host: str, user: str | None, at: int | None) -> str:
        if at is None:
            return UNKNOWN_SESSION_IP
        users = self.hosts.get(host, {})
        sources = set()
        for name in ([user] if user is not None else list(users)):
            sessions = users.get(name, {})
            for ip, start in list(sessions.items()):
                if at - start >= self.ttl:
                    del sessions[ip]
                elif start <= at:
                    sources.add(ip)
            if not sessions:
                users.pop(name, None)
        return next(iter(sources)) if len(sources) == 1 else UNKNOWN_SESSION_IP


class _InjectionTimes:
    """Keep uncounted suspicious rows visible without tainting distant bursts."""

    def __init__(self) -> None:
        self.times: dict[str, list[int]] = {}
        self.undated: set[str] = set()

    def add(self, entity: str, at: int | None) -> None:
        if at is None:
            self.undated.add(entity)
        else:
            self.times.setdefault(entity, []).append(at)

    def prepare(self) -> None:
        for times in self.times.values():
            times.sort()

    def near(self, entity: str, bucket: _AggregationBucket, duration: int) -> bool:
        if entity in self.undated:
            return True
        times = self.times.get(entity, [])
        i = bisect_right(times, bucket.last_us - duration)
        return i < len(times) and times[i] < bucket.first_us + duration


def _add_auth(bucket: _AggregationBucket, item: _Observation) -> None:
    event_type, user_token = item.kind, item.user
    sanitized_line, line_itself_had_injection = item.sample, item.injection
    if event_type in (EVENT_SSH_FAILED_PASSWORD, EVENT_SSH_FAILED_INVALID_USER, EVENT_SSH_INVALID_USER):
        bucket.failures[user_token] = bucket.failures.get(user_token, 0) + 1
    elif bucket.failures.get(user_token, 0) >= 2:
        if event_type == EVENT_SSH_ACCEPTED_LOGIN:
            bucket.login_after_failures = True
        elif event_type == EVENT_SSH_ACCEPTED_LOCAL_SYSTEM_ACCOUNT:
            bucket.local_login_after_failures = True

    bucket.event_count += 1
    bucket.event_breakdown[event_type] = bucket.event_breakdown.get(event_type, 0) + 1
    if item.port is not None:
        bucket.dst_ports.add(item.port)

    if item.rank_user and user_token:
        bucket.user_event_counts[user_token] = bucket.user_event_counts.get(user_token, 0) + 1
        if user_token not in bucket.target_user_tokens:
            bucket.target_user_tokens.append(user_token)

    if line_itself_had_injection:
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


def _add_flow(bucket: _AggregationBucket, item: _Observation) -> None:
    event_type, dst_port = item.kind, item.port
    sample_text, line_had_injection = item.sample, item.injection
    assert dst_port is not None
    bucket.event_count += 1
    bucket.event_breakdown[event_type] = bucket.event_breakdown.get(event_type, 0) + 1
    bucket.dst_ports.add(dst_port)
    if event_type == EVENT_TCP_SYN_SCAN_PROBE:
        bucket.syn_ports.add(dst_port)
    if line_had_injection:
        bucket.log_injection_detected = True
    is_high_signal = line_had_injection or event_type in (
        EVENT_TCP_SYN_SCAN_PROBE,
        EVENT_WEB_PORT_ACK,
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


def _canonicalize_ip(ip_str: str) -> str | None:
    """Return the canonical compressed IPv4/IPv6 string, or None if invalid."""
    candidate = ip_str.strip()
    if len(candidate) >= 2 and candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _sudo_command_basename(command_token: str) -> str:
    """Return the executable basename from a sudo COMMAND= token."""
    executable = command_token.strip("'\"")
    return executable.rsplit("/", 1)[-1].lower()


def _header_cell(parts: list[str], header_cols: dict[str, int], name: str) -> str:
    """Return a stripped TSV field by header name, or empty string when truncated."""
    idx = header_cols.get(name)
    if idx is None or idx >= len(parts):
        return ""
    return parts[idx].strip()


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
    window_seconds: int = 300,
    session_ttl_seconds: int = 1800,
) -> list[AnomalyWindow]:
    """Parse a static Linux auth.log file and aggregate security events by source IP and target host."""
    if type(threshold) is not int or threshold < 1:
        raise ValueError("threshold must be >= 1")
    path = Path(log_path)
    if not path.is_file():
        raise FileNotFoundError(f"Auth log file not found: {path}")

    clock = AuthClock()
    sessions = _Sessions(session_ttl_seconds)
    stream = _WindowBuffer(threshold, window_seconds)
    injections = _InjectionTimes()

    # Single streaming forward pass: extract events, sanitize PII/IPs, and aggregate per (ip_token, target_host)
    with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
        for raw_line in handle:
            full_line = sanitizer.strip_control_chars(raw_line.strip())
            if not full_line:
                continue
            parse_line = full_line[:MAX_PARSE_LINE_LENGTH]
            host_match = SYSLOG_HEADER_HOST_RE.match(parse_line)
            if host_match and not DAEMON_TOKEN_RE.match(host_match.group(2)):
                raw_host = host_match.group(2)
                message = parse_line[host_match.end():]
            else:
                raw_host = "unknown-host"
                message = (
                    parse_line[host_match.start(2):] if host_match else parse_line
                )

            # Scan the full untruncated line for prompt-injection phrases before slicing
            line_has_prompt_injection = sanitizer.scan_line(full_line)

            at = clock.parse(parse_line)
            synthetic = parse_line[0].isalpha()
            if m := SSH_CLOSE_RE.match(message):
                sessions.close(raw_host, m.group(1))
            if at is None:
                if line_has_prompt_injection:
                    for ip in _extract_valid_ips(full_line):
                        injections.add(ip, None)
                    injections.add(sanitizer.sanitize_hostname(raw_host), None)
                # Preserve individual bare daemon messages for threshold=1 analysis.
                if threshold != 1 or host_match:
                    continue

            event_type: str | None = None
            username: str | None = None
            src_ip: str | None = None
            is_sudo_event = False
            is_kernel_promisc = False

            if m := SSH_FAILED_INVALID_RE.match(message):
                event_type = EVENT_SSH_FAILED_INVALID_USER
                username, src_ip = m.group(1), _canonicalize_ip(m.group(2))
            elif m := SSH_FAILED_VALID_RE.match(message):
                event_type = EVENT_SSH_FAILED_PASSWORD
                username, src_ip = m.group(1), _canonicalize_ip(m.group(2))
            elif m := SSH_INVALID_USER_STANDALONE_RE.match(message):
                event_type = EVENT_SSH_INVALID_USER
                username, src_ip = m.group(1), _canonicalize_ip(m.group(2))
            elif m := SSH_ACCEPTED_RE.match(message):
                username, src_ip = m.group(1), _canonicalize_ip(m.group(2))
                event_type = (
                    EVENT_SSH_ACCEPTED_LOCAL_SYSTEM_ACCOUNT
                    if username.lower() in LOCAL_SYSTEM_ACCOUNTS
                    else EVENT_SSH_ACCEPTED_LOGIN
                )
                if src_ip and at is not None:
                    sessions.login(raw_host, username, src_ip, at)
            elif m := SUDO_NOT_SUDOERS_RE.match(message):
                event_type = EVENT_SUDO_UNAUTHORIZED_USER
                username = m.group(1)
                src_ip = sessions.lookup(raw_host, username, at)
                is_sudo_event = True
            elif m := SUDO_INCORRECT_PW_RE.match(message):
                event_type = EVENT_SUDO_INCORRECT_PASSWORD
                username = m.group(1)
                src_ip = sessions.lookup(raw_host, username, at)
                is_sudo_event = True
            elif m := SUDO_PAM_FAIL_RE.match(message):
                event_type = EVENT_SUDO_PAM_AUTH_FAILURE
                username = m.group(1)
                rhost = _canonicalize_ip(m.group(2))
                src_ip = (
                    rhost
                    if rhost
                    else sessions.lookup(raw_host, username, at)
                )
                is_sudo_event = True
            elif (m := SUDO_COMMAND_RE.match(message)) and (
                _sudo_command_basename(m.group(2)) in SNIFFING_TOOL_BASENAMES
            ):
                event_type = EVENT_NETWORK_SNIFFING_TOOL_OR_PROMISC
                username = m.group(1)
                src_ip = sessions.lookup(raw_host, username, at)
                is_sudo_event = True
            elif m := KERNEL_PROMISC_RE.match(message):
                event_type = EVENT_NETWORK_SNIFFING_TOOL_OR_PROMISC
                is_kernel_promisc = True
                src_ip = sessions.lookup(raw_host, None, at)
                is_sudo_event = True

            if not event_type:
                if line_has_prompt_injection:
                    line_ips = _extract_valid_ips(full_line)
                    if line_ips:
                        for ip in line_ips:
                            injections.add(ip, at)
                    else:
                        injections.add(sanitizer.sanitize_hostname(raw_host), at)
                continue
            if not src_ip or (not username and not is_kernel_promisc):
                if line_has_prompt_injection:
                    injections.add(sanitizer.sanitize_hostname(raw_host), at)
                continue
            if src_ip != UNKNOWN_SESSION_IP and _canonicalize_ip(src_ip) is None:
                if line_has_prompt_injection:
                    injections.add(sanitizer.sanitize_hostname(raw_host), at)
                continue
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
            observation = _Observation(
                at=at if at is not None else 0,
                kind=event_type,
                sample=sanitized_line,
                injection=line_itself_had_injection,
                port=None if is_sudo_event else 22,
                user=user_token or "",
                rank_user=bool(username and not (is_sudo_event and username.lower() == "root")),
                synthetic_year=synthetic,
            )
            if at is None:
                singleton = _AggregationBucket(ip_token, target_host, undated=True)
                _add_auth(singleton, observation)
                stream.buckets.append(singleton)
                continue
            for bucket, item in stream.push(bucket_key, observation):
                _add_auth(bucket, item)

    injections.prepare()
    windows: list[AnomalyWindow] = []
    for bucket in stream.buckets:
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
                session_ttl_seconds=session_ttl_seconds,
                synthetic_year=bucket.synthetic_year,
                failed_user_count=len(bucket.failures),
                login_after_failures=bucket.login_after_failures,
                local_login_after_failures=bucket.local_login_after_failures,
                first_seen=None if bucket.undated else format_utc(bucket.first_us),
                last_seen=None if bucket.undated else format_utc(bucket.last_us),
                window_seconds=window_seconds,
                offending_ip_token=bucket.offending_ip_token,
                target_host_token=bucket.target_host_token,
                target_user_tokens=ranked_users,
                event_count=bucket.event_count,
                event_breakdown=bucket.event_breakdown,
                dst_ports=sorted(bucket.dst_ports),
                sample_sanitized_lines=bucket.sample_sanitized_lines[:MAX_SAMPLE_LINES],
                log_injection_detected=(
                    bucket.log_injection_detected
                    or injections.near(raw_bucket_ip or "", bucket, stream.duration)
                    or injections.near(bucket.target_host_token, bucket, stream.duration)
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
    window_seconds: int = 300,
    review_short_scans: bool = False,
) -> list[AnomalyWindow]:
    """Stream-parse tshark TSV lines into aggregated flow AnomalyWindows."""
    if type(threshold) is not int or threshold < 1:
        raise ValueError("threshold must be >= 1")
    stream = _WindowBuffer(threshold, window_seconds, review_short_scans=review_short_scans)
    injections = _InjectionTimes()
    header_cols: dict[str, int] | None = None

    def _first_valid_ip(cell: str) -> str | None:
        for seg in cell.split(","):
            if (ip := _canonicalize_ip(seg)) is not None:
                return ip
        return None

    for raw_line in raw_lines:
        cleaned_line = sanitizer.strip_control_chars(raw_line.rstrip("\r\n"))
        if not cleaned_line.strip():
            continue

        line_had_injection = sanitizer.scan_line(cleaned_line)
        parts = [cell.strip() for cell in cleaned_line.split("\t")]
        if "frame.time_epoch" in parts and not line_had_injection:
            if len(parts) != len(set(parts)) or set(parts) not in (_IPV4_COLUMNS.keys(), _DUAL_COLUMNS.keys()):
                raise ValueError("Expected a six-column IPv4 or eight-column dual-stack tshark header")
            header_cols = {name: idx for idx, name in enumerate(parts)}
            continue

        columns = header_cols
        if columns is None:
            # Headerless IPv4 exports may include trailing tabs. Count IPv6 slots only
            # when empty or address-shaped, never just because eight fields are present.
            dual = len(parts) >= 8 and (
                (not parts[3] and not parts[4])
                or any(_first_valid_ip(p) is not None for p in parts[3:5])
            )
            columns = _DUAL_COLUMNS if dual else _IPV4_COLUMNS

        # Record injection evidence from present source fields even on incomplete rows.
        src_v4 = _first_valid_ip(_header_cell(parts, columns, "ip.src"))
        src_v6 = _first_valid_ip(_header_cell(parts, columns, "ipv6.src"))
        at = epoch_us(_header_cell(parts, columns, "frame.time_epoch"))
        if line_had_injection:
            for ip in (src_v4, src_v6):
                if ip:
                    injections.add(ip, at)
            if header_cols is None and len(parts) < 3:
                for ip in _extract_valid_ips(cleaned_line):
                    injections.add(ip, at)
        if len(parts) < len(columns):
            continue

        src_ip = src_v4 or src_v6
        dst_ip = _first_valid_ip(_header_cell(parts, columns, "ip.dst")) or _first_valid_ip(
            _header_cell(parts, columns, "ipv6.dst")
        )
        ts_str = parts[columns["frame.time_epoch"]]
        dst_port_str = parts[columns["tcp.dstport"]]
        syn_str = parts[columns["tcp.flags.syn"]].lower()
        ack_str = parts[columns["tcp.flags.ack"]].lower()

        # The timestamp is echoed into LLM-bound sample lines, so it must be a plain ASCII numeric epoch
        if at is None:
            continue
        if not src_ip or not dst_ip:
            continue
        if not PORT_RE.match(dst_port_str):
            continue
        dst_port = int(dst_port_str)
        if not (1 <= dst_port <= 65535):
            continue

        is_syn = syn_str in SYN_TRUE_VALUES
        is_ack = ack_str in ACK_TRUE_VALUES
        if is_syn and not is_ack:
            event_type = EVENT_TCP_SYN_SCAN_PROBE
        elif not is_syn and is_ack and dst_port in WEB_PORTS:
            event_type = EVENT_WEB_PORT_ACK
        else:
            event_type = EVENT_TCP_FLOW_PACKET

        src_token = sanitizer.sanitize_ip(src_ip)
        dst_token = sanitizer.sanitize_ip(dst_ip)
        key = (src_token, dst_token)

        sample = (
            f"{ts_str} {src_token} -> {dst_token} tcp_dstport={dst_port} syn={int(is_syn)} ack={int(is_ack)}"
        )
        observation = _Observation(at, event_type, sample, line_had_injection, dst_port)
        for bucket, item in stream.push(key, observation):
            _add_flow(bucket, item)

    stream.finish_flows()
    injections.prepare()
    windows: list[AnomalyWindow] = []
    for bucket in stream.buckets:
        raw_src_ip = sanitizer.resolve_token(bucket.offending_ip_token)
        windows.append(
            AnomalyWindow(
                source_type="pcap_flow",
                first_seen=format_utc(bucket.first_us),
                last_seen=format_utc(bucket.last_us),
                window_seconds=window_seconds,
                offending_ip_token=bucket.offending_ip_token,
                target_host_token=bucket.target_host_token,
                target_user_tokens=[],
                event_count=bucket.event_count,
                event_breakdown=bucket.event_breakdown,
                dst_ports=sorted(bucket.dst_ports),
                syn_port_count=len(bucket.syn_ports),
                review_only=bucket.review_only,
                sample_sanitized_lines=bucket.sample_sanitized_lines[:MAX_SAMPLE_LINES],
                log_injection_detected=(
                    bucket.log_injection_detected
                    or injections.near(raw_src_ip or "", bucket, stream.duration)
                ),
            )
        )
    return windows


def parse_pcap_or_tsv(
    input_path: Path | str,
    sanitizer: LogSanitizer,
    threshold: int = 10,
    fallback_tsv_path: Path | str | None = None,
    window_seconds: int = 300,
    review_short_scans: bool = False,
) -> list[AnomalyWindow]:
    """Parse a tshark TSV export or .pcap capture into aggregated flow AnomalyWindows."""
    if type(threshold) is not int or threshold < 1:
        raise ValueError("threshold must be >= 1")
    if type(window_seconds) is not int or not 1 <= window_seconds <= 86400:
        raise ValueError("window_seconds must be between 1 and 86400")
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
                    return _parse_tsv_lines(handle, sanitizer, threshold, window_seconds, review_short_scans)
            raise RuntimeError(
                f"tshark execution failed on {path} and no companion .tsv fallback found: {exc}"
            ) from exc
        return _parse_tsv_lines(raw_text.splitlines(), sanitizer, threshold, window_seconds, review_short_scans)

    with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
        return _parse_tsv_lines(handle, sanitizer, threshold, window_seconds, review_short_scans)
