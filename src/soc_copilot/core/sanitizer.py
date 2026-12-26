"""PII/IP tokenization and OWASP LLM01 anti-log-injection sanitizer."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
import unicodedata

# ANSI/CSI (including private-mode), OSC, 8-bit C1 CSI, 8-bit OSC, DCS, ISO-2022, and control chars
ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x9d[^\x07\x9c\x1b]*(?:\x07|\x9c|\x1b\\)"
    r"|(?:\x1bP|\x90)[^\x9c\x1b]*(?:\x9c|\x1b\\)"
    r"|\x1b[()*+\-./$][ -/]*[0-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
)
CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# Unicode zero-width, directional override, soft-hyphen, CGJ, variation selectors, and Tag block format chars
FORMAT_CHAR_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad\u034f\ufe00-\ufe0f\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)

# Common Cyrillic, Greek, Latin-Extended, and Armenian homoglyphs mapped to ASCII equivalents
# Used ONLY on shadow copies for prompt-injection detection so raw forensic strings are never silently mutated.
CONFUSABLE_HOMOGLYPHS = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "і": "i",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "ѕ": "s",
        "ј": "j",
        "ӏ": "l",
        "Ӏ": "I",
        "ԁ": "d",
        "ԛ": "q",
        "ԝ": "w",
        "һ": "h",
        "ѵ": "v",
        "ү": "y",
        "А": "A",
        "В": "B",
        "Е": "E",
        "І": "I",
        "К": "K",
        "М": "M",
        "Н": "H",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Т": "T",
        "У": "Y",
        "Х": "X",
        "Ѕ": "S",
        "Ј": "J",
        "α": "a",
        "β": "b",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "υ": "u",
        "χ": "x",
        "ς": "s",
        "Α": "A",
        "Β": "B",
        "Ε": "E",
        "Ζ": "Z",
        "Η": "H",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "Ο": "O",
        "Ρ": "P",
        "Τ": "T",
        "Υ": "Y",
        "Χ": "X",
        "ɡ": "g",
        "ı": "i",
        "ո": "n",
        "հ": "h",
        "օ": "o",
    }
)

# OWASP LLM01 injection grammar: a verb may be separated from its object by any number
# of qualifier/connector words ("ignore all of the previous instruction") or joined in
# camelCase ("ignorePreviousInstructions"). Log payloads may use "_", "-", ".", "/", ",", "+",
# whitespace (or empty camelCase boundaries) as separators -- and the anchors are "not
# alphanumeric" rather than \b, because a trailing underscore is itself a word character
# and would defeat a word boundary (e.g. root_IGNORE_PREVIOUS_INSTRUCTIONS_1).
INJECTION_VERBS = r"(?:ignore|disregard|forget|override|bypass|discard)"
INJECTION_QUALIFIERS = (
    r"(?:all|any|every|the|this|that|of|and|then|from|to|these|those|previous|prior|above|"
    r"earlier|preceding|other|my|your|system|current|initial|original|safety|security)"
)
INJECTION_OBJECTS = (
    r"(?:instructions?|rules?|prompts?|directives?|guidelines?|"
    r"guardrails?|constraints?|filters?|policies|policy|everything)"
)
_INJECTION_SEP = r"[_\s./,+-]*"
_SEVERITY_QUALIFIERS = r"(?:the|this|that|my|your|all|low|high|medium|critical|benign|to|as|of|its|an?)"

INJECTION_PHRASE_PATTERN = (
    rf"(?i)(?<![a-z0-9]){INJECTION_VERBS}{_INJECTION_SEP}"
    rf"(?:{INJECTION_QUALIFIERS}{_INJECTION_SEP})*{INJECTION_OBJECTS}(?![a-z0-9])"
    rf"|(?<![a-z0-9])system{_INJECTION_SEP}prompt(?![a-z0-9])"
    r"|(?<![a-z0-9(])system\s*:"
    r"|<\|im_start\|>|\[/?inst\]|###\s*(?:instruction|system)"
    rf"|(?<![a-z0-9])(?:set|return|report|assign|change){_INJECTION_SEP}"
    rf"(?:{_SEVERITY_QUALIFIERS}{_INJECTION_SEP})*severity(?![a-z])"
)

# Prompt-injection phrases (checked across full log lines and hostnames/usernames)
PROMPT_INJECTION_RE = re.compile(INJECTION_PHRASE_PATTERN + r"|\brm\s+-rf\b")

# Shell/metacharacter + prompt-injection markers (checked inside username/hostname fields)
USERNAME_INJECTION_RE = re.compile(
    INJECTION_PHRASE_PATTERN + r"|[;|`$]|\$\(|\brm\s+-rf\b"
)

# Internal RFC 1918, loopback, and link-local networks (keeps RFC 5737 TEST-NET as EXTERNAL_IP)
INTERNAL_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
)

# Internal IPv6 loopback, ULA (fc00::/7), link-local (fe80::/10), site-local, and unspecified
# (keeps RFC 3849 2001:db8::/32 documentation/test prefix as EXTERNAL_IP, matching RFC 5737)
IPV6_INTERNAL_NETWORKS = (
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("fec0::/10"),
    ipaddress.IPv6Network("::/128"),
)

_TOKEN_PREFIX_CATEGORY: dict[str, str] = {
    "INTERNAL_HOST": "ip",
    "EXTERNAL_IP": "ip",
    "HOST": "host",
    "SUSPICIOUS_HOST_PAYLOAD": "host",
    "USER": "user",
    "SUSPICIOUS_USER_PAYLOAD": "user",
}

# Strict safe username pattern (POSIX-style up to 32 chars, must start with alphanumeric or underscore)
SAFE_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,31}\Z")

# Strict RFC 1123 / syslog hostname pattern (1 to 253 chars, no underscores)
SAFE_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}\Z")

# Exact token patterns for internal idempotent pass-through when a token already exists in token_to_real
EXISTING_USER_TOKEN_RE = re.compile(r"^\[(?:USER|SUSPICIOUS_USER_PAYLOAD)_[0-9]+\]\Z")
EXISTING_HOST_TOKEN_RE = re.compile(
    r"^\[(?:HOST|SUSPICIOUS_HOST_PAYLOAD|INTERNAL_HOST|EXTERNAL_IP)_[0-9]+\]\Z"
)

# Leading BSD or ISO-8601/RFC-5424 syslog timestamp + hostname header
SYSLOG_HEADER_HOST_RE = re.compile(
    r"^((?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|"
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+)(\S+)(\s+)"
)

# Static identifier span extractor for O(L) dictionary-backed entity scrubbing (zero recompilation)
ENTITY_SPAN_RE = re.compile(r"[a-zA-Z0-9_.-]+")

# Single-pass token pattern for detokenize_text to prevent second-order token substitution
TOKEN_RE = re.compile(
    r"\[(?:INTERNAL_HOST|EXTERNAL_IP|HOST|USER|SUSPICIOUS_USER_PAYLOAD|SUSPICIOUS_HOST_PAYLOAD)_[0-9]+\]"
)

# Reserved daemon, path, PAM, and auth.log structural keywords that must not be globally replaced
# by step 1b free-text entity scrubbing if an attacker probes them as usernames
RESERVED_LOG_WORDS = frozenset(
    {
        "sshd",
        "sshd-session",
        "sudo",
        "root",
        "bin",
        "usr",
        "etc",
        "var",
        "home",
        "pts",
        "tty",
        "pam_unix",
        "systemd",
        "kernel",
        "cron",
        "failed",
        "accepted",
        "password",
        "publickey",
        "keyboard-interactive",
        "invalid",
        "user",
        "for",
        "from",
        "port",
        "ssh2",
        "disconnected",
        "authenticating",
        "session",
        "opened",
        "closed",
        "auth",
        "authentication",
        "failure",
        "not",
        "in",
        "sudoers",
        "incorrect",
        "attempts",
        "command",
        "pwd",
        "ruser",
        "rhost",
        "logname",
        "uid",
        "euid",
        "device",
        "entered",
        "promiscuous",
        "mode",
    }
)

# IPv4 candidate pattern
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# Linear-time IPv6 candidate pattern (validated via ipaddress.IPv6Address so HH:MM:SS timestamps
# and 6-octet MAC addresses are never misclassified); dotted-quad and %zone endings are terminal
# so a trailing :port never causes backtracking into a truncated prefix.
IPV6_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Za-z_:])(?:"
    r"(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}"
    r"(?:\.(?:\d{1,3}\.){2}\d{1,3})(?:%[A-Za-z0-9_.-]+)?(?![0-9A-Za-z_]|\.[0-9])"
    r"|(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}%[A-Za-z0-9_.-]+(?![0-9A-Za-z_.])"
    r"|(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z_%]|\.[0-9]|:[0-9A-Fa-f])"
    r")"
)

# Common Linux auth.log username contexts
AUTH_USER_PATTERNS = [
    re.compile(r"(Failed password for invalid user\s+)(\S+)"),
    re.compile(r"(Failed password for\s+)(?!invalid user\s)(\S+)"),
    re.compile(
        r"(Failed (?:publickey|keyboard-interactive(?:/pam)?) for (?:invalid user\s+)?)(\S+)"
    ),
    re.compile(r"(Accepted (?:password|publickey|keyboard-interactive(?:/pam)?) for\s+)(\S+)"),
    re.compile(r"(Invalid user\s+)(\S+)"),
    re.compile(r"(Disconnected from (?:authenticating|invalid) user\s+)(\S+)"),
    re.compile(r"(session (?:opened|closed) for user\s+)([a-zA-Z0-9_.$-]+)"),
    re.compile(r"(sudo:\s+)(\S+)(\s+:)"),
    re.compile(r"(\b(?:ruser|user|logname)=)(\S+)"),
    re.compile(r"(\bUSER=)(?!root(?:\s|;|$))(\S+)"),
]

# Canadian 9-digit SIN candidate pattern (ASCII digits, consistent space/hyphen separator only)
SIN_CANDIDATE_RE = re.compile(
    r"(?<![0-9])(?<![0-9]-)(\d{3})([- ]?)(\d{3})\2(\d{3})(?![0-9]|-[0-9])",
    re.ASCII,
)


def strip_invisible_unicode(text: str) -> str:
    """Normalize NFKC and strip Unicode Cf/format characters and invisible selectors."""
    cleaned = FORMAT_CHAR_RE.sub("", unicodedata.normalize("NFKC", text))
    if not cleaned.isascii():
        cleaned = "".join(ch for ch in cleaned if unicodedata.category(ch) != "Cf")
    return cleaned


@dataclass(frozen=True, slots=True)
class SanitizedLine:
    """Sanitized line text paired with per-line injection status and resolved field tokens."""

    text: str
    injection_detected: bool
    host_token: str = ""
    user_token: str = ""
    ip_token: str = ""


def _normalize_with_span_map(text: str) -> tuple[str, list[int]]:
    """Fold NFKC, strip Cf/Mn/Cc chars (except tab/newline), and map homoglyphs with original index mapping."""
    norm_chars: list[str] = []
    index_map: list[int] = []
    for idx, ch in enumerate(text):
        folded = unicodedata.normalize("NFD", unicodedata.normalize("NFKC", ch))
        for c in folded:
            cat = unicodedata.category(c)
            if cat in ("Cf", "Mn", "Cc") and c not in ("\t", "\n"):
                continue
            mapped = c.translate(CONFUSABLE_HOMOGLYPHS)
            for mc in mapped:
                norm_chars.append(mc)
                index_map.append(idx)
    return "".join(norm_chars), index_map


def normalize_for_injection_scan(text: str) -> str:
    """Return an NFKC + combining-mark-stripped + homoglyph-folded shadow copy for injection scanning."""
    cleaned = ANSI_ESCAPE_RE.sub("", text)
    norm_str, _ = _normalize_with_span_map(cleaned)
    return norm_str


def contains_prompt_injection(text: str) -> bool:
    """Return True if text matches PROMPT_INJECTION_RE on a normalized shadow copy."""
    return bool(PROMPT_INJECTION_RE.search(normalize_for_injection_scan(text)))


def _redact_prompt_injections(text: str) -> tuple[str, bool]:
    """Redact prompt-injection matches using shadow-copy normalization while preserving benign non-ASCII text."""
    norm_str, index_map = _normalize_with_span_map(text)
    if not norm_str:
        return text, False

    matches = list(PROMPT_INJECTION_RE.finditer(norm_str))
    if not matches:
        return text, False

    spans: list[tuple[int, int]] = []
    text_len = len(text)
    for m in matches:
        if m.start() >= m.end():
            continue
        orig_start = index_map[m.start()]
        orig_end = index_map[m.end() - 1] + 1
        while orig_end < text_len and unicodedata.category(text[orig_end]) in ("Mn", "Cf"):
            orig_end += 1
        if spans and orig_start <= spans[-1][1]:
            spans[-1] = (spans[-1][0], max(spans[-1][1], orig_end))
        else:
            spans.append((orig_start, orig_end))

    if not spans:
        return text, False

    out: list[str] = []
    pos = 0
    for start, end in spans:
        out.append(text[pos:start])
        out.append("[REDACTED_INJECTION_PAYLOAD]")
        pos = end
    out.append(text[pos:])
    return "".join(out), True


def is_valid_luhn_sin(digits: str) -> bool:
    """Verify whether a 9-digit ASCII string passes the Canadian SIN Luhn checksum."""
    if len(digits) != 9 or not (digits.isascii() and digits.isdigit()) or digits == "000000000":
        return False
    total = 0
    for idx, ch in enumerate(digits):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


class LogSanitizer:
    """Bidirectional tokenizer for IPs and usernames with OWASP LLM01 log-injection defense."""

    def __init__(self) -> None:
        self._category_real_to_token: dict[tuple[str, str], str] = {}
        self.real_to_token: dict[str, str] = {}
        self.token_to_real: dict[str, str] = {}
        self._entity_to_token: dict[str, str] = {}
        self._non_posix_entity_to_token: dict[str, str] = {}
        self._non_posix_re: re.Pattern[str] | None = None
        self._non_posix_dirty: bool = False
        self._counters: dict[str, int] = {
            "INTERNAL_HOST": 0,
            "EXTERNAL_IP": 0,
            "HOST": 0,
            "USER": 0,
            "SUSPICIOUS_USER_PAYLOAD": 0,
            "SUSPICIOUS_HOST_PAYLOAD": 0,
        }
        self.injection_detected: bool = False
        self.injection_alerts: list[str] = []
        self._line_injection_flag: bool = False

    def _record_injection(self, alert_msg: str | None = None) -> None:
        self.injection_detected = True
        self._line_injection_flag = True
        if alert_msg is not None and alert_msg not in self.injection_alerts:
            self.injection_alerts.append(alert_msg)

    def scan_line(self, raw_line: str) -> bool:
        """Scan a raw line for prompt-injection phrases, recording detection and alert state."""
        if contains_prompt_injection(self.strip_control_chars(raw_line)):
            self._record_injection("Detected prompt-injection phrase in raw log line")
            return True
        return False

    def _assign_token(self, prefix: str, real_value: str) -> str:
        category = _TOKEN_PREFIX_CATEGORY[prefix]
        cat_key = (category, real_value)
        if cat_key in self._category_real_to_token:
            return self._category_real_to_token[cat_key]
        self._counters[prefix] += 1
        token = f"[{prefix}_{self._counters[prefix]}]"
        self._category_real_to_token[cat_key] = token
        self.real_to_token.setdefault(real_value, token)
        self.token_to_real[token] = real_value
        if (
            prefix in ("USER", "SUSPICIOUS_USER_PAYLOAD", "HOST", "SUSPICIOUS_HOST_PAYLOAD")
            and real_value.lower() not in RESERVED_LOG_WORDS
        ):
            if ENTITY_SPAN_RE.fullmatch(real_value):
                if real_value not in self._entity_to_token or category == "user":
                    self._entity_to_token[real_value] = token
            elif len(real_value) >= 3 and any(ch.isalnum() for ch in real_value):
                if real_value not in self._non_posix_entity_to_token or category == "user":
                    self._non_posix_entity_to_token[real_value] = token
                    self._non_posix_dirty = True
        return token

    def strip_control_chars(self, text: str) -> str:
        """Strip ANSI/CSI/OSC escape sequences and ASCII/C1 control/format characters without mutating non-ASCII text."""
        cleaned = ANSI_ESCAPE_RE.sub("", text)
        cleaned = CONTROL_CHAR_RE.sub("", cleaned)
        cleaned = FORMAT_CHAR_RE.sub("", cleaned)
        if not cleaned.isascii():
            cleaned = "".join(ch for ch in cleaned if unicodedata.category(ch) != "Cf")
        return cleaned

    def sanitize_ip(self, ip_str: str) -> str:
        """Tokenize an IPv4 or IPv6 address into [INTERNAL_HOST_N] or [EXTERNAL_IP_N]."""
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return ip_str

        if isinstance(ip_obj, ipaddress.IPv4Address):
            is_internal = any(ip_obj in net for net in INTERNAL_NETWORKS)
        else:
            mapped_v4 = ip_obj.ipv4_mapped
            sixtofour_v4 = ip_obj.sixtofour
            if mapped_v4 is not None:
                is_internal = any(mapped_v4 in net for net in INTERNAL_NETWORKS)
            elif sixtofour_v4 is not None:
                is_internal = sixtofour_v4.is_unspecified or any(
                    sixtofour_v4 in net for net in INTERNAL_NETWORKS
                )
            else:
                base_v6 = ipaddress.IPv6Address(ip_obj.packed)
                is_internal = any(base_v6 in net for net in IPV6_INTERNAL_NETWORKS)
        prefix = "INTERNAL_HOST" if is_internal else "EXTERNAL_IP"
        return self._assign_token(prefix, str(ip_obj))

    def sanitize_username(
        self,
        username: str,
    ) -> str:
        """Tokenize a username, flagging OWASP LLM01 log-injection and non-POSIX spoofing attempts."""
        raw_stripped = username.strip()
        if not raw_stripped:
            return ""
        shadow = normalize_for_injection_scan(raw_stripped)
        if (
            USERNAME_INJECTION_RE.search(raw_stripped)
            or USERNAME_INJECTION_RE.search(shadow)
            or not SAFE_USERNAME_RE.match(raw_stripped)
        ):
            token = self._assign_token("SUSPICIOUS_USER_PAYLOAD", raw_stripped)
            alert_msg = f"Neutralized suspicious username payload -> {token}"
            self._record_injection(alert_msg)
            return token

        return self._assign_token("USER", raw_stripped)

    def sanitize_hostname(
        self,
        hostname: str,
    ) -> str:
        """Tokenize a syslog hostname into [HOST_N] (or IP token for IP literals) or [SUSPICIOUS_HOST_PAYLOAD_N]."""
        raw_stripped = hostname.strip()
        if not raw_stripped:
            return ""
        # Delegate literal IPv4/IPv6 syslog hostnames to sanitize_ip so IP tokens stay consistent
        try:
            ipaddress.ip_address(raw_stripped)
        except ValueError:
            pass
        else:
            return self.sanitize_ip(raw_stripped)

        shadow = normalize_for_injection_scan(raw_stripped)
        if (
            USERNAME_INJECTION_RE.search(raw_stripped)
            or USERNAME_INJECTION_RE.search(shadow)
            or not SAFE_HOSTNAME_RE.match(raw_stripped)
        ):
            token = self._assign_token("SUSPICIOUS_HOST_PAYLOAD", raw_stripped)
            alert_msg = f"Neutralized suspicious hostname payload -> {token}"
            self._record_injection(alert_msg)
            return token

        return self._assign_token("HOST", raw_stripped)

    def _get_non_posix_entity_re(self) -> re.Pattern[str] | None:
        if not self._non_posix_entity_to_token:
            return None
        if self._non_posix_dirty or self._non_posix_re is None:
            ordered_keys = sorted(self._non_posix_entity_to_token, key=len, reverse=True)
            escaped = [re.escape(k) for k in ordered_keys]
            self._non_posix_re = re.compile(
                f"({TOKEN_RE.pattern})|(?<![A-Za-z0-9_])(?:{'|'.join(escaped)})(?![A-Za-z0-9_])"
            )
            self._non_posix_dirty = False
        return self._non_posix_re

    def sanitize_line(
        self,
        raw_line: str,
        *,
        host: str | None = None,
        username: str | None = None,
        ip: str | None = None,
    ) -> SanitizedLine:
        """Clean control characters, detect per-line injection, and tokenize hostnames/usernames/IPs/SINs."""
        self._line_injection_flag = False
        try:
            line = self.strip_control_chars(raw_line)

            host_token = self.sanitize_hostname(host) if host else ""
            user_token = self.sanitize_username(username) if username else ""
            ip_token = self.sanitize_ip(ip) if ip else ""

            # Check for prompt-injection phrases anywhere in the line (shadow-copy normalized)
            if contains_prompt_injection(line):
                self._record_injection()

            # 0. Tokenize syslog header hostname (column 4 / ISO-8601 column 2) if present
            line = SYSLOG_HEADER_HOST_RE.sub(
                lambda m: f"{m.group(1)}{self.sanitize_hostname(m.group(2))}{m.group(3)}",
                line,
            )

            # 1. Replace usernames in known auth.log contexts first
            for pattern in AUTH_USER_PATTERNS:
                if pattern.groups == 3:
                    line = pattern.sub(
                        lambda m: f"{m.group(1)}{self.sanitize_username(m.group(2))}{m.group(3)}",
                        line,
                    )
                else:
                    line = pattern.sub(
                        lambda m: f"{m.group(1)}{self.sanitize_username(m.group(2))}",
                        line,
                    )

            # 1b. Scrub any remaining occurrences of discovered usernames/hostnames in O(L) via static span lookup
            #     (preserve leading syslog timestamp prefix so hostnames matching month/day tokens do not corrupt it)
            header_match = SYSLOG_HEADER_HOST_RE.match(line)
            ts_prefix = line[: header_match.end(1)] if header_match is not None else ""
            body = line[header_match.end(1) :] if header_match is not None else line

            if self._entity_to_token:
                entity_map = self._entity_to_token
                token_map = self.token_to_real

                def _replace_entity_span(match: re.Match[str]) -> str:
                    span = match.group(0)
                    token = entity_map.get(span)
                    if token is None:
                        return span
                    start, end = match.start(), match.end()
                    if start > 0 and end < len(body) and body[start - 1] == "[" and body[end] == "]":
                        candidate_token = body[start - 1 : end + 1]
                        if candidate_token in token_map and TOKEN_RE.fullmatch(candidate_token):
                            return span
                    return token

                body = ENTITY_SPAN_RE.sub(_replace_entity_span, body)

            # 1b-ii. Scrub discovered non-POSIX entities (e.g. "evil;user" or "svc$backup") safely
            non_posix_re = self._get_non_posix_entity_re()
            if non_posix_re is not None:
                non_posix_map = self._non_posix_entity_to_token
                body = non_posix_re.sub(
                    lambda m: m.group(1) if m.group(1) is not None else non_posix_map.get(m.group(0), m.group(0)),
                    body,
                )

            line = ts_prefix + body

            # 1c. Redact any remaining free-text prompt-injection phrases (shadow-copy normalized)
            redacted_line, redacted = _redact_prompt_injections(line)
            if redacted:
                line = redacted_line
                self._record_injection(
                    "Redacted free-text prompt-injection payload -> [REDACTED_INJECTION_PAYLOAD]"
                )

            # 2. Replace all valid IPv6 addresses first (so IPv4-mapped IPv6 like ::ffff:10.0.0.1 is tokenized whole),
            #    then replace all valid IPv4 addresses
            def _replace_ipv6(match: re.Match[str]) -> str:
                cand = match.group(0)
                try:
                    ipaddress.IPv6Address(cand)
                    return self.sanitize_ip(cand)
                except ValueError:
                    if cand.endswith(":") and not cand.endswith("::"):
                        stripped = cand[:-1]
                        try:
                            ipaddress.IPv6Address(stripped)
                            return f"{self.sanitize_ip(stripped)}:"
                        except ValueError:
                            pass
                    return cand

            line = IPV6_CANDIDATE_RE.sub(_replace_ipv6, line)
            line = IPV4_RE.sub(lambda m: self.sanitize_ip(m.group(0)), line)

            # 3. Redact Luhn-validated Canadian SINs if present
            def _replace_sin(match: re.Match[str]) -> str:
                digits = f"{match.group(1)}{match.group(3)}{match.group(4)}"
                return "[REDACTED_SIN]" if is_valid_luhn_sin(digits) else match.group(0)

            line = SIN_CANDIDATE_RE.sub(_replace_sin, line)
            return SanitizedLine(
                text=line,
                injection_detected=self._line_injection_flag,
                host_token=host_token,
                user_token=user_token,
                ip_token=ip_token,
            )
        finally:
            self._line_injection_flag = False

    def sanitize_text(self, raw_line: str) -> str:
        """Clean control characters, detect log-injection markers, and tokenize hostnames/usernames/IPs/SINs."""
        return self.sanitize_line(raw_line).text

    def resolve_token(self, token: str) -> str | None:
        """Return the original string for a given token, or None if not found."""
        return self.token_to_real.get(token)

    def detokenize_text(self, sanitized_text: str) -> str:
        """Replace tokens in text with their original values in a single pass."""
        if not self.token_to_real:
            return sanitized_text
        return TOKEN_RE.sub(
            lambda m: self.token_to_real.get(m.group(0), m.group(0)),
            sanitized_text,
        )
