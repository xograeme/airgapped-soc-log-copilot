"""Standalone timestamp parsing helpers for static log ingestion."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re

_UTC = timezone.utc
_EPOCH = datetime(1970, 1, 1, tzinfo=_UTC)
_MAX_EPOCH_US = (datetime(9999, 12, 31, 23, 59, 59, 999999, tzinfo=_UTC) - _EPOCH) // timedelta(microseconds=1)

_BSD_MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}
_BSD_RE = re.compile(
    r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"([0-9]{1,2})\s+([0-9]{2}):([0-9]{2}):([0-9]{2})(?=\s|$)"
)
_ISO_RE = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})"
    r"[Tt ]([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]+))?"
    r"(?:([Zz])|([+-])([0-9]{2}):?([0-9]{2}))?(?=\s|$)"
)
EPOCH_RE = re.compile(r"^([0-9]+)(?:\.([0-9]+))?\Z")


def _epoch_us_from_utc(dt: datetime) -> int:
    delta = dt - _EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def _fraction_to_microseconds(fraction: str | None) -> int:
    if not fraction:
        return 0
    return int((fraction + "000000")[:6])


class AuthClock:
    """Stateful auth.log clock: UTC, synthetic year 2000, with Dec-Jan rollover."""

    def __init__(self) -> None:
        self._year = 2000
        self._last_month: int | None = None

    def parse(self, line: str) -> int | None:
        if not isinstance(line, str):
            return None
        try:
            if m := _BSD_RE.match(line):
                month = _BSD_MONTHS[m.group(1)]
                day = int(m.group(2))
                hour, minute, second = int(m.group(3)), int(m.group(4)), int(m.group(5))
                year = self._year + (
                    1 if self._last_month == 12 and month == 1 else 0
                )
                dt = datetime(year, month, day, hour, minute, second, tzinfo=_UTC)
                result = _epoch_us_from_utc(dt)
                self._year = year
                self._last_month = month
                return result

            if m := _ISO_RE.match(line):
                year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
                hour, minute, second = int(m.group(4)), int(m.group(5)), int(m.group(6))
                microsecond = _fraction_to_microseconds(m.group(7))
                if m.group(9):
                    offset_hours = int(m.group(10))
                    offset_minutes = int(m.group(11))
                    if offset_hours > 23 or offset_minutes > 59:
                        return None
                    sign = 1 if m.group(9) == "+" else -1
                    offset = timezone(timedelta(minutes=sign * (offset_hours * 60 + offset_minutes)))
                    dt = datetime(
                        year, month, day, hour, minute, second, microsecond, tzinfo=offset
                    ).astimezone(_UTC)
                else:
                    dt = datetime(
                        year, month, day, hour, minute, second, microsecond, tzinfo=_UTC
                    )
                return _epoch_us_from_utc(dt)
        except (ValueError, OverflowError):
            return None
        return None


def epoch_us(value: str) -> int | None:
    """Parse ASCII tshark seconds to UTC epoch microseconds, truncating to 6 digits."""
    if not isinstance(value, str):
        return None
    m = EPOCH_RE.match(value)
    if not m:
        return None
    try:
        seconds = int(m.group(1))
    except ValueError:
        return None
    microsecond = _fraction_to_microseconds(m.group(2))
    result = seconds * 1_000_000 + microsecond
    if result < 0 or result > _MAX_EPOCH_US:
        return None
    return result


def format_utc(value: int) -> str:
    """Format UTC epoch microseconds as ISO8601 with microseconds and trailing Z."""
    dt = _EPOCH + timedelta(microseconds=value)
    return (
        f"{dt.year:04d}-{dt.month:02d}-{dt.day:02d}T"
        f"{dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}.{dt.microsecond:06d}Z"
    )
