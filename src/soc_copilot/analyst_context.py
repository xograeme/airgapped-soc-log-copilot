"""Local, post-audit annotations for analysts. No policy or inference dependencies."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import json
from pathlib import Path
import re
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from soc_copilot.core.sanitizer import LogSanitizer
from soc_copilot.models import AnomalyWindow

Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")]
MAX_BYTES = 2 * 1024 * 1024


class Binding(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    source: str
    target: str
    account: Identifier | None
    owner: Identifier
    start: datetime
    end: datetime

    @field_validator("start", "end", mode="before")
    @classmethod
    def timestamp(cls, value: object) -> datetime:
        if not isinstance(value, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
            r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])", value
        ):
            raise ValueError("Expected ISO timestamp with zone")
        return datetime.fromisoformat(value).astimezone(timezone.utc)

    @model_validator(mode="after")
    def validate_scope(self) -> Binding:
        if self.start >= self.end or "%" in self.source or "%" in self.target:
            raise ValueError("Invalid scope")
        self.source = str(ip_address(self.source))
        if self.account is None:
            self.target = str(ip_address(self.target))
        elif not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,252}", self.target):
            raise ValueError("Invalid hostname")
        return self

    def key(self) -> tuple[str, str, str | None]:
        return self.source, self.target, self.account

    def covers(self, first: datetime, last: datetime) -> bool:
        return self.start <= first <= last < self.end


class Ticket(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    ref: Identifier
    binding: Binding
    activity: Literal["TCP_SYN_SCAN_PROBE", "SSH_FAILED_PASSWORD"]
    ports: list[Annotated[int, Field(ge=1, le=65535)]] = Field(min_length=1)
    revoked: bool


class Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    registry: list[Binding]
    tickets: list[Ticket]

    @model_validator(mode="after")
    def unique_refs(self) -> Manifest:
        if len({t.ref for t in self.tickets}) != len(self.tickets):
            raise ValueError("Duplicate ticket reference")
        return self


@dataclass(frozen=True)
class AnalystNote:
    status: str
    owner: str | None = None
    ticket: str | None = None
    expires: str | None = None

    def rows(self) -> list[tuple[str, str]]:
        rows = [("Analyst context", self.status)]
        if self.owner:
            rows.append(("Registered owner", self.owner))
        if self.ticket and self.expires:
            rows.append(("Change ticket", self.ticket))
            rows.append(("Ticket expiry (UTC)", self.expires))
        return rows


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return result


def load_manifest(path: Path) -> Manifest | None:
    """A bad optional file must never hide a finding or echo private data."""
    try:
        if not path.is_file():
            return None
        with path.open("rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            return None
        return Manifest.model_validate(json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_object))
    except (OSError, ValueError, OverflowError, RecursionError):
        return None


def annotate(window: AnomalyWindow, vault: LogSanitizer, manifest: Manifest | None) -> AnalystNote:
    if manifest is None:
        return AnalystNote("Context unavailable. Check the local JSON file.")
    if window.log_injection_detected:
        return AnalystNote("Context withheld due to an injection alert.")
    if window.synthetic_year or not window.first_seen or not window.last_seen:
        return AnalystNote("No reliable absolute observation interval.")
    try:
        first = datetime.fromisoformat(window.first_seen)
        last = datetime.fromisoformat(window.last_seen)
        if first.tzinfo is None or last.tzinfo is None or last < first:
            return AnalystNote("No reliable absolute observation interval.")
    except ValueError:
        return AnalystNote("No reliable absolute observation interval.")
    source = vault.resolve_token(window.offending_ip_token)
    target = vault.resolve_token(window.target_host_token)
    if not source or not target or target == "unknown-host" or not window.dst_ports:
        return AnalystNote("Incomplete endpoint evidence.")
    account = None
    if window.source_type == "auth_log":
        users = window.target_user_tokens
        if len(users) != 1 or not users[0].startswith("[USER_"):
            return AnalystNote("No unique account.")
        account = vault.resolve_token(users[0])
        if not account:
            return AnalystNote("Account unresolved.")

    key = source, target, account
    bindings = [b for b in manifest.registry if b.key() == key]
    current = [b for b in bindings if b.covers(first, last)]
    if not current:
        return AnalystNote("Registration outside observation interval." if bindings else "No matching registration.")
    if len(current) != 1:
        return AnalystNote("Ambiguous registration.")
    owner = current[0].owner
    activity = "SSH_FAILED_PASSWORD" if account else "TCP_SYN_SCAN_PROBE"
    if window.event_breakdown != {activity: window.event_count}:
        return AnalystNote("Mixed or unsupported activity. Check event details.", owner)

    candidates = [t for t in manifest.tickets if t.binding.key() == key]
    for check, reason in (
        (lambda t: t.binding.owner == owner, "No ticket for this owner and scope."),
        (lambda t: not t.revoked, "Ticket revoked."),
        (lambda t: t.binding.end - t.binding.start <= timedelta(minutes=5), "Ticket exceeds five minutes."),
        (lambda t: t.binding.covers(first, last), "Ticket does not cover the full interval."),
        (lambda t: t.activity == activity, "Ticket activity mismatch."),
        (lambda t: set(window.dst_ports).issubset(t.ports), "Ports outside ticket scope."),
    ):
        candidates = [t for t in candidates if check(t)]
        if not candidates:
            return AnalystNote(reason, owner)
    if len(candidates) != 1:
        return AnalystNote("Multiple matching tickets. Verify manually.", owner)
    ticket = candidates[0]
    expiry = ticket.binding.end.isoformat().replace("+00:00", "Z")
    return AnalystNote("Scope match only. Verify authorization independently.", owner, ticket.ref, expiry)
