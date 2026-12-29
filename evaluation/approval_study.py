"""Offline counterfactual study only. Context never enters inference or policy."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from rich.console import Console

from soc_copilot.core.config import AppConfig
from soc_copilot.core.db_logger import AuditLogger
from soc_copilot.evaluate import Offline, metrics
from soc_copilot.main import run_pipeline
from soc_copilot.models import AnomalyWindow

ROOT = Path(__file__).resolve().parent
SYN = "TCP_SYN_SCAN_PROBE"
FAIL = "SSH_FAILED_PASSWORD"


@dataclass(frozen=True)
class Binding:
    source: str
    target: str
    account: str | None  # Packet data has no authenticated operator identity.
    owner: str
    start: datetime
    end: datetime


@dataclass(frozen=True)
class Ticket:
    ref: str
    binding: Binding
    activity: str
    ports: frozenset[int]
    revoked: bool = False


@dataclass(frozen=True)
class Observation:
    source: str
    target: str
    account: str | None
    activity: str
    ports: frozenset[int]
    first: datetime
    last: datetime


def manifest() -> tuple[list[Binding], list[Ticket]]:
    """Hypothetical eight-day calendar defined without case IDs or truth labels."""
    registry, tickets = [], []
    services = "build export index reports mirror queue health import".split()
    inventory = [443, 53, 123, 25, 3389, 8080, 587, 143, 22, 993, 3306, 8443,
                 389, 636, 995, 9100, 8000, 445]
    for i, name in enumerate(services):
        day = datetime(2027, 7, i + 1, tzinfo=timezone.utc)
        src = f"2001:db8:8::{30+i}" if i % 2 else f"192.0.2.{130+i}"
        dst = "fd00:91::17" if i % 2 else f"10.24.{i}.17"
        scanner = Binding(src, dst, None, f"net-{i}", day, day + timedelta(days=1))
        job = Binding(src, f"node-{70+i}", "svc_" + name, f"ops-{i}", day, day + timedelta(days=1))
        registry.extend([scanner, job])
        ports = frozenset(p + 100*i for p in inventory)
        for offset, binding, activity, allowed in [
            (2000, scanner, SYN, ports), (4000, scanner, SYN, ports),
            (24000, job, FAIL, frozenset({22})), (26000, job, FAIL, frozenset({22})),
        ]:
            start = day + timedelta(seconds=offset)
            scope = replace(binding, start=start, end=start + timedelta(minutes=5))
            tickets.append(Ticket(f"CHG-{i+1}-{offset}", scope, activity, allowed))
    return registry, tickets


def observe(window: AnomalyWindow, vault) -> Observation | None:
    if window.synthetic_year or window.log_injection_detected or not window.first_seen or not window.last_seen:
        return None
    source = vault.resolve_token(window.offending_ip_token)
    target = vault.resolve_token(window.target_host_token)
    if not source or not target or not window.dst_ports:
        return None
    if window.source_type == "auth_log":
        if len(window.target_user_tokens) != 1 or not window.target_user_tokens[0].startswith("[USER_"):
            return None
        account = vault.resolve_token(window.target_user_tokens[0])
        if not account:
            return None
    else:
        account = None
    activity = next(iter(window.event_breakdown), "")
    if window.event_breakdown != {activity: window.event_count}:
        activity = "mixed"
    return Observation(source, target, account, activity, frozenset(window.dst_ports),
                       datetime.fromisoformat(window.first_seen), datetime.fromisoformat(window.last_seen))


def covers(b: Binding, o: Observation) -> bool:
    return (
        bool(b.owner.strip()) and b.owner != "*"
        and (b.source, b.target, b.account) == (o.source, o.target, o.account)
        and b.start <= o.first <= o.last < b.end
    )


def match(o: Observation | None, registry: list[Binding], tickets: list[Ticket]) -> tuple[bool, str | None]:
    """Return context only. Neither outcome authorizes closing or lowering an alert."""
    if o is None:
        return False, None
    owners = [b.owner for b in registry if covers(b, o)]
    if len(owners) != 1:
        return False, None
    required = SYN if o.account is None else FAIL
    candidates = [
        t.ref for t in tickets
        if t.ref and not t.revoked and covers(t.binding, o)
        and t.binding.end - t.binding.start <= timedelta(minutes=5)
        and t.binding.owner == owners[0] and t.activity == o.activity == required
        and o.ports and o.ports <= t.ports
    ]
    return True, candidates[0] if len(candidates) == 1 else None


def replay(review: bool) -> dict:
    mode = "review" if review else "default"
    baseline = json.loads((ROOT / f"maintenance-{mode}.json").read_text(encoding="utf-8"))
    corpus = json.loads((ROOT / "maintenance-service.json").read_text(encoding="utf-8"))
    registry, tickets = manifest()
    annotations = []
    with TemporaryDirectory() as folder:
        cfg = AppConfig(db_path=Path(folder) / "audit.db")
        for case, prior in zip(corpus, baseline["cases"], strict=True):
            auth = case["source"] == "auth_log"
            path = Path(folder) / ("trial.log" if auth else "trial.tsv")
            path.write_text("\n".join(case["lines"]) + "\n", encoding="utf-8")
            windows, briefs, vault = run_pipeline(
                auth_log=path if auth else None, pcap=None if auth else path,
                config=cfg, llm_client=Offline(), review_short_scans=review, out_console=Console(quiet=True),
            )
            # Only classified windows are candidates for a context annotation.
            alerts = [w for w, b in zip(windows, briefs, strict=True) if b.mitre_attack_id]
            matches = [match(observe(w, vault), registry, tickets) for w in alerts]
            predicted = sorted({b.mitre_attack_id for b in briefs if b.mitre_attack_id})
            if (any(case[k] != prior[k] for k in ("id", "label", "expected", "source"))
                    or predicted != prior["predicted"] or len(windows) != prior["windows"]
                    or len(windows) - len(alerts) != prior["abstentions"]
                    or any(b.recommended_action != "MONITOR_ONLY" for b in briefs)):
                raise ValueError(f"Baseline drift on {case['id']}")
            if matches:
                annotations.append({
                    "id": case["id"], "outcome": prior["outcome"],
                    "registered": all(owner for owner, _ in matches),
                    "tickets": [ref for _, ref in matches],
                    "scoped": all(ref for _, ref in matches),
                })
        audit = AuditLogger.verify_database(cfg.db_path)
        if not audit.ok or audit.row_count != baseline["verified_windows"]:
            raise ValueError("Audit verification failed")
    if metrics(baseline["cases"]) != baseline["metrics"]:
        raise ValueError("Inconsistent baseline scores")
    counts = {
        scope: {outcome: sum(row["outcome"] == outcome and row[scope] for row in annotations)
                for outcome in ("fp", "tp")}
        for scope in ("registered", "scoped")
    }
    return {"verified_windows": audit.row_count, "metrics": baseline["metrics"],
            "matched_cases": counts, "alerts": annotations}


if __name__ == "__main__":
    print(json.dumps({"default": replay(False), "review": replay(True)}, indent=2))
