"""Offline synthetic provenance experiment. Never changes triage or writes to the product DB."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime
import hashlib
import hmac
import json
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory

from rich.console import Console

from evaluation.approval_study import ROOT, manifest
from soc_copilot.analyst_context import Manifest, annotate
from soc_copilot.core.config import AppConfig
from soc_copilot.core.db_logger import AuditLogger
from soc_copilot.evaluate import Offline
from soc_copilot.main import run_pipeline

ISSUERS = ("identity", "scheduler", "endpoint")
STAGES = ("scope", "operator", "job", "joined", "corroborated")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


@dataclass(frozen=True)
class Plan:
    ticket: str
    operator: str
    job: str
    build: str
    runner: str
    target: str
    account: str | None
    start: datetime
    end: datetime


@dataclass(frozen=True)
class Evidence:
    first: datetime
    last: datetime
    digest: str


def calendar():
    bindings, tickets = manifest()
    data = json.dumps({"registry": [asdict(b) for b in bindings], "tickets": [asdict(t) for t in tickets]},
                      default=lambda x: x.isoformat() if isinstance(x, datetime) else sorted(x))
    context = Manifest.model_validate(json.loads(data))
    plans = {}
    for t in tickets:
        b = t.binding
        job = "svc-rotation" if b.account else "inventory"
        plans[t.ref] = Plan(t.ref, f"operator-{b.owner}", job,
                            hashlib.sha256(f"{job}-release-3".encode()).hexdigest(),
                            b.source, b.target, b.account, b.start, b.end)
    return context, plans


def seal(key, record):
    return record, hmac.digest(key, canonical(record), "sha256")


def issue(plan, evidence, keys, profile):
    """Simulate three separately authenticated feeds. Faults apply before signing unless marked."""
    session = "session-" + plan.ticket
    run = "run-" + plan.ticket
    identity = dict(operator=plan.operator, session=session, revoked=False,
                    start=plan.start.isoformat(), end=plan.end.isoformat())
    job = dict(ticket=plan.ticket, job=plan.job, build=plan.build, runner=plan.runner,
               target=plan.target, account=plan.account, operator=plan.operator, session=session,
               run=run, start=plan.start.isoformat(), end=plan.end.isoformat())
    endpoint = dict(run=run, runner=plan.runner, digest=evidence.digest)
    records = dict(identity=identity, scheduler=job, endpoint=endpoint)
    changes = {
        "wrong-operator": (identity, "operator", "unexpected"),
        "wrong-build": (job, "build", "unapproved"),
        "wrong-target": (job, "target", "other"),
        "wrong-session": (job, "session", "different"),
        "revoked-id": (identity, "revoked", True),
        "expired-id": (identity, "end", evidence.last.isoformat()),
        "wrong-event": (endpoint, "digest", "unrelated"),
        "wrong-run": (endpoint, "run", "unrelated"),
    }
    missing = {"missing-id": "identity", "missing-job": "scheduler", "missing-endpoint": "endpoint"}
    invalid = {"bad-id-tag": "identity", "bad-job-tag": "scheduler"}
    if profile in changes:
        record, field, value = changes[profile]
        record[field] = value
        if profile == "wrong-operator":
            job["operator"] = value
    elif profile in missing:
        del records[missing[profile]]
    elif profile not in invalid and profile not in ("replayed-run", "intact"):
        raise ValueError("Unknown trial profile")
    feeds = {name: seal(keys[name], record) for name, record in records.items()}
    if profile in invalid:
        records[invalid[profile]]["changed_after_signing"] = True
    return feeds, {run} if profile == "replayed-run" else set()


def verify(plan, evidence, keys, feeds, consumed):
    """Compare facts only. No case IDs, expected labels or trial profiles enter this function."""
    if len({keys[name] for name in ISSUERS}) != len(ISSUERS):
        raise ValueError("Independent issuer keys required")

    def authenticated(name):
        if name not in feeds:
            return {}
        record, tag = feeds[name]
        expected = hmac.digest(keys[name], canonical(record), "sha256")
        return record if hmac.compare_digest(tag, expected) else {}

    def covers(record):
        try:
            start, end = (datetime.fromisoformat(record[k]) for k in ("start", "end"))
            return start <= evidence.first <= evidence.last < end
        except (KeyError, TypeError, ValueError):
            return False

    identity, job, endpoint = (authenticated(name) for name in ISSUERS)
    scope = plan.start <= evidence.first <= evidence.last < plan.end
    operator = bool(scope and covers(identity) and identity.get("session")
                    and identity.get("operator") == plan.operator and identity.get("revoked") is False)
    # Consider job provenance separately from operator identity for the ablation.
    scheduled = bool(scope and covers(job) and job.get("run") and job["run"] not in consumed
                     and all(k in job and job[k] == getattr(plan, k)
                             for k in ("ticket", "job", "build", "runner", "target", "account")))
    joined = (operator and scheduled and job.get("session") == identity["session"]
              and job.get("operator") == plan.operator)
    corroborated = (joined and endpoint.get("runner") == plan.runner
                    and endpoint.get("run") == job["run"] and endpoint.get("digest") == evidence.digest)
    return dict(scope=scope, operator=operator, job=scheduled, joined=joined, corroborated=corroborated)


def replay(mode, corpus, context):
    baseline = json.loads((ROOT / f"maintenance-{mode}.json").read_text())
    expected = json.loads((ROOT / "approval-results.json").read_text())[mode]
    scoped = {a["id"]: a["tickets"] for a in expected["alerts"] if a["scoped"]}
    pairs = defaultdict(dict)
    with TemporaryDirectory() as folder:
        cfg = AppConfig(db_path=Path(folder) / "study.db")
        for case, before in zip(corpus, baseline["cases"], strict=True):
            auth = case["source"] == "auth_log"
            path = Path(folder) / ("input.log" if auth else "input.tsv")
            path.write_text("\n".join(case["lines"]) + "\n", encoding="utf-8")
            windows, briefs, vault = run_pipeline(
                auth_log=path if auth else None, pcap=None if auth else path,
                config=cfg, llm_client=Offline(), review_short_scans=mode == "review",
                out_console=Console(quiet=True),
            )
            ids = sorted({b.mitre_attack_id for b in briefs if b.mitre_attack_id})
            if (any(before[k] != case[k] for k in ("id", "expected", "source", "label"))
                    or ids != before["predicted"] or len(windows) != before["windows"]
                    or sum(not b.mitre_attack_id for b in briefs) != before["abstentions"]
                    or any(b.recommended_action != "MONITOR_ONLY" for b in briefs)):
                raise ValueError("Detector drift")
            alerts = [w for w, b in zip(windows, briefs, strict=True) if b.mitre_attack_id]
            refs = [annotate(w, vault, context).ticket for w in alerts]
            if (refs if refs and all(refs) else None) != scoped.get(case["id"]):
                raise ValueError("Approval drift")
            if case["id"] not in scoped:
                continue
            window, = alerts
            ticket, = refs
            digest = hashlib.sha256(canonical([case["lines"], window.model_dump()])).hexdigest()
            evidence = Evidence(datetime.fromisoformat(window.first_seen), datetime.fromisoformat(window.last_seen), digest)
            if case["label"] in pairs[ticket]:
                raise ValueError("Duplicate arm")
            pairs[ticket][case["label"]] = (case["id"], evidence)
        audit = AuditLogger.verify_database(cfg.db_path)
        if not audit.ok or audit.row_count != expected["verified_windows"]:
            raise ValueError("Audit mismatch")
    if len(pairs) * 2 != len(scoped) or not pairs:
        raise ValueError("Incomplete paired inputs")
    return audit.row_count, pairs


def study():
    raw = (ROOT / "maintenance-service.json").read_bytes().replace(b"\r\n", b"\n")
    digest = hashlib.sha256(raw).hexdigest()
    profiles = json.loads((ROOT / "provenance-fixtures.json").read_text())
    context, plans = calendar()
    keys = {name: secrets.token_bytes(32) for name in ISSUERS}
    report = {"corpus_sha256": digest, "profiles_sha256": hashlib.sha256(canonical(profiles)).hexdigest()}
    for mode in ("default", "review"):
        if digest != json.loads((ROOT / f"maintenance-{mode}.json").read_text())["corpus_sha256"]:
            raise ValueError("Corpus drift")
        count, pairs = replay(mode, json.loads(raw), context)
        rows = []
        controls = {label: Counter() for label in ("benign", "malicious")}
        variants = sorted({p[label] for p in profiles for label in controls})
        for ref, arms in pairs.items():
            if arms["benign"][1] != arms["malicious"][1]:
                raise ValueError("Paired observations differ")
            plan = plans[ref]
            # Negative control: identical records for both arms, once per distinct variant.
            for variant in variants:
                feeds, consumed = issue(plan, arms["benign"][1], keys, variant)
                decisions = [verify(plan, arms[label][1], keys, feeds, consumed) for label in controls]
                if decisions[0] != decisions[1]:
                    raise ValueError("Identical evidence yielded different decisions")
                for label, flags in zip(controls, decisions, strict=True):
                    controls[label].update(flags)
            for profile in profiles:
                for label, (case, event) in arms.items():
                    feeds, consumed = issue(plan, event, keys, profile[label])
                    flags = verify(plan, event, keys, feeds, consumed)
                    rows.append(dict(case=case, label=label, ticket=ref, trial=profile["id"], **flags))
        summary = {stage: dict(Counter(row["label"] for row in rows if row[stage])) for stage in STAGES}
        report[mode] = dict(
            verified_windows=count, pairs=len(pairs), counts=summary, trials=rows,
            identical_evidence=dict(variants=variants, per_label=len(variants) * len(pairs), counts=controls),
        )
    return report


if __name__ == "__main__":
    print(json.dumps(study(), indent=2))
