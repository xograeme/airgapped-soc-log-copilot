"""Independent expectations for synthetic provenance controls."""

from dataclasses import replace
from datetime import timedelta
from pathlib import Path
import secrets

import pytest


@pytest.fixture
def study(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]))
    from evaluation import provenance_study
    return provenance_study


@pytest.fixture(params=["CHG-4-4000", "CHG-4-24000"])
def trial(study, request):
    _, plans = study.calendar()
    plan = plans[request.param]
    event = study.Evidence(plan.start, plan.end - timedelta(microseconds=1), "event-1")
    keys = {name: secrets.token_bytes(32) for name in study.ISSUERS}
    return plan, event, keys


@pytest.mark.parametrize("profile,passed", [
    ("intact", "1111"),
    ("wrong-operator", "0100"),
    ("wrong-build", "1000"),
    ("wrong-target", "1000"),
    ("wrong-session", "1100"),
    ("revoked-id", "0100"),
    ("expired-id", "0100"),
    ("missing-id", "0100"),
    ("missing-job", "1000"),
    ("bad-id-tag", "0100"),
    ("bad-job-tag", "1000"),
    ("replayed-run", "1000"),
    ("wrong-run", "1110"),
    ("wrong-event", "1110"),
    ("missing-endpoint", "1110"),
])
def test_trial_matrix(study, trial, profile, passed):
    plan, event, keys = trial
    records, seen = study.issue(*trial, profile)
    flags = study.verify(plan, event, keys, records, seen)
    assert flags["scope"]
    assert [flags[k] for k in ("operator", "job", "joined", "corroborated")] == [
        bit == "1" for bit in passed
    ]


def test_reject_shared_keys_and_wrong_issuer(study, trial):
    plan, event, keys = trial
    feeds, seen = study.issue(*trial, "intact")
    with pytest.raises(ValueError, match="Independent"):
        study.verify(plan, event, dict.fromkeys(keys, keys["identity"]), feeds, seen)
    feeds["endpoint"] = study.seal(keys["scheduler"], feeds["endpoint"][0])
    assert not study.verify(*trial, feeds, seen)["corroborated"]


def test_window_must_be_fully_covered(study, trial):
    plan, event, keys = trial
    feeds, seen = study.issue(*trial, "intact")
    for changed in (replace(event, last=plan.end), replace(event, first=plan.start-timedelta(seconds=1))):
        assert not any(study.verify(plan, changed, keys, feeds, seen).values())
    for name in ("identity", "scheduler"):
        for change in ({"end": event.last.isoformat()}, {"start": "malformed"}):
            altered = feeds | {name: study.seal(keys[name], feeds[name][0] | change)}
            assert not study.verify(*trial, altered, seen)["corroborated"]


@pytest.mark.parametrize("field", ["ticket", "operator", "runner", "job", "account", "target"])
def test_authenticated_unexpected_scheduler_fields_fail(study, trial, field):
    plan, event, keys = trial
    feeds, seen = study.issue(*trial, "intact")
    feeds["scheduler"] = study.seal(keys["scheduler"], feeds["scheduler"][0] | {field: "unexpected"})
    assert not study.verify(*trial, feeds, seen)["corroborated"]


def test_valid_records_do_not_establish_intent(study, trial):
    feeds, seen = study.issue(*trial, "intact")
    assert study.verify(*trial, feeds, seen)["corroborated"]
    # The experiment supplies replay state independently for each trial.
    seen.add(feeds["scheduler"][0]["run"])
    assert not study.verify(*trial, feeds, seen)["corroborated"]
