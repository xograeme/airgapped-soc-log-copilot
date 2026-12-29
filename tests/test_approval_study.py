"""Synthetic context controls. The study is deliberately outside the production package."""

from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from unittest.mock import Mock

import pytest

from soc_copilot.models import AnomalyWindow


@pytest.fixture
def study(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]))
    from evaluation import approval_study
    return approval_study


@pytest.fixture(params=[0, 2], ids=["scanner", "service"])
def trial(study, request):
    registry, tickets = study.manifest()
    ticket = tickets[request.param]
    owner = registry[request.param // 2]
    scope = ticket.binding
    observation = study.Observation(
        scope.source, scope.target, scope.account, ticket.activity, ticket.ports,
        scope.start, scope.end - timedelta(microseconds=1),
    )
    return observation, owner, ticket


def test_only_exact_active_context_matches(study, trial):
    o, owner, ticket = trial
    assert study.match(o, [owner], [ticket]) == (True, ticket.ref)
    assert study.match(o, [], [ticket]) == (False, None)
    assert study.match(o, [owner], []) == (True, None)
    assert study.match(o, [owner, replace(owner, owner="conflict")], [ticket]) == (False, None)
    assert study.match(o, [owner], [ticket, replace(ticket, ref="second")]) == (True, None)
    assert study.match(o, [replace(owner, end=o.last)], [ticket]) == (False, None)
    assert study.match(o, [replace(owner, owner="*")], [ticket]) == (False, None)


def test_ticket_boundaries_and_revocation(study, trial):
    o, owner, ticket = trial
    b = ticket.binding
    tick = timedelta(microseconds=1)
    for change in (
        replace(b, start=o.first + tick),
        replace(b, end=o.last),
        replace(b, start=o.last + tick, end=o.last + timedelta(seconds=60)),
        replace(b, start=o.first - timedelta(seconds=60), end=o.first),
        replace(b, end=b.end + tick),
        replace(b, end=b.start),
    ):
        assert study.match(o, [owner], [replace(ticket, binding=change)]) == (True, None)
    assert study.match(o, [owner], [replace(ticket, revoked=True)]) == (True, None)


@pytest.mark.parametrize("field,value", [
    ("owner", "different"), ("source", "192.0.2.99"), ("target", "other-host"),
    ("account", "svc_other"), ("account", "*"),
])
def test_ticket_scope_mismatch(study, trial, field, value):
    o, owner, ticket = trial
    wrong = replace(ticket, binding=replace(ticket.binding, **{field: value}))
    assert study.match(o, [owner], [wrong]) == (True, None)


def test_incompatible_activity_and_ports(study, trial):
    o, owner, ticket = trial
    for changed in (
        replace(o, activity="mixed"), replace(o, activity="SSH_ACCEPTED_LOGIN"),
        replace(o, ports=o.ports | {65535}), replace(o, ports=frozenset()),
    ):
        assert study.match(changed, [owner], [ticket]) == (True, None)
    assert study.match(o, [owner], [replace(ticket, activity="other")]) == (True, None)


@pytest.mark.parametrize("unsafe", [
    {"log_injection_detected": True}, {"synthetic_year": True}, {"first_seen": None},
    {"last_seen": None}, {"target_user_tokens": ["[USER_1]", "[USER_2]"]},
    {"target_user_tokens": ["[SUSPICIOUS_USER_PAYLOAD_1]"]},
    {"offending_ip_token": "[UNKNOWN_SESSION_IP]"},
])
def test_incomplete_or_unsafe_observations(study, unsafe):
    registry, tickets = study.manifest()
    b = tickets[2].binding
    vault = Mock()
    vault.resolve_token.side_effect = {
        "[USER_1]": b.account, "[HOST_1]": b.target, "[EXTERNAL_IP_1]": b.source,
    }.get
    win = AnomalyWindow(
        source_type="auth_log", offending_ip_token="[EXTERNAL_IP_1]", target_host_token="[HOST_1]",
        target_user_tokens=["[USER_1]"], event_count=6, event_breakdown={study.FAIL: 6},
        dst_ports=[22], first_seen=b.start.isoformat(), last_seen=b.start.isoformat(),
    )
    assert study.match(study.observe(win, vault), registry, tickets) == (True, tickets[2].ref)
    assert study.observe(win.model_copy(update=unsafe), vault) is None
