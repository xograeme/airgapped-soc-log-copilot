"""Regression checks against raw labelled input and the production pipeline."""

import hashlib
import json
from pathlib import Path
import sys
from unittest.mock import Mock

import pytest

from soc_copilot.core.config import AppConfig
from soc_copilot.core.db_logger import AuditVerificationResult
from soc_copilot.evaluate import evaluate, main
from soc_copilot.models import LLMIncidentAssessment, MITRE_CATALOG

DATA = Path(__file__).resolve().parents[1] / "evaluation"
CORPUS = DATA / "cases.json"


@pytest.fixture(scope="module")
def corpus():
    return json.loads(CORPUS.read_text(encoding="utf-8"))


def test_offline_baseline_preserves_correct_decisions(tmp_path, monkeypatch, corpus):
    client = Mock(side_effect=AssertionError("Offline evaluation must not use Ollama"))
    monkeypatch.setattr("soc_copilot.evaluate.LocalLLMClient", client)
    db = tmp_path / "production.db"
    db.write_bytes(b"untouched")
    before = json.loads((DATA / "offline-baseline.json").read_text(encoding="utf-8"))
    report = evaluate(CORPUS, AppConfig(db_path=db))
    report_again = evaluate(CORPUS, AppConfig(db_path=db))
    client.assert_not_called()
    assert db.read_bytes() == b"untouched"
    assert report == report_again
    assert report["mode"] == "offline"
    assert report["model"] is None
    assert report["corpus_sha256"] == hashlib.sha256(
        CORPUS.read_bytes().replace(b"\r\n", b"\n")
    ).hexdigest()
    assert report["corpus_sha256"] == before["corpus_sha256"]
    crlf_copy = tmp_path / "cases_crlf.json"
    crlf_copy.write_bytes(CORPUS.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    assert evaluate(crlf_copy, AppConfig(db_path=db))["corpus_sha256"] == report["corpus_sha256"]
    assert report["verified_windows"] == sum(r["windows"] for r in report["cases"])
    assert report["by_source"] == before["by_source"]
    assert report["by_technique"] == before["by_technique"]
    assert report["confusion"] == before["confusion"]
    assert sum(case["label"] == "benign" for case in corpus) == 17
    assert sum(case["label"] == "malicious" for case in corpus) == 17
    assert {case["expected"] for case in corpus if case["expected"]} == set(MITRE_CATALOG)
    assert {case["expected"] for case in corpus} == set(MITRE_CATALOG) | {None}
    assert {case["source"] for case in corpus} == set(report["by_source"])
    rows = {r["id"]: r for r in report["cases"]}
    assert len(rows) == len(corpus)
    for old in before["cases"]:
        row = rows[old["id"]]
        assert row["expected"] == old["expected"]
        assert row["technique_match"] == old["technique_match"]
        assert row["technique_match"] is (
            (old["expected"] is None and not row["predicted"])
            or (old["expected"] is not None and set(row["predicted"]) == {old["expected"]})
        )
        if old["outcome"] in ("tp", "tn"):
            assert row["predicted"] == old["predicted"], row
    for key in ("classification_accuracy", "technique_accuracy", "precision", "recall"):
        assert report["metrics"][key] >= before["metrics"][key]
    assert rows["ipv6-repeat"]["windows"] == 2
    assert rows["ipv6-repeat"]["predicted"] == ["T1110.001"]
    assert rows["web-acks"]["abstentions"] == 1
    assert rows["daily-typos"]["windows"] == 0


def test_live_does_not_mix_fallback_results(tmp_path, monkeypatch, corpus):
    path = tmp_path / "cases.json"
    path.write_text(json.dumps(corpus[:1]))
    client = Mock()
    client.assess_anomaly.side_effect = RuntimeError("offline")
    monkeypatch.setattr("soc_copilot.evaluate.LocalLLMClient", lambda config: client)
    with pytest.raises(RuntimeError, match="degraded on routine-login"):
        evaluate(path, AppConfig(), live=True)


def test_live_uses_final_policy_decision_and_hides_label(tmp_path, monkeypatch, corpus):
    case = next(c for c in corpus if c["id"] == "web-acks")
    path = tmp_path / "cases.json"
    path.write_text(json.dumps([case]))
    client = Mock()
    client.assess_anomaly.return_value = LLMIncidentAssessment(
        attack_summary="A highly confident but unsupported claim about ordinary traffic.",
        mitre_attack_id="T1071.001", severity_score=9, confidence="High",
        recommended_action="BLOCK_IP", target_token="[EXTERNAL_IP_1]",
    )
    monkeypatch.setattr("soc_copilot.evaluate.LocalLLMClient", lambda config: client)
    report = evaluate(path, AppConfig(), live=True)
    assert report["mode"] == "live"
    assert report["metrics"]["tn"] == 1
    assert report["cases"][0]["abstentions"] == 1
    window, = client.assess_anomaly.call_args.args
    for field in ("id", "label", "expected", "reason"):
        assert case[field] is None or case[field] not in window.model_dump_json()


def test_threshold_change_replays_missed_case(tmp_path, corpus):
    path = tmp_path / "cases.json"
    path.write_text(json.dumps([next(c for c in corpus if c["id"] == "short-guess")]))
    assert evaluate(path, AppConfig())["metrics"]["fn"] == 1
    assert evaluate(path, AppConfig(alert_threshold=4))["metrics"]["tp"] == 1


@pytest.mark.parametrize("change", [
    {"label": "malicious"}, {"expected": "T1046"}, {"lines": []},
    {"expected": "T9999"}, {"source": "other"}, {"lines": ["one\ntwo"]},
])
def test_reject_inconsistent_labels_and_invalid_records(tmp_path, corpus, change):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps([corpus[0] | change]))
    with pytest.raises(ValueError):
        evaluate(path, AppConfig())


def test_reject_empty_or_duplicate_cases(tmp_path, corpus):
    path = tmp_path / "bad.json"
    for cases in ([], [corpus[0], corpus[0]]):
        path.write_text(json.dumps(cases))
        with pytest.raises(ValueError, match="unique"):
            evaluate(path, AppConfig())


def test_threshold_override_flips_short_discovery_and_rejects_invalid(tmp_path, corpus):
    path = tmp_path / "short_discovery.json"
    path.write_text(json.dumps([next(c for c in corpus if c["id"] == "short-discovery")]))
    assert evaluate(path, AppConfig())["metrics"]["fn"] == 1
    overridden = evaluate(path, AppConfig(), threshold=6)
    assert overridden["metrics"]["tp"] == 1
    assert overridden["metrics"]["fn"] == 0
    assert overridden["pcap_threshold"] == 6
    for bad_threshold in (0, True, 10001):
        with pytest.raises(ValueError, match="threshold"):
            evaluate(path, AppConfig(), threshold=bad_threshold)


def test_live_zero_windows_raises_without_calling_inference(tmp_path, monkeypatch, corpus):
    path = tmp_path / "daily_typos.json"
    path.write_text(json.dumps([next(c for c in corpus if c["id"] == "daily-typos")]))
    client = Mock()
    monkeypatch.setattr("soc_copilot.evaluate.LocalLLMClient", lambda config: client)
    with pytest.raises(RuntimeError, match="No windows reached live inference"):
        evaluate(path, AppConfig(), live=True)
    client.assess_anomaly.assert_not_called()


def test_audit_verification_failure_raises(tmp_path, monkeypatch, corpus):
    path = tmp_path / "routine.json"
    path.write_text(json.dumps([corpus[0]]))
    monkeypatch.setattr(
        "soc_copilot.evaluate.AuditLogger.verify_database",
        lambda _path: AuditVerificationResult(ok=False, row_count=0),
    )
    with pytest.raises(RuntimeError, match="Evaluation audit verification failed"):
        evaluate(path, AppConfig())

    monkeypatch.setattr(
        "soc_copilot.evaluate.AuditLogger.verify_database",
        lambda _path: AuditVerificationResult(ok=True, row_count=999),
    )
    with pytest.raises(RuntimeError, match="Evaluation audit verification failed"):
        evaluate(path, AppConfig())


def test_cli_main_outputs_json_and_writes_lf_file(
    tmp_path, monkeypatch, capsys, corpus
):
    path = tmp_path / "subset.json"
    path.write_text(json.dumps([next(c for c in corpus if c["id"] == "short-guess")]))
    out = tmp_path / "report.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "soc_copilot.evaluate",
            "--cases",
            str(path),
            "--output",
            str(out),
            "--threshold",
            "4",
        ],
    )
    main()
    captured = capsys.readouterr()
    stdout_payload = json.loads(captured.out)
    raw = out.read_bytes()
    assert b"\r" not in raw
    assert raw.endswith(b"\n")
    file_text = raw.decode("utf-8")
    assert file_text.strip() == captured.out.strip()
    assert json.loads(file_text) == stdout_payload
    assert stdout_payload["cases"][0]["id"] == "short-guess"
    assert stdout_payload["metrics"]["tp"] == 1


@pytest.mark.parametrize("flag_args", [
    ["--host", "http://8.8.8.8:11434"],
    ["--window-seconds", "0"],
    ["--alert-threshold", "0"],
])
def test_cli_main_rejects_invalid_options(tmp_path, monkeypatch, corpus, flag_args):
    path = tmp_path / "subset.json"
    path.write_text(json.dumps([corpus[0]]))
    monkeypatch.setattr(
        sys,
        "argv",
        ["soc_copilot.evaluate", "--cases", str(path), *flag_args],
    )
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code == 2
