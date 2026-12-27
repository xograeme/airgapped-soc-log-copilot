"""Interface tests for soc_copilot.evaluate.metrics."""

from __future__ import annotations

import pytest

from soc_copilot.evaluate import confusion_counts, metrics, technique_metrics

METRIC_KEYS = {
    "tp",
    "fp",
    "tn",
    "fn",
    "precision",
    "recall",
    "false_positive_rate",
    "false_negative_rate",
    "detection_accuracy",
    "classification_accuracy",
    "technique_accuracy",
}


def test_metrics_mixed_wrong_extra_miss_duplicates_and_benign() -> None:
    rows = [
        {"expected": "T1110.001", "predicted": ["T1110.001"]},
        {"expected": "T1046", "predicted": []},
        {"expected": "T1548.003", "predicted": ["T1548.003", "T1046"]},
        {"expected": "T1078", "predicted": ["T1110.001"]},
        {"expected": None, "predicted": []},
        {"expected": None, "predicted": ["T1046"]},
        {"expected": None, "predicted": ["T1046", "T1046"]},
        {"expected": "T1078.003", "predicted": ["T1078.003", "T1078.003"]},
    ]
    result = metrics(rows)
    assert set(result) == METRIC_KEYS
    assert result["tp"] == 4
    assert result["fp"] == 2
    assert result["tn"] == 1
    assert result["fn"] == 1
    assert result["precision"] == pytest.approx(4 / 6)
    assert result["recall"] == pytest.approx(4 / 5)
    assert result["false_positive_rate"] == pytest.approx(2 / 3)
    assert result["false_negative_rate"] == pytest.approx(1 / 5)
    assert result["detection_accuracy"] == pytest.approx(5 / 8)
    assert result["classification_accuracy"] == pytest.approx(3 / 8)
    assert result["technique_accuracy"] == pytest.approx(2 / 5)


def test_metrics_empty_rows_returns_none_rates_and_zero_counts() -> None:
    result = metrics([])
    assert set(result) == METRIC_KEYS
    for count_key in ("tp", "fp", "tn", "fn"):
        assert result[count_key] == 0
    for rate_key in METRIC_KEYS - {"tp", "fp", "tn", "fn"}:
        assert result[rate_key] is None


def test_metrics_zero_denominator_all_benign_and_all_malicious() -> None:
    benign = metrics(
        [
            {"expected": None, "predicted": ["T1046"]},
            {"expected": None, "predicted": ["T1046", "T1078"]},
        ]
    )
    assert benign["tp"] == 0
    assert benign["fp"] == 2
    assert benign["tn"] == 0
    assert benign["fn"] == 0
    assert benign["precision"] == 0.0
    assert benign["recall"] is None
    assert benign["false_positive_rate"] == 1.0
    assert benign["false_negative_rate"] is None
    assert benign["detection_accuracy"] == 0.0
    assert benign["classification_accuracy"] == 0.0
    assert benign["technique_accuracy"] is None

    malicious = metrics(
        [
            {"expected": "T1046", "predicted": []},
            {"expected": "T1110.001", "predicted": []},
        ]
    )
    assert malicious["tp"] == 0
    assert malicious["fp"] == 0
    assert malicious["tn"] == 0
    assert malicious["fn"] == 2
    assert malicious["precision"] is None
    assert malicious["recall"] == 0.0
    assert malicious["false_positive_rate"] is None
    assert malicious["false_negative_rate"] == 1.0
    assert malicious["detection_accuracy"] == 0.0
    assert malicious["classification_accuracy"] == 0.0
    assert malicious["technique_accuracy"] == 0.0


def test_metrics_duplicate_predictions_count_once_per_row() -> None:
    rows = [
        {"expected": "T1046", "predicted": ["T1046", "T1046"]},
        {"expected": None, "predicted": ["T1046", "T1046"]},
    ]
    result = metrics(rows)
    assert result["tp"] == 1
    assert result["fp"] == 1
    assert result["tn"] == 0
    assert result["fn"] == 0
    assert result["precision"] == 0.5
    assert result["recall"] == 1.0
    assert result["false_positive_rate"] == 1.0
    assert result["false_negative_rate"] == 0.0
    assert result["detection_accuracy"] == 0.5
    assert result["classification_accuracy"] == 0.5
    assert result["technique_accuracy"] == 1.0


def test_technique_metrics_wrong_technique_and_zero_denominators() -> None:
    rows = [
        {"expected": "T1046", "predicted": ["T1046"]},
        {"expected": "T1046", "predicted": ["T1110.001"]},
        {"expected": "T1110.001", "predicted": ["T1110.001", "T1046"]},
        {"expected": None, "predicted": ["T1046"]},
        {"expected": None, "predicted": ["T1040"]},
        {"expected": "T1078", "predicted": []},
    ]
    result = technique_metrics(rows)
    assert set(result) == {"T1046", "T1110.001", "T1040", "T1078"}
    assert result["T1046"] == {
        "tp": 1,
        "fp": 2,
        "fn": 1,
        "precision": pytest.approx(1 / 3),
        "recall": pytest.approx(1 / 2),
    }
    assert result["T1110.001"] == {
        "tp": 1,
        "fp": 1,
        "fn": 0,
        "precision": pytest.approx(1 / 2),
        "recall": 1.0,
    }
    assert result["T1040"] == {
        "tp": 0,
        "fp": 1,
        "fn": 0,
        "precision": 0.0,
        "recall": None,
    }
    assert result["T1078"] == {
        "tp": 0,
        "fp": 0,
        "fn": 1,
        "precision": None,
        "recall": 0.0,
    }


def test_confusion_counts_benign_wrong_miss_and_multi_id_predictions() -> None:
    rows = [
        {"expected": None, "predicted": []},
        {"expected": None, "predicted": ["T1046"]},
        {"expected": "T1046", "predicted": ["T1046"]},
        {"expected": "T1046", "predicted": ["T1110.001"]},
        {"expected": "T1078", "predicted": []},
        {"expected": "T1110.001", "predicted": ["T1548.003", "T1040", "T1548.003"]},
        {"expected": "T1110.001", "predicted": ["T1040", "T1548.003"]},
    ]
    assert confusion_counts(rows) == {
        "NONE": {"NONE": 1, "T1046": 1},
        "T1046": {"T1046": 1, "T1110.001": 1},
        "T1078": {"NONE": 1},
        "T1110.001": {"T1040+T1548.003": 2},
    }
