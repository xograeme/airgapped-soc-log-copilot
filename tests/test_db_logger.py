"""Unit tests for SQLite AuditLogger (ITSP.10.033 AU-2 / AU-3 / AU-9 / SI-12)."""

from __future__ import annotations

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import pytest

from soc_copilot.core.db_logger import AuditLogger
from soc_copilot.models import AnomalyWindow, TriageBrief

_SI12_DETAIL_KEYS = {
    "incident_id",
    "run_id",
    "source_type",
    "offending_ip_token",
    "target_host_token",
    "target_user_tokens",
    "target_token",
    "recommended_action",
    "tokenized_remediation_command",
    "mitre_attack_id",
    "mitre_name",
    "confidence",
    "event_count",
    "log_injection_alert",
    "degraded_inference",
}


def test_audit_logger_creates_table_and_logs_event(tmp_path: Path) -> None:
    db_file = tmp_path / "logs" / "soc_audit.db"
    logger = AuditLogger(db_file)

    raw_payload = '{"offending_ip_token": "[EXTERNAL_IP_1]", "event_count": 18}'
    row_id = logger.log_event(
        event_type="T1110.001",
        raw_input=raw_payload,
        risk_score=8,
        action_taken="sudo ufw insert 1 deny from 203.0.113.45 to any comment 'SOC-001'",
        details={"confidence": "High", "target_token": "[EXTERNAL_IP_1]"},
    )

    assert row_id == 1
    events = logger.fetch_recent_events(limit=5)
    assert len(events) == 1
    row = events[0]
    assert row["project"] == "airgapped-soc-copilot"
    assert row["event_type"] == "T1110.001"
    assert row["risk_score"] == 8
    assert len(row["input_hash"]) == 64
    assert logger.verify_record_integrity(row_id, raw_payload) is True
    assert logger.verify_record_integrity(row_id, "tampered-payload") is False


def test_audit_logger_accepts_pydantic_model_details(tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path / "soc_audit.db")
    brief = TriageBrief(
        incident_id="INC-001",
        attack_summary="TCP SYN port scan across 20 ports.",
        mitre_attack_id="T1046",
        mitre_name="Network Service Discovery",
        mitre_tactic="Discovery",
        mitre_url="https://attack.mitre.org/techniques/T1046/",
        severity_score=6,
        confidence="High",
        recommended_action="BLOCK_IP",
        target_token="[EXTERNAL_IP_1]",
        resolved_target="[EXTERNAL_IP_1]",
        event_count=20,
        log_injection_alert=False,
        ufw_remediation_command="sudo ufw insert 1 deny from 198.51.100.77 to any comment 'INC-001'",
    )

    row_id = logger.log_event(
        event_type=brief.mitre_attack_id,
        raw_input="portscan_tshark.tsv",
        risk_score=brief.severity_score,
        action_taken=brief.recommended_action,
        details=brief,
    )
    assert row_id == 1
    stored = json.loads(logger.fetch_recent_events()[0]["details_json"])
    assert stored["incident_id"] == "INC-001"
    assert stored["mitre_attack_id"] == "T1046"


def test_audit_logger_sql_injection_resilience(tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path / "soc_audit.db")
    adversarial_action = "BLOCK_IP'; DROP TABLE audit_events; --"
    row_id = logger.log_event(
        event_type="T1110.001",
        raw_input="test",
        risk_score=9,
        action_taken=adversarial_action,
        details={"note": "sql injection test"},
    )
    assert row_id == 1
    events = logger.fetch_recent_events()
    assert events[0]["action_taken"] == adversarial_action


def test_audit_logger_rejects_out_of_range_risk_score(tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path / "soc_audit.db")
    with pytest.raises(ValueError, match="risk_score must be between 0 and 10"):
        logger.log_event(
            event_type="T1046",
            raw_input="test",
            risk_score=15,
            action_taken="MONITOR_ONLY",
            details={},
        )


def test_audit_logger_persists_and_resolves_token_vault_across_instances(tmp_path: Path) -> None:
    db_file = tmp_path / "soc_audit.db"
    logger1 = AuditLogger(db_file)
    logger1.save_token_mappings(
        {
            "[EXTERNAL_IP_1]": "203.0.113.45",
            "[HOST_1]": "gc-srv01",
            "[USER_1]": "dev_alex",
        }
    )

    # Simulate a separate auditor process opening the SQLite DB after the first process exits (2c)
    logger2 = AuditLogger(db_file)
    assert logger2.resolve_audit_token("[EXTERNAL_IP_1]") == "203.0.113.45"
    assert logger2.resolve_audit_token("[HOST_1]") == "gc-srv01"
    assert logger2.resolve_audit_token("[USER_1]") == "dev_alex"
    assert logger2.resolve_audit_token("[EXTERNAL_IP_999]") is None


def test_cross_run_token_collision_preserves_audit_history(tmp_path: Path) -> None:
    """Regression: Run 2 [EXTERNAL_IP_1] must not overwrite Run 1 [EXTERNAL_IP_1] in token_vault."""
    db_file = tmp_path / "soc_audit.db"

    logger_run1 = AuditLogger(db_file, run_id="run-001")
    logger_run1.save_token_mappings({"[EXTERNAL_IP_1]": "203.0.113.45"})
    row1 = logger_run1.log_event(
        event_type="T1110.003",
        raw_input='{"offending_ip_token": "[EXTERNAL_IP_1]"}',
        risk_score=8,
        action_taken="BLOCK_IP: sudo ufw insert 1 deny from [EXTERNAL_IP_1] to any comment 'SOC-001'",
        details={"target_token": "[EXTERNAL_IP_1]"},
    )

    logger_run2 = AuditLogger(db_file, run_id="run-002")
    logger_run2.save_token_mappings({"[EXTERNAL_IP_1]": "192.0.2.99"})
    row2 = logger_run2.log_event(
        event_type="T1046",
        raw_input='{"offending_ip_token": "[EXTERNAL_IP_1]"}',
        risk_score=6,
        action_taken="BLOCK_IP: sudo ufw insert 1 deny from [EXTERNAL_IP_1] to any comment 'SOC-001'",
        details={"target_token": "[EXTERNAL_IP_1]"},
    )

    auditor = AuditLogger(db_file)
    assert auditor.resolve_audit_token("[EXTERNAL_IP_1]", run_id="run-001") == "203.0.113.45"
    assert auditor.resolve_audit_token("[EXTERNAL_IP_1]", run_id="run-002") == "192.0.2.99"
    assert auditor.resolve_token_for_event(row1, "[EXTERNAL_IP_1]") == "203.0.113.45"
    assert auditor.resolve_token_for_event(row2, "[EXTERNAL_IP_1]") == "192.0.2.99"


def test_self_verifiable_record_integrity_and_append_only_triggers(tmp_path: Path) -> None:
    """Verify AU-9 self-contained hash verification and append-only SQLite triggers."""
    db_file = tmp_path / "soc_audit.db"
    logger = AuditLogger(db_file)
    logger.save_token_mappings({"[EXTERNAL_IP_1]": "203.0.113.45"})
    row_id = logger.log_event(
        event_type="T1110.001",
        raw_input='{"offending_ip_token": "[EXTERNAL_IP_1]", "event_count": 10}',
        risk_score=8,
        action_taken="BLOCK_IP",
        details={"incident_id": "SOC-001"},
    )

    # Self-verifiable from DB alone without passing expected_input externally
    assert logger.verify_record_integrity(row_id) is True

    with closing(sqlite3.connect(db_file)) as conn, conn:
        with pytest.raises(sqlite3.IntegrityError, match="AU-9 violation"):
            conn.execute("UPDATE audit_events SET risk_score = 1 WHERE id = ?", (row_id,))
        with pytest.raises(sqlite3.IntegrityError, match="AU-9 violation"):
            conn.execute("DELETE FROM audit_events WHERE id = ?", (row_id,))
        with pytest.raises(sqlite3.IntegrityError, match="AU-9 violation"):
            conn.execute("UPDATE token_vault SET real_value = '1.2.3.4'")
        with pytest.raises(sqlite3.IntegrityError, match="AU-9 violation"):
            conn.execute("DELETE FROM token_vault")


def test_verify_record_integrity_empty_raw_input_and_limit_validation(tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path / "soc_audit.db")
    row_id = logger.log_event(
        event_type="T1046",
        raw_input="",
        risk_score=1,
        action_taken="MONITOR_ONLY",
        details={},
    )
    assert logger.verify_record_integrity(row_id) is True
    assert logger.verify_record_integrity(row_id, expected_input="") is True
    assert logger.verify_record_integrity(row_id, expected_input="non-empty") is False
    assert logger.verify_record_integrity(99999) is False

    with pytest.raises(ValueError, match="limit must be >= 1"):
        logger.fetch_recent_events(limit=0)
    with pytest.raises(ValueError, match="limit must be >= 1"):
        logger.fetch_recent_events(limit=-1)


def test_record_hash_chain_detects_non_input_field_tampering_and_chain_break(tmp_path: Path) -> None:
    db_file = tmp_path / "soc_audit.db"
    logger = AuditLogger(db_file)
    row1 = logger.log_event(
        event_type="T1110.001",
        raw_input='{"event_count": 10}',
        risk_score=8,
        action_taken="BLOCK_IP",
        details={"incident_id": "SOC-001"},
    )
    row2 = logger.log_event(
        event_type="T1046",
        raw_input='{"event_count": 20}',
        risk_score=6,
        action_taken="MONITOR_ONLY",
        details={"incident_id": "SOC-002"},
    )

    events = logger.fetch_recent_events(limit=2)
    assert events[1]["prev_hash"] == "GENESIS"
    assert len(events[1]["record_hash"]) == 64
    assert events[0]["prev_hash"] == events[1]["record_hash"]
    assert logger.verify_record_integrity(row1) is True
    assert logger.verify_record_integrity(row2) is True
    assert logger.verify_chain() is True

    # Tampering with risk_score/action_taken/details_json after dropping trigger MUST fail verification
    with closing(sqlite3.connect(db_file)) as conn, conn:
        conn.execute("DROP TRIGGER prevent_audit_events_update")
        conn.execute(
            "UPDATE audit_events SET risk_score = 1, action_taken = 'MONITOR_ONLY', details_json = '{}' WHERE id = ?",
            (row1,),
        )
    assert logger.verify_record_integrity(row1) is False
    assert logger.verify_chain() is False

    # Deleting row1 breaks chain linkage for row2
    with closing(sqlite3.connect(db_file)) as conn, conn:
        conn.execute("DROP TRIGGER prevent_audit_events_delete")
        conn.execute("DELETE FROM audit_events WHERE id = ?", (row1,))
    assert logger.verify_record_integrity(row2) is False
    assert logger.verify_chain() is False


def test_legacy_db_migration_is_atomic_and_preserves_legacy_records(tmp_path: Path) -> None:
    db_file = tmp_path / "legacy_soc.db"
    with closing(sqlite3.connect(db_file)) as conn, conn:
        conn.execute(
            """
            CREATE TABLE audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                project TEXT NOT NULL,
                event_type TEXT NOT NULL,
                input_hash TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                action_taken TEXT NOT NULL,
                details_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE token_vault (
                token TEXT PRIMARY KEY,
                real_value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        legacy_payload = '{"offending_ip_token": "[EXTERNAL_IP_1]"}'
        conn.execute(
            """
            INSERT INTO audit_events (timestamp, project, event_type, input_hash, risk_score, action_taken, details_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "2026-01-01T00:00:00+00:00",
                "airgapped-soc-copilot",
                "T1046",
                AuditLogger.compute_sha256(legacy_payload),
                6,
                "BLOCK_IP",
                "{}",
            ),
        )
        conn.execute(
            "INSERT INTO token_vault (token, real_value, updated_at) VALUES (?, ?, ?)",
            ("[EXTERNAL_IP_1]", "203.0.113.55", "2026-01-01T00:00:00+00:00"),
        )

    logger = AuditLogger(db_file)
    assert logger.resolve_token_for_event(1, "[EXTERNAL_IP_1]") == "203.0.113.55"
    # Unhashed legacy rows fail closed by default unless explicitly opted in
    assert logger.verify_record_integrity(1, expected_input=legacy_payload) is False
    assert logger.verify_record_integrity(1, expected_input=legacy_payload, allow_legacy_unhashed=True) is True

    new_id = logger.log_event(
        event_type="T1110.001",
        raw_input='{"event_count": 7}',
        risk_score=7,
        action_taken="BLOCK_IP",
        details={"incident_id": "SOC-002"},
    )
    assert logger.verify_record_integrity(new_id) is True
    assert logger.verify_chain() is False
    assert logger.verify_chain(allow_legacy_unhashed=True) is True


def test_save_token_mappings_raises_on_conflicting_run_id_reuse(tmp_path: Path) -> None:
    db_file = tmp_path / "soc_audit.db"
    logger = AuditLogger(db_file, run_id="shared-run")
    logger.save_token_mappings({"[EXTERNAL_IP_1]": "203.0.113.10"})
    # Re-saving identical mapping is idempotent
    logger.save_token_mappings({"[EXTERNAL_IP_1]": "203.0.113.10"})
    # Re-saving conflicting value under same run_id raises AU-9 conflict
    with pytest.raises(ValueError, match="AU-9 conflict"):
        logger.save_token_mappings({"[EXTERNAL_IP_1]": "198.51.100.99"})


def test_verify_record_integrity_fails_closed_when_record_hash_blanked(tmp_path: Path) -> None:
    """Regression: blanking record_hash offline must not bypass verify_record_integrity or verify_chain."""
    db_file = tmp_path / "soc_audit.db"
    logger = AuditLogger(db_file)
    row_id = logger.log_event(
        event_type="T1110.001",
        raw_input='{"event_count": 10}',
        risk_score=9,
        action_taken="BLOCK_IP",
        details={"incident_id": "SOC-001"},
    )
    assert logger.verify_record_integrity(row_id) is True
    assert logger.verify_chain() is True

    with closing(sqlite3.connect(db_file)) as conn, conn:
        conn.execute("DROP TRIGGER prevent_audit_events_update")
        conn.execute(
            "UPDATE audit_events SET risk_score = 1, action_taken = 'MONITOR_ONLY', record_hash = '' WHERE id = ?",
            (row_id,),
        )

    assert logger.verify_record_integrity(row_id) is False
    assert logger.verify_chain() is False


def test_verify_chain_detects_early_tampering_and_post_hash_blanking(tmp_path: Path) -> None:
    db_file = tmp_path / "soc_audit.db"
    logger = AuditLogger(db_file)
    assert logger.verify_chain() is True

    row1 = logger.log_event(
        event_type="T1110.001",
        raw_input='{"event_count": 5}',
        risk_score=7,
        action_taken="BLOCK_IP",
        details={"incident_id": "SOC-001"},
    )
    row2 = logger.log_event(
        event_type="T1046",
        raw_input='{"event_count": 12}',
        risk_score=6,
        action_taken="BLOCK_IP",
        details={"incident_id": "SOC-002"},
    )
    row3 = logger.log_event(
        event_type="T1548.003",
        raw_input='{"event_count": 8}',
        risk_score=8,
        action_taken="LOCK_USER",
        details={"incident_id": "SOC-003"},
    )
    assert logger.verify_chain() is True

    # Tampering with row1 breaks verify_chain even though row3's immediate link to row2 still matches
    with closing(sqlite3.connect(db_file)) as conn, conn:
        conn.execute("DROP TRIGGER prevent_audit_events_update")
        conn.execute("UPDATE audit_events SET risk_score = 2 WHERE id = ?", (row1,))
    assert logger.verify_record_integrity(row3) is True
    assert logger.verify_chain() is False

    # Even with allow_legacy_unhashed=True, a blank record_hash after a hashed row fails closed
    db_file2 = tmp_path / "soc_audit_2.db"
    logger2 = AuditLogger(db_file2)
    logger2.log_event(
        event_type="T1110.001",
        raw_input='{"event_count": 5}',
        risk_score=7,
        action_taken="BLOCK_IP",
        details={"incident_id": "SOC-001"},
    )
    row2_b = logger2.log_event(
        event_type="T1046",
        raw_input='{"event_count": 12}',
        risk_score=6,
        action_taken="BLOCK_IP",
        details={"incident_id": "SOC-002"},
    )
    with closing(sqlite3.connect(db_file2)) as conn, conn:
        conn.execute("DROP TRIGGER prevent_audit_events_update")
        conn.execute("UPDATE audit_events SET record_hash = '' WHERE id = ?", (row2_b,))
    assert logger2.verify_chain(allow_legacy_unhashed=True) is False


def test_rollback_guard_preserves_root_exception_when_not_in_transaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: ROLLBACK must not run when SQLite already closed the transaction."""
    db_file = tmp_path / "soc_audit.db"
    logger = AuditLogger(db_file)

    class _FakeConn:
        in_transaction = False

        def execute(self, sql: str, *args: object) -> None:
            if sql == "ROLLBACK":
                raise sqlite3.OperationalError("cannot rollback - no transaction is active")
            if sql.startswith("SELECT"):
                raise RuntimeError("root sqlite io error")

        def close(self) -> None:
            pass

    monkeypatch.setattr(logger, "_connect", lambda *, autocommit=False: _FakeConn())
    with pytest.raises(RuntimeError, match="root sqlite io error"):
        logger.log_event(
            event_type="T1046",
            raw_input="payload",
            risk_score=5,
            action_taken="MONITOR_ONLY",
            details={},
        )


def test_db_and_wal_companion_files_are_chmodded_0o600(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "private_audit.db"
    wal_file = Path(f"{db_file}-wal")
    shm_file = Path(f"{db_file}-shm")
    chmod_calls: list[tuple[Path, int]] = []
    real_chmod = os.chmod

    def _spy_chmod(path: os.PathLike[str] | str, mode: int) -> None:
        chmod_calls.append((Path(path), mode))
        real_chmod(path, mode)

    monkeypatch.setattr("soc_copilot.core.db_logger.os.chmod", _spy_chmod)

    logger = AuditLogger(db_file)
    logger.log_event(
        event_type="T1046",
        raw_input="payload",
        risk_score=5,
        action_taken="MONITOR_ONLY",
        details={},
    )

    assert (db_file, 0o600) in chmod_calls
    assert (wal_file, 0o600) in chmod_calls
    assert (shm_file, 0o600) in chmod_calls


def _triage_fixture(
    *, resolved_target: str = "203.0.113.45", summary: str | None = None
) -> tuple[AnomalyWindow, TriageBrief]:
    window = AnomalyWindow(
        source_type="auth_log",
        offending_ip_token="[EXTERNAL_IP_1]",
        target_host_token="[HOST_1]",
        target_user_tokens=["[USER_1]", "[USER_2]"],
        event_count=18,
        event_breakdown={"SSH_FAILED_INVALID_USER": 18},
        sample_sanitized_lines=["Nov 05 03:14:10 [HOST_1] sshd[1]: Failed password for [USER_1]"],
    )
    brief = TriageBrief(
        incident_id="INC-001",
        attack_summary=summary
        or "Unique SI-12 narrative: sustained password spraying across [USER_1] and [USER_2].",
        mitre_attack_id="T1110.003",
        mitre_name="Brute Force: Password Spraying",
        mitre_tactic="Credential Access",
        mitre_url="https://attack.mitre.org/techniques/T1110/003/",
        severity_score=8,
        confidence="High",
        recommended_action="BLOCK_IP",
        target_token="[EXTERNAL_IP_1]",
        resolved_target=resolved_target,
        event_count=18,
        log_injection_alert=False,
        degraded_inference=False,
        ufw_remediation_command=(
            f"sudo ufw insert 1 deny from {resolved_target} to any comment 'INC-001'"
        ),
    )
    return window, brief


def test_record_triage_run_enforces_si12_vault_first_and_valid_chain(tmp_path: Path) -> None:
    db_file = tmp_path / "soc_audit.db"
    logger = AuditLogger(db_file)
    unique_summary = (
        "Unique SI-12 narrative: sustained password spraying across [USER_1] and [USER_2] "
        "from [EXTERNAL_IP_1]."
    )
    window, brief = _triage_fixture(summary=unique_summary)

    row_ids = logger.record_triage_run({"[EXTERNAL_IP_1]": "203.0.113.45"}, [(window, brief)])

    assert len(row_ids) == 1
    assert logger.verify_chain() is True
    assert logger.resolve_token_for_event(row_ids[0], "[EXTERNAL_IP_1]") == "203.0.113.45"
    row = logger.fetch_recent_events(limit=1)[0]
    details = json.loads(row["details_json"])
    assert set(details.keys()) == _SI12_DETAIL_KEYS
    assert "203.0.113.45" not in row["details_json"]
    assert "203.0.113.45" not in row["action_taken"]
    assert unique_summary not in row["details_json"]
    assert unique_summary not in row["action_taken"]


def test_record_triage_run_is_atomic_on_au9_conflict_and_fail_fast_validation(
    tmp_path: Path,
) -> None:
    # (a) Conflicting token_vault mapping under an existing run_id must abort before any write
    db_file = tmp_path / "conflict.db"
    logger = AuditLogger(db_file)
    logger.save_token_mappings({"[EXTERNAL_IP_1]": "203.0.113.45"}, run_id="run-conflict")
    window, brief = _triage_fixture()

    with pytest.raises(ValueError, match="AU-9 conflict"):
        logger.record_triage_run(
            {"[EXTERNAL_IP_1]": "198.51.100.77"},
            [(window, brief)],
            run_id="run-conflict",
        )
    assert logger.fetch_recent_events() == []

    # (b) Invalid record #2 must fail before token_vault or audit_events writes
    db_file2 = tmp_path / "invalid.db"
    logger2 = AuditLogger(db_file2)
    _, bad_brief = _triage_fixture(resolved_target="127.0.0.1")

    with pytest.raises(ValueError, match="Refusing to block reserved/loopback"):
        logger2.record_triage_run(
            {"[EXTERNAL_IP_1]": "203.0.113.45"},
            [(window, brief), (window, bad_brief)],
        )
    with closing(sqlite3.connect(db_file2)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM token_vault").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 0


def _log_sample_event(logger: AuditLogger, marker: str) -> int:
    return logger.log_event(
        event_type="T1110.001",
        raw_input=f'{{"marker": "{marker}"}}',
        risk_score=7,
        action_taken="BLOCK_IP",
        details={"incident_id": marker},
    )


def test_verify_database_fails_closed_missing_corrupt_and_dropped_trigger(tmp_path: Path) -> None:
    missing_db = tmp_path / "missing.db"
    missing = AuditLogger.verify_database(missing_db)
    assert missing.ok is False
    assert "not found" in missing.reason.lower()
    assert not missing_db.exists()

    corrupt_db = tmp_path / "corrupt.db"
    corrupt_db.write_bytes(b"not a sqlite database")
    corrupt = AuditLogger.verify_database(corrupt_db)
    assert corrupt.ok is False

    dropped_db = tmp_path / "dropped.db"
    logger = AuditLogger(dropped_db)
    _log_sample_event(logger, "drop")
    with closing(sqlite3.connect(dropped_db)) as conn, conn:
        conn.execute("DROP TRIGGER prevent_audit_events_update")

    dropped = AuditLogger.verify_database(dropped_db)
    assert dropped.ok is False
    assert "prevent_audit_events_update" in dropped.reason
    with closing(sqlite3.connect(dropped_db)) as conn:
        trigger = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger' AND name = ?",
            ("prevent_audit_events_update",),
        ).fetchone()
        assert trigger is None

    # Decoy trigger with the same name on the wrong table must not satisfy AU-9 checks
    decoy_db = tmp_path / "decoy.db"
    AuditLogger(decoy_db)
    with closing(sqlite3.connect(decoy_db)) as conn, conn:
        conn.execute("DROP TRIGGER prevent_audit_events_update")
        conn.execute(
            """
            CREATE TRIGGER prevent_audit_events_update
            BEFORE UPDATE ON token_vault
            BEGIN
                SELECT RAISE(ABORT, 'AU-9 violation: decoy');
            END;
            """
        )

    decoy = AuditLogger.verify_database(decoy_db)
    assert decoy.ok is False
    assert "prevent_audit_events_update" in decoy.reason


def test_verify_database_detects_tampered_and_blanked_row_hashes(tmp_path: Path) -> None:
    tampered_db = tmp_path / "tampered.db"
    logger = AuditLogger(tampered_db)
    _log_sample_event(logger, "row1")
    _log_sample_event(logger, "row2")
    with closing(sqlite3.connect(tampered_db)) as conn, conn:
        conn.execute("DROP TRIGGER prevent_audit_events_update")
        conn.execute("UPDATE audit_events SET risk_score = 1 WHERE id = 2")
        conn.execute(
            """
            CREATE TRIGGER prevent_audit_events_update
            BEFORE UPDATE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'AU-9 violation: audit_events records are append-only and immutable');
            END;
            """
        )

    tampered = AuditLogger.verify_database(tampered_db)
    assert tampered.ok is False
    assert tampered.failed_row_id == 2
    assert "record_hash mismatch" in tampered.reason

    blanked_db = tmp_path / "blanked.db"
    logger2 = AuditLogger(blanked_db)
    _log_sample_event(logger2, "row1")
    _log_sample_event(logger2, "row2")
    with closing(sqlite3.connect(blanked_db)) as conn, conn:
        conn.execute("DROP TRIGGER prevent_audit_events_update")
        conn.execute("UPDATE audit_events SET record_hash = '' WHERE id = 2")
        conn.execute(
            """
            CREATE TRIGGER prevent_audit_events_update
            BEFORE UPDATE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'AU-9 violation: audit_events records are append-only and immutable');
            END;
            """
        )

    blanked = AuditLogger.verify_database(blanked_db)
    assert blanked.ok is False
    assert blanked.failed_row_id == 2
    assert "record_hash" in blanked.reason

    malformed_db = tmp_path / "malformed.db"
    logger3 = AuditLogger(malformed_db)
    _log_sample_event(logger3, "row1")
    with closing(sqlite3.connect(malformed_db)) as conn, conn:
        conn.execute("DROP TRIGGER prevent_audit_events_update")
        conn.execute("UPDATE audit_events SET risk_score = 'bad' WHERE id = 1")
        conn.execute(
            """
            CREATE TRIGGER prevent_audit_events_update
            BEFORE UPDATE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'AU-9 violation: audit_events records are append-only and immutable');
            END;
            """
        )

    malformed = AuditLogger.verify_database(malformed_db)
    assert malformed.ok is False
    assert malformed.failed_row_id == 1
    assert "risk_score" in malformed.reason


def test_verify_database_reads_uncheckpointed_wal_rows(tmp_path: Path) -> None:
    db_file = tmp_path / "wal.db"
    wal_file = Path(f"{db_file}-wal")
    logger = AuditLogger(db_file)
    _log_sample_event(logger, "row1")

    with closing(sqlite3.connect(db_file)) as reader:
        reader.execute("BEGIN")
        reader.execute("SELECT COUNT(*) FROM audit_events").fetchone()
        _log_sample_event(logger, "row2")
        assert wal_file.exists()
        assert wal_file.stat().st_size > 0

        result = AuditLogger.verify_database(db_file)
        assert result.ok is True
        assert result.row_count == 2


def test_verify_database_readonly_shm_fallback_and_nonempty_wal_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "ro_clean.db"
    wal_file = Path(f"{db_file}-wal")
    logger = AuditLogger(db_file)
    _log_sample_event(logger, "clean")
    assert not wal_file.exists() or wal_file.stat().st_size == 0

    real_connect = sqlite3.connect
    attempted_uris: list[str] = []

    def fake_connect(database: str, *args: object, **kwargs: object) -> sqlite3.Connection:
        attempted_uris.append(database)
        if "?mode=ro" in database and "immutable=1" not in database:
            raise sqlite3.OperationalError("unable to open database file")
        return real_connect(database, *args, **kwargs)

    monkeypatch.setattr("soc_copilot.core.db_logger.sqlite3.connect", fake_connect)

    result = AuditLogger.verify_database(db_file)
    assert result.ok is True
    assert result.row_count == 1
    assert any(uri.endswith("?mode=ro") for uri in attempted_uris)
    assert any("?mode=ro&immutable=1" in uri for uri in attempted_uris)

    wal_file.write_bytes(b"uncheckpointed")
    attempted_uris.clear()
    blocked = AuditLogger.verify_database(db_file)
    assert blocked.ok is False
    assert "uncheckpointed -wal" in blocked.reason
    assert not any("immutable=1" in uri for uri in attempted_uris)


def test_verify_database_schema_error_does_not_retry_immutable_or_append_wal_hint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target_db = tmp_path / "real_audit.db"
    with closing(sqlite3.connect(target_db)) as conn, conn:
        conn.execute("CREATE TABLE audit_events (id INTEGER PRIMARY KEY)")
        conn.execute(
            "CREATE TABLE token_vault (run_id TEXT, token TEXT, real_value TEXT, updated_at TEXT)"
        )
        for trigger_sql in (
            "CREATE TRIGGER prevent_audit_events_update BEFORE UPDATE ON audit_events "
            "BEGIN SELECT RAISE(ABORT, 'AU-9 violation'); END;",
            "CREATE TRIGGER prevent_audit_events_delete BEFORE DELETE ON audit_events "
            "BEGIN SELECT RAISE(ABORT, 'AU-9 violation'); END;",
            "CREATE TRIGGER prevent_token_vault_update BEFORE UPDATE ON token_vault "
            "BEGIN SELECT RAISE(ABORT, 'AU-9 violation'); END;",
            "CREATE TRIGGER prevent_token_vault_delete BEFORE DELETE ON token_vault "
            "BEGIN SELECT RAISE(ABORT, 'AU-9 violation'); END;",
        ):
            conn.execute(trigger_sql)

    Path(f"{target_db}-wal").write_bytes(b"uncheckpointed")
    link_path = tmp_path / "link_audit.db"
    link_path.write_bytes(target_db.read_bytes())
    assert not Path(f"{link_path}-wal").exists()

    real_resolve = Path.resolve

    def fake_resolve(self: Path, *args: object, **kwargs: object) -> Path:
        if self == link_path:
            return target_db
        return real_resolve(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "resolve", fake_resolve)

    real_connect = sqlite3.connect
    attempted_uris: list[str] = []

    def spy_connect(database: str, *args: object, **kwargs: object) -> sqlite3.Connection:
        attempted_uris.append(database)
        return real_connect(database, *args, **kwargs)

    monkeypatch.setattr("soc_copilot.core.db_logger.sqlite3.connect", spy_connect)

    res = AuditLogger.verify_database(link_path)
    assert res.ok is False
    assert "no such column" in res.reason
    assert "uncheckpointed -wal" not in res.reason
    assert any("?mode=ro" in uri for uri in attempted_uris)
    assert not any("immutable=1" in uri for uri in attempted_uris)

    # Also prove resolved_path (not link_path) is checked for non-empty -wal on open/shm failure
    attempted_uris.clear()

    def failing_ro_connect(database: str, *args: object, **kwargs: object) -> sqlite3.Connection:
        attempted_uris.append(database)
        if "?mode=ro" in database and "immutable=1" not in database:
            raise sqlite3.OperationalError("unable to open database file")
        return real_connect(database, *args, **kwargs)

    monkeypatch.setattr("soc_copilot.core.db_logger.sqlite3.connect", failing_ro_connect)
    res_symlink = AuditLogger.verify_database(link_path)
    assert res_symlink.ok is False
    assert "uncheckpointed -wal" in res_symlink.reason
    assert not any("immutable=1" in uri for uri in attempted_uris)
