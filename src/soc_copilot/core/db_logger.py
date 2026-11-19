"""SQLite audit logger aligned with CCCS ITSP.10.033 (AU-2 / AU-3 / AU-9 / SI-12)."""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from typing import Any
import uuid

from pydantic import BaseModel


class AuditLogger:
    """Append-only SQLite security audit logger using context managers and parameterized SQL."""

    def __init__(
        self,
        db_path: str | Path = Path("soc_audit.db"),
        run_id: str | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id: str = run_id if run_id is not None else uuid.uuid4().hex
        self._ensure_private_file(self.db_path)
        self.init_db()
        self._restrict_companion_files()

    @staticmethod
    def _ensure_private_file(path: Path) -> None:
        """Pre-create path with 0o600 permissions before opening to avoid POSIX creation races."""
        try:
            fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
            os.close(fd)
        except OSError:
            pass
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def _restrict_companion_files(self) -> None:
        """Apply owner-only 0o600 permissions to SQLite WAL/SHM companion files when present."""
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{self.db_path}{suffix}")
            if sidecar.exists():
                try:
                    os.chmod(sidecar, 0o600)
                except OSError:
                    pass

    def _connect(self, *, autocommit: bool = False) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.db_path,
            timeout=10.0,
            isolation_level=None if autocommit else "",
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 10000;")
        return conn

    def init_db(self) -> None:
        """Create the append-only audit_events and run-scoped token_vault tables and AU-9 triggers atomically."""
        with closing(self._connect(autocommit=True)) as conn:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        run_id TEXT NOT NULL DEFAULT 'legacy',
                        timestamp TEXT NOT NULL,
                        project TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        input_hash TEXT NOT NULL,
                        canonical_input_json TEXT NOT NULL DEFAULT '',
                        risk_score INTEGER NOT NULL,
                        action_taken TEXT NOT NULL,
                        details_json TEXT NOT NULL,
                        prev_hash TEXT NOT NULL DEFAULT '',
                        record_hash TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
                audit_cols = {
                    str(r["name"])
                    for r in conn.execute("PRAGMA table_info(audit_events)").fetchall()
                }
                if "run_id" not in audit_cols:
                    conn.execute(
                        "ALTER TABLE audit_events ADD COLUMN run_id TEXT NOT NULL DEFAULT 'legacy'"
                    )
                if "canonical_input_json" not in audit_cols:
                    conn.execute(
                        "ALTER TABLE audit_events ADD COLUMN canonical_input_json TEXT NOT NULL DEFAULT ''"
                    )
                if "prev_hash" not in audit_cols:
                    conn.execute(
                        "ALTER TABLE audit_events ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''"
                    )
                if "record_hash" not in audit_cols:
                    conn.execute(
                        "ALTER TABLE audit_events ADD COLUMN record_hash TEXT NOT NULL DEFAULT ''"
                    )

                vault_cols = {
                    str(r["name"])
                    for r in conn.execute("PRAGMA table_info(token_vault)").fetchall()
                }
                if vault_cols and "run_id" not in vault_cols:
                    conn.execute("DROP TRIGGER IF EXISTS prevent_token_vault_update")
                    conn.execute("DROP TRIGGER IF EXISTS prevent_token_vault_delete")
                    conn.execute("ALTER TABLE token_vault RENAME TO _token_vault_legacy")
                    conn.execute(
                        """
                        CREATE TABLE token_vault (
                            run_id TEXT NOT NULL,
                            token TEXT NOT NULL,
                            real_value TEXT NOT NULL,
                            updated_at TEXT NOT NULL,
                            PRIMARY KEY (run_id, token)
                        )
                        """
                    )
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO token_vault (run_id, token, real_value, updated_at)
                        SELECT 'legacy', token, real_value, updated_at FROM _token_vault_legacy
                        """
                    )
                    conn.execute("DROP TABLE _token_vault_legacy")
                else:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS token_vault (
                            run_id TEXT NOT NULL,
                            token TEXT NOT NULL,
                            real_value TEXT NOT NULL,
                            updated_at TEXT NOT NULL,
                            PRIMARY KEY (run_id, token)
                        )
                        """
                    )

                # Enforce append-only immutability at the SQLite engine level (ITSP.10.033 AU-9)
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS prevent_audit_events_update
                    BEFORE UPDATE ON audit_events
                    BEGIN
                        SELECT RAISE(ABORT, 'AU-9 violation: audit_events records are append-only and immutable');
                    END;
                    """
                )
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS prevent_audit_events_delete
                    BEFORE DELETE ON audit_events
                    BEGIN
                        SELECT RAISE(ABORT, 'AU-9 violation: audit_events records are append-only and immutable');
                    END;
                    """
                )
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS prevent_token_vault_update
                    BEFORE UPDATE ON token_vault
                    BEGIN
                        SELECT RAISE(ABORT, 'AU-9 violation: token_vault records are append-only and immutable');
                    END;
                    """
                )
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS prevent_token_vault_delete
                    BEFORE DELETE ON token_vault
                    BEGIN
                        SELECT RAISE(ABORT, 'AU-9 violation: token_vault records are append-only and immutable');
                    END;
                    """
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            self._restrict_companion_files()

    def save_token_mappings(
        self,
        token_to_real: dict[str, str],
        run_id: str | None = None,
    ) -> None:
        """Persist run-scoped token->real mappings to append-only token_vault (AU-3 / AU-9).

        Raises ValueError if an existing (run_id, token) entry already maps to a different real_value.
        """
        if not token_to_real:
            return
        effective_run_id = run_id if run_id is not None else self.run_id
        now_utc = datetime.now(timezone.utc).isoformat()
        with closing(self._connect(autocommit=True)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                rows_to_insert: list[tuple[str, str, str, str]] = []
                for token, real_val in token_to_real.items():
                    existing = conn.execute(
                        "SELECT real_value FROM token_vault WHERE run_id = ? AND token = ?",
                        (effective_run_id, token),
                    ).fetchone()
                    if existing is not None:
                        if str(existing["real_value"]) != real_val:
                            raise ValueError(
                                f"AU-9 conflict: token {token!r} in run_id {effective_run_id!r} "
                                "already maps to a different value."
                            )
                        continue
                    rows_to_insert.append((effective_run_id, token, real_val, now_utc))
                if rows_to_insert:
                    conn.executemany(
                        """
                        INSERT INTO token_vault (run_id, token, real_value, updated_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        rows_to_insert,
                    )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            self._restrict_companion_files()

    def resolve_audit_token(
        self,
        token: str,
        run_id: str | None = None,
    ) -> str | None:
        """Resolve a stored token back to its original value for a specific run_id (or latest run if omitted)."""
        with closing(self._connect()) as conn:
            if run_id is not None:
                row = conn.execute(
                    "SELECT real_value FROM token_vault WHERE run_id = ? AND token = ?",
                    (run_id, token),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT real_value FROM token_vault WHERE token = ? ORDER BY rowid DESC LIMIT 1",
                    (token,),
                ).fetchone()
            return str(row["real_value"]) if row is not None else None

    def resolve_token_for_event(self, record_id: int, token: str) -> str | None:
        """Resolve a token in the exact run context of a specific audit_events row ID (AU-3)."""
        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT tv.real_value
                FROM audit_events ae
                JOIN token_vault tv
                  ON ae.run_id = tv.run_id AND tv.token = ?
                WHERE ae.id = ?
                """,
                (token, int(record_id)),
            ).fetchone()
            return str(row["real_value"]) if row is not None else None

    @staticmethod
    def compute_sha256(payload: str | bytes) -> str:
        """Compute a 64-character SHA-256 hex digest for audit lineage without storing raw PII."""
        data = payload.encode("utf-8") if isinstance(payload, str) else payload
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def compute_record_hash(
        *,
        run_id: str,
        timestamp: str,
        project: str,
        event_type: str,
        input_hash: str,
        risk_score: int,
        action_taken: str,
        details_json: str,
        prev_hash: str,
    ) -> str:
        """Compute a tamper-evident SHA-256 digest covering all audit record columns and prev_hash (AU-9)."""
        canonical = json.dumps(
            [
                run_id,
                timestamp,
                project,
                event_type,
                input_hash,
                int(risk_score),
                action_taken,
                details_json,
                prev_hash,
            ],
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def log_event(
        self,
        *,
        event_type: str,
        raw_input: str,
        risk_score: int,
        action_taken: str,
        details: dict[str, Any] | BaseModel,
        project: str = "airgapped-soc-copilot",
        run_id: str | None = None,
    ) -> int:
        """Insert a parameterized, hash-chained audit record and return the inserted row ID."""
        score = int(risk_score)
        if not (0 <= score <= 10):
            raise ValueError(f"risk_score must be between 0 and 10, got {risk_score}")

        effective_run_id = run_id if run_id is not None else self.run_id
        timestamp = datetime.now(timezone.utc).isoformat()
        input_hash = self.compute_sha256(raw_input)
        details_str = (
            details.model_dump_json()
            if isinstance(details, BaseModel)
            else json.dumps(details, sort_keys=True, ensure_ascii=False)
        )

        with closing(self._connect(autocommit=True)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                prev_row = conn.execute(
                    "SELECT record_hash FROM audit_events ORDER BY id DESC LIMIT 1"
                ).fetchone()
                prev_hash = (
                    str(prev_row["record_hash"])
                    if prev_row is not None and str(prev_row["record_hash"])
                    else "GENESIS"
                )
                record_hash = self.compute_record_hash(
                    run_id=effective_run_id,
                    timestamp=timestamp,
                    project=project,
                    event_type=event_type,
                    input_hash=input_hash,
                    risk_score=score,
                    action_taken=action_taken,
                    details_json=details_str,
                    prev_hash=prev_hash,
                )
                cursor = conn.execute(
                    """
                    INSERT INTO audit_events (
                        run_id, timestamp, project, event_type, input_hash,
                        canonical_input_json, risk_score, action_taken, details_json,
                        prev_hash, record_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        effective_run_id,
                        timestamp,
                        project,
                        event_type,
                        input_hash,
                        raw_input,
                        score,
                        action_taken,
                        details_str,
                        prev_hash,
                        record_hash,
                    ),
                )
                row_id = int(cursor.lastrowid or 0)
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            self._restrict_companion_files()
        return row_id

    def fetch_recent_events(
        self,
        limit: int = 20,
        project: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return recent audit events ordered newest-first."""
        limit_val = int(limit)
        if limit_val < 1:
            raise ValueError(f"limit must be >= 1, got {limit}")

        query = "SELECT * FROM audit_events"
        params: list[Any] = []
        if project is not None:
            query += " WHERE project = ?"
            params.append(project)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit_val)

        with closing(self._connect()) as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(row) for row in rows]

    def verify_record_integrity(
        self,
        record_id: int,
        expected_input: str | None = None,
        *,
        allow_legacy_unhashed: bool = False,
    ) -> bool:
        """Verify input_hash, full-row record_hash, and prev_hash chain linkage for an audit record (AU-9).

        Fails closed when ``record_hash`` is empty unless ``allow_legacy_unhashed=True`` is
        explicitly requested for pre-migration legacy records.
        """
        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT id, run_id, timestamp, project, event_type, input_hash,
                       canonical_input_json, risk_score, action_taken, details_json,
                       prev_hash, record_hash
                FROM audit_events
                WHERE id = ?
                """,
                (int(record_id),),
            ).fetchone()
            if row is None:
                return False
            candidate = (
                expected_input
                if expected_input is not None
                else str(row["canonical_input_json"])
            )
            if str(row["input_hash"]) != self.compute_sha256(candidate):
                return False

            stored_record_hash = str(row["record_hash"])
            if not stored_record_hash:
                return bool(allow_legacy_unhashed)

            expected_record_hash = self.compute_record_hash(
                run_id=str(row["run_id"]),
                timestamp=str(row["timestamp"]),
                project=str(row["project"]),
                event_type=str(row["event_type"]),
                input_hash=str(row["input_hash"]),
                risk_score=int(row["risk_score"]),
                action_taken=str(row["action_taken"]),
                details_json=str(row["details_json"]),
                prev_hash=str(row["prev_hash"]),
            )
            if stored_record_hash != expected_record_hash:
                return False

            prev_row = conn.execute(
                "SELECT record_hash FROM audit_events WHERE id < ? ORDER BY id DESC LIMIT 1",
                (int(row["id"]),),
            ).fetchone()
            expected_prev = (
                str(prev_row["record_hash"])
                if prev_row is not None and str(prev_row["record_hash"])
                else "GENESIS"
            )
            if str(row["prev_hash"]) != expected_prev:
                return False

            return True

    def verify_chain(self, *, allow_legacy_unhashed: bool = False) -> bool:
        """Verify every audit_events row in id order from GENESIS (input_hash, record_hash, prev_hash)."""
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT id, run_id, timestamp, project, event_type, input_hash,
                       canonical_input_json, risk_score, action_taken, details_json,
                       prev_hash, record_hash
                FROM audit_events
                ORDER BY id ASC
                """
            ).fetchall()

            expected_prev = "GENESIS"
            seen_hashed = False
            for row in rows:
                stored_record_hash = str(row["record_hash"])
                if not stored_record_hash:
                    if not allow_legacy_unhashed or seen_hashed:
                        return False
                    canonical = str(row["canonical_input_json"])
                    if canonical and str(row["input_hash"]) != self.compute_sha256(canonical):
                        return False
                    expected_prev = "GENESIS"
                    continue

                if str(row["input_hash"]) != self.compute_sha256(str(row["canonical_input_json"])):
                    return False

                if str(row["prev_hash"]) != expected_prev:
                    return False

                expected_record_hash = self.compute_record_hash(
                    run_id=str(row["run_id"]),
                    timestamp=str(row["timestamp"]),
                    project=str(row["project"]),
                    event_type=str(row["event_type"]),
                    input_hash=str(row["input_hash"]),
                    risk_score=int(row["risk_score"]),
                    action_taken=str(row["action_taken"]),
                    details_json=str(row["details_json"]),
                    prev_hash=str(row["prev_hash"]),
                )
                if stored_record_hash != expected_record_hash:
                    return False

                expected_prev = stored_record_hash
                seen_hashed = True

            return True
