"""SQLite audit logger aligned with CCCS ITSP.10.033 (AU-2 / AU-3 / AU-9 / SI-12)."""

from __future__ import annotations

from collections.abc import Sequence
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
from threading import Lock
from typing import Any
import uuid

from pydantic import BaseModel

from soc_copilot.models import AnomalyWindow, TriageBrief
from soc_copilot.policy import build_remediation

_REQUIRED_TABLES: tuple[str, ...] = ("audit_events", "token_vault")
_AU9_TRIGGERS: tuple[tuple[str, str, str], ...] = (
    ("prevent_audit_events_update", "audit_events", "UPDATE"),
    ("prevent_audit_events_delete", "audit_events", "DELETE"),
    ("prevent_token_vault_update", "token_vault", "UPDATE"),
    ("prevent_token_vault_delete", "token_vault", "DELETE"),
    ("prevent_audit_events_replace", "audit_events", "INSERT"),
    ("prevent_token_vault_replace", "token_vault", "INSERT"),
)
# SQLite REPLACE can remove a conflicting row without invoking DELETE triggers.
# Check both the vault's composite key and its implicit SQLite row identifier.
_INSERT_GUARDS = {
    "audit_events": "WHEN EXISTS (SELECT 1 FROM audit_events WHERE id = NEW.id)",
    "token_vault": (
        "WHEN EXISTS (SELECT 1 FROM token_vault WHERE rowid = NEW.rowid "
        "OR (run_id = NEW.run_id AND token = NEW.token))"
    ),
}
_RO_FALLBACK_ERROR_MARKERS: tuple[str, ...] = (
    "unable to open database file",
    "readonly",
    "read-only",
    "unable to open shared memory",
    "shared memory",
)
_TOKEN_VAULT_REQUIRED_COLUMNS = frozenset({"run_id", "token", "real_value", "updated_at"})


def _strip_sql_comments(sql: str) -> str:
    """Strip SQL comments outside quoted literals/identifiers; empty string on unterminated syntax."""
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = sql[i]
                out.append(c)
                if c == quote:
                    if i + 1 < n and sql[i + 1] == quote:
                        out.append(sql[i + 1])
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            else:
                return ""
            continue
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            out.append(" ")
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            i += 2
            while i + 1 < n and not (sql[i] == "*" and sql[i + 1] == "/"):
                i += 1
            if i + 1 >= n:
                return ""
            i += 2
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


@dataclass(frozen=True, slots=True)
class AuditVerificationResult:
    ok: bool
    row_count: int
    failed_row_id: int | None = None
    reason: str = ""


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
        self._run_lock = Lock()
        self._run_claimed = False
        self._ensure_private_file(self.db_path)
        self.init_db()

    def claim_run_id(self) -> str:
        """Reserve an ID for one pipeline invocation, honoring the initial ID once."""
        with self._run_lock:
            if self._run_claimed:
                self.run_id = uuid.uuid4().hex
            self._run_claimed = True
            return self.run_id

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
        conn.execute("PRAGMA recursive_triggers = ON")
        return conn

    def init_db(self) -> None:
        """Create the append-only audit_events and run-scoped token_vault tables and AU-9 triggers atomically."""
        try:
            with closing(self._connect(autocommit=True)) as conn:
                conn.execute("PRAGMA journal_mode = WAL;")
                self._restrict_companion_files()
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
                    for trigger_name, table_name, operation in _AU9_TRIGGERS:
                        guard = _INSERT_GUARDS[table_name] if operation == "INSERT" else ""
                        conn.execute(
                            f"""
                            CREATE TRIGGER IF NOT EXISTS {trigger_name}
                            BEFORE {operation} ON {table_name}
                            {guard}
                            BEGIN
                                SELECT RAISE(ABORT, 'AU-9 violation: {table_name} records are append-only and immutable');
                            END;
                            """
                        )
                    self._require_append_guards(conn)
                    conn.execute("COMMIT")
                    self._restrict_companion_files()
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                    raise
        finally:
            self._restrict_companion_files()

    def _insert_token_mappings(
        self,
        conn: sqlite3.Connection,
        token_to_real: dict[str, str],
        run_id: str,
    ) -> None:
        if not token_to_real:
            return
        now_utc = datetime.now(timezone.utc).isoformat()
        rows_to_insert: list[tuple[str, str, str, str]] = []
        for token, real_val in token_to_real.items():
            existing = conn.execute(
                "SELECT real_value FROM token_vault WHERE run_id = ? AND token = ?",
                (run_id, token),
            ).fetchone()
            if existing is not None:
                if str(existing["real_value"]) != real_val:
                    raise ValueError(
                        f"AU-9 conflict: token {token!r} in run_id {run_id!r} "
                        "already maps to a different value."
                    )
                continue
            rows_to_insert.append((run_id, token, real_val, now_utc))
        if rows_to_insert:
            conn.executemany(
                """
                INSERT INTO token_vault (run_id, token, real_value, updated_at)
                VALUES (?, ?, ?, ?)
                """,
                rows_to_insert,
            )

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
        try:
            with closing(self._connect(autocommit=True)) as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    self._require_append_guards(conn)
                    self._insert_token_mappings(conn, token_to_real, effective_run_id)
                    conn.execute("COMMIT")
                    self._restrict_companion_files()
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                    raise
        finally:
            self._restrict_companion_files()

    def resolve_audit_token(
        self,
        token: str,
        run_id: str | None = None,
    ) -> str | None:
        """Resolve a stored token back to its original value for a specific run_id (or unambiguous single-value match if omitted)."""
        with closing(self._connect()) as conn:
            if run_id is not None:
                row = conn.execute(
                    "SELECT real_value FROM token_vault WHERE run_id = ? AND token = ?",
                    (run_id, token),
                ).fetchone()
                return str(row["real_value"]) if row is not None else None
            rows = conn.execute(
                "SELECT DISTINCT real_value FROM token_vault WHERE token = ? LIMIT 2",
                (token,),
            ).fetchall()
            if len(rows) > 1:
                raise ValueError(
                    f"Ambiguous token {token!r} maps to multiple values across runs; "
                    "pass run_id or use resolve_token_for_event(record_id, token)."
                )
            return str(rows[0]["real_value"]) if rows else None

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

    def _insert_event(
        self,
        conn: sqlite3.Connection,
        *,
        event_type: str,
        raw_input: str,
        risk_score: int,
        action_taken: str,
        details: dict[str, Any] | BaseModel,
        project: str,
        run_id: str,
    ) -> int:
        score = int(risk_score)
        timestamp = datetime.now(timezone.utc).isoformat()
        input_hash = self.compute_sha256(raw_input)
        details_str = (
            details.model_dump_json()
            if isinstance(details, BaseModel)
            else json.dumps(details, sort_keys=True, ensure_ascii=False)
        )
        prev_row = conn.execute(
            "SELECT record_hash FROM audit_events ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if prev_row is not None:
            prev_hash_val = prev_row["record_hash"]
            prev_hash = str(prev_hash_val) if prev_hash_val else "GENESIS"
        else:
            prev_hash = "GENESIS"
        record_hash = self.compute_record_hash(
            run_id=run_id,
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
                run_id,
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
        return int(cursor.lastrowid or 0)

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
        try:
            with closing(self._connect(autocommit=True)) as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    self._require_append_guards(conn)
                    row_id = self._insert_event(
                        conn,
                        event_type=event_type,
                        raw_input=raw_input,
                        risk_score=score,
                        action_taken=action_taken,
                        details=details,
                        project=project,
                        run_id=effective_run_id,
                    )
                    conn.execute("COMMIT")
                    self._restrict_companion_files()
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                    raise
        finally:
            self._restrict_companion_files()
        return row_id

    def record_triage_run(
        self,
        token_to_real: dict[str, str],
        records: Sequence[tuple[AnomalyWindow, TriageBrief]],
        *,
        project: str = "airgapped-soc-copilot",
        run_id: str | None = None,
    ) -> list[int]:
        """Persist token mappings and SI-12 tokenized triage events atomically in one transaction."""
        if not token_to_real and not records:
            return []

        effective_run_id = run_id if run_id is not None else self.run_id
        projected: list[tuple[str, str, int, str, dict[str, Any]]] = []
        for win, brief in records:
            risk_score = int(brief.severity_score)
            if not (0 <= risk_score <= 10):
                raise ValueError(f"risk_score must be between 0 and 10, got {risk_score}")
            tokenized_cmd = build_remediation(
                brief.recommended_action,
                brief.resolved_target,
                incident_id=brief.incident_id,
                target_token=brief.target_token,
            ).tokenized_command
            tokenized_audit_details = {
                "incident_id": brief.incident_id,
                "run_id": effective_run_id,
                "source_type": win.source_type,
                "offending_ip_token": win.offending_ip_token,
                "target_host_token": win.target_host_token,
                "target_user_tokens": win.target_user_tokens,
                "target_token": brief.target_token,
                "recommended_action": brief.recommended_action,
                "tokenized_remediation_command": tokenized_cmd,
                "disposition": brief.disposition,
                "mitre_attack_id": brief.mitre_attack_id,
                "mitre_name": brief.mitre_name,
                "confidence": brief.confidence,
                "event_count": brief.event_count,
                "log_injection_alert": brief.log_injection_alert,
                "degraded_inference": brief.degraded_inference,
            }
            action_taken = f"{brief.recommended_action}: {tokenized_cmd}"
            projected.append(
                (
                    brief.mitre_attack_id or brief.disposition,
                    win.model_dump_json(),
                    risk_score,
                    action_taken,
                    tokenized_audit_details,
                )
            )

        try:
            with closing(self._connect(autocommit=True)) as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    self._require_append_guards(conn)
                    self._insert_token_mappings(conn, token_to_real, effective_run_id)
                    row_ids = [
                        self._insert_event(
                            conn,
                            event_type=event_type,
                            raw_input=raw_input,
                            risk_score=risk_score,
                            action_taken=action_taken,
                            details=details,
                            project=project,
                            run_id=effective_run_id,
                        )
                        for event_type, raw_input, risk_score, action_taken, details in projected
                    ]
                    conn.execute("COMMIT")
                    self._restrict_companion_files()
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                    raise
        finally:
            self._restrict_companion_files()
        return row_ids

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

    @classmethod
    def _verify_row(
        cls,
        row: sqlite3.Row,
        *,
        expected_prev: str,
        expected_input: str | None = None,
        allow_legacy_unhashed: bool = False,
        seen_hashed: bool = False,
        require_legacy_input_hash: bool = False,
    ) -> tuple[bool, str, bool]:
        record_hash_value = row["record_hash"]
        stored_record_hash = "" if record_hash_value is None else str(record_hash_value)
        if not stored_record_hash:
            if not allow_legacy_unhashed or seen_hashed:
                return False, expected_prev, seen_hashed
            canonical = str(row["canonical_input_json"])
            if expected_input is not None:
                candidate = expected_input
            elif require_legacy_input_hash:
                candidate = canonical
            else:
                if canonical and str(row["input_hash"]) != cls.compute_sha256(canonical):
                    return False, expected_prev, seen_hashed
                return True, "GENESIS", seen_hashed
            if str(row["input_hash"]) != cls.compute_sha256(candidate):
                return False, expected_prev, seen_hashed
            return True, "GENESIS", seen_hashed

        candidate = (
            expected_input
            if expected_input is not None
            else str(row["canonical_input_json"])
        )
        if str(row["input_hash"]) != cls.compute_sha256(candidate):
            return False, expected_prev, seen_hashed
        if str(row["prev_hash"]) != expected_prev:
            return False, expected_prev, seen_hashed
        raw_score = row["risk_score"]
        if type(raw_score) is not int:
            return False, expected_prev, seen_hashed
        expected_record_hash = cls.compute_record_hash(
            run_id=str(row["run_id"]),
            timestamp=str(row["timestamp"]),
            project=str(row["project"]),
            event_type=str(row["event_type"]),
            input_hash=str(row["input_hash"]),
            risk_score=raw_score,
            action_taken=str(row["action_taken"]),
            details_json=str(row["details_json"]),
            prev_hash=str(row["prev_hash"]),
        )
        if stored_record_hash != expected_record_hash:
            return False, expected_prev, seen_hashed
        return True, stored_record_hash, True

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
            record_hash_value = row["record_hash"]
            stored_record_hash = "" if record_hash_value is None else str(record_hash_value)
            expected_prev = "GENESIS"
            if stored_record_hash:
                prev_row = conn.execute(
                    "SELECT record_hash FROM audit_events WHERE id < ? ORDER BY id DESC LIMIT 1",
                    (int(row["id"]),),
                ).fetchone()
                if prev_row is not None:
                    prev_hash_val = prev_row["record_hash"]
                    expected_prev = str(prev_hash_val) if prev_hash_val else "GENESIS"
            ok, _, _ = self._verify_row(
                row,
                expected_prev=expected_prev,
                expected_input=expected_input,
                allow_legacy_unhashed=allow_legacy_unhashed,
                require_legacy_input_hash=True,
            )
            return ok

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
                ok, expected_prev, seen_hashed = self._verify_row(
                    row,
                    expected_prev=expected_prev,
                    allow_legacy_unhashed=allow_legacy_unhashed,
                    seen_hashed=seen_hashed,
                    require_legacy_input_hash=False,
                )
                if not ok:
                    return False

            return True

    @staticmethod
    def _require_append_guards(conn: sqlite3.Connection) -> None:
        """Validate definitions under the same write lock as the following insert."""
        triggers = {
            row["name"]: (row["tbl_name"], row["sql"] or "")
            for row in conn.execute("SELECT name, tbl_name, sql FROM sqlite_master WHERE type='trigger'")
        }
        trigger_problems: list[str] = []
        for trigger_name, table_name, operation in _AU9_TRIGGERS:
            trigger_info = triggers.get(trigger_name)
            if trigger_info is None:
                trigger_problems.append(f"{trigger_name} (missing)")
                continue
            trigger_table, trigger_sql = trigger_info
            cleaned_sql = _strip_sql_comments(trigger_sql)
            normalized_sql = " ".join(cleaned_sql.lower().split())
            trigger_pattern = rf"(?:{re.escape(trigger_name)}|\"{re.escape(trigger_name)}\")"
            table_pattern = rf"(?:{re.escape(table_name)}|\"{re.escape(table_name)}\")"
            guard = _INSERT_GUARDS[table_name].lower() + " " if operation == "INSERT" else ""
            canonical_pattern = (
                rf"create trigger (?:if not exists )?{trigger_pattern} "
                rf"before {operation.lower()} on {table_pattern} {re.escape(guard)}"
                r"(?:for each row )?begin select raise\s*\(\s*abort\s*,\s*"
                r"'(?:[^']|'')*'\s*\) ?; ?end ?;?"
            )
            if trigger_table != table_name:
                trigger_problems.append(f"{trigger_name} (wrong table: {trigger_table})")
            elif re.fullmatch(canonical_pattern, normalized_sql) is None:
                trigger_problems.append(f"{trigger_name} (invalid definition)")
        if trigger_problems:
            raise ValueError(
                "Audit database missing or invalid AU-9 trigger(s): " + ", ".join(trigger_problems)
            )

    @classmethod
    def _verify_connection(
        cls,
        conn: sqlite3.Connection,
        *,
        allow_legacy_unhashed: bool,
    ) -> AuditVerificationResult:
        conn.row_factory = sqlite3.Row
        tables = {
            row["name"] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        missing_tables = [name for name in _REQUIRED_TABLES if name not in tables]
        if missing_tables:
            return AuditVerificationResult(
                ok=False,
                row_count=0,
                reason=f"Audit database missing required table(s): {', '.join(missing_tables)}",
            )

        vault_columns = {
            str(row["name"])
            for row in conn.execute("PRAGMA table_info(token_vault)").fetchall()
        }
        missing_vault_columns = sorted(_TOKEN_VAULT_REQUIRED_COLUMNS - vault_columns)
        if missing_vault_columns:
            return AuditVerificationResult(
                ok=False,
                row_count=0,
                reason=(
                    "Audit database token_vault missing required column(s): "
                    f"{', '.join(missing_vault_columns)}"
                ),
            )

        try:
            cls._require_append_guards(conn)
        except ValueError as exc:
            return AuditVerificationResult(ok=False, row_count=0, reason=str(exc))

        expected_prev = "GENESIS"
        seen_hashed = False
        row_count = 0
        with closing(
            conn.execute(
                """
                SELECT id, run_id, timestamp, project, event_type, input_hash,
                       canonical_input_json, risk_score, action_taken, details_json,
                       prev_hash, record_hash
                FROM audit_events
                ORDER BY id ASC
                """
            )
        ) as cursor:
            for row in cursor:
                row_count += 1
                try:
                    row_id = int(row["id"])
                except (TypeError, ValueError):
                    return AuditVerificationResult(
                        ok=False,
                        row_count=row_count,
                        failed_row_id=None,
                        reason="Audit chain verification failed: row has non-numeric or NULL id",
                    )
                row_expected_prev = expected_prev
                row_seen_hashed = seen_hashed
                try:
                    ok, expected_prev, seen_hashed = cls._verify_row(
                        row,
                        expected_prev=row_expected_prev,
                        allow_legacy_unhashed=allow_legacy_unhashed,
                        seen_hashed=row_seen_hashed,
                        require_legacy_input_hash=False,
                    )
                except (ValueError, TypeError) as exc:
                    return AuditVerificationResult(
                        ok=False,
                        row_count=row_count,
                        failed_row_id=row_id,
                        reason=(
                            f"Audit chain verification failed at row {row_id}: "
                            f"malformed row value ({exc})"
                        ),
                    )
                if not ok:
                    record_hash_value = row["record_hash"]
                    stored_hash = "" if record_hash_value is None else str(record_hash_value)
                    canonical = str(row["canonical_input_json"])
                    if not stored_hash:
                        if not allow_legacy_unhashed:
                            failure_reason = "record_hash is missing or empty"
                        elif row_seen_hashed:
                            failure_reason = "record_hash is missing after hashed rows"
                        else:
                            failure_reason = "input_hash mismatch on legacy row"
                    else:
                        if type(row["risk_score"]) is not int:
                            failure_reason = "malformed risk_score"
                        elif str(row["input_hash"]) != cls.compute_sha256(canonical):
                            failure_reason = "input_hash mismatch"
                        elif str(row["prev_hash"]) != row_expected_prev:
                            failure_reason = "prev_hash chain break"
                        else:
                            failure_reason = "record_hash mismatch"
                    return AuditVerificationResult(
                        ok=False,
                        row_count=row_count,
                        failed_row_id=row_id,
                        reason=f"Audit chain verification failed at row {row_id}: {failure_reason}",
                    )

        return AuditVerificationResult(
            ok=True,
            row_count=row_count,
            reason=(
                f"Verified {row_count} audit event(s); "
                "schema, AU-9 triggers, and SHA-256 chain intact."
            ),
        )

    @classmethod
    def verify_database(
        cls,
        db_path: str | Path,
        *,
        allow_legacy_unhashed: bool = False,
    ) -> AuditVerificationResult:
        """Read-only verification. SQLite may initialize shared memory for an active WAL."""
        path = Path(db_path)
        if not path.is_file():
            return AuditVerificationResult(
                ok=False,
                row_count=0,
                reason=f"Audit database not found: {path}",
            )
        try:
            resolved_path = path.resolve()
            base_uri = resolved_path.as_uri()
            wal_path = Path(f"{resolved_path}-wal")
            shm_path = Path(f"{resolved_path}-shm")
            journal_path = Path(f"{resolved_path}-journal")
            ro_uri = f"{base_uri}?mode=ro"
            immutable_uri = f"{base_uri}?mode=ro&immutable=1"

            def _open_and_verify(uri: str) -> AuditVerificationResult:
                with closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as conn:
                    conn.row_factory = sqlite3.Row
                    return cls._verify_connection(
                        conn,
                        allow_legacy_unhashed=allow_legacy_unhashed,
                    )

            if (
                not wal_path.exists()
                and not shm_path.exists()
                and not journal_path.exists()
            ):
                return _open_and_verify(immutable_uri)
            try:
                return _open_and_verify(ro_uri)
            except sqlite3.OperationalError as ro_exc:
                error_text = str(ro_exc).lower()
                if not any(marker in error_text for marker in _RO_FALLBACK_ERROR_MARKERS):
                    return AuditVerificationResult(
                        ok=False,
                        row_count=0,
                        reason=f"Audit database verification error: {ro_exc}",
                    )
                if journal_path.exists() and journal_path.stat().st_size > 0:
                    return AuditVerificationResult(
                        ok=False,
                        row_count=0,
                        reason=(
                            f"Audit database verification error: {ro_exc} "
                            "(unrecovered -journal sidecar present; never open immutable=1 "
                            "over a hot rollback journal)"
                        ),
                    )
                if wal_path.exists() and wal_path.stat().st_size > 0:
                    return AuditVerificationResult(
                        ok=False,
                        row_count=0,
                        reason=(
                            f"Audit database verification error: {ro_exc} "
                            "(uncheckpointed -wal sidecar present; copy DB and -wal to a "
                            "writable directory or checkpoint first)"
                        ),
                    )
                return _open_and_verify(immutable_uri)
        except (sqlite3.Error, OSError, ValueError, TypeError) as exc:
            return AuditVerificationResult(
                ok=False,
                row_count=0,
                reason=f"Audit database verification error: {exc}",
            )
