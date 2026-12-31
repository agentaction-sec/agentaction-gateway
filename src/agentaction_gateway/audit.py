"""Append-only audit storage backed by local SQLite.

Provides thread-safe and process-safe transactional logging of all agent authorization decisions.
Monetary amounts are stored as canonical decimal strings and summed exclusively using Python's Decimal.
"""

from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from decimal import Decimal
import json
from pathlib import Path
import sqlite3
from typing import Generator, List, Optional

from agentaction_gateway.money import parse_money
from agentaction_gateway.schemas import AuditRecord, Decision

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    action TEXT NOT NULL,
    amount TEXT NOT NULL,
    currency TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    metadata TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_agent_timestamp 
    ON audit_log (agent_id, timestamp);

CREATE INDEX IF NOT EXISTS idx_audit_decision_timestamp 
    ON audit_log (decision, timestamp);

CREATE TABLE IF NOT EXISTS license_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    license_key TEXT NOT NULL,
    tier TEXT NOT NULL,
    max_agents INTEGER,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    updated_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
"""


class _CursorAuditProvider:
    """Transaction-scoped spend and agent reader bound to an active BEGIN IMMEDIATE cursor."""

    def __init__(self, cursor: sqlite3.Cursor) -> None:
        self._cursor = cursor

    def get_daily_approved_spend(
        self,
        agent_id: str,
        currency: str,
        for_utc_date: Optional[str] = None,
    ) -> Decimal:
        if not for_utc_date:
            for_utc_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        self._cursor.execute(
            """
            SELECT amount FROM audit_log
            WHERE agent_id = ?
              AND decision = 'APPROVED'
              AND currency = ?
              AND timestamp LIKE ?;
            """,
            (agent_id, currency, f"{for_utc_date}%"),
        )
        total = Decimal("0.00")
        for row in self._cursor.fetchall():
            total += parse_money(row["amount"], allow_zero=True)
        return total

    def get_registered_agents(self) -> List[str]:
        self._cursor.execute(
            "SELECT DISTINCT agent_id FROM audit_log WHERE decision = 'APPROVED' ORDER BY agent_id ASC;"
        )
        return [row["agent_id"] for row in self._cursor.fetchall()]


class AuditStoreError(Exception):
    """Raised when an audit storage operation fails."""
    pass


class AuditStore:
    """
    Append-only audit store using SQLite.
    
    Architectural Guarantee:
    - Normal interfaces only expose append and query methods (no update or delete).
    - Database uses WAL (Write-Ahead Logging) mode and busy_timeout for concurrency.
    - Note on Immutability: SQLite files on local storage do not provide cryptographic
      tamper-proofing against a privileged machine owner (root/admin).
    """

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path).resolve()
        self._ensure_parent_directory()
        self.init_db()

    def _ensure_parent_directory(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    def _connect(self) -> sqlite3.Connection:
        try:
            conn = sqlite3.connect(
                str(self.db_path),
                timeout=30.0,
                check_same_thread=False,
            )
            conn.row_factory = sqlite3.Row
            # Enable WAL mode for high concurrency between readers and writers
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA busy_timeout = 30000;")
            return conn
        except sqlite3.Error as exc:
            raise AuditStoreError(f"Failed to connect to SQLite at {self.db_path}: {exc}") from exc

    @contextmanager
    def _transaction(self) -> Generator[sqlite3.Cursor, None, None]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            cursor = conn.cursor()
            yield cursor
            conn.commit()
        except Exception as exc:
            conn.rollback()
            raise AuditStoreError(f"Audit transaction failed: {exc}") from exc
        finally:
            conn.close()

    def init_db(self) -> None:
        """Initialize database schema and indexes if they do not exist."""
        conn = self._connect()
        try:
            conn.executescript(SCHEMA_SQL)
            conn.commit()
        except sqlite3.Error as exc:
            raise AuditStoreError(f"Database initialization failed: {exc}") from exc
        finally:
            conn.close()

    def append(self, record: AuditRecord) -> AuditRecord:
        """
        Append a new authorization decision record to the audit log.
        Append-only: this operation is atomic and irreversible through the application interface.
        """
        insert_sql = """
        INSERT INTO audit_log (
            timestamp, agent_id, action, amount, currency, decision, reason, metadata
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
        """
        params = (
            record.timestamp,
            record.agent_id,
            record.action,
            record.amount,
            record.currency,
            record.decision.value if isinstance(record.decision, Decision) else str(record.decision),
            record.reason,
            record.metadata,
        )

        with self._transaction() as cursor:
            cursor.execute(insert_sql, params)
            record_id = cursor.lastrowid

        return record.model_copy(update={"id": record_id})

    def evaluate_and_append(self, evaluator_fn) -> AuditRecord:
        """
        Atomically evaluate policy against current spend/agents and insert the audit record
        within a single BEGIN IMMEDIATE SQLite transaction (eliminating TOCTOU races).

        `evaluator_fn` receives a transaction-scoped provider implementing both
        `get_daily_approved_spend(...)` and `get_registered_agents()`, and must return
        an `AuditRecord`.
        """
        insert_sql = """
        INSERT INTO audit_log (
            timestamp, agent_id, action, amount, currency, decision, reason, metadata
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
        """
        with self._transaction() as cursor:
            provider = _CursorAuditProvider(cursor)
            record: AuditRecord = evaluator_fn(provider)
            params = (
                record.timestamp,
                record.agent_id,
                record.action,
                record.amount,
                record.currency,
                record.decision.value if isinstance(record.decision, Decision) else str(record.decision),
                record.reason,
                record.metadata,
            )
            cursor.execute(insert_sql, params)
            record_id = cursor.lastrowid

        return record.model_copy(update={"id": record_id})

    def get_daily_approved_spend(
        self,
        agent_id: str,
        currency: str,
        for_utc_date: Optional[str] = None,
    ) -> Decimal:
        """
        Calculate total approved spend for a given agent within a UTC calendar day.
        
        Amounts are summed in Python as Decimals to strictly prevent floating-point inaccuracy.
        """
        if not for_utc_date:
            for_utc_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        query_sql = """
        SELECT amount FROM audit_log
        WHERE agent_id = ?
          AND decision = 'APPROVED'
          AND currency = ?
          AND timestamp LIKE ?;
        """
        prefix = f"{for_utc_date}%"

        conn = self._connect()
        try:
            cursor = conn.cursor()
            cursor.execute(query_sql, (agent_id, currency, prefix))
            rows = cursor.fetchall()
            
            total = Decimal("0.00")
            for row in rows:
                amount_str = row["amount"]
                # Parse amount safely with Decimal
                total += parse_money(amount_str, allow_zero=True)
            return total
        except sqlite3.Error as exc:
            raise AuditStoreError(f"Failed to query daily approved spend: {exc}") from exc
        finally:
            conn.close()

    def get_recent(self, limit: int = 20) -> List[AuditRecord]:
        """Fetch the most recent audit records in descending order of creation."""
        query_sql = """
        SELECT id, timestamp, agent_id, action, amount, currency, decision, reason, metadata
        FROM audit_log
        ORDER BY id DESC
        LIMIT ?;
        """
        conn = self._connect()
        try:
            cursor = conn.cursor()
            cursor.execute(query_sql, (max(1, limit),))
            rows = cursor.fetchall()
            records = []
            for row in rows:
                records.append(
                    AuditRecord(
                        id=row["id"],
                        timestamp=row["timestamp"],
                        agent_id=row["agent_id"],
                        action=row["action"],
                        amount=row["amount"],
                        currency=row["currency"],
                        decision=Decision(row["decision"]),
                        reason=row["reason"],
                        metadata=row["metadata"],
                    )
                )
            return records
        except sqlite3.Error as exc:
            raise AuditStoreError(f"Failed to fetch recent audit records: {exc}") from exc
        finally:
            conn.close()

    def count(self) -> int:
        """Return total number of audit records."""
        conn = self._connect()
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM audit_log;")
            return int(cursor.fetchone()[0])
        except sqlite3.Error as exc:
            raise AuditStoreError(f"Failed to count audit records: {exc}") from exc
        finally:
            conn.close()

    def get_registered_agents(self) -> List[str]:
        """
        Return list of distinct agent_ids that have approved decisions recorded in the audit log.
        Used for commercial license tier compliance (e.g. max 15 distinct agents on Business $499/mo tier).
        """
        conn = self._connect()
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT DISTINCT agent_id FROM audit_log WHERE decision = 'APPROVED' ORDER BY agent_id ASC;")
            rows = cursor.fetchall()
            return [row["agent_id"] for row in rows]
        except sqlite3.Error as exc:
            raise AuditStoreError(f"Failed to fetch registered agents: {exc}") from exc
        finally:
            conn.close()

    def set_license_state(
        self, license_key: str, tier: str, max_agents: Optional[int] = 15
    ) -> None:
        """Persist or update local commercial license state in SQLite."""
        now_utc = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        sql = """
        INSERT OR REPLACE INTO license_state (id, license_key, tier, max_agents, status, updated_at)
        VALUES (1, ?, ?, ?, 'ACTIVE', ?);
        """
        with self._transaction() as cursor:
            cursor.execute(sql, (license_key, tier, max_agents, now_utc))

    def get_license_state(self) -> Optional[dict]:
        """Fetch the current local license state if present."""
        conn = self._connect()
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT license_key, tier, max_agents, status, updated_at FROM license_state WHERE id = 1;")
            row = cursor.fetchone()
            if row:
                return dict(row)
            return None
        except sqlite3.Error as exc:
            raise AuditStoreError(f"Failed to query license state: {exc}") from exc
        finally:
            conn.close()

    def check_health(self) -> bool:
        """Verify database connectivity and responsiveness."""
        conn = self._connect()
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT 1;")
            result = cursor.fetchone()
            return result is not None and result[0] == 1
        except Exception:
            return False
        finally:
            conn.close()

