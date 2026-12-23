"""Persistent Waitlist storage supporting Postgres (DATABASE_URL) with SQLite fallback."""

from datetime import datetime, timezone
import os
from pathlib import Path
import secrets
import sqlite3
from typing import Optional

VALID_WAITLIST_TIERS = {"pro", "business", "enterprise", "not_sure"}
VALID_ROLES = {"", "engineer", "security", "cto_founder", "other"}
CONSENT_TEXT_VERSION = "2026-12-22-v1"


class WaitlistStore:
    """Dual-backend storage for GDPR-compliant waitlist signups."""

    def __init__(
        self,
        database_url: Optional[str] = None,
        sqlite_path: Path | str = "waitlist.db",
    ) -> None:
        raw_url = (database_url if database_url is not None else os.getenv("DATABASE_URL", "")).strip()
        if raw_url.startswith("postgres://"):
            raw_url = "postgresql://" + raw_url[len("postgres://"):]
        self.database_url = raw_url
        self.sqlite_path = Path(sqlite_path).resolve()
        self.init_db()

    @property
    def is_postgres(self) -> bool:
        return self.database_url.startswith("postgresql://")

    def _connect_sqlite(self) -> sqlite3.Connection:
        self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.sqlite_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        return conn

    def _connect_pg(self):
        import psycopg
        return psycopg.connect(self.database_url)

    def init_db(self) -> None:
        ddl = """
        CREATE TABLE IF NOT EXISTS waitlist_signups (
            email TEXT PRIMARY KEY,
            interested_tier TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT '',
            use_case TEXT NOT NULL DEFAULT '',
            consent_given INTEGER NOT NULL DEFAULT 1,
            consent_text_version TEXT NOT NULL,
            consent_timestamp_utc TEXT NOT NULL,
            delete_token TEXT UNIQUE NOT NULL
        );
        """
        if self.is_postgres:
            with self._connect_pg() as conn:
                with conn.cursor() as cur:
                    cur.execute(ddl)
                conn.commit()
        else:
            conn = self._connect_sqlite()
            try:
                conn.executescript(ddl)
                conn.commit()
            finally:
                conn.close()

    def add_signup(
        self,
        email: str,
        interested_tier: str = "pro",
        role: str = "",
        use_case: str = "",
        consent_given: bool = False,
    ) -> dict:
        if not consent_given:
            raise ValueError("You must check the consent box to join the waitlist.")
        clean_email = str(email or "").strip().lower()
        if not clean_email or "@" not in clean_email or "." not in clean_email.split("@")[-1]:
            raise ValueError("Please enter a valid email address.")
        clean_tier = str(interested_tier or "pro").strip().lower()
        if clean_tier not in VALID_WAITLIST_TIERS:
            clean_tier = "not_sure"
        clean_role = str(role or "").strip().lower()
        if clean_role not in VALID_ROLES:
            clean_role = "other"
        clean_use_case = str(use_case or "").strip()[:500]
        now_utc = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        new_delete_token = f"aa_del_{secrets.token_urlsafe(24)}"

        if self.is_postgres:
            with self._connect_pg() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO waitlist_signups (
                            email, interested_tier, role, use_case,
                            consent_given, consent_text_version, consent_timestamp_utc, delete_token
                        )
                        VALUES (%s, %s, %s, %s, 1, %s, %s, %s)
                        ON CONFLICT (email) DO UPDATE SET
                            interested_tier = EXCLUDED.interested_tier,
                            role = EXCLUDED.role,
                            use_case = EXCLUDED.use_case,
                            consent_given = 1,
                            consent_text_version = EXCLUDED.consent_text_version,
                            consent_timestamp_utc = EXCLUDED.consent_timestamp_utc
                        RETURNING email, interested_tier, delete_token, consent_timestamp_utc;
                        """,
                        (
                            clean_email,
                            clean_tier,
                            clean_role,
                            clean_use_case,
                            CONSENT_TEXT_VERSION,
                            now_utc,
                            new_delete_token,
                        ),
                    )
                    row = cur.fetchone()
                conn.commit()
                return {
                    "email": row[0],
                    "interested_tier": row[1],
                    "delete_token": row[2],
                    "consent_timestamp_utc": row[3],
                }

        conn = self._connect_sqlite()
        try:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO waitlist_signups (
                    email, interested_tier, role, use_case,
                    consent_given, consent_text_version, consent_timestamp_utc, delete_token
                )
                VALUES (?, ?, ?, ?, 1, ?, ?, ?)
                ON CONFLICT(email) DO UPDATE SET
                    interested_tier = excluded.interested_tier,
                    role = excluded.role,
                    use_case = excluded.use_case,
                    consent_given = 1,
                    consent_text_version = excluded.consent_text_version,
                    consent_timestamp_utc = excluded.consent_timestamp_utc;
                """,
                (
                    clean_email,
                    clean_tier,
                    clean_role,
                    clean_use_case,
                    CONSENT_TEXT_VERSION,
                    now_utc,
                    new_delete_token,
                ),
            )
            cur.execute(
                "SELECT email, interested_tier, delete_token, consent_timestamp_utc FROM waitlist_signups WHERE email = ?;",
                (clean_email,),
            )
            row = dict(cur.fetchone())
            conn.commit()
            return row
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def delete_by_token(self, delete_token: str) -> bool:
        clean_tok = str(delete_token or "").strip()
        if not clean_tok:
            return False
        if self.is_postgres:
            with self._connect_pg() as conn:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM waitlist_signups WHERE delete_token = %s;", (clean_tok,))
                    deleted = cur.rowcount > 0
                conn.commit()
                return deleted
        conn = self._connect_sqlite()
        try:
            cur = conn.cursor()
            cur.execute("DELETE FROM waitlist_signups WHERE delete_token = ?;", (clean_tok,))
            deleted = cur.rowcount > 0
            conn.commit()
            return deleted
        finally:
            conn.close()

    def get_signup(self, email: str) -> Optional[dict]:
        clean_email = str(email or "").strip().lower()
        if self.is_postgres:
            with self._connect_pg() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT email, interested_tier, role, use_case, consent_given, consent_text_version, consent_timestamp_utc, delete_token FROM waitlist_signups WHERE email = %s;",
                        (clean_email,),
                    )
                    row = cur.fetchone()
                    if not row:
                        return None
                    keys = ["email", "interested_tier", "role", "use_case", "consent_given", "consent_text_version", "consent_timestamp_utc", "delete_token"]
                    return dict(zip(keys, row))
        conn = self._connect_sqlite()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT email, interested_tier, role, use_case, consent_given, consent_text_version, consent_timestamp_utc, delete_token FROM waitlist_signups WHERE email = ?;",
                (clean_email,),
            )
            row = cur.fetchone()
            return dict(row) if row else None
        finally:
            conn.close()
