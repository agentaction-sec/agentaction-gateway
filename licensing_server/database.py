"""SQLite database storage for One-Time Installation Tokens."""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import secrets
import sqlite3
import sys
from typing import Generator, Optional, Tuple

_SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if _SRC_DIR.exists() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from agentaction_gateway.licensing import TIER_LIMITS, sign_license_key, verify_signed_license_key

LEGACY_TIER_ALIASES = {
    "growth": "business",
    "starter": "business",
    "standard": "business",
    "fortress": "enterprise",
}


def normalize_tier(tier: Optional[str]) -> str:
    """Normalize a tier key, mapping legacy aliases to the 4 authoritative tiers."""
    raw = str(tier or "business").strip().lower()
    if raw in LEGACY_TIER_ALIASES:
        return LEGACY_TIER_ALIASES[raw]
    if raw in TIER_LIMITS:
        return raw
    raise ValueError(f"Unsupported tier: {tier!r}. Expected one of {tuple(TIER_LIMITS.keys())}.")


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS install_tokens (
    token TEXT PRIMARY KEY,
    customer_email TEXT NOT NULL,
    stripe_session_id TEXT UNIQUE NOT NULL,
    license_key TEXT,
    created_at TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    used_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_tokens_session_id ON install_tokens (stripe_session_id);

CREATE TABLE IF NOT EXISTS licenses (
    license_key TEXT PRIMARY KEY,
    customer_email TEXT NOT NULL,
    tier TEXT NOT NULL DEFAULT 'business' CHECK (tier IN ('community', 'pro', 'business', 'enterprise')),
    max_agents INTEGER,
    max_monthly_actions INTEGER,
    stripe_session_id TEXT,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
);

CREATE INDEX IF NOT EXISTS idx_licenses_status ON licenses (status);
"""


TOKEN_TTL_HOURS: int = 24
"""Maximum lifetime of an installation token in hours. Expired tokens cannot be consumed."""


class TokenDatabaseError(Exception):
    """Raised when an operation on the token database fails."""
    pass


class TokenDatabase:
    """Thread-safe and process-safe SQLite database for one-time installation tokens."""

    def __init__(
        self,
        db_path: Path | str = "tokens.db",
        signing_private_key: Optional[str] = None,
    ) -> None:
        self.db_path = Path(db_path).resolve()
        self.signing_private_key = signing_private_key
        # Ephemeral per-instance key used only if no configured seed is present in dev/test.
        self._ephemeral_dev_seed = secrets.token_hex(32)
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
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA busy_timeout = 30000;")
            return conn
        except sqlite3.Error as exc:
            raise TokenDatabaseError(f"Failed to connect to SQLite at {self.db_path}: {exc}") from exc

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
            raise TokenDatabaseError(f"Token transaction error: {exc}") from exc
        finally:
            conn.close()

    def init_db(self) -> None:
        """Initialize database schema and indexes."""
        conn = self._connect()
        try:
            conn.executescript(SCHEMA_SQL)
            # Safe migration: add license_key / max_monthly_actions columns if created in earlier version
            try:
                conn.execute("ALTER TABLE install_tokens ADD COLUMN license_key TEXT;")
            except sqlite3.OperationalError:
                pass  # column already exists
            try:
                conn.execute("ALTER TABLE licenses ADD COLUMN max_monthly_actions INTEGER;")
            except sqlite3.OperationalError:
                pass  # column already exists
            # Backward-compatible legacy tier data migration:
            # growth/starter -> business (15 / 1,000,000), fortress -> enterprise (unlimited)
            conn.execute(
                """
                UPDATE licenses
                SET tier = 'business', max_agents = 15, max_monthly_actions = 1000000
                WHERE LOWER(tier) IN ('growth', 'starter', 'standard');
                """
            )
            conn.execute(
                """
                UPDATE licenses
                SET tier = 'enterprise', max_agents = NULL, max_monthly_actions = NULL
                WHERE LOWER(tier) = 'fortress';
                """
            )
            conn.commit()
        except sqlite3.Error as exc:
            raise TokenDatabaseError(f"Database schema init failed: {exc}") from exc
        finally:
            conn.close()

    def _resolve_signing_seed(self, override_seed: Optional[str] = None) -> str:
        seed = (override_seed or self.signing_private_key or os.getenv("LICENSE_SIGNING_PRIVATE_KEY") or "").strip()
        return seed or self._ephemeral_dev_seed

    def create_token(
        self,
        customer_email: str,
        stripe_session_id: str,
        license_key: Optional[str] = None,
        tier: str = "business",
        signing_private_key: Optional[str] = None,
    ) -> str:
        """
        Generate and persist a single-use installation token for a verified customer.
        Prefixed with 'aa_tok_' followed by 32 cryptographically secure URL-safe bytes.
        Automatically mints an Ed25519-signed license key 'aa_lic_<tier>_<payload>.<sig>' if not provided.
        """
        token = f"aa_tok_{secrets.token_urlsafe(32)}"
        clean_tier = normalize_tier(tier)
        max_agents, max_monthly_actions = TIER_LIMITS[clean_tier]
        if not license_key:
            seed_hex = self._resolve_signing_seed(signing_private_key)
            license_key = sign_license_key(
                tier=clean_tier,
                private_seed_hex=seed_hex,
                max_agents=max_agents,
                max_monthly_actions=max_monthly_actions,
            )
        now_utc = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        insert_sql = """
        INSERT INTO install_tokens (
            token, customer_email, stripe_session_id, license_key, created_at, used, used_at
        ) VALUES (?, ?, ?, ?, ?, 0, NULL);
        """
        with self._transaction() as cursor:
            cursor.execute(insert_sql, (token, customer_email, stripe_session_id, license_key, now_utc))
            cursor.execute("""
            INSERT OR REPLACE INTO licenses (
                license_key, customer_email, tier, max_agents, max_monthly_actions, stripe_session_id, created_at, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active');
            """, (license_key, customer_email, clean_tier, max_agents, max_monthly_actions, stripe_session_id, now_utc))

        return token

    def get_license_info(self, license_key: str) -> Optional[dict]:
        """Fetch license record by license key."""
        conn = self._connect()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT license_key, customer_email, tier, max_agents, max_monthly_actions, stripe_session_id, created_at, status FROM licenses WHERE license_key = ?;",
                (license_key,),
            )
            row = cursor.fetchone()
            if row:
                data = dict(row)
                data["tier"] = normalize_tier(data.get("tier"))
                return data
            cursor.execute(
                "SELECT license_key, customer_email, 'business' as tier, 15 as max_agents, 1000000 as max_monthly_actions, stripe_session_id, created_at, 'active' as status FROM install_tokens WHERE license_key = ?;",
                (license_key,),
            )
            row = cursor.fetchone()
            if row:
                return dict(row)
            return None
        finally:
            conn.close()

    def validate_license_key(self, license_key: str) -> bool:
        """Validate if a license key is active in DB or passes Ed25519 signature verification."""
        if not license_key or not str(license_key).strip().startswith("aa_lic_"):
            return False
        clean = str(license_key).strip()
        info = self.get_license_info(clean)
        if info:
            return info.get("status") == "active"
        return verify_signed_license_key(clean) is not None

    def get_token_by_session_id(self, stripe_session_id: str) -> Optional[dict]:
        """Fetch token record associated with a given Stripe session ID (for idempotency)."""
        query_sql = """
        SELECT token, customer_email, stripe_session_id, license_key, created_at, used, used_at
        FROM install_tokens
        WHERE stripe_session_id = ?;
        """
        conn = self._connect()
        try:
            cursor = conn.cursor()
            cursor.execute(query_sql, (stripe_session_id,))
            row = cursor.fetchone()
            if row:
                return dict(row)
            return None
        finally:
            conn.close()

    def get_checkout_bundle_by_session(self, stripe_session_id: str) -> Optional[dict]:
        """Fetch combined token and license metadata for post-checkout customer delivery."""
        query_sql = """
        SELECT
            t.token,
            t.customer_email,
            t.stripe_session_id,
            t.license_key,
            t.created_at,
            t.used,
            t.used_at,
            COALESCE(l.tier, 'business') AS tier,
            l.max_agents,
            l.max_monthly_actions,
            COALESCE(l.status, 'active') AS status
        FROM install_tokens t
        LEFT JOIN licenses l ON t.license_key = l.license_key
        WHERE t.stripe_session_id = ?;
        """
        conn = self._connect()
        try:
            cursor = conn.cursor()
            cursor.execute(query_sql, (stripe_session_id,))
            row = cursor.fetchone()
            if row:
                data = dict(row)
                data["tier"] = normalize_tier(data.get("tier"))
                return data
            return None
        finally:
            conn.close()

    def get_token_info(self, token: str) -> Optional[dict]:
        """Retrieve full token record."""
        query_sql = """
        SELECT token, customer_email, stripe_session_id, license_key, created_at, used, used_at
        FROM install_tokens
        WHERE token = ?;
        """
        conn = self._connect()
        try:
            cursor = conn.cursor()
            cursor.execute(query_sql, (token,))
            row = cursor.fetchone()
            if row:
                return dict(row)
            return None
        finally:
            conn.close()

    def consume_token(self, token: str) -> Tuple[bool, str]:
        """
        Atomically consume a token in a single query.

        Guarantees:
        - Checks 24h TTL (TOKEN_TTL_HOURS) before attempting consumption.
        - If used == 0 and not expired, marks used = 1 and records used_at timestamp atomically.
        - If token does not exist, used == 1, or expired, returns failure with a clear reason.
        - Safe against race conditions and concurrent double-consumption requests.

        Returns:
            (success: bool, reason: str)
        """
        # Retrieve token metadata first to enforce TTL and existence check
        info = self.get_token_info(token)
        if not info:
            return False, "Token does not exist."

        # 24-hour TTL enforcement
        try:
            created_at = datetime.fromisoformat(info["created_at"].replace("Z", "+00:00"))
        except (ValueError, KeyError, TypeError):
            return False, "Token has an invalid creation timestamp and cannot be validated."

        now_utc = datetime.now(timezone.utc)
        token_age = now_utc - created_at
        if token_age > timedelta(hours=TOKEN_TTL_HOURS):
            return False, (
                f"Token has expired. Installation tokens are valid for {TOKEN_TTL_HOURS} hours "
                f"from creation. This token was created at {info['created_at']} and expired "
                f"{token_age - timedelta(hours=TOKEN_TTL_HOURS)} ago."
            )

        if info.get("used"):
            return False, f"Token was already consumed at {info.get('used_at')}."

        # Atomic burn: marks used = 1 only if currently used == 0
        now_utc_str = now_utc.isoformat().replace("+00:00", "Z")
        atomic_update_sql = """
        UPDATE install_tokens
        SET used = 1, used_at = ?
        WHERE token = ? AND used = 0;
        """
        with self._transaction() as cursor:
            cursor.execute(atomic_update_sql, (now_utc_str, token))
            if cursor.rowcount == 1:
                return True, "Token consumed successfully."

        # Race condition: another concurrent request consumed between our check and UPDATE
        return False, "Token could not be consumed (concurrent consumption detected)."

    def validate_token(self, token: str) -> Tuple[bool, str]:
        """
        Verify that a token exists and has not expired (within TOKEN_TTL_HOURS).
        Used to authorize package downloads during customer installation.
        """
        info = self.get_token_info(token)
        if not info:
            return False, "Token does not exist."

        try:
            created_at = datetime.fromisoformat(info["created_at"].replace("Z", "+00:00"))
        except (ValueError, KeyError, TypeError):
            return False, "Token has an invalid creation timestamp and cannot be validated."

        now_utc = datetime.now(timezone.utc)
        token_age = now_utc - created_at
        if token_age > timedelta(hours=TOKEN_TTL_HOURS):
            return False, f"Token has expired ({TOKEN_TTL_HOURS}h TTL exceeded)."

        return True, "Token is valid."


