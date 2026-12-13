"""Shared pytest fixtures providing isolated temporary directories, databases, and configs."""

from decimal import Decimal
from pathlib import Path
import tempfile
from typing import Generator, Optional
import pytest

from agentaction_gateway.audit import AuditStore
from agentaction_gateway.config import (
    GatewayConfig,
    GatewayServerConfig,
    LicenseConfig,
    PolicyConfig,
    StorageConfig,
)
from agentaction_gateway.licensing import sign_license_key

# Test-only Ed25519 keypair (strictly distinct from production DEFAULT_PUBLIC_KEY_HEX).
TEST_SIGNING_PRIVATE_KEY = "79811fb23fc599656638dda39d5957900c5421183e2392f9605822e6261b30ac"
TEST_PUBLIC_KEY_HEX = "17e2d3f0160c6dfbb57c09b72b4c3dddf3538777483b0d140c261e8ddbab3e06"


def make_test_license_key(
    tier: str = "business",
    max_agents: Optional[int] = None,
    max_monthly_actions: Optional[int] = None,
) -> str:
    """Mint a signed license key using the test-only Ed25519 private key."""
    return sign_license_key(
        tier=tier,
        private_seed_hex=TEST_SIGNING_PRIVATE_KEY,
        max_agents=max_agents,
        max_monthly_actions=max_monthly_actions,
    )


@pytest.fixture(autouse=True)
def _use_test_ed25519_keys(monkeypatch):
    monkeypatch.setenv("AGENTACTION_LICENSE_PUBLIC_KEY", TEST_PUBLIC_KEY_HEX)
    monkeypatch.setenv("LICENSE_SIGNING_PRIVATE_KEY", TEST_SIGNING_PRIVATE_KEY)


@pytest.fixture
def temp_dir() -> Generator[Path, None, None]:
    with tempfile.TemporaryDirectory(prefix="agentaction_test_") as tmp:
        yield Path(tmp)


@pytest.fixture
def temp_db(temp_dir: Path) -> AuditStore:
    db_path = temp_dir / "test_audit.db"
    return AuditStore(db_path)


@pytest.fixture
def sample_config(temp_dir: Path) -> GatewayConfig:
    return GatewayConfig(
        gateway=GatewayServerConfig(
            host="127.0.0.1",
            port=8000,
            cors_origins=["http://127.0.0.1", "http://localhost"],
        ),
        storage=StorageConfig(
            database_path=str(temp_dir / "audit.db"),
        ),
        policy=PolicyConfig(
            currency="USD",
            max_single_action_amount=Decimal("500.00"),
            daily_budget_per_agent=Decimal("2000.00"),
            blocked_actions=["delete_production_database", "export_private_keys"],
        ),
    )
