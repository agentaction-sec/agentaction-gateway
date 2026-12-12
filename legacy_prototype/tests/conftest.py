"""Pytest configuration and cryptographic test fixtures for AgentAction Gateway."""

import os
import sys
import tempfile
import time
from decimal import Decimal
from pathlib import Path
from typing import Any, AsyncGenerator, Callable, Dict, List, Optional
from uuid import uuid4

import jwt
import pytest
import pytest_asyncio
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport, AsyncClient

# Add project root to sys.path so tests can import modules directly
project_root = Path(__file__).resolve().parent.parent
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

from config import Settings
from dependencies import (
    get_audit_sink,
    get_key_provider,
    get_policy_engine,
    get_rate_limiter,
    get_replay_store,
    get_security_manager,
    get_settings,
    set_dependencies,
)
from keys import LocalFileKeyProvider
from main import app
from policy import PolicyEngine
from rate_limit import InMemoryTokenBucketRateLimiter
from replay import InMemoryReplayStore
from security import SecurityManager
from audit import LocalFileAuditSink


def generate_rsa_keypair() -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """Generate ephemeral 2048-bit RSA keypair."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()
    return priv, pub


def serialize_private_key(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def serialize_public_key(key: rsa.RSAPublicKey) -> bytes:
    return key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


@pytest.fixture(scope="session")
def test_keys():
    """Generate isolated RSA key material for primary and secondary test tenants."""
    alpha_agent_priv, alpha_agent_pub = generate_rsa_keypair()
    alpha_gw_priv, alpha_gw_pub = generate_rsa_keypair()

    beta_agent_priv, beta_agent_pub = generate_rsa_keypair()
    beta_gw_priv, beta_gw_pub = generate_rsa_keypair()

    return {
        "tenant-alpha": {
            "agent_priv": alpha_agent_priv,
            "agent_pub": alpha_agent_pub,
            "gw_priv": alpha_gw_priv,
            "gw_pub": alpha_gw_pub,
            "audit_key": b"alpha-audit-secret-key-32-bytes-long!",
        },
        "tenant-beta": {
            "agent_priv": beta_agent_priv,
            "agent_pub": beta_agent_pub,
            "gw_priv": beta_gw_priv,
            "gw_pub": beta_gw_pub,
            "audit_key": b"beta-audit-secret-key-32-bytes-long!",
        },
    }


@pytest.fixture(scope="session")
def test_dirs(test_keys):
    """Create isolated temporary directories and write RSA PEM files."""
    with tempfile.TemporaryDirectory() as temp_root:
        root_path = Path(temp_root)
        key_dir = root_path / "keys"
        audit_dir = root_path / "audit"

        key_dir.mkdir(parents=True, exist_ok=True)
        audit_dir.mkdir(parents=True, exist_ok=True)

        for tenant_id, keys in test_keys.items():
            t_dir = key_dir / tenant_id
            t_dir.mkdir(parents=True, exist_ok=True)

            (t_dir / "agent_public.pem").write_bytes(serialize_public_key(keys["agent_pub"]))
            (t_dir / "gateway_private.pem").write_bytes(serialize_private_key(keys["gw_priv"]))
            (t_dir / "gateway_public.pem").write_bytes(serialize_public_key(keys["gw_pub"]))
            (t_dir / "audit_hmac.key").write_bytes(keys["audit_key"])

        yield {"key_dir": key_dir, "audit_dir": audit_dir}


@pytest.fixture(scope="session")
def test_settings(test_dirs):
    """Provide strongly typed test settings configured with temporary paths."""
    os.environ["AGENT_ACTION_GATEWAY_ENVIRONMENT"] = "test"
    os.environ["AGENT_ACTION_GATEWAY_KEY_DIR"] = str(test_dirs["key_dir"])
    os.environ["AGENT_ACTION_GATEWAY_AUDIT_DIR"] = str(test_dirs["audit_dir"])
    os.environ["AGENT_ACTION_GATEWAY_JWT_ISSUER"] = "agent-identity-provider"
    os.environ["AGENT_ACTION_GATEWAY_JWT_AUDIENCE"] = "agent-action-gateway"
    os.environ["AGENT_ACTION_GATEWAY_POLICY_VERSION"] = "2026.1"
    os.environ["ACTION_SPEND_LIMIT"] = "100.00"
    os.environ["AGENT_ACTION_GATEWAY_ACTION_SPEND_LIMIT"] = "100.00"
    os.environ["AGENT_ACTION_GATEWAY_MAX_WALLET_SPEND"] = "100.00"
    os.environ["AGENT_ACTION_GATEWAY_APPROVAL_TOKEN_TTL_SECONDS"] = "300"
    os.environ["AGENT_ACTION_GATEWAY_REPLAY_WINDOW_SECONDS"] = "3600"
    os.environ["AGENT_ACTION_GATEWAY_RATE_LIMIT_RPS"] = "500"
    os.environ["AGENT_ACTION_GATEWAY_RATE_LIMIT_BURST"] = "1000"

    settings = Settings(
        environment="test",
        key_dir=test_dirs["key_dir"],
        audit_dir=test_dirs["audit_dir"],
        jwt_issuer="agent-identity-provider",
        jwt_audience="agent-action-gateway",
        policy_version="2026.1",
        ACTION_SPEND_LIMIT=Decimal("100.00"),
        approval_token_ttl_seconds=300,
        replay_window_seconds=3600,
        rate_limit_rps=500,
        rate_limit_burst=1000,
    )
    return settings


@pytest.fixture(autouse=True)
def override_app_dependencies(test_settings, test_dirs, test_keys):
    """Wire in-memory test dependency instances into FastAPI dependency tree."""
    key_provider = LocalFileKeyProvider(test_dirs["key_dir"])
    # Register keys in memory for speed
    for tenant_id, keys in test_keys.items():
        key_provider.register_in_memory_tenant(
            tenant_id=tenant_id,
            agent_public_key=keys["agent_pub"],
            gateway_private_key=keys["gw_priv"],
            gateway_public_key=keys["gw_pub"],
            audit_key=keys["audit_key"],
        )

    replay_store = InMemoryReplayStore()
    rate_limiter = InMemoryTokenBucketRateLimiter(rps=500, burst=1000)
    audit_sink = LocalFileAuditSink(test_dirs["audit_dir"])
    policy_engine = PolicyEngine(test_settings)
    security_manager = SecurityManager(test_settings, key_provider)

    set_dependencies(
        key_provider=key_provider,
        replay_store=replay_store,
        rate_limiter=rate_limiter,
        audit_sink=audit_sink,
        policy_engine=policy_engine,
        security_manager=security_manager,
    )

    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_key_provider] = lambda: key_provider
    app.dependency_overrides[get_replay_store] = lambda: replay_store
    app.dependency_overrides[get_rate_limiter] = lambda: rate_limiter
    app.dependency_overrides[get_audit_sink] = lambda: audit_sink
    app.dependency_overrides[get_policy_engine] = lambda: policy_engine
    app.dependency_overrides[get_security_manager] = lambda: security_manager

    yield

    app.dependency_overrides.clear()


@pytest.fixture
def make_agent_token(test_keys, test_settings) -> Callable:
    """Factory fixture generating signed caller JWTs with customizable claims."""

    def _generate(
        tenant_id: str = "tenant-alpha",
        agent_id: str = "agent-autonomous-001",
        scopes: Optional[List[str]] = None,
        issuer: Optional[str] = None,
        audience: Optional[str] = None,
        expires_in: int = 3600,
        issued_at: Optional[int] = None,
        algorithm: str = "RS256",
        jti: Optional[str] = None,
        sub: Optional[str] = None,
        extra_claims: Optional[Dict[str, Any]] = None,
    ) -> str:
        priv_key = test_keys[tenant_id]["agent_priv"]
        now = int(time.time())
        iat = issued_at if issued_at is not None else now
        exp = now + expires_in
        token_jti = jti or uuid4().hex
        subject = sub if sub is not None else agent_id

        claims: Dict[str, Any] = {
            "iss": issuer if issuer is not None else test_settings.jwt_issuer,
            "aud": audience if audience is not None else test_settings.jwt_audience,
            "sub": subject,
            "tenant_id": tenant_id,
            "agent_id": agent_id,
            "iat": iat,
            "exp": exp,
            "jti": token_jti,
            "scopes": scopes or [
                "action:wallet_spend",
                "action:cloud_mutation",
                "action:api_call",
                "action:data_export",
                "action:resource_delete",
                "policies:read",
            ],
        }
        if extra_claims:
            claims.update(extra_claims)

        headers = {"kid": f"{tenant_id}-agent-key", "alg": algorithm, "typ": "JWT"}

        if algorithm == "none":
            # Unsigned algorithm testing
            return jwt.encode(claims, key="", algorithm="none")

        return jwt.encode(claims, key=priv_key, algorithm=algorithm, headers=headers)

    return _generate


@pytest_asyncio.fixture
async def async_client() -> AsyncGenerator[AsyncClient, None]:
    """Asynchronous HTTP test client bound directly to the FastAPI ASGI application."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client
