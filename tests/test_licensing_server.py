"""Tests for Licensing Server: Stripe Webhooks, One-Time Token burn, and Dev simulator."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import time
from fastapi.testclient import TestClient
import pytest
import stripe

from agentaction_gateway.licensing import verify_signed_license_key
from licensing_server.app import create_licensing_app
from licensing_server.database import TokenDatabase
from tests.conftest import TEST_SIGNING_PRIVATE_KEY, make_test_license_key

TEST_WEBHOOK_SECRET = "whsec_test_secret_for_licensing_tests_123456"


@pytest.fixture
def licensing_db(temp_dir: Path) -> TokenDatabase:
    db_file = temp_dir / "tokens.db"
    return TokenDatabase(db_file)


@pytest.fixture
def licensing_client(licensing_db: TokenDatabase):
    app = create_licensing_app(
        db=licensing_db,
        webhook_secret=TEST_WEBHOOK_SECRET,
        env="development",
    )
    return TestClient(app), licensing_db


def test_token_creation_and_format(licensing_db: TokenDatabase):
    token = licensing_db.create_token(
        customer_email="buyer@enterprise.com",
        stripe_session_id="cs_test_session_001",
    )
    assert token.startswith("aa_tok_")
    assert len(token) > 40

    info = licensing_db.get_token_info(token)
    assert info is not None
    assert info["customer_email"] == "buyer@enterprise.com"
    assert info["stripe_session_id"] == "cs_test_session_001"
    assert info["used"] == 0
    assert info["used_at"] is None


def test_atomic_single_use_consumption(licensing_db: TokenDatabase):
    token = licensing_db.create_token(
        customer_email="alice@company.org",
        stripe_session_id="cs_test_session_002",
    )

    # First consumption: Success
    success, reason = licensing_db.consume_token(token)
    assert success is True
    assert "successfully" in reason

    info = licensing_db.get_token_info(token)
    assert info["used"] == 1
    assert info["used_at"] is not None

    # Second consumption: Strictly Fails
    success2, reason2 = licensing_db.consume_token(token)
    assert success2 is False
    assert "already consumed" in reason2


def test_install_endpoint_first_use_success_second_use_forbidden(licensing_client):
    client, db = licensing_client
    token = db.create_token(
        customer_email="cto@startup.ai",
        stripe_session_id="cs_test_session_003",
    )

    # 1. First GET /install -> 200 OK with bash script
    response1 = client.get(f"/install?token={token}")
    assert response1.status_code == 200
    assert "text/x-shellscript" in response1.headers["content-type"]
    script_text = response1.text
    assert "#!/usr/bin/env bash" in script_text
    assert "agentaction init" in script_text
    assert "cto@startup.ai" in script_text
    assert "set -euo pipefail" in script_text

    # 2. Second GET /install with same token -> 403 Forbidden
    response2 = client.get(f"/install?token={token}")
    assert response2.status_code == 403
    # The detail should indicate the token cannot be used (generic message covers consumed/expired)
    assert "cannot be used" in response2.json()["detail"]


def test_install_endpoint_expired_token_forbidden(licensing_db: TokenDatabase):
    """Tokens older than TOKEN_TTL_HOURS must be blocked even if never used."""
    from licensing_server.database import TOKEN_TTL_HOURS

    token = licensing_db.create_token(
        customer_email="cto@old-install.io",
        stripe_session_id="cs_test_session_expired_001",
    )

    # Manually back-date the created_at to simulate expiry (25 hours ago)
    expired_ts = (
        datetime.now(timezone.utc) - timedelta(hours=TOKEN_TTL_HOURS + 1)
    ).isoformat().replace("+00:00", "Z")
    conn = licensing_db._connect()
    try:
        conn.execute(
            "UPDATE install_tokens SET created_at = ? WHERE token = ?",
            (expired_ts, token),
        )
        conn.commit()
    finally:
        conn.close()

    # Should be rejected as expired
    success, reason = licensing_db.consume_token(token)
    assert success is False
    assert "expired" in reason.lower()


def test_install_endpoint_invalid_token_forbidden(licensing_client):
    client, _ = licensing_client
    res = client.get("/install?token=aa_tok_completely_invalid_token_99999")
    assert res.status_code == 403
    assert "invalid or does not exist" in res.json()["detail"]


def test_dev_generate_test_token_in_development(licensing_client):
    client, db = licensing_client
    res = client.post(
        "/dev/generate-test-token",
        json={"email": "developer@local.dev"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "success"
    assert data["customer_email"] == "developer@local.dev"
    token = data["token"]
    assert token.startswith("aa_tok_")
    assert f"/install?token={token}" in data["install_command"]

    # Test that this generated token can be consumed via /install
    install_res = client.get(f"/install?token={token}")
    assert install_res.status_code == 200
    assert "developer@local.dev" in install_res.text

    # And cannot be consumed again
    install_res_second = client.get(f"/install?token={token}")
    assert install_res_second.status_code == 403


def test_dev_generate_test_token_forbidden_in_production(licensing_db: TokenDatabase):
    prod_app = create_licensing_app(
        db=licensing_db,
        webhook_secret=TEST_WEBHOOK_SECRET,
        env="production",
    )
    prod_client = TestClient(prod_app)
    res = prod_client.post("/dev/generate-test-token", json={})
    assert res.status_code == 403
    assert "strictly disabled in production" in res.json()["detail"]


def test_stripe_webhook_missing_or_invalid_signature(licensing_client):
    client, _ = licensing_client

    # Missing signature header
    res1 = client.post("/webhook/stripe", content=b"{}")
    assert res1.status_code == 400
    assert "Missing 'stripe-signature'" in res1.json()["detail"]

    # Invalid signature
    res2 = client.post(
        "/webhook/stripe",
        content=b"{}",
        headers={"stripe-signature": "t=12345,v1=bad_signature_hash"},
    )
    assert res2.status_code == 400
    assert "Cryptographic signature verification failed" in res2.json()["detail"]


def test_stripe_webhook_checkout_session_completed_flow(licensing_client):
    client, db = licensing_client

    session_id = "cs_live_checkout_enterprise_888"
    customer_email = "procurement@fortune500.com"

    event_payload_dict = {
        "id": "evt_test_checkout_completed",
        "object": "event",
        "api_version": "2024-06-20",
        "created": int(time.time()),
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "id": session_id,
                "object": "checkout.session",
                "customer_details": {
                    "email": customer_email,
                },
                "payment_status": "paid",
                "status": "complete",
            }
        },
    }
    raw_payload = json.dumps(event_payload_dict)
    valid_sig_header = stripe.WebhookSignature.generate_signature_header(
        payload=raw_payload,
        secret=TEST_WEBHOOK_SECRET,
    )

    # Post webhook
    res = client.post(
        "/webhook/stripe",
        content=raw_payload,
        headers={"stripe-signature": valid_sig_header},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "success"
    assert body["customer_email"] == customer_email
    token = body["token"]
    assert token.startswith("aa_tok_")
    assert f"/install?token={token}" in body["install_command"]

    # Verify token is in SQLite db and minted license key has valid Ed25519 signature
    token_row = db.get_token_info(token)
    assert token_row is not None
    assert token_row["customer_email"] == customer_email
    assert token_row["used"] == 0
    verified = verify_signed_license_key(body["license_key"])
    assert verified is not None
    assert verified.tier == "enterprise"
    assert verified.max_agents is None
    assert body["email_delivery"]["sent"] is False

    # Checkout success page returns customer portal with key & one-line install command
    success_res = client.get(f"/checkout/success?session_id={session_id}")
    assert success_res.status_code == 200
    assert "text/html" in success_res.headers["content-type"]
    assert body["license_key"] in success_res.text
    assert f"/install?token={token}" in success_res.text
    assert customer_email in success_res.text

    # Idempotency: replay the same event
    res_replay = client.post(
        "/webhook/stripe",
        content=raw_payload,
        headers={"stripe-signature": valid_sig_header},
    )
    assert res_replay.status_code == 200
    assert res_replay.json()["token"] == token  # Returns existing token, no duplicates

    # First installation: 200 OK
    res_install = client.get(f"/install?token={token}")
    assert res_install.status_code == 200
    assert "procurement@fortune500.com" in res_install.text

    # After token consumption, /checkout/success notes token was used and keeps manual activation visible
    success_after = client.get(f"/checkout/success?session_id={session_id}")
    assert success_after.status_code == 200
    assert "already been consumed" in success_after.text
    assert body["license_key"] in success_after.text

    # Second installation attempt with same token: 403 Forbidden
    res_install2 = client.get(f"/install?token={token}")
    assert res_install2.status_code == 403


def test_download_package_missing_license_returns_401(licensing_client):
    client, _ = licensing_client
    res = client.get("/download/package.tar.gz")
    assert res.status_code == 401
    assert "Missing license key" in res.json()["detail"]


def test_download_package_invalid_license_returns_403(licensing_client):
    client, _ = licensing_client
    res = client.get("/download/package.tar.gz?license_key=invalid_key_format")
    assert res.status_code == 403
    assert "Invalid or inactive license key" in res.json()["detail"]

    # Also test with Bearer header
    res_header = client.get(
        "/download/package.tar.gz",
        headers={"Authorization": "Bearer invalid_key_format"},
    )
    assert res_header.status_code == 403


def test_download_package_with_valid_bearer_license_success(licensing_client):
    import io
    import tarfile

    client, db = licensing_client
    valid_key = make_test_license_key("business")
    db.create_token(
        customer_email="download-test@company.com",
        stripe_session_id="cs_test_dl_001",
        license_key=valid_key,
        tier="business",
    )

    res = client.get(
        "/download/package.tar.gz",
        headers={"Authorization": f"Bearer {valid_key}"},
    )
    assert res.status_code == 200
    assert res.headers["content-type"] == "application/gzip"
    assert "attachment; filename=\"agentaction-gateway.tar.gz\"" in res.headers["content-disposition"]

    # Verify tarball structure and exclusions
    tar_buf = io.BytesIO(res.content)
    with tarfile.open(fileobj=tar_buf, mode="r:gz") as tar:
        names = tar.getnames()
        # Must contain src and pyproject.toml
        assert any("src/agentaction_gateway" in name for name in names)
        assert any("pyproject.toml" in name for name in names)
        # Must exclude venv, pycache, .db, .git
        assert not any(".venv" in name for name in names)
        assert not any("__pycache__" in name for name in names)
        assert not any(".git" in name for name in names)
        assert not any(name.endswith(".db") for name in names)


def test_download_package_with_query_param_success(licensing_client):
    client, db = licensing_client
    valid_key = make_test_license_key("enterprise")
    db.create_token(
        customer_email="enterprise-dl@corp.io",
        stripe_session_id="cs_test_dl_002",
        license_key=valid_key,
        tier="enterprise",
    )

    res = client.get(f"/download/package.tar.gz?license_key={valid_key}")
    assert res.status_code == 200
    assert res.headers["content-type"] == "application/gzip"


def test_checkout_success_missing_and_pending_states(licensing_client):
    client, _ = licensing_client

    # Missing session_id -> 400
    res_missing = client.get("/checkout/success")
    assert res_missing.status_code == 400
    assert "Missing Checkout Session" in res_missing.text

    # Pending session -> 202 with auto-refresh and HTML escaping
    res_pending = client.get("/checkout/success?session_id=cs_pending_<script>alert(1)</script>")
    assert res_pending.status_code == 202
    assert "http-equiv='refresh'" in res_pending.text
    assert "cs_pending_<script>" not in res_pending.text
    assert "cs_pending_&lt;script&gt;alert(1)&lt;/script&gt;" in res_pending.text


def test_production_webhook_requires_signing_key(temp_dir: Path, monkeypatch):
    monkeypatch.delenv("LICENSE_SIGNING_PRIVATE_KEY", raising=False)
    prod_db = TokenDatabase(temp_dir / "prod_tokens.db")
    prod_app = create_licensing_app(
        db=prod_db,
        webhook_secret=TEST_WEBHOOK_SECRET,
        env="production",
    )
    prod_client = TestClient(prod_app)

    event_payload = json.dumps({
        "id": "evt_prod_nokey",
        "type": "checkout.session.completed",
        "data": {"object": {"id": "cs_prod_nokey_1", "customer_details": {"email": "a@b.com"}}},
    })
    sig = stripe.WebhookSignature.generate_signature_header(event_payload, TEST_WEBHOOK_SECRET)
    res = prod_client.post("/webhook/stripe", content=event_payload, headers={"stripe-signature": sig})
    assert res.status_code == 500
    assert "LICENSE_SIGNING_PRIVATE_KEY" in res.json()["detail"]


def test_stripe_webhook_optional_email_delivery_non_fatal(licensing_client, monkeypatch):
    client, _ = licensing_client
    monkeypatch.setenv("RESEND_API_KEY", "re_test_key_123")

    def _boom(*args, **kwargs):
        raise RuntimeError("simulated network timeout")

    monkeypatch.setattr("licensing_server.email_delivery.httpx.post", _boom)

    event_payload = json.dumps({
        "id": "evt_email_fail",
        "type": "checkout.session.completed",
        "data": {"object": {"id": "cs_business_email_test", "amount_total": 49900, "customer_details": {"email": "buyer@acme.io"}}},
    })
    sig = stripe.WebhookSignature.generate_signature_header(event_payload, TEST_WEBHOOK_SECRET)
    res = client.post("/webhook/stripe", content=event_payload, headers={"stripe-signature": sig})
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "success"
    assert body["email_delivery"]["sent"] is False
    assert verify_signed_license_key(body["license_key"]).tier == "business"


@pytest.mark.parametrize(
    "tier,amount_cents,price_env_var,price_id,expected_agents,expected_actions",
    [
        ("pro", 7900, "STRIPE_PRICE_ID_PRO", "price_test_pro_79", 3, 100_000),
        ("business", 49900, "STRIPE_PRICE_ID_BUSINESS", "price_test_biz_499", 15, 1_000_000),
        ("enterprise", 999900, "STRIPE_PRICE_ID_ENTERPRISE", "price_test_ent_9999", None, None),
    ],
)
def test_stripe_webhook_tier_mapping_pro_business_enterprise(
    licensing_client, monkeypatch, tier, amount_cents, price_env_var, price_id, expected_agents, expected_actions
):
    """Verify Stripe webhook tier mapping via price ID env vars and amounts for Pro, Business, Enterprise."""
    client, db = licensing_client
    monkeypatch.setenv(price_env_var, price_id)

    # 1. Mapping via Stripe price_id in line_items
    session_price = f"cs_price_{tier}_001"
    payload_price = json.dumps({
        "id": f"evt_price_{tier}",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "id": session_price,
                "customer_details": {"email": f"{tier}@customer.io"},
                "line_items": {"data": [{"price": {"id": price_id}}]},
            }
        },
    })
    sig_price = stripe.WebhookSignature.generate_signature_header(payload_price, TEST_WEBHOOK_SECRET)
    res_price = client.post("/webhook/stripe", content=payload_price, headers={"stripe-signature": sig_price})
    assert res_price.status_code == 200
    body_price = res_price.json()
    verified_price = verify_signed_license_key(body_price["license_key"])
    assert verified_price is not None
    assert verified_price.tier == tier
    assert verified_price.max_agents == expected_agents
    assert verified_price.max_monthly_actions == expected_actions

    # 2. Mapping via amount_total when price_id is absent
    monkeypatch.delenv(price_env_var, raising=False)
    session_amt = f"cs_amt_{tier}_002"
    payload_amt = json.dumps({
        "id": f"evt_amt_{tier}",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "id": session_amt,
                "amount_total": amount_cents,
                "customer_details": {"email": f"{tier}-amt@customer.io"},
            }
        },
    })
    sig_amt = stripe.WebhookSignature.generate_signature_header(payload_amt, TEST_WEBHOOK_SECRET)
    res_amt = client.post("/webhook/stripe", content=payload_amt, headers={"stripe-signature": sig_amt})
    assert res_amt.status_code == 200
    verified_amt = verify_signed_license_key(res_amt.json()["license_key"])
    assert verified_amt is not None
    assert verified_amt.tier == tier
    assert verified_amt.max_agents == expected_agents
    assert verified_amt.max_monthly_actions == expected_actions

    # 3. Verify database persistence of tier and both limits
    lic_row = db.get_license_info(body_price["license_key"])
    assert lic_row is not None
    assert lic_row["tier"] == tier
    assert lic_row["max_agents"] == expected_agents
    assert lic_row["max_monthly_actions"] == expected_actions


@pytest.mark.parametrize(
    "tier,expected_agents,expected_actions",
    [
        ("community", 1, 5_000),
        ("pro", 3, 100_000),
        ("business", 15, 1_000_000),
        ("enterprise", None, None),
    ],
)
def test_database_persistence_all_four_tiers_and_legacy_migration(
    temp_dir: Path, tier, expected_agents, expected_actions
):
    """Verify DB persistence for all 4 tiers and backward-compatible migration of growth/fortress rows."""
    db_file = temp_dir / "tiers_db.sqlite"
    db = TokenDatabase(db_file)
    tok = db.create_token(
        customer_email=f"{tier}@dbtest.io",
        stripe_session_id=f"cs_db_{tier}",
        tier=tier,
    )
    info = db.get_token_info(tok)
    lic = db.get_license_info(info["license_key"])
    assert lic is not None
    assert lic["tier"] == tier
    assert lic["max_agents"] == expected_agents
    assert lic["max_monthly_actions"] == expected_actions


def test_database_legacy_growth_and_fortress_migration(temp_dir: Path):
    """Existing SQLite databases with growth/fortress tiers migrate cleanly to business/enterprise."""
    import sqlite3

    legacy_db_path = temp_dir / "legacy.db"
    conn = sqlite3.connect(str(legacy_db_path))
    conn.executescript(
        """
        CREATE TABLE install_tokens (
            token TEXT PRIMARY KEY,
            customer_email TEXT NOT NULL,
            stripe_session_id TEXT UNIQUE NOT NULL,
            created_at TEXT NOT NULL,
            used INTEGER NOT NULL DEFAULT 0,
            used_at TEXT
        );
        CREATE TABLE licenses (
            license_key TEXT PRIMARY KEY,
            customer_email TEXT NOT NULL,
            tier TEXT NOT NULL,
            max_agents INTEGER,
            stripe_session_id TEXT,
            created_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active'
        );
        INSERT INTO licenses (license_key, customer_email, tier, max_agents, stripe_session_id, created_at, status)
        VALUES
            ('aa_lic_growth_legacy_1', 'g@legacy.io', 'growth', 5, 'cs_g_1', '2026-01-01T00:00:00Z', 'active'),
            ('aa_lic_fortress_legacy_1', 'f@legacy.io', 'fortress', NULL, 'cs_f_1', '2026-01-01T00:00:00Z', 'active');
        """
    )
    conn.commit()
    conn.close()

    migrated = TokenDatabase(legacy_db_path)
    g_row = migrated.get_license_info("aa_lic_growth_legacy_1")
    f_row = migrated.get_license_info("aa_lic_fortress_legacy_1")

    assert g_row is not None
    assert g_row["tier"] == "business"
    assert g_row["max_agents"] == 15
    assert g_row["max_monthly_actions"] == 1_000_000

    assert f_row is not None
    assert f_row["tier"] == "enterprise"
    assert f_row["max_agents"] is None
    assert f_row["max_monthly_actions"] is None
