from fastapi.testclient import TestClient
from licensing_server.app import create_licensing_app
from licensing_server.waitlist_db import WaitlistStore


def _build_test_client(tmp_path):
    store = WaitlistStore(database_url="", sqlite_path=tmp_path / "waitlist_test.db")
    app = create_licensing_app(waitlist_store=store)
    return TestClient(app), store


def test_waitlist_homepage_and_legal_pages(tmp_path):
    client, _ = _build_test_client(tmp_path)
    home = client.get("/")
    assert home.status_code == 200
    assert "Join the Paid Tiers Waitlist" in home.text
    assert "checked" not in home.text.lower()

    privacy = client.get("/privacy")
    assert privacy.status_code == 200
    assert "Valeria Piccirillo" in privacy.text

    terms = client.get("/terms")
    assert terms.status_code == 200
    assert "AS IS" in terms.text


def test_waitlist_requires_gdpr_consent_and_supports_erasure(tmp_path):
    client, store = _build_test_client(tmp_path)

    # Missing consent must be rejected with 400
    bad = client.post(
        "/waitlist",
        data={"email": "dev@example.com", "interested_tier": "pro"},
    )
    assert bad.status_code == 400
    assert store.get_signup("dev@example.com") is None

    # Valid submission with consent
    ok = client.post(
        "/waitlist",
        data={
            "email": "Dev@Example.com",
            "interested_tier": "business",
            "role": "security",
            "use_case": "Gate Stripe refunds",
            "consent": "yes",
        },
    )
    assert ok.status_code == 200
    assert "You are on the list" in ok.text

    saved = store.get_signup("dev@example.com")
    assert saved is not None
    assert saved["interested_tier"] == "business"
    assert saved["role"] == "security"
    assert saved["use_case"] == "Gate Stripe refunds"
    assert saved["consent_timestamp_utc"].endswith("Z")

    # One-click GDPR erasure
    del_res = client.get(f"/waitlist/unsubscribe?token={saved['delete_token']}")
    assert del_res.status_code == 200
    assert "Your waitlist record has been erased" in del_res.text
    assert store.get_signup("dev@example.com") is None
