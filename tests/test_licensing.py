"""Unit tests for pure-Python RFC 8032 Ed25519 offline license verification."""

import base64
import json
import pytest

from agentaction_gateway.licensing import (
    DEFAULT_PUBLIC_KEY_HEX,
    TIER_LIMITS,
    ed25519_public_key_from_seed,
    ed25519_sign,
    ed25519_verify,
    sign_license_key,
    verify_signed_license_key,
)
from tests.conftest import TEST_PUBLIC_KEY_HEX, TEST_SIGNING_PRIVATE_KEY


def test_ed25519_rfc8032_vectors():
    """Verify pure-Python Ed25519 matches official RFC 8032 test vectors."""
    seed1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub1 = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig1 = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert ed25519_public_key_from_seed(seed1) == pub1
    assert ed25519_sign(seed1, b"") == sig1
    assert ed25519_verify(pub1, b"", sig1) is True
    assert ed25519_verify(pub1, b"tampered", sig1) is False


@pytest.mark.parametrize(
    "tier,expected_agents,expected_actions",
    [
        ("community", 1, 5_000),
        ("pro", 3, 100_000),
        ("business", 15, 1_000_000),
        ("enterprise", None, None),
    ],
)
def test_sign_and_verify_all_four_tiers(tier, expected_agents, expected_actions):
    key = sign_license_key(tier, TEST_SIGNING_PRIVATE_KEY, key_id=f"k_{tier}")
    verified = verify_signed_license_key(key, public_key_hex=TEST_PUBLIC_KEY_HEX)
    assert verified is not None
    assert verified.tier == tier
    assert verified.max_agents == expected_agents
    assert verified.max_monthly_actions == expected_actions
    assert verified.key_id == f"k_{tier}"


def test_unknown_tier_rejected():
    with pytest.raises(ValueError, match="Unsupported license tier"):
        sign_license_key("platinum", TEST_SIGNING_PRIVATE_KEY)

    assert verify_signed_license_key("aa_lic_platinum_abc.def", public_key_hex=TEST_PUBLIC_KEY_HEX) is None


def test_tampered_prefix_payload_or_signature_rejected():
    business_key = sign_license_key("business", TEST_SIGNING_PRIVATE_KEY)
    payload_part, sig_part = business_key.split(".", 1)

    # 1. Forged prefix downgrade/upgrade attempt
    forged_prefix = payload_part.replace("aa_lic_business_", "aa_lic_enterprise_") + "." + sig_part
    assert verify_signed_license_key(forged_prefix, public_key_hex=TEST_PUBLIC_KEY_HEX) is None

    # 2. Tampered JSON payload keeping original signature
    tampered_payload = base64.urlsafe_b64encode(
        json.dumps({"id": "hack", "max_agents": None, "max_monthly_actions": None, "tier": "enterprise", "v": 1}).encode("utf-8")
    ).rstrip(b"=").decode("ascii")
    assert verify_signed_license_key(f"aa_lic_enterprise_{tampered_payload}.{sig_part}", public_key_hex=TEST_PUBLIC_KEY_HEX) is None

    # 3. Corrupted signature byte
    bad_sig = ("A" if sig_part[0] != "A" else "B") + sig_part[1:]
    assert verify_signed_license_key(f"{payload_part}.{bad_sig}", public_key_hex=TEST_PUBLIC_KEY_HEX) is None

    # 4. Legacy unsigned keys rejected
    assert verify_signed_license_key("aa_lic_enterprise_unsigned_demo", public_key_hex=TEST_PUBLIC_KEY_HEX) is None


def test_test_key_rejected_by_production_public_key():
    """Keys signed with the test seed must NOT verify against the embedded production public key."""
    assert DEFAULT_PUBLIC_KEY_HEX != TEST_PUBLIC_KEY_HEX
    test_ent_key = sign_license_key("enterprise", TEST_SIGNING_PRIVATE_KEY)
    assert verify_signed_license_key(test_ent_key, public_key_hex=DEFAULT_PUBLIC_KEY_HEX) is None
