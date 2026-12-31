"""Cryptographic offline license verification and Ed25519 signature support.

Implements pure-Python RFC 8032 Ed25519 asymmetric signature verification so the
gateway verifies commercial license keys 100% offline using only an embedded
public key. Only the licensing server possesses the private signing seed.

Key format:
    aa_lic_<tier>_<payload_b64url>.<signature_b64url>

Where <payload_b64url> decodes to canonical JSON:
    {"id":"<key_id>","max_agents":<int|null>,"max_monthly_actions":<int|null>,"tier":"<community|pro|business|enterprise>","v":1}

Signed message bytes:
    f"v1:{tier}:{payload_b64url}".encode("ascii")
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from functools import lru_cache
import hashlib
import json
import os
import secrets
import time
from typing import Dict, Optional, Tuple

# Production Ed25519 public verifying key (32 bytes / 64 hex chars).
# Derived from the private signing seed held exclusively by licensing_server.
# Override via AGENTACTION_LICENSE_PUBLIC_KEY in isolated test or self-hosted environments.
DEFAULT_PUBLIC_KEY_HEX = "ba902d61aec74296a45f1bd2962c1f1ca8c1b63c34d78c2c7d16d046b3657a71"
ENV_PUBLIC_KEY_HEX = "AGENTACTION_LICENSE_PUBLIC_KEY"

# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 primitives (zero external dependencies)
# ---------------------------------------------------------------------------
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_D2 = (2 * _D) % _P
_I = pow(2, (_P - 1) // 4, _P)

_Point = Tuple[int, int, int, int]
_NEUTRAL: _Point = (0, 1, 1, 0)


def _x_recover(y: int) -> Optional[int]:
    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    if v == 0:
        return None
    # Candidate square root for p = 5 (mod 8): x = u * v^3 * (u * v^7)^((p-5)/8) mod p
    v3 = (v * v * v) % _P
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow((u * v7) % _P, (_P - 5) // 8, _P)) % _P
    vx2 = (v * x * x) % _P
    if vx2 != u:
        x = (x * _I) % _P
        if (v * x * x) % _P != u:
            return None
    return x


def _make_base_point() -> _Point:
    by = (4 * pow(5, _P - 2, _P)) % _P
    bx = _x_recover(by)
    assert bx is not None
    if bx & 1:
        bx = _P - bx
    return (bx, by, 1, (bx * by) % _P)


_BASE_POINT: _Point = _make_base_point()


def _edwards_add(p1: _Point, p2: _Point) -> _Point:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * _D2 * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return (
        (e * f) % _P,
        (g * h) % _P,
        (f * g) % _P,
        (e * h) % _P,
    )


def _scalar_mult(point: _Point, scalar: int) -> _Point:
    result = _NEUTRAL
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            result = _edwards_add(result, addend)
        addend = _edwards_add(addend, addend)
        k >>= 1
    return result


def _encode_point(point: _Point) -> bytes:
    x, y, z, _ = point
    zinv = pow(z, _P - 2, _P)
    xn = (x * zinv) % _P
    yn = (y * zinv) % _P
    encoded = bytearray(yn.to_bytes(32, "little"))
    if xn & 1:
        encoded[31] |= 0x80
    return bytes(encoded)


def _decode_point(data: bytes) -> Optional[_Point]:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    if y >= _P:
        return None
    sign = data[31] >> 7
    x = _x_recover(y)
    if x is None:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _points_equal(p1: _Point, p2: _Point) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def _clamp_scalar(digest_half: bytes) -> int:
    scalar = int.from_bytes(digest_half, "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return scalar


def ed25519_public_key_from_seed(seed: bytes) -> bytes:
    """Derive 32-byte Ed25519 compressed public key from a 32-byte private seed."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes.")
    h = hashlib.sha512(seed).digest()
    a = _clamp_scalar(h[:32])
    return _encode_point(_scalar_mult(_BASE_POINT, a))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Sign message deterministically with a 32-byte Ed25519 private seed."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes.")
    h = hashlib.sha512(seed).digest()
    a = _clamp_scalar(h[:32])
    prefix = h[32:]
    pub_bytes = _encode_point(_scalar_mult(_BASE_POINT, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_point_bytes = _encode_point(_scalar_mult(_BASE_POINT, r))
    k = int.from_bytes(hashlib.sha512(r_point_bytes + pub_bytes + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_point_bytes + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a 64-byte Ed25519 signature against a 32-byte compressed public key."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_point = _decode_point(public_key)
    r_point = _decode_point(signature[:32])
    if a_point is None or r_point is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _L
    lhs = _scalar_mult(_BASE_POINT, s)
    rhs = _edwards_add(r_point, _scalar_mult(a_point, k))
    return _points_equal(lhs, rhs)


# ---------------------------------------------------------------------------
# Signed License Key Formatting & Offline Verification
# ---------------------------------------------------------------------------


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + padding).encode("ascii"))


# Authoritative tier-to-limits mapping: tier -> (max_agents, max_monthly_actions)
# None represents unlimited usage (Enterprise).
TIER_LIMITS: Dict[str, Tuple[Optional[int], Optional[int]]] = {
    "community": (1, 5_000),
    "pro": (3, 100_000),
    "business": (15, 1_000_000),
    "enterprise": (None, None),
}


@dataclass(frozen=True)
class VerifiedLicensePayload:
    """Parsed and cryptographically verified offline license claims."""

    key_id: str
    tier: str
    max_agents: Optional[int]
    max_monthly_actions: Optional[int]
    version: int = 1
    exp: Optional[int] = None


def sign_license_key(
    tier: str,
    private_seed_hex: str,
    max_agents: Optional[int] = None,
    max_monthly_actions: Optional[int] = None,
    key_id: Optional[str] = None,
    exp: Optional[int] = None,
) -> str:
    """Mint a cryptographically signed offline license key (server-side only)."""
    clean_tier = str(tier).strip().lower()
    if clean_tier not in TIER_LIMITS:
        raise ValueError(f"Unsupported license tier: {tier!r}. Expected one of {tuple(TIER_LIMITS.keys())}.")

    default_agents, default_actions = TIER_LIMITS[clean_tier]
    if clean_tier == "enterprise":
        effective_max_agents = None
        effective_max_monthly_actions = None
    else:
        effective_max_agents = max_agents if max_agents is not None else default_agents
        effective_max_monthly_actions = (
            max_monthly_actions if max_monthly_actions is not None else default_actions
        )

    seed = bytes.fromhex(private_seed_hex.strip())
    if len(seed) != 32:
        raise ValueError("LICENSE_SIGNING_PRIVATE_KEY must be a 64-character hex string (32 bytes).")

    payload_obj = {
        "id": key_id or secrets.token_hex(8),
        "max_agents": effective_max_agents,
        "max_monthly_actions": effective_max_monthly_actions,
        "tier": clean_tier,
        "v": 1,
    }
    if exp is not None:
        if isinstance(exp, bool) or not isinstance(exp, int) or exp <= 0:
            raise ValueError("exp must be a positive Unix timestamp integer.")
        payload_obj["exp"] = exp
    payload_bytes = json.dumps(payload_obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    signing_input = f"v1:{clean_tier}:{payload_b64}".encode("ascii")
    sig_bytes = ed25519_sign(seed, signing_input)
    sig_b64 = _b64url_encode(sig_bytes)
    return f"aa_lic_{clean_tier}_{payload_b64}.{sig_b64}"


@lru_cache(maxsize=128)
def _verify_signed_key_cached(clean: str, pub_hex: str) -> Optional[VerifiedLicensePayload]:
    try:
        pub_bytes = bytes.fromhex(pub_hex)
        if len(pub_bytes) != 32:
            return None
    except ValueError:
        return None

    try:
        prefix_and_payload, sig_b64 = clean.split(".", 1)
        remainder = prefix_and_payload[len("aa_lic_") :]
        prefix_tier, payload_b64 = remainder.split("_", 1)
        if prefix_tier not in TIER_LIMITS:
            return None

        signing_input = f"v1:{prefix_tier}:{payload_b64}".encode("ascii")
        sig_bytes = _b64url_decode(sig_b64)
        if not ed25519_verify(pub_bytes, signing_input, sig_bytes):
            return None

        payload_raw = _b64url_decode(payload_b64).decode("utf-8")
        claims = json.loads(payload_raw)
        if not isinstance(claims, dict):
            return None

        claim_tier = str(claims.get("tier", "")).lower()
        if claim_tier != prefix_tier:
            return None

        version = int(claims.get("v", 0))
        if version != 1:
            return None

        key_id = str(claims.get("id", "")).strip()
        if not key_id:
            return None

        default_agents, default_actions = TIER_LIMITS[claim_tier]
        raw_max_agents = claims.get("max_agents")
        raw_max_actions = claims.get("max_monthly_actions")
        if claim_tier == "enterprise":
            max_agents = None
            max_monthly_actions = None
        else:
            max_agents = int(raw_max_agents) if raw_max_agents is not None else default_agents
            max_monthly_actions = (
                int(raw_max_actions) if raw_max_actions is not None else default_actions
            )
            if (max_agents is not None and max_agents <= 0) or (
                max_monthly_actions is not None and max_monthly_actions <= 0
            ):
                return None

        raw_exp = claims.get("exp")
        exp_val: Optional[int] = None
        if raw_exp is not None:
            if isinstance(raw_exp, bool) or not isinstance(raw_exp, int) or raw_exp <= 0:
                return None
            exp_val = raw_exp

        return VerifiedLicensePayload(
            key_id=key_id,
            tier=claim_tier,
            max_agents=max_agents,
            max_monthly_actions=max_monthly_actions,
            version=version,
            exp=exp_val,
        )
    except Exception:
        return None


def verify_signed_license_key(
    license_key: Optional[str],
    public_key_hex: Optional[str] = None,
) -> Optional[VerifiedLicensePayload]:
    """
    Verify an offline commercial license key against the embedded Ed25519 public key.
    Returns VerifiedLicensePayload when signature, payload claims, and expiry are valid, else None.
    """
    if not license_key or not isinstance(license_key, str):
        return None
    clean = license_key.strip()
    if not clean.startswith("aa_lic_") or "." not in clean:
        return None

    pub_hex = (public_key_hex or os.getenv(ENV_PUBLIC_KEY_HEX) or DEFAULT_PUBLIC_KEY_HEX).strip().lower()
    payload = _verify_signed_key_cached(clean, pub_hex)
    if payload is None:
        return None
    if payload.exp is not None and int(time.time()) >= payload.exp:
        return None
    return payload
