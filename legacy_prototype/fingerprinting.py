"""Canonical action normalization and SHA-256 fingerprinting."""

import hashlib
import json
from decimal import Decimal
from typing import Any, Optional


def normalize_metadata(data: Any) -> Any:
    """Recursively normalize metadata dicts and lists for stable JSON serialization."""
    if isinstance(data, dict):
        return {k: normalize_metadata(v) for k, v in sorted(data.items())}
    if isinstance(data, list):
        return [normalize_metadata(item) for item in data]
    if isinstance(data, Decimal):
        return f"{data:.2f}"
    return data


def compute_action_fingerprint(
    tenant_id: str,
    agent_id: str,
    action_type: str,
    destination_api: str,
    idempotency_key: str,
    amount: Optional[Decimal] = None,
    currency: Optional[str] = None,
    metadata: Optional[dict[str, Any]] = None,
) -> str:
    """
    Generate a deterministic, tamper-evident SHA-256 hex fingerprint for an action.

    The canonical structure contains exact normalized fields in fixed lexicographical order.
    """
    canonical_dict: dict[str, Any] = {
        "action_type": action_type.strip(),
        "agent_id": agent_id.strip(),
        "destination_api": destination_api.strip(),
        "idempotency_key": idempotency_key.strip(),
        "tenant_id": tenant_id.strip(),
    }

    if amount is not None and currency is not None:
        canonical_dict["amount"] = f"{amount:.2f}"
        canonical_dict["currency"] = currency.strip().upper()
    else:
        canonical_dict["amount"] = None
        canonical_dict["currency"] = None

    if metadata:
        canonical_dict["metadata"] = normalize_metadata(metadata)
    else:
        canonical_dict["metadata"] = None

    canonical_json = json.dumps(
        canonical_dict,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )

    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
