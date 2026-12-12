"""Tests for health, liveness, and readiness probes."""

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_healthz_endpoint(async_client: AsyncClient):
    """Verify /healthz returns 200 OK and expected public service attributes."""
    response = await async_client.get("/healthz")
    assert response.status_code == 200

    data = response.json()
    assert data["service"] == "AgentAction Gateway"
    assert data["version"] == "1.0.0"
    assert data["status"] == "healthy"
    assert "uptime_seconds" in data
    assert data["policy_version"] == "2026.1"

    # Verify no private keys, paths, or secrets leaked
    text = response.text
    assert "private" not in text.lower()
    assert "/etc" not in text
    assert "/var" not in text


@pytest.mark.asyncio
async def test_readyz_endpoint_success(async_client: AsyncClient):
    """Verify /readyz returns 200 when storage and keys are operational."""
    response = await async_client.get("/readyz")
    assert response.status_code == 200
    assert response.json() == {"status": "ready"}
