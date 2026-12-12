"""Unit tests for append-only SQLite audit storage and spend calculation."""

from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
import pytest

from agentaction_gateway.audit import AuditStore, AuditStoreError
from agentaction_gateway.schemas import AuditRecord, Decision


def test_init_db_creates_table_and_indexes(temp_dir: Path):
    db_path = temp_dir / "audit.db"
    store = AuditStore(db_path)
    assert db_path.exists()
    assert store.count() == 0
    assert store.check_health() is True


def test_append_record_and_get_recent(temp_db: AuditStore):
    now_utc = "2026-11-14T12:00:00.000000Z"
    record1 = AuditRecord(
        timestamp=now_utc,
        agent_id="agent-001",
        action="payment.send",
        amount="50.00",
        currency="USD",
        decision=Decision.APPROVED,
        reason="Action authorized",
        metadata='{"reference": "tx-123"}',
    )
    saved1 = temp_db.append(record1)
    assert saved1.id == 1
    assert temp_db.count() == 1

    record2 = AuditRecord(
        timestamp=now_utc,
        agent_id="agent-002",
        action="delete_db",
        amount="0.00",
        currency="USD",
        decision=Decision.BLOCKED,
        reason="Action blocked by policy",
    )
    saved2 = temp_db.append(record2)
    assert saved2.id == 2
    assert temp_db.count() == 2

    recent = temp_db.get_recent(limit=10)
    assert len(recent) == 2
    # Verify descending ordering
    assert recent[0].id == 2
    assert recent[0].decision == Decision.BLOCKED
    assert recent[1].id == 1
    assert recent[1].decision == Decision.APPROVED


def test_daily_approved_spend_summation(temp_db: AuditStore):
    today = "2026-11-14"
    # Approved actions today for agent-001
    temp_db.append(
        AuditRecord(
            timestamp=f"{today}T08:00:00.000000Z",
            agent_id="agent-001",
            action="compute.start",
            amount="45.50",
            currency="USD",
            decision=Decision.APPROVED,
            reason="Authorized",
        )
    )
    temp_db.append(
        AuditRecord(
            timestamp=f"{today}T09:30:00.000000Z",
            agent_id="agent-001",
            action="compute.resize",
            amount="120.25",
            currency="USD",
            decision=Decision.APPROVED,
            reason="Authorized",
        )
    )
    # Blocked action today for agent-001 (should NOT count towards approved spend)
    temp_db.append(
        AuditRecord(
            timestamp=f"{today}T10:00:00.000000Z",
            agent_id="agent-001",
            action="blocked.op",
            amount="500.00",
            currency="USD",
            decision=Decision.BLOCKED,
            reason="Blocked",
        )
    )
    # Action for different agent today
    temp_db.append(
        AuditRecord(
            timestamp=f"{today}T11:00:00.000000Z",
            agent_id="agent-other",
            action="compute.start",
            amount="300.00",
            currency="USD",
            decision=Decision.APPROVED,
            reason="Authorized",
        )
    )
    # Action on a previous day (should NOT count towards today's spend)
    temp_db.append(
        AuditRecord(
            timestamp="2026-11-13T23:59:59.000000Z",
            agent_id="agent-001",
            action="compute.start",
            amount="999.00",
            currency="USD",
            decision=Decision.APPROVED,
            reason="Authorized",
        )
    )

    spend_today = temp_db.get_daily_approved_spend("agent-001", "USD", for_utc_date=today)
    assert spend_today == Decimal("165.75")
    assert isinstance(spend_today, Decimal)

    # Different currency query returns zero
    spend_eur = temp_db.get_daily_approved_spend("agent-001", "EUR", for_utc_date=today)
    assert spend_eur == Decimal("0.00")
