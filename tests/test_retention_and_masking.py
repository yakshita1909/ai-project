"""Tests for retention purging, tombstones, and sender privacy masking."""
from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient

from backend.app import app
from core.audit import InvestigationAuditStore
from core.database import DatabaseManager
from core.models import PARSER_VERSION
from core.privacy import mask_email_address
from core.retention import run_retention_purge
from core.state import InvestigationState


def test_mask_email_address():
    """Verify local-part privacy masking while preserving domain."""
    # Standard addresses
    assert mask_email_address("john.doe@example.com") == "j***e@example.com"
    assert mask_email_address("alex@domain.org") == "a***x@domain.org"
    assert mask_email_address("ab@domain.com") == "a***@domain.com"
    assert mask_email_address("a@domain.com") == "a***@domain.com"

    # Display name + bracketed format
    assert mask_email_address("John Doe <john.doe@example.com>") == "John Doe <j***e@example.com>"
    assert mask_email_address("<security@bank.com>") == "<s***y@bank.com>"

    # Edge cases
    assert mask_email_address("") == ""
    assert mask_email_address("plainstring") == "p***g"


def test_retention_purge_and_tombstones(monkeypatch):
    """Verify retention purge deletes investigations older than RETENTION_DAYS and writes tombstones."""
    test_db = DatabaseManager(db_path=":memory:")
    test_store = InvestigationAuditStore(db=test_db)
    monkeypatch.setattr("core.retention.audit_store", test_store)

    # 1. Create an expired investigation (45 days old)
    old_time = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()
    old_state = InvestigationState(
        investigation_id="INV-EXPIRED-001",
        email_sha256="oldoldoldoldoldoldoldoldoldoldoldoldoldoldoldoldoldoldoldoldoldold",
        receipt_time_utc=old_time,
        source="retention_test_old",
        parser_version=PARSER_VERSION,
    )
    old_state.update_hash()
    test_store.store(old_state)

    # 2. Create a recent investigation (2 days old)
    recent_time = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    recent_state = InvestigationState(
        investigation_id="INV-RECENT-002",
        email_sha256="newnewnewnewnewnewnewnewnewnewnewnewnewnewnewnewnewnewnewnewnewnew",
        receipt_time_utc=recent_time,
        source="retention_test_recent",
        parser_version=PARSER_VERSION,
    )
    recent_state.update_hash()
    test_store.store(recent_state)

    # Assert both exist initially
    assert test_store.get("INV-EXPIRED-001") is not None
    assert test_store.get("INV-RECENT-002") is not None

    # 3. Execute purge with 30-day retention
    purged = run_retention_purge(retention_days=30)
    assert purged == 1

    # 4. Old investigation must be deleted from active store
    assert test_store.get("INV-EXPIRED-001") is None
    # Recent investigation must remain active
    assert test_store.get("INV-RECENT-002") is not None

    # 5. Old investigation must be preserved in tombstones
    assert test_store.is_tombstone("INV-EXPIRED-001") is True
    tombstones = test_store.get_tombstones()
    assert any(t["investigation_id"] == "INV-EXPIRED-001" and "Retention policy" in t["reason"] for t in tombstones)


def test_retention_api_endpoints():
    """Verify /api/retention status and purge endpoints."""
    client = TestClient(app)

    res_status = client.get("/api/retention/status")
    assert res_status.status_code == 200
    assert "retention_days" in res_status.json()

    res_purge = client.post("/api/retention/purge?retention_days=365")
    assert res_purge.status_code == 200
    assert res_purge.json()["status"] == "completed"
