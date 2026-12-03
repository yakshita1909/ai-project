"""Tests for durable persistence, restart resilience, hash verification, and tombstones."""
import os
import tempfile
import pytest

from core.audit import InvestigationAuditStore
from core.database import DatabaseManager
from core.models import (
    ConsensusResult,
    ConsensusVerdict,
    EvidenceCategory,
    EvidenceItem,
    PARSER_VERSION,
)
from core.state import InvestigationState


@pytest.fixture
def temp_db():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    yield path
    if os.path.exists(path):
        try:
            os.remove(path)
        except OSError:
            pass


def test_durable_storage_across_restarts(temp_db):
    """Verify investigations, evidence, and audit logs persist across store restarts."""
    db1 = DatabaseManager(db_path=temp_db)
    store1 = InvestigationAuditStore(db=db1)

    inv_id = "INV-RESTART-001"
    state = InvestigationState(
        investigation_id=inv_id,
        email_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        source="test_restart",
        parser_version=PARSER_VERSION,
    )
    state.add_evidence([
        EvidenceItem(
            evidence_id="EV-001",
            category=EvidenceCategory.HEADER_MISMATCH,
            description="From differs from Reply-To",
            source="Headers: From",
            parser_version=PARSER_VERSION,
            provenance="Extracted RFC 5322 header",
            raw_data={"from": "spoofed@domain.com"},
            defanged_data={"from": "spoofed[@]domain[.]com"},
            severity="HIGH",
        )
    ])
    state.set_consensus(ConsensusResult(
        final_verdict=ConsensusVerdict.PHISHING,
        confidence=0.88,
        matched_rule_id="RULE-01",
        risk_indicator=90.0,
    ))

    # Store in first session
    store1.store(state)
    assert inv_id in [i["investigation_id"] for i in store1.list_all()]

    # Simulate full application restart by creating completely new store instance pointing to same SQLite DB
    db2 = DatabaseManager(db_path=temp_db)
    store2 = InvestigationAuditStore(db=db2)

    # Must be readable and hash must be cryptographically verified
    retrieved = store2.get(inv_id)
    assert retrieved is not None
    assert retrieved.investigation_id == inv_id
    assert retrieved.final_result.final_verdict == ConsensusVerdict.PHISHING
    assert len(retrieved.evidence) == 1
    assert retrieved.verify_integrity() is True

    # Audit trail must persist
    trail = store2.get_audit_trail(inv_id)
    actions = [e["action"] for e in trail]
    assert "INVESTIGATION_CREATED" in actions
    assert "INVESTIGATION_ACCESSED" in actions


def test_tombstones_persist_across_restarts(temp_db):
    """Verify deletion tombstones survive across application restarts."""
    db1 = DatabaseManager(db_path=temp_db)
    store1 = InvestigationAuditStore(db=db1)

    inv_id = "INV-TOMBSTONE-999"
    state = InvestigationState(
        investigation_id=inv_id,
        email_sha256="abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
        source="test_tombstone",
        parser_version=PARSER_VERSION,
    )
    state.update_hash()
    store1.store(state)

    # Delete in first session
    deleted = store1.delete(inv_id, reason="Forensic purge test")
    assert deleted is True
    assert store1.get(inv_id) is None
    assert store1.is_tombstone(inv_id) is True

    # Simulate restart
    db2 = DatabaseManager(db_path=temp_db)
    store2 = InvestigationAuditStore(db=db2)

    # Tombstone must still exist
    assert store2.get(inv_id) is None
    assert store2.is_tombstone(inv_id) is True
    tombstones = store2.get_tombstones()
    assert any(t["investigation_id"] == inv_id and "Forensic purge" in t["reason"] for t in tombstones)


def test_tamper_detection_on_read(temp_db):
    """Verify tampering with SQLite payload causes read rejection via SHA-256 integrity check."""
    db = DatabaseManager(db_path=temp_db)
    store = InvestigationAuditStore(db=db)

    inv_id = "INV-TAMPER-777"
    state = InvestigationState(
        investigation_id=inv_id,
        email_sha256="1111111111111111111111111111111111111111111111111111111111111111",
        source="tamper_test",
        parser_version=PARSER_VERSION,
    )
    state.update_hash()
    store.store(state)

    # Corrupt the state_json directly in SQLite
    with db._get_connection() as conn:
        conn.execute(
            "UPDATE investigations SET state_json = replace(state_json, '1111111111111111111111111111111111111111111111111111111111111111', '2222222222222222222222222222222222222222222222222222222222222222') WHERE investigation_id = ?",
            (inv_id,)
        )
        conn.commit()

    # Clear memory cache to force read from SQLite
    store._cache.clear()

    # Reading corrupted record must raise integrity error
    with pytest.raises(ValueError, match="integrity corrupted: Hash mismatch"):
        store.get(inv_id)
