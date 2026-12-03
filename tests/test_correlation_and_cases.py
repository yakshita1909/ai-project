"""Unit and integration tests for Cross-Investigation Correlation,
Indicator Indexing, Case Management, and Wording Rules.

Follows .agent/rules/project-rules.md:
- Tests correlation strength and noise allowlist
- Verifies deletion cleanup
- Tests case lifecycle and campaign confirmation flow
- Automated check enforcing that no report or UI text contains identity-claim phrases
"""
import json
import os
import pytest
from fastapi.testclient import TestClient

from backend.app import app
from core.correlation import (
    FORBIDDEN_IDENTITY_PHRASES,
    CaseService,
    CorrelationEngine,
    case_service,
    correlation_engine,
)
from core.database import DatabaseManager


@pytest.fixture
def memory_db():
    db = DatabaseManager(db_path=":memory:")
    return db


# -----------------------------------------------------------------------------
# 1. Indicator Extraction & Normalization
# -----------------------------------------------------------------------------

def test_extract_and_normalize_indicators(memory_db):
    engine = CorrelationEngine(db=memory_db)

    state_dict = {
        "investigation_id": "INV-TEST-001",
        "receipt_time_utc": "2026-11-17T08:00:00Z",
        "parsed_metadata": {
            "from": "Attacker Name <phish@malicious-domain.com>",
            "reply_to": "Drop Box <reply@attacker-redirect.org>",
            "return_path": "bounce@mailer.attacker-redirect.org",
            "message_id": "<uuid-12345@mailer.attacker-redirect.org>",
            "subject": "Re: Fwd: [EXTERNAL] URGENT Invoice Payment Required   ",
        },
        "evidence": [
            {
                "category": "ATTACHMENT_ANALYSIS",
                "raw_data": {"sha256": "aabbccdd11223344556677889900aabbccdd11223344556677889900aabbccdd"},
            },
            {
                "category": "RECEIVED_CHAIN",
                "raw_data": {"candidate_public_ips": ["198.51.100.25"]},
            },
            {
                "category": "URL_ANALYSIS",
                "raw_data": {"url": "https://login-phish.net/verify"},
            },
        ],
    }

    indicators = engine.extract_indicators(state_dict)
    ind_dict = {t: v for t, v in indicators}

    assert ind_dict["sender_address"] == "phish@malicious-domain.com"
    assert ind_dict["sender_domain"] == "malicious-domain.com"
    assert ind_dict["reply_to_domain"] == "attacker-redirect.org"
    assert ind_dict["message_id_domain"] == "mailer.attacker-redirect.org"
    assert ind_dict["public_ip"] == "198.51.100.25"
    assert ind_dict["url_host"] == "login-phish.net"
    assert ind_dict["attachment_sha256"] == "aabbccdd11223344556677889900aabbccdd11223344556677889900aabbccdd"
    # Subject normalization strips Re:, Fwd:, [EXTERNAL]
    assert "normalized_subject_hash" in ind_dict


# -----------------------------------------------------------------------------
# 2. Correlation Strength & Noise Allowlist
# -----------------------------------------------------------------------------

def test_correlation_noise_allowlist_filtering(memory_db):
    engine = CorrelationEngine(db=memory_db)

    # Insert investigations first to satisfy foreign key constraint
    memory_db.save_investigation(
        investigation_id="INV-001",
        email_sha256="sha1",
        receipt_time_utc="2026-11-17T08:00:00Z",
        source="test",
        parser_version="1.0",
        from_address="test1@gmail.com",
        from_masked="t***1@gmail.com",
        state_json="{}",
        state_hash="hash1",
        final_verdict="SPAM",
        confidence=0.8,
        risk_indicator=30.0,
        evidence_count=2,
        reports_count=2,
    )
    memory_db.save_investigation(
        investigation_id="INV-002",
        email_sha256="sha2",
        receipt_time_utc="2026-11-17T08:05:00Z",
        source="test",
        parser_version="1.0",
        from_address="test2@gmail.com",
        from_masked="t***2@gmail.com",
        state_json="{}",
        state_hash="hash2",
        final_verdict="SPAM",
        confidence=0.8,
        risk_indicator=30.0,
        evidence_count=2,
        reports_count=2,
    )

    # Both emails sent from gmail.com with distinct infrastructure
    engine.db.save_indicators("INV-001", [
        ("sender_domain", "gmail.com"),
        ("url_host", "unique-site-a.com"),
    ], "2026-11-17T08:00:00Z")

    engine.db.save_indicators("INV-002", [
        ("sender_domain", "gmail.com"),
        ("url_host", "unique-site-b.com"),
    ], "2026-11-17T08:05:00Z")

    correlated = engine.correlate("INV-001")
    assert len(correlated) == 1
    match = correlated[0]
    # Sharing only gmail.com MUST NOT be strong correlation
    assert match["correlation_strength"] == "WEAK"
    assert any(ind["is_noise"] for ind in match["shared_indicators"])


def test_strong_correlation_attachment_hash_or_multiple_indicators(memory_db):
    engine = CorrelationEngine(db=memory_db)

    # Insert investigations first
    memory_db.save_investigation(
        investigation_id="INV-A",
        email_sha256="shaA",
        receipt_time_utc="2026-11-17T08:00:00Z",
        source="test",
        parser_version="1.0",
        from_address="a@phishing.com",
        from_masked="a@phishing.com",
        state_json="{}",
        state_hash="hashA",
        final_verdict="PHISHING",
        confidence=0.95,
        risk_indicator=90.0,
        evidence_count=3,
        reports_count=2,
    )
    memory_db.save_investigation(
        investigation_id="INV-B",
        email_sha256="shaB",
        receipt_time_utc="2026-11-17T08:10:00Z",
        source="test",
        parser_version="1.0",
        from_address="b@spoofed.com",
        from_masked="b@spoofed.com",
        state_json="{}",
        state_hash="hashB",
        final_verdict="PHISHING",
        confidence=0.95,
        risk_indicator=90.0,
        evidence_count=3,
        reports_count=2,
    )

    # INV-A and INV-B share identical attachment SHA-256
    shared_hash = "deadbeef1234567890abcdefdeadbeef1234567890abcdefdeadbeef12345678"
    engine.db.save_indicators("INV-A", [
        ("attachment_sha256", shared_hash),
        ("sender_domain", "phishing-gang.com"),
    ], "2026-11-17T08:00:00Z")

    engine.db.save_indicators("INV-B", [
        ("attachment_sha256", shared_hash),
        ("sender_domain", "other-spoofed.com"),
    ], "2026-11-17T08:10:00Z")

    correlated = engine.correlate("INV-A")
    assert len(correlated) == 1
    assert correlated[0]["correlation_strength"] == "STRONG"
    assert "identical attachment hash" in correlated[0]["explanation"]


# -----------------------------------------------------------------------------
# 3. Deletion Cleanup
# -----------------------------------------------------------------------------

def test_deletion_cleans_up_indicators_and_case_links(memory_db):
    engine = CorrelationEngine(db=memory_db)
    service = CaseService(db=memory_db)

    memory_db.save_investigation(
        investigation_id="INV-DEL",
        email_sha256="shaDEL",
        receipt_time_utc="2026-11-17T08:00:00Z",
        source="test",
        parser_version="1.0",
        from_address="del@example.com",
        from_masked="d***l@example.com",
        state_json="{}",
        state_hash="hashDEL",
        final_verdict="SUSPICIOUS",
        confidence=0.7,
        risk_indicator=50.0,
        evidence_count=1,
        reports_count=1,
    )

    memory_db.save_indicators("INV-DEL", [("sender_domain", "example.com")], "2026-11-17T08:00:00Z")
    case = service.create_case("Test Case", investigation_ids=["INV-DEL"])

    assert len(memory_db.get_indicators("INV-DEL")) == 1
    assert len(service.get_case(case["case_id"])["investigations"]) == 1

    # Delete investigation
    deleted = memory_db.delete_investigation("INV-DEL", reason="User cleanup")
    assert deleted is True

    # Confirm indicators removed
    assert len(memory_db.get_indicators("INV-DEL")) == 0
    # Confirm removed from case
    case_after = service.get_case(case["case_id"])
    assert len(case_after["investigations"]) == 0


# -----------------------------------------------------------------------------
# 4. Case Lifecycle & Campaign Confirmation
# -----------------------------------------------------------------------------

def test_case_lifecycle_and_notes(memory_db):
    service = CaseService(db=memory_db)

    # 1. Create case
    case = service.create_case(
        title="Q4 Wire Fraud Campaign",
        suggested_campaign_name="Finance Impersonation Campaign A",
    )
    case_id = case["case_id"]
    assert case["status"] == "open"
    assert case["campaign_confirmed"] == 0

    # 2. Add append-only notes
    note1 = service.add_note(case_id, analyst_id="analyst_alice", note_text="Initial review started.")
    note2 = service.add_note(case_id, analyst_id="analyst_bob", note_text="Second finding: correlated with external wave.")
    assert note1["analyst_id"] == "analyst_alice"
    assert note2["analyst_id"] == "analyst_bob"
    assert note1["created_at_utc"] <= note2["created_at_utc"]

    # 3. Update status
    assert service.update_status(case_id, "investigating") is True
    updated_case = service.get_case(case_id)
    assert updated_case["status"] == "investigating"
    assert len(updated_case["notes"]) == 2

    # 4. Confirm campaign
    assert service.confirm_campaign(case_id, "Confirmed Campaign Alpha") is True
    confirmed_case = service.get_case(case_id)
    assert confirmed_case["campaign_confirmed"] == 1
    assert confirmed_case["suggested_campaign_name"] == "Confirmed Campaign Alpha"


# -----------------------------------------------------------------------------
# 5. Strict Wording Rule Enforcement Test
# -----------------------------------------------------------------------------

def test_wording_rule_strictly_forbids_identity_claims(memory_db):
    """Wording rule: say 'shared infrastructure' and 'same indicators',
    never anything implying a person was identified.
    """
    engine = CorrelationEngine(db=memory_db)
    service = CaseService(db=memory_db)

    # Insert mock investigations
    memory_db.save_investigation(
        investigation_id="INV-X",
        email_sha256="shaX",
        receipt_time_utc="2026-11-17T08:00:00Z",
        source="test",
        parser_version="1.0",
        from_address="x@bad.com",
        from_masked="x@bad.com",
        state_json="{}",
        state_hash="hashX",
        final_verdict="PHISHING",
        confidence=0.9,
        risk_indicator=80.0,
        evidence_count=2,
        reports_count=2,
    )
    memory_db.save_investigation(
        investigation_id="INV-Y",
        email_sha256="shaY",
        receipt_time_utc="2026-11-17T08:00:00Z",
        source="test",
        parser_version="1.0",
        from_address="y@bad.com",
        from_masked="y@bad.com",
        state_json="{}",
        state_hash="hashY",
        final_verdict="PHISHING",
        confidence=0.9,
        risk_indicator=80.0,
        evidence_count=2,
        reports_count=2,
    )

    memory_db.save_indicators("INV-X", [("sender_domain", "bad.com"), ("url_host", "evil.org")], "2026-11-17T08:00:00Z")
    memory_db.save_indicators("INV-Y", [("sender_domain", "bad.com"), ("url_host", "evil.org")], "2026-11-17T08:00:00Z")

    results = engine.correlate("INV-X")
    assert len(results) > 0
    for r in results:
        explanation = r["explanation"].lower()
        for forbidden in FORBIDDEN_IDENTITY_PHRASES:
            assert forbidden not in explanation, f"Forbidden phrase '{forbidden}' found in explanation '{explanation}'"
        assert "shared infrastructure" in explanation or "same indicators" in explanation

    case = service.create_case("Incident", investigation_ids=["INV-X", "INV-Y"])
    shared_infra = service.get_case_shared_infrastructure(case["case_id"])
    assert "bad.com" in shared_infra["shared_domains"]
    assert "evil.org" in shared_infra["shared_url_hosts"]


# -----------------------------------------------------------------------------
# 6. REST API Endpoints Integration Test
# -----------------------------------------------------------------------------

def test_case_and_correlation_api_endpoints(monkeypatch):
    client = TestClient(app)

    # Disable auth for testing
    from core.auth import AuthManager
    test_db = DatabaseManager(db_path=":memory:")
    test_auth = AuthManager(db=test_db)
    test_auth._raw_password = None

    import sys
    monkeypatch.setattr(sys.modules["backend.routes"], "auth_manager", test_auth)

    # Create Case API
    res_create = client.post("/api/cases", json={
        "title": "API Test Case",
        "suggested_campaign_name": "Campaign Beta",
    })
    assert res_create.status_code == 201
    case_data = res_create.json()
    case_id = case_data["case_id"]

    # List Cases API
    res_list = client.get("/api/cases")
    assert res_list.status_code == 200
    assert any(c["case_id"] == case_id for c in res_list.json())

    # Add Note API
    res_note = client.post(f"/api/cases/{case_id}/notes", json={
        "analyst_id": "soc_lead",
        "note_text": "Shared infrastructure confirmed across multiple mailboxes.",
    })
    assert res_note.status_code == 200
    assert res_note.json()["analyst_id"] == "soc_lead"

    # Confirm Campaign API
    res_confirm = client.post(f"/api/cases/{case_id}/confirm-campaign", json={
        "campaign_name": "Confirmed BEC Wave 1",
    })
    assert res_confirm.status_code == 200
    assert res_confirm.json()["campaign_name"] == "Confirmed BEC Wave 1"

    # Export Case JSON API
    res_export = client.get(f"/api/cases/{case_id}/export")
    assert res_export.status_code == 200
    assert res_export.headers["content-type"] == "application/json"
    exported_data = res_export.json()
    assert exported_data["case_id"] == case_id
