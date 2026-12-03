"""Tests for local IP/domain blocklist import and reputation evidence generation."""
from fastapi.testclient import TestClient
import pytest

from backend.app import app
from core.blocklist import BlocklistManager
from core.database import DatabaseManager
from core.models import EvidenceCategory
from core.parser import EmailParser


def test_blocklist_import_and_matching():
    """Verify parsing CSV and TXT blocklists and matching IPs/domains."""
    db = DatabaseManager(db_path=":memory:")
    bl = BlocklistManager(db=db)

    csv_data = (
        "indicator,comment\n"
        "198.51.100.55,Known phishing server\n"
        "203.0.113.0/24,Malicious test subnet\n"
        "malicious-phish.com,Credential theft domain\n"
    )

    res = bl.import_content(csv_data, "threat_feed.csv")
    assert res["success"] is True
    assert res["indicators_imported"] == 3
    assert bl.is_configured() is True

    # Exact IP match
    m_ip = bl.check_ip("198.51.100.55")
    assert m_ip is not None
    assert m_ip["source_filename"] == "threat_feed.csv"

    # Subnet CIDR match
    m_subnet = bl.check_ip("203.0.113.88")
    assert m_subnet is not None
    assert m_subnet["indicator"] == "203.0.113.0/24"

    # Clean IP
    assert bl.check_ip("8.8.8.8") is None

    # Exact domain match
    m_dom = bl.check_domain("malicious-phish.com")
    assert m_dom is not None
    assert m_dom["indicator"] == "malicious-phish.com"

    # Subdomain match
    m_subdom = bl.check_domain("login.portal.malicious-phish.com")
    assert m_subdom is not None
    assert m_subdom["indicator"] == "malicious-phish.com"

    # Clean domain
    assert bl.check_domain("google.com") is None


def test_parser_with_blocklist_match(monkeypatch):
    """Verify parser emits CRITICAL IP_REPUTATION evidence on blocklist match."""
    db = DatabaseManager(db_path=":memory:")
    bl = BlocklistManager(db=db)
    bl.import_content("198.51.100.99\nattack-server.net", "custom_blocklist.txt")

    monkeypatch.setattr("core.parser.blocklist_manager", bl)

    email_text = (
        "Received: from mail.attack-server.net ([198.51.100.99]) by mx.victim.com;\r\n"
        "From: admin@attack-server.net\r\n"
        "To: victim@victim.com\r\n"
        "Subject: Urgent Password Reset\r\n\r\n"
        "Please click: http://attack-server.net/login\r\n"
    )

    parser = EmailParser(enable_test_subnets=False)
    meta, evidence = parser.parse(email_text)

    bl_evs = [e for e in evidence if e.category == EvidenceCategory.IP_REPUTATION]
    assert len(bl_evs) >= 1
    assert any("custom_blocklist.txt" in e.description for e in bl_evs)
    assert any("Matched local blocklist" in e.description for e in bl_evs)
    assert any(e.severity == "CRITICAL" for e in bl_evs)


def test_parser_with_no_blocklist_does_not_claim_clean(monkeypatch):
    """Verify parser does not emit synthetic reputation or claim clean when unconfigured."""
    db = DatabaseManager(db_path=":memory:")
    bl = BlocklistManager(db=db)  # Empty

    monkeypatch.setattr("core.parser.blocklist_manager", bl)

    email_text = (
        "Received: from mail.example.com ([198.51.100.12]) by mx.target.com;\r\n"
        "From: sender@example.com\r\n"
        "To: user@target.com\r\n"
        "Subject: Normal Email\r\n\r\n"
        "Hello friend!\r\n"
    )

    parser = EmailParser(enable_test_subnets=False)
    meta, evidence = parser.parse(email_text)

    # Must NOT emit synthetic demo reputation or claim clean
    bl_evs = [e for e in evidence if e.category == EvidenceCategory.IP_REPUTATION]
    assert len(bl_evs) == 0


def test_blocklist_api_endpoints():
    """Verify /api/blocklist endpoints."""
    client = TestClient(app)

    # 1. Check status initial
    res_status = client.get("/api/blocklist/status")
    assert res_status.status_code == 200

    # 2. Import blocklist
    csv_bytes = b"indicator,comment\n198.51.100.44,phish\nbad-actor.org,c2"
    res_import = client.post(
        "/api/blocklist/import",
        files={"file": ("test_blocklist.csv", csv_bytes, "text/csv")},
    )
    assert res_import.status_code == 200
    assert res_import.json()["indicators_imported"] == 2

    # 3. Status shows configured
    res_status2 = client.get("/api/blocklist/status")
    assert res_status2.json()["configured"] is True
    assert res_status2.json()["total_indicators"] >= 2

    # 4. Clear blocklist
    res_del = client.delete("/api/blocklist")
    assert res_del.status_code == 200

    # 5. Status shows unconfigured
    res_status3 = client.get("/api/blocklist/status")
    assert res_status3.json()["configured"] is False
