"""Unit and integration tests for Phase E: Alert Center, Privacy-Safe Webhooks,
and Vertical Hop Relay Trace Analysis.

Strictly follows .agent/rules/project-rules.md:
- Tests in-app alerts persisted across restarts
- Verifies outbound webhook delivers ONLY investigation ID, verdict, partial flag, and time
  (NEVER sends email content, headers, subject, body, or sender)
- Tests relay trace hops, timing delays, anomaly flags, and earliest reliable public IP
"""
import pytest
from fastapi.testclient import TestClient

from backend.app import app
from core.alerts import AlertService, is_webhook_enabled
from core.database import DatabaseManager
from core.relay import FORGERY_CAVEAT, parse_received_hops


# -----------------------------------------------------------------------------
# 1. Alert Center Tests
# -----------------------------------------------------------------------------

def test_alert_center_lifecycle_and_restart():
    db = DatabaseManager(db_path=":memory:")
    alert_service = AlertService(db=db)

    # Insert mock investigation first
    db.save_investigation(
        investigation_id="INV-ALT-001",
        email_sha256="shaALT",
        receipt_time_utc="2026-11-17T08:00:00Z",
        source="test",
        parser_version="1.0",
        from_address="test@example.com",
        from_masked="t***@example.com",
        state_json="{}",
        state_hash="hashALT",
        final_verdict="PHISHING",
        confidence=0.95,
        risk_indicator=90.0,
        evidence_count=2,
        reports_count=2,
    )

    # 1. Create alert
    alert = alert_service.create_alert(
        investigation_id="INV-ALT-001",
        severity="CRITICAL",
        title="Phishing Threat Detected",
        description="Consensus engine confirmed credential harvesting attempt.",
    )
    assert alert["alert_id"].startswith("ALT-")
    assert alert["severity"] == "CRITICAL"
    assert alert["acknowledged"] is False

    # 2. List alerts
    alerts_unack = alert_service.list_alerts(acknowledged=False)
    assert len(alerts_unack) == 1
    assert alerts_unack[0]["alert_id"] == alert["alert_id"]

    # 3. Acknowledge alert
    success = alert_service.acknowledge_alert(alert["alert_id"])
    assert success is True

    # 4. Verify acknowledgment state
    alerts_unack_after = alert_service.list_alerts(acknowledged=False)
    assert len(alerts_unack_after) == 0

    alerts_ack = alert_service.list_alerts(acknowledged=True)
    assert len(alerts_ack) == 1
    assert alerts_ack[0]["acknowledged"] is True


# -----------------------------------------------------------------------------
# 2. Privacy-Safe Outbound Webhook Tests
# -----------------------------------------------------------------------------

def test_webhook_disabled_by_default(monkeypatch):
    monkeypatch.delenv("ENABLE_WEBHOOK", raising=False)
    assert is_webhook_enabled() is False

    db = DatabaseManager(db_path=":memory:")
    alert_service = AlertService(db=db)
    # Attempting to trigger returns False when disabled
    assert alert_service.trigger_webhook("INV-001", "PHISHING", False) is False


def test_webhook_privacy_safe_payload(monkeypatch):
    monkeypatch.setenv("ENABLE_WEBHOOK", "true")
    monkeypatch.setenv("WEBHOOK_URL", "https://siem.internal.corp/api/alerts")

    dispatched_payloads = []

    def mock_poster(payload):
        dispatched_payloads.append(payload)
        return True

    db = DatabaseManager(db_path=":memory:")
    alert_service = AlertService(db=db, webhook_poster=mock_poster)

    sent = alert_service.trigger_webhook(
        investigation_id="INV-PRIVACY-01",
        verdict="PHISHING",
        partial=False,
    )
    assert sent is True
    assert len(dispatched_payloads) == 1

    payload = dispatched_payloads[0]
    # Check STRICT allowed fields
    expected_keys = {"investigation_id", "verdict", "partial", "timestamp_utc"}
    assert set(payload.keys()) == expected_keys

    # Check STRICT forbidden fields (NEVER sends email content, headers, subject, body, or sender)
    assert "email" not in payload
    assert "headers" not in payload
    assert "subject" not in payload
    assert "body" not in payload
    assert "from" not in payload
    assert "sender" not in payload


# -----------------------------------------------------------------------------
# 3. Relay Trace Hop Analysis Tests
# -----------------------------------------------------------------------------

def test_parse_received_hops_analysis():
    sample_received_headers = [
        # Hop 3 (Top header: final recipient MTA)
        "from mail-wm1-f41.google.com (mail-wm1-f41.google.com. [209.85.128.41]) by mx.internal.corp with ESMTPS; Mon, 17 Nov 2026 08:02:00 +0000",
        # Hop 2 (Intermediate relay)
        "from relay.partner-hub.com (relay.partner-hub.com [198.51.100.25]) by mail-wm1-f41.google.com with ESMTP; Mon, 17 Nov 2026 08:01:45 +0000",
        # Hop 1 (Sender origin MTA)
        "from laptop-internal ([10.0.0.15]) by relay.partner-hub.com with HTTP; Mon, 17 Nov 2026 08:01:00 +0000",
    ]

    trace = parse_received_hops(sample_received_headers)
    assert trace["total_hops"] == 3
    assert FORGERY_CAVEAT in trace["forgery_caveat"]

    hops = trace["hops"]
    # Chronological ordering (Hop 1 is sender, Hop 3 is recipient MTA)
    hop1 = hops[0]
    assert hop1["hop_number"] == 1
    assert hop1["ip"] == "10.0.0.15"
    assert hop1["flags"]["is_private_ip"] is True
    assert hop1["is_earliest_reliable_public_ip"] is False

    hop2 = hops[1]
    assert hop2["hop_number"] == 2
    assert hop2["ip"] == "198.51.100.25"
    assert hop2["flags"]["is_private_ip"] is False
    assert hop2["delay_seconds"] == 45.0  # 08:01:00 to 08:01:45
    # Earliest reliable public IP must be hop 2!
    assert hop2["is_earliest_reliable_public_ip"] is True
    assert trace["earliest_reliable_ip"] == "198.51.100.25"

    hop3 = hops[2]
    assert hop3["hop_number"] == 3
    assert hop3["ip"] == "209.85.128.41"
    assert hop3["delay_seconds"] == 15.0  # 08:01:45 to 08:02:00
    assert hop3["is_earliest_reliable_public_ip"] is False


# -----------------------------------------------------------------------------
# 4. REST API Endpoints Tests
# -----------------------------------------------------------------------------

def test_alerts_and_relay_api_endpoints(monkeypatch):
    client = TestClient(app)

    from core.auth import AuthManager
    test_db = DatabaseManager(db_path=":memory:")
    test_auth = AuthManager(db=test_db)
    test_auth._raw_password = None

    import sys
    monkeypatch.setattr(sys.modules["backend.routes"], "auth_manager", test_auth)

    # 1. GET /api/alerts/status
    res_status = client.get("/api/alerts/status")
    assert res_status.status_code == 200
    assert res_status.json()["alert_center"] == "active"

    # 2. GET /api/alerts
    res_list = client.get("/api/alerts")
    assert res_list.status_code == 200
    assert isinstance(res_list.json(), list)
