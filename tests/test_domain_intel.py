"""Unit and integration tests for Optional Domain Intelligence (OFF by default).

Strictly follows .agent/rules/project-rules.md:
- Setting ENABLE_DOMAIN_INTEL=false by default
- Tests that nothing is resolved when flag is off
- When on, requires explicit disclosure confirmation
- Allowed: DNS A/AAAA/MX/TXT and RDAP lookups
- Forbidden: Never connects to target domain via HTTP/HTTPS/SMTP
- Bounded: Max 5 domains, timeouts, flags private/reserved IPs and never geolocates them
- Separate timestamped evidence with provenance: 'queried at <UTC>, results may change'
"""
import pytest
from fastapi.testclient import TestClient

from backend.app import app
from core.database import DatabaseManager
from core.domain_intel import (
    DEFAULT_RDAP_BASE_URL,
    DISCLOSURE_TEXT,
    DomainIntelService,
    is_domain_intel_enabled,
    is_private_or_reserved_ip,
)
from core.models import EvidenceCategory


# -----------------------------------------------------------------------------
# 1. Private and Reserved IP Detection
# -----------------------------------------------------------------------------

def test_private_and_reserved_ip_detection():
    # RFC 1918 Private IPs
    assert is_private_or_reserved_ip("10.0.0.1") is True
    assert is_private_or_reserved_ip("172.16.50.1") is True
    assert is_private_or_reserved_ip("192.168.1.100") is True

    # Loopback and link-local
    assert is_private_or_reserved_ip("127.0.0.1") is True
    assert is_private_or_reserved_ip("169.254.10.20") is True

    # Public routable IPs (must be False)
    assert is_private_or_reserved_ip("8.8.8.8") is False
    assert is_private_or_reserved_ip("104.244.42.1") is False
    assert is_private_or_reserved_ip("93.184.216.34") is False


# -----------------------------------------------------------------------------
# 2. Disabled by Default & Status Verification
# -----------------------------------------------------------------------------

def test_domain_intel_disabled_by_default(monkeypatch):
    monkeypatch.delenv("ENABLE_DOMAIN_INTEL", raising=False)
    assert is_domain_intel_enabled() is False

    service = DomainIntelService()
    status = service.get_status()
    assert status["enabled"] is False
    assert "DISABLED by default" in status["policy"]
    assert "Active DNS requests reach authoritative nameservers" in status["policy"]


@pytest.mark.asyncio
async def test_enrich_fails_when_flag_off(monkeypatch):
    monkeypatch.setenv("ENABLE_DOMAIN_INTEL", "false")
    service = DomainIntelService()

    with pytest.raises(PermissionError) as exc_info:
        await service.enrich_investigation_domains(["malicious.com"])

    assert "ENABLE_DOMAIN_INTEL=false" in str(exc_info.value)


# -----------------------------------------------------------------------------
# 3. Mocked DNS & RDAP Resolution When Enabled
# -----------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_domain_enrichment_mocked_dns_and_rdap(monkeypatch):
    monkeypatch.setenv("ENABLE_DOMAIN_INTEL", "true")
    assert is_domain_intel_enabled() is True

    # Mock DNS resolver (no live queries)
    def mock_dns(domain: str):
        if domain == "private-evasion.net":
            return {
                "a_records": ["10.0.0.5"],
                "has_private_ip": True,
                "private_ips": ["10.0.0.5"],
            }
        return {
            "a_records": ["93.184.216.34"],
            "has_private_ip": False,
            "private_ips": [],
        }

    # Mock RDAP fetcher (no live queries)
    def mock_rdap(domain: str):
        return {
            "handle": f"HANDLE-{domain}",
            "registration_date": "2024-01-15T12:00:00Z",
            "registrar": "Example Registrar LLC",
            "status": ["active"],
        }

    service = DomainIntelService(
        dns_resolver=mock_dns,
        rdap_fetcher=mock_rdap,
    )

    # Test 1: Public domain enrichment
    evidence_list = await service.enrich_investigation_domains(["phish-target.com"])
    assert len(evidence_list) == 1
    ev = evidence_list[0]
    assert ev.category == EvidenceCategory.DOMAIN_INTELLIGENCE
    assert ev.severity == "INFO"
    assert "queried at" in ev.description
    assert "results may change" in ev.description
    assert "phish-target[.]com" in ev.description
    assert "93[.]184[.]216[.]34" in ev.description
    assert "Example Registrar LLC" in str(ev.raw_data)

    # Test 2: Private/Reserved IP domain (must be flagged HIGH and marked never geolocated)
    ev_priv_list = await service.enrich_investigation_domains(["private-evasion.net"])
    assert len(ev_priv_list) == 1
    ev_priv = ev_priv_list[0]
    assert ev_priv.severity == "HIGH"
    assert "Resolves to private/reserved address: 10.0.0.5" in ev_priv.description
    assert "Never geolocated" in ev_priv.description


@pytest.mark.asyncio
async def test_domain_enrichment_caps_at_max_domains(monkeypatch):
    monkeypatch.setenv("ENABLE_DOMAIN_INTEL", "true")

    def mock_dns(domain: str):
        return {"a_records": ["1.1.1.1"], "has_private_ip": False, "private_ips": []}

    def mock_rdap(domain: str):
        return {"handle": "H1"}

    service = DomainIntelService(dns_resolver=mock_dns, rdap_fetcher=mock_rdap)

    # Pass 10 domains
    domains = [f"domain{i}.com" for i in range(10)]
    evidence_list = await service.enrich_investigation_domains(domains)

    # Must be bounded to at most MAX_DOMAINS_PER_RUN (5)
    assert len(evidence_list) == 5


# -----------------------------------------------------------------------------
# 4. REST API Endpoint Tests
# -----------------------------------------------------------------------------

def test_api_domain_intel_endpoints(monkeypatch):
    client = TestClient(app)

    from core.auth import AuthManager
    test_db = DatabaseManager(db_path=":memory:")
    test_auth = AuthManager(db=test_db)
    test_auth._raw_password = None

    import sys
    monkeypatch.setattr(sys.modules["backend.routes"], "auth_manager", test_auth)

    # 1. GET /api/domain-intel/status
    monkeypatch.delenv("ENABLE_DOMAIN_INTEL", raising=False)
    res_status = client.get("/api/domain-intel/status")
    assert res_status.status_code == 200
    assert res_status.json()["enabled"] is False

    # 2. POST /api/investigations/{id}/enrich-domains when flag is OFF -> 403 Forbidden
    res_enrich_off = client.post("/api/investigations/INV-001/enrich-domains", json={"confirm_disclosure": True})
    assert res_enrich_off.status_code == 403
    assert "ENABLE_DOMAIN_INTEL=false" in res_enrich_off.json()["detail"]

    # 3. POST /api/investigations/{id}/enrich-domains without confirmation -> 400 Bad Request
    monkeypatch.setenv("ENABLE_DOMAIN_INTEL", "true")
    res_no_confirm = client.post("/api/investigations/INV-001/enrich-domains", json={"confirm_disclosure": False})
    assert res_no_confirm.status_code == 400
    assert "Explicit disclosure confirmation required" in res_no_confirm.json()["detail"]
    assert res_no_confirm.json()["request_id"].startswith("REQ-")


# -----------------------------------------------------------------------------
# 5. Structured Statuses, Overall States, Privacy & Error Handling Tests
# -----------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_all_eight_domain_lookup_statuses_and_overall_states(monkeypatch):
    """Cover every DomainLookupStatus with mocks on synthetic example domains."""
    from core.domain_intel import DomainLookupStatus, DomainEnrichmentOverallState

    monkeypatch.setenv("ENABLE_DOMAIN_INTEL", "true")

    def mock_dns(domain: str):
        mapping = {
            "ok.example.com": {
                "status": DomainLookupStatus.OK,
                "reason": "DNS records retrieved successfully",
                "a_records": ["93.184.216.34"],
                "aaaa_records": [],
                "mx_records": ["mail.example.com"],
                "txt_records": ["v=spf1 -all"],
                "has_private_ip": False,
                "private_ips": [],
            },
            "nxdomain.example.com": {
                "status": DomainLookupStatus.NXDOMAIN,
                "reason": "Domain does not exist in authoritative DNS (NXDOMAIN)",
                "a_records": [],
                "aaaa_records": [],
                "mx_records": [],
                "txt_records": [],
                "has_private_ip": False,
                "private_ips": [],
            },
            "norecords.example.com": {
                "status": DomainLookupStatus.NO_RECORDS,
                "reason": "Domain exists but has no DNS records",
                "a_records": [],
                "aaaa_records": [],
                "mx_records": [],
                "txt_records": [],
                "has_private_ip": False,
                "private_ips": [],
            },
            "timeout.example.com": {
                "status": DomainLookupStatus.TIMEOUT,
                "reason": "Timed out after 5.0 seconds",
                "a_records": [],
                "aaaa_records": [],
                "mx_records": [],
                "txt_records": [],
                "has_private_ip": False,
                "private_ips": [],
            },
            "unavailable.example.com": {
                "status": DomainLookupStatus.RESOLVER_UNAVAILABLE,
                "reason": "DNS resolver unavailable: check your network connection",
                "a_records": [],
                "aaaa_records": [],
                "mx_records": [],
                "txt_records": [],
                "has_private_ip": False,
                "private_ips": [],
            },
            "rdapdown.example.com": {
                "status": DomainLookupStatus.OK,
                "reason": "DNS records retrieved successfully",
                "a_records": ["93.184.216.34"],
                "aaaa_records": [],
                "mx_records": [],
                "txt_records": [],
                "has_private_ip": False,
                "private_ips": [],
            },
            "private.example.com": {
                "status": DomainLookupStatus.BLOCKED_PRIVATE_ADDRESS,
                "reason": "Domain resolved to private or reserved IP address (127.0.0.1). Never geolocated.",
                "a_records": ["127.0.0.1"],
                "aaaa_records": [],
                "mx_records": [],
                "txt_records": [],
                "has_private_ip": True,
                "private_ips": ["127.0.0.1"],
            },
            "error.example.com": {
                "status": DomainLookupStatus.ERROR,
                "reason": "Unexpected DNS query error",
                "a_records": [],
                "aaaa_records": [],
                "mx_records": [],
                "txt_records": [],
                "has_private_ip": False,
                "private_ips": [],
            },
        }
        return mapping[domain]

    def mock_rdap(domain: str):
        if domain == "rdapdown.example.com":
            return {
                "status": DomainLookupStatus.RDAP_UNAVAILABLE,
                "error": "RDAP registry unavailable: check your network connection",
            }
        return {"status": DomainLookupStatus.OK, "registrar": "Example Registrar", "registration_date": "2020-01-01T00:00:00Z"}

    service = DomainIntelService(dns_resolver=mock_dns, rdap_fetcher=mock_rdap)

    # 1. Verify each individual status
    expected_statuses = [
        ("ok.example.com", DomainLookupStatus.OK),
        ("nxdomain.example.com", DomainLookupStatus.NXDOMAIN),
        ("norecords.example.com", DomainLookupStatus.NO_RECORDS),
        ("timeout.example.com", DomainLookupStatus.TIMEOUT),
        ("unavailable.example.com", DomainLookupStatus.RESOLVER_UNAVAILABLE),
        ("rdapdown.example.com", DomainLookupStatus.RDAP_UNAVAILABLE),
        ("private.example.com", DomainLookupStatus.BLOCKED_PRIVATE_ADDRESS),
        ("error.example.com", DomainLookupStatus.ERROR),
    ]
    for dom, expected in expected_statuses:
        res = await service.enrich_domain(dom)
        assert res.status == expected, f"Expected {expected} for {dom}, got {res.status}"
        assert res.queried_at_utc
        assert res.reason

    # 2. NXDOMAIN & NO_RECORDS are valid findings -> overall state MUST be DONE, not FAILED
    summary_valid, ev_valid = await service.enrich_investigation_domains_with_summary(
        domains=["nxdomain.example.com", "norecords.example.com"],
        investigation_id="INV-TEST-1",
        request_id="REQ-TEST0001",
    )
    assert summary_valid.state == DomainEnrichmentOverallState.DONE
    assert len(ev_valid) == 2
    assert any("NXDOMAIN" in e.description for e in ev_valid)
    assert any("No DNS" in e.description for e in ev_valid)

    # 3. Mix of valid findings + infrastructure failures -> overall state MUST be PARTIAL
    summary_partial, ev_partial = await service.enrich_investigation_domains_with_summary(
        domains=["ok.example.com", "timeout.example.com"],
        investigation_id="INV-TEST-2",
        request_id="REQ-TEST0002",
    )
    assert summary_partial.state == DomainEnrichmentOverallState.PARTIAL
    assert len(ev_partial) == 1

    # 4. Only infrastructure failures -> overall state MUST be FAILED
    summary_failed, ev_failed = await service.enrich_investigation_domains_with_summary(
        domains=["timeout.example.com", "unavailable.example.com"],
        investigation_id="INV-TEST-3",
        request_id="REQ-TEST0003",
    )
    assert summary_failed.state == DomainEnrichmentOverallState.FAILED
    assert len(ev_failed) == 0


@pytest.mark.asyncio
async def test_private_address_flagged_and_never_geolocated(monkeypatch):
    """Ensure private-address DNS resolutions are flagged HIGH and never touch GeoIP."""
    from core.domain_intel import DomainLookupStatus
    from core.geoip import geoip_manager

    monkeypatch.setenv("ENABLE_DOMAIN_INTEL", "true")

    geoip_called = False
    def fail_if_geolocated(*args, **kwargs):
        nonlocal geoip_called
        geoip_called = True
        raise AssertionError("GeoIP must NEVER be called for private addresses")

    monkeypatch.setattr(geoip_manager, "lookup_ip", fail_if_geolocated)

    service = DomainIntelService(
        dns_resolver=lambda d: {
            "status": DomainLookupStatus.BLOCKED_PRIVATE_ADDRESS,
            "reason": "Domain resolved to private or reserved IP address (192.168.1.50). Never geolocated.",
            "a_records": ["192.168.1.50"],
            "has_private_ip": True,
            "private_ips": ["192.168.1.50"],
        },
        rdap_fetcher=lambda d: {"status": DomainLookupStatus.OK},
    )

    summary, evidence = await service.enrich_investigation_domains_with_summary(
        domains=["internal.example.com"],
        investigation_id="INV-PRIV",
        request_id="REQ-PRIV0001",
    )
    assert summary.results[0].status == DomainLookupStatus.BLOCKED_PRIVATE_ADDRESS
    assert len(evidence) == 1
    assert evidence[0].severity == "HIGH"
    assert "Never geolocated" in evidence[0].description
    assert geoip_called is False


@pytest.mark.asyncio
async def test_nothing_queried_when_disabled(monkeypatch):
    """When ENABLE_DOMAIN_INTEL=false, neither DNS nor RDAP resolver is ever invoked."""
    monkeypatch.setenv("ENABLE_DOMAIN_INTEL", "false")
    calls = {"dns": 0, "rdap": 0}

    def counting_dns(domain: str):
        calls["dns"] += 1
        return {}

    def counting_rdap(domain: str):
        calls["rdap"] += 1
        return {}

    service = DomainIntelService(dns_resolver=counting_dns, rdap_fetcher=counting_rdap)
    with pytest.raises(PermissionError):
        await service.enrich_investigation_domains_with_summary(
            domains=["example.com"],
            investigation_id="INV-OFF",
            request_id="REQ-OFF00001",
        )
    assert calls["dns"] == 0
    assert calls["rdap"] == 0


def test_missing_dnspython_reports_resolver_unavailable(monkeypatch):
    """When dnspython is not importable, _resolve_dns_sync returns RESOLVER_UNAVAILABLE with docs guidance."""
    import builtins
    from core.domain_intel import DomainLookupStatus

    real_import = builtins.__import__
    def fake_import(name, *args, **kwargs):
        if name.startswith("dns"):
            raise ImportError("No module named 'dns'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)

    service = DomainIntelService()
    res = service._resolve_dns_sync("example.com")
    assert res["status"] == DomainLookupStatus.RESOLVER_UNAVAILABLE
    assert "docs/DOMAIN_INTEL.md" in res["reason"]


def test_api_enrichment_server_error_logging_and_safe_response(monkeypatch, caplog):
    """Verify 500 error logs exc type, route, inv_id with NO email content / domain lists and NO stack trace in response."""
    import logging
    import sys
    from core.audit import InvestigationAuditStore
    from core.auth import AuthManager
    from core.state import InvestigationState
    from core.domain_intel import domain_intel_service

    client = TestClient(app)
    test_db = DatabaseManager(db_path=":memory:")
    test_auth = AuthManager(db=test_db)
    test_auth._raw_password = None
    test_store = InvestigationAuditStore(db=test_db)

    state = InvestigationState(
        investigation_id="INV-ERRTEST",
        email_sha256="a" * 64,
        parsed_metadata={"from": "victim@secret-domain.example.com", "body_plain": "CONFIDENTIAL_BODY_TOKEN"},
    )
    state.update_hash()
    test_store.store(state)

    monkeypatch.setenv("ENABLE_DOMAIN_INTEL", "true")
    monkeypatch.setattr(sys.modules["backend.routes"], "auth_manager", test_auth)
    monkeypatch.setattr(sys.modules["backend.routes"], "audit_store", test_store)

    async def boom(*args, **kwargs):
        raise RuntimeError("Simulated internal boom mentioning secret-domain.example.com")

    monkeypatch.setattr(domain_intel_service, "enrich_investigation_domains_with_summary", boom)

    with caplog.at_level(logging.ERROR, logger="email_threat_platform.routes"):
        res = client.post("/api/investigations/INV-ERRTEST/enrich-domains", json={"confirm_disclosure": True})

    assert res.status_code == 500
    body = res.json()
    assert body["error_code"] == "DOMAIN_ENRICHMENT_ERROR"
    assert body["request_id"].startswith("REQ-")
    assert "Traceback" not in str(body)
    assert "CONFIDENTIAL_BODY_TOKEN" not in str(body)
    assert "secret-domain.example.com" not in str(body)

    # Check server logs
    log_text = caplog.text
    assert body["request_id"] in log_text
    assert "INV-ERRTEST" in log_text
    assert "RuntimeError" in log_text
    assert "/api/investigations/INV-ERRTEST/enrich-domains" in log_text
    assert "CONFIDENTIAL_BODY_TOKEN" not in log_text
    assert "secret-domain.example.com" not in log_text


def test_api_enrichment_success_and_nxdomain_flow(monkeypatch):
    """End-to-end API test verifying structured response, state persistence, and NXDOMAIN as a valid result."""
    import sys
    from core.audit import InvestigationAuditStore
    from core.auth import AuthManager
    from core.state import InvestigationState
    from core.domain_intel import DomainLookupStatus, domain_intel_service

    client = TestClient(app)
    test_db = DatabaseManager(db_path=":memory:")
    test_auth = AuthManager(db=test_db)
    test_auth._raw_password = None
    test_store = InvestigationAuditStore(db=test_db)

    state = InvestigationState(
        investigation_id="INV-NXTEST",
        email_sha256="b" * 64,
        parsed_metadata={"from": "sender@nonexistent.example.com"},
    )
    state.update_hash()
    test_store.store(state)

    monkeypatch.setenv("ENABLE_DOMAIN_INTEL", "true")
    monkeypatch.setattr(sys.modules["backend.routes"], "auth_manager", test_auth)
    monkeypatch.setattr(sys.modules["backend.routes"], "audit_store", test_store)

    domain_intel_service.set_mock_handlers(
        dns_resolver=lambda d: {
            "status": DomainLookupStatus.NXDOMAIN,
            "reason": "Domain does not exist in authoritative DNS (NXDOMAIN)",
            "a_records": [],
            "aaaa_records": [],
            "mx_records": [],
            "txt_records": [],
            "has_private_ip": False,
            "private_ips": [],
        },
        rdap_fetcher=lambda d: {"status": "NOT_FOUND"},
    )
    try:
        res = client.post("/api/investigations/INV-NXTEST/enrich-domains", json={"confirm_disclosure": True})
        assert res.status_code == 200
        body = res.json()
        assert body["state"] == "DONE"
        assert body["request_id"].startswith("REQ-")
        assert body["enriched_evidence_count"] == 1
        assert body["results"][0]["status"] == "NXDOMAIN"
        assert body["results"][0]["domain"] == "nonexistent.example.com"

        # Verify persisted in store with valid integrity hash
        updated = test_store.get("INV-NXTEST")
        assert updated is not None
        assert len(updated.evidence) == 1
        assert updated.evidence[0].category == EvidenceCategory.DOMAIN_INTELLIGENCE
        assert "NXDOMAIN" in updated.evidence[0].description
    finally:
        domain_intel_service.set_mock_handlers(None, None)

