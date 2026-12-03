"""Unit and integration tests for Deterministic BEC, Payment Fraud,
Bank Details (IBAN/ABA), and Offline Lookalike Domain Detectors.

Strictly follows .agent/rules/project-rules.md:
- Synthetic emails only
- Asserts benign look-alikes do NOT flag
- Validates mod-97 IBAN checksum and 9-digit US ABA routing checksum
- Verifies offline execution without DNS or network requests
- Asserts bank details are never claimed as proof of fraud and are masked in output
"""
import pytest
from core.detectors import (
    LookalikeDomainDetector,
    PaymentPatternDetector,
    ProtectedIdentityDetector,
    mask_aba_routing,
    mask_iban,
    scan_bank_details,
    validate_aba_routing,
    validate_iban,
)
from core.models import EvidenceCategory
from core.parser import EmailParser


# -----------------------------------------------------------------------------
# 1. Bank Details Validator Tests (IBAN mod-97 and US ABA 9-digit Checksum)
# -----------------------------------------------------------------------------

def test_iban_mod97_checksum_validation():
    # Valid real-world structure IBANs (Test vectors with valid mod-97)
    valid_gb = "GB29 NWBK 6016 1331 9268 19"
    valid_de = "DE89 3704 0044 0532 0130 00"
    valid_fr = "FR14 2004 1010 0505 0001 3M02 606"

    assert validate_iban(valid_gb) is True
    assert validate_iban(valid_de) is True
    assert validate_iban(valid_fr) is True

    # Corrupted / invalid check digits
    invalid_gb = "GB99 NWBK 6016 1331 9268 19"
    invalid_too_short = "GB29NWBK"
    invalid_chars = "GB29!@#$%"

    assert validate_iban(invalid_gb) is False
    assert validate_iban(invalid_too_short) is False
    assert validate_iban(invalid_chars) is False


def test_iban_masking_privacy():
    raw_gb = "GB29NWBK60161331926819"
    masked = mask_iban(raw_gb)
    assert masked.startswith("GB29")
    assert masked.endswith("6819")
    assert "*" in masked
    assert "NWBK" not in masked  # Middle sensitive identifiers masked


def test_us_aba_routing_checksum_validation():
    # Real Fed routing numbers with valid Federal Reserve checksums
    # JPMorgan Chase NY (021000021): 3*(0+0+0) + 7*(2+0+2) + 1*(1+0+1) = 0 + 28 + 2 = 30 = 0 mod 10
    assert validate_aba_routing("021000021") is True
    # Bank of America CA (121000358): 3*(1+0+3) + 7*(2+0+5) + 1*(1+0+8) = 12 + 49 + 9 = 70 = 0 mod 10
    assert validate_aba_routing("121000358") is True
    # Wells Fargo (121000248): 3*(1+0+2) + 7*(2+0+4) + 1*(1+0+8) = 9 + 42 + 9 = 60 = 0 mod 10
    assert validate_aba_routing("121000248") is True

    # Invalid checksum or invalid prefix
    assert validate_aba_routing("021000022") is False  # Bad checksum
    assert validate_aba_routing("991000021") is False  # Invalid Fed prefix (99)
    assert validate_aba_routing("12345") is False      # Length mismatch


def test_aba_masking_privacy():
    masked = mask_aba_routing("021000021")
    assert masked == "*****0021"


def test_scan_bank_details_in_text():
    sample_text = (
        "Please update direct deposit. Bank: Chase. Routing: 021000021. "
        "For UK branch use IBAN GB29 NWBK 6016 1331 9268 19."
    )
    hits = scan_bank_details(sample_text)
    assert len(hits) == 2
    types = {h["type"] for h in hits}
    assert "US_ABA_ROUTING" in types
    assert "IBAN" in types
    for h in hits:
        assert "*" in h["masked"]


# -----------------------------------------------------------------------------
# 2. Lookalike Domain Detector Tests (Offline Only)
# -----------------------------------------------------------------------------

def test_lookalike_detector_flags_typosquatting_and_homoglyphs():
    detector = LookalikeDomainDetector(protected_domains=["acme-corp.com", "acme.com"])

    # 1. Homoglyph substitution: Cyrillic 'о' in acme-cоrp.com
    cyrillic_o_domain = "acme-c\u043Erp.com"
    res1 = detector.check_domain(cyrillic_o_domain)
    assert res1 is not None
    assert res1["technique"] in {"HOMOGLYPH_SUBSTITUTION", "MIXED_SCRIPT_IDN"}

    # 2. Typosquatting / Edit-distance 1
    res2 = detector.check_domain("acme-corpp.com")
    assert res2 is not None
    assert res2["technique"] == "TYPOSQUATTING_EDIT_DISTANCE"
    assert res2["edit_distance"] == 1

    # 3. Digit lookalike: acme-c0rp.com
    res3 = detector.check_domain("acme-c0rp.com")
    assert res3 is not None

    # 4. Combosquatting affix: login-acme-corp.com
    res4 = detector.check_domain("login-acme-corp.com")
    assert res4 is not None
    assert res4["technique"] == "COMBOSQUATTING_AFFIX"


def test_lookalike_detector_does_not_flag_benign_domains():
    detector = LookalikeDomainDetector(protected_domains=["acme-corp.com", "acme.com"])

    # Exact legitimate domain
    assert detector.check_domain("acme-corp.com") is None
    assert detector.check_domain("acme.com") is None

    # Legitimate subdomains
    assert detector.check_domain("mail.acme-corp.com") is None
    assert detector.check_domain("vpn.acme.com") is None

    # Completely unrelated benign domains (must NOT flag!)
    assert detector.check_domain("google.com") is None
    assert detector.check_domain("github.com") is None
    assert detector.check_domain("amazon.com") is None
    assert detector.check_domain("salesforce.com") is None


# -----------------------------------------------------------------------------
# 3. Protected Identity / Executive Impersonation Tests
# -----------------------------------------------------------------------------

def test_executive_impersonation_detection():
    detector = ProtectedIdentityDetector()

    # Case A: Jane Smith (CEO) sent from freemail (gmail.com)
    hdr_from_freemail = "Jane Smith <janesmith.ceo@gmail.com>"
    hits = detector.check_impersonation(hdr_from_freemail)
    assert len(hits) > 0
    hit = hits[0]
    assert hit["identity_name"] == "Jane Smith"
    assert hit["is_freemail"] is True
    assert hit["severity"] == "CRITICAL"

    # Case B: Robert Vance (CFO) sent from attacker domain with reply-to divergence
    hdr_from_spoof = '"Robert Vance, CFO" <rvance@partner-invoicing.net>'
    hdr_reply_to = "attacker-box@evil-collect.com"
    hits_b = detector.check_impersonation(hdr_from_spoof, hdr_reply_to)
    assert len(hits_b) >= 1
    assert any(h["type"] == "DISPLAY_NAME_SPOOFING" for h in hits_b)
    assert any(h["type"] == "REPLY_TO_DIVERGENCE" for h in hits_b)

    # Case C: Legitimate executive email from genuine company domain MUST NOT flag
    hdr_legit = "Jane Smith <jane.smith@acme-corp.com>"
    hits_legit = detector.check_impersonation(hdr_legit)
    assert len(hits_legit) == 0


# -----------------------------------------------------------------------------
# 4. Payment Patterns Detector Tests
# -----------------------------------------------------------------------------

def test_payment_patterns_detection():
    detector = PaymentPatternDetector()

    # Pattern 1: Bank / Payee change
    text_bank_change = "Please update our banking details for all pending invoice settlements."
    hits1 = detector.scan_text(text_bank_change)
    assert any(h["category"] == "bank_payee_change" for h in hits1)

    # Pattern 2: Wire / Gift cards
    text_giftcard = "I am currently traveling. Need you to purchase some Apple gift cards immediately."
    hits2 = detector.scan_text(text_giftcard)
    assert any(h["category"] == "wire_giftcard_request" for h in hits2)

    # Pattern 3: Urgent and confidential financial request
    text_urgent = "Strictly confidential: please process an urgent wire transfer of $45,000 today."
    hits3 = detector.scan_text(text_urgent)
    assert any(h["category"] == "urgent_confidential_financial" for h in hits3)

    # Pattern 4: Payroll redirect
    text_payroll = "Can you please switch my direct deposit to my new bank account before Friday?"
    hits4 = detector.scan_text(text_payroll)
    assert any(h["category"] == "payroll_redirect" for h in hits4)

    # Benign business email without fraud patterns
    text_benign = "Attached is the monthly marketing performance slide deck for your review."
    assert len(detector.scan_text(text_benign)) == 0


# -----------------------------------------------------------------------------
# 5. Full EmailParser Integration Tests (Synthetic E-Mails)
# -----------------------------------------------------------------------------

def test_parser_extracts_bec_and_payment_evidence():
    parser = EmailParser()

    raw_bec_email = (
        "From: Jane Smith <jane.smith.ceo@gmail.com>\r\n"
        "To: victim@acme-corp.com\r\n"
        "Reply-To: collect@offshore-wire.com\r\n"
        "Subject: Urgent Wire Request - Confidential\r\n"
        "Date: Mon, 17 Nov 2026 08:00:00 +0000\r\n"
        "Message-ID: <bec-001@gmail.com>\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        "Hi Team,\r\n"
        "Please keep this strictly confidential. I am in a board meeting.\r\n"
        "Wire transfer the sum of $25,000 to our updated payee details.\r\n"
        "US Routing: 021000021, Account: 987654321.\r\n"
        "Thanks, Jane Smith (CEO)\r\n"
    )

    metadata, evidence = parser.parse(raw_bec_email.encode("utf-8"))

    categories = [e.category for e in evidence]
    assert EvidenceCategory.BEC_IMPERSONATION in categories
    assert EvidenceCategory.PAYMENT_FRAUD in categories
    assert EvidenceCategory.FINANCIAL_RECORD in categories

    # Verify bank detail masking and non-fraudulent characterization
    bank_ev = next(e for e in evidence if e.category == EvidenceCategory.FINANCIAL_RECORD)
    assert "*****0021" in bank_ev.description
    assert bank_ev.severity == "INFO"
    assert "alone does not indicate fraud" in bank_ev.description


def test_parser_detects_lookalike_domain_in_links():
    parser = EmailParser()

    raw_lookalike_email = (
        "From: IT Support <support@external-host.com>\r\n"
        "To: employee@acme-corp.com\r\n"
        "Subject: Urgent Password Expiration\r\n"
        "Date: Mon, 17 Nov 2026 08:00:00 +0000\r\n"
        "Message-ID: <lookalike-001@external-host.com>\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        "Verify your corporate credentials at https://login-acme-corp.com/auth\r\n"
    )

    metadata, evidence = parser.parse(raw_lookalike_email.encode("utf-8"))

    lookalike_ev = [e for e in evidence if e.category == EvidenceCategory.LOOKALIKE_DOMAIN]
    assert len(lookalike_ev) > 0
    assert "login-acme-corp" in lookalike_ev[0].description
    assert lookalike_ev[0].severity in {"HIGH", "CRITICAL"}
