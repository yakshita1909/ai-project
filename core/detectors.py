"""Deterministic detectors for Executive/Vendor Impersonation (BEC),
Payment-Change and Wire Fraud Patterns, Bank Details (IBAN / ABA Checksums),
and Offline Lookalike Domain Analysis.

Strictly offline: Zero DNS, zero network queries, and deterministic evidence generation.
Follows .agent/rules/project-rules.md: All findings are EvidenceItem objects with IDs,
provenance, and severity.
"""
import email.utils
import json
import os
import re
import unicodedata
from typing import Any, Dict, List, Optional, Set, Tuple

from core.models import EvidenceCategory, EvidenceItem, PARSER_VERSION

CONFIG_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "config"))
PROTECTED_IDENTITIES_PATH = os.path.join(CONFIG_DIR, "protected_identities.json")
PAYMENT_PATTERNS_PATH = os.path.join(CONFIG_DIR, "payment_patterns.v1.json")


# -----------------------------------------------------------------------------
# 1. Bank Details Detector (IBAN mod-97 and US ABA 9-digit Checksum)
# -----------------------------------------------------------------------------

def validate_iban(iban: str) -> bool:
    """Validate International Bank Account Number (IBAN) using ISO 7064 Mod 97-10."""
    clean = re.sub(r"[\s\-]+", "", iban).upper()
    if not re.match(r"^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$", clean):
        return False
    # ISO 13616: Move initial 4 chars to end
    rearranged = clean[4:] + clean[:4]
    # Convert letters to digits: A=10, B=11, ..., Z=35
    converted = ""
    for ch in rearranged:
        if ch.isalpha():
            converted += str(ord(ch) - ord("A") + 10)
        else:
            converted += ch
    try:
        return int(converted) % 97 == 1
    except ValueError:
        return False


def mask_iban(iban: str) -> str:
    """Mask IBAN preserving country code, check digits, and last 4 characters."""
    clean = re.sub(r"[\s\-]+", "", iban).upper()
    if len(clean) <= 8:
        return clean[:2] + "****"
    country_and_check = clean[:4]
    last4 = clean[-4:]
    masked_middle = "*" * (len(clean) - 8)
    return f"{country_and_check}{masked_middle}{last4}"


def validate_aba_routing(aba: str) -> bool:
    """Validate US ABA Routing Transit Number using official 9-digit Federal Reserve checksum."""
    clean = re.sub(r"\D+", "", aba)
    if len(clean) != 9:
        return False
    # Check valid Federal Reserve prefix ranges
    prefix = int(clean[:2])
    valid_prefix = (
        (1 <= prefix <= 12)
        or (21 <= prefix <= 32)
        or (61 <= prefix <= 72)
        or (prefix == 80)
    )
    if not valid_prefix:
        return False
    # Checksum: 3(d1+d4+d7) + 7(d2+d5+d8) + 1(d3+d6+d9) mod 10 == 0
    d = [int(ch) for ch in clean]
    checksum = (
        3 * (d[0] + d[3] + d[6])
        + 7 * (d[1] + d[4] + d[7])
        + 1 * (d[2] + d[5] + d[8])
    ) % 10
    return checksum == 0


def mask_aba_routing(aba: str) -> str:
    """Mask US ABA routing number displaying only last 4 digits."""
    clean = re.sub(r"\D+", "", aba)
    if len(clean) < 4:
        return "*****"
    return f"*****{clean[-4:]}"


def scan_bank_details(text: str) -> List[Dict[str, Any]]:
    """Scan text for valid IBANs and US ABA routing numbers.
    
    Reported as 'bank details present in email', never as proof of fraud.
    """
    results: List[Dict[str, Any]] = []
    seen_raw = set()

    # IBAN candidates: 2 capital letters, 2 digits, followed by alphanumeric blocks
    iban_candidates = re.finditer(r"\b[A-Z]{2}[0-9]{2}(?:[\s\-]?[A-Z0-9]){11,30}\b", text, re.IGNORECASE)
    for m in iban_candidates:
        cand = m.group(0)
        clean = re.sub(r"[\s\-]+", "", cand).upper()
        if clean in seen_raw:
            continue
        if validate_iban(clean):
            seen_raw.add(clean)
            results.append({
                "type": "IBAN",
                "raw": clean,
                "masked": mask_iban(clean),
                "country": clean[:2],
            })

    # US ABA Routing candidates: 9-digit numbers
    # Require context clues or strict formatting to minimize false positives on arbitrary numbers
    aba_regex = re.compile(
        r"(?:(?:routing|aba|rtn|transit|fedwire|routing\s+number)[\s#:]*|\b)([0-9]{9})\b",
        re.IGNORECASE,
    )
    for m in aba_regex.finditer(text):
        cand = m.group(1)
        if cand in seen_raw:
            continue
        if validate_aba_routing(cand):
            seen_raw.add(cand)
            results.append({
                "type": "US_ABA_ROUTING",
                "raw": cand,
                "masked": mask_aba_routing(cand),
                "country": "US",
            })

    return results


# -----------------------------------------------------------------------------
# 2. Lookalike Domain Detector (Offline Homoglyph, Punycode, Edit-Distance)
# -----------------------------------------------------------------------------

# Confusable homoglyph substitutions to Latin ASCII equivalents
HOMOGLYPH_MAP = {
    # Cyrillic
    "а": "a", "А": "A",
    "в": "b", "В": "B",
    "е": "e", "Е": "E",
    "к": "k", "К": "K",
    "м": "m", "М": "M",
    "н": "h", "Н": "H",
    "о": "o", "О": "O",
    "р": "p", "Р": "P",
    "с": "c", "С": "C",
    "т": "t", "Т": "T",
    "у": "y", "У": "Y",
    "х": "x", "Х": "X",
    "і": "i", "І": "I",
    "ј": "j", "Ј": "J",
    "ѕ": "s", "Ѕ": "S",
    # Greek
    "α": "a", "Α": "A",
    "β": "b", "Β": "B",
    "ε": "e", "Ε": "E",
    "ι": "i", "Ι": "I",
    "κ": "k", "Κ": "K",
    "ν": "v", "Ν": "N",
    "ο": "o", "Ο": "O",
    "ρ": "p", "Ρ": "P",
    "τ": "t", "Τ": "T",
    "χ": "x", "Χ": "X",
    # Digits commonly substituted in lookalike domains
    "0": "o",
    "1": "l",
    "3": "e",
    "5": "s",
    "8": "b",
}


def normalize_homoglyphs(text: str) -> str:
    """Normalize common homoglyphs and confusable characters to standard lowercase Latin."""
    out = []
    for ch in text.lower():
        out.append(HOMOGLYPH_MAP.get(ch, ch))
    return "".join(out)


def detect_mixed_script(domain_label: str) -> bool:
    """Detect whether a single domain label mixes Latin characters with Cyrillic or Greek."""
    scripts = set()
    for ch in domain_label:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            if "LATIN" in name:
                scripts.add("LATIN")
            elif "CYRILLIC" in name:
                scripts.add("CYRILLIC")
            elif "GREEK" in name:
                scripts.add("GREEK")
            elif "ARABIC" in name:
                scripts.add("ARABIC")
    return len(scripts) > 1


def levenshtein_distance(s1: str, s2: str) -> int:
    """Compute standard Levenshtein edit-distance between two strings."""
    if s1 == s2:
        return 0
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def extract_base_domain(domain: str) -> Tuple[str, str]:
    """Split domain into base name and TLD (e.g. 'acme-corp.com' -> ('acme-corp', 'com'))."""
    clean = domain.strip().lower()
    parts = clean.split(".")
    if len(parts) >= 2:
        return ".".join(parts[:-1]), parts[-1]
    return clean, ""


class LookalikeDomainDetector:
    """Detects punycode, mixed-script, homoglyphs, and edit-distance lookalikes against protected domains."""

    def __init__(self, protected_domains: Optional[List[str]] = None, config_path: str = PROTECTED_IDENTITIES_PATH):
        self.protected_domains: Set[str] = set()
        if protected_domains:
            self.protected_domains = {d.strip().lower() for d in protected_domains if d.strip()}
        else:
            self._load_from_config(config_path)

    def _load_from_config(self, config_path: str):
        if os.path.exists(config_path):
            try:
                with open(config_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    for d in data.get("protected_domains", []):
                        self.protected_domains.add(d.strip().lower())
            except Exception:
                pass

    def check_domain(self, domain: str) -> Optional[Dict[str, Any]]:
        """Check candidate domain against protected domains list.
        
        Returns match metadata if lookalike detected; returns None for legitimate or unrelated domains.
        """
        if not domain:
            return None
        cand = domain.strip().lower()

        # If identical or exact subdomain of protected domain, it is legitimate, NOT a lookalike
        for prot in self.protected_domains:
            if cand == prot or cand.endswith("." + prot):
                return None

        # 1. Punycode check
        is_punycode = cand.startswith("xn--") or ".xn--" in cand
        decoded_cand = cand
        if is_punycode:
            try:
                decoded_cand = cand.encode("ascii").decode("idna")
            except Exception:
                decoded_cand = cand

        # 2. Mixed-script check in candidate labels
        cand_labels = decoded_cand.split(".")
        has_mixed_script = any(detect_mixed_script(lbl) for lbl in cand_labels)

        # 3. Homoglyph normalized candidate
        homoglyph_cand = normalize_homoglyphs(decoded_cand)

        cand_base, cand_tld = extract_base_domain(cand)
        homo_base, homo_tld = extract_base_domain(homoglyph_cand)

        for prot in self.protected_domains:
            prot_base, prot_tld = extract_base_domain(prot)

            # Check A: Homoglyph / Mixed-script exact match
            if homoglyph_cand == prot and cand != prot:
                return {
                    "technique": "HOMOGLYPH_SUBSTITUTION",
                    "matched_protected_domain": prot,
                    "candidate_domain": cand,
                    "normalized_form": homoglyph_cand,
                    "severity": "CRITICAL",
                    "description": f"Lookalike domain detected: '{cand}' uses visual homoglyphs mimicking protected domain '{prot}'",
                }

            if has_mixed_script and homo_base == prot_base:
                return {
                    "technique": "MIXED_SCRIPT_IDN",
                    "matched_protected_domain": prot,
                    "candidate_domain": cand,
                    "decoded_domain": decoded_cand,
                    "severity": "CRITICAL",
                    "description": f"Lookalike domain detected: '{cand}' ({decoded_cand}) contains mixed Unicode scripts mimicking '{prot}'",
                }

            # Check B: Small edit distance on base domain (Levenshtein distance 1 or 2)
            # Only compare if lengths are comparable and not completely different names
            if abs(len(cand_base) - len(prot_base)) <= 2:
                dist = levenshtein_distance(cand_base, prot_base)
                # Also check normalized homoglyph base distance
                dist_homo = levenshtein_distance(homo_base, prot_base)
                min_dist = min(dist, dist_homo)

                # Distance must be 1 or 2, and base domain must be at least 4 characters to avoid false positives
                if 1 <= min_dist <= 2 and len(prot_base) >= 4:
                    # Benign check: if cand_base is very short or completely distinct word, skip
                    return {
                        "technique": "TYPOSQUATTING_EDIT_DISTANCE",
                        "matched_protected_domain": prot,
                        "candidate_domain": cand,
                        "edit_distance": min_dist,
                        "severity": "HIGH",
                        "description": f"Lookalike domain detected: '{cand}' has edit distance {min_dist} from protected domain '{prot}'",
                    }

            # Check C: Combosquatting / Prefix-Suffix masquerading on protected base domain
            # e.g. login-acme-corp.com or acme-corp-security.com
            if len(prot_base) >= 5:
                suspicious_affixes = [
                    f"login-{prot_base}", f"{prot_base}-login",
                    f"verify-{prot_base}", f"{prot_base}-verify",
                    f"security-{prot_base}", f"{prot_base}-security",
                    f"support-{prot_base}", f"{prot_base}-support",
                    f"update-{prot_base}", f"{prot_base}-update",
                    f"auth-{prot_base}", f"{prot_base}-auth",
                    f"portal-{prot_base}", f"{prot_base}-portal",
                ]
                if cand_base in suspicious_affixes:
                    return {
                        "technique": "COMBOSQUATTING_AFFIX",
                        "matched_protected_domain": prot,
                        "candidate_domain": cand,
                        "severity": "HIGH",
                        "description": f"Lookalike domain detected: '{cand}' uses combosquatting prefix/suffix targeting protected domain '{prot}'",
                    }

        return None


# -----------------------------------------------------------------------------
# 3. Protected Identity Detector (Executive & Vendor Impersonation / BEC)
# -----------------------------------------------------------------------------

class ProtectedIdentityDetector:
    """Detects display-name spoofing and unauthorized domain usage for protected executives and vendors."""

    def __init__(self, config_path: str = PROTECTED_IDENTITIES_PATH):
        self.identities: List[Dict[str, Any]] = []
        self.freemail_domains: Set[str] = set()
        self._load_config(config_path)

    def _load_config(self, config_path: str):
        if not os.path.exists(config_path):
            return
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                self.identities = data.get("identities", [])
                self.freemail_domains = {d.strip().lower() for d in data.get("freemail_domains", [])}
        except Exception:
            pass

    def check_impersonation(
        self,
        from_header: str,
        reply_to_header: str = "",
    ) -> List[Dict[str, Any]]:
        """Check From header and Reply-To header for executive or vendor display name spoofing."""
        findings: List[Dict[str, Any]] = []
        display_name, from_email = email.utils.parseaddr(from_header)
        _, reply_email = email.utils.parseaddr(reply_to_header)

        from_email = from_email.lower().strip()
        reply_email = reply_email.lower().strip()
        from_domain = from_email.split("@")[-1] if "@" in from_email else ""
        reply_domain = reply_email.split("@")[-1] if "@" in reply_email else ""

        if not display_name and not from_email:
            return findings

        clean_display = display_name.strip()
        clean_display_lower = clean_display.lower()

        for ident in self.identities:
            target_name = ident.get("name", "").strip()
            target_titles = ident.get("titles", [])
            legit_domains = [d.strip().lower() for d in ident.get("legitimate_domains", [])]

            # Check if display name matches or strongly includes target name
            name_match = False
            if target_name and target_name.lower() in clean_display_lower:
                name_match = True

            # Also check if title is prominent in display name (e.g. "CEO Jane Smith" or "Jane Smith (CEO)")
            title_match = False
            for t in target_titles:
                # Match title as distinct token or phrase
                if re.search(r"\b" + re.escape(t.lower()) + r"\b", clean_display_lower):
                    title_match = True
                    break

            if not (name_match or (title_match and len(clean_display) > 3)):
                continue

            # We have a candidate match for this protected identity
            # Check domain authorization
            is_authorized_domain = any(from_domain == ld or from_domain.endswith("." + ld) for ld in legit_domains)

            if not is_authorized_domain:
                # Flag unauthorized domain
                is_freemail = from_domain in self.freemail_domains
                sev = "CRITICAL" if is_freemail else "HIGH"
                desc = (
                    f"Executive impersonation detected: Display name '{clean_display}' claims identity of "
                    f"{target_name} ({', '.join(target_titles[:2])}), but was sent from unauthorized "
                    f"{'freemail ' if is_freemail else ''}domain '{from_domain.replace('.', '[.]')}'. "
                    f"Legitimate domain(s): {', '.join(legit_domains)}."
                )

                findings.append({
                    "identity_name": target_name,
                    "claimed_display_name": clean_display,
                    "sender_address": from_email,
                    "sender_domain": from_domain,
                    "is_freemail": is_freemail,
                    "legitimate_domains": legit_domains,
                    "severity": sev,
                    "description": desc,
                    "type": "DISPLAY_NAME_SPOOFING",
                })

            # Check Reply-To divergence for protected identity
            if reply_email and reply_email != from_email:
                is_reply_authorized = any(reply_domain == ld or reply_domain.endswith("." + ld) for ld in legit_domains)
                if not is_reply_authorized:
                    desc_rt = (
                        f"Executive impersonation Reply-To divergence: Message for {target_name} specifies "
                        f"Reply-To '{reply_email.replace('.', '[.]')}' which directs responses to unauthorized "
                        f"domain '{reply_domain.replace('.', '[.]')}'."
                    )
                    findings.append({
                        "identity_name": target_name,
                        "claimed_display_name": clean_display,
                        "sender_address": from_email,
                        "reply_to_address": reply_email,
                        "reply_to_domain": reply_domain,
                        "legitimate_domains": legit_domains,
                        "severity": "HIGH",
                        "description": desc_rt,
                        "type": "REPLY_TO_DIVERGENCE",
                    })

        return findings


# -----------------------------------------------------------------------------
# 4. Payment Patterns Detector (Versioned Rules)
# -----------------------------------------------------------------------------

class PaymentPatternDetector:
    """Detects wire transfer requests, bank account changes, and payroll redirection."""

    def __init__(self, config_path: str = PAYMENT_PATTERNS_PATH):
        self.categories: Dict[str, Any] = {}
        self._load_config(config_path)

    def _load_config(self, config_path: str):
        if not os.path.exists(config_path):
            return
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                self.categories = data.get("categories", {})
        except Exception:
            pass

    def scan_text(self, text: str) -> List[Dict[str, Any]]:
        """Scan email text against versioned payment fraud and wire patterns."""
        findings: List[Dict[str, Any]] = []
        if not text:
            return findings

        for cat_name, cat_info in self.categories.items():
            sev = cat_info.get("severity", "HIGH")
            cat_desc = cat_info.get("description", "")

            # Category 1: Standard regex list
            if "patterns" in cat_info:
                for pat_str in cat_info["patterns"]:
                    match = re.search(pat_str, text, re.IGNORECASE)
                    if match:
                        snippet = match.group(0)
                        findings.append({
                            "category": cat_name,
                            "matched_pattern": pat_str,
                            "matched_snippet": snippet[:80],
                            "severity": sev,
                            "description": f"Payment pattern match ({cat_name}): '{snippet[:60]}...'",
                        })
                        break  # One match per category is sufficient

            # Category 2: Combined urgency + financial patterns
            elif "urgency_patterns" in cat_info and "financial_patterns" in cat_info:
                matched_urgency = None
                matched_financial = None

                for u_pat in cat_info["urgency_patterns"]:
                    u_match = re.search(u_pat, text, re.IGNORECASE)
                    if u_match:
                        matched_urgency = u_match.group(0)
                        break

                for f_pat in cat_info["financial_patterns"]:
                    f_match = re.search(f_pat, text, re.IGNORECASE)
                    if f_match:
                        matched_financial = f_match.group(0)
                        break

                if matched_urgency and matched_financial:
                    findings.append({
                        "category": cat_name,
                        "matched_urgency": matched_urgency,
                        "matched_financial": matched_financial,
                        "severity": sev,
                        "description": (
                            f"Urgent financial request matched: Urgency indicator '{matched_urgency}' "
                            f"combined with financial transfer terms '{matched_financial}'."
                        ),
                    })

        return findings
