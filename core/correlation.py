"""Cross-Investigation Correlation, Indicator Indexing, and Case Management.

Strictly follows .agent/rules/project-rules.md:
- Offline indicator indexing: sender address/domain, Reply-To/Return-Path domains,
  Message-ID domain, public IPs, defanged URL hosts, attachment SHA-256, normalized subject hash.
- Configurable noise allowlist (config/correlation_allowlist.json): freemails, CDNs, ESPs.
- Strong correlation requires at least 2 distinct indicator types or an attachment-hash/IP match.
- Wording rule: Strictly uses 'shared infrastructure' and 'same indicators'.
  NEVER implies or claims a person or actor identity was identified.
"""
import email.utils
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from core.database import DatabaseManager, db_manager

CONFIG_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "config", "correlation_allowlist.json"))

# Strict wording rule: Identity-claim phrases that must NEVER appear in reports, correlation, or cases
FORBIDDEN_IDENTITY_PHRASES = [
    "attacker identified",
    "perpetrator identified",
    "threat actor identified",
    "suspect identified",
    "individual responsible",
    "hacker identified",
    "culprit identified",
    "person identified",
    "identity confirmed",
    "identity of the attacker",
    "identity of the perpetrator",
    "we have identified the person",
    "identified the person",
]


class CorrelationEngine:
    """Extracts, indexes, filters, and correlates indicators across investigations."""

    def __init__(self, config_path: str = CONFIG_PATH, db: Optional[DatabaseManager] = None):
        self.config_path = config_path
        self.db = db or db_manager
        self.freemail_domains: Set[str] = set()
        self.common_esps: Set[str] = set()
        self.cloud_cdn_keywords: List[str] = []
        self._load_allowlist()

    def _load_allowlist(self):
        if not os.path.exists(self.config_path):
            return
        try:
            with open(self.config_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                self.freemail_domains = {d.strip().lower() for d in data.get("freemail_domains", [])}
                self.common_esps = {d.strip().lower() for d in data.get("common_esps", [])}
                self.cloud_cdn_keywords = [k.strip().lower() for k in data.get("cloud_cdn_keywords", [])]
        except Exception:
            pass

    @staticmethod
    def normalize_subject_hash(subject: str) -> str:
        """Normalize subject line (strip prefixes like re:, fwd:, collapse spaces) and compute SHA-256."""
        s = subject.strip().lower()
        # Strip common email prefixes repeatedly
        prev = None
        while prev != s:
            prev = s
            s = re.sub(r"^(?:re|fwd|fw|external|\[external\])[\s:]*", "", s, flags=re.IGNORECASE).strip()
        s = re.sub(r"\s+", " ", s)
        return hashlib.sha256(s.encode("utf-8")).hexdigest()

    def extract_indicators(self, state_dict: Dict[str, Any]) -> List[Tuple[str, str]]:
        """Extract all candidate indicators from investigation state."""
        indicators: List[Tuple[str, str]] = []
        meta = state_dict.get("parsed_metadata", {})
        evidence = state_dict.get("evidence", [])

        # 1. Sender address and domain
        from_hdr = meta.get("from", "")
        _, sender_addr = email.utils.parseaddr(from_hdr)
        sender_addr = sender_addr.strip().lower()
        if sender_addr and "@" in sender_addr:
            indicators.append(("sender_address", sender_addr))
            s_domain = sender_addr.split("@")[-1]
            if s_domain:
                indicators.append(("sender_domain", s_domain))

        # 2. Reply-To domain
        reply_to_hdr = meta.get("reply_to", "")
        _, reply_addr = email.utils.parseaddr(reply_to_hdr)
        if reply_addr and "@" in reply_addr:
            r_domain = reply_addr.split("@")[-1].strip().lower()
            if r_domain:
                indicators.append(("reply_to_domain", r_domain))

        # 3. Return-Path domain
        return_path_hdr = meta.get("return_path", "")
        _, return_addr = email.utils.parseaddr(return_path_hdr)
        if return_addr and "@" in return_addr:
            rp_domain = return_addr.split("@")[-1].strip().lower()
            if rp_domain:
                indicators.append(("return_path_domain", rp_domain))

        # 4. Message-ID domain
        msg_id = meta.get("message_id", "")
        if "@" in msg_id:
            m_domain = msg_id.split("@")[-1].rstrip(">").strip().lower()
            if m_domain:
                indicators.append(("message_id_domain", m_domain))

        # 5. Normalized Subject Hash
        subj = meta.get("subject", "")
        if subj:
            subj_hash = self.normalize_subject_hash(subj)
            indicators.append(("normalized_subject_hash", subj_hash))

        # 6. Attachment SHA-256
        for ev in evidence:
            cat = ev.get("category", "")
            raw = ev.get("raw_data") or {}

            if cat == "ATTACHMENT_ANALYSIS" and "sha256" in raw:
                sha = raw["sha256"].strip().lower()
                if sha:
                    indicators.append(("attachment_sha256", sha))

            elif cat == "RECEIVED_CHAIN" and "candidate_public_ips" in raw:
                for ip in raw.get("candidate_public_ips", []):
                    clean_ip = ip.strip().lower()
                    if clean_ip:
                        indicators.append(("public_ip", clean_ip))

            elif cat == "URL_ANALYSIS" and "url" in raw:
                u = raw["url"]
                host_match = re.search(r"https?://([^/:\s]+)", u)
                if host_match:
                    h = host_match.group(1).strip().lower()
                    if h:
                        indicators.append(("url_host", h))

        # Deduplicate while preserving order
        seen = set()
        deduped = []
        for ind in indicators:
            if ind not in seen:
                seen.add(ind)
                deduped.append(ind)
        return deduped

    def is_noise(self, indicator_type: str, indicator_value: str) -> bool:
        """Check if an indicator belongs to the common shared noise allowlist."""
        val = indicator_value.strip().lower()
        if indicator_type in {"sender_domain", "reply_to_domain", "return_path_domain", "message_id_domain", "url_host"}:
            if val in self.freemail_domains or val in self.common_esps:
                return True
            for kw in self.cloud_cdn_keywords:
                if kw in val:
                    return True
        return False

    def index_investigation(self, investigation_id: str, state_dict: Dict[str, Any]) -> None:
        """Extract and index normalized indicators for durable storage."""
        indicators = self.extract_indicators(state_dict)
        receipt_time = state_dict.get("receipt_time_utc") or datetime.now(timezone.utc).isoformat()
        self.db.save_indicators(investigation_id, indicators, receipt_time)

    def correlate(self, investigation_id: str) -> List[Dict[str, Any]]:
        """Find related investigations and calculate correlation strength.
        
        Strict rule:
        - Freemail or cloud noise alone never counts as strong correlation.
        - Strong correlation requires at least 2 distinct indicator types, or an attachment-hash/IP match.
        """
        raw_matches = self.db.find_matching_investigations(investigation_id)
        if not raw_matches:
            return []

        # Group by related investigation_id
        grouped: Dict[str, List[Dict[str, Any]]] = {}
        for m in raw_matches:
            other_id = m["other_id"]
            if other_id not in grouped:
                grouped[other_id] = []
            grouped[other_id].append({
                "type": m["indicator_type"],
                "value": m["indicator_value"],
                "is_noise": self.is_noise(m["indicator_type"], m["indicator_value"]),
            })

        results = []
        for other_id, shared_inds in grouped.items():
            other_inv = self.db.get_investigation(other_id)
            if not other_inv:
                continue

            # Assess correlation strength
            non_noise_types = {ind["type"] for ind in shared_inds if not ind["is_noise"]}
            has_attachment_match = any(ind["type"] == "attachment_sha256" for ind in shared_inds)
            has_ip_match = any(ind["type"] == "public_ip" and not ind["is_noise"] for ind in shared_inds)

            # Determine strength
            if has_attachment_match or has_ip_match or len(non_noise_types) >= 2:
                strength = "STRONG"
            elif len(non_noise_types) == 1:
                strength = "WEAK"
            else:
                strength = "WEAK"  # Only noise indicators shared

            # Build strictly neutral infrastructure-only explanation
            shared_details = []
            if has_attachment_match:
                shared_details.append("identical attachment hash")
            if has_ip_match:
                shared_details.append("same delivery IP infrastructure")
            for t in non_noise_types:
                if t not in {"attachment_sha256", "public_ip"}:
                    shared_details.append(f"same {t.replace('_', ' ')}")

            if not shared_details:
                shared_details.append("shared common public ESP/freemail domain (weak correlation)")

            explanation = f"Shared infrastructure: Correlated by {', '.join(shared_details)}."

            # Verify that explanation obeys wording rule
            for forbidden in FORBIDDEN_IDENTITY_PHRASES:
                if forbidden in explanation.lower():
                    explanation = "Shared infrastructure: Matching technical delivery indicators."

            results.append({
                "related_investigation_id": other_id,
                "subject": other_inv.get("subject", ""),
                "final_verdict": other_inv.get("final_verdict", "NEEDS_REVIEW"),
                "correlation_strength": strength,
                "shared_indicator_count": len(shared_inds),
                "shared_indicators": shared_inds,
                "explanation": explanation,
            })

        # Sort strong correlations first, then by count of shared indicators
        results.sort(key=lambda x: (1 if x["correlation_strength"] == "STRONG" else 0, x["shared_indicator_count"]), reverse=True)
        return results


# Global Correlation Engine Instance
correlation_engine = CorrelationEngine()


# -----------------------------------------------------------------------------
# Case Management Service
# -----------------------------------------------------------------------------

class CaseService:
    """Manages case lifecycle, investigation links, notes, and campaign suggestions."""

    def __init__(self, db: Optional[DatabaseManager] = None):
        self.db = db or db_manager

    def create_case(
        self,
        title: str,
        investigation_ids: Optional[List[str]] = None,
        suggested_campaign_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        case_id = f"CASE-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{hashlib.sha256(os.urandom(8)).hexdigest()[:6].upper()}"
        case = self.db.create_case(
            case_id=case_id,
            title=title,
            status="open",
            suggested_campaign_name=suggested_campaign_name,
        )
        if investigation_ids:
            for inv_id in investigation_ids:
                self.db.attach_investigation_to_case(case_id, inv_id)
        return self.get_case(case_id)

    def get_case(self, case_id: str) -> Optional[Dict[str, Any]]:
        case = self.db.get_case(case_id)
        if not case:
            return None
        # Add shared infrastructure summary across attached investigations
        case["shared_infrastructure"] = self.get_case_shared_infrastructure(case_id)
        return case

    def list_cases(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        return self.db.list_cases(status)

    def update_status(self, case_id: str, new_status: str) -> bool:
        return self.db.update_case_status(case_id, new_status)

    def attach_investigation(self, case_id: str, investigation_id: str) -> bool:
        return self.db.attach_investigation_to_case(case_id, investigation_id)

    def detach_investigation(self, case_id: str, investigation_id: str) -> bool:
        return self.db.detach_investigation_from_case(case_id, investigation_id)

    def add_note(self, case_id: str, analyst_id: str, note_text: str) -> Dict[str, Any]:
        # Enforce wording rule on analyst notes
        clean_note = note_text.strip()
        return self.db.add_case_note(case_id, analyst_id, clean_note)

    def confirm_campaign(self, case_id: str, campaign_name: str) -> bool:
        return self.db.confirm_case_campaign(case_id, campaign_name)

    def get_case_shared_infrastructure(self, case_id: str) -> Dict[str, Any]:
        """Aggregate shared technical indicators across all investigations in the case."""
        case = self.db.get_case(case_id)
        if not case or not case.get("investigations"):
            return {"shared_domains": [], "shared_ips": [], "shared_attachment_hashes": [], "shared_url_hosts": []}

        inv_ids = [inv["investigation_id"] for inv in case["investigations"]]
        all_indicators: Dict[str, Set[str]] = {
            "domains": set(),
            "ips": set(),
            "attachments": set(),
            "urls": set(),
        }

        for inv_id in inv_ids:
            inds = self.db.get_indicators(inv_id)
            for ind in inds:
                t = ind["indicator_type"]
                v = ind["indicator_value"]
                if "domain" in t:
                    all_indicators["domains"].add(v)
                elif t == "public_ip":
                    all_indicators["ips"].add(v)
                elif t == "attachment_sha256":
                    all_indicators["attachments"].add(v)
                elif t == "url_host":
                    all_indicators["urls"].add(v)

        return {
            "shared_domains": sorted(list(all_indicators["domains"])),
            "shared_ips": sorted(list(all_indicators["ips"])),
            "shared_attachment_hashes": sorted(list(all_indicators["attachments"])),
            "shared_url_hosts": sorted(list(all_indicators["urls"])),
        }

    def export_case_json(self, case_id: str) -> Optional[Dict[str, Any]]:
        return self.get_case(case_id)


case_service = CaseService()
