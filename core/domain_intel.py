"""Optional Domain Intelligence Enrichment Module (OFF by default).

Strictly follows .agent/rules/project-rules.md:
- Setting ENABLE_DOMAIN_INTEL=false by default.
- When off, explains that it is disabled and why (passive privacy & anti-attribution protection).
- Runs only when user clicks 'Run domain enrichment' after explicit disclosure confirmation.
- Allowed: DNS MX, A/AAAA, and TXT (for SPF/DMARC) and RDAP lookups for registration data.
- FORBIDDEN: Connecting to the domain over HTTP, HTTPS, SMTP, or any other protocol, and following redirects.
- Bounds: 5.0s timeouts, maximum 5 domains per run, rate-limited and concurrency capped.
- Private/reserved IP check: Flags private or reserved IP resolutions and NEVER geolocated them.
- Separate timestamped evidence with provenance: 'queried at <UTC>, results may change'.
- Agents do NOT receive this data unless user explicitly re-runs analysis.
"""
import asyncio
from datetime import datetime, timezone
from enum import Enum
import ipaddress
import json
import logging
import os
import re
import socket
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
import urllib.parse
import urllib.request
import urllib.error

from pydantic import BaseModel, Field

from core.defang import defang_domain
from core.models import EvidenceCategory, EvidenceItem, PARSER_VERSION

logger = logging.getLogger("email_threat_platform.domain_intel")

MAX_DOMAINS_PER_RUN = 5
DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_RDAP_BASE_URL = "https://rdap.org/domain"

DISCLOSURE_TEXT = (
    "Active DNS queries for email-derived domains reach authoritative nameservers for those domains "
    "and could alert an attacker or sender that their message is under active SOC investigation."
)


class DomainLookupStatus(str, Enum):
    OK = "OK"
    NXDOMAIN = "NXDOMAIN"
    NO_RECORDS = "NO_RECORDS"
    TIMEOUT = "TIMEOUT"
    RESOLVER_UNAVAILABLE = "RESOLVER_UNAVAILABLE"
    RDAP_UNAVAILABLE = "RDAP_UNAVAILABLE"
    BLOCKED_PRIVATE_ADDRESS = "BLOCKED_PRIVATE_ADDRESS"
    ERROR = "ERROR"


class DomainEnrichmentOverallState(str, Enum):
    DONE = "DONE"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"


class DomainLookupResult(BaseModel):
    domain: str
    status: DomainLookupStatus
    reason: str
    queried_at_utc: str
    dns: Dict[str, Any] = Field(default_factory=dict)
    rdap: Dict[str, Any] = Field(default_factory=dict)


class DomainEnrichmentSummary(BaseModel):
    state: DomainEnrichmentOverallState
    request_id: str
    investigation_id: str
    enriched_evidence_count: int
    results: List[DomainLookupResult] = Field(default_factory=list)


def is_domain_intel_enabled() -> bool:
    """Check if domain intelligence enrichment is enabled via environment variable."""
    return os.environ.get("ENABLE_DOMAIN_INTEL", "false").strip().lower() in {"1", "true", "yes"}


def is_private_or_reserved_ip(ip_str: str) -> bool:
    """Check whether an IP string is private, loopback, link-local, or reserved (RFC 1918 / 5735 / 6598)."""
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_reserved
            or ip.is_link_local
            or ip.is_multicast
        )
    except ValueError:
        return False


class DomainIntelService:
    """Manages active DNS queries and RDAP lookups for investigated domains."""

    def __init__(
        self,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        dns_resolver: Optional[Callable[[str], Dict[str, Any]]] = None,
        rdap_fetcher: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
    ):
        self.timeout = timeout
        self._custom_dns_resolver = dns_resolver
        self._custom_rdap_fetcher = rdap_fetcher
        self._preferred_nameserver: Optional[str] = None
        self._semaphore = asyncio.Semaphore(2)  # Strict concurrency cap

    def set_mock_handlers(
        self,
        dns_resolver: Optional[Callable[[str], Dict[str, Any]]] = None,
        rdap_fetcher: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
    ) -> None:
        """Allow test suites to inject custom mock resolvers and RDAP fetchers."""
        self._custom_dns_resolver = dns_resolver
        self._custom_rdap_fetcher = rdap_fetcher

    def get_status(self) -> Dict[str, Any]:
        """Return status and explanation of domain intelligence capabilities."""
        enabled = is_domain_intel_enabled()
        return {
            "enabled": enabled,
            "disclosure_notice": DISCLOSURE_TEXT,
            "policy": (
                "Domain intelligence is DISABLED by default to protect passive investigation confidentiality. "
                "Active DNS requests reach authoritative nameservers and may trigger attacker tripwires."
                if not enabled
                else "Domain intelligence is ENABLED for manual analyst-confirmed enrichment."
            ),
            "allowed_protocols": ["DNS (A, AAAA, MX, TXT)", "RDAP (Registration metadata)"],
            "forbidden_protocols": ["HTTP/HTTPS connections to target", "SMTP handshakes", "Redirect traversal"],
            "bounds": {
                "max_domains_per_run": MAX_DOMAINS_PER_RUN,
                "timeout_seconds": self.timeout,
            },
        }

    def _resolve_dns_sync(self, domain: str) -> Dict[str, Any]:
        """Perform standard DNS resolution for A, AAAA, MX, and TXT records."""
        if self._custom_dns_resolver:
            return self._custom_dns_resolver(domain)

        try:
            import dns.resolver
            import dns.exception
            have_dnspython = True
        except ImportError:
            have_dnspython = False

        if not have_dnspython:
            return {
                "status": DomainLookupStatus.RESOLVER_UNAVAILABLE,
                "reason": "DNS library missing: see docs/DOMAIN_INTEL.md",
                "a_records": [],
                "aaaa_records": [],
                "mx_records": [],
                "txt_records": [],
                "has_private_ip": False,
                "private_ips": [],
            }

        resolver = dns.resolver.Resolver()
        if not resolver.nameservers:
            return {
                "status": DomainLookupStatus.RESOLVER_UNAVAILABLE,
                "reason": "DNS resolver unavailable: check your network connection",
                "a_records": [],
                "aaaa_records": [],
                "mx_records": [],
                "txt_records": [],
                "has_private_ip": False,
                "private_ips": [],
            }
        if self._preferred_nameserver and self._preferred_nameserver in resolver.nameservers:
            resolver.nameservers = [self._preferred_nameserver] + [
                n for n in resolver.nameservers if n != self._preferred_nameserver
            ]
        deadline = time.monotonic() + self.timeout
        resolver.lifetime = self.timeout
        # Per-nameserver timeout must be strictly shorter than total lifetime so
        # unreachable Windows virtual/VPN adapters fail over to active nameservers.
        resolver.timeout = min(1.0, max(0.5, self.timeout / max(len(resolver.nameservers), 1)))

        def _promote_nameserver(ans_obj: Any) -> None:
            ns = getattr(ans_obj, "nameserver", None)
            if ns and ns in resolver.nameservers:
                self._preferred_nameserver = ns
                if resolver.nameservers[0] != ns:
                    resolver.nameservers = [ns] + [n for n in resolver.nameservers if n != ns]

        def _remaining_lifetime() -> float:
            return max(0.0, deadline - time.monotonic())

        a_records: List[str] = []
        aaaa_records: List[str] = []
        mx_records: List[str] = []
        txt_records: List[str] = []
        has_private_ip = False
        private_ips: List[str] = []
        lookup_errors: List[str] = []

        # 1. Resolve A records
        try:
            ans_a = resolver.resolve(domain, "A")
            _promote_nameserver(ans_a)
            for r in ans_a:
                ip = str(r.address)
                if ip not in a_records:
                    a_records.append(ip)
                if is_private_or_reserved_ip(ip):
                    has_private_ip = True
                    if ip not in private_ips:
                        private_ips.append(ip)
        except dns.resolver.NXDOMAIN:
            return {
                "status": DomainLookupStatus.NXDOMAIN,
                "reason": "Domain does not exist in authoritative DNS (NXDOMAIN)",
                "a_records": [],
                "aaaa_records": [],
                "mx_records": [],
                "txt_records": [],
                "has_private_ip": False,
                "private_ips": [],
            }
        except (dns.exception.Timeout, dns.resolver.LifetimeTimeout):
            return {
                "status": DomainLookupStatus.TIMEOUT,
                "reason": f"Timed out after {self.timeout:.1f} seconds",
                "a_records": [],
                "aaaa_records": [],
                "mx_records": [],
                "txt_records": [],
                "has_private_ip": False,
                "private_ips": [],
            }
        except dns.resolver.NoNameservers:
            return {
                "status": DomainLookupStatus.RESOLVER_UNAVAILABLE,
                "reason": "DNS resolver unavailable: check your network connection",
                "a_records": [],
                "aaaa_records": [],
                "mx_records": [],
                "txt_records": [],
                "has_private_ip": False,
                "private_ips": [],
            }
        except dns.resolver.NoAnswer:
            pass
        except OSError as e:
            return {
                "status": DomainLookupStatus.RESOLVER_UNAVAILABLE,
                "reason": "DNS resolver unavailable: check your network connection",
                "a_records": [],
                "aaaa_records": [],
                "mx_records": [],
                "txt_records": [],
                "has_private_ip": False,
                "private_ips": [],
                "error": str(e),
            }
        except Exception as e:
            lookup_errors.append(str(e))

        # 2. Resolve AAAA records
        rem = _remaining_lifetime()
        if rem >= 0.25:
            try:
                ans_aaaa = resolver.resolve(domain, "AAAA", lifetime=rem)
                _promote_nameserver(ans_aaaa)
                for r in ans_aaaa:
                    ip = str(r.address)
                    if ip not in aaaa_records:
                        aaaa_records.append(ip)
                    if is_private_or_reserved_ip(ip):
                        has_private_ip = True
                        if ip not in private_ips:
                            private_ips.append(ip)
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                pass
            except Exception:
                pass

        # 3. Resolve MX records
        rem = _remaining_lifetime()
        if rem >= 0.25:
            try:
                ans_mx = resolver.resolve(domain, "MX", lifetime=rem)
                _promote_nameserver(ans_mx)
                for r in ans_mx:
                    mx_host = str(r.exchange).rstrip(".")
                    if mx_host not in mx_records:
                        mx_records.append(mx_host)
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                pass
            except Exception:
                pass

        # 4. Resolve TXT records (SPF, DMARC verification)
        rem = _remaining_lifetime()
        if rem >= 0.25:
            try:
                ans_txt = resolver.resolve(domain, "TXT", lifetime=rem)
                _promote_nameserver(ans_txt)
                for r in ans_txt:
                    for string_part in r.strings:
                        txt_records.append(string_part.decode("utf-8", errors="replace"))
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                pass
            except Exception:
                pass

        if has_private_ip:
            return {
                "status": DomainLookupStatus.BLOCKED_PRIVATE_ADDRESS,
                "reason": f"Domain resolved to private or reserved IP address ({', '.join(private_ips)}). Never geolocated.",
                "a_records": a_records,
                "aaaa_records": aaaa_records,
                "mx_records": mx_records,
                "txt_records": txt_records,
                "has_private_ip": True,
                "private_ips": private_ips,
            }

        if not a_records and not aaaa_records and not mx_records and not txt_records:
            if lookup_errors:
                return {
                    "status": DomainLookupStatus.ERROR,
                    "reason": f"DNS query failed: {lookup_errors[0]}",
                    "a_records": [],
                    "aaaa_records": [],
                    "mx_records": [],
                    "txt_records": [],
                    "has_private_ip": False,
                    "private_ips": [],
                }
            return {
                "status": DomainLookupStatus.NO_RECORDS,
                "reason": "Domain exists but has no DNS records",
                "a_records": [],
                "aaaa_records": [],
                "mx_records": [],
                "txt_records": [],
                "has_private_ip": False,
                "private_ips": [],
            }

        return {
            "status": DomainLookupStatus.OK,
            "reason": "DNS records retrieved successfully",
            "a_records": a_records,
            "aaaa_records": aaaa_records,
            "mx_records": mx_records,
            "txt_records": txt_records,
            "has_private_ip": False,
            "private_ips": [],
        }

    def _fetch_rdap_sync(self, domain: str) -> Dict[str, Any]:
        """Query public RDAP registry for domain registration metadata.

        Strict constraint: Contact RDAP registry servers ONLY, NEVER the target domain!
        """
        if self._custom_rdap_fetcher:
            res = self._custom_rdap_fetcher(domain)
            return res if res is not None else {"status": DomainLookupStatus.OK}

        url = f"{DEFAULT_RDAP_BASE_URL}/{urllib.parse.quote(domain)}"
        headers = {"User-Agent": "EmailThreatPlatform-RDAP/1.0", "Accept": "application/rdap+json"}
        req = urllib.request.Request(url, headers=headers)

        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                if resp.status == 200:
                    raw_data = resp.read()
                    data = json.loads(raw_data.decode("utf-8", errors="replace"))

                    events = {ev.get("eventAction"): ev.get("eventDate") for ev in data.get("events", [])}
                    registrar_name = None
                    for entity in data.get("entities", []):
                        if "registrar" in entity.get("roles", []):
                            vcard = entity.get("vcardArray", [])
                            if len(vcard) > 1:
                                for prop in vcard[1]:
                                    if prop[0] == "fn":
                                        registrar_name = prop[3]

                    return {
                        "status": DomainLookupStatus.OK,
                        "handle": data.get("handle"),
                        "registration_date": events.get("registration"),
                        "last_changed_date": events.get("last changed"),
                        "expiration_date": events.get("expiration"),
                        "registrar": registrar_name,
                        "domain_status": data.get("status", []),
                    }
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return {
                    "status": "NOT_FOUND",
                    "message": "Domain registration not found in RDAP registry",
                }
            elif e.code in (429, 500, 502, 503, 504):
                return {
                    "status": DomainLookupStatus.RDAP_UNAVAILABLE,
                    "error": f"RDAP service returned HTTP {e.code}",
                }
            else:
                return {
                    "status": DomainLookupStatus.ERROR,
                    "error": f"RDAP query failed: HTTP {e.code}",
                }
        except (TimeoutError, socket.timeout):
            return {
                "status": DomainLookupStatus.TIMEOUT,
                "error": f"Timed out after {self.timeout:.1f} seconds",
            }
        except (urllib.error.URLError, OSError) as e:
            return {
                "status": DomainLookupStatus.RDAP_UNAVAILABLE,
                "error": "RDAP registry unavailable: check your network connection",
            }
        except Exception as e:
            return {
                "status": DomainLookupStatus.ERROR,
                "error": f"RDAP query failed: {type(e).__name__}",
            }

        return {"status": DomainLookupStatus.OK}

    async def enrich_domain(self, domain: str) -> DomainLookupResult:
        """Enrich a single domain via DNS and RDAP under strict rate-limiting."""
        clean_domain = domain.strip().lower()
        query_time = datetime.now(timezone.utc).isoformat()

        async with self._semaphore:
            loop = asyncio.get_running_loop()
            dns_task = loop.run_in_executor(None, self._resolve_dns_sync, clean_domain)
            rdap_task = loop.run_in_executor(None, self._fetch_rdap_sync, clean_domain)

            dns_res, rdap_res = await asyncio.gather(dns_task, rdap_task, return_exceptions=True)

            dns_data = dns_res if isinstance(dns_res, dict) else {
                "status": DomainLookupStatus.ERROR,
                "reason": str(dns_res),
            }
            rdap_data = rdap_res if isinstance(rdap_res, dict) else {
                "status": DomainLookupStatus.ERROR,
                "error": str(rdap_res),
            }

            dns_status = dns_data.get("status", DomainLookupStatus.OK)
            rdap_status = rdap_data.get("status")

            if dns_status == DomainLookupStatus.BLOCKED_PRIVATE_ADDRESS or dns_data.get("has_private_ip"):
                final_status = DomainLookupStatus.BLOCKED_PRIVATE_ADDRESS
                priv_ips = dns_data.get("private_ips", [])
                final_reason = dns_data.get(
                    "reason",
                    f"Resolves to private/reserved address: {', '.join(priv_ips)}. Never geolocated.",
                )
            elif dns_status == DomainLookupStatus.NXDOMAIN:
                final_status = DomainLookupStatus.NXDOMAIN
                final_reason = dns_data.get("reason", "Domain does not exist in authoritative DNS (NXDOMAIN)")
            elif dns_status == DomainLookupStatus.NO_RECORDS:
                final_status = DomainLookupStatus.NO_RECORDS
                final_reason = dns_data.get("reason", "Domain exists but has no DNS records")
            elif dns_status == DomainLookupStatus.RESOLVER_UNAVAILABLE:
                final_status = DomainLookupStatus.RESOLVER_UNAVAILABLE
                final_reason = dns_data.get("reason", "DNS resolver unavailable: check your network connection")
            elif dns_status == DomainLookupStatus.TIMEOUT:
                final_status = DomainLookupStatus.TIMEOUT
                final_reason = dns_data.get("reason", f"Timed out after {self.timeout:.1f} seconds")
            elif dns_status == DomainLookupStatus.ERROR:
                final_status = DomainLookupStatus.ERROR
                final_reason = dns_data.get("reason", "DNS query error")
            elif rdap_status == DomainLookupStatus.TIMEOUT:
                final_status = DomainLookupStatus.TIMEOUT
                final_reason = rdap_data.get("error", f"Timed out after {self.timeout:.1f} seconds")
            elif rdap_status == DomainLookupStatus.RDAP_UNAVAILABLE:
                final_status = DomainLookupStatus.RDAP_UNAVAILABLE
                final_reason = rdap_data.get("error", "RDAP registry unavailable: check your network connection")
            elif rdap_status == DomainLookupStatus.ERROR:
                final_status = DomainLookupStatus.RDAP_UNAVAILABLE
                final_reason = rdap_data.get("error", "RDAP query error")
            else:
                final_status = DomainLookupStatus.OK
                final_reason = "DNS and RDAP lookups succeeded"

            return DomainLookupResult(
                domain=clean_domain,
                status=final_status,
                reason=final_reason,
                queried_at_utc=query_time,
                dns=dns_data,
                rdap=rdap_data,
            )

    async def enrich_investigation_domains_with_summary(
        self,
        domains: List[str],
        investigation_id: str,
        start_ev_index: int = 1,
        request_id: Optional[str] = None,
    ) -> Tuple[DomainEnrichmentSummary, List[EvidenceItem]]:
        """Run bounded domain enrichment and return structured summary + EvidenceItem records."""
        if not is_domain_intel_enabled():
            raise PermissionError(
                "Domain intelligence is disabled (ENABLE_DOMAIN_INTEL=false). "
                "Enable the feature flag and confirm the disclosure to query authoritative DNS."
            )

        req_id = request_id or "REQ-UNKNOWN"
        target_domains = [d.strip().lower() for d in domains if d.strip()][:MAX_DOMAINS_PER_RUN]

        results: List[DomainLookupResult] = []
        evidence_items: List[EvidenceItem] = []
        cur_idx = start_ev_index

        for dom in target_domains:
            res = await self.enrich_domain(dom)
            results.append(res)
            query_time = res.queried_at_utc
            defanged = defang_domain(dom)
            dns_info = res.dns
            rdap_info = res.rdap

            has_priv = dns_info.get("has_private_ip", False)
            priv_ips = dns_info.get("private_ips", [])
            a_recs = dns_info.get("a_records", [])

            # Generate evidence items for valid findings
            if res.status == DomainLookupStatus.BLOCKED_PRIVATE_ADDRESS or has_priv:
                desc = (
                    f"Domain enrichment for {defanged}: queried at {query_time}, results may change. "
                    f"(ALERT: Resolves to private/reserved address: {', '.join(priv_ips)}. Never geolocated)."
                )
                evidence_items.append(EvidenceItem(
                    evidence_id=f"EV-DOM-{cur_idx:03d}",
                    category=EvidenceCategory.DOMAIN_INTELLIGENCE,
                    description=desc,
                    source=f"Domain Intel: {defanged}",
                    parser_version=PARSER_VERSION,
                    provenance=f"Queried at {query_time}, results may change. Passive DNS resolution flagged private RFC 1918/5735 IP.",
                    raw_data=res.model_dump(),
                    defanged_data={
                        "domain": defanged,
                        "status": res.status.value,
                        "has_private_ip": True,
                        "private_ips": priv_ips,
                        "queried_at_utc": query_time,
                    },
                    severity="HIGH",
                ))
                cur_idx += 1
            elif res.status == DomainLookupStatus.NXDOMAIN:
                desc = (
                    f"Domain {defanged}: NXDOMAIN — domain does not exist in authoritative DNS. "
                    f"Queried at {query_time}, results may change."
                )
                evidence_items.append(EvidenceItem(
                    evidence_id=f"EV-DOM-{cur_idx:03d}",
                    category=EvidenceCategory.DOMAIN_INTELLIGENCE,
                    description=desc,
                    source=f"Domain Intel: {defanged}",
                    parser_version=PARSER_VERSION,
                    provenance=f"Queried at {query_time}, results may change. Authoritative DNS returned NXDOMAIN.",
                    raw_data=res.model_dump(),
                    defanged_data={
                        "domain": defanged,
                        "status": res.status.value,
                        "queried_at_utc": query_time,
                    },
                    severity="MEDIUM",
                ))
                cur_idx += 1
            elif res.status == DomainLookupStatus.NO_RECORDS:
                desc = (
                    f"Domain {defanged}: No DNS A/AAAA/MX/TXT records found in nameserver. "
                    f"Queried at {query_time}, results may change."
                )
                evidence_items.append(EvidenceItem(
                    evidence_id=f"EV-DOM-{cur_idx:03d}",
                    category=EvidenceCategory.DOMAIN_INTELLIGENCE,
                    description=desc,
                    source=f"Domain Intel: {defanged}",
                    parser_version=PARSER_VERSION,
                    provenance=f"Queried at {query_time}, results may change. Authoritative DNS returned NOERROR with no answer records.",
                    raw_data=res.model_dump(),
                    defanged_data={
                        "domain": defanged,
                        "status": res.status.value,
                        "queried_at_utc": query_time,
                    },
                    severity="INFO",
                ))
                cur_idx += 1
            elif res.status == DomainLookupStatus.OK:
                desc = f"Domain enrichment for {defanged}: queried at {query_time}, results may change."
                if a_recs:
                    desc += f" A: {', '.join([ip.replace('.', '[.]') for ip in a_recs[:3]])}"
                reg_date = rdap_info.get("registration_date")
                if reg_date:
                    desc += f", Registered: {str(reg_date)[:10]}"

                evidence_items.append(EvidenceItem(
                    evidence_id=f"EV-DOM-{cur_idx:03d}",
                    category=EvidenceCategory.DOMAIN_INTELLIGENCE,
                    description=desc,
                    source=f"Domain Intel: {defanged}",
                    parser_version=PARSER_VERSION,
                    provenance=(
                        f"Queried at {query_time}, results may change. "
                        "Passive DNS (A/AAAA/MX/TXT) and RDAP lookup via configured resolvers. "
                        "No direct HTTP/HTTPS/SMTP connections made to target domain."
                    ),
                    raw_data=res.model_dump(),
                    defanged_data={
                        "domain": defanged,
                        "status": res.status.value,
                        "dns": {
                            **dns_info,
                            "a_records": [ip.replace(".", "[.]") for ip in a_recs],
                        },
                        "rdap": rdap_info,
                        "queried_at_utc": query_time,
                    },
                    severity="INFO",
                ))
                cur_idx += 1

        # Calculate overall state
        valid_finding_statuses = {
            DomainLookupStatus.OK,
            DomainLookupStatus.NXDOMAIN,
            DomainLookupStatus.NO_RECORDS,
            DomainLookupStatus.BLOCKED_PRIVATE_ADDRESS,
        }
        failure_statuses = {
            DomainLookupStatus.TIMEOUT,
            DomainLookupStatus.RESOLVER_UNAVAILABLE,
            DomainLookupStatus.RDAP_UNAVAILABLE,
            DomainLookupStatus.ERROR,
        }

        if not results:
            overall_state = DomainEnrichmentOverallState.DONE
        elif all(r.status in valid_finding_statuses for r in results):
            overall_state = DomainEnrichmentOverallState.DONE
        elif all(r.status in failure_statuses for r in results):
            overall_state = DomainEnrichmentOverallState.FAILED
        else:
            overall_state = DomainEnrichmentOverallState.PARTIAL

        summary = DomainEnrichmentSummary(
            state=overall_state,
            request_id=req_id,
            investigation_id=investigation_id,
            enriched_evidence_count=len(evidence_items),
            results=results,
        )

        return summary, evidence_items

    async def enrich_investigation_domains(
        self,
        domains: List[str],
        start_ev_index: int = 1,
    ) -> List[EvidenceItem]:
        """Backward-compatible helper returning evidence items directly."""
        _, evidence_items = await self.enrich_investigation_domains_with_summary(
            domains=domains,
            investigation_id="LEGACY",
            start_ev_index=start_ev_index,
        )
        return evidence_items


domain_intel_service = DomainIntelService()
