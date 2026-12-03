"""Email Relay Trace and Hop Analysis.

Strictly follows .agent/rules/project-rules.md:
- Extracts structured hops: hop number, from/by hosts, IP, timestamp, delay, and flags.
- Flags: private IP, timestamp out of order, from/by mismatch.
- Identifies the 'earliest reliable public IP'.
- Includes standard forgery caveat: 'Upstream Received headers can be forged by senders; trust decreases as hop count increases toward the sender.'
"""
from datetime import datetime, timezone
import email.utils
import ipaddress
import re
from typing import Any, Dict, List, Optional

from core.defang import defang_domain
from core.geoip import is_public_routable_ip

FORGERY_CAVEAT = (
    "Upstream Received headers can be forged by senders; "
    "trust decreases as hop count increases toward the sender."
)


def parse_received_hops(received_headers: List[str]) -> Dict[str, Any]:
    """Parse chronological RFC 5322 Received headers into structured relay hops."""
    hops: List[Dict[str, Any]] = []
    # Received headers in email are prepended: top header is the final receiving MTA, bottom is earliest
    # We display them chronologically (from sender MTA hop 1 to recipient MTA hop N)
    chronological_headers = list(reversed(received_headers))

    previous_timestamp: Optional[datetime] = None
    earliest_reliable_ip_found = False

    for idx, raw_hdr in enumerate(chronological_headers, start=1):
        clean_hdr = re.sub(r"\s+", " ", str(raw_hdr)).strip()

        # 1. Extract from and by hosts
        from_match = re.search(r"\bfrom\s+([^\s\(\)]+)", clean_hdr, re.IGNORECASE)
        by_match = re.search(r"\bby\s+([^\s\(\)]+)", clean_hdr, re.IGNORECASE)

        from_host = from_match.group(1).lower() if from_match else "unknown"
        by_host = by_match.group(1).lower() if by_match else "unknown"

        # 2. Extract IPv4 address
        ip_match = re.search(r"\[((?:\d{1,3}\.){3}\d{1,3})\]|\b((?:\d{1,3}\.){3}\d{1,3})\b", clean_hdr)
        ip = (ip_match.group(1) or ip_match.group(2)) if ip_match else None

        # 3. Extract timestamp (after semicolon)
        dt: Optional[datetime] = None
        ts_str: Optional[str] = None
        if ";" in clean_hdr:
            date_part = clean_hdr.split(";")[-1].strip()
            try:
                dt = email.utils.parsedate_to_datetime(date_part)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                ts_str = dt.astimezone(timezone.utc).isoformat()
            except Exception:
                pass

        # 4. Calculate delay since previous hop
        delay_seconds = 0.0
        out_of_order = False
        if dt and previous_timestamp:
            delay = (dt - previous_timestamp).total_seconds()
            if delay < -1.0:  # Allow 1s clock skew
                out_of_order = True
            delay_seconds = max(0.0, delay)
        if dt:
            previous_timestamp = dt

        # 5. Evaluate flags
        is_private = not is_public_routable_ip(ip) if ip else False

        from_by_mismatch = False
        if from_host != "unknown" and by_host != "unknown":
            # If from and by claim to be identical or internal loop without reason
            if from_host == by_host and not is_private:
                from_by_mismatch = True

        # 6. Check earliest reliable public IP
        is_earliest_reliable = False
        if ip and not is_private and is_public_routable_ip(ip) and not earliest_reliable_ip_found:
            is_earliest_reliable = True
            earliest_reliable_ip_found = True

        hops.append({
            "hop_number": idx,
            "from_host": from_host,
            "by_host": by_host,
            "ip": ip,
            "defanged_ip": ip.replace(".", "[.]") if ip else None,
            "timestamp_utc": ts_str,
            "delay_seconds": round(delay_seconds, 2),
            "flags": {
                "is_private_ip": is_private,
                "timestamp_out_of_order": out_of_order,
                "from_by_mismatch": from_by_mismatch,
            },
            "is_earliest_reliable_public_ip": is_earliest_reliable,
            "raw_header": clean_hdr[:200],
        })

    return {
        "total_hops": len(hops),
        "hops": hops,
        "forgery_caveat": FORGERY_CAVEAT,
        "earliest_reliable_ip": next((h["ip"] for h in hops if h["is_earliest_reliable_public_ip"]), None),
    }
