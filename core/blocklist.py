"""Local IP and Domain Blocklist Management.

Provides strictly local, offline threat indicator matching.
No external network threat intelligence feeds are ever contacted.
"""
import csv
from datetime import datetime, timezone
import io
import ipaddress
import logging
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from core.database import DatabaseManager

logger = logging.getLogger("email_threat_platform.blocklist")

IPV4_REGEX = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:/\d{1,2})?$")
DOMAIN_REGEX = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")


class BlocklistManager:
    """Manages local threat blocklists stored in SQLite and cached in memory."""

    def __init__(self, db: Optional[DatabaseManager] = None):
        self.db = db or DatabaseManager()
        self._ip_set: Set[str] = set()
        self._ip_networks: List[ipaddress.IPv4Network] = []
        self._domain_set: Set[str] = set()
        self._source_meta: List[Dict[str, Any]] = []
        self._is_loaded = False
        self._load_from_db()

    def _load_from_db(self) -> None:
        """Load active indicators from SQLite into memory for fast parsing lookups."""
        summary = self.db.get_blocklist_summary()
        self._source_meta = summary.get("sources", [])
        self._ip_set.clear()
        self._ip_networks.clear()
        self._domain_set.clear()

        if summary.get("configured", False):
            # Query all items
            with self.db._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT indicator_type, indicator FROM blocklist_items")
                for row in cursor.fetchall():
                    itype = row["indicator_type"]
                    ind = row["indicator"].strip().lower()
                    if itype == "ip":
                        if "/" in ind:
                            try:
                                self._ip_networks.append(ipaddress.ip_network(ind, strict=False))
                            except ValueError:
                                pass
                        else:
                            self._ip_set.add(ind)
                    elif itype == "domain":
                        self._domain_set.add(ind)

        self._is_loaded = True

    def import_content(self, content: str, filename: str) -> Dict[str, Any]:
        """Parse CSV or TXT text content and persist indicators into SQLite."""
        imported_at = datetime.now(timezone.utc).isoformat()
        records: List[Tuple[str, str, str, str, Optional[str]]] = []

        # Try CSV format or fallback to line-by-line
        lines = [line.strip() for line in content.splitlines() if line.strip() and not line.strip().startswith("#")]

        # Determine if CSV with header
        is_csv = False
        if lines and ("," in lines[0] or ";" in lines[0]):
            is_csv = True

        if is_csv:
            reader = csv.reader(lines)
            for row in reader:
                if not row:
                    continue
                first_col = row[0].strip()
                # Skip header if present
                if first_col.lower() in {"indicator", "ip", "domain", "address", "host"}:
                    continue
                itype, val = self._classify_indicator(first_col)
                if itype:
                    comment = row[1].strip() if len(row) > 1 else None
                    records.append((itype, val, filename, imported_at, comment))
        else:
            for line in lines:
                parts = line.split(None, 1)
                val = parts[0].strip()
                comment = parts[1].strip() if len(parts) > 1 else None
                itype, clean_val = self._classify_indicator(val)
                if itype:
                    records.append((itype, clean_val, filename, imported_at, comment))

        if not records:
            raise ValueError(f"No valid IP addresses or domain names found in '{filename}'.")

        # Save to database
        self.db.add_blocklist_items(records)
        self._load_from_db()

        logger.info(f"Imported {len(records)} indicators from {filename}")
        return {
            "success": True,
            "filename": filename,
            "imported_at": imported_at,
            "indicators_imported": len(records),
            "total_indicators": len(self._ip_set) + len(self._domain_set) + len(self._ip_networks),
        }

    def _classify_indicator(self, text: str) -> Tuple[Optional[str], str]:
        t = text.strip().lower().rstrip("/")
        # Check IP
        if IPV4_REGEX.match(t):
            try:
                if "/" in t:
                    net = ipaddress.ip_network(t, strict=False)
                    return "ip", str(net)
                else:
                    addr = ipaddress.ip_address(t)
                    return "ip", str(addr)
            except ValueError:
                pass
        # Check Domain
        clean_domain = t.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
        if DOMAIN_REGEX.match(clean_domain):
            return "domain", clean_domain

        return None, text

    def check_ip(self, ip_str: str) -> Optional[Dict[str, Any]]:
        """Check if an IP matches any loaded blocklist indicator."""
        if not self.is_configured():
            return None

        clean_ip = ip_str.strip()
        if clean_ip in self._ip_set:
            return self._find_meta("ip", clean_ip)

        # Check CIDR networks
        try:
            addr = ipaddress.ip_address(clean_ip)
            for net in self._ip_networks:
                if addr in net:
                    return self._find_meta("ip", str(net))
        except ValueError:
            pass

        return None

    def check_domain(self, domain_str: str) -> Optional[Dict[str, Any]]:
        """Check if a domain or its parent domain matches the blocklist."""
        if not self.is_configured():
            return None

        d = domain_str.strip().lower()
        if d in self._domain_set:
            return self._find_meta("domain", d)

        # Check subdomains (e.g. evil.sub.example.com -> example.com)
        parts = d.split(".")
        for i in range(1, len(parts) - 1):
            parent = ".".join(parts[i:])
            if parent in self._domain_set:
                return self._find_meta("domain", parent)

        return None

    def _find_meta(self, itype: str, val: str) -> Dict[str, Any]:
        """Look up match details from SQLite."""
        matches = self.db.find_blocklist_matches([val])
        if matches:
            m = matches[0]
            return {
                "matched": True,
                "indicator": val,
                "type": itype,
                "source_filename": m["source_filename"],
                "imported_at": m["imported_at"],
                "comment": m.get("comment"),
            }
        return {
            "matched": True,
            "indicator": val,
            "type": itype,
            "source_filename": "local_blocklist",
            "imported_at": datetime.now(timezone.utc).isoformat(),
        }

    def clear(self) -> None:
        self.db.clear_blocklist()
        self._load_from_db()

    def is_configured(self) -> bool:
        return bool(self._ip_set or self._domain_set or self._ip_networks)

    def get_status(self) -> Dict[str, Any]:
        summary = self.db.get_blocklist_summary()
        return {
            "configured": summary["configured"],
            "total_indicators": summary["total_indicators"],
            "sources": summary["sources"],
            "status_label": (
                f"Configured with {summary['total_indicators']} indicators"
                if summary["configured"]
                else "IP reputation not configured"
            ),
        }


# Global blocklist singleton
blocklist_manager = BlocklistManager()
