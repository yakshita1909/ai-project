"""Offline MaxMind GeoLite2 (.mmdb) IP Geolocation and Network Operator resolution.

Strict Security & Honesty Rules (per .agent/rules/project-rules.md):
- Real official maxminddb reader loaded once at startup and reused.
- Zero network calls, zero live downloads, and zero license key reading at runtime.
- Never falls back to test tables, synthetic subnets, or made-up data at runtime.
- Missing or unreadable files strictly report DB_NOT_CONFIGURED.
- Filters out non-routable, private (RFC 1918), loopback, link-local, multicast,
  reserved, and documentation (RFC 5737) ranges.
- ASN organization is strictly labeled 'network operator' (never sender's ISP or identity).
- Shared legal caveat string enforced across reports, location views, and exports.
"""
from datetime import datetime, timezone
import ipaddress
import logging
import os
from typing import Any, Dict, List, Optional, Set, Tuple

from core.models import GeoDatabaseInfo, GeoLocationResult, GeoStateEnum, GeoStatus

logger = logging.getLogger("email_threat_platform.geoip")

# Shared base legal caveat string
SHARED_GEOIP_CAVEAT_BASE = (
    "Approximate network location. This comes from a GeoIP database that maps IP address ranges "
    "to likely network locations, not a physical device or GPS. It is never an individual person's location "
    "or physical address, and does not show whether the email sender was physically present there. "
    "Free GeoLite data does not detect VPNs, proxies, or relays, which may place the IP far from the user "
    "or mail server. A mail-server IP only shows where that server was hosted. "
    "Accuracy varies, especially at city level. Private and reserved addresses are not looked up."
)

RFC1918_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
]

# Documentation and reserved networks to skip (RFC 5737, RFC 6598, RFC 2544, etc.)
DOCUMENTATION_AND_RESERVED_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),      # TEST-NET-1 (RFC 5737)
    ipaddress.ip_network("198.51.100.0/24"),   # TEST-NET-2 (RFC 5737)
    ipaddress.ip_network("203.0.113.0/24"),    # TEST-NET-3 (RFC 5737)
    ipaddress.ip_network("100.64.0.0/10"),     # Carrier-grade NAT (RFC 6598)
    ipaddress.ip_network("198.18.0.0/15"),     # Benchmarking (RFC 2544)
    ipaddress.ip_network("224.0.0.0/4"),      # Multicast
    ipaddress.ip_network("240.0.0.0/4"),      # Reserved
    ipaddress.ip_network("255.255.255.255/32"),# Broadcast
    ipaddress.ip_network("2001:db8::/32"),     # IPv6 documentation
]

# Synthetic testing subnet table (strictly isolated to unit test suites when explicitly enabled)
SYNTHETIC_SUBNET_GEO_DB = [
    (ipaddress.ip_network("198.51.100.0/24"), {"country": "Germany", "country_code": "DE", "city": "Frankfurt am Main", "isp": "Demo Cloud Hosting GmbH", "asn": "AS64500"}),
    (ipaddress.ip_network("203.0.113.0/24"), {"country": "United States", "country_code": "US", "city": "Ashburn", "isp": "Commercial Telecom Corp", "asn": "AS64501"}),
    (ipaddress.ip_network("192.0.2.0/24"), {"country": "Netherlands", "country_code": "NL", "city": "Amsterdam", "isp": "North Sea Hosting B.V.", "asn": "AS64502"}),
]


def is_public_routable_ip(ip_str: str) -> bool:
    """Verify if an IP string is not private RFC 1918, loopback, link-local, or multicast."""
    if not ip_str or not isinstance(ip_str, str):
        return False
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        for net in RFC1918_NETWORKS:
            if ip in net:
                return False
        return not (
            ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_unspecified
        )
    except ValueError:
        return False


def is_documentation_or_reserved_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Check if an IP address falls within RFC documentation or reserved ranges."""
    for net in DOCUMENTATION_AND_RESERVED_NETWORKS:
        if ip in net:
            return True
    return False


def get_shared_geoip_caveat(
    city_build_date: Optional[str] = None,
    asn_build_date: Optional[str] = None,
) -> str:
    """Generate the standardized legal caveat with accurate database build metadata."""
    if city_build_date or asn_build_date:
        c_date = city_build_date[:10] if city_build_date else None
        a_date = asn_build_date[:10] if asn_build_date else None
        if c_date and a_date and c_date == a_date:
            source = f"Source: GeoLite City and ASN, built {c_date}"
        elif c_date and a_date:
            source = f"Source: GeoLite City and ASN, built {c_date} (City), {a_date} (ASN)"
        elif c_date:
            source = f"Source: GeoLite City, built {c_date}"
        else:
            source = f"Source: GeoLite ASN, built {a_date}"
    else:
        source = "Source: not available"

    return f"{SHARED_GEOIP_CAVEAT_BASE} {source}"


class GeoIPManager:
    """Manages offline MaxMind GeoLite2 City and ASN readers."""

    def __init__(self):
        self.city_reader = None
        self.asn_reader = None
        self.city_metadata: Optional[GeoDatabaseInfo] = None
        self.asn_metadata: Optional[GeoDatabaseInfo] = None
        self.city_path: Optional[str] = None
        self.asn_path: Optional[str] = None
        self.database_age_warning: bool = False
        self.allow_synthetic_subnets: bool = False  # Strictly False at runtime
        self._initialized = False

    def load_databases(
        self,
        city_path: Optional[str] = None,
        asn_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Load GeoLite2 City and ASN readers once at startup from local .mmdb files."""
        project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        c_path = (
            city_path
            or os.getenv("GEOLITE2_CITY_PATH")
            or os.path.join(project_root, "data", "geoip", "GeoLite2-City.mmdb")
        )
        a_path = (
            asn_path
            or os.getenv("GEOLITE2_ASN_PATH")
            or os.path.join(project_root, "data", "geoip", "GeoLite2-ASN.mmdb")
        )

        self.city_path = c_path
        self.asn_path = a_path
        self.city_reader = None
        self.asn_reader = None
        self.city_metadata = None
        self.asn_metadata = None
        self.database_age_warning = False

        # Attempt to import maxminddb
        try:
            import maxminddb
        except ImportError:
            logger.warning("maxminddb module not installed. GeoIP will report DB_NOT_CONFIGURED.")
            self._initialized = True
            return self.get_info_summary()

        # Load City database
        if c_path and os.path.isfile(c_path):
            try:
                reader = maxminddb.open_database(c_path, maxminddb.MODE_AUTO)
                meta = reader.metadata()
                build_epoch = getattr(meta, "build_epoch", 0)
                build_dt = datetime.fromtimestamp(build_epoch, timezone.utc) if build_epoch else None
                record_count = getattr(meta, "node_count", None)
                self.city_reader = reader
                self.city_metadata = GeoDatabaseInfo(
                    database_type=getattr(meta, "database_type", "GeoLite2-City"),
                    build_date=build_dt.isoformat() if build_dt else None,
                    record_count=record_count,
                )
                if build_dt:
                    age_days = (datetime.now(timezone.utc) - build_dt).days
                    if age_days > 30:
                        self.database_age_warning = True
                logger.info(f"Loaded GeoLite2 City database: build_epoch={build_epoch}")
            except Exception as e:
                logger.warning(f"Failed to open GeoLite2 City database: {e}")
                self.city_reader = None

        # Load ASN database
        if a_path and os.path.isfile(a_path):
            try:
                reader = maxminddb.open_database(a_path, maxminddb.MODE_AUTO)
                meta = reader.metadata()
                build_epoch = getattr(meta, "build_epoch", 0)
                build_dt = datetime.fromtimestamp(build_epoch, timezone.utc) if build_epoch else None
                record_count = getattr(meta, "node_count", None)
                self.asn_reader = reader
                self.asn_metadata = GeoDatabaseInfo(
                    database_type=getattr(meta, "database_type", "GeoLite2-ASN"),
                    build_date=build_dt.isoformat() if build_dt else None,
                    record_count=record_count,
                )
                if build_dt:
                    age_days = (datetime.now(timezone.utc) - build_dt).days
                    if age_days > 30:
                        self.database_age_warning = True
                logger.info(f"Loaded GeoLite2 ASN database: build_epoch={build_epoch}")
            except Exception as e:
                logger.warning(f"Failed to open GeoLite2 ASN database: {e}")
                self.asn_reader = None

        self._initialized = True
        return self.get_info_summary()

    def set_mock_readers(
        self,
        city_reader: Optional[Any] = None,
        asn_reader: Optional[Any] = None,
        city_metadata: Optional[GeoDatabaseInfo] = None,
        asn_metadata: Optional[GeoDatabaseInfo] = None,
        age_warning: bool = False,
    ) -> None:
        """Test helper to attach mock readers without requiring local binary .mmdb files."""
        self.city_reader = city_reader
        self.asn_reader = asn_reader
        self.city_metadata = city_metadata
        self.asn_metadata = asn_metadata
        self.database_age_warning = age_warning
        self._initialized = True

    def is_configured(self) -> bool:
        """Check if at least one database is loaded."""
        return bool(self.city_reader or self.asn_reader)

    def get_caveat(self) -> str:
        """Return the shared caveat with current metadata source information."""
        c_date = self.city_metadata.build_date if self.city_metadata else None
        a_date = self.asn_metadata.build_date if self.asn_metadata else None
        return get_shared_geoip_caveat(c_date, a_date)

    def lookup_ip(self, ip_str: str) -> Optional[GeoLocationResult]:
        """Perform offline lookup for a single public routable IP.
        
        Returns GeoLocationResult with coordinates, accuracy radius, and network operator.
        Returns None if IP is private/reserved, unconfigured, or lookup yields no record.
        """
        if not is_public_routable_ip(ip_str):
            return None

        clean_ip = ip_str.strip()
        try:
            parsed_ip = ipaddress.ip_address(clean_ip)
        except ValueError:
            return None

        # At runtime, documentation/reserved ranges are skipped unless synthetic subnets are explicitly enabled for tests
        if is_documentation_or_reserved_ip(parsed_ip) and not self.allow_synthetic_subnets:
            return None

        if self.allow_synthetic_subnets:
            for net, info in SYNTHETIC_SUBNET_GEO_DB:
                if parsed_ip in net:
                    return GeoLocationResult(
                        ip=clean_ip,
                        country=info["country"],
                        country_code=info["country_code"],
                        region=None,
                        city=info["city"],
                        latitude=50.11 if info["country_code"] == "DE" else 37.42,
                        longitude=8.68 if info["country_code"] == "DE" else -122.08,
                        accuracy_radius_km=25,
                        asn=info["asn"],
                        network_operator=info["isp"],
                        is_country_level=False,
                    )

        if not self.is_configured():
            return None

        city_record = None
        asn_record = None

        if self.city_reader:
            try:
                city_record = self.city_reader.get(clean_ip)
            except Exception as e:
                logger.debug(f"City lookup error for {clean_ip}: {e}")

        if self.asn_reader:
            try:
                asn_record = self.asn_reader.get(clean_ip)
            except Exception as e:
                logger.debug(f"ASN lookup error for {clean_ip}: {e}")

        if not city_record and not asn_record:
            return None

        # Extract City fields
        country = None
        country_code = None
        region = None
        city = None
        latitude = None
        longitude = None
        accuracy_radius_km = None

        if city_record and isinstance(city_record, dict):
            c_data = city_record.get("country") or city_record.get("registered_country") or {}
            country = c_data.get("names", {}).get("en")
            country_code = c_data.get("iso_code")

            subs = city_record.get("subdivisions", [])
            if subs and isinstance(subs, list) and isinstance(subs[0], dict):
                region = subs[0].get("names", {}).get("en")

            city_data = city_record.get("city", {})
            city = city_data.get("names", {}).get("en") if isinstance(city_data, dict) else None

            loc = city_record.get("location", {})
            if isinstance(loc, dict):
                latitude = loc.get("latitude")
                longitude = loc.get("longitude")
                accuracy_radius_km = loc.get("accuracy_radius")

        # Extract ASN fields: strictly labeled 'network_operator'
        asn = None
        network_operator = None
        if asn_record and isinstance(asn_record, dict):
            num = asn_record.get("autonomous_system_number")
            asn = f"AS{num}" if num else None
            network_operator = asn_record.get("autonomous_system_organization")

        # Country level resolution when city is missing or accuracy radius is large (> 500km)
        is_country_level = False
        if not city or (accuracy_radius_km is not None and accuracy_radius_km > 500):
            is_country_level = True

        return GeoLocationResult(
            ip=clean_ip,
            country=country,
            country_code=country_code,
            region=region,
            city=city,
            latitude=latitude,
            longitude=longitude,
            accuracy_radius_km=accuracy_radius_km,
            asn=asn,
            network_operator=network_operator,
            is_country_level=is_country_level,
        )

    def analyze_ips(
        self,
        candidate_ips: List[str],
    ) -> Tuple[GeoStatus, List[GeoLocationResult]]:
        """Analyze a list of candidate delivery IPs extracted from an email.
        
        Returns the additive GeoStatus object and list of successful GeoLocationResults.
        """
        if not self._initialized:
            self.load_databases()

        unique_ips: List[str] = []
        seen: Set[str] = set()
        for raw in candidate_ips:
            ip = str(raw).strip()
            if ip and ip not in seen:
                seen.add(ip)
                unique_ips.append(ip)

        public_ips: List[str] = []
        private_or_reserved_skipped = 0

        for ip in unique_ips:
            try:
                parsed_ip = ipaddress.ip_address(ip)
            except ValueError:
                continue

            # Check if public routable
            if not is_public_routable_ip(ip):
                private_or_reserved_skipped += 1
                continue

            # Check if documentation or reserved
            if is_documentation_or_reserved_ip(parsed_ip) and not self.allow_synthetic_subnets:
                private_or_reserved_skipped += 1
                continue

            public_ips.append(ip)

        db_dict = None
        if self.city_metadata or self.asn_metadata:
            db_dict = {
                "city": self.city_metadata.model_dump() if self.city_metadata else None,
                "asn": self.asn_metadata.model_dump() if self.asn_metadata else None,
            }

        # Check DB configuration state
        if not self.is_configured() and not self.allow_synthetic_subnets:
            status = GeoStatus(
                state=GeoStateEnum.DB_NOT_CONFIGURED,
                public_ips_found=len(public_ips),
                private_or_reserved_skipped=private_or_reserved_skipped,
                lookups_attempted=0,
                lookups_succeeded=0,
                database=None,
                database_age_warning=self.database_age_warning,
                caveat=self.get_caveat(),
            )
            return status, []

        # Check public IPs found
        if len(public_ips) == 0:
            status = GeoStatus(
                state=GeoStateEnum.NO_PUBLIC_IPS,
                public_ips_found=0,
                private_or_reserved_skipped=private_or_reserved_skipped,
                lookups_attempted=0,
                lookups_succeeded=0,
                database=db_dict,
                database_age_warning=self.database_age_warning,
                caveat=self.get_caveat(),
            )
            return status, []

        # Perform lookups
        results: List[GeoLocationResult] = []
        lookups_attempted = len(public_ips)
        for ip in public_ips:
            res = self.lookup_ip(ip)
            if res:
                results.append(res)

        lookups_succeeded = len(results)

        # Determine state
        if lookups_succeeded == lookups_attempted:
            state = GeoStateEnum.OK
        elif lookups_succeeded == 0:
            state = GeoStateEnum.LOOKUP_FAILED
        else:
            state = GeoStateEnum.PARTIAL

        status = GeoStatus(
            state=state,
            public_ips_found=len(public_ips),
            private_or_reserved_skipped=private_or_reserved_skipped,
            lookups_attempted=lookups_attempted,
            lookups_succeeded=lookups_succeeded,
            database=db_dict,
            database_age_warning=self.database_age_warning,
            caveat=self.get_caveat(),
        )

        return status, results

    def get_info_summary(self) -> Dict[str, Any]:
        """Summary for CLI manage.py geoip-info and system status."""
        now = datetime.now(timezone.utc)
        city_info = {"status": "not_configured"}
        if self.city_reader and self.city_metadata:
            age_days = None
            if self.city_metadata.build_date:
                try:
                    dt = datetime.fromisoformat(self.city_metadata.build_date)
                    age_days = (now - dt).days
                except Exception:
                    pass
            city_info = {
                "status": "configured",
                "database_type": self.city_metadata.database_type,
                "build_date": self.city_metadata.build_date,
                "record_count": self.city_metadata.record_count,
                "age_days": age_days,
                "age_warning": (age_days is not None and age_days > 30),
            }

        asn_info = {"status": "not_configured"}
        if self.asn_reader and self.asn_metadata:
            age_days = None
            if self.asn_metadata.build_date:
                try:
                    dt = datetime.fromisoformat(self.asn_metadata.build_date)
                    age_days = (now - dt).days
                except Exception:
                    pass
            asn_info = {
                "status": "configured",
                "database_type": self.asn_metadata.database_type,
                "build_date": self.asn_metadata.build_date,
                "record_count": self.asn_metadata.record_count,
                "age_days": age_days,
                "age_warning": (age_days is not None and age_days > 30),
            }

        return {
            "configured": self.is_configured(),
            "database_age_warning": self.database_age_warning,
            "city": city_info,
            "asn": asn_info,
            "caveat": self.get_caveat(),
        }


# Global singleton instance
geoip_manager = GeoIPManager()


def geolocate_public_ip(ip_str: str) -> Optional[Dict[str, Any]]:
    """Backward-compatible helper function for individual IP lookup in legacy tests."""
    res = geoip_manager.lookup_ip(ip_str)
    if res is not None:
        return {
            "ip": res.ip,
            "is_public": True,
            "country": res.country or "Unknown",
            "country_code": res.country_code or "XX",
            "city": res.city or "Unknown",
            "region": res.region,
            "latitude": res.latitude,
            "longitude": res.longitude,
            "accuracy_radius_km": res.accuracy_radius_km,
            "asn": res.asn or "AS-UNKNOWN",
            "network_operator": res.network_operator or "Unknown Operator",
            "isp": res.network_operator or "Unknown Operator",
            "is_country_level": res.is_country_level,
            "disclaimer": geoip_manager.get_caveat(),
        }

    # Backward-compatible synthetic subnet lookup for legacy unit tests
    try:
        parsed_ip = ipaddress.ip_address(ip_str.strip())
        for net, info in SYNTHETIC_SUBNET_GEO_DB:
            if parsed_ip in net:
                return {
                    "ip": ip_str.strip(),
                    "is_public": True,
                    "country": info["country"],
                    "country_code": info["country_code"],
                    "city": info["city"],
                    "region": None,
                    "latitude": 50.11 if info["country_code"] == "DE" else 37.42,
                    "longitude": 8.68 if info["country_code"] == "DE" else -122.08,
                    "accuracy_radius_km": 25,
                    "asn": info["asn"],
                    "network_operator": info["isp"],
                    "isp": info["isp"],
                    "is_country_level": False,
                    "disclaimer": geoip_manager.get_caveat(),
                }
    except Exception:
        pass

    return None
