import io
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from core.geoip import (
    GeoIPManager,
    get_shared_geoip_caveat,
    is_public_routable_ip,
    is_documentation_or_reserved_ip,
)
from core.models import EvidenceCategory, GeoDatabaseInfo, GeoStateEnum
from core.parser import EmailParser
from scripts.manage import cmd_geoip_info


class MockMetadata:
    def __init__(self, db_type: str, build_epoch: int, node_count: int):
        self.database_type = db_type
        self.build_epoch = build_epoch
        self.node_count = node_count


class MockCityReader:
    def __init__(self, data_by_ip=None, meta=None):
        self._data_by_ip = data_by_ip or {}
        self._meta = meta or MockMetadata("GeoLite2-City", 1700000000, 100000)

    def metadata(self):
        return self._meta

    def get(self, ip_str: str):
        return self._data_by_ip.get(ip_str)

    def close(self):
        pass


class MockASNReader:
    def __init__(self, data_by_ip=None, meta=None):
        self._data_by_ip = data_by_ip or {}
        self._meta = meta or MockMetadata("GeoLite2-ASN", 1700000000, 50000)

    def metadata(self):
        return self._meta

    def get(self, ip_str: str):
        return self._data_by_ip.get(ip_str)

    def close(self):
        pass


class TestGeoIPMaxMind(unittest.TestCase):
    def setUp(self):
        self.mgr = GeoIPManager()
        self.mgr.allow_synthetic_subnets = False
        self.mgr.set_mock_readers(city_reader=None, asn_reader=None)

    def test_unconfigured_state(self):
        """When no databases are loaded, state must be DB_NOT_CONFIGURED and never fall back to test tables."""
        status, results = self.mgr.analyze_ips(["8.8.8.8", "1.1.1.1"])
        self.assertEqual(status.state, GeoStateEnum.DB_NOT_CONFIGURED)
        self.assertEqual(status.public_ips_found, 2)
        self.assertEqual(status.lookups_attempted, 0)
        self.assertEqual(status.lookups_succeeded, 0)
        self.assertIsNone(status.database)
        self.assertIn("Source: not available", status.caveat)
        self.assertEqual(len(results), 0)
        # Ensure no synthetic data is returned
        self.assertIsNone(self.mgr.lookup_ip("198.51.100.22"))

    def test_no_public_ips_found(self):
        """When only RFC 1918 / loopback / reserved IPs are provided, state is NO_PUBLIC_IPS and counts skipped."""
        # Attach dummy mock readers so DB is considered configured
        self.mgr.set_mock_readers(city_reader=MockCityReader(), asn_reader=MockASNReader())
        ips = ["10.0.0.1", "192.168.1.100", "127.0.0.1", "172.16.0.5"]
        status, results = self.mgr.analyze_ips(ips)
        self.assertEqual(status.state, GeoStateEnum.NO_PUBLIC_IPS)
        self.assertEqual(status.public_ips_found, 0)
        self.assertEqual(status.private_or_reserved_skipped, 4)
        self.assertEqual(status.lookups_attempted, 0)
        self.assertEqual(len(results), 0)

    def test_successful_lookup_accuracy_radius_and_network_operator(self):
        """Successful lookup must populate accuracy radius and strictly label ASN organization as network_operator."""
        city_data = {
            "93.184.216.34": {
                "country": {"names": {"en": "United States"}, "iso_code": "US"},
                "subdivisions": [{"names": {"en": "Massachusetts"}}],
                "city": {"names": {"en": "Norwell"}},
                "location": {
                    "latitude": 42.1596,
                    "longitude": -70.8217,
                    "accuracy_radius": 20,
                },
            }
        }
        asn_data = {
            "93.184.216.34": {
                "autonomous_system_number": 15133,
                "autonomous_system_organization": "EDGECAST",
            }
        }
        now_dt = datetime.now(timezone.utc).isoformat()
        city_meta = GeoDatabaseInfo(database_type="GeoLite2-City", build_date=now_dt, record_count=1000)
        asn_meta = GeoDatabaseInfo(database_type="GeoLite2-ASN", build_date=now_dt, record_count=500)

        self.mgr.set_mock_readers(
            city_reader=MockCityReader(city_data),
            asn_reader=MockASNReader(asn_data),
            city_metadata=city_meta,
            asn_metadata=asn_meta,
        )

        res = self.mgr.lookup_ip("93.184.216.34")
        self.assertIsNotNone(res)
        self.assertEqual(res.ip, "93.184.216.34")
        self.assertEqual(res.country, "United States")
        self.assertEqual(res.country_code, "US")
        self.assertEqual(res.region, "Massachusetts")
        self.assertEqual(res.city, "Norwell")
        self.assertEqual(res.latitude, 42.1596)
        self.assertEqual(res.longitude, -70.8217)
        self.assertEqual(res.accuracy_radius_km, 20)
        self.assertEqual(res.asn, "AS15133")
        # Ensure network_operator is populated and NEVER called sender ISP or owner
        self.assertEqual(res.network_operator, "EDGECAST")
        self.assertFalse(res.is_country_level)

        # Test status analysis
        status, results = self.mgr.analyze_ips(["93.184.216.34"])
        self.assertEqual(status.state, GeoStateEnum.OK)
        self.assertEqual(status.lookups_attempted, 1)
        self.assertEqual(status.lookups_succeeded, 1)
        self.assertEqual(len(results), 1)
        self.assertFalse(status.database_age_warning)

    def test_country_level_only_detection(self):
        """When city is absent or accuracy radius > 500 km, is_country_level must be True."""
        city_data = {
            "8.8.8.8": {
                "country": {"names": {"en": "United States"}, "iso_code": "US"},
                # City omitted
                "location": {
                    "latitude": 37.751,
                    "longitude": -97.822,
                    "accuracy_radius": 1000,
                },
            }
        }
        self.mgr.set_mock_readers(
            city_reader=MockCityReader(city_data),
            asn_reader=MockASNReader(),
        )

        res = self.mgr.lookup_ip("8.8.8.8")
        self.assertIsNotNone(res)
        self.assertEqual(res.country, "United States")
        self.assertIsNone(res.city)
        self.assertEqual(res.accuracy_radius_km, 1000)
        self.assertTrue(res.is_country_level)

    def test_lookup_failed_and_partial_states(self):
        """LOOKUP_FAILED when no public IPs resolve, and PARTIAL when only some resolve."""
        city_data = {
            "93.184.216.34": {
                "country": {"names": {"en": "United States"}, "iso_code": "US"},
            }
        }
        self.mgr.set_mock_readers(
            city_reader=MockCityReader(city_data),
            asn_reader=MockASNReader(),
        )

        # 1. Neither resolves -> LOOKUP_FAILED
        status_failed, res_failed = self.mgr.analyze_ips(["1.2.3.4"])
        self.assertEqual(status_failed.state, GeoStateEnum.LOOKUP_FAILED)
        self.assertEqual(status_failed.public_ips_found, 1)
        self.assertEqual(status_failed.lookups_attempted, 1)
        self.assertEqual(status_failed.lookups_succeeded, 0)
        self.assertEqual(len(res_failed), 0)

        # 2. One resolves, one fails -> PARTIAL
        status_partial, res_partial = self.mgr.analyze_ips(["93.184.216.34", "1.2.3.4"])
        self.assertEqual(status_partial.state, GeoStateEnum.PARTIAL)
        self.assertEqual(status_partial.public_ips_found, 2)
        self.assertEqual(status_partial.lookups_attempted, 2)
        self.assertEqual(status_partial.lookups_succeeded, 1)
        self.assertEqual(len(res_partial), 1)

    def test_database_age_warning(self):
        """Databases built more than 30 days ago must trigger database_age_warning."""
        old_epoch = int((datetime.now(timezone.utc) - timedelta(days=35)).timestamp())
        meta = MockMetadata("GeoLite2-City", old_epoch, 1000)
        old_reader = MockCityReader(meta=meta)

        build_dt = datetime.fromtimestamp(old_epoch, timezone.utc)
        city_meta = GeoDatabaseInfo(database_type="GeoLite2-City", build_date=build_dt.isoformat(), record_count=1000)

        self.mgr.set_mock_readers(
            city_reader=old_reader,
            city_metadata=city_meta,
            age_warning=True,
        )

        status, _ = self.mgr.analyze_ips(["93.184.216.34"])
        self.assertTrue(status.database_age_warning)

    def test_exact_shared_caveat_string(self):
        """The shared caveat string must adhere strictly to required text across all variants."""
        # Unconfigured
        unconf_caveat = get_shared_geoip_caveat()
        self.assertTrue(unconf_caveat.endswith("Source: not available"))
        self.assertIn("not a physical device or GPS", unconf_caveat)
        self.assertIn("It is never an individual person's location or physical address", unconf_caveat)
        self.assertIn("Free GeoLite data does not detect VPNs, proxies, or relays", unconf_caveat)

        # Matching dates
        caveat_match = get_shared_geoip_caveat("2026-11-13T10:00:00Z", "2026-11-13T12:00:00Z")
        self.assertTrue(caveat_match.endswith("Source: GeoLite City and ASN, built 2026-11-13"))

        # Differing dates
        caveat_diff = get_shared_geoip_caveat("2026-11-13T10:00:00Z", "2026-11-16T12:00:00Z")
        self.assertTrue(caveat_diff.endswith("Source: GeoLite City and ASN, built 2026-11-13 (City), 2026-11-16 (ASN)"))

    def test_no_path_or_env_leakage(self):
        """No local paths or environment variable names must be exposed in public API models."""
        now_dt = datetime.now(timezone.utc).isoformat()
        city_meta = GeoDatabaseInfo(database_type="GeoLite2-City", build_date=now_dt, record_count=1000)
        asn_meta = GeoDatabaseInfo(database_type="GeoLite2-ASN", build_date=now_dt, record_count=500)

        self.mgr.set_mock_readers(
            city_reader=MockCityReader(),
            asn_reader=MockASNReader(),
            city_metadata=city_meta,
            asn_metadata=asn_meta,
        )
        status, _ = self.mgr.analyze_ips(["93.184.216.34"])
        status_dict = status.model_dump()

        # Database info must only contain build_date
        db_info = status_dict.get("database") or {}
        for key, val in db_info.items():
            self.assertIn("build_date", val)
            self.assertNotIn("path", val)
            self.assertNotIn("c:\\", str(val).lower())
            self.assertNotIn("geolite2_city_path", str(val).lower())

    def test_parser_integration_evidence(self):
        """EmailParser should attach NETWORK_GEOLOCATION evidence and geo_status metadata."""
        from core.models import GeoLocationResult, GeoStatus
        raw_email = (
            "From: sender@example.com\r\n"
            "To: recipient@example.com\r\n"
            "Subject: Test GeoIP\r\n"
            "Received: from mail.example.com ([93.184.216.34]) by mx.google.com; Tue, 17 Nov 2026 10:00:00 +0000\r\n"
            "\r\n"
            "Hello world"
        )
        mock_status = GeoStatus(
            state=GeoStateEnum.OK,
            public_ips_found=1,
            lookups_attempted=1,
            lookups_succeeded=1,
            caveat=get_shared_geoip_caveat(),
        )
        mock_result = GeoLocationResult(
            ip="93.184.216.34",
            country="United States",
            country_code="US",
            city="Norwell",
            region="Massachusetts",
            latitude=42.15,
            longitude=-70.82,
            accuracy_radius_km=15,
            asn="AS15133",
            network_operator="EDGECAST",
            is_country_level=False,
        )
        with patch("core.parser.geoip_manager") as mock_mgr:
            mock_mgr.is_configured.return_value = True
            mock_mgr.analyze_ips.return_value = (mock_status, [mock_result])
            mock_mgr.lookup_ip.return_value = mock_result
            parser = EmailParser(enable_test_subnets=False)
            parsed_meta, evidence = parser.parse(raw_email)

            self.assertIn("geo_status", parsed_meta)
            geo_ev = [e for e in evidence if e.category == EvidenceCategory.NETWORK_GEOLOCATION]
            self.assertEqual(len(geo_ev), 1)
            self.assertEqual(geo_ev[0].severity, "INFO")
            self.assertIn("93[.]184[.]216[.]34", geo_ev[0].description)
            self.assertIn("Norwell", geo_ev[0].description)
            self.assertIn("EDGECAST", geo_ev[0].description)
            self.assertIn("accuracy radius 15 km", geo_ev[0].description)

    def test_cli_geoip_info(self):
        """CLI manage geoip-info prints metadata and age with zero network requests."""
        with patch("core.geoip.geoip_manager") as mock_mgr:
            mock_mgr.load_databases.return_value = {
                "city": {"status": "configured", "database_type": "GeoLite2-City", "build_date": "2026-11-13T10:00:00Z", "record_count": 1000, "age_days": 4, "age_warning": False},
                "asn": {"status": "configured", "database_type": "GeoLite2-ASN", "build_date": "2026-11-16T10:00:00Z", "record_count": 500, "age_days": 1, "age_warning": False},
                "caveat": get_shared_geoip_caveat(),
            }
            mock_mgr.city_path = "mock/path/GeoLite2-City.mmdb"
            mock_mgr.asn_path = "mock/path/GeoLite2-ASN.mmdb"
            with patch("sys.stdout", new_callable=io.StringIO) as mock_out:
                cmd_geoip_info(None)
                out = mock_out.getvalue()
                self.assertIn("GeoLite2 City Database", out)
                self.assertIn("GeoLite2 ASN Database", out)
                self.assertIn("2026-11-13", out)
                self.assertIn("1,000", out)
                self.assertIn("Zero network requests made", out)
