# MaxMind GeoLite2 (Offline .mmdb) Setup Guide

This platform uses local, offline MaxMind GeoLite2 databases (`.mmdb` format) for approximate network-level IP geolocation and Autonomous System (ASN) resolution.

<!-- TODO: User to confirm exact attribution wording against MaxMind's license page at https://www.maxmind.com/en/geolite2/eula -->

---

## 1. Zero-Network & Privacy Principles

1. **Strictly Offline at Runtime:** The platform never makes outbound network calls to MaxMind, never performs live IP lookups, and never downloads databases automatically.
2. **No License Keys in the App:** The application does **not** ingest, read, print, or require MaxMind license keys. License keys are never stored in application code or configuration.
3. **No Fallback Mock Tables:** If database files are missing or unreadable, the platform honestly reports `DB_NOT_CONFIGURED`. No synthetic or made-up locations are returned at runtime.
4. **Public Routable IPs Only:** RFC 1918 private addresses, loopback, link-local, multicast, reserved, and RFC 5737 documentation networks are never queried.

---

## 2. Obtaining the GeoLite2 Databases

1. **Create a Free MaxMind Account:**
   - Sign up for a free account at [MaxMind GeoLite2 Sign-Up](https://www.maxmind.com/en/geolite2/signup).
2. **Download Binary Database Files:**
   - Navigate to the download portal and download the Gzip archives for:
     - **GeoLite2 City** (`.mmdb`)
     - **GeoLite2 ASN** (`.mmdb`)
   - Extract the `.tar.gz` archives to retrieve `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb`.

---

## 3. Database Placement & Configuration

### Default Location (Recommended)
Place the extracted files directly into the project's `data/geoip/` directory:
```
c:\project\
└── data\
    └── geoip\
        ├── GeoLite2-City.mmdb
        └── GeoLite2-ASN.mmdb
```
The platform automatically detects databases placed in `data/geoip/`.

### Custom Paths via Environment Variables
Alternatively, configure custom file paths in your local `.env` file (or system environment):
```bash
GEOLITE2_CITY_PATH=data/geoip/GeoLite2-City.mmdb
GEOLITE2_ASN_PATH=data/geoip/GeoLite2-ASN.mmdb
```

> [!NOTE]
> Environment variable names and filesystem paths are internal to the backend and are **never** displayed in the user interface.

---

## 4. 30-Day Update Requirement

Under the MaxMind GeoLite2 End User License Agreement (EULA), users must keep database files current by updating them at least once every **30 days**.

- The platform inspects the database's internal build timestamp (`build_epoch`) upon startup.
- If a database is older than 30 days, the platform flags `database_age_warning: true` and displays an advisory: *"GeoIP database is older than 30 days. Update it."* on both the location card and the System Status dashboard.

---

## 5. Automated Updates with `geoipupdate` (External Tool)

To automate updates without touching the application runtime:

1. Install MaxMind's official [geoipupdate](https://github.com/maxmind/geoipupdate) CLI utility.
2. Create a `GeoIP.conf` file in an external, secure directory (or gitignored location):
   ```ini
   AccountID YOUR_ACCOUNT_ID
   LicenseKey YOUR_LICENSE_KEY
   EditionIDs GeoLite2-City GeoLite2-ASN
   DatabaseDirectory c:\project\data\geoip
   ```
3. Run `geoipupdate` on a weekly cron job or Windows Task Scheduler task outside the platform.

---

## 6. CLI Verification Command

To inspect the build date, database type, record count, and age of loaded databases without starting the web server or making any network calls:

```powershell
python scripts/manage.py geoip-info
```

Sample output:
```
=== GeoLite2 Database Information ===
City Database:
  Status: Configured
  Path: data/geoip/GeoLite2-City.mmdb
  Type: GeoLite2-City
  Build Date: 2026-11-13T22:55:00Z (4 days ago)
  Record Count: 4,120,495

ASN Database:
  Status: Configured
  Path: data/geoip/GeoLite2-ASN.mmdb
  Type: GeoLite2-ASN
  Build Date: 2026-11-16T13:45:00Z (1 days ago)
  Record Count: 854,920
```

---

## 7. Required Attribution

In accordance with the GeoLite2 EULA, this platform includes the following notice:

> *"This product includes GeoLite2 data created by MaxMind, available from [https://www.maxmind.com](https://www.maxmind.com)."*
