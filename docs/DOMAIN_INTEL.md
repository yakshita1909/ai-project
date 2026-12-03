# Domain Intelligence Enrichment Guide & Troubleshooting

The **Domain Intelligence** module provides optional, manual, analyst-confirmed passive DNS (`A`, `AAAA`, `MX`, `TXT`) and RDAP registration lookups for domains extracted from email headers and URLs.

> **Security & Privacy Policy:**
> - **Disabled by default** (`ENABLE_DOMAIN_INTEL=false`) to prevent accidental DNS tripwires or attacker attribution.
> - **Allowed protocols:** DNS (`A`, `AAAA`, `MX`, `TXT`) via configured local/system resolvers and HTTPS RDAP queries strictly to registry endpoints (`https://rdap.org/domain/...`).
> - **Forbidden protocols:** Direct HTTP/HTTPS/SMTP connections to target domains, link traversal, or redirect following are strictly forbidden.
> - **Private IP Blocking:** Any domain resolving to RFC 1918, loopback, link-local, multicast, or reserved IP addresses is flagged as `BLOCKED_PRIVATE_ADDRESS` and is **never geolocated**.

---

## 1. Library Verification & Installation

Domain Intelligence relies on the pinned `dnspython` library (`dnspython==2.7.0` in `requirements.txt`). If it is missing, lookups will return `RESOLVER_UNAVAILABLE` with the message *"DNS library missing: see docs/DOMAIN_INTEL.md"*.

### Check if `dnspython` is installed
```powershell
python -c "import dns.resolver; print(dns.__version__)"
```

If you see `ModuleNotFoundError: No module named 'dns'`, install the pinned dependency:
```powershell
pip install dnspython==2.7.0
```
After installation, restart the backend server.

---

## 2. Enabling Domain Intelligence

Set the environment variable in your shell or `.env` file before starting the backend:

**PowerShell:**
```powershell
$env:ENABLE_DOMAIN_INTEL = "true"
```

Verify the feature status at `GET /api/domain-intel/status`.

---

## 3. Troubleshooting DNS & Firewall Issues (Windows / Linux)

### A. DNS Resolver Unavailable (`RESOLVER_UNAVAILABLE`)
This indicates either `dnspython` is not installed, the machine is offline, or the system DNS resolver is misconfigured/unreachable.

1. **Check active DNS servers on Windows:**
   ```powershell
   ipconfig /all | Select-String "DNS Servers"
   ```
2. **Test basic DNS resolution (safe test domain only):**
   ```powershell
   nslookup example.com
   ```
   > **Warning:** Never run manual lookups against untrusted domains extracted from live phishing emails. Use `example.com` for connectivity testing.

### B. Timeouts (`TIMEOUT`)
Queries are strictly bounded to **5.0 seconds** per domain and a maximum of **5 domains** per run to prevent hangs or resource exhaustion.

- **Windows multi-adapter DNS failover:** Windows machines with WSL, Hyper-V, Docker, or VPN adapters often list unreachable virtual nameservers ahead of the active Wi-Fi/Ethernet DNS server. The resolver uses a shorter per-nameserver try timeout (`<= 1.0s`) within the shared `5.0s` budget and caches the first responding nameserver so subsequent record types (`AAAA`, `MX`, `TXT`) and domains resolve rapidly.

1. **Check firewall egress rules:**
   - **DNS:** Outbound **UDP/TCP port 53** to your configured DNS resolver (or DoH/DoT proxy if configured on the OS).
   - **RDAP:** Outbound **TCP port 443** to `rdap.org` (and delegated IANA RDAP registries).
2. **Corporate Proxy / VPN:** If running behind a strict corporate proxy or air-gapped network, external DNS/RDAP lookups will time out.

### C. RDAP Registry Unavailable (`RDAP_UNAVAILABLE`)
DNS succeeded, but the RDAP registry service (`https://rdap.org/domain/...`) could not be reached, timed out, or returned HTTP 429 / 5xx.
- Wait a few moments and click **Retry** if rate-limited.
- Verify HTTPS access to `https://rdap.org/domain/example.com`.

---

## 4. Reading Request IDs in Server Logs

Every domain enrichment request generates a unique **Request ID** (e.g., `REQ-A1B2C3D4`) displayed in the UI feedback banner.

To protect privacy, backend logs **never contain email body content or full domain lists**. Logs record only:
- `request_id`
- `route`
- `investigation_id`
- `domains_count` or `state`
- Exception class name (`exc=...`) on server errors

### How to find a Request ID in logs

**PowerShell:**
```powershell
Select-String -Path .\logs\server.log -Pattern "REQ-A1B2C3D4"
```

**Linux / macOS:**
```bash
grep "REQ-A1B2C3D4" server.log
```

Example log entries:
```text
[INFO] Domain enrichment started: request_id=REQ-A1B2C3D4 route=/api/investigations/INV-19B3102D/enrich-domains investigation_id=INV-19B3102D domains_count=2
[ERROR] Domain enrichment error: request_id=REQ-A1B2C3D4 route=/api/investigations/INV-19B3102D/enrich-domains investigation_id=INV-19B3102D exc=TimeoutError: ...
```

---

## 5. Structured Status Reference

### Per-Domain Statuses
| Status | Category | Description |
| :--- | :--- | :--- |
| `OK` | Valid Finding | DNS records and/or RDAP registration metadata retrieved successfully. |
| `NXDOMAIN` | Valid Finding | Domain does not exist in authoritative DNS (common for expired or fake lookalike domains). Recorded as evidence, not an error. |
| `NO_RECORDS` | Valid Finding | Domain exists in DNS, but has no A, AAAA, MX, or TXT records. Recorded as evidence, not an error. |
| `BLOCKED_PRIVATE_ADDRESS` | Valid Finding (Alert) | Domain resolved to a private, loopback, or reserved IP (RFC 1918/5735). Flagged as HIGH severity and **never geolocated**. |
| `TIMEOUT` | Infrastructure Failure | DNS or RDAP lookup exceeded the 5.0-second limit. |
| `RESOLVER_UNAVAILABLE` | Infrastructure Failure | Missing `dnspython` library, offline host, or unreachable DNS nameserver. |
| `RDAP_UNAVAILABLE` | Infrastructure Failure | DNS resolved, but the RDAP registry was unreachable or rate-limited. |
| `ERROR` | Infrastructure Failure | Unexpected error during lookup. Check logs with the Request ID. |

### Overall Run States
- **`DONE`**: All candidate domains returned valid findings (`OK`, `NXDOMAIN`, `NO_RECORDS`, or `BLOCKED_PRIVATE_ADDRESS`), or no candidate domains existed.
- **`PARTIAL`**: Some domains succeeded with valid findings while others experienced infrastructure failures.
- **`FAILED`**: Nothing could be queried at all (all domains hit infrastructure failures).
