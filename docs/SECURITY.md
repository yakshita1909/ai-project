# Security & Authentication Architecture

**Document Version:** 1.0.0  
**Updated:** 2026-11-17  

---

## 1. Single-User Access Control & Authentication Model

The Email Threat Detection Platform features a single-user security model for forensic investigators:

- **Configuration:** Configured via the `APP_PASSWORD` environment variable.
- **Password Storage & Hashing:**
  - Passwords are **never stored in plaintext** in memory, disk, or transmitted to the client.
  - Hashing utilizes **PBKDF2-HMAC-SHA256** with a randomly generated 16-byte cryptographic salt and 100,000 iterations (`hashlib.pbkdf2_hmac`).
- **Timing Attack Resistance:**
  - Password comparisons utilize `hmac.compare_digest` to prevent timing-based side-channel attacks.
- **Session Tokens:**
  - Upon successful authentication, a cryptographically secure 32-byte URL-safe token is generated (`secrets.token_urlsafe(32)`).
  - Sessions are tracked in durable SQLite storage with an expiration timestamp (default: 24 hours).
  - Both **HttpOnly Session Cookies** (`session_token`) and **HTTP Bearer Tokens** (`Authorization: Bearer <token>`) are supported.
- **Brute-Force & Rate Limiting:**
  - Failed login attempts are tracked per client IP.
  - If more than **5 failed attempts** occur within a 60-second window, the client IP is blocked and receives `HTTP 429 Too Many Requests` with a `Retry-After: 60` header.
- **Unauthenticated Development Mode:**
  - If `APP_PASSWORD` is unset or empty, the platform operates in local-only mode.
  - The middleware strictly restricts traffic to `127.0.0.1`, `localhost`, and `::1`. Any external host attempt is rejected with `HTTP 403 Forbidden`.
  - The System Status dashboard displays a prominent notice: *"No authentication configured (running in local development mode on 127.0.0.1)"*.

---

## 2. Protected vs. Unauthenticated API Endpoints

| Endpoint | Method | Authentication | Purpose |
|---|---|---|---|
| `/api/health` | `GET` | **Public** | Monitoring and agent readiness status check. |
| `/api/auth/login` | `POST` | **Public** (Rate Limited) | Single-user password verification; issues session cookie/token. |
| `/api/auth/status` | `GET` | **Public** | Reports whether auth is enabled and if caller is authenticated. |
| `/api/auth/logout` | `POST` | **Protected** | Revokes session token and clears cookie. |
| `/api/ready` | `GET` | **Protected** | System component readiness smoke test. |
| `/api/investigate` | `POST` | **Protected** | Synchronous RFC 5322 email investigation. |
| `/api/investigate/file` | `POST` | **Protected** | File upload (.eml, .txt, .msg) investigation. |
| `/api/submit` | `POST` | **Protected** | Asynchronous investigation queue. |
| `/api/progress/{task_id}` | `GET` | **Protected** | Investigation progress polling. |
| `/api/investigations` | `GET` | **Protected** | List investigation summaries (with sender masking). |
| `/api/investigations/{id}` | `GET` | **Protected** | Retrieve investigation and verify SHA-256 state hash. |
| `/api/investigations/{id}/export` | `GET` | **Protected** | Export full state as JSON with audit record. |
| `/api/investigations/{id}` | `DELETE` | **Protected** | User-initiated deletion with permanent SQLite tombstone. |
| `/api/blocklist/import` | `POST` | **Protected** | Import user CSV/TXT IP and domain blocklist. |
| `/api/blocklist/status` | `GET` | **Protected** | View blocklist indicators and import metadata. |
| `/api/blocklist` | `DELETE` | **Protected** | Clear imported blocklist indicators. |
| `/api/retention/status` | `GET` | **Protected** | Inspect `RETENTION_DAYS` policy and tombstone counts. |
| `/api/retention/purge` | `POST` | **Protected** | Trigger retention purge of expired records. |

---

## 3. Cryptographic State & Persistence Integrity

- **Durable Storage:** All investigations, evidence, debate messages, consensus verdicts, and audit entries are persisted to SQLite (`data/threat_platform.db`).
- **Integrity Verification on Read:** Every retrieval operation re-computes `compute_state_hash()` over all state fields and matches it against the stored SHA-256 state hash. Tampered records immediately return `HTTP 409 Conflict`.
- **Permanent Tombstones:** Deletion (either user-initiated or retention purge) deletes active payload rows while writing immutable tombstone records preserving the `investigation_id`, `deleted_at`, `reason`, `last_state_hash`, and `email_sha256`.

---

## 4. Privacy, Masking, and Network Boundaries

- **Sender Privacy Masking:** In list views (`/api/investigations`), mailbox local-parts are masked by default (e.g. `j***e@domain.com`). The full address is only revealed upon explicit user request on the detail view.
- **Zero-Network Policy on Email Targets:** The platform never resolves DNS, never queries external WHOIS servers, never dereferences URLs, and never loads remote images found in untrusted emails.
- **Local Blocklist Only:** IP and domain reputation matching is performed strictly against offline user-imported blocklists. When no blocklist is loaded, reputation is honestly reported as `"IP reputation not configured"`, never `"clean"`.
