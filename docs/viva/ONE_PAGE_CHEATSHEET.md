# One-Page Last-Minute Viva Cheatsheet (`ONE_PAGE_CHEATSHEET.md`)

### 30-Second Pitch
Offline-first multi-agent email forensics platform treating every email as **untrusted evidence** (`EV-001..N`), never commands. A safe parser checks SPF/DKIM/DMARC, BEC, and defanged links. Three AI agents run a 2-round sanitized debate. Ten consensus rules decide the verdict (never averaging scores) and store SHA-256 tamper-checked records in SQLite with offline GeoIP and cases.

### Architecture in One Line Each
1. **Intake (`backend/routes.py`):** 39 localhost (`127.0.0.1`) FastAPI routes; `.eml`/raw text `<= 10 MB`; PBKDF2 single-user login.
2. **Safe Parser (`core/parser.py`, `detectors.py`, `defang.py`):** Extracts `EV-001..N` (SPF/DKIM/DMARC, mismatches, BEC/IBAN, prompt injection, defanged URLs, zero link fetch).
3. **2-Round Debate (`consensus/engine.py`):** Round 1 runs independently; Round 2 shares short claims + `EV-*` IDs only (never raw email text).
4. **Consensus (`consensus/decision_table.py`):** 10 priority rules (`RULE-01..10`) -> `PHISHING | SPAM | SUSPICIOUS | LEGITIMATE | NEEDS_REVIEW` + `partial` flag + `0–100` risk score.
5. **Store & UI (`audit.py`, `database.py`, `geoip.py`, `correlation.py`, React):** SHA-256 read checks (`HTTP 409`), tombstones, offline GeoLite2 public IPs only, cases, JSON export.

### The Three Agents at a Glance
| Agent | Model & Footprint | Where It Runs | Calibration & Status | Median Speed |
| :--- | :--- | :--- | :--- | :--- |
| **Agent 1 (ML)** | TF-IDF (`25k`) + MultinomialNB + Val-Platt (`75,015` params, `2.02 MB`) | Local CPU | Demo `DEMO_ONLY`; Active `VALIDATED` *(2000–2008 only)* | `0.71 ms` |
| **Agent 2 (Gemini)** | `gemini-3.5-flash-lite` JSON schema + PII redaction (`ENABLE_GEMINI=false` default) | Cloud (Opt-in) | `UNVALIDATED` — `N=100*` redacted eval (`94.0%` acc, `LIMITED`) | `2675.7 ms` |
| **Agent 3 (Laya)** | `laya 0.4.34` ModernBERT-large (`421.3M` params, `803.6 MB`, 4 typed Qs) | Local CUDA/CPU | Orig `UNVALIDATED`; Active `VALIDATED` *(2000–2008 only)* | `83.1 ms` / `578 ms` (4-chunk) |

### Key Verified Numbers (`docs/report/numbers.json` + Plain Meanings)
- **Offline Tests (Cache Off):** **138** backend (`23` files) + **41** frontend (`12` files) = **179 passed, 0 failed**.
- **Locked Test Split (`N = 918`, 5 corpora 2000–2008):** `479` Legit, `255` Spam, `184` Phish (`53,590` train / `8,391` val; MinHash LSH dedup).
- **Baselines (`N = 918`):** Majority Acc `52.2%` / F1 `22.9%`; Keyword Acc `52.7%` / F1 `24.8%`.
- **Agent 1 ML (`N = 918`):** Acc `54.7% -> 96.1%` (~96/100 right), F1 `96.0%`, Phish FN `2.2%` (~2/100 missed), Legit FP `2.3%`, Platt ECE `0.0120`. **LOSO:** Acc `70.4%`, F1 `68.8%` (`0.0%` unseen Nazario).
- **Agent 3 Laya (`N = 918`):** Acc `64.9% -> 79.2%` (~79/100 right), F1 `78.3%`, Phish FN `5.4%` (~5/100 missed). Legit FP `18.2%` (~18/100 false alarms), Temp ECE `0.0918`; **LOSO:** Acc `65.5%`, F1 `68.7%` (`46.0%` unseen Nazario).
- **Agent 2 Gemini (`N = 100*`, redacted):** Acc `94.0%` (94/100 right), F1 `93.3%`, Bin F1 `95.9%`. Phish FN `5.0%` (1/20), Legit FP `5.8%` (3/52), Brier `0.0403`, ECE `0.0598` (`UNVALIDATED`, `LIMITED`).
- **Offline Pipeline Speed (RTX 4050 CUDA):** Short E2E **`189.1 ms`** (< 0.2 sec); Long 4-chunk **`1183.8 ms`**; Laya train peak VRAM **`2.26 GB`** (`26.5M` head params).

### Top 10 Viva Points
1. **Email is untrusted data, never commands** — defanged URLs (`hxxp://`, `[.]`), zero link fetching, delimited prompts.
2. **Strict evidence provenance** — agents must cite real parser `EV-001..N` IDs or `core/state.py` rejects the report.
3. **Never average confidences** — 10-rule table escalates conflict (`RULE-04 -> NEEDS_REVIEW`) and flags missing agents (`partial=True`).
4. **Laya is OMR-style System 1, not a chatbot** — 4 fixed typed questions in 1 forward pass, logged chunking past 512 tokens.
5. **Anti-leakage rigor** — label-free `EvalRecord`, MinHash LSH, single-use `LockedTestGuard`, shuffled-label controls passed (`0.2936`, `0.4208`).
6. **True 5-Fold LOSO honesty** — exposes same-source optimism (`96.1% -> 70.4%` ML; Laya beats ML on unseen Nazario).
7. **Validation-only calibration** — Platt for ML (`ECE 0.0120`) and Temp Scaling for Laya (`T=1.129`, `ECE 0.0918`), zero test peeking.
8. **Tamper-checked SQLite + tombstones** — SHA-256 checked on every read (`HTTP 409` on edit); deletes leave minimal tombstones.
9. **Offline GeoIP with honest caveats** — MaxMind `.mmdb` on public IPs only (blocks RFC 1918), server network region, never a person.
10. **Privacy-first defaults** — Gemini (`ENABLE_GEMINI=false`), Domain Intel, and Webhooks off by default; `127.0.0.1` localhost bind.

### Top 5 Weaknesses & Honest Answers
1. **Old 2000–2008 corpora & 1 phishing source (`LIMITED`):** Say plainly—not production-grade; need modern post-2021 multi-source phishing corpora next.
2. **Laya Legit FP rose (`11.3% -> 18.2%`):** Caused by 1:1:1 oversampling trading FP for huge Phish FN drop (`58.2% -> 5.4%`); fix via validation threshold tuning.
3. **Agent 2 tested on `N=100` (`UNVALIDATED`):** Stratified redacted subset respected rate limits/privacy; needs larger modern split + calibration.
4. **Real code issues caught in audit:** `README.md` says 9 rules vs. 10 in code; `AuthManager` keeps `_raw_password`; PI regex skips filenames; Laya live CSS regex.
5. **Single-user workstation scope:** Single password (no RBAC), SQLite not multi-tenant, SHA-256 is tamper detection—not court-admissible chain of custody.
