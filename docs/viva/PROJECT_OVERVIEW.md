# Project Overview & Viva Study Guide (`PROJECT_OVERVIEW.md`)

**Project:** Multi-Agent AI-Powered Email Threat Detection, Geolocation, and Digital Forensic Intelligence Platform.
**Goal of this guide:** Simple English + Hinglish + real-life analogies. Every fact cites real repo code, configs, or stored runs.

---

## 1. Spoken Pitches (Say Aloud in Viva)

### 30-Second Pitch
> "I built an offline-first email forensics platform. It treats every email as untrusted evidence, never as commands. First, a parser extracts headers, authentication checks, links, and attack clues into indexed evidence items (`EV-001`..`EV-N`). Next, three different AI agents run a two-round debate using clean summaries only. Finally, ten fixed consensus rules decide the verdict, store a SHA-256 tamper-checked record in SQLite, and map public mail servers offline."

*Hinglish recall:* "Yeh ek offline-first email forensics system hai. Pehle parser pakke proof (`EV-001..N`) nikalta hai. Phir 3 alag AI agents 2-round debate karte hain. Aakhir me 10 fixed rules final verdict dete hain aur SHA-256 seal ke sath SQLite me save karte hain."

### 3-Minute Explanation (Step-by-Step)
1. **Why this problem matters (30 sec):**
   - Single spam filters miss clever phishing and Business Email Compromise (BEC — nakli CEO ya vendor bankar paise mangna).
   - Cloud AI tools leak private emails to outside servers. Attackers can also trick them with hidden prompt injection text.
   - Black-box scores rarely show *which* header or link caused the alarm.

2. **Safe Parsing & Evidence Layer (45 sec):**
   - The analyst uploads an `.eml` file or pastes raw text up to 10 MB (`backend/routes.py:MAX_EMAIL_TEXT_BYTES`).
   - `EmailParser.parse()` (`core/parser.py:L62`) extracts **SPF** (sender server ID check), **DKIM** (cryptographic seal), and **DMARC** (domain alignment rule).
   - *Analogy:* SPF/DKIM/DMARC is like checking a courier's ID badge and the wax seal on a parcel.
   - It flags `From`/`Reply-To` mismatches, BEC bank-change patterns (`core/detectors.py`), and prompt injection.
   - All URLs are defanged (`core/defang.py:defang_url`) so links become non-clickable text and are never visited.
   - Offline **GeoIP** (`core/geoip.py`) checks only public server IPs and warns that location is approximate.

3. **Three AI Agents & Two-Round Debate (45 sec):**
   - `ThreatInvestigationEngine.run_investigation()` (`consensus/engine.py:L134`) runs three distinct agents:
     - **Agent 1 (`agents/ml_agent.py`):** Local CPU TF-IDF + Naive Bayes model (`0.71 ms` per email).
     - **Agent 2 (`agents/gemini_adapter.py`):** Opt-in cloud Gemini (`gemini-3.5-flash-lite`) with PII redaction (`ENABLE_GEMINI=false` by default).
     - **Agent 3 (`agents/laya_agent.py`):** Local ModernBERT-large **Laya** typed-decision model (`laya==0.4.34`, `83.1 ms` on GPU).
   - In Round 1, agents score independently. In Round 2, they read sanitized peer summaries and `EV-*` IDs only.

4. **Consensus, Storage & Honest Results (60 sec):**
   - **Consensus** (`consensus/decision_table.py:DECISION_TABLE`) uses 10 fixed priority rules and never averages agent confidences.
   - *Analogy:* Like a panel of doctors where an absent doctor is noted as "Partial", not ignored.
   - Records save to **SQLite** (`core/database.py`) with **SHA-256** hash checks (`core/state.py:compute_state_hash`) to detect tampering.
   - On `918` locked historical emails (2000–2008), training raised ML accuracy `54.7% -> 96.1%` (~96 of 100 right).
   - Fine-tuning raised Laya accuracy `64.9% -> 79.2%` (~79 of 100 right), while opt-in Gemini hit `94.0%` on `N = 100` emails.
   - True Leave-One-Source-Out (LOSO) scored `70.4%` (ML) and `65.5%` (Laya). All results are marked **LIMITED**, not production-grade.

---

## 2. What I Have Built (Feature Audit & Git History)

*Rule:* A feature is `Implemented` only if a live UI or API caller reaches that code.

| Goal Area | Feature | Status | Code Evidence |
| :--- | :--- | :--- | :--- |
| **Detection** | RFC 5322 / MIME parsing, attachment SHA-256, risky extension checks | **Implemented** | `core/parser.py:EmailParser.parse` (L62) |
| **Detection** | BEC impersonation, lookalike domains, IBAN/ABA payment fraud | **Implemented** | `core/detectors.py:scan_bank_details` (L91), `LookalikeDomainDetector` (L234) |
| **Detection** | Prompt-injection shield (headers, subject, body) | **Partial** | `core/parser.py`, `consensus/decision_table.py:has_prompt_injection` (L41). *Gap:* skips attachment filenames. |
| **Headers & Routing** | SPF, DKIM, DMARC extraction & `From`/`Reply-To` mismatch | **Implemented** | `core/parser.py:EmailParser.parse` |
| **Headers & Routing** | Sequential `Received` hop chain with forgery warning | **Implemented** | `core/relay.py:parse_received_hops` (L24), `/api/investigations/{id}/relay-trace` |
| **Intelligence** | Offline MaxMind GeoLite2 City/ASN (public IPs only + caveat) | **Implemented** | `core/geoip.py:GeoIPManager` (L114), `is_public_routable_ip` (L65) |
| **Intelligence** | Local user-imported IP/domain blocklist | **Implemented** | `core/blocklist.py:BlocklistManager` (L23), `/api/blocklist*` |
| **Intelligence** | Live DNS/RDAP domain enrichment (`ENABLE_DOMAIN_INTEL=false` default) | **Implemented (Opt-in)** | `core/domain_intel.py:DomainIntelService` (L100), `/enrich-domains` |
| **Cases & Correlation** | Cross-investigation indicator linking (filters freemail/ESP noise) | **Implemented** | `core/correlation.py:CorrelationEngine` (L41), `config/correlation_allowlist.json` |
| **Cases & Correlation** | Analyst cases, notes, campaign confirmation, JSON export | **Implemented** | `core/correlation.py:CaseService` (L256), `/api/cases*`, `CasesPage.tsx` |
| **Interface & Reporting** | React + TypeScript dashboard & 39 localhost REST endpoints | **Implemented** | `frontend/src/App.tsx`, `frontend/src/pages/*.tsx`, `backend/routes.py` |
| **Interface & Reporting** | Alert center + optional privacy-safe webhooks | **Implemented (Opt-in)** | `core/alerts.py:AlertService` (L39), `AlertCenterModal.tsx` |
| **Evidence & Privacy** | URL/IP defanging (`hxxp://`, `[.]`) & zero link fetching | **Implemented** | `core/defang.py:defang_url` (L18), `extract_and_defang_urls` (L51) |
| **Evidence & Privacy** | Append-only SQLite + SHA-256 verification + deletion tombstones | **Implemented** | `core/database.py:DatabaseManager` (L26), `core/audit.py`, `core/retention.py` |
| **Evidence & Privacy** | Sender masking in lists + single-user PBKDF2 login | **Partial** | `core/privacy.py:mask_email_address` (L10), `core/auth.py:AuthManager` (L29). *Missing:* multi-user RBAC. |
| **AI Architecture** | Agent 1 (ML) + Agent 3 (Laya) + 2-round debate + 10-rule consensus | **Implemented (Limited eval)** | `agents/ml_agent.py`, `agents/laya_agent.py`, `consensus/engine.py`, `eval/`, `training/` |
| **AI Architecture** | Agent 2 (Gemini cloud adapter, `gemini-3.5-flash-lite`) | **Implemented (Opt-in; N=100 eval)** | `agents/gemini_adapter.py:GeminiAdapter` (L41), `eval/gemini_eval.py` |
| **Operations** | Inline SMTP mail blocking, multi-tenant SSO, post-2021 email eval | **Not implemented** | Explicitly outside scope (`docs/report/Email_Threat_Platform_Project_Synopsis_Updated.docx` Table 8) |

### Build History (From `git log`)
- **Commit `726a968` (`2026-11-16`, 87 files, 18,088 lines):** Built core parser, Agents 1/2/3, and 9-rule consensus. Also added initial audit store, synthetic samples, React UI, and core tests.
- **Uncommitted Working-Tree Phases (verified on disk via `git status`):**
  - Added durable SQLite WAL storage (`core/database.py`), PBKDF2 auth (`core/auth.py`), retention tombstones (`core/retention.py`), blocklist (`core/blocklist.py`), and alerts (`core/alerts.py`).
  - Added offline GeoLite2 (`core/geoip.py`), relay trace (`core/relay.py`), BEC/payment detectors (`core/detectors.py`), and `RULE-10` (`consensus/decision_table.py`).
  - Added correlation and cases (`core/correlation.py`), opt-in domain intel (`core/domain_intel.py`), and offline evaluation (`eval/`).
  - Added ML/Laya training + LOSO (`training/`), opt-in Gemini eval (`eval/gemini_eval.py`), and `/status` Agent 2 UI fix (`frontend/src/pages/StatusPage.tsx`).

---

## 3. Architecture Walkthrough (Journey of One Email)

*Hinglish & Analogy:* Airport security jaisa flow hai. Pehle X-ray machine (`EmailParser`) har item note karti hai (`EV-001..N`). Phir 3 specialists (`Round 1`) check karke short notes share karte hain (`Round 2`). Aakhir me chief officer 10 rules se verdict nikal kar wax seal (`SHA-256`) laga deta hai.

```text
[1. Upload .eml / Paste Text] (POST /api/investigate or /investigate/file, max 10 MB)
              |
              v
[2. Deterministic Safe Parser] (core/parser.py:EmailParser.parse -> EV-001..EV-N)
    - SPF/DKIM/DMARC, From/Reply-To mismatch, Received hops (core/relay.py)
    - BEC/Payment/Lookalike (core/detectors.py), Prompt-Injection check, Defang URLs
    - Offline GeoIP for public IPs only (core/geoip.py) [Domain Intel OFF by default]
              |
              v
[3. Round 1 Independent Agents] (consensus/engine.py:ThreatInvestigationEngine)
    +-------------------+   +---------------------+   +--------------------+
    | Agent 1: ML (CPU) |   | Agent 2: Gemini     |   | Agent 3: Laya GPU  |
    | agents/ml_agent   |   | agents/gemini_adapt |   | agents/laya_agent  |
    +---------+---------+   +----------+----------+   +---------+----------+
              \                        |                        /
               v                       v                       v
[4. Sanitized Debate Messages] (consensus/engine.py:L165-183 — claims & EV-IDs ONLY)
              |
              v
[5. Round 2 Structured Revision] (analyze_round2() -> revised_from_round1 flag)
              |
              v
[6. 10-Rule Consensus Engine] (consensus/decision_table.py:DECISION_TABLE)
    -> Final Verdict + partial flag + reasons[] + bounded 0-100 risk_indicator
              |
              v
[7. Tamper-Evident Persistence & UI]
    - SHA-256 hash (core/state.py) -> SQLite WAL (core/audit.py, core/database.py)
    - Correlation & cases (core/correlation.py) + React UI (InvestigationDetailPage.tsx)
```

### Step-by-Step Code Path
1. **Intake:** `NewAnalysisPage.tsx` calls `POST /api/investigate/file` (`backend/routes.py:L436`), gated by `require_auth` (`L73`) and `10 MB` cap (`MAX_EMAIL_TEXT_BYTES`, `L66`).
2. **Parse & Evidence IDs:** `EmailParser.parse()` (`core/parser.py:L62`) builds `EvidenceItem` records (`EV-001..EV-N`, regex `^EV-\d{3}$` in `core/models.py:L114`). It runs `defang_url()` (`core/defang.py:L18`), `parse_received_hops()` (`core/relay.py:L24`), `scan_bank_details()` (`core/detectors.py:L91`), and `GeoIPManager.analyze_ips()` (`core/geoip.py:L348`).
3. **Round 1:** `ThreatInvestigationEngine.run_investigation()` (`consensus/engine.py:L134`) hashes raw input (`email_sha256`) and runs all 3 agents concurrently via `asyncio.gather()` (`L155-161`). `state.append_report()` (`core/state.py:L73`) rejects any invented `EV-*` ID.
4. **Round 2 Debate:** `consensus/engine.py:L165-199` builds `DebateMessage` objects with verdict, confidence, 2 finding lines, and cited `EV-*` IDs only. Raw email text is never passed between agents.
5. **Consensus:** `synthesize_consensus()` (`consensus/engine.py:L208`) checks `DECISION_TABLE` (`consensus/decision_table.py:L152`) top-to-bottom and picks the first matching rule. It computes `compute_deterministic_risk_indicator()` (`consensus/engine.py:L37`).
6. **Hash & Store:** `InvestigationAuditStore.store()` (`core/audit.py:L52`) verifies `compute_state_hash()` (`core/state.py:L22`), writes to SQLite (`core/database.py:save_investigation`, `L200`), indexes indicators (`core/correlation.py:L165`), and sends JSON to `InvestigationDetailPage.tsx`.

---

## 4. Tools & Technologies (What, Why & Trade-Off)

*Honesty rule:* Documented reasons cite repo files. Undocumented choices are clearly labeled *"Reason not documented; a defensible rationale is: ..."*.

| Tool & Exact Version | What It Does Here | Why Chosen (Documented vs. Rationale) | Alternative & Trade-Off |
| :--- | :--- | :--- | :--- |
| **Python `3.13.14`** | Backend API, parser, ML, Laya, training, eval | **Documented:** Required by `.agent/rules/project-rules.md:L46` ("Python 3.11+"). | Go/Node.js: faster raw HTTP, but lacks PyTorch, scikit-learn, and Laya. |
| **FastAPI `0.163.1` + Uvicorn** | Localhost (`127.0.0.1`) async API with 39 routes | **Documented:** Required by `.agent/rules/project-rules.md:L46`. | Flask: synchronous by default; harder async fan-out across 3 agents. |
| **Pydantic `2.14.3` (v2)** | Strict versioned agent report & evidence schemas | **Documented:** Required by `.agent/rules/project-rules.md:L22`. | Plain `dataclasses`: less code, but no automatic runtime JSON validation. |
| **React `^19.0.0` + TS `~5.7.2` + Vite `^6.4.6` + Zod `^4.6.7`** | Analyst web UI + strict runtime JSON checks | **Documented:** React + TS (Vite) required by `.agent/rules/project-rules.md:L46`. Zod: *Reason not documented; a defensible rationale is:* catches malformed backend payloads (`evidenceContract.test.ts`). | Next.js: adds SSR server complexity unneeded for a local single-user app. |
| **SQLite (WAL mode, `sqlite3`)** | Durable append-only investigations, cases, tombstones | **Documented:** Durable local persistence (`docs/SECURITY.md:L59`). Choice over Postgres: *Reason not documented; a defensible rationale is:* zero-setup single-file offline DB for Windows. | PostgreSQL: stronger multi-user writes, but needs a separate DB server. |
| **scikit-learn `1.9.1` + joblib `1.6.0`** | Agent 1 TF-IDF + MultinomialNB + Platt calibration | **Documented:** `.agent/rules/project-rules.md:L30` specifies TF-IDF + Naive Bayes. | XGBoost/SVM: slightly stronger on some tasks, but slower and heavier. |
| **laya `0.4.34`** | Agent 3 local typed-decision model (`ModernBERT-large`) | **Documented:** `.agent/rules/project-rules.md:L32` requires pinned local `laya`. | Local generative LLM (Llama-3): slower, higher VRAM, prompt-injectable free text. |
| **PyTorch `2.14.1+cu126` + Transformers `5.23.0`** | CUDA/CPU tensor runtime & ModernBERT backbone | **Documented:** Required runtime of `laya==0.4.34` (`requirements.txt:L5-6`, `docs/VERIFIED_ASSUMPTIONS.md`). | ONNX Runtime: fast inference, but lacks `laya.train` fine-tuning support. |
| **Gemini REST (`httpx >=0.27.0`, `gemini-3.5-flash-lite`)** | Opt-in Agent 2 cloud reasoning (`agents/gemini_adapter.py:L54`) | **Documented:** `.agent/rules/project-rules.md:L31` requires opt-in redacted Gemini adapter. | OpenAI/Anthropic API: similar semantics with identical cloud privacy risk. |
| **MaxMind GeoLite2 + `maxminddb 2.6.3`** | 100% offline public IPv4 City & ASN lookups | **Documented:** `.agent/rules/project-rules.md:L20` & `docs/GEOIP.md` require offline GeoIP. | Online IP API: leaks investigated IPs and breaks offline mode. |
| **dnspython `2.7.0`** | Opt-in live DNS/SPF/DMARC lookup (`core/domain_intel.py`) | **Documented:** `docs/DOMAIN_INTEL.md` (multi-adapter DNS failover on Windows). | `socket.getaddrinfo`: cannot query MX or TXT DNS records. |
| **pytest `>=8.0` + Vitest `^5.1.0` + RTL `^16.3.3`** | Offline automated backend (138) & frontend (41) tests | **Documented:** `requirements.txt:L10-11`, `frontend/package.json:L20-27`. Vitest over Jest: *Reason not documented; a defensible rationale is:* native Vite/TS speed with zero Babel setup. | Jest/unittest: heavier setup or slower startup with Vite. |
| **Windows 11 + RTX 4050 (6 GB) + Antigravity IDE** | Local GPU training, PowerShell CLI, agentic dev/audits | **Documented:** Windows without `make` required by `.agent/rules/project-rules.md:L47`. Antigravity: *Reason not documented; a defensible rationale is:* speeds structured audits and verification under `project-rules.md`. | Plain VS Code + manual terminal: slower multi-file checks and report automation. |

---

## 5. Models in Detail ("Model Cards")

### Agent 1: Lightweight ML Classifier (`agents/ml_agent.py`)
- **What it is:** Classical **TF-IDF** (important-word scoring) + **Multinomial Naive Bayes** (probability classifier) + optional **Platt scaling** (logistic calibration).
  - *Hinglish:* Yeh email ke khaas shabdon ko score dekar probability se class guess karta hai.
- **Two Saved Files (Original Never Overwritten):**
  1. **Demo Baseline (untouched):** `models/ml_baseline.joblib` (`44 KB`, SHA-256 `eef23adf0ae23cb6...`), `ngram_range=(1,2)`, `max_features=1000`, `alpha=0.5`, trained on `14` synthetic rows (`data/demo_dataset.json`), `calibration_status = DEMO_ONLY`.
  2. **Trained + Calibrated Run (active via `config/active_models.json`):** `models/ml/ML-20261117T202137Z-04DE6C/model.joblib` (`2.021 MB`, SHA-256 `de2c00cb3f0b946b...`). Uses `75,015` params (`ngram_range=[1,1]`, `min_df=2`, `alpha=0.1`, `max_features=25000`). Trained on `53,590` real emails (2000–2008) and validated on `8,391`.
- **Stored Locked-Test Metrics (`N = 918`, `EVAL-20261117T162620Z-CD0A9F` & `EVAL-TRAINED-20261118T002834Z-E84BA7`):**
  - Demo baseline: Acc `54.7%` (~55 of 100 right), Macro-F1 `54.3%`, Legit FP `55.3%` (~55 of 100 safe emails falsely flagged).
  - Trained (raw): Acc **`96.1% [94.8, 97.3]`** (~96 of 100 right), Macro-F1 **`96.0%`**, Phish FN `2.2%` (~2 of 100 phishing missed), Legit FP `2.3%`, Val-Platt ECE **`0.0120`**.
  - True 5-Fold **LOSO** (testing on an unseen dataset): Mean Acc **`70.4% ± 36.1%`**, Mean Macro-F1 **`68.8% ± 35.2%`**, **`0.0%` phishing recall** when sole phishing source `Nazario` is held out.
- **Calibration & Weaknesses:** Demo is `DEMO_ONLY`. Active trained model is `VALIDATED` strictly for `historical_2000_2008_same_source_only` (`agents/ml_agent.py:L226-237`). Weaknesses: bag-of-words misses context and fails on unseen phishing sources.
- **What to say in viva:** *"ML is super fast (`0.71 ms`) and strong on known words (`96.1%`). However, LOSO proved it misses unseen phishing (`0%` on held-out Nazario)."*

### Agent 2: Gemini Cloud Adapter (`agents/gemini_adapter.py`)
- **What it is:** Cloud generative LLM (`gemini-3.5-flash-lite` in `agents/gemini_adapter.py:L54`, synced in `/api/health` at `backend/routes.py:L279`) using JSON-schema output via `httpx`.
  - *Hinglish:* Yeh Google ka cloud AI hai jo email ka deep matlab samajhta hai, par sirf user ke permission (`ENABLE_GEMINI=true`) se chalta hai.
- **Privacy Gate & Redaction:** Off by default unless `ENABLE_GEMINI=true` AND `GEMINI_API_KEY` are set (`agents/gemini_adapter.py:L58-72`). Before sending, `redact_email_content()` (`L34-38`) replaces emails with `[REDACTED_EMAIL]` and IPv4s with `[REDACTED_IP]`. Round 2 sends peer summaries only (`L243-261`).
- **Schema & Resilience:** Enforces `responseMimeType: "application/json"` with strict `responseSchema` (`L162-181`) and strips unknown `EV-*` IDs (`L190-194`). Uses `_GEMINI_SEMAPHORE(2)` (`L27`), `timeout=15s`, `max_retries=3` (`L49-50`), linear backoff on HTTP `429`/`5xx` (`L96-110`). On failure: Round 1 returns `ABSTAIN` + `DEGRADED`; Round 2 keeps Round 1 (`L309-314`).
- **Stored Opt-In Eval (`EVAL-GEMINI-20261118T040003Z-BDB92E`, `N = 100` stratified subset, `20/source`, redacted):**
  - Acc **`94.0% [89.0, 98.0]`** (94 of 100 right), Macro-F1 **`93.3%`**, Bin F1 **`95.9%`**, `100/100` answered (`0` errors).
  - Phish FN **`5.0%`** (1 of 20 phishing missed), Legit FP **`5.8%`** (3 of 52 safe emails called SPAM).
  - Uncalibrated Brier **`0.0403`**, ECE **`0.0598`** (`calibration_status = UNVALIDATED`, marked **`LIMITED`**).
  - Cloud latency: median **`2675.7 ms`** (~2.7 sec), p95 **`5949.7 ms`** (~6 sec).
- **What to say in viva:** *"Gemini gives strong zero-shot semantics (`94.0%` on `N=100` redacted emails). Still, it is ~32x slower than Laya, calls a cloud API, and stays `UNVALIDATED`."*

### Agent 3: Laya Local Typed-Decision Model (`agents/laya_agent.py`)
- **What it is:** **Typed decision model** (`laya==0.4.34`, `convaiinnovations/laya-typed-decisions@1a793eb5`, Apache-2.0) built on **ModernBERT-large**.
  - *Hinglish:* Yeh chatbot nahi hai—ek hi forward pass me 4 fixed sawalon par OMR sheet jaise tick aur probability deta hai.
- **Size & Context Limit (Read from Loaded Model):** `421,293,827` total params (`394.8M` encoder + `26.5M` decision head); `model.safetensors = 803.6 MB`. Verified context limit is **`512` tokens** (`VERIFIED_CHECKPOINT_LIMIT`, `agents/laya_agent.py:L48`).
- **Four Typed Questions (`config/laya_questions.v1.json` v1.0.0):**
  1. `verdict` (`choice`): `phishing` | `spam` | `suspicious` | `legitimate`.
  2. `credential_harvesting` (`noul` yes/no prob): asks for passwords, cards, or OTPs?
  3. `sender_impersonation` (`noul` yes/no prob): pretends to be a boss, bank, or support?
  4. `urgency_pressure` (`score`, 3 levels): neutral, moderate, or extreme 24-hour threat?
- **Input, Token Counting & Chunking:** `prepare_clean_state()` (`L296`) keeps 5 headers (`from`, `to`, `subject`, `date`, `reply_to`) and strips base64/CSS/HTML (`clean_laya_body_text()`, `L68`). `count_tokens()` (`L279`) uses the real tokenizer. Above 512 tokens, `split_paragraphs_into_chunks()` splits into `380`-token windows (`64` overlap), aggregates conservatively, and logs `"analyzed in N chunks; M tokens excluded"`—never truncating silently.
- **Hardware, Speed & Readiness:** Runs on local CUDA (`RTX 4050`, median **`83.1 ms`** short, **`578.0 ms`** 4-chunk long) with logged CPU fallback (`_resolve_device()`, `L200`). `_load_model_weights()` (`L234-241`) runs a real `predict()` smoke test before marking `AVAILABLE`.
- **Active Artifact & Metrics (`LAYA-20261117T212250Z-011B44`, `freeze_encoder` 26.5M head trained, peak VRAM `2312.9 MB`):**
  - Original pinned (`UNVALIDATED`): Acc `64.9%`, Macro-F1 `57.8%`, Phish FN `58.2%` (~58 of 100 phishing missed!), Legit FP `11.3%`.
  - Fine-tuned + Val-Temp (`T=1.129`, `VALIDATED` for `historical_2000_2008_same_source_only`): Acc **`79.2% [76.6, 81.8]`** (~79 of 100 right), Macro-F1 **`78.3%`**. Phish FN **`5.4%`** (~5 of 100 missed), Legit FP **`18.2%`** (~18 of 100 false alarms), Brier `0.1129`, ECE **`0.0918`**.
  - True 5-Fold LOSO: Mean Acc **`65.5% ± 18.9%`**, Mean Macro-F1 **`68.7% ± 12.9%`**, **`46.0%` Macro-F1 on unseen Nazario** (beating ML's `0.0%`).
- **What to say in viva:** *"Laya runs 100% offline in `83 ms` on GPU and cut missed phishing from `58.2%` to `5.4%`. However, balanced sampling raised Legit FP to `18.2%`."*

### Three-Agent Comparison Table
| Feature | Agent 1 (ML) | Agent 2 (Gemini) | Agent 3 (Laya) |
| :--- | :--- | :--- | :--- |
| **Type** | Classical TF-IDF + Naive Bayes | Cloud Generative LLM (JSON schema) | Local System 1 Typed-Decision Transformer |
| **Where It Runs** | Local CPU (`0.71 ms`) | Google Cloud API (`2675.7 ms`, opt-in) | Local CUDA/CPU (`83.1 ms` short) |
| **Strengths** | Sub-ms speed, `2.0 MB` size, `96.1%` same-source acc | Strong zero-shot accuracy (`94.0%` on `N=100`), deep semantics | 100% offline privacy, non-generative, unseen phishing transfer in LOSO |
| **Weaknesses** | No semantics; `0%` unseen Nazario phishing recall | Cloud exposure, `~2.7 s` latency, 429 risk, `N=100` `LIMITED` eval | `803.6 MB` size, 512-tok chunking, `18.2%` Legit FP after tuning |
| **Calibration** | Demo: `DEMO_ONLY`; Active: `VALIDATED` *(2000–2008 only)* | `UNVALIDATED` (ECE `0.0598` on `N=100`) | Orig: `UNVALIDATED`; Active: `VALIDATED` *(2000–2008 only)* |
| **If It Fails** | Returns `ABSTAIN` / `UNAVAILABLE` | Retries 3x -> `ABSTAIN` + `DEGRADED`; sets `partial=True` | Logs CPU fallback; if weights fail -> `ABSTAIN` + `UNAVAILABLE` |

---

## 6. Consensus & Two-Round Debate (`consensus/decision_table.py`, `consensus/engine.py`)

*What it is:* **Consensus** combines all agent votes and hard evidence using 10 fixed rules.
*Hinglish & Analogy:* 3 doctors ke panel jaisa hai. Agar 1 doctor absent ho (Gemini off), toh file par **"Partial"** stamp lagta hai. Agar 2 doctors ulta bolein, toh score ka average nahi nikalte—seedha **"Needs Review"** bhejte hain.

### Why Confidences Are Never Averaged (`consensus/decision_table.py:L11-12`)
1. Naive Bayes odds, ModernBERT softmax scores, and LLM numbers are on **different scales**.
2. Agreeing models trained on similar words are **not independent proof**.
3. Hard evidence (like an `.exe` file or BEC wire fraud) must beat a lexical guess.

### The 10 Priority Rules (First Match Wins)
| # | Rule ID | Plain Condition | Verdict | Conf. | Partial | One-Line Example |
| :-: | :--- | :--- | :--- | :---: | :---: | :--- |
| 1 | **RULE-01** | `CRITICAL` evidence + `>=1` agent says `PHISHING`/`SUSPICIOUS` | `PHISHING` | 0.95 | `False`* | `.exe` attachment or prompt injection + Laya says `PHISHING`. |
| 2 | **RULE-10** | BEC impersonation/lookalike + payment fraud (or `CRITICAL` / `>=2 HIGH`) | `PHISHING` | 0.92 | `False`* | Fake CEO domain asking for urgent wire transfer. |
| 3 | **RULE-02** | `>=2` available agents say `PHISHING` + `>=1 MEDIUM+` evidence | `PHISHING` | 0.90 | `False`* | ML + Laya say `PHISHING` + SPF fail + Reply-To mismatch. |
| 4 | **RULE-04** | Direct conflict: one says `PHISHING`, another says `LEGITIMATE` | `NEEDS_REVIEW` | 0.50 | `True` | ML guesses `LEGITIMATE`, Laya says `PHISHING`. |
| 5 | **RULE-03** | Fewer than 2 agents up and no `CRITICAL` evidence | `NEEDS_REVIEW` | 0.40 | `True` | Only ML is running on an unclear email. |
| 6 | **RULE-07** | `>=1 HIGH` anomaly + `>=1` agent says `SUSPICIOUS`/`PHISHING` | `SUSPICIOUS` | 0.80 | `False`* | Reply-To mismatch + Laya flags `SUSPICIOUS`. |
| 7 | **RULE-05** | All available agents say `SPAM` with zero `HIGH`/`CRITICAL` alerts | `SPAM` | 0.85 | `False`* | Marketing bulk mail flagged `SPAM` by all agents. |
| 8 | **RULE-06** | `>=2` available agents say `LEGITIMATE` with zero `HIGH`/`CRITICAL` alerts | `LEGITIMATE` | 0.88 | `False`* | Clean team email with SPF/DKIM/DMARC pass. |
| 9 | **RULE-08** | Only 1 agent up and it is `DEMO_ONLY` | `NEEDS_REVIEW` | 0.35 | `True` | Demo ML alone refuses to certify an email safe. |
| 10 | **RULE-09** | Fallback for any other mixed case | `NEEDS_REVIEW` | 0.50 | `True` | One agent says `SPAM`, one says `LEGITIMATE`. |

*\*Important:* `consensus/engine.py:L243-245` forces `partial=True` if **any** agent is unavailable (like Gemini off). Under `partial=True`, `PHISHING` risk is capped at `60/100` and `LEGITIMATE` rises to `30/100` so clean verdicts never look 100% verified.

---

## 7. Security & Forensics Design (Protects Against vs. Does NOT)

| Control & Source | What It Protects Against | What It Does NOT Protect Against |
| :--- | :--- | :--- |
| **Prompt-Injection Shield** (`core/parser.py`, `gemini_adapter.py:L146`) | Override commands in headers/subject/body hijacking verdicts; logs `CRITICAL` evidence. | Subtle social engineering without known keywords; attachment filenames (known regex gap). |
| **URL Defanging & Zero Fetch** (`core/defang.py:L18`) | Accidental analyst clicks, tracking pixels, and SSRF calls to attacker links. | An analyst manually re-fanging and visiting the link outside the app. |
| **Private IP Blocking** (`core/geoip.py:is_public_routable_ip`, L65) | Junk geolocation lookups on RFC 1918 (`10/8`, `192.168/16`), loopback, or link-local IPs. | Fake public IPs forged inside upstream `Received` headers. |
| **Offline GeoLite2 + Caveats** (`core/geoip.py:L92`) | Leaking IPs to web GeoIP APIs; confusing server region with a human's address. | Finding a person's identity, exact street, or bypassing VPNs/Tor/cloud relays. |
| **Append-Only SQLite + SHA-256** (`core/state.py:L22`, `core/audit.py:L129`) | Silent edits to stored records (returns `HTTP 409 Conflict` if hash fails on read). | Court-admissible chain of custody (no HSM/WORM signing; root access could re-hash). |
| **Retention Tombstones** (`core/retention.py:L26`, `core/audit.py:L207`) | Keeping old PII forever while proving a deleted record once existed (`tombstones` table). | Recovering deleted email bodies after purge. |
| **Sender Masking** (`core/privacy.py:L10`) | Shoulder-surfing full email addresses in list tables (`j***e@domain.com`). | Authorized analyst opening the detail page or JSON export. |
| **Single-User Auth + Localhost** (`core/auth.py:L29`, `backend/app.py`) | Remote LAN access (`127.0.0.1` lock), timing attacks (`hmac.compare_digest`), brute force (5 fails/60s -> 429). | Multi-analyst RBAC; rate limit resets on restart; `_raw_password` kept in memory (`L34`). |

---

## 8. Verified Numbers Cheat-Sheet (With Plain Meaning)

| Metric | Verified Value | Plain Meaning | Exact Source |
| :--- | :--- | :--- | :--- |
| **Offline Tests** | **138** backend + **41** frontend = **179 passed, 0 failed** | All 35 test files pass with zero network calls. | Fresh run: `pytest -p no:cacheprovider`, `vitest --run` |
| **API / Consensus** | **39** REST routes / **10** rules (`RULE-01..10`) | Full localhost API and priority rule table. | `backend/routes.py`, `consensus/decision_table.py` |
| **Dataset Split** | **5 corpora (2000–2008):** `53,590` train, `8,391` val, **`918` locked test** | Test has 479 safe, 255 spam, 184 phishing emails. | `eval/splits/locked_test_split.json`, `numbers.json` |
| **Baselines (`N=918`)** | Majority Acc `52.2%` / F1 `22.9%`; Keyword Acc `52.7%` / F1 `24.8%` | Trivial guessing fails badly on phishing/spam. | `EVAL-TRAINED-20261118T002834Z-E84BA7.json` |
| **Agent 1 ML (`N=918`)** | Acc `54.7% -> 96.1% [94.8, 97.3]`, F1 `96.0%`, Phish FN `2.2%`, Legit FP `2.3%`, Platt ECE `0.0120` | ~96 of 100 right on same-source data; ~2 of 100 phishing missed. | `EVAL-20261117T162620Z-CD0A9F` & `EVAL-TRAINED-...` |
| **Agent 1 ML (LOSO)** | Mean Acc **`70.4% ± 36.1%`**, F1 **`68.8%`**, Nazario recall **`0.0%`** | Misses all phishing if phishing source was never seen in training. | `EVAL-TRAINED-20261118T002834Z-E84BA7.json` |
| **Agent 3 Laya (`N=918`)** | Acc `64.9% -> 79.2% [76.6, 81.8]`, F1 `78.3%`, Phish FN `5.4%`, Legit FP `18.2%`, Temp ECE `0.0918` | ~79 of 100 right; ~5 of 100 phishing missed; ~18 of 100 safe emails falsely flagged. | `EVAL-20261117T162620Z-CD0A9F` & `EVAL-TRAINED-...` |
| **Agent 3 Laya (LOSO)** | Mean Acc **`65.5% ± 18.9%`**, F1 **`68.7%`**, Nazario F1 **`46.0%`** | Keeps zero-shot phishing transfer on unseen source, beating ML. | `EVAL-TRAINED-20261118T002834Z-E84BA7.json` |
| **Agent 2 Gemini (`N=100*`)** | Acc **`94.0% [89.0, 98.0]`**, F1 **`93.3%`**, Phish FN `5.0%`, Legit FP `5.8%`, Brier `0.0403`, ECE `0.0598` | 94 of 100 right zero-shot; 1 of 20 phishing missed; 3 of 52 safe flagged SPAM. | `EVAL-GEMINI-20261118T040003Z-BDB92E.json` |
| **Speed (CUDA RTX 4050)** | Parser `1.38 ms`, ML `0.71 ms`, Laya `83.1 ms` (4-chunk `578 ms`), E2E 2-round **`189.1 ms`**, Gemini **`2675.7 ms`** | Offline analysis takes under 0.2 sec; cloud Gemini takes ~2.7 sec. | `benchmark_results.json`, `EVAL-GEMINI-...json` |
| **Model Sizes** | ML `2.02 MB` (`75,015` params); Laya `803.6 MB` (`421.3M` params; `2.26 GB` train peak VRAM) | ML fits in RAM easily; Laya head training fits on 6 GB GPU. | `benchmark_results.json`, `models/laya/.../manifest.json` |
| **Post-2021 Email Eval** | **Not yet evaluated** | Needs a modern labeled dataset outside 2000–2008 corpora. | Run `eval-baseline` on a new post-2021 dataset config. |

---

## 9. Limitations & What Is Not Done

| Limitation | Design Choice vs. Not Finished | What I Would Do Next |
| :--- | :--- | :--- |
| **Old 2000–2008 corpora (`LIMITED`)** | Not finished (no post-2021 labeled dataset locally) | Evaluate once on a modern multi-source post-2021 phishing dataset. |
| **Single phishing source (`Nazario`)** | Dataset limit (causes ML `0%` LOSO phishing recall) | Add 2+ independent phishing corpora so LOSO tests real cross-source transfer. |
| **Laya Legit FP (`18.2%`)** | Trade-off from 1:1:1 balanced oversampling | Tune class weights or thresholds strictly on the validation split (`train_val_split.json`). |
| **Agent 2 evaluated on `N=100` (`UNVALIDATED`)** | Design choice (API rate limits & privacy) | Benchmark and calibrate Gemini on a larger anonymized modern split. |
| **Laya `top_k_layers` not yet run** | Not finished (implemented & unit-tested only) | Run `k=2` or `k=4` on validation split and compare against `freeze_encoder`. |
| **Single-password auth, no RBAC** | Design choice (single-analyst localhost scope) | Add multi-user RBAC and persistent SQLite rate-limiting before team deployment. |

---

## 10. Known Issues (Found Directly in Code & Tests)

1. **`README.md` rule count drift:** `README.md:L85` says "9-Rule Decision Table", while `consensus/decision_table.py:L152-288` actually has **10 rules** (`RULE-10` added). *(Note: earlier `/api/health` Gemini model mismatch is now fixed; both adapter and UI show `gemini-3.5-flash-lite`.)*
2. **Plaintext password kept in `AuthManager`:** `core/auth.py:L34` keeps `self._raw_password` in memory after hashing, conflicting with `docs/SECURITY.md:L14`.
3. **In-memory login rate limit:** `core/auth.py:L45` stores failed logins in a Python dict, so server restarts clear lockouts.
4. **Prompt-injection filename gap:** `core/parser.py` scans headers, subject, and body, but not attachment filenames (`docs/report/assets/safety_checks.json`).
5. **Slow CSS regex in live Laya cleaning:** `agents/laya_agent.py:L79` can backtrack slowly on multi-MB malformed emails (guarded in `training/train_laya.py:L170-173`, still unguarded at live inference).
6. **Uncommitted working tree:** Only commit `726a968` is committed in git; later phases sit uncommitted on disk.
7. **Vitest `act(...)` stderr warnings:** `frontend/src/tests/navigation.test.tsx` passes (`41/41`) but prints non-fatal React `act(...)` warnings from async polling.
