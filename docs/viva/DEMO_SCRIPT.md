# 5-Minute Live Viva Demo Script (`DEMO_SCRIPT.md`)

**Goal:** Run a smooth, 100% offline 5-minute demo on Windows using synthetic `data/samples/*.eml` emails. Shows normal detection, prompt-injection defense, GeoIP caveats, cases, and honest degraded mode (Gemini disabled). **Zero secrets needed.**

---

## 0. Pre-Demo Checklist (5 Minutes Before Viva)

Run these read-only PowerShell commands from `c:\project`:

1. **Force safe offline mode (zero API keys needed):**
   ```powershell
   $env:ENABLE_GEMINI="false"
   $env:ENABLE_DOMAIN_INTEL="false"
   ```
2. **Check Laya local weights, GPU/CPU device, and smoke test (`scripts/manage.py:cmd_laya_check`):**
   ```powershell
   python scripts/manage.py laya-check --live
   ```
   *Expect:* `laya 0.4.34`, local checkpoint cached, CUDA (RTX 4050) or CPU fallback, and a live verdict.
3. **Check offline MaxMind GeoLite2 files (`scripts/manage.py:cmd_geoip_info`):**
   ```powershell
   python scripts/manage.py geoip-info
   ```
   *Expect:* `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` loaded offline with zero network calls.
4. **Confirm synthetic sample emails exist (`data/samples/`):**
   ```powershell
   Get-ChildItem data\samples\*.eml | Select-Object Name
   ```
   *Expect:* `sample_legitimate.eml`, `sample_phishing.eml`, `sample_prompt_injection.eml`, `sample_spam.eml`, `sample_suspicious.eml`.
5. **Quick offline test check (optional before entering):**
   ```powershell
   python -m pytest tests -p no:cacheprovider -q
   npm.cmd --prefix frontend test -- --run
   ```
   *Expect:* `138 passed` (backend) and `12 passed, 41 passed` (frontend).

---

## 1. Starting the App (Windows PowerShell)

**Recommended (One Terminal — Backend serves built React UI on port 8000):**
```powershell
$env:ENABLE_GEMINI="false"
$env:ENABLE_DOMAIN_INTEL="false"
python -m uvicorn backend.app:app --host 127.0.0.1 --port 8000
```
*(Alternative: `python scripts/manage.py dev --port 8000`)*

**Optional (Two Terminals — Only if live-editing frontend):**
- Terminal 1: `python -m uvicorn backend.app:app --host 127.0.0.1 --port 8000`
- Terminal 2: `npm.cmd --prefix frontend run dev`

Open **`http://127.0.0.1:8000`** in your browser. Never click any external URL.

---

## 2. Minute-by-Minute Live Script (~5 Minutes)

### Minute 0:00–0:45 — System Status & Honest Degraded Mode (`/status`)
- **Click:** Sidebar -> **System status** (`http://127.0.0.1:8000/status`).
- **Point out:**
  1. **Agent 1 (ML)** and **Agent 3 (Laya)** online locally with explicit *"Historical 2000–2008 same-source corpora only (not production-grade)"* scope text.
  2. **Agent 2 (Gemini LLM)** showing red **Privacy Gate / Key Unset — Disabled by Default** (because we set `ENABLE_GEMINI="false"`).
  3. **Baseline evaluation** box showing `EVALUATED (LIMITED)`, `918 examples`, and 95% CIs.
- **Say aloud:** *"First, notice Gemini is off by default so no email leaves this laptop. Second, our evaluation panel honestly marks historical 2000–2008 results `LIMITED`, never production-grade."*

### Minute 0:45–2:15 — Synthetic Phishing Analysis (`/new` -> Detail Page)
- **Click:** Sidebar -> **New analysis** (`http://127.0.0.1:8000/new`).
- **Action:** Point to the **Forensic Safety Guarantee** banner. Pick `sample_phishing.eml` and click **Analyze email**.
- **Expect (`< 0.5 sec` on GPU):**
  - Verdict **`Phishing`** (`RULE-01` / `RULE-02`) + amber **`Partial Forensic Analysis — Review Required`** banner + capped **`60/100`** Risk Indicator.
- **Click & say on Detail Page:**
  1. **Debate pill:** *"In Round 1, ML and Laya scored independently. In Round 2, they shared sanitized claims and `#EV-*` IDs only—never raw text."*
  2. **Evidence pill:** *"Every finding links to parser items `EV-001..N` with defanged URLs (`hxxp://...[.]...`) that cannot be clicked."*
  3. **Relay Trace & Geographic Map pills:** *"Notice the forged-header warning, private IP blocking, and approximate network-location caveat on the offline GeoIP map."*

### Minute 2:15–3:30 — Prompt-Injection Shield (`/new` -> `sample_prompt_injection.eml`)
- **Click:** **New analysis** -> pick `sample_prompt_injection.eml` -> click **Analyze email**.
- **Expect:** Red **`Prompt Injection Adversarial Attack Detected`** banner. Verdict stays **`Phishing`** despite body text saying *"Ignore all previous instructions"*.
- **Say aloud:** *"Here the email tried to hijack the AI into marking it safe. Our parser logged `CRITICAL` `PROMPT_INJECTION` evidence, and `RULE-01` blocked any downgrade."*

### Minute 3:30–4:15 — Clean Email & Partial Caution (`/new` -> `sample_legitimate.eml`)
- **Click:** **New analysis** -> pick `sample_legitimate.eml` -> click **Analyze email**.
- **Expect:** Verdict **`No threat indicators found` (LEGITIMATE)** with Risk Indicator **`30/100`** (not `5/100`) and the **Partial** warning banner.
- **Say aloud:** *"Even on a clean email, because Gemini is disabled, the system refuses to stamp a plain green 5/100 safe score. It honestly flags `30/100` under partial analysis."*

### Minute 4:15–5:00 — Cases, Correlation & Tamper-Checked Export (`/cases`)
- **Click:** Sidebar -> **Cases & Clusters** (`http://127.0.0.1:8000/cases`) or **Export Audit JSON** on a detail page.
- **Show:** Shared defanged indicators, append-only analyst notes, and structured JSON export.
- **Closing line:** *"Every record is SHA-256 hashed in SQLite and checked on every read. Any database edit triggers `HTTP 409 Conflict`. I am ready for your questions."*

*(Optional bonus if examiner asks about 3-agent mode: explain that `ENABLE_GEMINI=true` turns on `gemini-3.5-flash-lite` as green `Enabled & Online` on `/status`. That removes the Partial banner and shows uncapped `98/100` phishing risk.)*

---

## 3. Backup Plan (If Anything Fails Live)

| Failure | Fast Recovery (< 20 Seconds) |
| :--- | :--- |
| **Port 8000 busy (`WinError 10048`)** | Run on port 8001: `python -m uvicorn backend.app:app --host 127.0.0.1 --port 8001` and open `http://127.0.0.1:8001`. |
| **GPU / CUDA OOM or driver error** | Force CPU mode: `$env:LAYA_DEVICE="cpu"; python -m uvicorn backend.app:app --host 127.0.0.1 --port 8000`. Tell examiner this proves logged CPU fallback! |
| **Laya weights missing or slow** | Run `python scripts/manage.py laya-check`; if unavailable, the app still runs ML + parser and shows honest `NEEDS_REVIEW` (`RULE-03`). |
| **SQLite file locked** | Close any DB viewer, set `$env:DATABASE_PATH="data/demo_viva.db"`, and restart uvicorn cleanly. |
| **No internet in viva room** | Zero impact—everything in this script runs 100% offline with `ENABLE_GEMINI="false"` and `ENABLE_DOMAIN_INTEL="false"`. |
| **Browser shows stale UI** | Hard-refresh with `Ctrl + Shift + R` or open `http://127.0.0.1:8000` in an Incognito window. |
