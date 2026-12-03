# Viva Q&A Bank (`VIVA_QA.md`)

**Inside:** 56 exam questions across all 14 topics + 10 **Cross-Questions on Real Weak Points** + **"Do Not Say"** guardrails. Every model answer is **3–5 short lines**, written to speak aloud, with exact file citations.

---

## Topic 1: Basics & Motivation

**Q1. What problem does your project solve that normal spam filters miss?**
- Normal spam filters mix up bulk marketing with targeted phishing and Business Email Compromise (BEC).
- Cloud AI tools leak private email bodies and can be hijacked by hidden prompt injection.
- Our platform runs offline-first and extracts deterministic header, auth, and BEC proof (`core/parser.py:EmailParser.parse`).
- Three diverse agents debate in two rounds, and 10 fixed rules emit an auditable verdict (`consensus/decision_table.py`).
*Follow-up:* Why not buy a commercial gateway? *(Commercial gateways are black-box and cloud-bound; ours is transparent, local, and reproducible.)*

**Q2. Why do you treat every email as "untrusted data"?**
- Attackers control the subject, body, attachments, links, and upstream `Received` headers.
- Our system never renders active HTML, never visits links (`core/defang.py:defang_url`), and never runs attachments.
- In Agent 2, email text stays inside strict data delimiters away from system rules (`agents/gemini_adapter.py:L146-160`).
*Follow-up:* Can a hidden tracking pixel fire in your UI? *(No—active HTML and remote images are never loaded.)*

**Q3. Why use three different AI agents instead of one deep-learning model?**
- Each model family covers a blind spot of the others (`consensus/engine.py`).
- Agent 1 ML runs in `0.71 ms` on CPU and is sharp on known words (`96.1%` same-source accuracy).
- Agent 3 Laya keeps unseen-source phishing transfer (`59.0%` Binary F1 on unseen Nazario vs. ML's `36.4%`).
- When agents disagree, `RULE-04` sends the email to `NEEDS_REVIEW` instead of hiding the conflict.
*Follow-up:* Is two-agent agreement mathematical proof? *(No—`consensus/decision_table.py:L12` explicitly forbids that assumption.)*

**Q4. Why run offline by default?**
- Suspicious emails often carry private customer data, financial details, and live attacker tracking links.
- Parser, ML, Laya, SQLite, and MaxMind GeoLite2 all run 100% locally on `127.0.0.1` (`backend/app.py`).
- Cloud Gemini (`ENABLE_GEMINI`) and live DNS/RDAP (`ENABLE_DOMAIN_INTEL`) stay off unless explicitly enabled (`.env.example`).
*Follow-up:* What stops working with zero internet? *(Only optional Gemini and optional live domain enrichment.)*

---

## Topic 2: Architecture & Engineering

**Q5. Trace one `.eml` upload from start to final UI verdict.**
- `NewAnalysisPage.tsx` posts the file (max 10 MB) to `POST /api/investigate/file` (`backend/routes.py:L436`).
- `EmailParser.parse()` (`core/parser.py:L62`) creates indexed evidence items `EV-001..EV-N` and defangs all links.
- `ThreatInvestigationEngine.run_investigation()` (`consensus/engine.py:L134`) runs Round 1 concurrently via `asyncio.gather()`.
- Round 2 shares sanitized claims only, then 10 rules decide the verdict and save a SHA-256 record to SQLite (`core/audit.py:L52`).
*Follow-up:* Why `asyncio.gather()` in Round 1? *(So cloud Gemini and local agents execute concurrently instead of waiting sequentially.)*

**Q6. Why FastAPI and Pydantic v2 instead of Flask?**
- Both are required by `.agent/rules/project-rules.md:L22,46`.
- FastAPI natively supports async agent orchestration, concurrency semaphores, and 39 documented routes (`backend/routes.py`).
- Pydantic v2 blocks malformed verdicts or fake `EV-*` IDs at runtime (`core/models.py:validate_id_format`, L114).
*Follow-up:* How does the React frontend validate backend JSON? *(With Zod runtime schemas tested in `frontend/src/tests/evidenceContract.test.ts`.)*

**Q7. How do you stop AI agents from inventing fake evidence IDs?**
- Only the deterministic parser creates `EvidenceItem` objects (`EV-001..EV-N`, `core/parser.py`).
- When any agent submits a report, `InvestigationState.append_report()` (`core/state.py:L73`) checks every cited ID.
- Any unknown `EV-*` ID raises a `ValueError`, and `GeminiAdapter` strips invalid IDs (`agents/gemini_adapter.py:L190-194`).
*Follow-up:* Can Laya or Gemini add a new `EV-999`? *(No—only parser-generated IDs are accepted.)*

**Q8. Why SQLite in WAL mode instead of PostgreSQL?**
- SQLite with `PRAGMA journal_mode = WAL` and foreign keys gives ACID durability across restarts (`core/database.py:L45`).
- Reason not documented; a defensible rationale is zero-setup single-file offline portability on Windows.
- Restart durability is verified by `tests/test_persistence_restart.py`.
*Follow-up:* What breaks with 50 concurrent analysts? *(SQLite write locking and single-user auth—we would move to PostgreSQL + RBAC.)*

---

## Topic 3: Email Headers, Routing & Authentication

**Q9. Explain SPF, DKIM, and DMARC in simple words.**
- SPF (RFC 7208) checks if the sending server IP is authorized by the domain's DNS list.
- DKIM (RFC 6376) verifies a cryptographic signature—like a wax seal proving nobody edited the email.
- DMARC (RFC 7489) requires SPF or DKIM to match the visible `From:` domain (`core/parser.py:EmailParser.parse`).
*Follow-up:* Does passing all three guarantee an email is safe? *(No—hacked legitimate accounts and lookalike domains can pass all three.)*

**Q10. Why is a `From` vs. `Reply-To` mismatch marked `HIGH` severity?**
- Attackers spoof a trusted `From:` address to look authentic to the victim.
- They set `Reply-To:` to their own inbox so replies and credentials go straight to them (`core/parser.py`, `HEADER_MISMATCH`).
- Still, mismatch alone does not force `PHISHING` without extra threat signals (`consensus/decision_table.py`).
*Follow-up:* Can real newsletters have a different `Reply-To`? *(Yes—that is why `RULE-07` marks it `SUSPICIOUS`, not automatic `PHISHING`.)*

**Q11. Why warn that upstream `Received` headers can be forged?**
- Each SMTP hop prepends a `Received:` line at the top (RFC 5321).
- Only the topmost hop added by our own receiving server is trustworthy.
- Attackers can inject fake older hops below it before sending (`core/relay.py:parse_received_hops`, L24).
*Follow-up:* Which hop IP is best for GeoIP? *(The earliest public IP recorded by the receiving boundary server, skipping private IPs.)*

**Q12. How do you catch Business Email Compromise (BEC) offline?**
- `core/detectors.py` checks VIP display names against external or freemail senders (`config/protected_identities.json`).
- `LookalikeDomainDetector` (`L234`) flags homoglyph and Levenshtein spoofed domains.
- `scan_bank_details()` (`L91`) checks payment-change wording plus IBAN/ABA checksums, masking bank numbers (`mask_iban`, L47).
- Combined BEC + payment fraud triggers `RULE-10` (`consensus/decision_table.py:L69`).
*Follow-up:* Why mask IBANs in output? *(To avoid exposing raw financial account numbers in UI screens and exports.)*

---

## Topic 4: Machine Learning (Agent 1 — TF-IDF & Naive Bayes)

**Q13. How does TF-IDF work, and what settings won tuning?**
- TF-IDF weights words high when frequent in one email (`TF`) and rare across all emails (`IDF`).
- Across 72 GroupKFold CV trials (`training/train_ml.py`), unigrams `[1, 1]` won over bigrams `[1, 2]`.
- Final config: `max_features=25000`, `min_df=2`, `alpha=0.1`, empirical priors (`models/ml/ML-20261117T202137Z-04DE6C/manifest.json`).
*Follow-up:* Why did unigrams beat bigrams? *(Validation Macro-F1 was `0.9635` vs. `0.9615`—unigrams generalized cleaner without phrase noise.)*

**Q14. Why Multinomial Naive Bayes over other Naive Bayes variants?**
- MultinomialNB works directly on TF-IDF word weights and is fast (`0.71 ms` median on CPU, `benchmark_results.json`).
- Email literature (Metsis et al. 2006) shows MultinomialNB outperforms Multivariate Bernoulli on spam corpora.
- Laplace smoothing (`alpha=0.1`) prevents zero probability on unseen words (`agents/ml_agent.py:L96`).
*Follow-up:* What is Naive Bayes' main weakness? *(It ignores word order and semantic context, so clever BEC phrasing slips past.)*

**Q15. What is the difference between `ml_baseline.joblib` and your trained ML model?**
- `models/ml_baseline.joblib` (`44 KB`) was trained on 14 synthetic demo rows (`DEMO_ONLY`; `54.7%` test accuracy).
- `models/ml/ML-20261117T202137Z-04DE6C/model.joblib` (`2.02 MB`) trained on `53,590` real 2000–2008 emails (`96.1%` raw / `96.5%` Platt acc).
- The original file was never overwritten and remains selectable via `config/active_models.json`.
*Follow-up:* What does `96.1%` accuracy mean in plain words? *(Out of 100 same-source test emails, about 96 were classified right.)*

**Q16. Why did trained ML drop to `0.0%` phishing recall in Nazario LOSO?**
- `nazario_phishing_2005` is the only corpus in our five datasets labeled `PHISHING` (`eval/datasets.yaml`).
- When Nazario is held out in LOSO, ML sees zero `PHISHING` training examples and cannot predict that label (`EVAL-TRAINED-...md:L72`).
- It still flags some as `SPAM` (`36.4%` Binary F1), proving same-source `96.1%` hides unseen-source blind spots.
*Follow-up:* How would you fix that? *(Add at least two independent post-2021 phishing datasets.)*

---

## Topic 5: Laya & Typed Decision Models (Agent 3)

**Q17. What is Laya, and how is it different from Gemini?**
- Laya (`laya==0.4.34`, `convaiinnovations/laya-typed-decisions@1a793eb5`) is a local typed-decision model on ModernBERT-large (`421.3M` params).
- Instead of generating text word by word, it runs one forward pass to answer fixed typed questions (`83.1 ms` on CUDA).
- Think of an OMR multiple-choice sheet versus writing a long essay (`agents/laya_agent.py`, `docs/VERIFIED_ASSUMPTIONS.md`).
*Follow-up:* Can Laya write free-text explanations? *(No—our wrapper maps its structured probabilities to evidence-linked bullets.)*

**Q18. What four typed questions does Laya answer on every email?**
- Stored in `config/laya_questions.v1.json` (v1.0.0):
- (1) `verdict` (`choice`: phishing/spam/suspicious/legitimate) and (2) `credential_harvesting` (`noul` yes/no prob).
- (3) `sender_impersonation` (`noul` yes/no prob) and (4) `urgency_pressure` (`score` 3-level rubric).
*Follow-up:* Why version the JSON file? *(Prompt wording changes outputs; hashing it into `locked_test_split.json` locks reproducibility.)*

**Q19. How do you handle emails longer than Laya's 512-token limit?**
- `prepare_clean_state()` (`agents/laya_agent.py:L296`) strips HTML, CSS, base64, and quoted replies first.
- `count_tokens()` (`L279`) checks exact tokenizer length against `VERIFIED_CHECKPOINT_LIMIT = 512` (`L48`).
- Longer emails split into `380`-token windows (`64` overlap), aggregate conservatively, and log chunk + excluded token counts (`L560-577`).
*Follow-up:* How many test emails needed chunking? *(`159` of `918` emails across `1,598` chunks, excluding `69,319` markup tokens.)*

**Q20. How did you fine-tune a 421M model on a 6 GB RTX 4050 GPU?**
- Full FP32 AdamW fine-tuning of 421M params needs `>= 6.75 GB` before activations and OOMs on 6 GB.
- Using `training/train_laya.py`, we froze the `394.8M` encoder (`freeze_encoder`) and trained only the `26.5M` head.
- With FP16 autocast, gradient checkpointing, `micro_batch=8`, and `grad_accum=8`, peak VRAM stayed `2312.9 MB` (`manifest.json`).
*Follow-up:* Does `train_laya.py` support partial unfreezing too? *(Yes—`top_k_layers` is implemented and unit-tested, though not yet run.)*

**Q21. Why did fine-tuned Laya's Legitimate False Positives jump from `11.3%` to `18.2%`?**
- Training data was heavily imbalanced (`1,064` phishing vs. `26,709` legitimate emails).
- We used 1:1:1 balanced oversampling (`1,500` per class, `training/train_laya.py:sample_balanced_records`).
- That slashed missed phishing (`58.2% -> 5.4%`, ~5 of 100 missed) but raised Legit FP to `18.2%` (~18 of 100 safe flagged).
*Follow-up:* How would you lower Legit FP safely? *(Tune class ratios or decision thresholds strictly on `train_val_split.json`, never test.)*

**Q22. How does Laya verify readiness and handle missing CUDA?**
- `_resolve_device()` (`agents/laya_agent.py:L200`) checks `torch.cuda.is_available()` and logs CPU fallback if absent.
- `_load_model_weights()` (`L234-241`) runs a real local `predict()` smoke check on load.
- If weights are missing or smoke fails, `check_availability()` returns `UNAVAILABLE` with the exact error (`L259-277`).
*Follow-up:* Can Laya ever fall back to a mock stub at runtime? *(Never—`.agent/rules/project-rules.md:L4` forbids runtime stubs.)*

---

## Topic 6: Gemini & Prompt Injection (Agent 2)

**Q23. Why is Agent 2 (Gemini) opt-in and disabled by default?**
- Calling a cloud API sends email text outside the user's machine to Google servers.
- `agents/gemini_adapter.py:L58-72` blocks calls unless `ENABLE_GEMINI=true` AND `GEMINI_API_KEY` are set.
- Before sending, `redact_email_content()` (`L34-38`) masks emails (`[REDACTED_EMAIL]`) and IPv4s (`[REDACTED_IP]`).
*Follow-up:* Which Gemini model is configured? *(`gemini-3.5-flash-lite` via `GEMINI_MODEL`, synced dynamically in `/api/health`.)*

**Q24. How did Agent 2 perform in your evaluation, and what are its limits?**
- `eval/gemini_eval.py` tested `gemini-3.5-flash-lite` on a deterministic `N = 100` stratified subset (`20/source`, redacted).
- It hit `94.0% [89.0, 98.0]` accuracy (94 of 100 right), `93.3%` Macro-F1, `5.0%` Phish FN (1/20), and `5.8%` Legit FP (3/52).
- Median cloud latency was `2675.7 ms` (~32x slower than Laya), and it stays `UNVALIDATED` and `LIMITED` (`EVAL-GEMINI-...json`).
*Follow-up:* What happens on HTTP 429 or timeout? *(Retries 3x with linear backoff under `Semaphore(2)`, then degrades cleanly to `ABSTAIN`.)*

**Q25. How does the platform stop indirect prompt injection inside an email?**
- Layer 1: `core/parser.py` flags override commands in headers/subject/body as `CRITICAL` `PROMPT_INJECTION` evidence.
- Layer 2: `agents/gemini_adapter.py:L154-160` isolates untrusted email text inside explicit data-only delimiters.
- Layer 3: `RULE-01` (`consensus/decision_table.py`) stops `CRITICAL` evidence from ever downgrading to `LEGITIMATE` (`safety_checks.json`).
*Follow-up:* Is this defense 100% unbreakable? *(No—attachment filenames are not yet covered by the PI regex, and subtle paraphrases can evade regexes.)*

---

## Topic 7: Consensus & Two-Round Debate

**Q26. Why run a two-round debate instead of stopping after Round 1?**
- Round 1 runs each agent independently on its own view (words, typed questions, redacted text).
- Round 2 (`consensus/engine.py:L165-199`) shares short peer claims and cited `EV-*` IDs so agents can revise.
- For example, ML revises `LEGITIMATE` to `SUSPICIOUS` if peers cite `CRITICAL`/`HIGH` evidence (`agents/ml_agent.py:L276-281`).
*Follow-up:* Why exclude raw email text from `DebateMessage`? *(To stop prompt-injection payloads from spreading across rounds.)*

**Q27. Why never average agent confidence scores in consensus?**
- Naive Bayes log-odds, ModernBERT softmax, and Gemini verbalized numbers are not on one shared probability scale.
- Averaging `PHISHING 0.95` and `LEGITIMATE 0.95` hides a dangerous conflict (`consensus/decision_table.py:L11-12`).
- Deterministic priority rules make every verdict traceable to one exact rule ID (`RULE-01`..`RULE-10`).
*Follow-up:* Then what is the `0–100` Risk Indicator? *(A clearly labeled deterministic heuristic score—not a probability—computed in `consensus/engine.py:L37`.)*

**Q28. What is the difference between `NEEDS_REVIEW` and `partial=True`?**
- `NEEDS_REVIEW` is a **verdict** fired on agent conflict (`RULE-04`), thin coverage (`RULE-03`), or demo-only (`RULE-08`).
- `partial=True` is an **availability flag** set whenever any configured agent is offline (`consensus/engine.py:L243-245`).
- Under `partial=True`, `PHISHING` risk caps at `60/100` and `LEGITIMATE` rises to `30/100` so nothing looks fully verified.
*Follow-up:* Why raise `LEGITIMATE` from `5` to `30` when partial? *(So an analyst never mistakes a partial check for a plain green safe pass.)*

**Q29. What happens when ML says `LEGITIMATE` and Laya says `PHISHING`?**
- If there is no `CRITICAL` evidence (`RULE-01`) and no BEC payment trigger (`RULE-10`), `RULE-04` fires (`consensus/decision_table.py:L99-107`).
- It returns `ConsensusVerdict.NEEDS_REVIEW` (`confidence=0.50`, `partial=True`, `risk=40/100`) to require human review.
*Follow-up:* What if an `.exe` attachment is present too? *(`RULE-01` has higher priority than `RULE-04`, so objective `CRITICAL` proof wins.)*

---

## Topic 8: Forensics & Evidence Integrity

**Q30. How does SHA-256 tamper detection work in SQLite?**
- `compute_state_hash()` (`core/state.py:L22`) sorts keys deterministically and hashes the full investigation JSON.
- On every `GET /api/investigations/{id}`, `InvestigationAuditStore.get()` (`core/audit.py:L129`) recomputes the SHA-256 hash.
- If anyone modified the SQLite row directly, the API rejects it with `HTTP 409 Conflict` (`safety_checks.json:HASH-TAMPER`).
*Follow-up:* Is that a court-admissible chain of custody? *(No—true legal custody needs external WORM/HSM signing and procedural custody logs.)*

**Q31. What is a deletion tombstone and why keep one?**
- When an analyst deletes a record or runs retention purge (`core/retention.py:L26`, `core/audit.py:L207`), email payloads are erased.
- A minimal row enters `tombstones` with `investigation_id`, `deleted_at`, `reason`, `last_state_hash`, and `email_sha256`.
- This protects privacy while proving the record was deleted on purpose, not silently lost.
*Follow-up:* Does a tombstone store the email text? *(Never—only IDs, timestamp, reason, and SHA-256 hashes.)*

**Q32. How does URL defanging protect analysts?**
- `defang_url()` (`core/defang.py:L18`) rewrites `http://` -> `hxxp://` and `.` -> `[.]` before UI display or export.
- Links become plain non-clickable text, stopping accidental clicks or browser prefetching.
- The backend strictly never fetches or resolves email URLs (`.agent/rules/project-rules.md:L19`).
*Follow-up:* Can an analyst still copy the indicator? *(Yes—the Evidence card provides a "Copy defanged URL" button.)*

---

## Topic 9: Geolocation & Infrastructure Limits

**Q33. How does offline MaxMind GeoLite2 geolocation work?**
- `GeoIPManager` (`core/geoip.py:L114`) reads local `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` via `maxminddb==2.6.3`.
- Zero network calls are ever made and no MaxMind license key is read at runtime.
- `is_public_routable_ip()` (`L65`) blocks RFC 1918 private subnets, loopback, and link-local IPs (`safety_checks.json`).
*Follow-up:* What if `.mmdb` files are missing? *(It degrades cleanly, shows `NOT_CONFIGURED` in `/api/geoip/status`, and never invents coordinates.)*

**Q34. Why can you never claim GeoIP identifies a person?**
- MaxMind GeoLite2 maps IPv4 ranges to rough ISP/hosting regions (often `50–1000 km` accuracy radius).
- It cannot detect VPNs, proxies, Tor exits, or cloud relays, and only locates the mail server.
- `get_shared_geoip_caveat()` (`core/geoip.py:L92`) attaches this warning to every lookup and map (`OfflineLocationMap.tsx`).
*Follow-up:* Why show ASN next to country/city? *(ASN like `AS15169 Google LLC` names the network operator, which is more reliable than city pins.)*

**Q35. How does indicator correlation avoid false links on Gmail or SendGrid?**
- `CorrelationEngine.is_noise()` (`core/correlation.py:L154`) checks `config/correlation_allowlist.json`.
- It ignores major freemail domains (`gmail.com`), common ESPs (`sendgrid.net`), and big cloud CDNs.
- Only uncommon shared domains, public IPs, defanged URLs, or attachment hashes link investigations.
*Follow-up:* Does correlation auto-confirm phishing campaigns? *(No—an analyst must confirm via `POST /api/cases/{id}/confirm-campaign`.)*

---

## Topic 10: Evaluation, Metrics & Anti-Leakage Controls

**Q36. Why evaluate Agent 1, Agent 2, and Agent 3 separately?**
- Evaluating only consensus would mix parser rules with AI models and hide weak classifiers (`docs/EVALUATION.md`).
- Separate runs isolate each agent's real accuracy, Macro-F1, FN/FP rates, and calibration.
- We also compare against Majority (`52.2%` acc / `22.9%` F1) and Keyword (`52.7%` / `24.8%`) baselines (`EVAL-TRAINED-...json`).
*Follow-up:* Why include trivial baselines? *(To prove trained models beat simple guessing by a wide margin.)*

**Q37. Why is Macro-F1 better than raw Accuracy on email threats?**
- Our locked test split is imbalanced (`479` Legit, `255` Spam, `184` Phishing).
- Guessing `LEGITIMATE` every time scores `52.2%` accuracy while catching `0%` of phishing.
- Macro-F1 averages F1 equally across all classes, dropping Majority to `22.9%` vs. `96.0%` ML and `78.3%` Laya.
*Follow-up:* Which mistake is worse—Phishing FN or Legit FP? *(Phishing FN risks account takeover; high Legit FP blocks real business mail—so we report both.)*

**Q38. How did you prevent data leakage during training and evaluation?**
- `EvalRecord` carries zero label fields (verified by `tests/test_eval_baseline.py`).
- Exact SHA-256 deduplication plus 5-shingle MinHash LSH (`Jaccard >= 0.85`) removes cross-split near-duplicates (`eval/splitter.py`).
- `LockedTestGuard` (`training/guards.py`) locks `locked_test_split.json` (`918` IDs/hashes only) until single-use final eval.
- Shuffled-label sanity controls passed near chance (ML `0.2936`, Laya `0.4208 <= 0.4833`).
*Follow-up:* What does the shuffled-label check prove? *(Scrambled labels produce chance scores, proving no label leak through features or splits.)*

**Q39. Why touch the locked test set only once?**
- Repeatedly tweaking hyperparameters or thresholds after viewing test results silently overfits to the test set.
- All 72 ML CV trials, Laya early stopping, Platt scaling, and temperature scaling used `train_val_split.json` only.
- We unlocked `locked_test_split.json` once after freezing `frozen_config_hash` (`training/eval_trained.py`).
*Follow-up:* Why add 95% bootstrap confidence intervals? *(1,000 resamples quantify uncertainty so we verify Before-vs-After gains are statistically distinct.)*

**Q40. Explain Brier Score, ECE, Platt Scaling, and Temperature Scaling.**
- Brier score is mean squared error of probabilities (`0` = perfect); 10-bin ECE measures confidence-vs-accuracy gap (`eval/metrics.py`).
- Platt scaling fits logistic regression on validation scores (`training/train_ml.py`), cutting ML test ECE to `0.0120` (~1.2% gap).
- Temperature scaling divides logits by validation-fitted `T=1.129` (`training/train_laya.py`), cutting Laya ECE `0.1368 -> 0.0918`.
*Follow-up:* Why no reliability plot? *(Stored immutable JSONs saved scalar Brier/ECE only, and we refused to re-touch the locked test set.)*

**Q41. Why not merge SPAM labels into PHISHING labels?**
- Spam (bulk ads) and phishing (credential theft) need completely different security responses.
- `eval/label_maps.yaml` maps four corpora as `SPAM`/`LEGITIMATE` and only Nazario as `PHISHING` (`eval/loader.py`).
- We also report a secondary `binary_threat_vs_legitimate` metric so both views stay transparent.
*Follow-up:* What counts as Threat in the binary view? *(`PHISHING`, `SPAM`, and `SUSPICIOUS` count as Threat; `LEGITIMATE` counts as Benign.)*

**Q42. What is True Leave-One-Source-Out (LOSO) and why is it more honest?**
- Same-source splits let models memorize quirks of the same 5 corpora (`training/eval_trained.py`).
- True LOSO trains on 4 corpora and tests on the completely unseen 5th corpus.
- LOSO dropped ML `96.1% -> 70.4%` and Laya `79.2% -> 65.5%`, exposing real domain-shift limits.
*Follow-up:* Which local agent generalized steadier in LOSO? *(Laya—lower Macro-F1 std `12.9%` vs. ML's `35.2%`, and `46.0%` F1 on unseen Nazario.)*

---

## Topic 11: UI, UX & Accessibility

**Q43. How does the React UI stop XSS when displaying malicious emails?**
- Every subject, header, body, and defanged URL renders as escaped React text—never `dangerouslySetInnerHTML`.
- URLs are defanged backend-side before reaching React (`frontend/src/tests/securityRendering.test.tsx`).
- Zod validates API JSON contracts at runtime (`frontend/src/tests/evidenceContract.test.ts`).
*Follow-up:* How is accessibility checked? *(`navigation.test.tsx` tests skip links, semantic landmarks, and `aria-current`; maps offer screen-reader tables.)*

**Q44. How does the UI warn analysts about partial or limited results?**
- When `partial=True`, `ConsensusBanner.tsx` shows an amber *"Partial Forensic Analysis — Review Required"* banner (`partialBanner.test.tsx`).
- `StatusPage.tsx` displays explicit historical-corpus scope notes and the amber `EVALUATED (LIMITED)` panel.
- Domain-intel failures never call `alert()`—they render an inline error with Request ID and Retry (`domainIntel.test.tsx`).
*Follow-up:* How does `/status` display Agent 2? *(Shows green `Enabled & Online` with `gemini-3.5-flash-lite` when on, or red `Privacy Gate / Key Unset` when off—tested in `trainedModelStatus.test.tsx`.)*

---

## Topic 12: Deployment, Performance & Security

**Q45. How fast is the full two-round pipeline, and what takes the most time?**
- Offline (`N=10`, RTX 4050 CUDA, `benchmark_results.json`): Parser `1.38 ms`, ML `0.71 ms`, Laya `83.1 ms` short (`578 ms` 4-chunk).
- End-to-end 2-round offline takes `189.1 ms` median (short) and `1183.8 ms` (long 4-chunk)—Laya accounts for >95%.
- Adding opt-in cloud Gemini (`gemini-3.5-flash-lite`) adds `2675.7 ms` median network latency (`EVAL-GEMINI-...json`).
*Follow-up:* Why is short end-to-end `~189 ms` if Laya Round 1 is `83 ms`? *(Laya executes twice—Round 1 and Round 2—plus parsing, ML, consensus, and hashing.)*

**Q46. How does authentication stop timing and brute-force attacks?**
- `AuthManager` (`core/auth.py:L29`) hashes `APP_PASSWORD` with PBKDF2-HMAC-SHA256 (`100,000` rounds, 16-byte salt).
- Verification uses constant-time `hmac.compare_digest` (`L96`), and >5 failures in 60s return `HTTP 429` (`L54-70`).
- Sessions use 32-byte `secrets.token_urlsafe(32)` stored in SQLite for 24 hours; unset password locks to `127.0.0.1`.
*Follow-up:* What is one limitation of this auth? *(Single-user only—no multi-analyst RBAC—and lockouts reset on server restart.)*

**Q47. Why bind strictly to `127.0.0.1` and cap uploads at 10 MB?**
- Binding to `127.0.0.1` with explicit CORS stops LAN/internet users from reaching sensitive forensic data (`.agent/rules/project-rules.md:L46`).
- `MAX_EMAIL_TEXT_BYTES = 10 MB` (`backend/routes.py:L66`) and `MAX_MIME_DEPTH = 10` (`core/parser.py`) block giant payload DoS attacks.
*Follow-up:* Are API keys ever sent to the frontend? *(Never—all keys stay server-side only.)*

---

## Topic 13: Ethics, Privacy & Governance

**Q48. Why are datasets and trained model weights excluded from git?**
- Real email corpora contain third-party messages and phishing payloads; Laya weights are `803.6 MB` binaries.
- `.gitignore` excludes `data/raw/`, `models/ml/*/`, and `models/laya/*/`.
- Splits and reports store IDs, counts, and SHA-256 hashes only—never email text.
*Follow-up:* How do you test zero text leakage? *(`tests/test_training_pipeline.py` injects a unique canary string and asserts it never appears in outputs.)*

**Q49. Why is live Domain Intelligence disabled by default?**
- Querying an attacker's DNS server tips them off that a defender is investigating their domain (`.env.example:L15`).
- `ENABLE_DOMAIN_INTEL` defaults to `false`, and analysts must explicitly pass `confirm_disclosure: true` (`backend/routes.py:L145`).
*Follow-up:* What happens if DNS times out on Windows? *(`core/domain_intel.py` uses `dnspython==2.7.0` with failover and returns clean structured statuses.)*

**Q50. What licenses govern Laya and MaxMind GeoLite2?**
- Laya and ModernBERT-large use **Apache-2.0**, permitting local fine-tuning with attribution (`models/laya/.../manifest.json:L97`).
- MaxMind GeoLite2 uses **GeoLite2 EULA / CC BY-SA 4.0**; the app never bundles `.mmdb` files or reads MaxMind keys.
- Our UI displays *"Fine-tuned from convaiinnovations/laya-typed-decisions"* so modified weights never impersonate official ones.
*Follow-up:* Why not just label it "Official Laya"? *(Both Apache-2.0 rules and scientific honesty require labeling fine-tuned weights clearly.)*

---

## Topic 14: Testing & Future Work

**Q51. How do you test everything offline with zero network calls?**
- Backend (`138` tests, `23` files) and frontend (`41` tests, `12` files) run offline with `ENABLE_GEMINI=false` and `ENABLE_DOMAIN_INTEL=false`.
- Tests use synthetic `example.com` fixtures and test-only mocks (`pytest -p no:cacheprovider`, `vitest --run`).
- Every row of the 10-rule decision table has dedicated unit tests (`tests/test_consensus.py`).
*Follow-up:* Do all 179 tests currently pass? *(Yes—`138` backend + `41` frontend = `179 passed, 0 failed`.)*

**Q52. What is your #1 priority for future work?**
- Curating a modern post-2021 multi-source phishing + legitimate dataset to evaluate all three agents beyond 2000–2008 corpora.
- Adding 2+ phishing sources fixes Agent 1's single-source Nazario LOSO blind spot.
- Tuning Laya's class weights on validation will pull its `18.2%` Legit FP rate down toward `< 5%`.
*Follow-up:* Would you touch the locked 918-email split? *(No—we would evaluate on a brand-new external modern split.)*

**Q53. Why didn't you run `top_k_layers` unfreezing on Laya yet?**
- Full 421M fine-tuning OOMs on 6 GB VRAM; `freeze_encoder` safely used `2.26 GB` in `~69 min`.
- `top_k_layers` (`k=2..4`) is implemented and tested (`training/train_laya.py:L228-263`) but needs ~`65–100 min` and `~4–5 GB` VRAM.
- Running it against `train_val_split.json` is an immediate next step without touching the locked test set.
*Follow-up:* Could `top_k_layers` hurt LOSO? *(Yes—unfreezing too many layers risks overfitting 2000–2008 wording, so we must check LOSO too.)*

**Q54. Why keep original and trained models switchable in `config/active_models.json`?**
- It lets us reproduce original baseline scores and roll back immediately if a fine-tuned model regresses.
- No Python code changes are needed—just update `config/active_models.json` and restart uvicorn.
- Unit tests still verify `DEMO_ONLY` and `UNVALIDATED` safeguards (`tests/test_ml_agent.py`, `tests/test_gemini_laya.py`).
*Follow-up:* Were original weights ever modified? *(Never—`models/ml_baseline.joblib` and pinned Laya stay untouched.)*

**Q55. How do evaluation metrics treat `SUSPICIOUS` and `ABSTAIN`?**
- Both stay explicit columns in the confusion matrix (`eval/metrics.py`), never silently dropped.
- Answered coverage (`answered / total`) is tracked separately (`918/918` for ML/Laya; `100/100` for Gemini).
- Laya mapped 30 legitimate emails to `SUSPICIOUS` because its question set has 4 choices while corpora have 3 labels.
*Follow-up:* Does `SUSPICIOUS` count as Threat in the binary view? *(Yes—clearly documented in `eval/metrics.py`.)*

**Q56. How did you use Antigravity, and how did you verify the project?**
- Antigravity helped structure implementation, audits, and documentation under `.agent/rules/project-rules.md`.
- Every claim, hash, version, and score was verified offline via `pytest` (`138`), `vitest` (`41`), locked-split eval, `benchmark.py`, and `safety_checks.py`.
- All code paths from upload to SQLite are documented and traceable live.
*Follow-up:* Can you trace any module without AI help? *(Yes—from `backend/routes.py` through `core/parser.py`, `consensus/engine.py`, and `core/audit.py`.)*

---

## Cross-Questions on My Weak Points (From Real Code & Eval Audit)

1. **Examiner:** *"Isn't 96.1% ML accuracy just overfitting to 2000–2008 datasets?"*
   - Yes—same-source accuracy (`96.1%`) overstates real-world generalization.
   - That is why we ran True 5-Fold LOSO (`training/eval_trained.py`), which dropped ML to `70.4%` mean accuracy and `0.0%` on unseen Nazario.
   - Every report marks results `LIMITED` and explicitly states they are not production-grade.

2. **Examiner:** *"Why label Agent 1 and Agent 3 `VALIDATED` when your report says `LIMITED`?"*
   - Under strict `require_not_limited=true`, both remained `UNVALIDATED`.
   - After validation-only Platt (`ECE 0.0120`) and temperature (`ECE 0.0918`) scaling, we explicitly scoped `VALIDATED` to `historical_2000_2008_same_source_only` in `config/active_models.json`.
   - Every emitted `AgentReport` still attaches explicit non-production limitations (`agents/ml_agent.py`, `agents/laya_agent.py`).

3. **Examiner:** *"Fine-tuning Laya worsened Legit FP (`11.3% -> 18.2%`). Why keep it?"*
   - 1:1:1 balanced oversampling cut missed phishing from `58.2%` down to `5.4%`, creating that FP trade-off.
   - In consensus, Laya never acts alone—if ML says `LEGITIMATE` and Laya says `PHISHING`, `RULE-04` routes to `NEEDS_REVIEW`.
   - Tuning class ratios strictly on validation is our top next fix.

4. **Examiner:** *"Agent 2 (Gemini) was only tested on 100 emails out of 918. Isn't 94.0% weak proof?"*
   - Yes—to respect API rate limits and privacy, `eval/gemini_eval.py` ran on a stratified `N = 100` redacted subset (`20/source`, `seed=42`).
   - Because `N = 100 < 200` and Phishing support is `20 < 30`, the run is explicitly flagged `LIMITED` and `UNVALIDATED`.
   - It proves strong zero-shot separation (`94.0%`) at `2.68 s` latency, not production readiness.

5. **Examiner:** *"Gemini beat Laya (`94.0%` vs `79.2%`). Why keep Laya?"*
   - First, privacy: Laya runs 100% offline with zero data sent to third parties.
   - Second, speed: Laya takes `83.1 ms` on GPU vs. Gemini's `2675.7 ms` (~32x faster) with zero quota/429 outages.
   - Third, determinism: Laya is non-generative and cannot hallucinate free text.

6. **Examiner:** *"`SECURITY.md` says no plaintext password in memory, yet `core/auth.py:L34` stores `self._raw_password`!"*
   - Good catch—our own code audit spotted that exact bug.
   - `AuthManager` properly hashes with 100k-round PBKDF2 (`L48`) and compares via `hmac.compare_digest` (`L96`), but left `self._raw_password` attached.
   - Removing that attribute after hashing is a 1-line fix logged in Known Issues.

7. **Examiner:** *"What if an attacker hides prompt injection inside an attachment filename?"*
   - We tested that exact vector in `scripts/report_assets/safety_checks.py` (`PI-FILENAME`).
   - The verdict stayed `PHISHING` because the `.exe` extension triggered attachment rules, not the prompt-injection regex.
   - Extending PI regex scanning to attachment filenames is an honest gap we documented.

8. **Examiner:** *"What happens if someone uploads a 5 MB malformed HTML email to Laya?"*
   - `clean_laya_body_text()` (`agents/laya_agent.py:L79`) has a CSS regex that backtracks slowly on multi-MB text lacking `{`.
   - We guarded training row construction (`training/train_laya.py:L170-173`) and logged linear-time live parsing as a Known Issue.

9. **Examiner:** *"If `Received` headers can be forged and GeoIP is rough, why include GeoIP?"*
   - GeoIP + ASN (`AS15169`, country/network region) still helps spot bulk hosting patterns and correlate campaigns (`core/correlation.py`).
   - Its value stays honest because every card and map warns it is approximate server network location only (`core/geoip.py:L92`).

10. **Examiner:** *"Why does `git log` only show one commit?"*
    - The initial core platform was committed in `726a968` (`87` files).
    - Later phases (SQLite, auth, GeoIP, BEC, correlation, evaluation, training, UI fixes) sit uncommitted in the working tree.
    - All of them are verified on disk by `138` backend and `41` frontend passing tests.

---

## "Do Not Say" Guardrails

| ❌ Do NOT Say in Viva | ✅ Say This Instead (Honest & Defensible) |
| :--- | :--- |
| "Our platform achieves 96% production-grade phishing accuracy." | "On 918 locked 2000–2008 emails, trained ML hit `96.1%` same-source accuracy, while True LOSO was `70.4%`—marked `LIMITED`, not production-grade." |
| "GeoIP finds the hacker's exact physical location." | "Offline GeoLite2 maps public mail-server IPs to rough network regions and ASNs—never a person's identity, and it does not defeat VPNs." |
| "SQLite SHA-256 gives court-admissible chain of custody." | "SHA-256 detects post-hoc SQLite tampering on read (`HTTP 409`), but it is an audit integrity check—not a court-admissible legal chain of custody." |
| "All three AI agents are fully validated for production." | "Agents 1 and 3 were tested offline on 918 historical emails and Agent 2 on a redacted `N=100` subset (`UNVALIDATED`); all runs are `LIMITED`." |
| "Laya is calibrated for modern real-world email." | "Pinned Laya is `UNVALIDATED` on email; fine-tuned Laya cut test ECE to `0.0918` on 2000–2008 data only, with an `18.2%` Legit FP trade-off." |
| "Prompt injection can never fool our system." | "We isolate email text, flag override commands in headers/subject/body as `CRITICAL`, and guard verdicts with `RULE-01`, though filenames remain an open gap." |
