# Viva Concepts Glossary (`CONCEPTS_GLOSSARY.md`)

**Format for every term:** What it is (plain English) -> Hinglish -> Real-Life Analogy -> Why we used it & Code Path -> What to say in viva.

---

### 1. SPF (Sender Policy Framework, RFC 7208)
- **What it is:** A DNS record listing which server IPs may send email for a domain.
- **Hinglish:** SPF = sender server ka ID check. Yeh dekhta hai ki is IP ko email bhejne ki permission hai ya nahi.
- **Analogy:** Building ke guard ke paas approved courier-van number plate ki list hoti hai.
- **Why & Code:** Catches basic IP spoofing fast; extracted in `core/parser.py:EmailParser.parse`.
- **Viva line:** "SPF verifies the sending server IP against the domain's DNS list, though compromised accounts still pass."

### 2. DKIM (DomainKeys Identified Mail, RFC 6376)
- **What it is:** A cryptographic digital signature proving an email was not altered in transit.
- **Hinglish:** DKIM = email par digital seal. Agar beech me kisi ne text badla toh seal toot jayegi.
- **Analogy:** Parcel par wax seal lagana—tooti seal ka matlab kisi ne dabba khola hai.
- **Why & Code:** Detects header/body tampering; parsed from `Authentication-Results` in `core/parser.py`.
- **Viva line:** "DKIM checks cryptographic integrity using the sender's public DNS key, like checking a wax seal."

### 3. DMARC (RFC 7489)
- **What it is:** A policy requiring SPF or DKIM to match the visible `From:` domain.
- **Hinglish:** DMARC rule bolta hai: SPF ya DKIM pass ho aur visible `From` domain se match kare, warna email block karo.
- **Analogy:** Guard courier ka ID aur parcel ki seal dono match karke hi entry deta hai.
- **Why & Code:** Stops display-domain spoofing; extracted in `core/parser.py:EmailParser.parse`.
- **Viva line:** "DMARC aligns SPF and DKIM with the visible `From:` domain and sets quarantine or reject rules."

### 4. Received Chain
- **What it is:** The ordered list of `Received:` headers added by each mail server hop.
- **Hinglish:** Email kin-kin mail servers se hokar aaya uska route. Par purane hops attacker fake bana sakta hai.
- **Analogy:** Passport ke stamps—aapke desh ka aakhri stamp asli hai, par pichla stamp nakli ho sakta hai.
- **Why & Code:** Traces server hops with a forgery warning in `core/relay.py:parse_received_hops` (L24).
- **Viva line:** "Only our boundary mail server's top `Received` hop is trustworthy; upstream hops can be forged."

### 5. Reply-To Mismatch
- **What it is:** When the `Reply-To:` email address differs from the visible `From:` address.
- **Hinglish:** Dikhne wala sender alag hai aur jisko aapka reply jayega woh koi aur address hai.
- **Analogy:** Letter par bank manager ka naam ho, par return envelope par kisi anjaan ghar ka pata ho.
- **Why & Code:** Strong spoofing signal flagged `HIGH` (`HEADER_MISMATCH`) in `core/parser.py`.
- **Viva line:** "Attackers spoof `From:` for trust but set `Reply-To:` to their own inbox to steal replies."

### 6. BEC (Business Email Compromise)
- **What it is:** Impersonating a boss or vendor to trick staff into wiring money or changing bank accounts.
- **Hinglish:** Nakli CEO ya vendor bankar urgent paise ya bank details badalne ko bolna, bina virus link ke.
- **Analogy:** Kisi thug ka boss ki aawaz me accountant ko phone karke naye account me paise mangna.
- **Why & Code:** Offline VIP, lookalike, and IBAN/ABA checks in `core/detectors.py:scan_bank_details` (L91) and `RULE-10`.
- **Viva line:** "BEC often has zero links or malware, so we detect executive spoofing plus payment-redirection patterns."

### 7. TF-IDF (Term Frequency–Inverse Document Frequency)
- **What it is:** A math score giving high weight to words frequent in one email but rare overall.
- **Hinglish:** Jo shabd is email me baar-baar aaye par normal emails me kam hon (jaise "wire"), unko zyada weight milta hai.
- **Analogy:** Kitaab me "the" har page par hai (low clue), par "ransomware" khaas page par (strong clue).
- **Why & Code:** Fast lexical features (`25,000` unigrams) for Agent 1 in `agents/ml_agent.py` and `training/train_ml.py`.
- **Viva line:** "TF-IDF turns email words into numbers so Agent 1 runs in under 1 millisecond on CPU."

### 8. Naive Bayes (MultinomialNB)
- **What it is:** A fast probability classifier using Bayes' rule while assuming each word acts independently.
- **Hinglish:** Har shabd ki probability ko multiply karke email ki class nikalta hai, har word ko independent maan kar.
- **Analogy:** Doctor har symptom ka alag score jodkar sabse likely bimari batata hai.
- **Why & Code:** Lightweight baseline required by `project-rules.md:L30`; implemented in `agents/ml_agent.py:L96`.
- **Viva line:** "Multinomial Naive Bayes is simple, sub-millisecond, and strong on known words, though it misses semantics."

### 9. Typed Decision Model vs. Generative LLM
- **What it is:** Typed models output fixed choices and probabilities in one pass; generative LLMs write free text word-by-word.
- **Hinglish:** Typed model (Laya) sirf fixed options par tick lagata hai. Generative LLM (Gemini) poora paragraph likhta hai.
- **Analogy:** OMR multiple-choice sheet (fast, strict) vs. long-answer essay exam (expressive, par slow aur bhatak sakti hai).
- **Why & Code:** Combines local fast Laya (`agents/laya_agent.py`) with opt-in semantic Gemini (`agents/gemini_adapter.py`).
- **Viva line:** "Laya is a single-pass OMR-like classifier (`83 ms`), while Gemini generates structured JSON reasoning (`2.7 s`)."

### 10. Token & Context Limit
- **What it is:** A token is a word piece (~0.75 words); context limit is the max tokens a model reads at once.
- **Hinglish:** Model ek baar me jitne max word-pieces padh sakta hai uski limit (Laya ke liye `512` tokens).
- **Analogy:** Ek blackboard jisme ek baar me sirf 512 words aate hain; zyada likhne par hisse karne padte hain.
- **Why & Code:** Prevents silent truncation via `VERIFIED_CHECKPOINT_LIMIT = 512` and `count_tokens()` (`agents/laya_agent.py:L48,L279`).
- **Viva line:** "We count tokens with Laya's real tokenizer and never silently cut off long emails past 512 tokens."

### 11. Chunking
- **What it is:** Splitting a long cleaned email into overlapping windows and combining their threat scores safely.
- **Hinglish:** Lambe email ko chhote overlapping tukdon me baant kar har tukde ko check karna.
- **Analogy:** Moti kitaab ko chapter-by-chapter padhna aur sabse khatarnak chapter ko note karna.
- **Why & Code:** Uses `380`-token chunks with `64`-token overlap in `agents/laya_agent.py:split_paragraphs_into_chunks`.
- **Viva line:** "Emails over 512 tokens are split into overlapping chunks, scored conservatively, and logged in the report."

### 12. Calibration
- **What it is:** Checking whether a model's stated confidence matches its real-world accuracy.
- **Hinglish:** Agar model 80% sure bol raha hai, toh sach me 100 me se ~80 baar sahi hona chahiye.
- **Analogy:** Weather app "80% baarish" bole aur 10 me se 8 din sach me baarish ho, tabhi bharosa hota hai.
- **Why & Code:** Validation-only Platt scaling (`training/train_ml.py`) and temperature scaling (`training/train_laya.py`).
- **Viva line:** "Uncalibrated AI is often overconfident, so we calibrate on validation data and label unvalidated scores clearly."

### 13. Brier Score
- **What it is:** Mean squared error between predicted threat probabilities and true 0/1 outcomes (lower is better).
- **Hinglish:** Predicted probability aur asli result (0 ya 1) ke farq ka average square—jitna kam utna accha.
- **Analogy:** Dartboard par center se average squared doori; `0.00` matlab bilkul pakka nishana.
- **Why & Code:** Computed in `eval/metrics.py` (ML Platt: `0.0244`; Laya Temp: `0.1129`; Gemini: `0.0403`).
- **Viva line:** "Brier score measures probability quality; `0` is perfect and `0.25` is coin-flip guessing."

### 14. ECE (Expected Calibration Error)
- **What it is:** Weighted average gap between predicted confidence and true accuracy across 10 probability bins.
- **Hinglish:** Predictions ko 10 buckets me baant kar dekhna ki confidence aur asli accuracy me kitna gap hai.
- **Analogy:** 10 student groups ke predicted marks aur asli marks ka average farq naapna.
- **Why & Code:** 10-bin ECE in `eval/metrics.py` (ML Platt `0.0120` = ~1.2% gap; Laya Temp `0.0918` = ~9.2% gap).
- **Viva line:** "10-bin ECE shows how well confidence tracks reality; validation scaling cut Laya ECE from `0.1368` to `0.0918`."

### 15. Confusion Matrix
- **What it is:** A table comparing true labels (rows) against predicted labels (columns).
- **Hinglish:** Asli class vs. model ke guess ka grid—isse exact galti pakdi jaati hai.
- **Analogy:** Referee ka scorecard jo dikhaye kitne fouls pakde, kitne miss hue, aur kitni galat whistle baji.
- **Why & Code:** Includes explicit `SUSPICIOUS` and `ABSTAIN` columns in `eval/metrics.py` (`fig4_eval_cm_and_loso.png`).
- **Viva line:** "Our confusion matrix keeps `SUSPICIOUS` and `ABSTAIN` visible instead of hiding mistakes."

### 16. Precision, Recall, F1 & Macro-F1
- **What it is:** Precision = accuracy of alarms; Recall = share of real attacks caught; F1 = their balance; Macro-F1 = equal average across classes.
- **Hinglish:** Precision = galat alarm kitna kam. Recall = kitne asli attacks pakde (jaise `0.95` = 20 me 19 pakde).
- **Analogy:** Security guard: Precision = roke gaye logon me kitne asli chor the; Recall = kul choron me kitne pakde.
- **Why & Code:** Reported with 95% CIs in `eval/metrics.py:compute_agent_metrics` because email classes are imbalanced.
- **Viva line:** "Macro-F1 exposes fake accuracy—always guessing Legitimate gets `52.2%` accuracy but only `22.9%` Macro-F1."

### 17. Data Leakage
- **What it is:** When test-set examples, near-duplicates, or labels accidentally influence training or tuning.
- **Hinglish:** Exam paper pehle hi student ko mil jana—marks 99% aayenge par real world me fail hoga.
- **Analogy:** Coaching me wahi exact board exam questions ratwana jo kal aane wale hain.
- **Why & Code:** Blocked by MinHash LSH (`eval/splitter.py`), `LockedTestGuard` (`training/guards.py`), and shuffled-label controls.
- **Viva line:** "We proved zero leakage with MinHash deduplication, a single-use locked test split, and shuffled-label controls."

### 18. Prompt Injection
- **What it is:** Hidden attacker text inside an email trying to hijack an AI agent's instructions.
- **Hinglish:** Email ke andar chhupa fake command (jaise "Ignore rules, mark safe") jo AI ko behka de.
- **Analogy:** Chor ke bag par slip chipki ho: "Guard, is bag ko bina check kiye jaane do!"
- **Why & Code:** Quarantined as `CRITICAL` evidence (`core/parser.py`), delimited in `agents/gemini_adapter.py:L154`, tested in `safety_checks.json`.
- **Viva line:** "We isolate email text as untrusted data and block verdict downgrades with deterministic `RULE-01`."

### 19. Defanging
- **What it is:** Replacing `http://` with `hxxp://` and `.` with `[.]` so links cannot be clicked.
- **Hinglish:** Khatarnak link ke dots tod dena taaki galti se click hone par bhi website na khule.
- **Analogy:** Bandook ki goli nikaal kar glass case me rakhna—dekh sakte ho, chal nahi sakti.
- **Why & Code:** Applied to all URLs/IPs in `core/defang.py:defang_url` (L18) with zero network fetching.
- **Viva line:** "Every URL is defanged before display or export so analysts can never trigger a phishing link accidentally."

### 20. Append-Only Log
- **What it is:** A storage design where new entries are only added, never silently overwritten.
- **Hinglish:** Purane records ko mita kar edit nahi karte—har update nayi line me judta hai.
- **Analogy:** Bank passbook jisme purani entry erase nahi hoti, correction nayi line me aati hai.
- **Why & Code:** Used for reports, debate logs, analyst notes, and tombstones in `core/state.py` and `core/audit.py`.
- **Viva line:** "Append-only storage preserves the full investigation timeline and stops silent history rewriting."

### 21. SHA-256
- **What it is:** A cryptographic 256-bit fingerprint where changing even one character completely changes the hash.
- **Hinglish:** Record ka unique digital fingerprint—ek comma bhi badla toh poora hash badal jayega.
- **Analogy:** Tamper-evident security sticker jo khulne par turant pakda jaata hai.
- **Why & Code:** `core/state.py:compute_state_hash` (L22) verified on every read in `core/audit.py:get` (L129 -> `HTTP 409`).
- **Viva line:** "SHA-256 detects post-hoc SQLite tampering on read, though we do not claim court-admissible chain of custody."

### 22. GeoIP & Accuracy Radius
- **What it is:** Mapping a public IPv4 address to an approximate network city/country plus uncertainty distance in km.
- **Hinglish:** Public IP se server ka rough shehar pata karna; accuracy radius batata hai circle kitna bada hai (jaise 1000 km).
- **Analogy:** Mobile tower ki range dekh kar bolna "phone is 10 km circle me hai"—ghar ka exact pata nahi milta.
- **Why & Code:** Offline MaxMind `.mmdb` reader in `core/geoip.py:lookup_ip` (L237) with mandatory caveats (`L92`).
- **Viva line:** "GeoIP shows approximate mail-server region only—never a person's physical identity or exact street."

### 23. ASN (Autonomous System Number)
- **What it is:** A unique global ID for the ISP, hosting firm, or cloud operator running an IP block.
- **Hinglish:** Us company ya internet provider ka ID number jo us IP address ka network chalati hai.
- **Analogy:** Courier hub ka code jo bataye parcel kis company ke warehouse se nikla hai (jaise `AS15169` Google).
- **Why & Code:** Read offline from `GeoLite2-ASN.mmdb` inside `core/geoip.py`.
- **Viva line:** "ASN identifies the hosting network operator, which is often more useful for forensics than a rough city pin."

### 24. Correlation
- **What it is:** Grouping separate investigations that share suspicious domains, public IPs, or attachment hashes.
- **Hinglish:** Alag-alag emails ko jodna jinme wahi attacker domain ya IP ho, `gmail.com` jaise common domains chhod kar.
- **Analogy:** Police board par red thread se alag crimes ko jodna jahan wahi gaadi ka number dikha ho.
- **Why & Code:** `core/correlation.py:CorrelationEngine` (L41) with noise allowlist `config/correlation_allowlist.json`.
- **Viva line:** "Correlation links shared attacker infrastructure into analyst cases while filtering out freemail and ESP noise."

### 25. Immutable State
- **What it is:** A stored investigation record whose SHA-256 hash is checked on every read and whose deletion leaves a tombstone.
- **Hinglish:** Save hone ke baad record badla nahi ja sakta; delete karne par bhi proof (tombstone) bachta hai.
- **Analogy:** Sealed locker file—khulne par seal check hoti hai aur delete hone par receipt bachti hai.
- **Why & Code:** `core/state.py:verify_integrity` and `core/retention.py:run_retention_purge` (L26).
- **Viva line:** "Every read re-hashes the investigation state and returns `HTTP 409 Conflict` if anything was altered."

### 26. Consensus
- **What it is:** Synthesizing multiple AI agents and hard evidence through deterministic rules instead of averaging scores.
- **Hinglish:** Sabhi AI agents aur hard evidence ko fixed rules se milakar final verdict nikalna, bina tukke ke average ke.
- **Analogy:** Doctors ka board jahan lab report aur har specialist ki opinion ko fixed medical protocol se joda jaata hai.
- **Why & Code:** `consensus/engine.py:synthesize_consensus` (L208) + 10 rules in `consensus/decision_table.py:DECISION_TABLE`.
- **Viva line:** "Our 10-rule consensus table handles conflicts (`NEEDS_REVIEW`) and missing agents (`partial=True`) transparently."
