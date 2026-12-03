# Presentation Backup Notes, Viva Q&A, Glossary & References

**Project:** Multi-Agent AI-Powered Email Threat Detection, Geolocation, and Digital Forensic Intelligence Platform  
**Deck:** [EmailThreatPlatform.pptx](file:///c:/project/docs/presentation/EmailThreatPlatform.pptx) (10 slides, 16:9 editable PowerPoint)  
**Verified Numbers Source:** [numbers.json](file:///c:/project/docs/presentation/numbers.json)

---

## 1. Highlighted Team Placeholders to Fill Before Presenting

Check Slides 1 and 10 (`#FFF8E8` cream highlight boxes) and update these three placeholders cleanly if needed:
1. `[COURSE NAME AND CODE]`
2. `[ADD OTHER TEAM MEMBERS WITH REGISTRATION NUMBERS, OR DELETE THIS LINE]` *(currently keeps `Bandaru Yakshita (Reg. No. 12514661)`, `Section: K4P25RSA02`)*
3. `[DESIGNATION]` *(after Project Guide `Alan Alexander`)*

---

## 2. Animation & Click Pacing Guide (Total Talk: 8–10 Minutes)

Every slide uses a subtle **Fade** transition (`fast`, on click) and simple **on-click** entrance animations (`Fade` / `Wipe`, `0.28–0.40s`, zero loops, final state shows everything):

| Slide | Topic | Clicks | Click-by-Click Cue Map | Target Pace |
| :---: | :--- | :---: | :--- | :---: |
| **01** | Title & Team | 2 | `[Click 1]` Title + Subtitle -> `[Click 2]` LPU & Highlighted Team Card | 0:30 |
| **02** | Problem / Solution / Objective | 4 | `[Click 1]` Problem -> `[Click 2]` Solution -> `[Click 3]` Objective -> `[Click 4]` Core Idea | 0:50 |
| **03** | Complete Project Flow | 7 | `[Click 1..6]` Boxes 1–6 & arrows sequentially -> `[Click 7]` Offline Latency & Safety Card | 1:05 |
| **04** | AI Architecture & Modules | 4 | `[Click 1]` ML -> `[Click 2]` Gemini -> `[Click 3]` Laya -> `[Click 4]` Debate + 10 Rules | 1:00 |
| **05** | Training Pipeline & Setup | 5 | `[Click 1]` Top Pipeline -> `[Click 2]` Header + ML Row -> `[Click 3]` Laya Row -> `[Click 4]` Gemini Row -> `[Click 5]` Red Not-Evaluated Box | 0:55 |
| **06** | Forensic Model & Safety | 4 | `[Click 1]` InvestigationState -> `[Click 2]` EvidenceItem -> `[Click 3]` AuditStore -> `[Click 4]` 5 Safety Badges | 0:50 |
| **07** | App Walkthrough (Synthetic) | 7 | `[Click 1..6]` Gallery Frames 1–6 (Frame 2 = Async Placeholder) -> `[Click 7]` 6-Module Chips | 1:00 |
| **08** | Evaluation & Results | 5 | `[Click 1]` Eval Flow -> `[Click 2]` Metrics Table -> `[Click 3]` Plain Meaning -> `[Click 4]` Chart + LOSO -> `[Click 5]` Red Scope Box | 1:15 |
| **09** | Verification & Stack | 11 | `[Click 1..9]` Rows 1–9 row-by-row (`0.28s`) -> `[Click 10]` 189 Tests Card -> `[Click 11]` Version Stack Card | 0:55 |
| **10** | Limits, Conclusion & Thank You | 5 | `[Click 1]` Challenges -> `[Click 2]` Red Limits -> `[Click 3]` Next Scope -> `[Click 4]` Conclusion -> `[Click 5]` Navy Thank You | 0:45 |

---

## 3. 12 Likely Viva Questions & Direct Honest Answers

1. **Why use 3 different agents instead of a single best model?**  
   - **Answer:** Each model covers a blind spot. Agent 1 (TF-IDF + Naive Bayes, `0.71 ms`) catches classic word statistics cleanly offline, Agent 3 (Laya `421.3M`, `83.1 ms` short) captures local semantic intent on `2.26 GB` VRAM, and opt-in Agent 2 (Gemini) adds complex social-engineering reasoning. *Simple shabdon mein, ek doctor ki jagah 3-specialist board zyada safe hai — khaaskar jab ML unseen Nazario phishing me `0.0%` par gir gaya.*

2. **Why does Consensus use `RULE-01..RULE-10` instead of averaging probabilities?**  
   - **Answer:** Weighted averaging lets high-confidence text noise override hard forensic red flags. In `consensus/decision_table.py`, explicit deterministic rules like `RULE-01` (Prompt Injection Override) or authentication/BEC triggers take strict precedence over raw classifier scores.

3. **How do you handle Prompt Injection attacks hidden inside malicious emails?**  
   - **Answer:** `EmailParser` flags adversarial instruction patterns in body, subject, and headers (`PROMPT_INJECTION`), Gemini prompts sanitize/isolate untrusted input, links are defanged (`hxxp://`, `[.]`), and `RULE-01` keeps the verdict malicious (`PI-BODY`, `PI-SUBJECT`, `PI-HEADER` verified). *Honest limit:* `safety_checks.json` (`PI-FILENAME`) documents that attachment filenames currently skip this regex check.

4. **Why did trained ML hit `96.1%` accuracy yet collapse to `0.0%` Nazario recall in True LOSO?**  
   - **Answer:** Our 5 corpora (`2000–2008`) contain corpus-specific vocabulary artifacts. When Nazario (all phishing) was held out completely during True 5-fold LOSO, TF-IDF Naive Bayes memorized SpamAssassin/Enron tokens and missed unseen phishing completely (`mean Acc 70.4%`, `std 36.1%`), whereas Laya generalized better (`0.460` Nazario Macro-F1 / `0.590` Bin-F1).

5. **How did you verify there was no training label leakage (`data snooping`)?**  
   - **Answer:** We locked `918` test emails (`seed=42`), excluded `82` near-duplicate pairs (`10,554` char 5-gram pairs found), and ran a shuffled-label control experiment on validation splits. Shuffled-label Macro-F1 stayed at chance (`0.294` ML, `0.421` Laya — below the `0.483` ceiling), proving real signal.

6. **How does Laya process long emails without exceeding its `512`-token context limit?**  
   - **Answer:** `agents/laya_agent.py` slices emails exceeding `VERIFIED_CHECKPOINT_LIMIT = 512` tokens into sliding windows (`CHUNK_TARGET_TOKENS = 380`, `CHUNK_OVERLAP_TOKENS = 80`). Threat flags are aggregated conservatively across windows (`max`), and chunking/excluded tokens (`159` emails / `1,598` chunks on test) are logged visibly in `limitations[]`.

7. **Can we claim Gemini (`94.0%` Acc) or Laya (`79.2%` Acc) is production-ready?**  
   - **Answer:** No. Both evaluations (`EVAL-TRAINED-...` and `EVAL-GEMINI-...`) cover `2000–2008` datasets only (`18–26` years old), and Gemini ran on a `N=100` subset (`UNVALIDATED`). Modern post-2021 / PhishFuzzer emails are **not yet evaluated**, so we do not claim production accuracy.

8. **What is Laya's `freeze_encoder` vs `top_k_layers` mode?**  
   - **Answer:** Our active trained checkpoint (`LAYA-20261117T212250Z-011B44`) used `freeze_encoder`, training `26.5M` head parameters (`394.8M` frozen) inside `2.26 GB` VRAM over `69.4` minutes, followed by validation temperature scaling (`T=1.129`). Partial transformer unfreezing (`top_k_layers` in `training/train_laya.py:L228`) is coded but **not yet evaluated**.

9. **What is the status of PhishFuzzer evaluation in this repository?**  
   - **Answer:** The loader (`eval/phishfuzzer.py`), manifest entry (`eval/datasets.yaml`, `enabled: false`), and unit tests (`tests/test_phishfuzzer_loader.py`) with `Original_ID` grouped splits and year filters are implemented and tested on synthetic fixtures, while raw PhishFuzzer JSON files are user-supplied and **not yet evaluated**.

10. **Does SHA-256 hashing in SQLite provide court-admissible chain of custody?**  
    - **Answer:** No — and our project rules explicitly forbid claiming court admissibility. `InvestigationAuditStore` (`core/audit.py`) uses append-only SQLite WAL + SHA-256 verification (`HTTP 409` on DB tampering) and soft-delete tombstones (`core/retention.py`) for local technical audit integrity only.

11. **Does GeoIP identify the hacker's physical address or person?**  
    - **Answer:** Never. `core/geoip.py` queries an offline GeoLite2 database strictly on public mail-relay IPs (explicitly blocking RFC 1918 private IPs `10/8`, `172.16/12`, `192.168/16`, loopback `127/8`, link-local `169.254/16`). It maps server/CDN hosting infrastructure, not an individual sender.

12. **Why do UI and API upload caps differ (`20 MB` vs `10 MB`), and where is the async progress page?**  
    - **Answer:** `NewAnalysisPage.tsx` checks `MAX_FILE_SIZE = 20 MB` (`500 KB` pasted text) client-side, while `backend/routes.py` enforces `MAX_EMAIL_TEXT_BYTES = 10 MB` server-side — documented honestly in Slides 3 & 9 and ready to sync to `10 MB`. Async `POST /api/submit` + `GET /api/progress/{task_id}` pass backend tests (`tests/test_api.py`), while the React UI currently runs synchronous submit because local offline checks complete in `~189 ms`.

---

## 4. Staged Screenshots & Charts Inventory (`docs/presentation/assets/`)

All UI captures were taken on localhost using **strictly synthetic `example.com` demo emails** (zero real personal addresses, zero secrets).

| Asset File | Resolution | Used On | Caption & Provenance |
| :--- | :---: | :---: | :--- |
| `ui_01_submit.png` | `1024x640` | Slide 7 | New Analysis intake & upload validation (**synthetic demo emails**, localhost UI). |
| `ui_02_partial_result.png` | `1024x640` | Slide 7 | Verdict view showing explicit amber Partial Forensic Analysis banner (**synthetic demo emails**). |
| `ui_03_agents_online.png` | `1024x640` | Backup / Gallery | Three online agent cards (ML, Gemini, Laya) after full pass (**synthetic demo emails**). |
| `ui_04_debate_timeline.png` | `1024x640` | Slide 7 | Round 1 independent verdicts & Round 2 sanitized debate timeline (**synthetic demo emails**). |
| `ui_05_evidence_relay.png` | `1024x640` | Backup / Gallery | Defanged URLs, `EV-001..N` cards & mail relay hop checks (**synthetic demo emails**). |
| `ui_06_geoip_map.png` | `1024x640` | Slide 7 | Relay hop trace paired with offline GeoLite2 world map (**synthetic demo emails**). |
| `ui_07_overview_history.png` | `1024x640` | Backup / Gallery | Investigation history overview with verdict filters (**synthetic demo emails**). |
| `ui_08_cases_export.png` | `1024x640` | Slide 7 | Correlated incident case panel, analyst notes & JSON audit export (**synthetic demo emails**). |
| `eval_macro_f1_chart.png` | `1920x960` | Slide 8 | Macro-F1 comparison plotted strictly from [numbers.json](file:///c:/project/docs/presentation/numbers.json). |
| `eval_confusion_matrices.png` | `1950x765` | Backup / Ref | Side-by-side 918-email test confusion matrices for Trained ML and Trained Laya. |

---

## 5. Short Plain-English + Hinglish Technical Glossary

| Term | Plain Meaning | Hinglish Explanation + Everyday Analogy |
| :--- | :--- | :--- |
| **SPF / DKIM / DMARC** | Sender server IP, cryptographic email signature & policy checks. | *Sender ka ID + seal check — jaise courier boy ka official badge aur parcel seal check karna.* |
| **TF-IDF + Naive Bayes** | Word frequency weighting + probabilistic bag-of-words classifier. | *Har word ki importance gin-kar score nikalna — bina poora sentence samjhe keywords pakadna.* |
| **Platt & Temp Scaling** | Post-hoc calibration converting raw model scores into honest probabilities. | *Confidence meter ko sahi tune karna taaki model har cheez pe 99% sure na bole.* |
| **Prompt Injection** | Adversarial text inside an email trying to trick an LLM (`"Ignore rules"`). | *Email ke andar chhupa cheat note jo AI judge ko manipulate karne ki koshish kare.* |
| **Defanging (`hxxp`, `[.]`)** | Neutralizing clickable URLs so analysts cannot accidentally open malware. | *Dangerous link ke brackets lagakar usse non-clickable banana — taaki galti se click na ho.* |
| **LOSO (Leave-One-Source-Out)** | Holding out one entire email dataset during training to test real generalization. | *Ek poori book syllabus se chhod kar uska unseen question paper dena — ratta pakadne ke liye.* |
| **Sliding-Window Chunking** | Splitting long emails (`>512` tokens) into overlapping `380`-token slices. | *Lambi kitab ko chhote overlapping pages me baant kar padhna taaki koi page miss na ho.* |
| **SHA-256 Tamper Check** | Cryptographic hash verification detecting edits to saved SQLite rows. | *Digital wax seal — agar database file me ek word bhi badle toh hash mismatch (`HTTP 409`) pakad le.* |

---

## 6. Verified Primary & Methodology References

All references below are verified directly in [REFERENCES_FOUND.md](file:///c:/project/docs/dataset_research/REFERENCES_FOUND.md) and [VERIFIED_ASSUMPTIONS.md](file:///c:/project/docs/VERIFIED_ASSUMPTIONS.md):

1. **Apache SpamAssassin Project (2002–2005).** *SpamAssassin Public Mail Corpus.* Apache Software Foundation. `https://spamassassin.apache.org/old/publiccorpus/`
2. **Androutsopoulos, I., Koutsias, J., Chandrinos, K. V., Paliouras, G., & Spyropoulos, C. D. (2000).** *An Experimental Comparison of Naive Bayesian and Keyword-Based Anti-Spam Filtering with Personal E-mail Messages.* ACM SIGIR 2000. `http://www.aueb.gr/users/ion/data/lingspam_public.tar.gz`
3. **Metsis, V., Androutsopoulos, I., & Paliouras, G. (2006).** *Spam Filtering with Naive Bayes — Which Naive Bayes?* 3rd CEAS 2006 (`Enron-Spam`). `http://www.aueb.gr/users/ion/data/enron-spam/`
4. **Cormack, G. V., Lynam, T. R., & Segal, R. (2008).** *CEAS 2008 Live Spam Challenge Corpus.* University of Waterloo. `https://plg.uwaterloo.ca/~gvcormac/ceascorpus/`
5. **Nazario, J. (2005–present).** *Phishing Corpus.* `https://monkey.org/~jose/phishing/`
6. **Tóth, R., Bisztray, T., Gruschka, N., & Dubniczky, R. A. (2025/2026).** *The Phish, The Spam, and The Valid (`PhishFuzzer`).* `https://arxiv.org/abs/2511.21448` / `https://github.com/DataPhish/PhishFuzzer`
7. **Arp, D., Quiring, E., Pendlebury, F., et al. (2022).** *Dos and Don'ts of Machine Learning in Computer Security.* USENIX Security '22. `https://www.usenix.org/conference/usenixsecurity22/presentation/arp`
8. **Pendlebury, F., Pierazzi, F., Jordaney, R., Kinder, J., & Cavallaro, L. (2019).** *TESSERACT: Eliminating Experimental Bias in Malware Classification across Space and Time.* USENIX Security '19, pp. 729–746. `https://doi.org/10.48550/arXiv.1807.07838`
9. **El Aassal, A., Baki, S., Das, A., & Verma, R. M. (2020).** *An In-Depth Benchmarking and Evaluation of Phishing Detection Research for Security Needs (PhishBench).* IEEE Access, Vol. 8, pp. 22170–22192. `https://doi.org/10.1109/ACCESS.2020.2969780`
10. **Bhuiyan, I., & Bhuiyan, T. (2026).** *The Fragility of Phishing Detection Models: Evidence from Cross-Corpus Transfer, Prevalence Shift, Artifact Learning, and Evasion Risk.* Big Data and Cognitive Computing (MDPI), Vol. 10, Issue 7, Article 211. `https://doi.org/10.3390/bdcc10070211`
11. **Convai Innovations (`laya 0.4.34`).** *`convaiinnovations/laya-typed-decisions` ModernBERT-large decision engine* (pinned revision `1a793eb568e6718f15941d08f85432581df534e3`, Apache 2.0). Verified locally in [VERIFIED_ASSUMPTIONS.md](file:///c:/project/docs/VERIFIED_ASSUMPTIONS.md).
