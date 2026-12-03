# Backup Notes: Faculty Q&A, Simple Glossary, Screenshots & References

**Deck:** [Email_Threat_Platform_Simple_Presentation.pptx](file:///c:/project/docs/presentation_simple/Email_Threat_Platform_Simple_Presentation.pptx)  
**Presenter Script:** [PRESENTER_SCRIPT.md](file:///c:/project/docs/presentation_simple/PRESENTER_SCRIPT.md)  
**Verified Metrics Ledger:** [numbers.json](file:///c:/project/docs/presentation_simple/numbers.json)

---

## 1. Placeholders to Fill Before Presenting

Check **Slides 1 and 10** (highlighted `#FFF8E8` cream cards) and fill these bracketed items:
1. `[COURSE NAME AND CODE]`
2. `[Month Year]`
3. `[ADD OTHER TEAM MEMBERS WITH REGISTRATION NUMBERS, OR DELETE THIS LINE]` *(kept with `Bandaru Yakshita, Reg. No. 12514661` and `Section: K4P25RSA02`)*
4. `[DESIGNATION]` *(after `Guide: Alan Alexander`)*

---

## 2. 12 Likely Questions From Faculty (Simple Answers)

1. **Why do you use three AI checkers instead of one?**  
   One checker misses things when scams change style. Classic ML is fast on known words, Laya reads context locally, and optional Gemini checks complex tricks.

2. **How do they compare notes without getting tricked twice?**  
   In round two, checkers read short structured findings only, never the raw email body. Think of doctors sharing lab test numbers without touching infected samples.

3. **Do you average the three confidence scores?**  
   No. Ten fixed rules decide the final verdict (`consensus/decision_table.py`). Critical warnings like prompt injection override plain text scores.

4. **What happens if Gemini or Laya is turned off?**  
   The system runs with remaining checkers and displays an amber **Partial Forensic Analysis** banner. It never hides a missing checker.

5. **What is Laya, and does it generate chat text?**  
   Laya (`laya 0.4.34`) is a typed decision model running locally. It answers four fixed questions with choices or scores, like an OMR sheet.

6. **How did you stop old spam emails from leaking into your test score?**  
   We used a locked test set (`918` emails) removed before training and stripped `82` near-duplicate matches. We also ran a scrambled-label test that stayed near chance.

7. **Why did classic ML get 176 of 184 right, yet fail in cross-source tests?**  
   Classic ML memorized words common to the 2000–2008 datasets. When tested on completely unseen Nazario phishing emails, it caught `0 of 184`, while Laya caught `55 of 184`.

8. **Are Laya or Gemini ready for real-world bank deployment?**  
   No. Our test emails are from 2000–2008 (`18–26` years old), and Gemini ran on `100` emails only (`UNVALIDATED`). Post-2021 email evaluation is not yet evaluated.

9. **What is the difference between `freeze_encoder` and `top_k_layers` in Laya?**  
   Our active Laya model used `freeze_encoder`, tuning only the top head inside `2.26 GB` GPU memory. Partial layer unfreezing (`top_k_layers` in `training/train_laya.py`) is coded but not yet evaluated.

10. **How do you stop dangerous email links from opening during review?**  
    Our parser turns `http://` links into defanged links (`hxxp://` and `[.]`). The app never fetches or clicks any link inside an email.

11. **Does your SHA-256 hash prove court admissibility?**  
    No. Hashing detects local SQLite tampering (`HTTP 409` on edit) for technical integrity, not legal chain of custody in court.

12. **Does your GeoIP map find where the scammer lives?**  
    No. Offline GeoLite2 guesses only the public mail-server network or country (`core/geoip.py`). Private addresses like `10/8` or `192.168/16` are always blocked.

---

## 3. Plain-Words Glossary (All 12 Key Terms)

| Technical Term | In Simple Words | Real-Life Example / Hinglish Meaning |
| :--- | :--- | :--- |
| **Agent** | An AI checker that looks at the email. | *Jaise doctor panel ka ek specialist doctor.* |
| **Consensus** | Final decision after checkers compare notes. | *Sab checkers ki report milakar bana final faisla.* |
| **SPF / DKIM / DMARC** | Three checks showing if sender is genuine. | *Courier boy ka ID aur parcel ka seal check karna.* |
| **Hash (SHA-256)** | Digital fingerprint noticing any change. | *Digital seal: ek akshar badla toh alert aa jaaye.* |
| **Append-only log** | Diary you can only add to, never edit. | *Pakki register entry jisse mitaya nahi ja sakta.* |
| **Typed decision model (Laya)** | AI answering fixed questions, not free text. | *Paragraph likhne ki jagah OMR yes/no form bharna.* |
| **Prompt injection** | Email hiding secret orders to trick AI. | *Email ke andar chhupa cheat note jo AI ko bahkaye.* |
| **Defanged link** | Link made unclickable for safety. | *Link pe bracket lagakar safe banana taaki click na ho.* |
| **GeoIP** | Rough guess of a server's network location. | *Server kis shehar/network me hai — ghar ka pata nahi.* |
| **Recall** | How many real scams we caught. | *Recall 0.90 matlab 100 me se 90 scams pakde.* |
| **Locked test set** | Test emails kept hidden while AI learns. | *Final exam ka paper jo pehle student ne kabhi na dekha.* |
| **Calibration** | How much to trust the AI's confidence number. | *Meter sahi set karna taaki AI jhoota 99% na bole.* |

---

## 4. Staged Screenshots Inventory (`docs/presentation_simple/assets/`)

All screenshots were captured on `http://127.0.0.1:5173` in a desktop viewport (`1024x640`) using **strictly synthetic `example.com` emails** and test-network IP `198.51.100.77`.

| File | Slide | Caption |
| :--- | :---: | :--- |
| `simple_01_upload.png` | 8 | 1. Upload screen with fake `example.com` input (**synthetic demo emails**). |
| *Labeled Placeholder* | 8 | 2. Progress screen placeholder (`POST /api/submit` & `/api/progress` exist in API; UI runs sync in `~0.2 s`). |
| `simple_02_result.png` | 8 | 3. Phishing verdict and amber Partial banner (**synthetic demo emails**). |
| `simple_03_agents_notes.png` | 8 | 4. Three AI checker cards and offline note (**synthetic demo emails**). |
| `simple_04_evidence_export.png` | 8 | 5. Defanged link evidence catalog (`EV-001..003`) and Export button (**synthetic demo emails**). |

---

## 5. Verified Primary References

All references below come from [REFERENCES_FOUND.md](file:///c:/project/docs/dataset_research/REFERENCES_FOUND.md) and [VERIFIED_ASSUMPTIONS.md](file:///c:/project/docs/VERIFIED_ASSUMPTIONS.md):

1. **Apache SpamAssassin Project (2002–2005).** *SpamAssassin Public Mail Corpus.* `https://spamassassin.apache.org/old/publiccorpus/`
2. **Androutsopoulos, I., et al. (2000).** *Ling-Spam Corpus.* ACM SIGIR 2000. `http://www.aueb.gr/users/ion/data/lingspam_public.tar.gz`
3. **Metsis, V., Androutsopoulos, I., & Paliouras, G. (2006).** *Enron-Spam Corpus.* CEAS 2006. `http://www.aueb.gr/users/ion/data/enron-spam/`
4. **Cormack, G. V., Lynam, T. R., & Segal, R. (2008).** *CEAS 2008 Live Spam Challenge Corpus.* `https://plg.uwaterloo.ca/~gvcormac/ceascorpus/`
5. **Nazario, J. (2005–present).** *Phishing Corpus.* `https://monkey.org/~jose/phishing/`
6. **Tóth, R., Bisztray, T., Gruschka, N., & Dubniczky, R. A. (2025/2026).** *PhishFuzzer (`arXiv:2511.21448`).* `https://github.com/DataPhish/PhishFuzzer`
7. **Arp, D., et al. (2022).** *Dos and Don'ts of Machine Learning in Computer Security.* USENIX Security '22. `https://www.usenix.org/conference/usenixsecurity22/presentation/arp`
8. **Convai Innovations (`laya 0.4.34`).** *`convaiinnovations/laya-typed-decisions`* (pinned revision `1a793eb568e6718f15941d08f85432581df534e3`, Apache 2.0).
