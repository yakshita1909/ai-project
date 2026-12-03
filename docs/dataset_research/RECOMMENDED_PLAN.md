# Recommended Dataset Combination, Temporal Test Plan & Manual Acquisition Guide

**Date:** 2026-11-18  
**Scope:** Research & planning only. **Do not** run downloads or edit `eval/datasets.yaml` until you review and approve this plan.  
**Codebase Alignment:** Tailored to `eval/loader.py` (`csv`, `jsonl`, `eml_dir`), `eval/label_maps.yaml` (strict `SPAM` ≠ `PHISHING` isolation), `core/parser.py` (RFC 5322 header/auth/URL/attachment parsing), and `.agent/rules/project-rules.md`.

---

## 1. Recommended Pre-2021 Combination (Up to 31 December 2020)

To train and evaluate **Agent 1 (TF-IDF + MultinomialNB)** and **Agent 3 (local `laya-typed-decisions`)** across **`PHISHING`**, **`SPAM`**, and **`LEGITIMATE`** while preserving **full RFC 5322/2822 headers** (`Received`, `Return-Path`, `Reply-To`, `Message-ID`, `Date`, MIME/HTML/attachments) for `core/parser.py`, the strongest **4-source pre-2021 combination** is:

| Role | Source | Classes Covered | Email Date Range | Format & Headers | Why Selected |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Train / Eval Source 1** | **Apache SpamAssassin Public Corpus** | `LEGITIMATE` (4,150 incl. 250 `hard_ham`) & `SPAM` (1,897) | 2002–2005 | Raw RFC 2822 files (full headers + MIME/attachments) | Direct download, clean provenance, full raw headers, and includes **`hard_ham`** (HTML-heavy newsletters/commercial legitimate mail) to stop models from equating HTML with threats. |
| **Train / Eval Source 2** | **TREC 2007 Public Spam Corpus (`trec07p`)** | `LEGITIMATE` (25,220) & `SPAM` (50,199) | Apr 8 – Jul 6, 2007 | Raw RFC 2822 files + `index` (full headers + MIME) | Largest independent raw-header continuous server stream; avoids `trec06p` (rewritten spam headers) and `trec05p` (Enron overlap + rewritten headers). |
| **Train / Eval Source 3** | **Nazario Phishing Corpus (Pre-2021 Slice Only)** | `PHISHING` only (several thousand across 2005–2020 archives) | Jun 2005 – Dec 2020 | Raw `.mbox` & yearly RFC 5322 files (full headers + MIME/URLs) | The only freely downloadable, raw-header, pure `PHISHING` pre-2021 archive. **Must be sliced strictly to `<= 2020-12-31`** (`phishing-2021..2025` kept strictly out of training). |
| **Held-Out LOSO Source 4** | **CEAS 2008 Live Spam Challenge Corpus** | `LEGITIMATE` (~16.9k–17.3k) & `SPAM` (~21.8k) | Mid-2008 | Raw RFC 2822 files + label index (full headers + MIME) | **Designated Leave-One-Source-Out (LOSO) Holdout** for `SPAM` and `LEGITIMATE`: independent mail stream from SpamAssassin and TREC 2007, full headers, zero Enron corporate-jargon bias. |

### Optional 5th Pre-2021 Source (If You Want Pre-2021 `PHISHING` LOSO)
- **IWSPA-AP 2018 ("With Headers" subtask)** is the only verified peer-reviewed pre-2021 corpus that adds an **independent raw-header `PHISHING` + `LEGITIMATE` source** so you can run pre-2021 LOSO on the `PHISHING` class itself. However, it requires sending your institutional email, institutional ID, and a signed NDA to Prof. Rakesh M. Verma (University of Houston). If you skip the NDA, rely on the **2021+ Temporal Test Set** (Section 2) for independent unseen-source `PHISHING` evaluation.

### Why Other Pre-2021 Corpora Were Excluded from the Primary Mix
- **Enron-Spam (Metsis et al., 2006):** Severe date/domain confounder (1999–2002 corporate Enron ham vs 2004–2005 external spam) AND directly overlaps with SpamAssassin (`SH`) and Bruce Guenter (`BG`).
- **Ling-Spam (2000):** Strips all RFC 5322 headers, HTML, and attachments; 100% of ham is academic linguistics mailing-list traffic (extreme topic shortcut).
- **CLAIR Nigerian Fraud ("419"):** Advance-fee scam corpus (`2,978` emails); conflating 419 fraud with credential phishing introduces severe taxonomy noise (keep disabled as your current `eval/datasets.yaml` rightly does).
- **Curated CSV Bundles (Kaggle `naserabdullahalam`, Champa Zenodo/Figshare, MeAJOR):** All strip full RFC 5322 headers (`Received`, `Authentication-Results`, `Return-Path`, `Reply-To`, `Message-ID`) and repackage overlapping copies of SpamAssassin, CEAS 2008, TREC, Enron, Ling, and Nazario. **Never mix them with raw Section 1 sources.** *(Note: Your existing `data/raw/archive/` already appears to contain the header-stripped Kaggle CSVs; moving to raw `.eml`/RFC 5322 sources lets you test `core/parser.py` header forensics.)*

---

## 2. Recommended 2021+ Temporal Held-Out Test Suite

Use these **strictly as held-out temporal evaluation sets** (never train, tune thresholds, or fit TF-IDF/Laya parameters on them):

### Primary Temporal Test A — Real-World 3-Class `.eml` (2022–2026): **PhishPLENS**
- **Source:** `https://doi.org/10.5281/zenodo.23579138` (Rząca et al., AGH Univ. of Krakow, Oct 2026)
- **Composition:** **787** pseudonymized `.eml` files collected 2022–2026 (**386 `PHISHING`**, **142 `SPAM`**, **259 `LEGITIMATE`**), preserving selected headers, HTML structure, and attachment metadata (PII and active malicious URLs/payloads scrubbed). Bilingual Polish + English (98% combined).
- **Why it is uniquely valuable:** All three classes come from the **same contemporary university collection environment** (eliminating the "one source = one class" shortcut!) in native `.eml` format. *Note: Slice and report **English-only** vs **Polish** metrics separately so language shift is not confused with temporal drift.*

### Primary Temporal Test B — LLM-Written / Rephrased 3-Class Benchmark (2025–2026): **PhishFuzzer (`arXiv:2511.21448`, Private Slice Only)**
- **Source:** `https://github.com/DataPhish/PhishFuzzer` (Tóth, Bisztray, Gruschka, & Dubniczky, 2025/2026; **CC BY-NC 4.0**). *(Replaces the dead 404 link `github.com/DataPhish/PhishingSpamDataSet`.)*
- **CRITICAL FILTERING RULE (Anti-Leakage):** Of the 3,300 seed emails, **3,000 come from SpamAssassin and the Kaggle Phishing Dataset** — you **MUST exclude those 3,000 seeds and their 18,000 rephrasings**! Evaluate **ONLY** on:
  - The **300 private contemporary seed emails** (100 `Phishing`, 100 `Spam`, 100 `Valid`), and
  - Their **1,800 LLM-rephrased variants** (6 variants per private seed across length and entity axes).
- **Why it is uniquely valuable:** Directly measures whether TF-IDF+NB and fine-tuned Laya survive modern **LLM-written / LLM-rephrased** phishing and spam across all 3 classes. Mark `synthetic: true` for the 1,800 rephrased variants in `eval/datasets.yaml`.

### Optional Temporal Stress Test C — Modern Full-Header Auth (`PHISHING` Recall Only): **`rf-peixoto/phishing_pot`**
- **Source:** `https://github.com/rf-peixoto/phishing_pot` (2022–2025+, **CC BY-NC 4.0**).
- **Why useful:** Raw `.eml` honeypot phishing preserving modern **`Authentication-Results` (SPF/DKIM/DMARC)**, `Received` hops, and live headers — ideal specifically for verifying `core/parser.py` authentication parsing and modern phishing recall (filter to English subset if desired; neutralize `phishing@pot` recipient header).

### Why **MeAJOR (`arXiv:2507.17978`)** Is NOT Recommended as a Temporal Test
Although published in 2025/2026 (`Data in Brief` Vol. 65, Zenodo `10.5281/zenodo.18471483`), MeAJOR merges **historical legacy corpora** (TREC-05, TREC-06, TREC-07, Nazario, Nigerian Fraud), conflates TREC spam + Nigerian Fraud into binary `1 = Phishing`, strips raw RFC 5322 headers, and replaces URLs/entities with `[URL]`/`[ORGANIZATION]` placeholders. Using it as a "2021+ temporal test" would cause severe leakage and invalid temporal claims.

### What This Temporal Suite Lets You Honestly State in Your Report
1. **True Temporal Generalization (Pre-2021 → 2022–2026):** You can report in-distribution pre-2021 performance side-by-side with **held-out 2022–2026 operational performance** on **PhishPLENS**, quantifying real accuracy/F1 degradation over a 15+ year temporal gap (citing Pendlebury et al. 2019 & Arp et al. 2022).
2. **Shortcut Audit ("Threat vs Corpus"):** Because PhishPLENS and PhishFuzzer (private slice) contain all three classes (`PHISHING`, `SPAM`, `LEGITIMATE`) from unified pipelines, a model that cheated on pre-2021 training by learning "Nazario = Phishing" will be exposed immediately by collapsing on PhishPLENS/PhishFuzzer (citing Bhuiyan & Bhuiyan 2026; El Aassal et al. 2020).
3. **LLM-Evasion Robustness:** Comparing the 300 real private seeds vs their 1,800 LLM-rephrased variants in PhishFuzzer lets you measure whether TF-IDF+NB degrades faster than Laya against LLM-polished phishing text.
4. **Honest Calibration Framing:** Pre-2021 training sets remain flagged **`LIMITED`** (`max_age_years: 5` in `eval/eval_config.yaml`), and your temporal drop proves empirically why `calibration_status` must remain conservative (`UNVALIDATED` / `DEMO_ONLY`).

---

## 3. Expected Problems with This Combination & How to Reduce Them

| Risk / Confounder | Why It Happens Here | Concrete Mitigation |
| :--- | :--- | :--- |
| **1. One source supplies the entire `PHISHING` class (Source = Label shortcut)** | In the pre-2021 training mix, 100% of `PHISHING` comes from **Nazario**, while `SPAM` & `LEGITIMATE` come from **SpamAssassin** and **TREC 2007**. Models can memorize Nazario's recipient (`jose@monkey.org`), mail relay `Received` hostnames, or 2015–2020 `Date` years instead of phishing cues. | (a) Mask/strip recipient addresses, local relay hostnames, and `Date` year tokens from the text passed to TF-IDF/Laya while keeping **domain-agnostic structural findings** from `core/parser.py` (e.g., `From != Reply-To`, `From != Return-Path`, `SPF/DKIM/DMARC fail`, lookalike domains).<br>(b) Evaluate on **PhishPLENS** & **PhishFuzzer (private)** where all 3 classes share one source pipeline.<br>(c) Optionally request **IWSPA-AP 2018** for a second pre-2021 `PHISHING` source. |
| **2. Raw file formats vs current `eval/loader.py`** | `eval/loader.py` currently reads `csv`, `jsonl`, and `eml_dir` (requiring `*.eml` inside `<label_folder>/`). Raw SpamAssassin files have no `.eml` extension (`00001.<md5>`), TREC `trec07p` uses `data/inmail.<n>` + `full/index`, Nazario uses `.mbox`, and PhishFuzzer uses `.json`. | Before running `eval-baseline` / `train-*`, unpack and normalize raw files locally into `eml_dir` layout (`data/raw/<source>/<class>/<id>.eml`) — e.g., copying/renaming extensionless RFC 2822 files to `.eml` and splitting `.mbox` into individual `.eml` files — and convert PhishFuzzer JSON (filtered to private seeds only) into `.jsonl`. Keep raw original archives untouched. |
| **3. Intra- & cross-corpus duplicates** | SpamAssassin `20021010_*` and `20030228_*` overlap; Nazario `20051114.mbox` and `phishing1.mbox` overlap; TREC `trec07p` may contain occasional phishing inside `spam`. | (a) Use ONLY the non-overlapping SpamAssassin snapshot set (`20030228_easy_ham`, `20030228_easy_ham_2`, `20030228_hard_ham`, `20030228_spam`, `20050311_spam_2`).<br>(b) Rely on `eval/loader.py`'s exact SHA-256 deduplication AND `eval/eval_config.yaml`'s LSH near-duplicate guard (`char_ngram_jaccard >= 0.85`). |
| **4. Class imbalance** | TREC 2007 alone has 75,419 messages (50k spam / 25k ham) vs a few thousand Nazario phishing emails. | Cap/stratify per-source training samples (or use `class_prior_mode` in `train_ml.py` / balanced sampling in `train_laya.py`), and report **Macro-F1**, **Phishing False Negative Rate**, and per-class support rather than raw accuracy alone. |
| **5. PII & active malicious content** | TREC 2007, CEAS 2008, and SpamAssassin contain real people's names/email addresses; Nazario and `phishing_pot` contain live/historical malicious phishing URLs & attachments. | Keep `data/raw/` strictly in `.gitignore` (never commit, never upload, never publish raw email examples in reports/screenshots). Never open emails in an email client, never visit extracted URLs, never execute attachments, and keep offline text-only processing enforced per `.agent/rules/project-rules.md`. |
| **6. Pre-2021 `Authentication-Results` scarcity** | SPF/DKIM/DMARC headers were rare or absent in 2002–2008 mail (`SpamAssassin`, `TREC 2007`, `CEAS 2008`). | Expect `core/parser.py` `From/Reply-To/Return-Path` mismatch and `Received` hop checks to fire on pre-2021 mail, while using **Nazario 2015–2020** and **`rf-peixoto/phishing_pot` (2022–2025)** to verify modern `Authentication-Results` (SPF/DKIM/DMARC) parsing. |

---

## 4. Exact Manual Download Steps (For You to Perform)

> [!CAUTION]
> **Do not open extracted raw email files in a mail client or browser, and never click links or open attachments inside them.** Store all downloads under `c:\project\data\raw\<source_name>\` (already gitignored).

### Source 1: Apache SpamAssassin Public Corpus (2002–2005)
1. **Open:** `https://spamassassin.apache.org/old/publiccorpus/`
2. **Account / Agreement:** None (direct download). Read `readme.html` on the same page for attribution/copyright notes.
3. **Click and download (non-overlapping canonical set — 5 files):**
   - `20030228_easy_ham.tar.bz2` (~1.54 MB / `1,612,216` bytes)
   - `20030228_easy_ham_2.tar.bz2` (~1.03 MB / `1,077,892` bytes)
   - `20030228_hard_ham.tar.bz2` (~0.98 MB / `1,029,898` bytes)
   - `20030228_spam.tar.bz2` (~1.13 MB / `1,183,768` bytes)
   - `20050311_spam_2.tar.bz2` (~1.96 MB / `2,059,029` bytes)
   *(Skip `20021010_*` and `20030228_spam_2` to avoid duplicate snapshots.)*
4. **Published Checksums:** Official tarball checksums are **not published** on `apache.org`. Third-party SHA-256 values (**`single-source`**, from `preprints.org` — verify against `apache.org` downloads):
   - `20030228_easy_ham.tar.bz2`: `2b7b65904bcfcc31d2b5f51946f2d261370b257402cbbd62930b46ab83367438`
   - `20030228_easy_ham_2.tar.bz2`: `b4bd3dc5ae5b40f38e99a0e41ad7d16b428b56e818e3a6ffa07330d62004dd38`
   - `20030228_hard_ham.tar.bz2`: `ce2ce67880643dbde65ea7f85bffbfe4417349c4bd80b6b0de56262ae6b0a9c9`
   - `20030228_spam.tar.bz2`: `c08debc32413804949a866be45ef78195cec2cbafd1da744ed76cdb860589743`
   - `20050311_spam_2.tar.bz2`: `44280a0e28bf7645b2279e8e42659271ad82c6f40bf8d364dbda7f1df344a765`
5. **Target Folder:** `data/raw/spamassassin_raw/` (unpack archives; to load with current `eml_dir`, place ham files with `.eml` extension under `data/raw/spamassassin_eml/ham/` and spam under `data/raw/spamassassin_eml/spam/`).

### Source 2: TREC 2007 Public Spam Corpus (`trec07p`)
1. **Open:** `https://plg.uwaterloo.ca/~gvcormac/treccorpus07/about.html`
2. **Account / Agreement:** No account required. Read and accept the on-page **Agreement for Use** (academic spam-filtering research, no redistribution of raw correspondence).
3. **Download:** `trec07p.tgz` (~**255 MB** compressed).
4. **Published Checksums:** **not found** (not published on Waterloo page).
5. **Target Folder:** `data/raw/trec07p/` (extracts to `trec07p/data/inmail.*` and `trec07p/full/index`; for `eml_dir`, sort by `full/index` into `data/raw/trec07p_eml/ham/*.eml` and `data/raw/trec07p_eml/spam/*.eml`).

### Source 3: Nazario Phishing Corpus — Pre-2021 Slice (`<= 2020-12-31`)
1. **Open:** `https://monkey.org/~jose/phishing/`
2. **Account / Agreement:** None (direct HTTP directory). First open and read `LICENSE.txt` (~18 KB) and `README.txt` (~961 B) to confirm exact terms.
3. **Download ONLY pre-2021 archives (skip `phishing-2021` through `phishing-2025`):**
   - `phishing0.mbox`, `phishing1.mbox`, `phishing2.mbox`, `phishing3.mbox` (~3–19 MB each)
   - `private-phishing4.mbox` (~31 MB; verify dates `<= 2020-12-31` after splitting)
   - `phishing-2015`, `phishing-2016`, `phishing-2017`, `phishing-2018`, `phishing-2019`, `phishing-2020` (several MB each; skip `20051114.mbox` if duplicating `phishing1.mbox`)
4. **Published Checksums:** **not found**.
5. **Target Folder:** `data/raw/nazario_pre2021/` (split mbox files offline into individual `.eml` files under `data/raw/nazario_pre2021_eml/phishing/`, filtering `Date <= 2020-12-31`).

### Source 4 (Pre-2021 LOSO Holdout): CEAS 2008 Live Spam Challenge Corpus
1. **Open:** `https://plg.uwaterloo.ca/~gvcormac/ceascorpus/`
2. **Account / Agreement:** Read and follow any Waterloo research-use agreement displayed on the directory/landing page (no paid account).
3. **Download:** Public lab/live challenge archive and ground-truth label index (exact tarball filename & size: **not found** via search; verify on page before downloading).
4. **Published Checksums:** **not found**.
5. **Target Folder:** `data/raw/ceas2008_raw/` (organize offline into `data/raw/ceas2008_eml/ham/*.eml` and `data/raw/ceas2008_eml/spam/*.eml`).

### Temporal Test A (2022–2026 Real 3-Class `.eml`): PhishPLENS
1. **Open:** `https://doi.org/10.5281/zenodo.23579138`
2. **Account / Agreement:** None (Open Access on Zenodo). **Verify the exact license badge in the Zenodo right-hand sidebar** before clicking Download.
3. **Download:** `PhishPLENS.zip` (**13.1 MB**).
4. **Published Checksums:** Zenodo publishes an **MD5 checksum** directly next to `PhishPLENS.zip` on the record page (exact hash string: **not found** in search snippets — copy/verify it from the Zenodo page).
5. **Target Folder:** `data/raw/phishplens_2022_2026/` (extract; inspect metadata file for language & 3-class labels to organize into `data/raw/phishplens_eml/{phishing,spam,legitimate}/*.eml` and separate English vs Polish evaluation slices).

### Temporal Test B (2025–2026 LLM-Rephrased 3-Class): PhishFuzzer (`arXiv:2511.21448`)
1. **Open:** `https://github.com/DataPhish/PhishFuzzer` *(note: old `PhishingSpamDataSet` URL is 404).*
2. **Account / Agreement:** None (public GitHub repository under **CC BY-NC 4.0** — non-commercial research with citation). Read the root `LICENSE` and `README.md`.
3. **Download:**
   - `PhishFuzzer_emails_original_seed_v1.json` (3,300 seed emails)
   - `PhishFuzzer_emails_entity_rephrased_v1.json` (19,800 LLM-rephrased emails)
   - Optionally check `Benchmark/emails_labeled_benchmark.json`
4. **Published Checksums:** **not found** (GitHub commit SHA serves as provenance pin).
5. **Target Folder:** `data/raw/phishfuzzer_2025/` — **filter offline** to extract ONLY the **300 private seeds** (excluding all SpamAssassin/Kaggle seeds) into `private_seeds.jsonl` and their **1,800 rephrased variants** into `private_rephrased.jsonl`.

### Optional Temporal Stress Test C (`PHISHING`-Only Full-Header Auth): `rf-peixoto/phishing_pot`
1. **Open:** `https://github.com/rf-peixoto/phishing_pot`
2. **Account / Agreement:** None (public GitHub repo, **CC BY-NC 4.0**, defensive research only). Read root `LICENSE` and `README.md`.
3. **Download:** Clone or download ZIP of the `.eml` collection.
4. **Published Checksums:** **not found** (record GitHub commit SHA).
5. **Target Folder:** `data/raw/phishing_pot_2022_2025/phishing/` (already `.eml` files).

---

## 5. Draft Entries for `eval/datasets.yaml`

> [!NOTE]
> **DO NOT edit `eval/datasets.yaml` yet.** The drafts below conform to the exact schema read from `eval/loader.py` and `eval/label_maps.yaml`. Every field that could only be inferred from documentation (rather than inspecting downloaded files) is explicitly tagged `# [INFERRED]`.

```yaml
# ==============================================================================
# DRAFT: Raw Full-Header Pre-2021 Corpora (Up to 31 Dec 2020)
# Prerequisite: unpack raw archives offline into eml_dir (<label_folder>/*.eml)
# ==============================================================================
datasets:
  - name: "spamassassin_raw_2002_2005"
    source_name: "SpamAssassin_Raw"
    path: "data/raw/spamassassin_eml"        # [INFERRED] after renaming <seq>.<md5> -> *.eml under ham/ and spam/
    format: "eml_dir"                        # [INFERRED] required by eval/loader.py
    text_columns: {}                         # unused for eml_dir (_eml_raw read directly)
    label_column: "_folder"                  # eval/loader.py top-level folder label (ham | spam)
    label_map_id: "binary_spam_vs_legitimate"
    year: 2005                               # latest snapshot year (range: 2002-2005)
    group_column: null
    template_column: null
    synthetic: false
    same_source_as_training: false
    enabled: true

  - name: "trec07p_raw_2007"
    source_name: "TREC_2007"
    path: "data/raw/trec07p_eml"             # [INFERRED] after sorting data/inmail.* by full/index into ham/ and spam/ *.eml
    format: "eml_dir"                        # [INFERRED]
    text_columns: {}
    label_column: "_folder"                  # ham | spam
    label_map_id: "binary_spam_vs_legitimate"
    year: 2007                               # Apr 8 - Jul 6, 2007
    group_column: null
    template_column: null
    synthetic: false
    same_source_as_training: false
    enabled: true

  - name: "nazario_raw_pre2021"
    source_name: "Nazario_Pre2021"
    path: "data/raw/nazario_pre2021_eml"     # [INFERRED] after splitting mbox -> phishing/*.eml filtered to Date <= 2020-12-31
    format: "eml_dir"                        # [INFERRED]
    text_columns: {}
    label_column: "_folder"                  # phishing
    label_map_id: "phishing_only"
    year: 2020                               # range: 2005-2020 (strictly <= 2020-12-31)
    group_column: null
    template_column: null
    synthetic: false
    same_source_as_training: false
    enabled: true

  # Designated Pre-2021 LOSO Holdout Source (keep separate or let LOSO hold out by source_name)
  - name: "ceas2008_raw_loso"
    source_name: "CEAS_2008_Raw"
    path: "data/raw/ceas2008_eml"            # [INFERRED] after unpacking Waterloo archive into ham/ and spam/ *.eml
    format: "eml_dir"                        # [INFERRED]
    text_columns: {}
    label_column: "_folder"                  # ham | spam
    label_map_id: "binary_spam_vs_legitimate"
    year: 2008
    group_column: null
    template_column: null
    synthetic: false
    same_source_as_training: false
    enabled: true

# ==============================================================================
# DRAFT: Strictly Held-Out 2021+ Temporal Test Config (use a SEPARATE YAML file,
# e.g., eval/datasets_temporal.yaml, so these NEVER enter train_ml / train_laya!)
# ==============================================================================
temporal_test_datasets:
  - name: "phishplens_2022_2026_en"
    source_name: "PhishPLENS_2022_2026"
    path: "data/raw/phishplens_eml"          # [INFERRED] inspect PhishPLENS.zip layout; organize into phishing/, spam/, legitimate/ *.eml
    format: "eml_dir"                        # [INFERRED] native .eml files inside zip
    text_columns: {}
    label_column: "_folder"                  # [INFERRED] phishing | spam | legitimate
    label_map_id: "four_class_canonical"     # maps phishing->PHISHING, spam->SPAM, legitimate->LEGITIMATE
    year: 2026                               # range: 2022-2026
    group_column: null
    template_column: null
    synthetic: false
    same_source_as_training: false
    enabled: true

  - name: "phishfuzzer_private_seeds_2025"
    source_name: "PhishFuzzer_Private_2025"
    path: "data/raw/phishfuzzer_2025/private_seeds.jsonl"     # [INFERRED] converted from JSON, filtered to 300 private seeds ONLY
    format: "jsonl"                                           # [INFERRED]
    text_columns:
      subject: "subject"                     # [INFERRED] verify exact JSON key names in PhishFuzzer_emails_original_seed_v1.json
      body: "body"                           # [INFERRED]
      from: "sender"                         # [INFERRED]
      date: "date"                           # [INFERRED]
    label_column: "label"                    # [INFERRED] verify exact key & add "valid": "LEGITIMATE" to eval/label_maps.yaml
    label_map_id: "four_class_canonical"     # [INFERRED] requires mapping raw "valid" -> "LEGITIMATE"
    year: 2025                               # range: 2025-2026
    group_column: "seed_id"                  # [INFERRED] keeps seed & variants grouped if needed
    template_column: null
    synthetic: false                         # 300 real private seed emails
    same_source_as_training: false
    enabled: true

  - name: "phishfuzzer_private_llm_rephrased_2025"
    source_name: "PhishFuzzer_Private_LLM_2025"
    path: "data/raw/phishfuzzer_2025/private_rephrased.jsonl" # [INFERRED] 1,800 LLM variants of the 300 private seeds ONLY
    format: "jsonl"                                           # [INFERRED]
    text_columns:
      subject: "subject"                     # [INFERRED]
      body: "body"                           # [INFERRED]
      from: "sender"                         # [INFERRED]
      date: "date"                           # [INFERRED]
    label_column: "label"                    # [INFERRED]
    label_map_id: "four_class_canonical"     # [INFERRED] requires mapping raw "valid" -> "LEGITIMATE"
    year: 2026
    group_column: "seed_id"                  # [INFERRED] groups all 6 rephrasings of the same private seed
    template_column: "seed_id"               # [INFERRED]
    synthetic: true                          # LLM-rephrased variants
    same_source_as_training: false
    enabled: true

  - name: "phishing_pot_2022_2025_optional"
    source_name: "PhishingPot_2022_2025"
    path: "data/raw/phishing_pot_2022_2025"  # [INFERRED] place *.eml under phishing/ subfolder
    format: "eml_dir"
    text_columns: {}
    label_column: "_folder"                  # phishing
    label_map_id: "phishing_only"
    year: 2025                               # range: 2022-2025+
    group_column: null
    template_column: null
    synthetic: false
    same_source_as_training: false
    enabled: false                           # opt-in phishing-only modern header/auth stress test
```

---

## 6. Licensing, Privacy & Ethics Notes

### What You MAY Do (Student / Academic Research)
- **Download locally** for offline training, feature extraction, error analysis, and academic evaluation of your ML and Laya models (non-commercial student research complies with Apache SpamAssassin terms, Waterloo TREC/CEAS academic agreements, Nazario corpus terms, Zenodo Open Access, and **CC BY-NC 4.0** for PhishFuzzer and `phishing_pot`).
- **Publish aggregate metrics** (F1, confusion matrices, bootstrap CIs, calibration ECE/Brier, counts, SHA-256 manifest hashes, and de-identified error categories) in your B.Tech / academic project report.

### What You MAY NOT Do
- **Do NOT redistribute** raw email corpora in GitHub repositories, Zenodo uploads, or report appendices (especially **TREC 2007**, **CEAS 2008**, **SpamAssassin**, and **Enron**, where individual senders retain copyright and real personal correspondence/PII exists).
- **Do NOT publish verbatim raw emails containing PII** (names, personal email addresses, phone numbers, internal corporate correspondence) or active malicious phishing URLs in your report or slides. Use defanged indicators (`hxxp://`, `[.]`) or purely synthetic examples per `.agent/rules/project-rules.md`.
- **Do NOT use CC BY-NC 4.0 datasets** (`PhishFuzzer`, `phishing_pot`) for commercial products or commercial model redistribution without obtaining separate permission from the authors.
- **Do NOT execute attachments, visit URLs, or resolve domains** extracted from any corpus.

### Required Citations
Cite the primary paper/page for every dataset you actually include (full bibliographic entries with verified URLs/DOIs are provided in [REFERENCES_FOUND.md](REFERENCES_FOUND.md)):
1. **Apache SpamAssassin Public Corpus** — Justin Mason / Apache SpamAssassin Project (2002–2005).
2. **TREC 2007 (`trec07p`)** — Cormack, G. V. (2007/2008), TREC 2007 Spam Track & *Foundations and Trends in IR* (`10.1561/1500000006`).
3. **Nazario Phishing Corpus** — Nazario, J. (2005–present), `https://monkey.org/~jose/phishing/`.
4. **CEAS 2008 Corpus** — Cormack, G. V., Lynam, T. R., & Segal, R. (2008), CEAS 2008 Live Spam Challenge.
5. **PhishPLENS** — Rząca, A., Matuszyński, W., Faber, Ł., & Faber, K. (2026), Zenodo `10.5281/zenodo.23579138`.
6. **PhishFuzzer** — Tóth, R., Bisztray, T., Gruschka, N., & Dubniczky, R. A. (2025/2026), `arXiv:2511.21448`.
7. **Phishing Pot / ChatSpamDetector** (if used) — Peixoto, R. F. (`rf-peixoto/phishing_pot`) & Koide, T. et al. (2024), `arXiv:2402.18093`.
