# Verified References & Bibliography for Dataset Selection and Methodology

**Date Verified:** 2026-11-18  
All entries below were cross-checked against primary sources (official repository landing pages, arXiv, Zenodo, Figshare, IEEE, ACM, USENIX, MDPI, Apache, and university archives). Dead/moved links discovered during verification are explicitly documented in Section 5.

---

## 1. Pre-2021 Email Dataset Primary Sources & Foundational Papers

1. **Apache SpamAssassin Project (Justin Mason et al.) (2002–2005).**  
   *SpamAssassin Public Mail Corpus.*  
   **Venue:** Apache Software Foundation (Official Corpus Archive).  
   **URL:** `https://spamassassin.apache.org/old/publiccorpus/`  
   **Why cite:** Primary provenance for the 6,047 raw RFC 2822 ham (`easy_ham`, `easy_ham_2`, `hard_ham`) and spam (`spam`, `spam_2`) messages.

2. **Cormack, G. V. (2008).**  
   *Email Spam Filtering: A Systematic Review.*  
   **Venue:** *Foundations and Trends® in Information Retrieval*, Vol. 1, No. 4, pp. 335–455.  
   **DOI:** `https://doi.org/10.1561/1500000006`  
   **Why cite:** Authoritative methodological reference for TREC Spam Track corpora (`trec05p`, `trec06p`, `trec07p`), chronological online evaluation, and spam-filtering evaluation metrics.

3. **Cormack, G. V., & Lynam, T. R. (2007).**  
   *TREC 2007 Public Spam Corpus (`trec07p`).*  
   **Venue:** University of Waterloo / NIST TREC Spam Track.  
   **URL:** `https://plg.uwaterloo.ca/~gvcormac/treccorpus07/about.html`  
   *(Related 2006 corpus: `https://plg.uwaterloo.ca/~gvcormac/treccorpus06/`)*  
   **Why cite:** Primary landing page and usage agreement for the 75,419-email continuous 2007 server stream (`25,220` ham, `50,199` spam).

4. **Cormack, G. V., Lynam, T. R., & Segal, R. (2008).**  
   *CEAS 2008 Live Spam Challenge Corpus.*  
   **Venue:** 5th Conference on Email and Anti-Spam (CEAS 2008) / University of Waterloo.  
   **URL:** `https://plg.uwaterloo.ca/~gvcormac/ceascorpus/`  
   **Why cite:** Primary source for the independent 2008 raw-header spam/ham corpus recommended as the Leave-One-Source-Out (LOSO) holdout.

5. **Nazario, J. (2005–present).**  
   *Phishing Corpus.*  
   **Venue:** Public Threat Intelligence Archive (`monkey.org`).  
   **URL:** `https://monkey.org/~jose/phishing/` (includes `LICENSE.txt` and `README.txt`)  
   **Why cite:** Primary source for raw `.mbox` and yearly phishing emails (slicing strictly `<= 2020-12-31` for pre-2021 training).

6. **Metsis, V., Androutsopoulos, I., & Paliouras, G. (2006).**  
   *Spam Filtering with Naive Bayes — Which Naive Bayes?*  
   **Venue:** 3rd Conference on Email and Anti-Spam (CEAS 2006).  
   **Dataset URL:** `http://www.aueb.gr/users/ion/data/enron-spam/`  
   **Why cite:** Primary reference for the 33,716-message Enron-Spam benchmark (and why its 1999–2002 ham vs 2004–2005 spam design creates a date/source confounder).

7. **Cohen, W. W. / CALO Project (2015 release).**  
   *Enron Email Dataset (May 7, 2015 Version).*  
   **Venue:** Carnegie Mellon University (originally released by FERC).  
   **URL:** `https://www.cs.cmu.edu/~enron/`  
   **Why cite:** Primary provenance and privacy/PII redaction documentation for the 517,401 corporate emails underlying Enron-derived corpora.

8. **Androutsopoulos, I., Koutsias, J., Chandrinos, K. V., Paliouras, G., & Spyropoulos, C. D. (2000).**  
   *An Experimental Comparison of Naive Bayesian and Keyword-Based Anti-Spam Filtering with Personal E-mail Messages.*  
   **Venue:** ACM SIGIR 2000 / AUEB.  
   **Dataset URL:** `http://www.aueb.gr/users/ion/data/lingspam_public.tar.gz`  
   **Why cite:** Primary source for Ling-Spam (2,893 messages; stripped headers/attachments; Linguist List topic bias).

9. **Radev, D. R. (2008).**  
   *CLAIR Collection of Fraud Email (`ADCR2008T001`).*  
   **Venue:** ACL Data and Code Repository / University of Michigan (Yale LILY Lab).  
   **License:** CC BY-SA 3.0 US (`2,978` advance-fee "419" emails, 1998–2007).  
   **Why cite:** Primary provenance justifying why "Nigerian 419" fraud should not be silently merged into credential-harvesting `PHISHING`.

10. **Guenter, B. (1998–present).**  
    *Untroubled Software Spam Archive.*  
    **Venue:** Public Spam Trap Archive.  
    **URL:** `https://untroubled.org/spam/`  
    **Why cite:** Long-running open raw spam archive (documents overlap with Enron-Spam `BG` and April 2018 trap-domain expiry).

11. **El Aassal, A., Moraes, L., Baki, S., Das, A., & Verma, R. M. (2018).**  
    *Anti-Phishing Pilot at ACM IWSPA 2018: Evaluating Performance with New Metrics for Unbalanced Datasets.*  
    **Venue:** Proceedings of the 1st Anti-Phishing Shared Task Pilot at 4th ACM IWSPA (CEUR-WS Vol-2099).  
    **URLs:** `https://www2.cs.uh.edu/~rmverma/` and `http://ceur-ws.org` (Vol-2099)  
    **Why cite:** Documents the NDA-gated with-headers / without-headers unbalanced phishing shared task.

---

## 2. Curated Multi-Corpus Datasets (Audited & Referenced for Overlap / Label-Conflation Analysis)

12. **Champa, A. I., Rabbi, M. F., & Zibran, M. F. (2024).**  
    *Curated Datasets and Feature Analysis for Phishing Email Detection with Machine Learning.*  
    **Venue:** 3rd IEEE International Conference on Computing and Machine Intelligence (ICMI 2024), pp. 1–7.  
    **Repository DOIs:** Figshare `https://doi.org/10.6084/m9.figshare.25432108.v1` (7 datasets); Zenodo `https://doi.org/10.5281/zenodo.8339691` (11 datasets, CC BY 4.0).  
    **Why cite:** Widely used curated CSV compilations of legacy corpora; important to cite when explaining why raw `.eml` sources are preferred for header forensics and strict `SPAM` vs `PHISHING` separation.

13. **Al-Subaiey, A., Al-Thani, M., Alam, N. A., Antora, K. F., Khandakar, A., & Zaman, S. A. U. (2024).**  
    *Novel Interpretable and Robust Web-based AI Platform for Phishing Email Detection.*  
    **Venue:** *Computers and Electrical Engineering* / arXiv preprint (`arXiv:2405.11619`).  
    **URLs:** `https://arxiv.org/abs/2405.11619` and Kaggle `https://www.kaggle.com/datasets/naserabdullahalam/phishing-email-dataset`  
    **Why cite:** Primary provenance for the 82,486-row merged Kaggle CSV archive (CC BY-SA 4.0) already present in `data/raw/archive/`.

14. **Cardoso, F., Vitorino, J., Mendes, P., Maia, E., & Praça, I. (2025/2026).**  
    *MeAJOR: Merged email Assets from Joint Open-source Repositories* (preprint: *MeAJOR Corpus: A Multi-Source Dataset for Phishing Email Detection*).  
    **Venue:** *Data in Brief*, Vol. 65 (2026), Article 112595; arXiv preprint `arXiv:2507.17978`.  
    **URLs / DOI:** `https://arxiv.org/abs/2507.17978` and Zenodo `https://doi.org/10.5281/zenodo.18471483` (CC BY 4.0).  
    **Why cite:** Documents why a newly published 2025/2026 paper/dataset is **not** automatically a 2021+ temporal test (it merges historical TREC 2005–2007, Nazario, and Nigerian Fraud with `[URL]` anonymization and binary conflation).

---

## 3. 2021+ Temporal & LLM-Generated Email Datasets

15. **Rząca, A., Matuszyński, W., Faber, Ł., & Faber, K. (2026).**  
    *PhishPLENS — Polish-English University Phishing Email Dataset with Explainability Annotations.*  
    **Venue:** Zenodo (AGH University of Krakow, October 2026).  
    **DOI:** `https://doi.org/10.5281/zenodo.23579138`  
    **Why cite:** Primary recommended 2022–2026 real-world 3-class (`386` phishing, `142` spam, `259` legitimate) sanitized `.eml` temporal test set.

16. **Tóth, R., Bisztray, T., Gruschka, N., & Dubniczky, R. A. (2025/2026).**  
    *The Phish, The Spam, and The Valid: Generating Feature-Rich Emails for Benchmarking LLMs* (earlier working title: *Constructing and Benchmarking: a Labeled Email Dataset for Text-Based Phishing and Spam Detection Framework*).  
    **Venue:** arXiv preprint `arXiv:2511.21448` (submitted Nov 2025; revised Mar 2026).  
    **URLs:** Paper `https://arxiv.org/abs/2511.21448`; Active GitHub `https://github.com/DataPhish/PhishFuzzer` (CC BY-NC 4.0).  
    **Why cite:** Primary recommended 2025–2026 3-class LLM-rephrased temporal benchmark (using strictly the 300 private seeds + 1,800 private LLM variants to avoid SpamAssassin/Kaggle leakage).

17. **Koide, T., Fukushi, N., Nakano, H., & Chiba, D. (2024).**  
    *ChatSpamDetector: Leveraging Large Language Models for Effective Phishing Email Detection.*  
    **Venue:** arXiv preprint `arXiv:2402.18093` (NTT Security Holdings).  
    **URLs:** Paper `https://arxiv.org/abs/2402.18093`; Honeypot `.eml` source `https://github.com/rf-peixoto/phishing_pot` (CC BY-NC 4.0).  
    **Why cite:** Benchmarks modern 2022–2025+ honeypot `.eml` phishing (`phishing_pot`) with live SPF/DKIM/DMARC `Authentication-Results` headers.

18. **Gutierrez, R., Villegas-Ch, W., & Govea, J. (2025/2026).**  
    *Cross-Model Evaluation of Phishing Detectors Against LLM-Generated Emails.*  
    **Venue:** Zenodo Replication Package (CC BY 4.0 data / MIT code).  
    **DOI:** `https://doi.org/10.5281/zenodo.20250116`  
    **Why cite:** Provides 4,986 LLM-generated phishing emails (GPT-4.1, DeepSeek 3.2, LLaMA 3.3 70B) and cross-model transferability analysis.

19. **Martin, E. B. S., Shirazi, H., & Ray, I. (2023).**  
    *Poster: Towards a Dataset for the Discrimination between Warranted and Unwarranted Emails.*  
    **Venue:** Proceedings of the 2023 ACM SIGSAC Conference on Computer and Communications Security (ACM CCS ’23), pp. 3603–3605.  
    **URL:** `https://par.nsf.gov/servlets/purl/10507204`  
    **Why cite:** Formalizes the boundary between consensual commercial mail ("warranted spam") and unsolicited/malicious mail.

---

## 4. Methodological Critiques: Corpus Bias, Shortcut Learning, Leakage & Phishing Evaluation Pitfalls

20. **Arp, D., Quiring, E., Pendlebury, F., Warnecke, A., Pierazzi, F., Wressnegger, C., Cavallaro, L., & Rieck, K. (2022).**  
    *Dos and Don'ts of Machine Learning in Computer Security.*  
    **Venue:** Proceedings of the 31st USENIX Security Symposium (USENIX Security ’22).  
    **URL:** `https://www.usenix.org/conference/usenixsecurity22/presentation/arp`  
    **Why cite:** Definitive security-ML methodology critique covering sampling bias, spurious correlations ("Clever Hans" / artifact learning), data snooping/TF-IDF leakage, and temporal evaluation violations.

21. **Pendlebury, F., Pierazzi, F., Jordaney, R., Kinder, J., & Cavallaro, L. (2019).**  
    *TESSERACT: Eliminating Experimental Bias in Malware Classification across Space and Time.*  
    **Venue:** Proceedings of the 28th USENIX Security Symposium (USENIX Security ’19), pp. 729–746.  
    **DOI / arXiv:** `https://doi.org/10.48550/arXiv.1807.07838`  
    **Why cite:** Formalizes temporal bias (mixing past/future data in train/test) and spatial bias (unrealistic class balance), directly motivating our strict pre-2021 vs 2021+ temporal split.

22. **El Aassal, A., Baki, S., Das, A., & Verma, R. M. (2020).**  
    *An In-Depth Benchmarking and Evaluation of Phishing Detection Research for Security Needs.*  
    **Venue:** *IEEE Access*, Vol. 8, pp. 22170–22192.  
    **DOI:** `https://doi.org/10.1109/ACCESS.2020.2969780`  
    **Why cite:** Introduces **PhishBench** and exposes how imbalanced distributions, inconsistent datasets, and evaluation shortcuts distort published phishing detection accuracy.

23. **Bhuiyan, I., & Bhuiyan, T. (2026).**  
    *The Fragility of Phishing Detection Models: Evidence from Cross-Corpus Transfer, Prevalence Shift, Artifact Learning, and Evasion Risk.*  
    **Venue:** *Big Data and Cognitive Computing* (MDPI), Vol. 10, Issue 7, Article 211 (June 2026).  
    **DOI:** `https://doi.org/10.3390/bdcc10070211`  
    **Why cite:** Directly evaluates cross-corpus transfer across **Enron, Nazario, SpamAssassin, CEAS-08, Ling, and Nigerian Fraud**, proving that classical detectors latch onto corpus artifacts and fail under cross-corpus shift.

24. **Cross-Corpus Evaluation Study (MDPI *Electronics*, November 2026).**  
    *Cross-Corpus Evaluation of Classical Machine Learning Models for Spam Email Detection.*  
    **Venue:** *Electronics* (MDPI), Vol. 15, Issue 21, Article 5082 (November 2026).  
    **DOI:** `https://doi.org/10.3390/electronics15215082`  
    **Why cite:** Benchmarks classical ML models across multi-source compilations (`Enron`, `Nazario`, `CEAS`, `Nigerian Fraud`, `SpamAssassin`) under cross-corpus distribution shifts.

25. **Champa, A. I., Rabbi, M. F., & Zibran, M. F. (2024).**  
    *Why Phishing Emails Escape Detection: A Closer Look at the Failure Points.*  
    **Venue:** 12th International Symposium on Digital Forensics and Security (ISDFS 2024), pp. 1–6.  
    **Why cite:** Empirical error analysis of why ML phishing detectors miss real phishing emails across curated corpora.

26. **Salloum, S., Gaber, T., Vadera, S., & Shaalan, K. (2022).**  
    *A Systematic Literature Review on Phishing Email Detection Using Natural Language Processing Techniques.*  
    **Venue:** *IEEE Access*, Vol. 10, pp. 65703–65727.  
    **DOI:** `https://doi.org/10.1109/ACCESS.2022.3183083`  
    **Why cite:** Comprehensive SLR documenting dataset concentration (over-reliance on Nazario/Enron/SpamAssassin), class imbalance, and lack of standardized multi-corpus benchmarks in NLP phishing research.

---

## 5. Dead or Moved Links Verified During Research

| Resource | Dead / Legacy URL | Status & Updated Location / Contact |
| :--- | :--- | :--- |
| **Tóth, Bisztray, Gruschka, & Dubniczky (`arXiv:2511.21448`)** | `https://github.com/DataPhish/PhishingSpamDataSet` | **404 (Moved / Renamed).** Consolidated under **`https://github.com/DataPhish/PhishFuzzer`** (active, CC BY-NC 4.0). Corresponding authors if needed: `tamasbi@uio.no`, `rebekat@uio.no`, `richard@dubniczky.com`. |
| **CSDMC2010 Spam Corpus** | `http://csmining.org/index.php/spam-email-datasets.html` | **Dead / Inactive.** Only unofficial community mirrors remain on GitHub (e.g., `zrz1996/Spam-Email-Classifier-DataSet`); excluded from primary recommendations due to unverified mirror provenance. |
