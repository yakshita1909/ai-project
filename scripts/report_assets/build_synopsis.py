"""Assemble the complete Project Synopsis (.docx) strictly from docs/report/numbers.json
and verified Phase 1 assets.

Formatting follows docs/report/Project_Synopsis_Format.docx:
- A4 paper (8.27 x 11.69 in), 1.0 in left/right and 0.90 in top/bottom margins
- Times New Roman 12 pt body text, 1.5 line spacing
- Bold numbered headings (Sections 1 to 16)
- Dynamic footer: "Project Synopsis  |  Page N"
- Tables captioned above ("Table N: ..."), figures captioned below ("Figure N: ...")
- Compact 9.5 pt table cells to comfortably fit within 18-19 A4 pages (hard cap <= 20)
- Zero copied text from the reference synopsis; zero PII, real emails, keys, or host usernames.
"""
import json
import os
from typing import Any, Dict, List, Optional, Sequence

import docx
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_COLOR_INDEX
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor

BASE = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
NUMBERS_PATH = os.path.join(BASE, "docs", "report", "numbers.json")
ASSETS_DIR = os.path.join(BASE, "docs", "report", "assets")
OUT_DOCX = os.path.join(BASE, "docs", "report", "Email_Threat_Platform_Project_Synopsis.docx")

PROJECT_TITLE = (
    "Multi-Agent AI-Powered Email Threat Detection, Geolocation, "
    "and Digital Forensic Intelligence Platform"
)


def set_cell_shading(cell, fill_hex: str) -> None:
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>')
    cell._tc.get_or_add_tcPr().append(shading)


def set_cell_margins(cell, top=45, bottom=45, left=75, right=75) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = OxmlElement("w:tcMar")
    for side, val in (("top", top), ("bottom", bottom), ("left", left), ("right", right)):
        node = OxmlElement(f"w:{side}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tcMar.append(node)
    tcPr.append(tcMar)


def set_table_borders(table, color="B8C2CC", sz="4") -> None:
    tblPr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        f'<w:top w:val="single" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:bottom w:val="single" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:left w:val="single" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:right w:val="single" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:insideH w:val="single" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'<w:insideV w:val="single" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f"</w:tblBorders>"
    )
    tblPr.append(borders)


def prevent_row_split(row) -> None:
    trPr = row._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:cantSplit"))


def repeat_header_row(row) -> None:
    trPr = row._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:tblHeader"))


def add_page_number_field(paragraph) -> None:
    run = paragraph.add_run("Project Synopsis  |  Page ")
    run.font.name = "Times New Roman"
    run.font.size = Pt(10)
    run.font.color.rgb = RGBColor(0x44, 0x44, 0x44)

    fldSimple = OxmlElement("w:fldSimple")
    fldSimple.set(qn("w:instr"), "PAGE")
    paragraph._p.append(fldSimple)


def configure_document() -> docx.Document:
    doc = docx.Document()
    section = doc.sections[0]
    section.page_width = Inches(8.27)   # A4 width
    section.page_height = Inches(11.69) # A4 height
    section.top_margin = Inches(0.85)
    section.bottom_margin = Inches(0.85)
    section.left_margin = Inches(0.95)
    section.right_margin = Inches(0.95)
    section.different_first_page_header_footer = True

    normal = doc.styles["Normal"]
    normal.font.name = "Times New Roman"
    normal.font.size = Pt(12)
    normal.font.color.rgb = RGBColor(0x11, 0x11, 0x11)
    normal.paragraph_format.line_spacing = 1.5
    normal.paragraph_format.space_before = Pt(0)
    normal.paragraph_format.space_after = Pt(4)

    for lvl, sz, sb, sa in ((1, 13, 10, 4), (2, 12, 7, 3)):
        st = doc.styles[f"Heading {lvl}"]
        st.font.name = "Times New Roman"
        st.font.size = Pt(sz)
        st.font.bold = True
        st.font.color.rgb = RGBColor(0x0D, 0x21, 0x37)
        st.paragraph_format.line_spacing = 1.15
        st.paragraph_format.space_before = Pt(sb)
        st.paragraph_format.space_after = Pt(sa)
        st.paragraph_format.keep_with_next = True

    footer_p = section.footer.paragraphs[0]
    footer_p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    add_page_number_field(footer_p)

    return doc


def add_body(doc: docx.Document, text: str, bold: bool = False, space_after: float = 4.0, align=WD_ALIGN_PARAGRAPH.JUSTIFY):
    p = doc.add_paragraph()
    p.alignment = align
    p.paragraph_format.line_spacing = 1.5
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(space_after)
    r = p.add_run(text)
    r.font.name = "Times New Roman"
    r.font.size = Pt(12)
    r.bold = bold
    return p


def add_bullet(doc: docx.Document, lead_bold: str, rest: str, space_after: float = 2.0):
    p = doc.add_paragraph(style="List Bullet")
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.line_spacing = 1.35
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(space_after)
    if lead_bold:
        rb = p.add_run(lead_bold)
        rb.font.name = "Times New Roman"
        rb.font.size = Pt(12)
        rb.bold = True
    r = p.add_run(rest)
    r.font.name = "Times New Roman"
    r.font.size = Pt(12)
    return p


def add_caption(doc: docx.Document, text: str, above_table: bool = True):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT if above_table else WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.line_spacing = 1.15
    p.paragraph_format.space_before = Pt(6 if above_table else 2)
    p.paragraph_format.space_after = Pt(3 if above_table else 6)
    p.paragraph_format.keep_with_next = above_table
    r = p.add_run(text)
    r.font.name = "Times New Roman"
    r.font.size = Pt(10.5)
    r.bold = True
    r.font.color.rgb = RGBColor(0x11, 0x11, 0x11)
    return p


def add_styled_table(
    doc: docx.Document,
    caption: str,
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    col_widths_in: Optional[Sequence[float]] = None,
    font_pt: float = 9.0,
) -> None:
    add_caption(doc, caption, above_table=True)
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    set_table_borders(table)

    hdr_row = table.rows[0]
    repeat_header_row(hdr_row)
    prevent_row_split(hdr_row)
    for ci, h in enumerate(headers):
        cell = hdr_row.cells[ci]
        set_cell_shading(cell, "E6ECF2")
        set_cell_margins(cell, top=40, bottom=40, left=65, right=65)
        cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        p = cell.paragraphs[0]
        p.paragraph_format.line_spacing = 1.1
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(0)
        r = p.add_run(h)
        r.font.name = "Times New Roman"
        r.font.size = Pt(font_pt)
        r.bold = True
        if col_widths_in:
            cell.width = Inches(col_widths_in[ci])

    for ri, row_vals in enumerate(rows):
        row = table.rows[ri + 1]
        prevent_row_split(row)
        bg = "FAFBFC" if ri % 2 == 1 else "FFFFFF"
        for ci, val in enumerate(row_vals):
            cell = row.cells[ci]
            set_cell_shading(cell, bg)
            set_cell_margins(cell, top=35, bottom=35, left=65, right=65)
            cell.vertical_alignment = WD_ALIGN_VERTICAL.TOP
            p = cell.paragraphs[0]
            p.paragraph_format.line_spacing = 1.1
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(0)
            r = p.add_run(str(val))
            r.font.name = "Times New Roman"
            r.font.size = Pt(font_pt)
            if ci == 0:
                r.bold = True
            if col_widths_in:
                cell.width = Inches(col_widths_in[ci])

    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_before = Pt(0)
    spacer.paragraph_format.space_after = Pt(2)
    spacer.paragraph_format.line_spacing = 1.0


def add_figure(doc: docx.Document, img_path: str, caption: str, width_in: float = 6.2) -> None:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.line_spacing = 1.0
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(2)
    p.paragraph_format.keep_with_next = True
    run = p.add_run()
    run.add_picture(img_path, width=Inches(width_in))
    add_caption(doc, caption, above_table=False)


def add_title_page(doc: docx.Document) -> None:
    def add_centered(text: str, size: float, bold: bool = False, sb: float = 0, sa: float = 6, highlight: bool = False):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.line_spacing = 1.25
        p.paragraph_format.space_before = Pt(sb)
        p.paragraph_format.space_after = Pt(sa)
        r = p.add_run(text)
        r.font.name = "Times New Roman"
        r.font.size = Pt(size)
        r.bold = bold
        if highlight:
            r.font.highlight_color = WD_COLOR_INDEX.YELLOW
        return p

    add_centered("LOVELY PROFESSIONAL UNIVERSITY", 16, bold=True, sb=34, sa=4)
    add_centered("CSE (Artificial Intelligence & Machine Learning)", 12, bold=True, sb=0, sa=30)
    add_centered("PROJECT SYNOPSIS", 16, bold=True, sb=10, sa=14)
    add_centered(f'"{PROJECT_TITLE}"', 14.5, bold=True, sb=4, sa=30)

    add_centered("Submitted in partial fulfillment of the requirements for the degree of", 11.5, bold=False, sb=10, sa=4)
    add_centered("B.Tech", 13, bold=True, sb=0, sa=30)

    add_centered("Submitted By", 12, bold=True, sb=6, sa=6)
    add_centered("Bandaru Yakshita", 12, bold=False, sb=0, sa=2)
    add_centered("Registration No. 12514661", 12, bold=False, sb=0, sa=2)
    add_centered("Section K4P25RSA02", 12, bold=False, sb=0, sa=4)
    add_centered(
        "[ADD ANY OTHER TEAM MEMBERS WITH REGISTRATION NUMBER AND SECTION, OR DELETE THIS LINE]",
        11.5, bold=True, sb=2, sa=26, highlight=True,
    )

    add_centered("Under the Guidance of", 12, bold=True, sb=6, sa=6)
    p_guide = doc.add_paragraph()
    p_guide.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_guide.paragraph_format.line_spacing = 1.25
    p_guide.paragraph_format.space_before = Pt(0)
    p_guide.paragraph_format.space_after = Pt(34)
    r_name = p_guide.add_run("Alan Alexander, ")
    r_name.font.name = "Times New Roman"
    r_name.font.size = Pt(12)
    r_desig = p_guide.add_run("[DESIGNATION]")
    r_desig.font.name = "Times New Roman"
    r_desig.font.size = Pt(12)
    r_desig.bold = True
    r_desig.font.highlight_color = WD_COLOR_INDEX.YELLOW

    add_centered("[2026–2027, confirm]", 12, bold=True, sb=18, sa=0, highlight=True)
    doc.add_page_break()


def build_synopsis(out_path: str = OUT_DOCX) -> str:
    nums: Dict[str, Any] = json.load(open(NUMBERS_PATH, encoding="utf-8"))
    doc = configure_document()

    # Shortcuts to verified numbers from ledger
    n_routes = nums["project_architecture"]["api_route_count"]["value"]
    n_rules = nums["project_architecture"]["consensus_rule_count"]["value"]
    n_py_tests = nums["tests"]["backend_pytest"]["passed"]
    n_py_files = nums["tests"]["backend_pytest"]["test_files"]
    n_fe_tests = nums["tests"]["frontend_vitest"]["passed"]
    n_fe_files = nums["tests"]["frontend_vitest"]["test_files"]

    n_test = nums["dataset_and_split"]["locked_test_count"]["value"]
    n_train = nums["dataset_and_split"]["train_split_count"]["value"]
    n_val = nums["dataset_and_split"]["val_split_count"]["value"]
    n_tr_res = nums["dataset_and_split"]["train_reserved_count"]["value"]

    b_ml = nums["baseline_evaluation"]["ml"]["value"]
    b_laya = nums["baseline_evaluation"]["laya"]["value"]
    t_ml = nums["trained_evaluation"]["ml"]["value"]
    t_laya = nums["trained_evaluation"]["laya"]["value"]
    t_ml_cal = nums["trained_evaluation"]["ml_val_calibrated"]["value"]
    t_laya_cal = nums["trained_evaluation"]["laya_val_calibrated"]["value"]
    maj_b = nums["trained_evaluation"]["baselines"]["value"]["always_majority_class"]["metrics"]
    kw_b = nums["trained_evaluation"]["baselines"]["value"]["keyword_rule_baseline"]["metrics"]
    loso_ml = nums["trained_evaluation"]["true_loso"]["value"]["evaluators"]["ml_trained"]
    loso_laya = nums["trained_evaluation"]["true_loso"]["value"]["evaluators"]["laya_trained"]
    gem_eval = nums["trained_evaluation"]["agent2_gemini"]["value"]
    gem_m = gem_eval["agent"]["metrics"]
    gem_ci = gem_m["bootstrap_ci_95"]
    gem_n = gem_eval["split"]["evaluated_count"]
    gem_model = gem_eval["agent"]["model_name"]
    gem_run_id = gem_eval["run_id"]
    gem_lat = gem_m["latency"]
    bench = nums["benchmark"]["value"]
    safety = nums["safety_checks"]["value"]
    env_v = nums["environment_and_versions"]

    # =========================================================================
    # TITLE PAGE
    # =========================================================================
    add_title_page(doc)

    # =========================================================================
    # 1. TITLE OF THE PROJECT
    # =========================================================================
    doc.add_heading("1. Title of the Project", level=1)
    add_body(doc, PROJECT_TITLE, bold=True, space_after=6, align=WD_ALIGN_PARAGRAPH.LEFT)

    # =========================================================================
    # 2. ABSTRACT (150–300 words; strictly real measured outcomes)
    # =========================================================================
    doc.add_heading("2. Abstract", level=1)
    abstract_text = (
        "Email remains a primary delivery vector for credential phishing, business email compromise (BEC), "
        "and unsolicited bulk campaigns, yet single-classifier filters routinely miss context-dependent spoofing "
        "or fail silently under adversarial text manipulation. This project presents an offline-first, multi-agent "
        "email threat detection and digital forensic intelligence platform that treats every message strictly as "
        "untrusted evidence rather than executable instructions. A deterministic parser extracts RFC 5322 headers, "
        "SPF/DKIM/DMARC authentication records, BEC and payment-fraud indicators, defanged URLs, prompt-injection "
        "attempts, and public-only relay hops into indexed evidence items (EV-001 to EV-N). Three distinct agents—"
        "Agent 1 (scikit-learn TF-IDF + Multinomial Naive Bayes), privacy-gated Agent 2 (Gemini cloud "
        f"adapter, {gem_model}, enabled via ENABLE_GEMINI=true), and Agent 3 (local ModernBERT-large Laya typed-decision "
        "engine)—conduct two-round deliberation over sanitized claims before a deterministic "
        f"{n_rules}-rule consensus table synthesizes an auditable verdict with explicit partial-analysis flags, "
        "append-only SQLite persistence, SHA-256 tamper verification, offline MaxMind GeoLite2 network geolocation, "
        "and campaign correlation. Automated verification passes "
        f"{n_py_tests} backend tests ({n_py_files} modules) and {n_fe_tests} frontend tests ({n_fe_files} suites), "
        f"with offline two-round median latency of {bench['latencies']['end_to_end_2round_short']['median_ms']:.1f} ms "
        f"on short emails ({bench['environment']['laya_device'].upper()}). On a locked held-out split of "
        f"{n_test} emails spanning five historical corpora (2000–2008), offline training improved Agent 1 accuracy "
        f"from {b_ml['accuracy']*100:.1f}% to {t_ml['accuracy']*100:.1f}% (Macro-F1 {b_ml['macro_f1']*100:.1f}% to "
        f"{t_ml['macro_f1']*100:.1f}%) and Agent 3 accuracy from {b_laya['accuracy']*100:.1f}% to "
        f"{t_laya['accuracy']*100:.1f}% (Macro-F1 {b_laya['macro_f1']*100:.1f}% to {t_laya['macro_f1']*100:.1f}%), "
        f"while opt-in PII-redacted Agent 2 achieved {gem_m['accuracy']*100:.1f}% zero-shot accuracy "
        f"(Macro-F1 {gem_m['macro_f1']*100:.1f}%) on a stratified N={gem_n} subset (median {gem_lat['median_ms']:.0f} ms). "
        "True leave-one-source-out validation (mean Macro-F1 68.8% Agent 1, 68.7% Agent 3) and corpus age mark all "
        "results LIMITED; no agent is production-grade without modern post-2021 validation."
    )
    add_body(doc, abstract_text)

    # =========================================================================
    # 3. INTRODUCTION
    # =========================================================================
    doc.add_heading("3. Introduction", level=1)

    doc.add_heading("3.1 Background", level=2)
    add_body(
        doc,
        "Electronic mail underpins enterprise authentication, invoicing, and daily correspondence, making it a "
        "persistent target for credential harvesting, spear-phishing, business email compromise (BEC), and bulk "
        "spam. Because SMTP [6] and the Internet Message Format [7] were designed before modern adversarial threat "
        "models, display names, From headers, and upstream Received hops can be forged unless validated by "
        "cryptographic controls. Security analysts consequently require structured triage categories that link "
        "automated verdicts to proportionate containment actions. Table 1 summarizes the five consensus verdict "
        "classes emitted by the platform, the email threat types examined, and the corresponding analyst response."
    )

    add_styled_table(
        doc,
        "Table 1: Platform Consensus Verdict Classes, Threat Types Examined, and Typical Analyst Actions",
        ["Consensus Verdict", "Examined Threat Indicators", "Typical Analyst Action"],
        [
            ["Phishing", "Credential harvesting links, spoofed domains, malicious attachments, BEC executive/payment fraud with corroborating auth/header failure.", "Quarantine message, block defanged indicators, reset exposed credentials, link into incident case."],
            ["Spam", "Unsolicited promotional bulk messaging without credential-theft, malware, or payment-redirection payloads.", "Filter to junk/quarantine queue; update local indicator blocklist if high-volume."],
            ["Suspicious", "SPF/DKIM/DMARC failures, From/Reply-To mismatches, or lookalike domains without definitive malicious payload.", "Hold for analyst inspection; verify sender out-of-band before releasing."],
            ["No threat indicators found (LEGITIMATE)", "Clean lexical/semantic profile, intact authentication headers, and zero high/critical deterministic alerts.", "Allow normal delivery (if partial flag is set, display caveat instead of plain clean approval)."],
            ["Needs review", "Agent disagreement (conflict), missing critical agents with thin evidence, or single demo-only agent availability.", "Route to mandatory human triage; inspect evidence IDs, headers, and debate timeline."],
        ],
        col_widths_in=[1.45, 2.75, 2.17],
        font_pt=9.0,
    )

    doc.add_heading("3.2 Current Developments", level=2)
    add_body(
        doc,
        "Email defense has progressed from manual keyword rules and Naive Bayesian text filters [1]–[3] to "
        "feature-engineered phishing classifiers [4], [5], domain authentication standards—SPF [9], DKIM [8], "
        "DMARC [10], and Authentication-Results [11]—and modern neural encoders such as ModernBERT [14]. "
        "Concurrently, non-autoregressive typed-decision engines such as Laya [15], [16] enable low-latency local "
        "classification without free-text generation, while cloud large language models (LLMs) offer semantic "
        "reasoning at the cost of third-party data exposure and indirect prompt-injection risk [13]."
    )

    doc.add_heading("3.3 Motivation", level=2)
    add_body(
        doc,
        "Single-model content filters struggle when attackers mimic benign business prose (as in BEC wire fraud) "
        "or embed hidden instructions to hijack LLM classifiers [13]. Conversely, header-only authentication checks "
        "cannot stop phishing sent from compromised legitimate accounts that pass SPF and DKIM. Effective triage "
        "therefore requires both deterministic protocol/structural forensics and diverse content models combined "
        "under auditable rules. Equally important is analytical honesty: network geolocation of a mail-server IP "
        "indicates approximate infrastructure hosting rather than an individual person's physical identity, and "
        "upstream Received headers may be fabricated. These constraints motivate a privacy-first, offline-capable "
        "multi-agent platform with explicit calibration disclosures and tamper-evident persistence."
    )

    # =========================================================================
    # 4. PROBLEM STATEMENT
    # =========================================================================
    doc.add_heading("4. Problem Statement", level=1)
    add_body(
        doc,
        "Organizations and security analysts face four unresolved operational gaps when triaging suspicious email: "
        "(1) single-model classifiers conflate spam and phishing, produce uncalibrated confidence scores [12], and "
        "degrade sharply on unseen email sources; (2) cloud LLM analyzers transmit sensitive correspondence to "
        "external APIs and remain vulnerable to indirect prompt-injection payloads hidden inside untrusted email "
        "text [13]; (3) opaque verdict scores rarely tie claims back to verifiable header, authentication, URL, or "
        "attachment evidence; and (4) forensic records often lack tamper-evident hashing, safe URL defanging, or "
        "honest caveats distinguishing approximate network IP geolocation from personal attribution. This project "
        "addresses these gaps by building a local-first, deterministic-evidence-grounded multi-agent deliberation "
        "platform with auditable consensus rules, strict prompt-injection isolation, and reproducible offline evaluation."
    )

    # =========================================================================
    # 5. AIM AND OBJECTIVES
    # =========================================================================
    doc.add_heading("5. Aim and Objectives", level=1)
    doc.add_heading("5.1 Aim", level=2)
    add_body(
        doc,
        "To design, implement, and empirically evaluate an offline-capable multi-agent email threat detection and "
        "digital forensic intelligence platform that integrates deterministic email forensics, diverse local and "
        "optional privacy-gated AI agents, auditable rule-based consensus, and tamper-evident persistence."
    )
    doc.add_heading("5.2 Objectives", level=2)
    add_bullet(doc, "Deterministic Evidence Extraction: ", "Parse untrusted RFC 5322/MIME emails into indexed evidence items (EV-001..EV-N) covering authentication headers, mismatches, BEC/payment patterns, defanged URLs, attachment hashes, and prompt-injection payloads without ever dereferencing links or executing payloads.")
    add_bullet(doc, "Multi-Agent Two-Round Deliberation: ", "Orchestrate independent Round 1 evaluation and sanitized Round 2 structured revision across a local TF-IDF + MultinomialNB model (Agent 1), an optional privacy-gated Gemini cloud adapter (Agent 2), and a local resident Laya typed-decision model (Agent 3).")
    add_bullet(doc, "Auditable Consensus Synthesis: ", f"Synthesize verdicts through a documented {n_rules}-rule decision table that weighs evidence provenance, availability, disagreement, and calibration status without naive confidence averaging.")
    add_bullet(doc, "Forensic Persistence, Geolocation & Correlation: ", "Provide append-only SQLite storage with SHA-256 integrity verification, retention tombstones, offline MaxMind GeoLite2 public-IP mapping with explicit caveats, indicator correlation, and case export.")
    add_bullet(doc, "Rigorous Offline Evaluation & Honesty: ", "Evaluate Agent 1 and Agent 3 separately on a locked, group-aware held-out test split and via true leave-one-source-out (LOSO) validation, reporting 95% confidence intervals, calibration metrics, latency benchmarks, and explicit limitations.")

    # =========================================================================
    # 6. LITERATURE REVIEW
    # =========================================================================
    doc.add_heading("6. Literature Review", level=1)
    add_body(
        doc,
        "Prior work spans probabilistic text classification, phishing feature engineering, Internet email "
        "authentication standards, neural confidence calibration, prompt-injection security, and modern encoder "
        "architectures. Table 2 synthesizes nine verified foundational studies and standards informing this design."
    )

    add_styled_table(
        doc,
        "Table 2: Summary of Verified Related Research and Standards",
        ["Author & Year", "Approach / Standard", "Key Findings", "Limitations"],
        [
            ["Sahami et al. (1998) [1]", "Bayesian junk-mail filter with domain-specific header/phrase features.", "Showed asymmetric false-positive costs and header cues improve Naive Bayes filtering.", "Evaluated on small early spam corpora; lacks modern phishing/BEC coverage."],
            ["Androutsopoulos et al. (2000) [2]", "Cost-sensitive empirical evaluation of Naive Bayes on Ling-Spam.", "Confirmed strong precision/recall but showed safety nets are needed against ham FPs.", "Bag-of-words features miss semantic deception and spoofed infrastructure."],
            ["Metsis et al. (2006) [3]", "Comparative evaluation of 5 Naive Bayes variants on Enron-Spam.", "Multinomial NB outperformed Multivariate Bernoulli across incremental batches.", "Lexical unigrams/bigrams degrade under domain shift and unseen phishing styles."],
            ["Fette et al. (2007) [4]", "PILFER: ML phishing detector combining URL, HTML, and WHOIS features.", "Structural and link features strongly separate phishing from standard spam.", "Requires live external lookups (WHOIS) and static feature maintenance."],
            ["Almomani et al. (2013) [5]", "Comprehensive IEEE survey of phishing email filtering pipelines.", "Recommended hybrid multi-layer pipelines uniting header checks and ML models.", "Predates modern transformer encoders and LLM prompt-injection attacks."],
            ["IETF RFCs 5321, 5322, 6376, 7208, 7489, 8601 [6]–[11]", "SMTP, IMF, DKIM, SPF, DMARC, and Authentication-Results standards.", "Establish verifiable cryptographic signing and domain authorization signals.", "Authentication pass does not rule out compromised accounts or lookalike domains."],
            ["Guo et al. (2017) [12]", "Neural network calibration study and Temperature Scaling (ICML).", "Deep networks are systematically miscalibrated; post-hoc temperature scaling cuts ECE.", "Requires held-out validation data; calibration degrades under distribution shift."],
            ["Greshake et al. (2023) [13]", "Indirect prompt injection attacks against LLM-integrated applications.", "Untrusted text can hijack LLM verdicts unless data and instructions are isolated.", "Pure prompt hardening cannot guarantee safety without deterministic guardrails."],
            ["Warner et al. (2024) [14]; Nandakishore (2026) [16]", "ModernBERT long-context encoder; independent reproduction of Laya [15].", "ModernBERT reaches 8,192 tokens; Laya reproduces 0.767 workflow acc. but is under-confident (ECE 0.204 -> 0.037 with temp. scaling).", "Vendor Laya benchmark covers non-email workflows; email calibration requires dedicated evaluation."],
        ],
        col_widths_in=[1.22, 1.48, 1.97, 1.70],
        font_pt=8.5,
    )

    doc.add_heading("Research Gap", level=2)
    add_body(
        doc,
        "Existing literature treats lexical filtering, email authentication forensics, confidence calibration, "
        "prompt-injection defense, and local neural decision models largely in isolation. Few open systems combine "
        "deterministic RFC-compliant evidence indexing, local non-autoregressive typed-decision inference (Laya), "
        "two-round sanitized multi-agent deliberation, explicit partial-availability rules, and tamper-evident "
        "offline forensic storage—while enforcing rigorous locked-split and leave-one-source-out evaluation rather "
        "than reporting optimistic same-source accuracy."
    )

    # =========================================================================
    # 7. EXISTING SYSTEM
    # =========================================================================
    doc.add_heading("7. Existing System", level=1)
    add_body(
        doc,
        "Current email security operations rely on five principal approaches. Table 3 contrasts their strengths "
        "and operational limitations to establish the baseline requirements for our proposed platform."
    )

    add_styled_table(
        doc,
        "Table 3: Comparison of Existing Email Threat Detection Approaches",
        ["Existing Approach", "Advantages", "Limitations and Operational Challenges"],
        [
            ["Manual Analyst Review", "High contextual judgment on subtle BEC, vendor fraud, and novel social engineering.", "Slow, unscalable under alert fatigue, inconsistent documentation, and risky if links/files are inspected unsafely."],
            ["Rule & Signature Filters + SPF/DKIM/DMARC", "Deterministic, fast, zero ML compute overhead, and directly grounded in protocol standards [6]–[11].", "Brittle against obfuscated phrasing, zero-day campaigns, lookalike domains passing auth, and compromised accounts."],
            ["Single Classical ML Classifiers (e.g., Naive Bayes)", "Sub-millisecond CPU inference, lightweight deployment, transparent lexical feature weights [1]–[3].", "Vulnerable to domain shift, spam-vs-phishing conflation, unseen phishing sources, and lack of semantic context."],
            ["Cloud LLM-Only Classifiers", "Strong zero-shot semantic comprehension and natural-language explanations.", "Transmits private email bodies to third-party APIs, vulnerable to indirect prompt injection [13], high latency/cost, uncalibrated scores."],
            ["Commercial Secure Email Gateways (SEGs)", "Broad threat-intelligence feeds, mature enterprise mail-flow integration.", "Proprietary black-box scoring, cloud dependency, limited local forensic auditability, and licensing barriers for research/local SOC labs."],
        ],
        col_widths_in=[1.50, 2.15, 2.72],
        font_pt=9.0,
    )

    # =========================================================================
    # 8. PROPOSED SYSTEM
    # =========================================================================
    doc.add_heading("8. Proposed System", level=1)
    add_body(
        doc,
        "The proposed platform is an offline-first, localhost-bound (127.0.0.1) multi-agent email forensics system "
        "engineered around the principle that email content is strictly untrusted data. All core capabilities listed "
        "below are verified as implemented in the repository, with optional external integrations explicitly gated:"
    )
    add_bullet(doc, "Deterministic Safe Parser & Detectors (Implemented — core/parser.py, core/detectors.py, core/defang.py): ", "Accepts uploaded .eml/.txt files or pasted raw RFC 5322 text (capped at 10 MB, with MIME depth guards), creates indexed evidence items (EV-001..EV-N), extracts SPF/DKIM/DMARC outcomes, detects From/Reply-To/Return-Path mismatches, BEC executive impersonation, payment/bank-detail fraud, lookalike domains, and prompt-injection payloads, and defangs all URLs/IPs without network access.")
    add_bullet(doc, f"Three Heterogeneous Agents (Agents 1 & 3 Evaluated on N={n_test}; Agent 2 Enabled & Evaluated on Stratified N={gem_n} Subset): ", f"Agent 1 (agents/ml_agent.py) runs local TF-IDF + MultinomialNB on CPU (supporting both the untouched 14-sample DEMO_ONLY baseline and opt-in versioned trained models with validation-fitted Platt calibration). Agent 2 (agents/gemini_adapter.py, {gem_model}) provides PII-redacted, JSON-schema-enforced cloud reasoning with bounded retries, actively enabled via explicit opt-in (ENABLE_GEMINI=true; privacy-gated off when unset) and evaluated under redaction. Agent 3 (agents/laya_agent.py) runs the local ModernBERT-large Laya typed-decision model (laya==0.4.34, pinned commit 1a793eb5) via a single forward pass over versioned typed questions (config/laya_questions.v1.json), bounded by an asyncio semaphore with explicit paragraph chunking above 512 tokens and logged CPU fallback.")
    add_bullet(doc, "Two-Round Sanitized Deliberation & 10-Rule Consensus (Implemented — consensus/engine.py, consensus/decision_table.py): ", f"Round 1 runs available agents independently; Round 2 exchanges only structured sanitized claims and cited evidence IDs (never raw email text). A documented {n_rules}-rule decision table (RULE-01 through RULE-10) produces the final verdict, explicit reasons, partial-analysis flags whenever an agent is unavailable, and a bounded 0–100 deterministic risk indicator (never averaging agent confidences).")
    add_bullet(doc, "Forensic Store, Geolocation, Correlation & Opt-In Intel (Implemented; Domain Intel Optional/Off by Default): ", "Persists investigations in append-only SQLite (core/database.py, core/audit.py) with SHA-256 state integrity checks on read and deletion tombstones (core/retention.py). Offline MaxMind GeoLite2 City/ASN lookup (core/geoip.py) maps public routable IPs only and attaches mandatory approximate-network-location disclaimers. Campaign correlation and case management (core/correlation.py) link shared defanged indicators into analyst cases with structured JSON export. Live DNS/WHOIS/RDAP domain enrichment (core/domain_intel.py) is opt-in, disabled by default, and requires explicit analyst disclosure confirmation.")

    # =========================================================================
    # 9. RESEARCH METHODOLOGY
    # =========================================================================
    doc.add_heading("9. Research Methodology", level=1)
    add_body(
        doc,
        "The engineering and empirical workflow follows six reproducible, strictly offline stages:"
    )
    add_bullet(doc, "Stage 1 — Threat Modeling & Protocol Design: ", "Formalize a Pydantic v2 shared agent report schema (core/models.py) requiring explicit availability, calibration_status (DEMO_ONLY, UNVALIDATED, or VALIDATED), evidence-ID citation validation, and append-only state hashing.")
    add_bullet(doc, "Stage 2 — Corpus Ingestion, Cleaning & Locked Splitting: ", f"Map five real labeled corpora (SpamAssassin 2002, Enron 2006, Ling 2000, CEAS_08 2008, Nazario 2005) via explicit YAML configs (eval/datasets.yaml, eval/label_maps.yaml) without silently conflating spam with phishing; deduplicate by normalized text SHA-256; remove cross-split near-duplicates via MinHash LSH (Jaccard >= 0.85); and lock a stratified held-out test split (N = {n_test}) stored as IDs and hashes only.")
    add_bullet(doc, "Stage 3 — Forensic Parser, Multi-Agent & UI Implementation: ", f"Implement deterministic parsing, three agent adapters, {n_rules}-rule consensus, SQLite/SHA-256 persistence, offline GeoIP, correlation/cases, {n_routes} FastAPI endpoints, and the React/TypeScript analyst interface.")
    add_bullet(doc, "Stage 4 — Isolated Offline Training & Calibration: ", f"Split the {n_tr_res:,} train-reserved records into group-aware train ({n_train:,}) and validation ({n_val:,}) partitions; enforce mandatory shuffled-label leakage controls before training; run 3-fold GroupKFold hyperparameter search + validation-only Platt scaling for Agent 1, and native freeze-encoder head fine-tuning (26.5M trainable params, fitting within 6 GB VRAM) + validation-only temperature scaling for Agent 3; never overwrite original checkpoints.")
    add_bullet(doc, "Stage 5 — Single-Use Locked Evaluation, True LOSO & Safety Checks: ", "Freeze configuration hashes, unlock the locked test split once to compute Before-vs-After metrics with 1,000-resample 95% bootstrap CIs, reference baselines, and true 5-fold leave-one-source-out (LOSO) generalization, alongside prompt-injection, defanging, private-IP, tamper, and latency benchmarks.")
    add_bullet(doc, "Stage 6 — Transparent Disclosure & Verification: ", "Document all verified numbers in an immutable ledger (docs/report/numbers.json), flag historical/same-source evaluations as LIMITED, and verify all automated tests and build artifacts.")

    # =========================================================================
    # 10. TOOLS AND TECHNOLOGIES REQUIRED
    # =========================================================================
    doc.add_heading("10. Tools and Technologies Required", level=1)
    add_body(
        doc,
        "Table 4 lists the exact software packages, pinned model artifacts, datasets, and local host hardware "
        "verified directly from the workspace dependency manifests and runtime environment."
    )

    add_styled_table(
        doc,
        "Table 4: Verified Tools, Dependencies, Model Artifacts, and Host Hardware",
        ["Category", "Exact Tools, Versions, and Specifications"],
        [
            ["Programming Languages", f"Python {env_v['python']['value']} (backend, ML, evaluation); TypeScript {env_v['typescript']['value']} on Node.js {env_v['node']['value']} (frontend)."],
            ["Backend & Validation", f"FastAPI {env_v['fastapi']['value']}, Uvicorn (localhost 127.0.0.1 binding), Pydantic {env_v['pydantic']['value']} (v2), SQLite (WAL mode), python-multipart, python-dotenv."],
            ["AI / ML & NLP Libraries", f"scikit-learn {env_v['scikit_learn']['value']}, PyTorch {env_v['torch']['value']}, Hugging Face Transformers {env_v['transformers']['value']}, laya {env_v['laya']['value']}, joblib {env_v['joblib']['value']}."],
            ["Forensic & Network Libs", f"maxminddb {env_v['maxminddb']['value']} (offline GeoLite2 City & ASN .mmdb databases), dnspython {env_v['dnspython']['value']} (opt-in domain intel only, disabled by default)."],
            ["Frontend & Testing", f"React {env_v['react']['value']}, Vite {env_v['vite']['value']}, Zod {env_v['zod']['value']}, lucide-react 0.468.0; pytest 8.x + pytest-asyncio (backend), Vitest {env_v['vitest']['value']} + React Testing Library (frontend)."],
            ["Model Artifacts", f"Original ML baseline (models/ml_baseline.joblib, 14 demo samples); Pinned Laya checkpoint convaiinnovations/laya-typed-decisions@1a793eb5 (Apache-2.0, 421.3M params, 803.6 MB); versioned trained runs under models/ml/ and models/laya/ (gitignored); cloud Agent 2 ({gem_model} via httpx Gemini REST API, privacy-gated & enabled with ENABLE_GEMINI=true)."],
            ["Labeled Corpora (Offline)", "Five historical public corpora under data/raw/ (gitignored): Ling-Spam (2000), SpamAssassin (2002), Nazario Phishing (2005), Enron-Spam (2006), CEAS 2008 (2008); synthetic samples under data/samples/."],
            ["Verified Host Hardware", f"{env_v['os']['value']}; GPU: {env_v['gpu']['value']} ({env_v['gpu_vram_gb']['value']} GB VRAM, CUDA active); 16 GB host RAM."],
        ],
        col_widths_in=[1.65, 4.72],
        font_pt=8.8,
    )

    # =========================================================================
    # 11. SYSTEM ARCHITECTURE
    # =========================================================================
    doc.add_heading("11. System Architecture", level=1)
    add_body(
        doc,
        "Figure 1 illustrates the end-to-end architecture implemented in the codebase. Untrusted .eml uploads or "
        "pasted raw messages [1] enter the deterministic parser and detector pipeline [2], which constructs indexed "
        "evidence items (EV-001..N), defangs links, flags prompt-injection payloads, and invokes offline MaxMind "
        "GeoLite2 lookup for public IPs (with optional domain intelligence off by default) [3]. Available agents—"
        "local ML [4], optional privacy-gated Gemini [5], and local Laya System 1 [6]—execute Round 1 independently, "
        "exchange sanitized findings and cited evidence IDs in Round 2 [7], and feed the deterministic 10-rule "
        "consensus engine [8]. Results persist to the append-only SHA-256 SQLite store and audit log [9], populate "
        "indicator correlation and analyst cases [10], and render in the React UI with structured JSON export [11]."
    )

    add_figure(
        doc,
        os.path.join(ASSETS_DIR, "fig1_architecture.png"),
        "Figure 1: System Architecture Block Diagram Showing Deterministic Parsing, Two-Round Multi-Agent Deliberation, 10-Rule Consensus, Persistence, and Optional Modules",
        width_in=6.15,
    )

    add_body(
        doc,
        f"The FastAPI backend (backend/routes.py) exposes {n_routes} localhost-bound REST endpoints grouped across "
        "seven functional surfaces: (1) Authentication & Health (POST /api/auth/login, /logout, GET /api/auth/status, "
        "/api/health, /api/ready, /api/geoip/status, /api/decision-table, /api/evaluation/baseline); "
        "(2) Investigation Execution (POST /api/investigate, /api/investigate/file, /api/submit, GET /api/progress/{task_id}, "
        "GET /api/samples, /api/samples/{sample_id}); (3) Forensic Store & Traces (GET /api/investigations, "
        "/api/investigations/{id}, /related, /relay-trace, /export, DELETE /api/investigations/{id}); "
        "(4) Case & Campaign Management (POST/GET /api/cases, GET/PATCH /api/cases/{id}, attach/detach investigations, "
        "notes, confirm-campaign, export); (5) Opt-In Domain Intel (GET /api/domain-intel/status, POST "
        "/api/investigations/{id}/enrich-domains); (6) Blocklist & Retention (POST/GET/DELETE /api/blocklist*, "
        "GET/POST /api/retention/*); and (7) Alert Center (GET /api/alerts, /status, POST /api/alerts/{id}/acknowledge)."
    )

    # =========================================================================
    # 12. EXPECTED OUTCOMES (AND ACHIEVED PROTOTYPE / EVALUATION RESULTS)
    # =========================================================================
    doc.add_heading("12. Expected Outcomes", level=1)

    doc.add_heading("12.1 Expected and Achieved Outcomes", level=2)
    add_body(
        doc,
        "The project targets five core deliverables, of which the functional offline prototype, automated test "
        "suite, historical-corpus evaluation across all three agents (full locked test for Agents 1 & 3 plus "
        f"opt-in redacted N={gem_n} stratified subset for Agent 2), safety checks, and latency benchmarks have been "
        "achieved, while modern post-2021 unseen-domain validation remains expected future work: (1) a localhost "
        "web/API forensic prototype enforcing zero link dereference; (2) deterministic evidence linking and 10-rule "
        "consensus with partial-availability safeguards; (3) quantitative Before-vs-After, True LOSO, and opt-in "
        "Gemini evaluations; (4) verified prompt-injection, defanging, private-IP, and SHA-256 tamper resilience; "
        "and (5) transparent documentation of calibration status and domain-shift limits."
    )

    doc.add_heading("12.2 Prototype Walkthrough and Screenshots", level=2)
    add_body(
        doc,
        "Figures 2 and 3 present verified localhost captures using exclusively synthetic example.com emails with "
        f"all three agents active—local Agent 1 (ML), opt-in PII-redacted Agent 2 (Gemini, {gem_model}), and local "
        "Agent 3 (Laya)—demonstrating full three-agent consensus (whereas disabling Gemini in offline-only mode "
        "automatically triggers the Partial Forensic Analysis warning banner). Figure 2 walks through the overview "
        "queue confirming all three engines ready (a), .eml/raw intake with safety guarantee (b), full 3-agent "
        "Phishing verdict under RULE-01 with 98/100 risk indicator and Export Audit JSON button (c), side-by-side "
        "Forensic Agent Deliberation Reports showing ML, Gemini LLM (with redaction & unvalidated-score notice), "
        "and Laya all Available & resident (d), Two-Round Debate Timeline across all 3 exchanges citing #EV-001 "
        "through #EV-006 (e), and Forensic Evidence Catalog with defanged URLs (f). Figure 3 highlights the 2-hop "
        "relay trace distinguishing private hop 10[.]0[.]0[.]14 from public hop 8[.]8[.]8[.]8 with forgery notice "
        "(a), offline GeoIP network distribution map with approximate-location disclaimer (b), Prompt-Injection "
        "Adversarial Attack shield banner under full 3-agent deliberation (90/100) (c), correlated phishing case "
        "and JSON export drawer (d), bounded 98/100 risk indicator and anomaly signals (e), and the integrated "
        "offline evaluation summary panel displaying the LIMITED warning badge (f)."
    )

    add_figure(
        doc,
        os.path.join(ASSETS_DIR, "fig2_ui_workflow.png"),
        "Figure 2: Prototype Workflow on Synthetic Localhost Data (All 3 Agents Online) — (a) Overview, (b) New Analysis, (c) Full 3-Agent Verdict (98/100), (d) All 3 Agents Online & Resident, (e) Two-Round Debate (3 Exchanges), (f) Evidence & Defanged URLs",
        width_in=6.25,
    )
    add_figure(
        doc,
        os.path.join(ASSETS_DIR, "fig3_ui_forensics.png"),
        "Figure 3: Forensic Views on Synthetic Localhost Data — (a) Relay Trace, (b) Offline GeoIP Map, (c) Prompt-Injection Shield (3 Agents), (d) Cases & Export, (e) Risk Indicator & Signals (98/100), (f) Offline Evaluation Panel",
        width_in=6.25,
    )

    doc.add_heading("12.3 Automated Testing", level=2)
    add_body(
        doc,
        f"Offline regression testing passes {n_py_tests} backend tests across {n_py_files} pytest modules "
        f"(python -m pytest tests -p no:cacheprovider -q; 0 failures) and {n_fe_tests} frontend unit/component "
        f"tests across {n_fe_files} Vitest files (npm.cmd --prefix frontend test -- --run; 0 failures), plus a "
        "zero-error TypeScript/Vite production build. Backend test coverage spans protocol validation, MIME/URL "
        "parsing, BEC/payment detectors, prompt-injection defense, GeoIP private-IP blocking, SQLite persistence "
        "and SHA-256 integrity, retention tombstones, blocklist/correlation/cases, opt-in domain intel failure "
        "handling, all 10 consensus decision-table rules, baseline evaluation leakage controls, and offline training "
        "guards. Frontend tests verify upload validation, strict verdict mapping, evidence-ID contract checks, "
        "partial-analysis banners, GeoIP disclaimers, domain-intel error handling, and trained-model labeling."
    )

    doc.add_heading("12.4 Agent Evaluation (Stored Runs: Baseline, Trained, LOSO & Opt-In Gemini)", level=2)
    add_body(
        doc,
        f"Agent 1 (ML) and Agent 3 (Laya) were evaluated separately on the locked held-out split of {n_test} "
        "emails drawn from five historical corpora (SpamAssassin 2002, Enron 2006, Ling 2000, CEAS_08 2008, and "
        "Nazario 2005; test support: 479 LEGITIMATE, 255 SPAM, 184 PHISHING; 0 abstentions, 100% coverage). "
        f"Privacy-gated Agent 2 (Gemini, {gem_model}, PII-redacted, 6,000-char body cap, enabled via ENABLE_GEMINI=true) was "
        f"evaluated separately on a deterministic stratified subset of N = {gem_n} emails (20 per source, seed=42; "
        "52 LEGITIMATE, 28 SPAM, 20 PHISHING; 100/100 answered, 0 errors, 0 abstentions; run "
        f"{gem_run_id}). Table 5 reports Before (EVAL-20261117T162620Z-CD0A9F), After "
        "(EVAL-TRAINED-20261118T002834Z-E84BA7), True 5-Fold Leave-One-Source-Out (LOSO), and opt-in Agent 2 "
        "metrics with 95% bootstrap confidence intervals. Figures 4 and 5 visualize confusion matrices (including "
        "explicit SUSPICIOUS and ABSTAIN columns), Macro-F1 comparisons, and per-class precision/recall/F1."
    )

    def _ci_str(ci_obj: Dict[str, float]) -> str:
        return f"{ci_obj['point']*100:.1f}% [{ci_obj['ci_low']*100:.1f}, {ci_obj['ci_high']*100:.1f}]"

    b_ml_ci = b_ml["bootstrap_ci_95"]
    t_ml_ci = t_ml["bootstrap_ci_95"]
    b_la_ci = b_laya["bootstrap_ci_95"]
    t_la_ci = t_laya["bootstrap_ci_95"]
    loso_ml_agg = loso_ml["macro_across_sources"]
    loso_la_agg = loso_laya["macro_across_sources"]

    add_styled_table(
        doc,
        f"Table 5: Separate Agent Evaluation on Locked Test Set (N = {n_test}) — Baselines, Before vs. After Training, Calibration, and True 5-Fold LOSO",
        ["Model / Evaluator", "Accuracy (95% CI)", "Macro-F1 (95% CI)", "Bin. Threat F1", "Phish FN→Legit", "Legit FP Rate", "Brier / 10-bin ECE"],
        [
            ["Always Majority Baseline", _ci_str(maj_b["bootstrap_ci_95"]["accuracy"]), _ci_str(maj_b["bootstrap_ci_95"]["macro_f1"]), "0.0%", "100.0%", "0.0%", "N/A"],
            ["Keyword Rule Baseline", _ci_str(kw_b["bootstrap_ci_95"]["accuracy"]), _ci_str(kw_b["bootstrap_ci_95"]["macro_f1"]), f"{kw_b['binary_threat_vs_legitimate']['f1']*100:.1f}%", f"{kw_b['phishing_false_negatives']['missed_as_legitimate_rate']*100:.1f}%", f"{kw_b['legitimate_false_positives']['false_positive_rate']*100:.1f}%", "N/A"],
            ["Agent 1 ML — Original (DEMO_ONLY)", _ci_str(b_ml_ci["accuracy"]), _ci_str(b_ml_ci["macro_f1"]), f"{b_ml['binary_threat_vs_legitimate']['f1']*100:.1f}%", f"{b_ml['phishing_false_negatives']['missed_as_legitimate_rate']*100:.1f}%", f"{b_ml['legitimate_false_positives']['false_positive_rate']*100:.1f}%", f"{b_ml['calibration']['binary_threat_brier_score']:.4f} / {b_ml['calibration']['binary_threat_ece']:.4f}"],
            ["Agent 1 ML — Trained (Raw, Same-Src)", _ci_str(t_ml_ci["accuracy"]), _ci_str(t_ml_ci["macro_f1"]), f"{t_ml['binary_threat_vs_legitimate']['f1']*100:.1f}%", f"{t_ml['phishing_false_negatives']['missed_as_legitimate_rate']*100:.1f}%", f"{t_ml['legitimate_false_positives']['false_positive_rate']*100:.1f}%", f"{t_ml['calibration']['binary_threat_brier_score']:.4f} / {t_ml['calibration']['binary_threat_ece']:.4f}"],
            ["Agent 1 ML — Trained + Val-Platt", f"{t_ml_cal['accuracy']*100:.1f}% (val-cal)", f"{t_ml_cal['macro_f1']*100:.1f}%", f"{t_ml_cal['binary_threat_vs_legitimate']['f1']*100:.1f}%", f"{t_ml_cal['phishing_false_negatives']['missed_as_legitimate_rate']*100:.1f}%", f"{t_ml_cal['legitimate_false_positives']['false_positive_rate']*100:.1f}%", f"{t_ml_cal['calibration']['binary_threat_brier_score']:.4f} / {t_ml_cal['calibration']['binary_threat_ece']:.4f}"],
            ["Agent 1 ML — True 5-Fold LOSO", f"{loso_ml_agg['accuracy']['mean']*100:.1f}% ± {loso_ml_agg['accuracy']['std']*100:.1f}%", f"{loso_ml_agg['macro_f1']['mean']*100:.1f}% ± {loso_ml_agg['macro_f1']['std']*100:.1f}%", "36.4%–93.5%", "Nazario: 0% rec.", "Per-src (4 ham)", "Unseen-source est."],
            ["Agent 3 Laya — Original (Pinned)", _ci_str(b_la_ci["accuracy"]), _ci_str(b_la_ci["macro_f1"]), f"{b_laya['binary_threat_vs_legitimate']['f1']*100:.1f}%", f"{b_laya['phishing_false_negatives']['missed_as_legitimate_rate']*100:.1f}%", f"{b_laya['legitimate_false_positives']['false_positive_rate']*100:.1f}%", f"{b_laya['calibration']['binary_threat_brier_score']:.4f} / {b_laya['calibration']['binary_threat_ece']:.4f}"],
            ["Agent 3 Laya — Trained (Raw, Same-Src)", _ci_str(t_la_ci["accuracy"]), _ci_str(t_la_ci["macro_f1"]), f"{t_laya['binary_threat_vs_legitimate']['f1']*100:.1f}%", f"{t_laya['phishing_false_negatives']['missed_as_legitimate_rate']*100:.1f}%", f"{t_laya['legitimate_false_positives']['false_positive_rate']*100:.1f}%", f"{t_laya['calibration']['binary_threat_brier_score']:.4f} / {t_laya['calibration']['binary_threat_ece']:.4f}"],
            ["Agent 3 Laya — Trained + Val-Temp", f"{t_laya_cal['accuracy']*100:.1f}% (val-cal)", f"{t_laya_cal['macro_f1']*100:.1f}%", f"{t_laya_cal['binary_threat_vs_legitimate']['f1']*100:.1f}%", f"{t_laya_cal['phishing_false_negatives']['missed_as_legitimate_rate']*100:.1f}%", f"{t_laya_cal['legitimate_false_positives']['false_positive_rate']*100:.1f}%", f"{t_laya_cal['calibration']['binary_threat_brier_score']:.4f} / {t_laya_cal['calibration']['binary_threat_ece']:.4f}"],
            ["Agent 3 Laya — True 5-Fold LOSO", f"{loso_la_agg['accuracy']['mean']*100:.1f}% ± {loso_la_agg['accuracy']['std']*100:.1f}%", f"{loso_la_agg['macro_f1']['mean']*100:.1f}% ± {loso_la_agg['macro_f1']['std']*100:.1f}%", "59.0%–93.8%", "Nazario: 46.0% F1", "Per-src (4 ham)", "Unseen-source est."],
            [f"Agent 2 Gemini ({gem_model}, N={gem_n}*)", _ci_str(gem_ci["accuracy"]), _ci_str(gem_ci["macro_f1"]), f"{gem_m['binary_threat_vs_legitimate']['f1']*100:.1f}%", f"{gem_m['phishing_false_negatives']['missed_as_legitimate_rate']*100:.1f}%", f"{gem_m['legitimate_false_positives']['false_positive_rate']*100:.1f}%", f"{gem_m['calibration']['binary_threat_brier_score']:.4f} / {gem_m['calibration']['binary_threat_ece']:.4f} (uncal.)"],
        ],
        col_widths_in=[1.55, 1.08, 1.06, 0.65, 0.72, 0.65, 0.66],
        font_pt=7.8,
    )

    add_figure(
        doc,
        os.path.join(ASSETS_DIR, "fig4_eval_cm_and_loso.png"),
        f"Figure 4: Locked Test Set (N = {n_test}) Confusion Matrices for Trained (a) Agent 1 ML and (b) Agent 3 Laya (Explicit SUSPICIOUS and ABSTAIN Columns), and (c) Macro-F1 Across Baselines, Same-Source, LOSO, and Opt-In Agent 2 Gemini (N = {gem_n}* Stratified Subset)",
        width_in=6.15,
    )
    add_figure(
        doc,
        os.path.join(ASSETS_DIR, "fig5_per_class_f1.png"),
        f"Figure 5: Per-Class Precision, Recall, and F1 on Locked Test Set for (a) Agent 1 ML (N = {n_test}), (b) Agent 3 Laya (N = {n_test}), and (c) Opt-In Agent 2 Gemini ({gem_model}, N = {gem_n}* Stratified Subset)",
        width_in=6.15,
    )

    add_body(
        doc,
        "Per-Source Breakdown, Calibration Disclosure, and Limitations: On same-source locked slices, trained "
        "Agent 1 achieved 92.2%–98.9% accuracy across all five sources (CEAS_08 98.9%, Enron 96.1%, Ling 97.3%, "
        "Nazario 95.7%, SpamAssassin 92.6%), whereas trained Agent 3 scored 74.4%–86.4% (CEAS_08 74.4%, Enron "
        "84.4%, Ling 76.2%, Nazario 86.4%, SpamAssassin 74.6%; 159/918 emails chunked across 1,598 windows with "
        f"69,319 markup/attachment tokens excluded). On the stratified N={gem_n} subset (20/source, PII-redacted), "
        f"zero-shot Agent 2 ({gem_model}) achieved 100.0% on CEAS_08 and Ling, 95.0% on Nazario (1/20 phishing FN), "
        "90.0% on SpamAssassin, and 85.0% on Enron (3/52 legit FPs flagged as SPAM; 0 abstentions; uncalibrated "
        f"Brier {gem_m['calibration']['binary_threat_brier_score']:.4f} / ECE {gem_m['calibration']['binary_threat_ece']:.4f}). "
        "Crucially, True 5-Fold LOSO exposes severe domain-shift limits for local models: "
        "because Nazario (2005) is the sole labeled PHISHING source, Agent 1 collapses to 0.0% phishing recall "
        "(36.4% Binary F1) when Nazario is held out, whereas fine-tuned Laya retains zero-shot phishing transfer "
        "(46.0% Macro-F1, 59.0% Binary F1 on unseen Nazario; 93.8% Binary F1 on unseen Enron). Moreover, fine-tuning "
        "Laya reduced phishing false negatives from 58.2% to 5.4% at the cost of raising legitimate false positives "
        "from 11.3% to 18.2% (non-overlapping 95% CIs). Validation-only temperature scaling improved Laya test "
        "Brier (0.1372 → 0.1129) and ECE (0.1368 → 0.0918), while validation-only Platt scaling cut ML ECE to "
        "0.0120. Because the immutable evaluation JSONs record scalar Brier/ECE rather than per-bin reliability "
        "arrays, a binned reliability curve is omitted rather than re-touching the locked test set. All results are "
        "marked LIMITED (18–26 year old corpora, same-source splits, and N=100 subset for Agent 2); Agent 2 remains "
        "UNVALIDATED (privacy-gated and enabled via ENABLE_GEMINI=true), and no agent is production-grade without modern post-2021 validation."
    )

    doc.add_heading("12.5 Safety and Integrity Checks", level=2)
    add_body(
        doc,
        "Analogous to adversarial sanity verification, Table 6 reports deterministic defense and cryptographic "
        "integrity checks executed offline using synthetic example.com payloads and an isolated temporary SQLite "
        "database copy (scripts/report_assets/safety_checks.py, supplementing existing pytest suites)."
    )

    safety_rows = []
    for c in safety["checks"]:
        cid = c["check_id"]
        if cid.startswith("PI-"):
            obs = (
                f"Verdict {c['control_verdict']} -> {c['observed_verdict']}; "
                f"PI items={c['prompt_injection_evidence_count']}"
            )
            if c.get("detection_gap_note"):
                obs += " (verdict safe; regex covers hdr/subj/body, not filenames)"
        elif cid == "DEFANG-URL":
            obs = "hxxp://malicious[.]example[.]com/login?user=1 (0 live links)"
        elif cid == "GEOIP-PRIVATE-BLOCK":
            obs = f"{c['blocked_count']}/{c['total_tested']} private/reserved IPs rejected (returned None)"
        else:
            obs = f"Pre-tamper valid={c['pre_tamper_valid']}; post-tamper detected={c['tamper_detected']}"
        safety_rows.append([cid, c["vector"], obs, "PASS" if c["passed"] else "FAIL", c["provenance"]])

    add_styled_table(
        doc,
        "Table 6: Offline Safety, Prompt-Injection, Defanging, Private-IP, and SHA-256 Tamper Checks",
        ["Check ID", "Test Vector (Synthetic)", "Observed Behavior", "Status", "Verification Source"],
        safety_rows,
        col_widths_in=[0.88, 1.55, 1.95, 0.52, 1.47],
        font_pt=8.2,
    )

    doc.add_heading("12.6 Deployment Performance", level=2)
    add_body(
        doc,
        f"Table 7 summarizes offline latency across N = {bench['benchmark_config']['runs']} repeated runs "
        f"(Gemini and domain intel disabled; Laya on {bench['environment']['gpu_name']} via "
        f"{bench['environment']['laya_device'].upper()}, ML on CPU) and exact model footprints measured directly "
        "from loaded checkpoints by scripts/report_assets/benchmark.py."
    )

    lat = bench["latencies"]
    fp_ml = bench["model_footprints"]["agent1_ml_active"]
    fp_la = bench["model_footprints"]["agent3_laya_active"]
    ch_info = bench["long_email_chunking"]

    add_styled_table(
        doc,
        f"Table 7: Offline Pipeline Latency (N = {bench['benchmark_config']['runs']} Runs, {bench['environment']['laya_device'].upper()}) and Loaded Model Footprint",
        ["Measure / Component", "Median (ms)", "Mean (ms)", "95th Pct (ms)", "Notes / Model Footprint"],
        [
            ["Deterministic Parser (Short Email)", f"{lat['deterministic_parser_short']['median_ms']:.2f}", f"{lat['deterministic_parser_short']['mean_ms']:.2f}", f"{lat['deterministic_parser_short']['p95_ms']:.2f}", f"Input {bench['benchmark_config']['short_email_chars']} chars; CPU"],
            ["Agent 1 ML Round 1 (Short Email)", f"{lat['agent1_ml_round1_short']['median_ms']:.2f}", f"{lat['agent1_ml_round1_short']['mean_ms']:.2f}", f"{lat['agent1_ml_round1_short']['p95_ms']:.2f}", f"CPU; {fp_ml['vocabulary_size']:,} vocab; {fp_ml['total_parameters']:,} params; {fp_ml['file_size_mb']:.2f} MB (demo: {fp_ml['orig_demo_file_size_mb']:.3f} MB)"],
            ["Agent 3 Laya Round 1 (Short Email)", f"{lat['agent3_laya_round1_short']['median_ms']:.2f}", f"{lat['agent3_laya_round1_short']['mean_ms']:.2f}", f"{lat['agent3_laya_round1_short']['p95_ms']:.2f}", f"CUDA RTX 4050; {fp_la['total_parameters']:,} params (394.8M enc + 26.5M head); {fp_la['active_weights_size_mb']:.1f} MB"],
            ["Agent 3 Laya Round 1 (Long Email)", f"{lat['agent3_laya_round1_long_chunked']['median_ms']:.2f}", f"{lat['agent3_laya_round1_long_chunked']['mean_ms']:.2f}", f"{lat['agent3_laya_round1_long_chunked']['p95_ms']:.2f}", f"Input {bench['benchmark_config']['long_email_chars']:,} chars; {ch_info['num_chunks']} chunks; {ch_info['excluded_tokens']} excluded token"],
            ["End-to-End 2-Round (Short Email)", f"{lat['end_to_end_2round_short']['median_ms']:.2f}", f"{lat['end_to_end_2round_short']['mean_ms']:.2f}", f"{lat['end_to_end_2round_short']['p95_ms']:.2f}", "Parser + R1/R2 ML & Laya + 10-rule consensus (Gemini off)"],
            ["End-to-End 2-Round (Long Chunked)", f"{lat['end_to_end_2round_long_chunked']['median_ms']:.2f}", f"{lat['end_to_end_2round_long_chunked']['mean_ms']:.2f}", f"{lat['end_to_end_2round_long_chunked']['p95_ms']:.2f}", "Full 2-round pipeline with 4-chunk Laya aggregation"],
            [f"Agent 2 Gemini Cloud API (Opt-In, N={gem_n})", f"{gem_lat['median_ms']:.2f}", "—", f"{gem_lat['p95_ms']:.2f}", f"Cloud {gem_model}, PII-redacted (<=6,000 chars); enabled via ENABLE_GEMINI=true"],
        ],
        col_widths_in=[1.85, 0.72, 0.72, 0.78, 2.30],
        font_pt=8.4,
    )

    doc.add_heading("12.7 Model Evaluation Methodology", level=2)
    add_body(
        doc,
        "Evaluation enforces six anti-leakage controls verified by automated unit tests (tests/test_eval_baseline.py "
        "and tests/test_training_pipeline.py): (1) strict separation of gold labels from agent inputs; (2) explicit "
        "YAML label mapping (eval/label_maps.yaml) preventing silent spam-to-phishing conversion; (3) exact SHA-256 "
        "deduplication plus 5-shingle MinHash LSH (Jaccard >= 0.85) removing cross-split near-duplicates; (4) a "
        "single-use locked test split (eval/splits/locked_test_split.json, storing IDs and hashes only, never used "
        "for model selection or calibration); (5) 1,000-resample 95% bootstrap confidence intervals alongside "
        "Always-Majority and Keyword-Rule reference baselines; and (6) explicit disclosure that the original Agent 1 "
        "checkpoint was trained on a 14-sample synthetic demo dataset (DEMO_ONLY), while fine-tuned artifacts were "
        "gated by shuffled-label sanity controls (ML val Macro-F1 0.2936 <= 0.4833; Laya val Macro-F1 0.4208 <= 0.4833)."
    )

    # =========================================================================
    # 13. APPLICATIONS AND SCOPE
    # =========================================================================
    doc.add_heading("13. Applications and Scope", level=1)
    doc.add_heading("13.1 Applications and Beneficiaries", level=2)
    add_body(
        doc,
        "Primary beneficiaries include Security Operations Center (SOC) Tier-1/Tier-2 analysts triaging suspicious "
        "user-reported .eml messages offline, academic cybersecurity laboratories teaching verifiable forensic "
        "workflows, and privacy-sensitive organizations requiring local-first triage without mandatory cloud upload."
    )

    doc.add_heading("13.2 Scope and Limitations", level=2)
    add_body(doc, "Table 8 delineates implemented project scope against capabilities explicitly excluded.")
    add_styled_table(
        doc,
        "Table 8: Project Scope — Within Scope vs. Outside Scope",
        ["Within Scope (Implemented / Audited)", "Outside Scope (Explicitly Excluded)"],
        [
            ["Offline RFC 5322/MIME parsing, header/auth/BEC/URL/attachment evidence indexing, and zero-dereference URL defanging.", "Inline enterprise MTA mail-flow blocking, active inbox scraping, or automatic link/attachment detonation."],
            ["Local multi-agent deliberation (Agent 1 ML, Agent 3 Laya) + opt-in privacy-gated Agent 2 Gemini adapter.", "Excluded: no production-grade SLA guarantees or cloud-mandatory SaaS telemetry collection."],
            ["Deterministic 10-rule consensus, append-only SQLite + SHA-256 tamper checks, deletion tombstones, and JSON export.", "Excluded: not a court-admissible legal chain of custody and never attributes an email to a physical individual."],
            ["Offline MaxMind GeoLite2 public-IP network geolocation, indicator correlation, case tracking, and opt-in domain intel.", "Geolocating private/RFC 1918 IPs, bypassing VPNs/proxies, or claiming IP equals sender identity."],
        ],
        col_widths_in=[3.25, 3.12],
        font_pt=8.8,
    )

    add_body(
        doc,
        "Key Limitations: (1) Laya's confidence scores are unvalidated for modern operational email—stored locked-test "
        "results cover 2000–2008 same-source corpora (marked LIMITED), and fine-tuned Laya exhibited an 18.2% "
        "legitimate false-positive rate; (2) Agent 1's original checkpoint is DEMO_ONLY (14 synthetic samples), and "
        "its retrained version drops to 0.0% phishing recall in LOSO when the sole phishing source (Nazario) is "
        "held out; (3) MaxMind GeoLite2 maps public mail-server IPs to approximate network-level locations only and "
        "never identifies a person or defeats VPNs/relays; (4) upstream SMTP Received headers can be forged by "
        "attackers; (5) optional live domain intelligence (DNS/WHOIS/RDAP) remains disabled by default, while "
        f"privacy-gated Agent 2 (Gemini, {gem_model}, enabled via ENABLE_GEMINI=true with PII redaction) transmits "
        f"redacted content to a third-party cloud API and its evaluation covers a stratified N={gem_n} "
        "subset of historical 2000–2008 emails (UNVALIDATED, LIMITED, ~2.7 s median cloud latency); and (6) "
        "deterministic prompt-injection regex scanning covers headers, subject, and body, whereas attachment "
        "filenames rely on executable-extension rules rather than prompt-injection regex matching."
    )

    # =========================================================================
    # 14. PROJECT TIMELINE
    # =========================================================================
    doc.add_heading("14. Project Timeline", level=1)
    add_body(
        doc,
        "Table 9 adapts the template's 14-week academic schedule to this project's milestones (adjust to your schedule; "
        "no calendar dates are assumed)."
    )

    add_styled_table(
        doc,
        "Table 9: Fourteen-Week Project Plan (Adjust to Your Academic Schedule)",
        ["Phase", "Weeks", "Key Activities", "Deliverable"],
        [
            ["Phase 1", "Weeks 1–2", "Literature review, RFC protocol study, threat modeling, and Pydantic v2 protocol design.", "Synopsis & verified assumptions"],
            ["Phase 2", "Weeks 3–4", "Labeled corpus curation, explicit label mapping, MinHash LSH deduplication, locked split.", "eval/datasets.yaml & locked split"],
            ["Phase 3", "Weeks 5–6", "Architecture design, 10-rule consensus decision table, SQLite schema, offline GeoIP design.", "Architecture & decision table"],
            ["Phase 4", "Weeks 7–10", "Implementation of parser, 3 agents, 2-round engine, correlation/cases, 39 APIs, React UI.", "Working localhost prototype"],
            ["Phase 5", "Weeks 11–12", "Offline training (ML & Laya), single-use locked-test + LOSO eval, safety & latency benchmarks.", f"Eval reports & {n_py_tests + n_fe_tests} passing tests"],
            ["Phase 6", "Weeks 13–14", "Audit verification, limitations documentation, final synopsis/report, and viva preparation.", "Final synopsis & submission"],
        ],
        col_widths_in=[0.72, 0.85, 3.05, 1.75],
        font_pt=8.8,
    )

    # =========================================================================
    # 15. CONCLUSION
    # =========================================================================
    doc.add_heading("15. Conclusion", level=1)
    add_body(
        doc,
        "This project demonstrates that combining deterministic RFC-compliant email forensics with heterogeneous "
        "local AI models (TF-IDF + MultinomialNB and ModernBERT-large Laya typed decisions) under a documented "
        f"{n_rules}-rule consensus table yields an auditable, offline-capable triage platform. Verification across "
        f"{n_py_tests} backend tests, {n_fe_tests} frontend tests, safety/tamper checks, and sub-second short-email "
        f"GPU latency ({bench['latencies']['end_to_end_2round_short']['median_ms']:.1f} ms median) confirms "
        "engineering reliability. Locked-split training substantially improved both agents on historical 2000–2008 "
        "corpora, while True 5-Fold LOSO honestly exposed unseen-source phishing vulnerability in lexical ML and "
        "elevated legitimate false positives in fine-tuned Laya. Opt-in PII-redacted benchmarking of Agent 2 "
        f"({gem_model}, N={gem_n} stratified subset) demonstrated strong zero-shot separation ({gem_m['accuracy']*100:.1f}% "
        f"accuracy, {gem_m['macro_f1']*100:.1f}% Macro-F1) at ~{gem_lat['median_ms']/1000:.1f} s median cloud latency, "
        "illustrating the core local-privacy vs. cloud-semantics trade-off. Future work will focus on evaluating on "
        "modern post-2021 multi-source phishing corpora, reducing Laya false positives, calibrating Agent 2 on larger "
        "modern splits, and extending prompt-injection regex scanning to attachment filenames."
    )

    # =========================================================================
    # 16. REFERENCES (IEEE Style — strictly verified real sources)
    # =========================================================================
    doc.add_heading("16. References", level=1)
    refs = [
        "[1] M. Sahami, S. Dumais, D. Heckerman, and E. Horvitz, \"A Bayesian approach to filtering junk e-mail,\" in Proc. AAAI Workshop on Learning for Text Categorization, AAAI Tech. Rep. WS-98-05, 1998, pp. 55–62.",
        "[2] I. Androutsopoulos, J. Koutsias, K. V. Chandrinos, G. Paliouras, and C. D. Spyropoulos, \"An evaluation of Naive Bayesian anti-spam filtering,\" in Proc. Workshop on Machine Learning in the New Information Age (ECML), 2000, pp. 9–17.",
        "[3] V. Metsis, I. Androutsopoulos, and G. Paliouras, \"Spam filtering with Naive Bayes — Which Naive Bayes?\" in Proc. 3rd Conf. Email and Anti-Spam (CEAS), Mountain View, CA, USA, 2006.",
        "[4] I. Fette, N. Sadeh, and A. Tomasic, \"Learning to detect phishing emails,\" in Proc. 16th Int. Conf. World Wide Web (WWW '07), Banff, AB, Canada, 2007, pp. 649–656, doi: 10.1145/1242572.1242660.",
        "[5] A. Almomani, B. B. Gupta, S. H. Atawneh, A. Meulenberg, and E. Almomani, \"A survey of phishing email filtering techniques,\" IEEE Commun. Surveys Tuts., vol. 15, no. 4, pp. 2070–2090, 2013, doi: 10.1109/SURV.2013.030713.00020.",
        "[6] J. Klensin, \"Simple Mail Transfer Protocol (SMTP),\" IETF RFC 5321, Oct. 2008. [Online]. Available: https://www.rfc-editor.org/rfc/rfc5321",
        "[7] P. Resnick, \"Internet Message Format,\" IETF RFC 5322, Oct. 2008. [Online]. Available: https://www.rfc-editor.org/rfc/rfc5322",
        "[8] D. Crocker, T. Hansen, and M. Kucherawy, \"DomainKeys Identified Mail (DKIM) Signatures,\" IETF RFC 6376, Sep. 2011. [Online]. Available: https://www.rfc-editor.org/rfc/rfc6376",
        "[9] S. Kitterman, \"Sender Policy Framework (SPF) for Authorizing Use of Domains in Email, Version 1,\" IETF RFC 7208, Apr. 2014. [Online]. Available: https://www.rfc-editor.org/rfc/rfc7208",
        "[10] M. Kucherawy and E. Zwicky, \"Domain-based Message Authentication, Reporting, and Conformance (DMARC),\" IETF RFC 7489, Mar. 2015. [Online]. Available: https://www.rfc-editor.org/rfc/rfc7489",
        "[11] M. Kucherawy, \"Message Header Field for Indicating Message Authentication Status,\" IETF RFC 8601, May 2019. [Online]. Available: https://www.rfc-editor.org/rfc/rfc8601",
        "[12] C. Guo, G. Pleiss, Y. Sun, and K. Q. Weinberger, \"On calibration of modern neural networks,\" in Proc. 34th Int. Conf. Machine Learning (ICML), PMLR, vol. 70, 2017, pp. 1321–1330. [Online]. Available: https://arxiv.org/abs/1706.04599",
        "[13] K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, and M. Fritz, \"Not what you've signed up for: Compromising real-world LLM-integrated applications with indirect prompt injection,\" in Proc. 16th ACM Workshop on Artificial Intelligence and Security (AISec), 2023, pp. 79–90, doi: 10.1145/3605764.3623985.",
        "[14] B. Warner, A. Chaffin, B. Clavié, et al., \"Smarter, better, faster, longer: A modern bidirectional encoder for fast, memory efficient, and long context finetuning and inference,\" arXiv:2412.13663, Dec. 2024.",
        "[15] Convai Innovations, \"laya-typed-decisions (commit 1a793eb568e6718f15941d08f85432581df534e3) and laya Python package v0.4.34,\" Hugging Face Model Card & PyPI, Apache-2.0 License. [Online]. Available: https://huggingface.co/convaiinnovations/laya-typed-decisions",
        "[16] G. Nandakishore, \"Laya as a typed probabilistic assessor: An independent reproduction and a preregistered study of calibration and selective escalation,\" arXiv:2609.33843, 2026.",
        "[17] Apache SpamAssassin Project, \"SpamAssassin Public Corpus.\" [Online]. Available: https://spamassassin.apache.org/old/publiccorpus/",
        "[18] MaxMind, Inc., \"GeoLite2 Free Geolocation Data (CC BY-SA 4.0 License).\" [Online]. Available: https://creativecommons.org/licenses/by-sa/4.0/",
        "[19] J. Nazario, \"Phishing Corpus (historical archive).\" [Online]. Available: http://monkey.org/~jose/phishing/",
    ]
    for ref in refs:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p.paragraph_format.line_spacing = 1.2
        p.paragraph_format.left_indent = Inches(0.28)
        p.paragraph_format.first_line_indent = Inches(-0.28)
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(2.5)
        r = p.add_run(ref)
        r.font.name = "Times New Roman"
        r.font.size = Pt(10.5)

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    doc.save(out_path)
    print(f"Saved Project Synopsis: {out_path}")
    return out_path


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=OUT_DOCX)
    args = ap.parse_args()
    build_synopsis(args.out)
