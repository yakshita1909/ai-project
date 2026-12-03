"""Phase 3 Automated Verification for Project Synopsis (.docx).

Verifies:
1. Heading order matches docs/report/Project_Synopsis_Format.docx (16 numbered sections).
2. Sequential Table (1..N) and Figure (1..M) captions, plus every Table & Figure cited in prose.
3. Abstract word count strictly between 150 and 300 words.
4. Only the 4 permitted bracketed title-page placeholders remain.
5. Cross-check of core quantitative metrics against docs/report/numbers.json.
6. Privacy, banned-claims, and verbatim-overlap scan against DrishtiAI reference synopsis.
7. Exact PDF rendering via local Microsoft Word COM and exact page count via PyMuPDF (<= 20 A4 pages).
"""
import json
import os
import re
import subprocess
import sys
from typing import Any, Dict, List, Set, Tuple

import docx
import fitz  # PyMuPDF

BASE = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
FORMAT_DOCX = os.path.join(BASE, "docs", "report", "Project_Synopsis_Format.docx")
REF_DOCX = os.path.join(BASE, "docs", "report", "DrishtiAI_Project_Synopsis_Final_Reviewed.docx")
TARGET_DOCX = os.path.join(BASE, "docs", "report", "Email_Threat_Platform_Project_Synopsis.docx")
TARGET_PDF = os.path.join(BASE, "docs", "report", "Email_Threat_Platform_Project_Synopsis.pdf")
NUMBERS_JSON = os.path.join(BASE, "docs", "report", "numbers.json")
VERIFY_OUT = os.path.join(BASE, "docs", "report", "assets", "verification_report.json")

ALLOWED_PLACEHOLDERS = {
    "[ADD ANY OTHER TEAM MEMBERS WITH REGISTRATION NUMBER AND SECTION, OR DELETE THIS LINE]",
    "[DESIGNATION]",
    "[2026–2027, confirm]",
}


def extract_all_text(doc: docx.Document) -> str:
    parts = [p.text for p in doc.paragraphs if p.text.strip()]
    for t in doc.tables:
        for r in t.rows:
            for c in r.cells:
                if c.text.strip():
                    parts.append(c.text.strip())
    return "\n".join(parts)


def render_pdf_with_word(docx_path: str, pdf_path: str) -> Tuple[bool, str]:
    abs_docx = os.path.abspath(docx_path)
    abs_pdf = os.path.abspath(pdf_path)
    if os.path.exists(abs_pdf):
        os.remove(abs_pdf)

    ps_script = (
        "$ErrorActionPreference = 'Stop'; "
        "$word = New-Object -ComObject Word.Application; "
        "$word.Visible = $false; "
        "$word.DisplayAlerts = 0; "
        "try { "
        f"  $doc = $word.Documents.Open('{abs_docx}', $false, $true); "
        f"  $doc.SaveAs([ref]'{abs_pdf}', [ref]17); "
        "  $doc.Close($false); "
        "} finally { "
        "  $word.Quit(); "
        "  [System.Runtime.Interopservices.Marshal]::ReleaseComObject($word) | Out-Null; "
        "}"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps_script],
        capture_output=True,
        text=True,
        timeout=90,
    )
    if proc.returncode == 0 and os.path.isfile(abs_pdf):
        return True, "Rendered via local Microsoft Word COM"
    return False, f"Word COM failed (rc={proc.returncode}): {proc.stderr.strip()}"


def check_ngram_overlap(target_text: str, ref_text: str, n: int = 10) -> List[str]:
    boilerplate = {
        "submitted in partial fulfillment of the requirements for the degree of",
        "lovely professional university cse artificial intelligence machine learning project synopsis",
        "adjust the timeline to your academic schedule",
    }
    def norm_words(s: str) -> List[str]:
        return re.findall(r"[a-z0-9]+", s.lower())

    ref_words = norm_words(ref_text)
    ref_grams: Set[Tuple[str, ...]] = {
        tuple(ref_words[i : i + n]) for i in range(max(0, len(ref_words) - n + 1))
    }
    tgt_words = norm_words(target_text)
    overlaps: List[str] = []
    for i in range(max(0, len(tgt_words) - n + 1)):
        g = tuple(tgt_words[i : i + n])
        if g in ref_grams:
            phrase = " ".join(g)
            if not any(bp in phrase or phrase in bp for bp in boilerplate):
                overlaps.append(phrase)
    return sorted(set(overlaps))


def verify(target_docx: str = TARGET_DOCX, target_pdf: str = TARGET_PDF) -> Dict[str, Any]:
    fmt_doc = docx.Document(FORMAT_DOCX)
    ref_doc = docx.Document(REF_DOCX)
    doc = docx.Document(target_docx)
    nums = json.load(open(NUMBERS_JSON, encoding="utf-8"))

    # 1. Heading order check against template
    expected_h1 = [
        p.text.strip()
        for p in fmt_doc.paragraphs
        if p.style.name == "Heading 1" and re.match(r"^\d+\.\s", p.text.strip())
    ]
    actual_h1 = [
        p.text.strip()
        for p in doc.paragraphs
        if p.style.name == "Heading 1" and re.match(r"^\d+\.\s", p.text.strip())
    ]
    headings_match = (expected_h1 == actual_h1)

    # 2. Captions & sequential numbering + body citations
    body_paras = [p.text.strip() for p in doc.paragraphs if p.text.strip()]
    table_caps = [t for t in body_paras if re.match(r"^Table\s+\d+:", t)]
    fig_caps = [t for t in body_paras if re.match(r"^Figure\s+\d+:", t)]

    table_nums = [int(re.match(r"^Table\s+(\d+):", t).group(1)) for t in table_caps]
    fig_nums = [int(re.match(r"^Figure\s+(\d+):", t).group(1)) for t in fig_caps]
    tables_seq_ok = (table_nums == list(range(1, len(doc.tables) + 1)))
    figs_seq_ok = (fig_nums == list(range(1, len(doc.inline_shapes) + 1)))

    non_caption_text = "\n".join(
        t for t in body_paras if not re.match(r"^(Table|Figure)\s+\d+:", t)
    )
    uncited_tables = [n for n in table_nums if not re.search(rf"\bTable\s+{n}\b", non_caption_text)]
    uncited_figs = [n for n in fig_nums if not re.search(rf"\bFigure(?:s)?\s+(?:[0-9\s,and–-]*\b)?{n}\b", non_caption_text)]

    # 3. Abstract word count
    abstract_words = 0
    for idx, p in enumerate(doc.paragraphs):
        if p.style.name == "Heading 1" and p.text.strip().startswith("2. Abstract"):
            for nxt in doc.paragraphs[idx + 1 :]:
                if nxt.style.name == "Heading 1":
                    break
                if nxt.text.strip():
                    abstract_words += len(nxt.text.strip().split())
            break
    abstract_ok = 150 <= abstract_words <= 300

    # 4. Placeholder check (ignore IEEE citations like [1], [12] and defanged dots [.])
    full_text = extract_all_text(doc)
    raw_brackets = re.findall(r"\[[^\]]+\]", full_text)
    unexpected_placeholders = []
    for b in raw_brackets:
        if b in ALLOWED_PLACEHOLDERS:
            continue
        if re.match(r"^\[\d+\]$", b):  # IEEE citation
            continue
        if b in {"[.]", "[@]", "[Online]"}:  # Defanged indicator or IEEE tag
            continue
        if re.match(r"^\[[0-9.]+,\s*[0-9.]+\]$", b):  # 95% CI interval
            continue
        unexpected_placeholders.append(b)
    present_allowed = sorted(set(b for b in raw_brackets if b in ALLOWED_PLACEHOLDERS))

    # 5. Cross-check key numbers against numbers.json
    key_checks = {
        "locked_test_count_918": str(nums["dataset_and_split"]["locked_test_count"]["value"]) in full_text,
        "backend_tests_138": str(nums["tests"]["backend_pytest"]["passed"]) in full_text,
        "frontend_tests_39": str(nums["tests"]["frontend_vitest"]["passed"]) in full_text,
        "api_routes_39": str(nums["project_architecture"]["api_route_count"]["value"]) in full_text,
        "consensus_rules_10": str(nums["project_architecture"]["consensus_rule_count"]["value"]) in full_text,
        "trained_ml_acc_96.1": f"{nums['trained_evaluation']['ml']['value']['accuracy']*100:.1f}%" in full_text,
        "trained_laya_acc_79.2": f"{nums['trained_evaluation']['laya']['value']['accuracy']*100:.1f}%" in full_text,
        "e2e_short_median": f"{nums['benchmark']['value']['latencies']['end_to_end_2round_short']['median_ms']:.1f}" in full_text,
        "laya_params_421": "421,293,827" in full_text,
        "gemini_acc_94.0": f"{nums['trained_evaluation']['agent2_gemini']['value']['agent']['metrics']['accuracy']*100:.1f}%" in full_text,
        "gemini_model": nums["trained_evaluation"]["agent2_gemini"]["value"]["agent"]["model_name"] in full_text,
    }

    # 6. Privacy, banned claims & reference overlap scan
    emails_found = re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", full_text)
    non_synthetic_emails = [
        e for e in emails_found
        if not any(e.lower().endswith(dom) for dom in ("example.com", "example.net", "example.org"))
    ]
    username_leak = bool(re.search(r"Gbn84|C:\\Users\\", full_text, re.IGNORECASE))
    key_leak = bool(re.search(r"AIza[0-9A-Za-z_-]{20,}|sk-[A-Za-z0-9]{20,}", full_text))

    # Check that sensitive phrases only appear in negated / disclaimer contexts
    banned_unnegated: List[str] = []
    for phrase in ("court-admissible", "production-grade", "person was identified"):
        for m in re.finditer(phrase, full_text, re.IGNORECASE):
            ctx = full_text[max(0, m.start() - 60) : min(len(full_text), m.end() + 60)].lower()
            if not any(neg in ctx for neg in ("not ", "never ", "neither ", "outside scope", "excluded", "no ", "non-")):
                banned_unnegated.append(f"{phrase}: ...{ctx}...")

    ref_overlaps = check_ngram_overlap(full_text, extract_all_text(ref_doc), n=10)

    # 7. Render to PDF via Microsoft Word & count exact pages
    pdf_ok, pdf_msg = render_pdf_with_word(target_docx, target_pdf)
    page_count = None
    if pdf_ok:
        pdf_doc = fitz.open(target_pdf)
        page_count = pdf_doc.page_count
        pdf_doc.close()

    report = {
        "headings_match_template": headings_match,
        "expected_h1_count": len(expected_h1),
        "actual_h1_count": len(actual_h1),
        "tables_count": len(doc.tables),
        "tables_sequential_ok": tables_seq_ok,
        "uncited_tables": uncited_tables,
        "figures_count": len(doc.inline_shapes),
        "figures_sequential_ok": figs_seq_ok,
        "uncited_figures": uncited_figs,
        "abstract_word_count": abstract_words,
        "abstract_range_ok": abstract_ok,
        "allowed_placeholders_present": present_allowed,
        "unexpected_placeholders": unexpected_placeholders,
        "numbers_cross_check": key_checks,
        "all_numbers_matched": all(key_checks.values()),
        "privacy_scan": {
            "non_synthetic_emails": non_synthetic_emails,
            "username_leak": username_leak,
            "api_key_leak": key_leak,
            "banned_unnegated_claims": banned_unnegated,
        },
        "reference_verbatim_10gram_overlaps": ref_overlaps,
        "pdf_render_ok": pdf_ok,
        "pdf_render_note": pdf_msg,
        "exact_page_count": page_count,
        "page_limit_ok": (page_count is not None and page_count <= 20),
    }

    with open(VERIFY_OUT, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("=== SYNOPSIS VERIFICATION REPORT ===")
    print(f"  16 Template Headings Match:  {headings_match} ({len(actual_h1)}/{len(expected_h1)})")
    print(f"  Tables ({len(doc.tables)}): sequential={tables_seq_ok}, uncited={uncited_tables}")
    print(f"  Figures ({len(doc.inline_shapes)}): sequential={figs_seq_ok}, uncited={uncited_figs}")
    print(f"  Abstract Words:              {abstract_words} (150-300 ok={abstract_ok})")
    print(f"  Allowed Placeholders:        {present_allowed}")
    print(f"  Unexpected Placeholders:     {unexpected_placeholders}")
    print(f"  Numbers Cross-Check:         {report['all_numbers_matched']} ({[k for k, v in key_checks.items() if not v]})")
    print(f"  Privacy Leaks:               emails={non_synthetic_emails}, user={username_leak}, key={key_leak}, claims={banned_unnegated}")
    print(f"  Reference 10-gram Overlaps:  {len(ref_overlaps)}")
    print(f"  Word PDF Render & Pages:     ok={pdf_ok}, pages={page_count} (<=20 ok={report['page_limit_ok']})")
    if not pdf_ok:
        print(f"  PDF Note: {pdf_msg}")
    return report


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--docx", default=TARGET_DOCX)
    ap.add_argument("--pdf", default=TARGET_PDF)
    args = ap.parse_args()
    verify(args.docx, args.pdf)
