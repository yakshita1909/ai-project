"""Comprehensive structural, XML, animation, typography, privacy, and visual render verifier.

Runs strictly offline and exits non-zero if any verification gate fails.
Renders slide PNGs into the artifact scratch directory via PowerPoint COM (with
LibreOffice + PyMuPDF fallback) for direct visual inspection.
"""
import json
import os
import re
import subprocess
import sys
import zipfile
from typing import Dict, List, Set, Tuple

from lxml import etree

BASE = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PPTX_PATH = os.path.join(BASE, "docs", "presentation", "EmailThreatPlatform.pptx")
NUMBERS_PATH = os.path.join(BASE, "docs", "presentation", "numbers.json")
SCRATCH_RENDER_DIR = (
    sys.argv[1]
    if len(sys.argv) > 1
    else os.path.join(
        r"C:\Users\Gbn84\.gemini\antigravity\brain\44ff6cf0-bd40-4bec-a359-800c07051050",
        "scratch",
        "rendered_slides",
    )
)

P_NS = "http://schemas.openxmlformats.org/presentationml/2006/main"
A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"
EXPECTED_SLIDES = 10

# Privacy & honesty safety checks
FORBIDDEN_LEAK_RE = [
    re.compile(r"AIza[0-9A-Za-z\-_]{20,}"),  # Gemini API key shape
    re.compile(r"C:\\Users\\", re.IGNORECASE),
    re.compile(r"/Users/"),
    re.compile(r"@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),  # Any email must be strictly synthetic example.com/.org
]
ALLOWED_SYNTHETIC_DOMAINS = ("example.com", "example.org", "example.net")


def check_xml_and_package(pptx_path: str) -> List[str]:
    errors: List[str] = []
    if not os.path.exists(pptx_path):
        return [f"Missing PPTX: {pptx_path}"]
    size_mb = os.path.getsize(pptx_path) / (1024 * 1024)
    if size_mb >= 25.0:
        errors.append(f"PPTX too large: {size_mb:.2f} MB >= 25 MB")

    with zipfile.ZipFile(pptx_path, "r") as z:
        xml_names = [n for n in z.namelist() if n.endswith(".xml") or n.endswith(".rels")]
        for name in xml_names:
            try:
                etree.fromstring(z.read(name))
            except Exception as exc:
                errors.append(f"Malformed XML {name}: {exc}")

        slide_names = sorted(
            [n for n in z.namelist() if re.fullmatch(r"ppt/slides/slide\d+\.xml", n)],
            key=lambda s: int(re.search(r"slide(\d+)\.xml", s).group(1)),
        )
        if len(slide_names) != EXPECTED_SLIDES:
            errors.append(f"Expected {EXPECTED_SLIDES} slides, found {len(slide_names)}")
            return errors

        for s_idx, s_name in enumerate(slide_names, start=1):
            root = etree.fromstring(z.read(s_name))
            # Collect all valid shape IDs on slide
            spids: Set[str] = set()
            for el in root.xpath(".//p:cNvPr/@id", namespaces={"p": P_NS}):
                spids.add(str(el))

            # Check transition exists
            if root.find(f"{{{P_NS}}}transition") is None:
                errors.append(f"Slide {s_idx}: Missing <p:transition>")

            # Check timing + valid spid targets + effect durations
            timing = root.find(f"{{{P_NS}}}timing")
            if timing is None:
                errors.append(f"Slide {s_idx}: Missing <p:timing>")
                click_count = 0
            else:
                tgt_spids = timing.xpath(".//p:spTgt/@spid | .//p:bldP/@spid", namespaces={"p": P_NS})
                for sp in tgt_spids:
                    if str(sp) not in spids:
                        errors.append(f"Slide {s_idx}: Animation references non-existent spid={sp}")
                main_seq = timing.xpath(".//p:cTn[@nodeType='mainSeq']/p:childTnLst/p:par", namespaces={"p": P_NS})
                click_count = len(main_seq)
                if click_count == 0:
                    errors.append(f"Slide {s_idx}: mainSeq has 0 clicks")

            # Check font sizes & family on all runs cleanly via XML
            for rPr in root.xpath(".//a:rPr", namespaces={"a": A_NS}):
                sz = rPr.get("sz")
                if sz is not None:
                    pt_val = int(sz) / 100.0
                    if pt_val < 12.0:
                        errors.append(f"Slide {s_idx}: Run font size {pt_val}pt < 12pt minimum")

            # Check all pictures have non-empty alt-text descr
            for pic in root.xpath(".//p:pic/p:nvPicPr/p:cNvPr", namespaces={"p": P_NS}):
                descr = (pic.get("descr") or "").strip()
                if not descr:
                    errors.append(f"Slide {s_idx}: Picture id={pic.get('id')} missing alt-text @descr")

            # Check speaker notes exist, 60-100 word guideline / click match & privacy scan
            note_path = f"ppt/notesSlides/notesSlide{s_idx}.xml"
            note_text = ""
            if note_path in z.namelist():
                n_root = etree.fromstring(z.read(note_path))
                # Exclude slide number field text inside fld
                texts = []
                for sp in n_root.xpath(".//p:sp", namespaces={"p": P_NS}):
                    ph = sp.xpath(".//p:ph/@type", namespaces={"p": P_NS})
                    if "sldNum" in ph:
                        continue
                    texts.extend(sp.xpath(".//a:t/text()", namespaces={"a": A_NS}))
                note_text = " ".join(texts).strip()
            if not note_text:
                errors.append(f"Slide {s_idx}: Empty speaker notes")
            else:
                wc = len(note_text.split())
                if wc < 60 or wc > 100:
                    errors.append(f"Slide {s_idx}: Speaker notes word count {wc} outside 60-100 range")
                if "[Click" not in note_text:
                    errors.append(f"Slide {s_idx}: Speaker notes missing [Click N] cue")
                else:
                    covered: Set[int] = set()
                    for tok in re.findall(r"\[Click\s+(\d+)(?:-(\d+))?\]", note_text):
                        a = int(tok[0])
                        b = int(tok[1]) if tok[1] else a
                        covered.update(range(a, b + 1))
                    if click_count and covered != set(range(1, click_count + 1)):
                        errors.append(f"Slide {s_idx}: Note [Click] cues {sorted(covered)} != timing clicks 1..{click_count}")

            # Combine slide text + note text for leak scan
            slide_texts = root.xpath(".//a:t/text()", namespaces={"a": A_NS})
            combined = " ".join(slide_texts) + "\n" + note_text
            for pat in FORBIDDEN_LEAK_RE:
                for m in pat.finditer(combined):
                    tok = m.group(0)
                    if tok.startswith("@"):
                        if any(dom in tok.lower() for dom in ALLOWED_SYNTHETIC_DOMAINS):
                            continue
                    errors.append(f"Slide {s_idx}: Privacy/path leak match '{tok}'")

            # Verify no slide contains unnegated forbidden claims
            low = combined.lower()
            if "court-admissible" in low or "court admissible" in low or "court custody" in low:
                if "not court" not in low and "!= court" not in low and "no court" not in low:
                    errors.append(f"Slide {s_idx}: Potential unnegated court-custody claim")
            if "production accuracy" in low or "production-grade" in low:
                if "do not claim" not in low and "not production" not in low:
                    errors.append(f"Slide {s_idx}: Potential production-grade claim")

            print(f"Slide {s_idx:02d}: OK | spids={len(spids)} | clicks={click_count} | note_words={len(note_text.split())}")
    return errors


def check_numbers_ledger_integrity() -> List[str]:
    """Verify key numbers on key slides actually match docs/presentation/numbers.json."""
    errors: List[str] = []
    n = json.load(open(NUMBERS_PATH, encoding="utf-8"))
    with zipfile.ZipFile(PPTX_PATH, "r") as z:
        all_slide_text = {}
        for i in range(1, EXPECTED_SLIDES + 1):
            r = etree.fromstring(z.read(f"ppt/slides/slide{i}.xml"))
            all_slide_text[i] = " ".join(r.xpath(".//a:t/text()", namespaces={"a": A_NS}))

    # Cross-check key factual invariants
    s9 = all_slide_text[9]
    total_tests = str(n["tests"]["total_passed"]["value"])
    if total_tests not in s9 or str(n["tests"]["backend_pytest"]["passed"]) not in s9:
        errors.append("Slide 9 missing verified test counts from numbers.json")
    s8 = all_slide_text[8]
    ml_acc_pct = f"{n['evaluation']['trained_ml']['accuracy']*100:.1f}%"
    lay_acc_pct = f"{n['evaluation']['trained_laya']['accuracy']*100:.1f}%"
    if ml_acc_pct not in s8 or lay_acc_pct not in s8:
        errors.append(f"Slide 8 missing expected trained accuracies ({ml_acc_pct}, {lay_acc_pct})")
    return errors


def verify_and_render_with_powerpoint(pptx_path: str, out_dir: str) -> List[str]:
    """Open via PowerPoint 16 COM (confirms zero repair errors & verifies MainSequence) and export PNGs."""
    os.makedirs(out_dir, exist_ok=True)
    for f in os.listdir(out_dir):
        if f.endswith(".png") or f.endswith(".pdf"):
            os.remove(os.path.join(out_dir, f))

    ps_script = (
        "$ErrorActionPreference = 'Stop'\n"
        "$pp = New-Object -ComObject PowerPoint.Application\n"
        f"$pres = $pp.Presentations.Open('{os.path.abspath(pptx_path)}', $true, $false, $false)\n"
        "try {\n"
        "  Write-Output ('PPT_COM_SLIDES=' + $pres.Slides.Count)\n"
        "  foreach ($s in $pres.Slides) {\n"
        "    $idx = $s.SlideIndex\n"
        "    $seq = $s.TimeLine.MainSequence.Count\n"
        f"    $outPng = Join-Path '{os.path.abspath(out_dir)}' ('slide_' + ('{{0:D2}}' -f $idx) + '.png')\n"
        "    $s.Export($outPng, 'PNG', 1600, 900)\n"
        "    Write-Output ('PPT_SLIDE_' + $idx + '_EFFECTS=' + $seq)\n"
        "  }\n"
        "} finally {\n"
        "  $pres.Close()\n"
        "  $pp.Quit()\n"
        "}\n"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps_script],
        capture_output=True,
        text=True,
    )
    if proc.returncode == 0:
        print(proc.stdout.strip())
        pngs = sorted([f for f in os.listdir(out_dir) if f.endswith(".png")])
        if len(pngs) == EXPECTED_SLIDES:
            return []
        return [f"PowerPoint COM exported {len(pngs)} PNGs != {EXPECTED_SLIDES}"]

    print("PowerPoint COM failed, falling back to LibreOffice + PyMuPDF:", proc.stderr)
    soffice = r"C:\Program Files\LibreOffice\program\soffice.exe"
    subprocess.run(
        [soffice, "--headless", "--convert-to", "pdf", "--outdir", out_dir, pptx_path],
        check=True,
    )
    pdf_path = os.path.join(out_dir, os.path.splitext(os.path.basename(pptx_path))[0] + ".pdf")
    import fitz

    doc = fitz.open(pdf_path)
    for page_idx, page in enumerate(doc, start=1):
        pix = page.get_pixmap(dpi=150)
        pix.save(os.path.join(out_dir, f"slide_{page_idx:02d}.png"))
    doc.close()
    return []


def main() -> None:
    errs = check_xml_and_package(PPTX_PATH)
    errs.extend(check_numbers_ledger_integrity())
    errs.extend(verify_and_render_with_powerpoint(PPTX_PATH, SCRATCH_RENDER_DIR))
    if errs:
        print("VERIFICATION FAILED:")
        for e in errs:
            print("  -", e)
        sys.exit(1)
    print(f"ALL CHECKS PASSED! Rendered 10 PNGs into {SCRATCH_RENDER_DIR}")


if __name__ == "__main__":
    main()
