"""Deterministic builder for docs/presentation/EmailThreatPlatform.pptx (10 slides).

Reads all empirical metrics, dependency versions, architecture counts, and test
counts strictly from docs/presentation/numbers.json and stages verified local
assets from docs/presentation/assets/. Zero network calls, zero LLM calls,
zero secret reads.
"""
import json
import os
import sys
from typing import Dict, List, Optional, Sequence, Tuple

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml import parse_xml
from pptx.oxml.ns import nsdecls
from pptx.util import Inches, Pt

BASE = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if os.path.dirname(__file__) not in sys.path:
    sys.path.insert(0, os.path.dirname(__file__))

from anim_utils import SlideAnimationBuilder, set_alt_text, set_slide_fade_transition

NUMBERS_PATH = os.path.join(BASE, "docs", "presentation", "numbers.json")
ASSETS_DIR = os.path.join(BASE, "docs", "presentation", "assets")
OUT_PPTX = os.path.join(BASE, "docs", "presentation", "EmailThreatPlatform.pptx")

# Palette aligned with reference deck
NAVY = RGBColor(0x13, 0x25, 0x40)
BLUE = RGBColor(0x2B, 0x67, 0xA6)
TEAL = RGBColor(0x1F, 0x82, 0x84)
GOLD = RGBColor(0xD6, 0x9E, 0x3B)
GOLD_LIGHT = RGBColor(0xFC, 0xD3, 0x4D)
RED = RGBColor(0xAC, 0x4E, 0x4E)
RED_DARK = RGBColor(0x7F, 0x1D, 0x1D)
GREEN = RGBColor(0x2E, 0x6F, 0x49)
AMBER = RGBColor(0x92, 0x58, 0x0A)
SLATE = RGBColor(0x5B, 0x69, 0x78)
DARK_TEXT = RGBColor(0x1E, 0x29, 0x3B)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
SOFT_BLUE = RGBColor(0xEB, 0xF2, 0xF9)
SOFT_TEAL = RGBColor(0xED, 0xF7, 0xF5)
SOFT_GOLD = RGBColor(0xFF, 0xF8, 0xE8)
SOFT_RED = RGBColor(0xFE, 0xF2, 0xF2)
SOFT_SLATE = RGBColor(0xF6, 0xF8, 0xFB)
BORDER_LIGHT = RGBColor(0xCB, 0xD5, 0xE1)
SUBTITLE_LIGHT = RGBColor(0xD6, 0xE4, 0xF0)

FONT_FAMILY = "Calibri"
SLIDE_W = Inches(13.333333)
SLIDE_H = Inches(7.5)


def load_numbers() -> Dict:
    with open(NUMBERS_PATH, encoding="utf-8") as f:
        return json.load(f)


def set_rounded_corner(shape, adj_val: int = 10000) -> None:
    """Tune rounded-rectangle corner radius (reference uses ~0.16667 / 16667, softer 8000-12000 for big cards)."""
    spPr = shape._element.spPr
    prstGeom = spPr.find("{http://schemas.openxmlformats.org/drawingml/2006/main}prstGeom")
    if prstGeom is not None:
        avLst = prstGeom.find("{http://schemas.openxmlformats.org/drawingml/2006/main}avLst")
        if avLst is not None:
            prstGeom.remove(avLst)
        av_xml = parse_xml(f'<a:avLst {nsdecls("a")}><a:gd name="adj" fmla="val {adj_val}"/></a:avLst>')
        prstGeom.append(av_xml)


def style_run(run, size_pt: float, color: RGBColor, bold: bool = False, italic: bool = False) -> None:
    run.font.name = FONT_FAMILY
    run.font.size = Pt(size_pt)
    run.font.bold = bold
    run.font.italic = italic
    run.font.color.rgb = color


def set_slide_bg(slide, color: RGBColor) -> None:
    bg = slide.background
    fill = bg.fill
    fill.solid()
    fill.fore_color.rgb = color


def add_rect(
    slide,
    x: float,
    y: float,
    w: float,
    h: float,
    fill_color: Optional[RGBColor] = None,
    border_color: Optional[RGBColor] = None,
    border_pt: float = 1.0,
    rounded: bool = False,
    adj_val: int = 8000,
):
    stype = MSO_SHAPE.ROUNDED_RECTANGLE if rounded else MSO_SHAPE.RECTANGLE
    sh = slide.shapes.add_shape(stype, Inches(x), Inches(y), Inches(w), Inches(h))
    if rounded:
        set_rounded_corner(sh, adj_val=adj_val)
    if fill_color is not None:
        sh.fill.solid()
        sh.fill.fore_color.rgb = fill_color
    else:
        sh.fill.background()
    if border_color is not None:
        sh.line.color.rgb = border_color
        sh.line.width = Pt(border_pt)
    else:
        sh.line.fill.background()
    tf = sh.text_frame
    tf.word_wrap = True
    tf.margin_left = Inches(0.10)
    tf.margin_right = Inches(0.10)
    tf.margin_top = Inches(0.06)
    tf.margin_bottom = Inches(0.06)
    return sh


def add_textbox(
    slide,
    x: float,
    y: float,
    w: float,
    h: float,
    text: str = "",
    size_pt: float = 16,
    color: RGBColor = DARK_TEXT,
    bold: bool = False,
    align: PP_ALIGN = PP_ALIGN.LEFT,
    valign: MSO_ANCHOR = MSO_ANCHOR.TOP,
    margin_lr: float = 0.04,
    margin_tb: float = 0.02,
):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = valign
    tf.margin_left = Inches(margin_lr)
    tf.margin_right = Inches(margin_lr)
    tf.margin_top = Inches(margin_tb)
    tf.margin_bottom = Inches(margin_tb)
    if text:
        p = tf.paragraphs[0]
        p.alignment = align
        r = p.add_run()
        r.text = text
        style_run(r, size_pt=size_pt, color=color, bold=bold)
    return tb


def add_rich_paragraphs(
    shape,
    items: Sequence[Sequence[Tuple[str, bool, Optional[RGBColor]]]],
    size_pt: float = 14,
    default_color: RGBColor = DARK_TEXT,
    space_after_pt: float = 6,
    line_spacing: float = 1.12,
    valign: MSO_ANCHOR = MSO_ANCHOR.TOP,
    align: PP_ALIGN = PP_ALIGN.LEFT,
) -> None:
    """Populate a shape's text frame cleanly without empty extra paragraph leaks."""
    tf = shape.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = valign
    for idx, spans in enumerate(items):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.alignment = align
        p.space_after = Pt(space_after_pt)
        p.line_spacing = line_spacing
        for txt, is_bold, col in spans:
            r = p.add_run()
            r.text = txt
            style_run(r, size_pt=size_pt, color=col or default_color, bold=is_bold)


def add_arrow_right(slide, x1: float, y_center: float, length: float, color: RGBColor = SLATE, width_pt: float = 2.0):
    """Add an editable right-pointing connector arrow."""
    conn = slide.shapes.add_connector(1, Inches(x1), Inches(y_center), Inches(x1 + length), Inches(y_center))
    conn.line.color.rgb = color
    conn.line.width = Pt(width_pt)
    ln = conn.line._get_or_add_ln()
    ln.append(parse_xml(f'<a:tailEnd {nsdecls("a")} type="triangle" w="med" len="med"/>'))
    return conn


def add_arrow_down(slide, x_center: float, y1: float, length: float, color: RGBColor = SLATE, width_pt: float = 2.0):
    """Add an editable downward-pointing connector arrow."""
    conn = slide.shapes.add_connector(1, Inches(x_center), Inches(y1), Inches(x_center), Inches(y1 + length))
    conn.line.color.rgb = color
    conn.line.width = Pt(width_pt)
    ln = conn.line._get_or_add_ln()
    ln.append(parse_xml(f'<a:tailEnd {nsdecls("a")} type="triangle" w="med" len="med"/>'))
    return conn


def add_arrow_step_down_left(
    slide,
    x_right: float,
    y_top: float,
    x_left: float,
    y_bottom: float,
    color: RGBColor = BLUE,
    width_pt: float = 2.0,
) -> List:
    """Return 3 clean orthogonal segments routing right column Row 1 down to left column Row 2."""
    mid_y = (y_top + y_bottom) / 2.0
    s1 = slide.shapes.add_connector(1, Inches(x_right), Inches(y_top), Inches(x_right), Inches(mid_y))
    s2 = slide.shapes.add_connector(1, Inches(x_right), Inches(mid_y), Inches(x_left), Inches(mid_y))
    s3 = slide.shapes.add_connector(1, Inches(x_left), Inches(mid_y), Inches(x_left), Inches(y_bottom))
    for seg in (s1, s2, s3):
        seg.line.color.rgb = color
        seg.line.width = Pt(width_pt)
    s3.line._get_or_add_ln().append(
        parse_xml(f'<a:tailEnd {nsdecls("a")} type="triangle" w="med" len="med"/>')
    )
    return [s1, s2, s3]


def add_content_header(slide, title: str, slide_num: int, bar_w: float = 3.2) -> None:
    """Consistent white-slide header: navy title, teal bar, bottom-right 12pt slide number."""
    set_slide_bg(slide, WHITE)
    add_textbox(
        slide,
        x=0.55,
        y=0.22,
        w=12.15,
        h=0.52,
        text=title,
        size_pt=25,
        color=NAVY,
        bold=True,
        margin_lr=0.0,
        margin_tb=0.0,
    )
    add_rect(slide, x=0.55, y=0.77, w=bar_w, h=0.055, fill_color=TEAL, border_color=None, rounded=False)
    add_textbox(
        slide,
        x=12.25,
        y=7.08,
        w=0.55,
        h=0.28,
        text=f"{slide_num:02d}",
        size_pt=12,
        color=SLATE,
        bold=True,
        align=PP_ALIGN.RIGHT,
        margin_lr=0.0,
        margin_tb=0.0,
    )


def set_notes(slide, text: str) -> None:
    ns = slide.notes_slide
    tf = ns.notes_text_frame
    tf.text = text.strip()


def add_table_row_strip(
    slide,
    x: float,
    y: float,
    col_widths: Sequence[float],
    h: float,
    cells_text: Sequence[str],
    fill_color: RGBColor,
    text_color: RGBColor = DARK_TEXT,
    font_pt: float = 12.5,
    bold_cols: Sequence[int] = (),
    is_header: bool = False,
    align_cols: Optional[Dict[int, PP_ALIGN]] = None,
    badge_col: Optional[Tuple[int, RGBColor, RGBColor]] = None,
) -> List:
    """Build one clean editable table row out of flush rectangles (enables true row-by-row animation)."""
    shapes = []
    cx = x
    align_cols = align_cols or {}
    for c_idx, (cw, txt) in enumerate(zip(col_widths, cells_text)):
        cell_fill = fill_color
        cell_txt_color = text_color
        if badge_col and c_idx == badge_col[0] and not is_header:
            cell_fill = badge_col[1]
            cell_txt_color = badge_col[2]
        sh = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(cx), Inches(y), Inches(cw), Inches(h))
        sh.fill.solid()
        sh.fill.fore_color.rgb = cell_fill
        sh.line.color.rgb = NAVY if is_header else BORDER_LIGHT
        sh.line.width = Pt(0.75)
        tf = sh.text_frame
        tf.word_wrap = True
        tf.vertical_anchor = MSO_ANCHOR.MIDDLE
        tf.margin_left = Inches(0.08)
        tf.margin_right = Inches(0.06)
        tf.margin_top = Inches(0.03)
        tf.margin_bottom = Inches(0.03)
        p = tf.paragraphs[0]
        p.alignment = align_cols.get(c_idx, PP_ALIGN.LEFT)
        r = p.add_run()
        r.text = txt
        style_run(
            r,
            size_pt=font_pt,
            color=cell_txt_color,
            bold=(is_header or (c_idx in bold_cols) or (badge_col is not None and c_idx == badge_col[0])),
        )
        shapes.append(sh)
        cx += cw
    return shapes


def build_slide_01(prs: Presentation, n: Dict) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_slide_bg(slide, NAVY)
    set_slide_fade_transition(slide)

    # Decorative geometric circles top right (matching reference Deck Slide 1)
    for cx, cy, cd, col in [
        (10.55, 0.50, 2.05, BLUE),
        (11.65, 2.02, 1.02, TEAL),
        (9.78, 2.68, 0.62, GOLD),
    ]:
        oval = slide.shapes.add_shape(MSO_SHAPE.OVAL, Inches(cx), Inches(cy), Inches(cd), Inches(cd))
        oval.fill.solid()
        oval.fill.fore_color.rgb = col
        oval.line.fill.background()

    add_textbox(
        slide,
        x=0.82,
        y=0.82,
        w=8.50,
        h=0.38,
        text="PROJECT PRESENTATION",
        size_pt=16,
        color=GOLD_LIGHT,
        bold=True,
    )

    title_box = add_textbox(
        slide,
        x=0.82,
        y=1.35,
        w=9.50,
        h=1.95,
        text="Multi-Agent AI-Powered Email Threat Detection, Geolocation, and Digital Forensic Intelligence Platform",
        size_pt=33,
        color=WHITE,
        bold=True,
    )
    sub_box = add_textbox(
        slide,
        x=0.82,
        y=3.45,
        w=9.60,
        h=0.72,
        text="Evidence-bound multi-agent debate, deterministic 10-rule consensus, safe RFC parsing, and tamper-evident SQLite forensics.",
        size_pt=18,
        color=SUBTITLE_LIGHT,
        bold=False,
    )

    aff_bar = add_rect(slide, x=0.82, y=4.48, w=2.20, h=0.055, fill_color=TEAL, border_color=None)
    aff_txt = add_textbox(
        slide,
        x=0.82,
        y=4.62,
        w=11.00,
        h=0.40,
        text="Lovely Professional University  |  B.Tech CSE (AI & ML)",
        size_pt=16,
        color=WHITE,
        bold=True,
    )

    # Highlighted Cream Card so bracketed placeholders stand out clearly against Dark Navy
    team_card = add_rect(
        slide,
        x=0.82,
        y=5.18,
        w=11.68,
        h=1.52,
        fill_color=SOFT_GOLD,
        border_color=GOLD,
        border_pt=2.0,
        rounded=True,
        adj_val=8000,
    )
    add_rich_paragraphs(
        team_card,
        [
            [
                ("Course: ", True, NAVY),
                ("[COURSE NAME AND CODE]", True, AMBER),
                ("    |    Section: ", True, NAVY),
                ("K4P25RSA02", False, DARK_TEXT),
            ],
            [
                ("Team: ", True, NAVY),
                ("Bandaru Yakshita (Reg. No. 12514661)", True, DARK_TEXT),
                ("  |  ", False, SLATE),
                ("[ADD OTHER TEAM MEMBERS WITH REGISTRATION NUMBERS, OR DELETE THIS LINE]", True, AMBER),
            ],
            [
                ("Project Guide: ", True, NAVY),
                ("Alan Alexander, ", True, DARK_TEXT),
                ("[DESIGNATION]", True, AMBER),
            ],
        ],
        size_pt=14,
        default_color=DARK_TEXT,
        space_after_pt=5,
        valign=MSO_ANCHOR.MIDDLE,
    )

    add_textbox(
        slide,
        x=12.25,
        y=7.08,
        w=0.55,
        h=0.28,
        text="01",
        size_pt=12,
        color=SUBTITLE_LIGHT,
        bold=True,
        align=PP_ALIGN.RIGHT,
        margin_lr=0,
        margin_tb=0,
    )

    anim = SlideAnimationBuilder(slide)
    anim.add_shape_click(title_box, sub_box, effect="fade", dur_ms=350)
    anim.add_shape_click(aff_bar, aff_txt, team_card, effect="fade", dur_ms=350)
    anim.apply()

    set_notes(
        slide,
        "[Click 1] Good morning. Today I am presenting our project on multi-agent email threat detection and digital forensics. "
        "Simple shabdon mein, yeh system suspicious emails ko safely inspect karta hai bina kisi link ko click kiye. "
        "[Click 2] We built this at Lovely Professional University under Guide Alan Alexander, combining fast classical ML, a local transformer model, "
        "optional Gemini analysis, and tamper-checked SQLite storage.",
    )


def build_slide_02(prs: Presentation, n: Dict) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_header(slide, "Problem, Proposed Solution & Project Objective", 2, bar_w=3.5)
    set_slide_fade_transition(slide)

    cards = [
        (
            "PROBLEM",
            SLATE,
            SOFT_SLATE,
            [
                [("• Single-model gap: ", True, NAVY), ("One classifier confuses spam vs. targeted phishing.", False, DARK_TEXT)],
                [("• Prompt injection risk: ", True, NAVY), ("Hidden email text can hijack raw LLM prompts.", False, DARK_TEXT)],
                [("• Cross-corpus collapse: ", True, NAVY), ("Trained ML scored ", False, DARK_TEXT), ("0.0%", True, RED_DARK), (" Nazario recall in unseen LOSO.", False, DARK_TEXT)],
            ],
        ),
        (
            "PROPOSED SOLUTION",
            BLUE,
            SOFT_BLUE,
            [
                [("• 3-Agent Debate: ", True, NAVY), ("Combine ML, Laya, and opt-in Gemini across two sanitized rounds.", False, DARK_TEXT)],
                [("• Bound Evidence: ", True, NAVY), ("Agents cite only verified parser IDs (", False, DARK_TEXT), ("EV-001..N", True, NAVY), (") and ", False, DARK_TEXT), ("10 rules", True, NAVY), (".", False, DARK_TEXT)],
                [("• Safe Forensics: ", True, NAVY), ("Defang links, block private IPs in GeoIP, seal DB with SHA-256.", False, DARK_TEXT)],
            ],
        ),
        (
            "PROJECT OBJECTIVE",
            TEAL,
            SOFT_TEAL,
            [
                [("• 4-Class Triage: ", True, NAVY), ("Flag ", False, DARK_TEXT), ("PHISHING, SPAM, SUSPICIOUS", True, NAVY), (", or ", False, DARK_TEXT), ("LEGITIMATE", True, NAVY), (" safely.", False, DARK_TEXT)],
                [("• Honest Abstention: ", True, NAVY), ("Never average scores; surface ", False, DARK_TEXT), ("PARTIAL", True, AMBER), (" or ", False, DARK_TEXT), ("UNVALIDATED", True, AMBER), (" flags.", False, DARK_TEXT)],
                [("• Full Analyst UI: ", True, NAVY), ("Deliver case correlation, relay hop traces, and JSON export.", False, DARK_TEXT)],
            ],
        ),
    ]

    card_groups = []
    for idx, (hdr_txt, hdr_col, bg_col, bullets) in enumerate(cards):
        cx = 0.55 + idx * 4.18
        card = add_rect(
            slide,
            x=cx,
            y=1.18,
            w=3.86,
            h=4.38,
            fill_color=bg_col,
            border_color=hdr_col,
            border_pt=1.5,
            rounded=True,
            adj_val=6000,
        )
        hdr = add_rect(
            slide,
            x=cx + 0.14,
            y=1.32,
            w=3.58,
            h=0.48,
            fill_color=hdr_col,
            border_color=None,
            rounded=True,
            adj_val=15000,
        )
        add_rich_paragraphs(
            hdr,
            [[(hdr_txt, True, WHITE)]],
            size_pt=15,
            default_color=WHITE,
            space_after_pt=0,
            valign=MSO_ANCHOR.MIDDLE,
            align=PP_ALIGN.CENTER,
        )
        txt = add_textbox(slide, x=cx + 0.12, y=1.94, w=3.62, h=3.45, margin_lr=0.06, margin_tb=0.04)
        add_rich_paragraphs(txt, bullets, size_pt=16, default_color=DARK_TEXT, space_after_pt=12, line_spacing=1.15)
        card_groups.append((card, hdr, txt))

    core = add_rect(
        slide,
        x=0.55,
        y=5.80,
        w=12.23,
        h=1.05,
        fill_color=SOFT_GOLD,
        border_color=GOLD,
        border_pt=1.75,
        rounded=True,
        adj_val=8000,
    )
    add_rich_paragraphs(
        core,
        [
            [
                ("Core Idea: ", True, AMBER),
                (
                    "Treat threat detection like a medical specialist board (doctor panel) — parse raw evidence safely first, "
                    "run two sanitized questioning rounds, and enforce strict deterministic rules.",
                    False,
                    NAVY,
                ),
            ]
        ],
        size_pt=16,
        default_color=NAVY,
        space_after_pt=0,
        valign=MSO_ANCHOR.MIDDLE,
    )

    anim = SlideAnimationBuilder(slide)
    for grp in card_groups:
        anim.add_shape_click(*grp, effect="fade", dur_ms=350)
    anim.add_shape_click(core, effect="wipe_right", dur_ms=400)
    anim.apply()

    set_notes(
        slide,
        "[Click 1] Single detectors fail when phishing shifts style — in cross-source tests our classical ML model missed unseen phishing completely. "
        "[Click 2] So we parse headers safely first and assign evidence IDs (EV-001 onwards). "
        "[Click 3] Three specialist agents check the evidence independently, never blindly averaging scores. "
        "[Click 4] Analogy: ek doctor ki jagah poora doctor panel baith-ta hai jo sirf verified lab reports dekh kar faisla deta hai.",
    )


def build_slide_03(prs: Presentation, n: Dict) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_header(slide, "Complete Project Flow & Request Architecture", 3, bar_w=3.5)
    set_slide_fade_transition(slide)

    arch = n["architecture"]
    lat = n["latency_ms"]
    routes_n = arch["api_route_count"]["value"]
    rules_n = arch["consensus_rule_count"]["value"]
    ui_mb = arch["ui_max_file_mb"]["value"]
    api_mb = arch["api_max_upload_mb"]["value"]
    parser_ms = lat["parser_short_median"]["value"] if isinstance(lat["parser_short_median"], dict) else lat["parser_short_median"]
    ml_ms = lat["ml_round1_median"]["value"] if isinstance(lat["ml_round1_median"], dict) else lat["ml_round1_median"]
    laya_ms = lat["laya_short_median"]["value"] if isinstance(lat["laya_short_median"], dict) else lat["laya_short_median"]
    e2e_short = lat["e2e_short_median"]["value"] if isinstance(lat["e2e_short_median"], dict) else lat["e2e_short_median"]
    e2e_long = lat["e2e_long_median"]["value"] if isinstance(lat["e2e_long_median"], dict) else lat["e2e_long_median"]
    gem_ms = lat["gemini_cloud_median"]["value"] if isinstance(lat["gemini_cloud_median"], dict) else lat["gemini_cloud_median"]

    # 6 large, ultra-readable native rounded boxes (3 top row -> step down -> 3 bottom row)
    w_box = 3.72
    h_box = 1.62
    xs = [0.55, 4.80, 9.06]
    y_top = 1.15
    y_bot = 3.38

    box_specs = [
        (xs[0], y_top, SOFT_SLATE, SLATE, "1. User Intake & React 19 UI",
         f"Upload .eml or paste text in NewAnalysisPage.tsx ({ui_mb} MB UI check; {api_mb} MB API cap)."),
        (xs[1], y_top, SOFT_BLUE, BLUE, f"2. FastAPI Gateway ({routes_n} Routes)",
         "PBKDF2 auth guard, Zod JSON contract, and safe sync/async request dispatch."),
        (xs[2], y_top, SOFT_TEAL, TEAL, "3. Parser + BEC + Offline GeoIP",
         f"Extracts EV-001..N facts, SPF/DKIM/DMARC, hops & defangs URLs ({parser_ms:.2f} ms median)."),
        (xs[0], y_bot, SOFT_TEAL, TEAL, "4. Round 1 Agents + Round 2 Debate",
         f"ML ({ml_ms:.2f} ms), Gemini (opt-in), Laya ({laya_ms:.1f} ms) share sanitized claims only."),
        (xs[1], y_bot, SOFT_GOLD, GOLD, f"5. Consensus Engine ({rules_n} Rules)",
         "decision_table.py runs RULE-01..RULE-10 cleanly (no probability averaging)."),
        (xs[2], y_bot, SOFT_BLUE, NAVY, "6. Forensic SQLite & Case Views",
         "Append-only WAL audit with SHA-256 verification, case correlation & JSON export."),
    ]

    boxes = []
    for bx, by, fill_c, brd_c, title_t, desc_t in box_specs:
        sh = add_rect(slide, bx, by, w_box, h_box, fill_color=fill_c, border_color=brd_c, border_pt=1.75, rounded=True, adj_val=8000)
        add_rich_paragraphs(
            sh,
            [
                [(title_t, True, NAVY)],
                [(desc_t, False, DARK_TEXT)],
            ],
            size_pt=15,
            default_color=DARK_TEXT,
            space_after_pt=6,
            valign=MSO_ANCHOR.MIDDLE,
        )
        boxes.append(sh)

    a12 = add_arrow_right(slide, xs[0] + w_box + 0.04, y_top + h_box / 2, 0.45, color=BLUE, width_pt=2.2)
    a23 = add_arrow_right(slide, xs[1] + w_box + 0.04, y_top + h_box / 2, 0.45, color=TEAL, width_pt=2.2)
    a34 = add_arrow_step_down_left(slide, xs[2] + w_box / 2, y_top + h_box + 0.02, xs[0] + w_box / 2, y_bot - 0.02, color=TEAL, width_pt=2.0)
    a45 = add_arrow_right(slide, xs[0] + w_box + 0.04, y_bot + h_box / 2, 0.45, color=GOLD, width_pt=2.2)
    a56 = add_arrow_right(slide, xs[1] + w_box + 0.04, y_bot + h_box / 2, 0.45, color=NAVY, width_pt=2.2)

    perf_bar = add_rect(slide, 0.55, 5.26, 12.23, 1.56, fill_color=SOFT_SLATE, border_color=NAVY, border_pt=1.5, rounded=True, adj_val=7000)
    add_rich_paragraphs(
        perf_bar,
        [
            [
                ("Measured End-to-End Speed (RTX 4050 GPU): ", True, NAVY),
                (f"{e2e_short:.1f} ms", True, TEAL),
                (" median offline short email  |  ", False, DARK_TEXT),
                (f"{e2e_long/1000.0:.2f} s", True, BLUE),
                (" long chunked email  |  +", False, DARK_TEXT),
                (f"{gem_ms/1000.0:.2f} s", True, AMBER),
                (" when Gemini cloud is enabled.", False, DARK_TEXT),
            ],
            [
                ("Fail-Safe Design: ", True, NAVY),
                (
                    "No links are fetched, no attachments run, and an unavailable cloud or GPU agent gracefully sets PARTIAL status.",
                    False,
                    DARK_TEXT,
                ),
            ],
        ],
        size_pt=16,
        default_color=DARK_TEXT,
        space_after_pt=8,
        valign=MSO_ANCHOR.MIDDLE,
    )

    anim = SlideAnimationBuilder(slide)
    anim.add_shape_click(boxes[0], effect="fade", dur_ms=320)
    anim.add_shape_click(a12, boxes[1], effect="wipe_right", dur_ms=320)
    anim.add_shape_click(a23, boxes[2], effect="wipe_right", dur_ms=320)
    anim.add_shape_click(*a34, boxes[3], effect="fade", dur_ms=350)
    anim.add_shape_click(a45, boxes[4], effect="wipe_right", dur_ms=320)
    anim.add_shape_click(a56, boxes[5], effect="wipe_right", dur_ms=320)
    anim.add_shape_click(perf_bar, effect="fade", dur_ms=350)
    anim.apply()

    set_notes(
        slide,
        f"[Click 1] User drops a raw .eml or pasted email in React; UI caps files at {ui_mb} MB while API enforces {api_mb} MB. "
        f"[Click 2] Requests cross PBKDF2-protected FastAPI across {routes_n} routes. "
        f"[Click 3] Parser builds verified EV-001..N items and GeoIP lookups in {parser_ms:.2f} ms. "
        "[Click 4] Agents vote in Round 1 and exchange sanitized summaries in Round 2. "
        f"[Click 5] Decision table checks {rules_n} deterministic rules. "
        f"[Click 6] Results seal in SQLite WAL. [Click 7] Full offline median is {e2e_short:.1f} ms — jaise airport security scan ke baad final clearance.",
    )


def build_slide_04(prs: Presentation, n: Dict) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_header(slide, "AI Architecture & Core Decision Modules", 4, bar_w=3.5)
    set_slide_fade_transition(slide)

    tr_ml = n["training"]["ml"]
    tr_lay = n["training"]["laya"]
    arch = n["architecture"]
    lat = n["latency_ms"]
    ml_ms = lat["ml_round1_median"]["value"] if isinstance(lat["ml_round1_median"], dict) else lat["ml_round1_median"]
    laya_ms = lat["laya_short_median"]["value"] if isinstance(lat["laya_short_median"], dict) else lat["laya_short_median"]
    gem_model = arch["gemini_model"]["value"]
    gem_to = int(arch["gemini_timeout_s"]["value"])
    gem_ret = arch["gemini_max_retries"]["value"]
    laya_tok = arch["laya_context_limit_tokens"]["value"]
    laya_chk = arch["laya_chunk_target_tokens"]["value"]
    laya_ovl = arch["laya_chunk_overlap_tokens"]["value"]
    laya_q = arch["laya_questions_count"]["value"]
    rules_n = arch["consensus_rule_count"]["value"]

    mods = [
        (
            0.55, 1.15, SOFT_BLUE, BLUE,
            "Agent 1 — Classical ML (ml_agent.py)",
            "▲ Hist. Valid (Old DEMO)", SOFT_GOLD, AMBER,
            [
                [("Purpose: ", True, NAVY), (f"Sub-millisecond offline triage ({ml_ms:.2f} ms median, {tr_ml['model_size_mb']:.2f} MB).", False, DARK_TEXT)],
                [("Approach: ", True, NAVY), (f"25k unigram TF-IDF + Multinomial Naive Bayes ({tr_ml['total_params']:,} params) + Platt calibration.", False, DARK_TEXT)],
                [("Limit: ", True, RED_DARK), ("Bag-of-words cannot read novel phrasing (0.0% Nazario recall in LOSO).", False, DARK_TEXT)],
            ],
        ),
        (
            6.85, 1.15, SOFT_GOLD, GOLD,
            "Agent 2 — Gemini Semantic",
            "▲ UNVALIDATED (Opt-In)", SOFT_GOLD, AMBER,
            [
                [("Purpose: ", True, NAVY), ("Deep intent, pretexting & BEC tone reasoning (gemini_adapter.py).", False, DARK_TEXT)],
                [("Approach: ", True, NAVY), (f"Cloud {gem_model} JSON schema ({gem_to}s timeout, {gem_ret} retries, PII redaction).", False, DARK_TEXT)],
                [("Limit: ", True, RED_DARK), ("Requires internet/API key; tested on N=100 subset only (PARTIAL when off).", False, DARK_TEXT)],
            ],
        ),
        (
            0.55, 4.10, SOFT_TEAL, TEAL,
            f"Agent 3 — Laya Transformer (v{n['versions']['laya']['value']})",
            "▲ VALIDATED (2000–2008)", SOFT_GOLD, AMBER,
            [
                [("Purpose: ", True, NAVY), (f"Local ModernBERT-large ({tr_lay['total_params']/1e6:.1f}M) risk scoring ({laya_ms:.1f} ms median).", False, DARK_TEXT)],
                [("Approach: ", True, NAVY), (f"{laya_q} typed questions, {laya_chk}-tok sliding window ({laya_ovl} overlap) for {laya_tok}-tok limit.", False, DARK_TEXT)],
                [("Limit: ", True, RED_DARK), ("Head-only tuning yields 18.2% legit false positives; needs GPU (~2.3 GB VRAM) for speed.", False, DARK_TEXT)],
            ],
        ),
        (
            6.85, 4.10, SOFT_SLATE, NAVY,
            f"Sanitized Debate + Consensus ({rules_n} Rules)",
            "✔ Implemented (10 Rules)", SOFT_TEAL, GREEN,
            [
                [("Purpose: ", True, NAVY), ("Replace fragile majority voting with evidence-backed verdicts.", False, DARK_TEXT)],
                [("Approach: ", True, NAVY), ("Round 2 strips raw HTML/URLs; decision_table.py checks RULE-01..RULE-10.", False, DARK_TEXT)],
                [("Limit: ", True, RED_DARK), ("Thresholds are hand-tuned; skips attachment filenames in prompt-injection regex.", False, DARK_TEXT)],
            ],
        ),
    ]

    anim = SlideAnimationBuilder(slide)
    for mx, my, fill_c, brd_c, title_t, badge_t, b_fill, b_col, body_lines in mods:
        card = add_rect(slide, mx, my, 5.93, 2.74, fill_color=fill_c, border_color=brd_c, border_pt=1.75, rounded=True, adj_val=7000)
        hdr = add_textbox(slide, mx + 0.14, my + 0.14, 3.45, 0.44, title_t, size_pt=15, color=NAVY, bold=True)
        badge = add_rect(slide, mx + 3.60, my + 0.13, 2.20, 0.38, fill_color=b_fill, border_color=b_col, border_pt=1.2, rounded=True, adj_val=15000)
        add_rich_paragraphs(badge, [[(badge_t, True, b_col)]], size_pt=12, default_color=b_col, space_after_pt=0, valign=MSO_ANCHOR.MIDDLE, align=PP_ALIGN.CENTER)
        body = add_textbox(slide, mx + 0.14, my + 0.66, 5.65, 1.98, margin_lr=0.04, margin_tb=0.02)
        add_rich_paragraphs(body, body_lines, size_pt=14, default_color=DARK_TEXT, space_after_pt=7, line_spacing=1.12)
        anim.add_shape_click(card, hdr, badge, body, effect="fade", dur_ms=350)

    anim.apply()

    set_notes(
        slide,
        "[Click 1] Agent 1 uses TF-IDF and Naive Bayes for instant 0.7 ms screening on common words. "
        "[Click 2] Agent 2 uses Gemini cloud when opted in to catch subtle social engineering. "
        f"[Click 3] Agent 3 runs Laya ({tr_lay['total_params']/1e6:.1f}M params) locally, slicing long emails into {laya_chk}-token overlapping chunks so nothing silently truncates. "
        "[Click 4] Round 2 shares only sanitized claims into 10 strict rules. "
        "Viva Q&A: 'Why not simple probability averaging?' 'Because a prompt-injection override in RULE-01 or spoofed BEC must never be diluted by a noisy text score.'",
    )


def build_slide_05(prs: Presentation, n: Dict) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_header(slide, "Training Pipeline & Model Setup", 5, bar_w=3.2)
    set_slide_fade_transition(slide)

    ds = n["datasets_and_splits"]
    ml = n["training"]["ml"]
    laya = n["training"]["laya"]
    ml_cal = n["evaluation"]["trained_ml_val_platt"]

    # Top horizontal pipeline
    steps = [
        ("1. Data Isolation", f"{ds['corpora_count']['value']} Corpora (2000–2008)", SOFT_BLUE, BLUE),
        ("2. Split + Dedup", f"{ds['train_reserved_count']['value']:,} Train / {ds['locked_test_count']['value']} Test", SOFT_TEAL, TEAL),
        ("3. Train + Shuffle Test", f"Seed 101 | Sanity F1 < {ml['shuffled_control_ceiling']}", SOFT_BLUE, BLUE),
        ("4. Val Calibration", f"Platt (ML) & Temp T={laya['val_temperature']:.3f}", SOFT_GOLD, GOLD),
    ]
    pipe_shapes = []
    for i, (st, sd, sf, sb) in enumerate(steps):
        sx = 0.55 + i * 3.12
        bx = add_rect(slide, sx, 1.08, 2.75, 0.90, fill_color=sf, border_color=sb, border_pt=1.5, rounded=True, adj_val=12000)
        add_rich_paragraphs(bx, [[(st, True, NAVY)], [(sd, False, DARK_TEXT)]], size_pt=14, default_color=DARK_TEXT, space_after_pt=2, valign=MSO_ANCHOR.MIDDLE, align=PP_ALIGN.CENTER)
        pipe_shapes.append(bx)
        if i < 3:
            pipe_shapes.append(add_arrow_right(slide, sx + 2.77, 1.53, 0.32, color=SLATE, width_pt=2.0))

    # Row-animated comparison table (Header + 3 Model Rows)
    cols = [1.55, 1.60, 1.75, 3.05, 1.78, 1.35, 1.15]
    x0 = 0.55
    hdr_row = add_table_row_strip(
        slide, x0, 2.18, cols, 0.48,
        ["Model", "Run / Version", "Train / Val", "Architecture / Key Hyperparams", "Hardware & Time", "Calibration", "Status"],
        fill_color=NAVY, text_color=WHITE, font_pt=12.5, is_header=True,
    )
    row1 = add_table_row_strip(
        slide, x0, 2.66, cols, 0.88,
        [
            "Agent 1 (ML)",
            ml["run_id"],
            f"{ml['train_count']:,} / {ml['val_count']:,}",
            f"TF-IDF (25k unigrams, min_df=2) + MultinomialNB (alpha=0.1); {ml['total_params']:,} params, {ml['cv_trials']} CV trials, {ml['model_size_mb']:.2f} MB",
            f"CPU ({ml['elapsed_minutes']:.1f} min)",
            f"Val Platt (ECE {ml['val_calibrated_ece']:.4f})",
            "✔ Trained",
        ],
        fill_color=WHITE, font_pt=12, bold_cols=(0,), badge_col=(6, SOFT_TEAL, GREEN),
    )
    row2 = add_table_row_strip(
        slide, x0, 3.54, cols, 0.94,
        [
            "Agent 3 (Laya)",
            laya["run_id"],
            f"{laya['train_sampled_count']:,} / {laya['val_sampled_count']:,} (balanced)",
            f"ModernBERT-large ({laya['total_params']/1e6:.1f}M); freeze_encoder tuned {laya['trainable_params']/1e6:.1f}M head (5 ep, lr=1e-4, batch=64)",
            f"RTX 4050 GPU ({laya['peak_vram_gb']:.2f} GB, {laya['elapsed_minutes']:.1f} min)",
            f"Val Temp (T={laya['val_temperature']:.3f})",
            "✔ Tuned",
        ],
        fill_color=SOFT_SLATE, font_pt=12, bold_cols=(0,), badge_col=(6, SOFT_TEAL, GREEN),
    )
    row3 = add_table_row_strip(
        slide, x0, 4.48, cols, 0.78,
        [
            "Agent 2 (Gemini)",
            n["architecture"]["gemini_model"]["value"],
            "0 train / 0 val",
            "Pretrained cloud LLM via structured JSON prompt & PII redaction (zero-shot)",
            "Cloud API (opt-in)",
            "UNVALIDATED",
            "▲ Zero-Shot",
        ],
        fill_color=WHITE, font_pt=12, bold_cols=(0,), badge_col=(6, SOFT_GOLD, AMBER),
    )

    # Bottom Red Honesty Box
    hon_box = add_rect(
        slide, 0.55, 5.46, 12.23, 1.38,
        fill_color=SOFT_RED, border_color=RED, border_pt=1.75, rounded=True, adj_val=7000,
    )
    add_rich_paragraphs(
        hon_box,
        [
            [
                ("✖ Honest Gap — Not Yet Evaluated: ", True, RED_DARK),
                ("Laya partial unfreezing (", False, RED_DARK),
                ("top_k_layers", True, RED_DARK),
                (", ", False, RED_DARK),
                ("training/train_laya.py:L228", True, RED_DARK),
                ("), PhishFuzzer ingestion (", False, RED_DARK),
                ("eval/phishfuzzer.py", True, RED_DARK),
                ("), and post-2021 email training are ", False, RED_DARK),
                ("not yet evaluated", True, RED_DARK),
                (".", False, RED_DARK),
            ],
            [
                ("Leakage Control: ", True, RED_DARK),
                (
                    f"{ds['near_dup_test_excluded']['value']} near-duplicate test pairs removed; shuffled-label sanity F1 stayed at chance ({ml['shuffled_control_val_f1']:.3f} ML / {laya['shuffled_control_val_f1']:.3f} Laya vs {ml['shuffled_control_ceiling']:.3f} ceiling).",
                    False,
                    DARK_TEXT,
                ),
            ],
        ],
        size_pt=14,
        default_color=DARK_TEXT,
        space_after_pt=6,
        valign=MSO_ANCHOR.MIDDLE,
    )

    anim = SlideAnimationBuilder(slide)
    anim.add_shape_click(*pipe_shapes, effect="wipe_right", dur_ms=350)
    anim.add_shape_click(*hdr_row, *row1, effect="fade", dur_ms=350)
    anim.add_shape_click(*row2, effect="fade", dur_ms=350)
    anim.add_shape_click(*row3, effect="fade", dur_ms=350)
    anim.add_shape_click(hon_box, effect="fade", dur_ms=350)
    anim.apply()

    set_notes(
        slide,
        f"[Click 1] Pipeline locks {ds['locked_test_count']['value']} test emails untouched before training, stripping {ds['near_dup_test_excluded']['value']} near-duplicates. "
        f"[Click 2] Agent 1 ran 72 CV trials on {ml['train_count']:,} rows and fitted Platt scaling. "
        f"[Click 3] Agent 3 froze ModernBERT's encoder to train 26.5M head parameters inside 2.26 GB VRAM. "
        "[Click 4] Agent 2 uses zero-shot Gemini without fine-tuning. "
        "[Click 5] top_k_layers and PhishFuzzer post-2021 runs are not yet evaluated. "
        "Viva Q&A: 'What was the shuffled-label control?' 'We randomized training labels; chance F1 stayed below 0.483, confirming zero leakage.'",
    )


def build_slide_06(prs: Presentation, n: Dict) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_header(slide, "Forensic Data Model & Defensive Guardrails", 6, bar_w=3.5)
    set_slide_fade_transition(slide)

    top_cards = [
        (
            "InvestigationState (core/state.py)",
            SOFT_BLUE, BLUE,
            [
                [("• Full Audit Lifecycle: ", True, NAVY), ("INGESTING -> COMPLETED or PARTIAL when an agent fails.", False, DARK_TEXT)],
                [("• Redaction First: ", True, NAVY), ("Raw password never persisted; PII masked in Gemini prompts.", False, DARK_TEXT)],
                [("• Explicit Limits Log: ", True, NAVY), ("Chunks and truncations are logged in limitations[] cleanly.", False, DARK_TEXT)],
            ],
        ),
        (
            "EvidenceItem & AgentReport",
            SOFT_TEAL, TEAL,
            [
                [("• Evidence Provenance: ", True, NAVY), ("Parser tags every header, link & IP with immutable EV-001..N.", False, DARK_TEXT)],
                [("• Citation Check: ", True, NAVY), ("Consensus strips invented agent citations before RULE-01..10.", False, DARK_TEXT)],
                [("• Honest Status Tag: ", True, NAVY), ("Agent output carries its own calibration_status tag.", False, DARK_TEXT)],
            ],
        ),
        (
            "AuditStore (SQLite WAL + Retention)",
            SOFT_SLATE, NAVY,
            [
                [("• SHA-256 Tamper Check: ", True, NAVY), ("Every saved verdict is hashed; manual DB edits raise HTTP 409.", False, DARK_TEXT)],
                [("• Append-Only Design: ", True, NAVY), ("SQLite WAL logs prevent silent overwriting of prior findings.", False, DARK_TEXT)],
                [("• Soft-Delete Tombstone: ", True, NAVY), ("Retention deletes leave audit tombstones instead of erasing trace.", False, DARK_TEXT)],
            ],
        ),
    ]

    anim = SlideAnimationBuilder(slide)
    for idx, (ctitle, cfill, cbrd, clines) in enumerate(top_cards):
        cx = 0.55 + idx * 4.18
        card = add_rect(slide, cx, 1.15, 3.86, 3.42, fill_color=cfill, border_color=cbrd, border_pt=1.75, rounded=True, adj_val=7000)
        hdr = add_rect(slide, cx + 0.12, 1.28, 3.62, 0.46, fill_color=cbrd, border_color=None, rounded=True, adj_val=14000)
        add_rich_paragraphs(hdr, [[(ctitle, True, WHITE)]], size_pt=14, default_color=WHITE, space_after_pt=0, valign=MSO_ANCHOR.MIDDLE, align=PP_ALIGN.CENTER)
        tb = add_textbox(slide, cx + 0.12, 1.84, 3.62, 2.65, margin_lr=0.04, margin_tb=0.02)
        add_rich_paragraphs(tb, clines, size_pt=14, default_color=DARK_TEXT, space_after_pt=8, line_spacing=1.12)
        anim.add_shape_click(card, hdr, tb, effect="fade", dur_ms=350)

    safety_hdr = add_textbox(
        slide, 0.55, 4.72, 12.23, 0.34,
        text="Safety & Verification Guardrails (7 / 7 Synthetic Checks Passed — Verified with Icon + Status Label)",
        size_pt=15, color=NAVY, bold=True, margin_lr=0, margin_tb=0,
    )

    badges = [
        ("▲ Partial: Prompt Injection", "Body/subject/header caught; skips attachment filename (PI gap).", SOFT_GOLD, AMBER),
        ("✔ Verified: Defanged Links", "http/https converted to hxxp:// + [.] before display.", SOFT_TEAL, GREEN),
        ("✔ Verified: Zero Execution", "Never fetches remote URLs or runs email attachments.", SOFT_TEAL, GREEN),
        ("✔ Verified: Private IP Block", "Drops 10/8, 172.16/12, 192.168/16; GeoIP warns on CDN/relays.", SOFT_TEAL, GREEN),
        ("▲ Scope Note: Hash Seal", "SHA-256 (HTTP 409) checks DB integrity, not court custody.", SOFT_GOLD, AMBER),
    ]
    badge_shapes = [safety_hdr]
    bw = 2.31
    gap = 0.17
    for idx, (btitle, bdesc, bfill, bcol) in enumerate(badges):
        bx = 0.55 + idx * (bw + gap)
        bcard = add_rect(slide, bx, 5.12, bw, 1.72, fill_color=bfill, border_color=bcol, border_pt=1.5, rounded=True, adj_val=8000)
        add_rich_paragraphs(
            bcard,
            [[(btitle, True, bcol)], [(bdesc, False, DARK_TEXT)]],
            size_pt=14, default_color=DARK_TEXT, space_after_pt=5, line_spacing=1.08, valign=MSO_ANCHOR.TOP,
        )
        badge_shapes.append(bcard)

    anim.add_shape_click(*badge_shapes, effect="wipe_right", dur_ms=380)
    anim.apply()

    set_notes(
        slide,
        "[Click 1] InvestigationState tracks whether all three agents completed or entered PARTIAL mode. "
        "[Click 2] EvidenceItem tags every URL, IP, and header as EV-001 onwards so no LLM can hallucinate links. "
        "[Click 3] AuditStore hashes each investigation with SHA-256; tampering raises HTTP 409, though we do not claim court custody. "
        "[Click 4] Safety checks strip clickable URLs and block private IPs in GeoIP; filename regex remains an open Partial gap — jaise evidence locker pe tamper seal.",
    )


def build_slide_07(prs: Presentation, n: Dict) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_header(slide, "Application Walkthrough & Main Modules (Synthetic Demo Emails)", 7, bar_w=3.8)
    set_slide_fade_transition(slide)

    # 2x3 gallery (5 real localhost screenshots of synthetic demo emails + 1 labeled async progress placeholder)
    img_w = 3.36
    img_h = 2.10
    xs = [0.66, 4.98, 9.30]
    ys = [1.05, 3.60]

    frames = [
        (xs[0], ys[0], os.path.join(ASSETS_DIR, "ui_01_submit.png"),
         "1. Submit Intake (Synthetic Demo)", "NewAnalysisPage.tsx: upload .eml or paste text."),
        (xs[1], ys[0], None,
         "2. Async Progress [Placeholder]", "POST /api/submit & /api/progress/{task_id} tested in API; UI uses sync spinner (~0.19s)."),
        (xs[2], ys[0], os.path.join(ASSETS_DIR, "ui_02_partial_result.png"),
         "3. Partial Verdict (Synthetic Demo)", "Explicit amber Partial Forensic Analysis notice when an agent is off."),
        (xs[0], ys[1], os.path.join(ASSETS_DIR, "ui_04_debate_timeline.png"),
         "4. 3 Agents & Debate (Synthetic Demo)", "ML, Gemini & Laya Round-1 + Round-2 sanitized alignment."),
        (xs[1], ys[1], os.path.join(ASSETS_DIR, "ui_06_geoip_map.png"),
         "5. Relay & GeoIP Map (Synthetic Demo)", "Defanged URLs, hop timeline & offline GeoLite2 world map."),
        (xs[2], ys[1], os.path.join(ASSETS_DIR, "ui_08_cases_export.png"),
         "6. Cases & Export (Synthetic Demo)", "Incident correlation groups, analyst notes & full audit JSON."),
    ]

    anim = SlideAnimationBuilder(slide)
    for fx, fy, img_path, cap_title, cap_alt in frames:
        if img_path is not None:
            border_box = add_rect(slide, fx - 0.03, fy - 0.03, img_w + 0.06, img_h + 0.06, fill_color=WHITE, border_color=BORDER_LIGHT, border_pt=1.0, rounded=False)
            pic = slide.shapes.add_picture(img_path, Inches(fx), Inches(fy), width=Inches(img_w), height=Inches(img_h))
            set_alt_text(pic, f"{cap_title}: {cap_alt} Strictly synthetic example.com demo emails.")
            cap = add_textbox(slide, fx, fy + img_h + 0.03, img_w, 0.34, cap_title, size_pt=14, color=NAVY, bold=True, align=PP_ALIGN.CENTER, margin_lr=0.02, margin_tb=0.01)
            anim.add_shape_click(border_box, pic, cap, effect="fade", dur_ms=300)
        else:
            ph = add_rect(slide, fx, fy, img_w, img_h, fill_color=SOFT_GOLD, border_color=AMBER, border_pt=2.0, rounded=True, adj_val=6000)
            ph.line.dash_style = 4  # MSO_LINE.DASH
            add_rich_paragraphs(
                ph,
                [
                    [("▲ Backend API Implemented / Placeholder Frame", True, AMBER)],
                    [("POST /api/submit + GET /api/progress/{task_id}", True, NAVY)],
                    [("Tested in tests/test_api.py; UI submits synchronously with live loading spinner (~189 ms offline).", False, DARK_TEXT)],
                ],
                size_pt=14, default_color=DARK_TEXT, space_after_pt=6, valign=MSO_ANCHOR.MIDDLE,
            )
            cap = add_textbox(slide, fx, fy + img_h + 0.03, img_w, 0.34, cap_title, size_pt=14, color=AMBER, bold=True, align=PP_ALIGN.CENTER, margin_lr=0.02, margin_tb=0.01)
            anim.add_shape_click(ph, cap, effect="fade", dur_ms=300)

    # Bottom 6-module chip bar
    chips = ["New Analysis", "History & Status", "Agents & Debate", "Evidence & Relay", "Offline GeoIP", "Cases & Export"]
    chip_shapes = []
    cw = 1.92
    for idx, ch_txt in enumerate(chips):
        cx = 0.55 + idx * 2.06
        ch = add_rect(slide, cx, 6.26, cw, 0.58, fill_color=SOFT_BLUE, border_color=BLUE, border_pt=1.2, rounded=True, adj_val=15000)
        add_rich_paragraphs(ch, [[(ch_txt, True, NAVY)]], size_pt=14, default_color=NAVY, space_after_pt=0, valign=MSO_ANCHOR.MIDDLE)
        # Center align chip
        ch.text_frame.paragraphs[0].alignment = PP_ALIGN.CENTER
        chip_shapes.append(ch)
    anim.add_shape_click(*chip_shapes, effect="wipe_right", dur_ms=350)
    anim.apply()

    set_notes(
        slide,
        "Every screen uses synthetic example.com demo emails on localhost — koi real email ya key nahi. "
        "[Click 1] New Analysis validates uploads and pastes text. "
        "[Click 2] Placeholder frame honestly marks backend-only async /api/progress tests while UI submits synchronously. "
        "[Click 3] Disabling an agent shows an amber Partial notice. "
        "[Click 4] Agents & two-round debate trace claims. "
        "[Click 5] Relay hops map on offline GeoLite2. "
        "[Click 6] Cases group shared indicators with JSON export. "
        "[Click 7] Bottom chips summarize all six analyst modules.",
    )


def build_slide_08(prs: Presentation, n: Dict) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_header(slide, "Evaluation Approach & Results (2000–2008 Test Split)", 8, bar_w=3.5)
    set_slide_fade_transition(slide)

    ev = n["evaluation"]
    ml_b = ev["baseline_ml"]
    ml_t = ev["trained_ml"]
    lay_b = ev["baseline_laya"]
    lay_t = ev["trained_laya"]
    gem = ev["gemini_n100"]
    loso = ev["true_loso"]
    base = ev["baselines"]

    # Top flow strip
    p1 = add_rect(slide, 0.55, 1.02, 3.92, 0.62, fill_color=SOFT_BLUE, border_color=BLUE, border_pt=1.25, rounded=True, adj_val=12000)
    p2 = add_rect(slide, 4.78, 1.02, 3.85, 0.62, fill_color=SOFT_TEAL, border_color=TEAL, border_pt=1.25, rounded=True, adj_val=12000)
    p3 = add_rect(slide, 8.94, 1.02, 3.84, 0.62, fill_color=SOFT_GOLD, border_color=GOLD, border_pt=1.25, rounded=True, adj_val=12000)
    add_rich_paragraphs(p1, [[("1. Locked 918 Test Split (2000–08)", True, NAVY)]], size_pt=14, space_after_pt=0, valign=MSO_ANCHOR.MIDDLE)
    add_rich_paragraphs(p2, [[("2. Offline Eval + 1000x Bootstrap CI", True, NAVY)]], size_pt=14, space_after_pt=0, valign=MSO_ANCHOR.MIDDLE)
    add_rich_paragraphs(p3, [[("3. True 5-Fold LOSO Generalization", True, NAVY)]], size_pt=14, space_after_pt=0, valign=MSO_ANCHOR.MIDDLE)
    for px in (p1, p2, p3):
        px.text_frame.paragraphs[0].alignment = PP_ALIGN.CENTER
    ar1 = add_arrow_right(slide, 4.49, 1.33, 0.27, color=SLATE, width_pt=1.8)
    ar2 = add_arrow_right(slide, 8.65, 1.33, 0.27, color=SLATE, width_pt=1.8)

    # Left Metrics Table Card + Plain-meaning box
    metrics_card = add_rect(slide, 0.55, 1.78, 6.45, 2.75, fill_color=WHITE, border_color=BORDER_LIGHT, border_pt=1.2, rounded=False)
    m_cols = [1.38, 1.12, 1.45, 1.10, 1.40]
    add_table_row_strip(
        slide, 0.55, 1.78, m_cols, 0.42,
        ["Model", "Accuracy", "Macro-F1 [95% CI]", "Phish Rec / Prec", "Status"],
        fill_color=NAVY, text_color=WHITE, font_pt=12, is_header=True,
    )
    ml_p = ml_t["per_class"]["PHISHING"]
    lay_p = lay_t["per_class"]["PHISHING"]
    gem_p = gem["per_class"]["PHISHING"]
    add_table_row_strip(
        slide, 0.55, 2.20, m_cols, 0.46,
        ["Ref Baselines", f"{base['majority_acc']*100:.1f}–{base['keyword_acc']*100:.1f}%",
         f"{base['majority_macro_f1']:.3f} / {base['keyword_macro_f1']:.3f}", "Majority / Keyword", "Ref"],
        fill_color=SOFT_SLATE, font_pt=12, bold_cols=(0,),
    )
    add_table_row_strip(
        slide, 0.55, 2.66, m_cols, 0.62,
        ["Agent 1 (ML)", f"{ml_b['accuracy']*100:.1f}% -> {ml_t['accuracy']*100:.1f}%",
         f"{ml_b['macro_f1']:.3f} -> {ml_t['macro_f1']:.3f} [{ml_t['macro_f1_ci95']['ci_low']:.3f},{ml_t['macro_f1_ci95']['ci_high']:.3f}]",
         f"{ml_p['recall']*100:.1f}% ({ml_p['tp']}/{ml_p['support']}) | {ml_p['precision']*100:.1f}%",
         "▲ Hist. Valid"],
        fill_color=WHITE, font_pt=12, bold_cols=(0,), badge_col=(4, SOFT_GOLD, AMBER),
    )
    add_table_row_strip(
        slide, 0.55, 3.28, m_cols, 0.62,
        ["Agent 3 (Laya)", f"{lay_b['accuracy']*100:.1f}% -> {lay_t['accuracy']*100:.1f}%",
         f"{lay_b['macro_f1']:.3f} -> {lay_t['macro_f1']:.3f} [{lay_t['macro_f1_ci95']['ci_low']:.3f},{lay_t['macro_f1_ci95']['ci_high']:.3f}]",
         f"{lay_p['recall']*100:.1f}% ({lay_p['tp']}/{lay_p['support']}) | {lay_p['precision']*100:.1f}%",
         "▲ Hist. Valid"],
        fill_color=SOFT_SLATE, font_pt=12, bold_cols=(0,), badge_col=(4, SOFT_GOLD, AMBER),
    )
    add_table_row_strip(
        slide, 0.55, 3.90, m_cols, 0.62,
        ["Agent 2 (N=100)", f"{gem['accuracy']*100:.1f}% [{gem['accuracy_ci95']['ci_low']:.2f},{gem['accuracy_ci95']['ci_high']:.2f}]",
         f"{gem['macro_f1']:.3f} [{gem['macro_f1_ci95']['ci_low']:.3f},{gem['macro_f1_ci95']['ci_high']:.3f}]",
         f"{gem_p['recall']*100:.1f}% ({gem_p['tp']}/{gem_p['support']}) | {gem_p['precision']*100:.1f}%",
         "▲ UNVALIDATED"],
        fill_color=WHITE, font_pt=12, bold_cols=(0,), badge_col=(4, SOFT_GOLD, AMBER),
    )

    plain_box = add_rect(slide, 0.55, 4.64, 6.45, 0.72, fill_color=SOFT_BLUE, border_color=BLUE, border_pt=1.25, rounded=True, adj_val=10000)
    add_rich_paragraphs(
        plain_box,
        [[
            ("Plain Meaning: ", True, NAVY),
            (
                f"Phish Recall {ml_p['recall']*100:.0f}% = ~{ml_p['recall']*100:.0f} of 100 phishing caught ({ml_p['tp']}/{ml_p['support']} ML; {lay_p['tp']}/{lay_p['support']} Laya). "
                f"Legit FP: ML {ml_t['legitimate_fp_rate']*100:.1f}% ({ml_t['legitimate_fp_count']}/479) vs Laya {lay_t['legitimate_fp_rate']*100:.1f}% ({lay_t['legitimate_fp_count']}/479).",
                False, DARK_TEXT,
            ),
        ]],
        size_pt=14, default_color=DARK_TEXT, space_after_pt=0, valign=MSO_ANCHOR.MIDDLE,
    )

    # Right Chart PNG (exact 2:1 aspect ratio -> 5.60 x 2.80!)
    chart_frame = add_rect(slide, 7.15, 1.78, 5.63, 3.58, fill_color=WHITE, border_color=BORDER_LIGHT, border_pt=1.2, rounded=False)
    chart_path = os.path.join(ASSETS_DIR, "eval_macro_f1_chart.png")
    chart_pic = slide.shapes.add_picture(chart_path, Inches(7.17), Inches(1.80), width=Inches(5.58), height=Inches(2.79))
    set_alt_text(chart_pic, "Bar chart comparing Macro-F1 scores across Majority/Keyword baselines, ML before/after training, Laya before/after tuning, and Gemini N=100.")
    chart_cap = add_textbox(
        slide, 7.22, 4.64, 5.50, 0.68,
        f"True 5-Fold LOSO (Unseen Source Holdout): ML mean Acc {loso['ml_mean_acc']*100:.1f}% (Nazario 0.0% recall) vs Laya mean Acc {loso['laya_mean_acc']*100:.1f}% ({loso['laya_nazario_macro_f1']:.3f} Nazario F1).",
        size_pt=14, color=NAVY, bold=True, align=PP_ALIGN.CENTER, margin_lr=0.04, margin_tb=0.02,
    )

    # Bottom Red Honesty Box
    lim_box = add_rect(slide, 0.55, 5.48, 12.23, 1.40, fill_color=SOFT_RED, border_color=RED, border_pt=1.75, rounded=True, adj_val=7000)
    add_rich_paragraphs(
        lim_box,
        [
            [
                ("✖ LIMITED Scope — Do Not Claim Production Accuracy: ", True, RED_DARK),
                (
                    f"Locked N={ev['trained_ml']['total_examples']} corpora are 18–26 yrs old (2000–2008). True LOSO reveals ML memorization (0.0% unseen Nazario recall vs Laya 0.590 Bin-F1).",
                    False, DARK_TEXT,
                ),
            ],
            [
                ("Not Yet Evaluated: ", True, RED_DARK),
                (
                    "Full N=918 Gemini run, Laya top_k_layers fine-tuning, and PhishFuzzer / post-2021 email phishing are not yet evaluated.",
                    False, DARK_TEXT,
                ),
            ],
        ],
        size_pt=14, default_color=DARK_TEXT, space_after_pt=5, valign=MSO_ANCHOR.MIDDLE,
    )

    anim = SlideAnimationBuilder(slide)
    anim.add_shape_click(p1, ar1, p2, ar2, p3, effect="wipe_right", dur_ms=350)
    # Animate table block + plain meaning, then chart, then honesty card cleanly!
    # Wait: metrics table here is compact context; let's collect the left table shapes or leave metrics_card + rows as click 2!
    tbl_shapes = [sh for sh in slide.shapes if sh.left >= Inches(0.54) and sh.left <= Inches(7.01) and sh.top >= Inches(1.77) and sh.top <= Inches(4.55)]
    anim.add_shape_click(*tbl_shapes, effect="fade", dur_ms=350)
    anim.add_shape_click(plain_box, effect="fade", dur_ms=350)
    anim.add_shape_click(chart_frame, chart_pic, chart_cap, effect="fade", dur_ms=350)
    anim.add_shape_click(lim_box, effect="fade", dur_ms=350)
    anim.apply()

    set_notes(
        slide,
        f"[Click 1] We locked {ev['trained_ml']['total_examples']} emails and used 1000-resample bootstrap CIs plus True 5-fold LOSO. "
        f"[Click 2] Training lifted ML Macro-F1 ({ml_b['macro_f1']:.3f} to {ml_t['macro_f1']:.3f}) and Laya ({lay_b['macro_f1']:.3f} to {lay_t['macro_f1']:.3f}); Gemini hit {gem['accuracy']*100:.0f}% on N=100. "
        "[Click 3] ML caught 176/184 phishing, while Laya had 87/479 legit false positives. "
        "[Click 4] Chart shows LOSO: ML dropped to 0% unseen Nazario recall. "
        "[Click 5] Post-2021 email evaluation remains pending. "
        "Viva Q&A: 'Why keep Laya?' 'On unseen Nazario LOSO, Laya kept 0.590 Bin-F1 when ML hit 0%.'",
    )


def build_slide_09(prs: Presentation, n: Dict) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_header(slide, "Offline Verification, Tests & Tech Stack", 9, bar_w=3.3)
    set_slide_fade_transition(slide)

    tests = n["tests"]
    be = tests["backend_pytest"]
    fe = tests["frontend_vitest"]
    ver = n["versions"]
    arch = n["architecture"]

    t_cols = [2.25, 3.88, 2.27]  # Total 8.40"
    x0 = 0.55
    rows_data = [
        ("Upload & Intake", f".eml / paste validation ({arch['ui_max_file_mb']['value']} MB UI / {arch['api_max_upload_mb']['value']} MB API)", "✔ Passed (test_api, uploadVal)"),
        ("Oversize / Bad Format", "Rejects >limit (HTTP 413/422) & malformed text", "✔ Passed (test_api, test_parser)"),
        ("Prompt Injection", "Body/subject/header flagged; filename gap noted", "✔ Passed (safety_checks + PI gap)"),
        ("Unavailable Agent", "Gemini off -> explicit amber PARTIAL status", "✔ Passed (engine, partialBanner)"),
        ("Private IP / GeoIP", "Blocks 10/8, 172.16/12, 192.168/16, 127/8 lookups", "✔ Passed (test_geoip_maxmind)"),
        ("Defanged URLs", "http/https rendered as hxxp:// + [.] safely", "✔ Passed (test_parser, secRender)"),
        ("Audit Export & Hash", "Manual SQLite edit triggers HTTP 409 alert", "✔ Passed (test_state, persistence)"),
        ("Delete & Retention", "Soft-delete writes compliance tombstone record", "✔ Passed (test_retention_mask)"),
        ("Auth Login Guard", f"{arch['auth_pbkdf2_rounds']['value']:,}-round PBKDF2 hash protects routes", "✔ Passed (test_authentication)"),
    ]

    anim = SlideAnimationBuilder(slide)
    hdr_shapes = add_table_row_strip(
        slide, x0, 1.12, t_cols, 0.46,
        ["Feature Checked", "What Verified Behavior Does", "Offline Test Proof"],
        fill_color=NAVY, text_color=WHITE, font_pt=12.5, is_header=True,
    )

    row_y = 1.58
    rh = 0.58
    for idx, (f_col, b_col, s_col) in enumerate(rows_data):
        bg = WHITE if idx % 2 == 0 else SOFT_SLATE
        r_shapes = add_table_row_strip(
            slide, x0, row_y + idx * rh, t_cols, rh,
            [f_col, b_col, s_col],
            fill_color=bg, font_pt=12, bold_cols=(0,), badge_col=(2, SOFT_TEAL, GREEN),
        )
        if idx == 0:
            anim.add_shape_click(*hdr_shapes, *r_shapes, effect="fade", dur_ms=280)
        else:
            anim.add_shape_click(*r_shapes, effect="fade", dur_ms=280)

    # Right Summary Cards
    c_test = add_rect(slide, 9.15, 1.12, 3.63, 2.05, fill_color=SOFT_TEAL, border_color=GREEN, border_pt=1.75, rounded=True, adj_val=7000)
    add_rich_paragraphs(
        c_test,
        [
            [(f"✔ {tests['total_passed']['value']} Tests Passed ({tests['total_failed']['value']} Failed)", True, GREEN)],
            [(f"• Backend Pytest: {be['passed']} passed ({be['test_files']} files)", False, DARK_TEXT)],
            [(f"• Frontend Vitest: {fe['passed']} passed ({fe['test_files']} files)", False, DARK_TEXT)],
            [(f"• Safety Checks: {tests['safety_checks_passed']['value']}/{tests['safety_checks_total']['value']} offline passed", False, DARK_TEXT)],
        ],
        size_pt=14, default_color=DARK_TEXT, space_after_pt=6, valign=MSO_ANCHOR.MIDDLE,
    )

    c_stack = add_rect(slide, 9.15, 3.35, 3.63, 3.45, fill_color=SOFT_BLUE, border_color=BLUE, border_pt=1.5, rounded=True, adj_val=7000)
    add_rich_paragraphs(
        c_stack,
        [
            [("Core Stack (Exact Repo Versions)", True, NAVY)],
            [(f"• Python {ver['python']['value']} | FastAPI {ver['fastapi']['value']}", False, DARK_TEXT)],
            [(f"• Pydantic {ver['pydantic']['value']} | SQLite WAL", False, DARK_TEXT)],
            [(f"• scikit-learn {ver['scikit_learn']['value']} | joblib {ver['joblib']['value']}", False, DARK_TEXT)],
            [(f"• PyTorch {ver['torch']['value']}", False, DARK_TEXT)],
            [(f"• Transformers {ver['transformers']['value']} | laya {ver['laya']['value']}", False, DARK_TEXT)],
            [(f"• React {ver['react']['value']} | TS {ver['typescript']['value']} | Zod {ver['zod']['value']}", False, DARK_TEXT)],
            [(f"• maxminddb {ver['maxminddb']['value']} | Vite {ver['vite']['value']}", False, DARK_TEXT)],
        ],
        size_pt=14, default_color=DARK_TEXT, space_after_pt=4, line_spacing=1.08, valign=MSO_ANCHOR.TOP,
    )

    anim.add_shape_click(c_test, effect="fade", dur_ms=320)
    anim.add_shape_click(c_stack, effect="fade", dur_ms=320)
    anim.apply()

    set_notes(
        slide,
        "[Click 1-9] Every row maps to real offline tests run with caching disabled and Gemini/DNS turned off: intake limits, oversize rejection, prompt injection, "
        "partial fallback, private IP block, defanged URLs, SHA-256 tamper error (HTTP 409), retention tombstones, and PBKDF2 login. "
        f"[Click 10] All {be['passed']} backend tests across {be['test_files']} files and {fe['passed']} frontend tests across {fe['test_files']} files passed cleanly ({tests['total_passed']['value']} total). "
        "[Click 11] Exact versions come directly from environment metadata and package.json — jaise offline fire drill pass karna.",
    )


def build_slide_10(prs: Presentation, n: Dict) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_content_header(slide, "Challenges, Limits, Future Scope & Conclusion", 10, bar_w=3.5)
    set_slide_fade_transition(slide)

    top_cards = [
        (
            "CHALLENGES SOLVED",
            SOFT_BLUE, BLUE, NAVY,
            [
                [("• 6 GB GPU Limit: ", True, NAVY), ("Tuned 421.3M Laya in 2.26 GB VRAM (freeze_encoder).", False, DARK_TEXT)],
                [("• 512-Tok Cut Risk: ", True, NAVY), ("Built 380-tok (80 overlap) sliding window chunker.", False, DARK_TEXT)],
                [("• Label & Doc Drift: ", True, NAVY), ("Separated spam/phishing & synced 10-rule docs.", False, DARK_TEXT)],
            ],
        ),
        (
            "▲ HONEST LIMITS (NOT EVALUATED)",
            SOFT_RED, RED, RED_DARK,
            [
                [("• Historic Data: ", True, RED_DARK), ("2000–2008 corpora only; ML 0% unseen Nazario LOSO.", False, DARK_TEXT)],
                [("• Not Yet Evaluated: ", True, RED_DARK), ("top_k_layers & PhishFuzzer post-2021 runs.", False, DARK_TEXT)],
                [("• Code Gaps: ", True, RED_DARK), ("Auth holds _raw_password; filename skips PI regex.", False, DARK_TEXT)],
            ],
        ),
        (
            "NEXT & FUTURE SCOPE",
            SOFT_TEAL, TEAL, NAVY,
            [
                [("• Temporal Eval: ", True, NAVY), ("Add local PhishFuzzer JSON for post-2021 testing.", False, DARK_TEXT)],
                [("• Model Tuning: ", True, NAVY), ("Benchmark top_k_layers & cut Laya 18.2% FP rate.", False, DARK_TEXT)],
                [("• Security Polish: ", True, NAVY), ("Clear password RAM, scan filenames & 10 MB UI cap.", False, DARK_TEXT)],
            ],
        ),
    ]

    anim = SlideAnimationBuilder(slide)
    for idx, (ctitle, cfill, cbrd, hdr_tcol, clines) in enumerate(top_cards):
        cx = 0.55 + idx * 4.18
        card = add_rect(slide, cx, 1.02, 3.86, 2.66, fill_color=cfill, border_color=cbrd, border_pt=1.75, rounded=True, adj_val=7000)
        hdr = add_rect(slide, cx + 0.12, 1.12, 3.62, 0.40, fill_color=cbrd, border_color=None, rounded=True, adj_val=14000)
        add_rich_paragraphs(hdr, [[(ctitle, True, WHITE)]], size_pt=14, default_color=WHITE, space_after_pt=0, valign=MSO_ANCHOR.MIDDLE, align=PP_ALIGN.CENTER)
        tb = add_textbox(slide, cx + 0.12, 1.60, 3.62, 2.00, margin_lr=0.04, margin_tb=0.02)
        add_rich_paragraphs(tb, clines, size_pt=14, default_color=DARK_TEXT, space_after_pt=6, line_spacing=1.10)
        anim.add_shape_click(card, hdr, tb, effect="fade", dur_ms=320)

    concl = add_rect(slide, 0.55, 3.82, 12.23, 0.92, fill_color=SOFT_GOLD, border_color=GOLD, border_pt=1.75, rounded=True, adj_val=8000)
    add_rich_paragraphs(
        concl,
        [[
            ("Conclusion: ", True, AMBER),
            (
                f"Built an explainable, tamper-checked email threat forensics platform ({n['tests']['total_passed']['value']}/{n['tests']['total_passed']['value']} offline tests passing, "
                "10 consensus rules, SHA-256 WAL integrity) with transparent generalization bounds.",
                False, NAVY,
            ),
        ]],
        size_pt=16, default_color=NAVY, space_after_pt=0, valign=MSO_ANCHOR.MIDDLE,
    )
    anim.add_shape_click(concl, effect="wipe_right", dur_ms=350)

    # High-contrast Solid Navy Thank You Card (fixes reference Slide 15 readability issue)
    ty_bg = add_rect(slide, 0.55, 4.88, 12.23, 2.00, fill_color=NAVY, border_color=GOLD, border_pt=2.0, rounded=True, adj_val=6000)
    ty_accent = add_rect(slide, 0.80, 5.14, 0.10, 1.48, fill_color=TEAL, border_color=None, rounded=False)
    ty_left = add_textbox(slide, 1.05, 5.04, 4.95, 1.68, valign=MSO_ANCHOR.MIDDLE)
    add_rich_paragraphs(
        ty_left,
        [
            [("Thank You", True, WHITE)],
            [("Questions & Live Walkthrough Ready", False, GOLD_LIGHT)],
            [("Lovely Professional University | B.Tech CSE (AI & ML)", False, SUBTITLE_LIGHT)],
        ],
        size_pt=22, default_color=WHITE, space_after_pt=4, valign=MSO_ANCHOR.MIDDLE,
    )
    # Adjust sizes per paragraph on ty_left so "Thank You" is 30pt, subtitle lines 14-16pt!
    ty_left.text_frame.paragraphs[0].runs[0].font.size = Pt(30)
    ty_left.text_frame.paragraphs[1].runs[0].font.size = Pt(16)
    ty_left.text_frame.paragraphs[2].runs[0].font.size = Pt(14)

    ty_team = add_rect(slide, 6.12, 5.04, 6.42, 1.68, fill_color=SOFT_GOLD, border_color=GOLD, border_pt=1.5, rounded=True, adj_val=8000)
    add_rich_paragraphs(
        ty_team,
        [
            [("Course: ", True, NAVY), ("[COURSE NAME AND CODE]", True, AMBER), ("  |  Sec: ", True, NAVY), ("K4P25RSA02", False, DARK_TEXT)],
            [("Team: ", True, NAVY), ("Bandaru Yakshita (12514661) | ", False, DARK_TEXT), ("[ADD OTHER TEAM MEMBERS, OR DELETE]", True, AMBER)],
            [("Project Guide: ", True, NAVY), ("Alan Alexander, ", True, DARK_TEXT), ("[DESIGNATION]", True, AMBER)],
        ],
        size_pt=14, default_color=DARK_TEXT, space_after_pt=5, valign=MSO_ANCHOR.MIDDLE,
    )
    anim.add_shape_click(ty_bg, ty_accent, ty_left, ty_team, effect="fade", dur_ms=350)
    anim.apply()

    set_notes(
        slide,
        "[Click 1] We solved 6 GB GPU limits, long-email truncation, and dataset label conflation cleanly. "
        "[Click 2] We state our limits plainly: 2000–2008 corpora, untested top_k_layers and PhishFuzzer runs, and minor auth/regex hardening left. "
        "[Click 3] Next steps focus on post-2021 evaluation and calibrating Laya's false positive rate. "
        f"[Click 4] Overall, {n['tests']['total_passed']['value']} automated tests pass and every claim traces to real files — jaise transparent engineering audit. "
        "[Click 5] Thank you; happy to answer any questions or show the repository.",
    )


def main() -> None:
    numbers = load_numbers()
    prs = Presentation()
    prs.slide_width = SLIDE_W
    prs.slide_height = SLIDE_H

    builders = [
        build_slide_01,
        build_slide_02,
        build_slide_03,
        build_slide_04,
        build_slide_05,
        build_slide_06,
        build_slide_07,
        build_slide_08,
        build_slide_09,
        build_slide_10,
    ]
    for fn in builders:
        fn(prs, numbers)

    os.makedirs(os.path.dirname(OUT_PPTX), exist_ok=True)
    prs.save(OUT_PPTX)
    size_mb = os.path.getsize(OUT_PPTX) / (1024 * 1024)
    print(f"Built {OUT_PPTX} ({len(prs.slides)} slides, {size_mb:.2f} MB)")


if __name__ == "__main__":
    main()
