"""OOXML animation and accessibility helpers for editable PowerPoint decks.

Generates standard ECMA-376 Slide Transitions (<p:transition>) and Entrance
Animations (<p:timing>) compatible with Microsoft PowerPoint and LibreOffice,
plus image/shape alt-text (cNvPr/@descr).
"""
from typing import Dict, List, Optional, Sequence, Tuple
from lxml import etree

P_NS = "http://schemas.openxmlformats.org/presentationml/2006/main"
A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"

EFFECT_MAP: Dict[str, Tuple[str, str, str]] = {
    "fade": ("10", "0", "fade"),
    "wipe_right": ("22", "2", "wipe(right)"),
    "wipe_up": ("22", "4", "wipe(up)"),
    "wipe_down": ("22", "8", "wipe(down)"),
}


def _p(tag: str) -> str:
    return f"{{{P_NS}}}{tag}"


def set_alt_text(shape, description: str) -> None:
    """Attach descriptive alt-text (@descr) on the shape's cNvPr element."""
    cnv_list = shape._element.xpath(
        "./p:nvPicPr/p:cNvPr | ./p:nvSpPr/p:cNvPr | ./p:nvCxnSpPr/p:cNvPr | ./p:nvGraphicFramePr/p:cNvPr"
    )
    for cnv in cnv_list:
        cnv.set("descr", description)


def set_slide_fade_transition(slide, speed: str = "fast") -> None:
    """Insert a clean ECMA-376 Fade transition on slide click."""
    sld_el = slide._element
    existing = sld_el.find(_p("transition"))
    if existing is not None:
        sld_el.remove(existing)

    tr = etree.Element(_p("transition"), spd=speed, advClick="1")
    etree.SubElement(tr, _p("fade"))
    # Strict schema order in CT_Slide: cSld -> clrMapOvr -> transition -> timing -> extLst
    sld_el.insert_element_before(tr, "p:timing", "p:extLst")


class SlideAnimationBuilder:
    """Builds clean on-click entrance animations for a slide."""

    def __init__(self, slide) -> None:
        self.slide = slide
        self._clicks: List[List[Tuple[int, str, int, Optional[int]]]] = []

    def add_click(self, targets: Sequence[Tuple[object, str, int, Optional[int]]]) -> None:
        """Append one click step containing one or more simultaneous shape animations.

        Each tuple in `targets` is `(shape, effect_name, dur_ms, p_idx)`.
        The first item gets `nodeType="clickEffect"`; additional simultaneous
        items in the same click step get `nodeType="withEffect"`.
        """
        resolved: List[Tuple[int, str, int, Optional[int]]] = []
        for item in targets:
            shape, effect, dur_ms, p_idx = item
            if effect not in EFFECT_MAP:
                raise ValueError(f"Unsupported animation effect: {effect}")
            resolved.append((int(shape.shape_id), effect, int(dur_ms), p_idx))
        if resolved:
            self._clicks.append(resolved)

    def add_shape_click(self, *shapes, effect: str = "fade", dur_ms: int = 350) -> None:
        """Animate one or more whole shapes together on a single click."""
        self.add_click([(sh, effect, dur_ms, None) for sh in shapes])

    def add_paragraph_clicks(self, shape, count: int, effect: str = "fade", dur_ms: int = 350) -> None:
        """Animate paragraphs `0..count-1` of a single text frame one per click."""
        for idx in range(count):
            self.add_click([(shape, effect, dur_ms, idx)])

    @property
    def click_count(self) -> int:
        return len(self._clicks)

    def apply(self) -> int:
        """Write `<p:timing>` XML onto the slide and return the number of clicks."""
        if not self._clicks:
            return 0

        sld_el = self.slide._element
        old_timing = sld_el.find(_p("timing"))
        if old_timing is not None:
            sld_el.remove(old_timing)

        timing = sld_el.get_or_add_timing()
        tn_lst = etree.SubElement(timing, _p("tnLst"))

        next_id = 1

        def alloc_id() -> str:
            nonlocal next_id
            val = str(next_id)
            next_id += 1
            return val

        root_par = etree.SubElement(tn_lst, _p("par"))
        root_ctn = etree.SubElement(
            root_par,
            _p("cTn"),
            id=alloc_id(),
            dur="indefinite",
            restart="never",
            nodeType="tmRoot",
        )
        root_child = etree.SubElement(root_ctn, _p("childTnLst"))

        seq = etree.SubElement(root_child, _p("seq"), concurrent="1", nextAc="seek")
        main_ctn = etree.SubElement(
            seq,
            _p("cTn"),
            id=alloc_id(),
            dur="indefinite",
            nodeType="mainSeq",
        )
        main_child = etree.SubElement(main_ctn, _p("childTnLst"))

        prev_lst = etree.SubElement(seq, _p("prevCondLst"))
        prev_cond = etree.SubElement(prev_lst, _p("cond"), evt="onPrev", delay="0")
        etree.SubElement(etree.SubElement(prev_cond, _p("tgtEl")), _p("sldTgt"))

        next_lst = etree.SubElement(seq, _p("nextCondLst"))
        next_cond = etree.SubElement(next_lst, _p("cond"), evt="onNext", delay="0")
        etree.SubElement(etree.SubElement(next_cond, _p("tgtEl")), _p("sldTgt"))

        seen_bld: Dict[int, str] = {}

        def _append_sp_target(parent_el, spid: int, p_idx: Optional[int]) -> None:
            tgt = etree.SubElement(parent_el, _p("tgtEl"))
            sp_tgt = etree.SubElement(tgt, _p("spTgt"), spid=str(spid))
            if p_idx is not None:
                tx_el = etree.SubElement(sp_tgt, _p("txEl"))
                etree.SubElement(tx_el, _p("pRg"), st=str(p_idx), end=str(p_idx))

        for click_items in self._clicks:
            click_par = etree.SubElement(main_child, _p("par"))
            click_ctn = etree.SubElement(click_par, _p("cTn"), id=alloc_id(), fill="hold")
            st1 = etree.SubElement(click_ctn, _p("stCondLst"))
            etree.SubElement(st1, _p("cond"), delay="indefinite")
            c1 = etree.SubElement(click_ctn, _p("childTnLst"))

            inner_par = etree.SubElement(c1, _p("par"))
            inner_ctn = etree.SubElement(inner_par, _p("cTn"), id=alloc_id(), fill="hold")
            st2 = etree.SubElement(inner_ctn, _p("stCondLst"))
            etree.SubElement(st2, _p("cond"), delay="0")
            c2 = etree.SubElement(inner_ctn, _p("childTnLst"))

            for idx, (spid, effect_name, dur_ms, p_idx) in enumerate(click_items):
                preset_id, preset_subtype, filt = EFFECT_MAP[effect_name]
                node_type = "clickEffect" if idx == 0 else "withEffect"
                eff_par = etree.SubElement(c2, _p("par"))
                eff_ctn = etree.SubElement(
                    eff_par,
                    _p("cTn"),
                    id=alloc_id(),
                    presetID=preset_id,
                    presetClass="entr",
                    presetSubtype=preset_subtype,
                    fill="hold",
                    grpId="0",
                    nodeType=node_type,
                )
                st3 = etree.SubElement(eff_ctn, _p("stCondLst"))
                etree.SubElement(st3, _p("cond"), delay="0")
                eff_child = etree.SubElement(eff_ctn, _p("childTnLst"))

                # Set visible right before entrance effect plays
                p_set = etree.SubElement(eff_child, _p("set"))
                set_bhvr = etree.SubElement(p_set, _p("cBhvr"))
                set_ctn = etree.SubElement(set_bhvr, _p("cTn"), id=alloc_id(), dur="1", fill="hold")
                etree.SubElement(etree.SubElement(set_ctn, _p("stCondLst")), _p("cond"), delay="0")
                _append_sp_target(set_bhvr, spid, p_idx)
                attr_lst = etree.SubElement(set_bhvr, _p("attrNameLst"))
                etree.SubElement(attr_lst, _p("attrName")).text = "style.visibility"
                to_el = etree.SubElement(p_set, _p("to"))
                etree.SubElement(to_el, _p("strVal"), val="visible")

                # Entrance effect
                anim_eff = etree.SubElement(eff_child, _p("animEffect"), transition="in", filter=filt)
                anim_bhvr = etree.SubElement(anim_eff, _p("cBhvr"))
                etree.SubElement(anim_bhvr, _p("cTn"), id=alloc_id(), dur=str(dur_ms))
                _append_sp_target(anim_bhvr, spid, p_idx)

                if p_idx is not None:
                    seen_bld[spid] = "p"
                else:
                    seen_bld.setdefault(spid, "whole")

        bld_lst = etree.SubElement(timing, _p("bldLst"))
        for spid, mode in seen_bld.items():
            if mode == "p":
                etree.SubElement(bld_lst, _p("bldP"), spid=str(spid), grpId="0", build="p")
            else:
                etree.SubElement(bld_lst, _p("bldP"), spid=str(spid), grpId="0")

        return len(self._clicks)
