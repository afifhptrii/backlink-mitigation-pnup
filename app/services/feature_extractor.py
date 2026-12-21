from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any
from urllib.parse import urlparse

from bs4 import BeautifulSoup, Tag

# Urutan WAJIB persis sama dengan feature_names pada models/xgb_classifier_model.json
FEATURE_NAMES: list[str] = [
    "url_entropy",
    "anchor_entropy",
    "is_external",
    "is_hidden",
    "is_offscreen",
    "is_tiny",
    "has_keyword",
]

# Diadopsi dari sentineye/scanner.py milik Rozid (duplikat sudah dibersihkan)
TRUSTED_DOMAINS: tuple[str, ...] = (
    "google.com", "scholar.google.com", "youtube.com", "facebook.com", "instagram.com",
    "linkedin.com", "researchgate.net", "mendeley.com", "scopus.com", "sciencedirect.com",
    "proquest.com", "springer.com", "doi.org", "igpublish.com", "s.id", "bit.ly", "tiny.cc",
    "wenthemes.com", "twitter.com", "poliupg.ac.id", "kemdikbud.go.id", "wikipedia.org",
    "kompas.com", "detik.com", "ui.ac.id", "ugm.ac.id", "itb.ac.id", "ipb.ac.id", "its.ac.id",
    "unair.ac.id", "undip.ac.id", "uns.ac.id", "uny.ac.id", "um.ac.id", "unesa.ac.id",
    "unj.ac.id", "unpad.ac.id", "usu.ac.id", "unand.ac.id", "unsri.ac.id", "unhas.ac.id",
    "uho.ac.id", "untan.ac.id", "unmul.ac.id", "unram.ac.id", "unsoed.ac.id",
    "untirta.ac.id", "unnes.ac.id", "upnyk.ac.id", "unej.ac.id", "ung.ac.id",
)

# Regex leetspeak dari Rozid (typo 'a4g[e3]n' & 'a4lt[e3]rn[a4]t[i1]f' sudah diperbaiki)
SPAM_KEYWORD_PATTERN = re.compile(
    r"\b("
    r"sl[o01]t|t[o0]g[e3]l|j[u3]d[i1]|c[a4]s[i1]n[o0]|p[o0]k[e3]r|b[e3]t|p[a4]rl[a4]y|"
    r"g[a4]c[o0]r|m[a4]xw[i1]n|h[o0]k[i1]|c[u3][a4]n|sc[a4]tt[e3]r|rtp|jp|wd|"
    r"m[a4]hj[o0]ng|z[e3]us|sb[o0]b[e3]t|t[o0]t[o0]|4d|qq|v[i1]p|777|888|138|168|"
    r"s[i1]t[u3]s|[a4]g[e3]n|l[i1]nk[-_]?[a4]lt[e3]rn[a4]t[i1]f|t[e3]rpc[a4]y[a4]|b[a4]nd[a4]r|r[e3]sm[i1]|"
    r"b[o0]l[a4]\d+|bo"
    r")\b",
    flags=re.IGNORECASE,
)

OFFSCREEN_THRESHOLD_PX = -100.0
TINY_FONT_THRESHOLD_PX = 2.0
TINY_BOX_THRESHOLD_PX = 2.0

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)
_CSS_RULE_RE = re.compile(r"([^{}@]+)\{([^{}]+)\}", re.S)
_CSS_NUM_RE = re.compile(r"^\s*(-?\d+(?:\.\d+)?)\s*(px|pt|em|rem)?\s*$", re.I)
_IMPORTANT_RE = re.compile(r"!important\b", re.I)
_CLIP_ZERO_RE = re.compile(r"rect\s*\(\s*0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?\s*\)", re.I)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    entropy = -sum((c / length) * math.log2(c / length) for c in counts.values())
    return round(float(entropy), 4)


def check_spam_keywords(text_to_check: str) -> int:
    return 1 if SPAM_KEYWORD_PATTERN.search(text_to_check) else 0


def is_trusted_domain(href: str) -> bool:
    host = (urlparse(href).hostname or "").lower().strip(".")
    if not host:
        return False
    if host.endswith((".ac.id", ".edu", ".go.id")):
        return True
    return any(host == d or host.endswith("." + d) for d in TRUSTED_DOMAINS)


def parse_css_declarations(style_str: str) -> dict[str, str]:
    decls: dict[str, str] = {}
    if not style_str:
        return decls
    for part in style_str.split(";"):
        if ":" not in part:
            continue
        prop, val = part.split(":", 1)
        prop = prop.strip().lower()
        val = _IMPORTANT_RE.sub("", val).strip().lower()
        if prop and val:
            decls[prop] = val
    return decls


def parse_css_px(value: str | None) -> float | None:
    if value is None:
        return None
    m = _CSS_NUM_RE.match(value.strip())
    if not m:
        return None
    num = float(m.group(1))
    unit = (m.group(2) or "px").lower()
    if unit == "pt":
        return num * 1.3333
    if unit in {"em", "rem"}:
        return num * 16.0
    return num


def parse_style_rules(html: str) -> list[tuple[str, dict[str, str]]]:
    if not html or "<style" not in html.lower():
        return []
    soup = BeautifulSoup(html, "lxml")
    rules: list[tuple[str, dict[str, str]]] = []
    for style_tag in soup.find_all("style"):
        raw = _CSS_COMMENT_RE.sub("", style_tag.get_text() or "")
        for selectors, body in _CSS_RULE_RE.findall(raw):
            decls = parse_css_declarations(body)
            if not decls:
                continue
            for sel in selectors.split(","):
                sel_clean = sel.strip()
                if not sel_clean or ":" in sel_clean:
                    continue
                rules.append((sel_clean, decls))
    return rules


def _matches_simple_selector(tag: Tag, selector: str) -> bool:
    tokens = selector.strip().split()
    if not tokens:
        return False
    if not _matches_single_token(tag, tokens[-1]):
        return False
    if len(tokens) == 1:
        return True

    idx = len(tokens) - 2
    cur = tag.parent
    while idx >= 0 and isinstance(cur, Tag) and cur.name != "[document]":
        if _matches_single_token(cur, tokens[idx]):
            idx -= 1
        cur = cur.parent
    return idx < 0


def _matches_single_token(tag: Tag, token: str) -> bool:
    token = token.replace(">", "").strip()
    if not token:
        return False
    m_tag = re.match(r"^([a-zA-Z][a-zA-Z0-9-]*)?", token)
    tag_name = m_tag.group(1).lower() if m_tag and m_tag.group(1) else None
    req_ids = re.findall(r"#([a-zA-Z0-9_-]+)", token)
    req_classes = re.findall(r"\.([a-zA-Z0-9_-]+)", token)

    if tag_name and tag.name != tag_name:
        return False
    if req_ids:
        el_id = str(tag.get("id") or "")
        if el_id not in req_ids:
            return False
    if req_classes:
        el_classes = set(tag.get("class") or [])
        if not set(req_classes).issubset(el_classes):
            return False
    return bool(tag_name or req_ids or req_classes)


def _node_styles(tag: Tag, style_rules: list[tuple[str, dict[str, str]]]) -> dict[str, str]:
    merged: dict[str, str] = {}
    for selector, decls in style_rules:
        if _matches_simple_selector(tag, selector):
            merged.update(decls)
    merged.update(parse_css_declarations(str(tag.get("style") or "")))
    return merged


def _element_chain(tag: Tag) -> list[Tag]:
    chain: list[Tag] = []
    cur: Tag | None = tag
    while isinstance(cur, Tag) and cur.name != "[document]":
        chain.append(cur)
        if cur.name == "body":
            break
        cur = cur.parent if isinstance(cur.parent, Tag) else None
    chain.reverse()
    return chain


def extract_link_features(
    element: Tag,
    href: str,
    anchor_text: str,
    is_external: bool,
    style_rules: list[tuple[str, dict[str, str]]],
) -> dict[str, Any]:
    href_clean = href.lower().replace("\n", " ").strip()
    anchor_clean = anchor_text.lower().replace("\n", " ").strip()

    chain = _element_chain(element)
    styles_chain = [(node, _node_styles(node, style_rules)) for node in chain]

    is_hidden = 0
    is_offscreen = 0
    is_tiny = 0

    effective_visibility = "visible"
    effective_font_size: float | None = None

    for node, decls in styles_chain:
        if node.has_attr("hidden"):
            is_hidden = 1

        if decls.get("display") == "none":
            is_hidden = 1

        if "visibility" in decls:
            effective_visibility = decls["visibility"]

        opacity = parse_css_px(decls.get("opacity"))
        if opacity is not None and opacity <= 0.0:
            is_hidden = 1

        z_index = parse_css_px(decls.get("z-index"))
        if z_index is not None and z_index < 0:
            is_hidden = 1

        if decls.get("color") == "transparent":
            is_hidden = 1

        if _CLIP_ZERO_RE.search(decls.get("clip", "")):
            is_hidden = 1

        clip_path = decls.get("clip-path", "")
        if "inset(100%" in clip_path or "circle(0" in clip_path:
            is_hidden = 1

        # Offscreen
        if decls.get("position", "") in {"absolute", "fixed"}:
            for side in ("left", "top", "right", "bottom"):
                val = parse_css_px(decls.get(side))
                if val is not None and val <= OFFSCREEN_THRESHOLD_PX:
                    is_offscreen = 1

        for shift_prop in ("text-indent", "margin-left"):
            shift_val = parse_css_px(decls.get(shift_prop))
            if shift_val is not None and shift_val <= OFFSCREEN_THRESHOLD_PX:
                is_offscreen = 1

        # Font-size & tiny dimensions
        if "font-size" in decls:
            fs = parse_css_px(decls["font-size"])
            if fs is not None:
                effective_font_size = fs

        overflow_hidden = decls.get("overflow") == "hidden"
        for dim in ("width", "height", "max-width", "max-height"):
            dv = parse_css_px(decls.get(dim))
            if dv is None:
                continue
            if dv <= 0.0 or (overflow_hidden and dv <= TINY_BOX_THRESHOLD_PX):
                is_tiny = 1

    if effective_visibility == "hidden":
        is_hidden = 1
    if effective_font_size is not None and effective_font_size <= TINY_FONT_THRESHOLD_PX:
        is_tiny = 1

    has_keyword = check_spam_keywords(f"{anchor_clean} {href_clean}")
    url_ent = shannon_entropy(href_clean)
    anc_ent = shannon_entropy(anchor_clean)

    # Tautan internal ber-fragment (#...) yang disembunyikan sementara tanpa kata kunci spam,
    # offscreen, atau tiny umumnya merupakan elemen UI bawaan (mis. batal balas komentar).
    raw_href = str(element.get("href", "") or "").strip()
    is_internal_ui_fragment = (
        (not is_external)
        and "#" in raw_href
        and has_keyword == 0
        and is_offscreen == 0
        and is_tiny == 0
    )

    # Exception Gate ala Rozid (memisahkan domain internal/tepercaya bersih vs tersusupi)
    is_trusted_base = (not is_external) or is_trusted_domain(href_clean)
    has_spam_signal = (has_keyword == 1 or is_hidden == 1 or is_offscreen == 1 or is_tiny == 1)

    if is_trusted_base and (not has_spam_signal or is_internal_ui_fragment):
        model_is_external = 0
        if is_internal_ui_fragment:
            is_hidden = 0
    else:
        model_is_external = 1

    return {
        "url_entropy": url_ent,
        "anchor_entropy": anc_ent,
        "is_external": model_is_external,
        "is_hidden": is_hidden,
        "is_offscreen": is_offscreen,
        "is_tiny": is_tiny,
        "has_keyword": has_keyword,
    }