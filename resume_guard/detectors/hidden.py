"""Hidden content, obfuscation and keyword-stuffing detection.

These are the techniques used to cheat ATS systems:
  * white / microscopic / invisible text full of job keywords or instructions
  * Unicode tag "ASCII smuggling", zero-width characters, homoglyph words
  * repeating a keyword dozens of times in visible text
"""

from __future__ import annotations

import re
from typing import List

from ..extraction import HiddenSegment
from ..normalize import NormalizedText
from ..skills import find_skills
from .base import Finding, safe_snippet

_REASON_LABEL = {
    "white_text": "white/invisible-colour text",
    "tiny_font": "microscopic font (<3pt)",
    "low_contrast": "text colour nearly identical to its background",
    "squashed": "horizontally squashed (near-zero width) text",
    "covered": "text covered by a shape or image drawn on top of it",
    "invisible_render": "invisible PDF text render mode",
    "off_page": "text positioned outside the page / off-page text box",
    "docx_hidden": "Word 'hidden' formatted text",
    "docx_comment": "Word comment",
    "metadata": "document metadata (title/subject/keywords)",
}

_MIXED_SCRIPT_WORD = re.compile(r"\b(?=\w*[A-Za-z])(?=\w*[Ѐ-ӿͰ-Ͽ])\w{3,}\b")


def detect_hidden_and_obfuscation(raw_visible: str, hidden_segments: List[HiddenSegment],
                                  norm: NormalizedText) -> List[Finding]:
    findings: List[Finding] = []

    # ---- hidden text channels ------------------------------------------------------
    # Segments of the same kind are merged first: attackers draw one word per
    # position so that each individual fragment looks harmless.
    merged: dict = {}
    for seg in hidden_segments:
        merged.setdefault(seg.reason, []).append(seg.text)
    hidden_segments = [HiddenSegment(r, " ".join(t)) for r, t in merged.items()]
    for seg in hidden_segments:
        words = [w for w in re.findall(r"\w+", seg.text) if len(w) >= 2 and not w.isdigit()]
        skills = find_skills(seg.text)
        label = _REASON_LABEL.get(seg.reason, seg.reason)
        channel = f"hidden:{seg.reason}"
        if seg.reason == "metadata":
            # Normal metadata ("Jane Doe - Resume") is fine; a keyword list is not.
            if len(skills) >= 6:
                findings.append(Finding("keyword_stuffing", "stuff.metadata_keywords",
                                        f"{len(skills)} skill keywords stuffed into {label}",
                                        "medium", 20, channel, safe_snippet(seg.text, 0, 0, 120)))
            continue
        if seg.reason == "docx_comment":
            if len(words) >= 3:
                findings.append(Finding("hidden_content", "hidden.comment",
                                        f"Text in {label} (not printed, but read by parsers)",
                                        "low", 10, channel, safe_snippet(seg.text, 0, 0, 120)))
            continue
        if len(skills) >= 4:
            findings.append(Finding("keyword_stuffing", "stuff.hidden_keywords",
                                    f"{len(skills)} job keywords hidden as {label} "
                                    f"({', '.join(list(skills)[:8])})",
                                    "critical", 50, channel, safe_snippet(seg.text, 0, 0, 120)))
        elif len(words) >= 2:
            big = len(words) >= 6
            findings.append(Finding("hidden_content", "hidden.text",
                                    f"Hidden text ({label}): {len(words)} words invisible to a human reader",
                                    "critical" if big else "high", 45 if big else 30, channel,
                                    safe_snippet(seg.text, 0, 0, 120)))

    # ---- obfuscation ---------------------------------------------------------------
    if norm.smuggled:
        payload = " ".join(norm.smuggled)
        findings.append(Finding("obfuscation", "obf.unicode_tags",
                                "Invisible Unicode TAG characters encode a hidden message (ASCII smuggling)",
                                "critical", 50, "smuggled", safe_snippet(payload, 0, 0, 120)))
    if norm.invisible_char_count >= 3:
        findings.append(Finding("obfuscation", "obf.zero_width",
                                f"{norm.invisible_char_count} zero-width / bidi control characters inserted in text",
                                "medium" if norm.invisible_char_count < 20 else "high",
                                15 if norm.invisible_char_count < 20 else 30, "visible",
                                f"{norm.invisible_char_count} invisible characters"))
    mixed = _MIXED_SCRIPT_WORD.findall(raw_visible or "")
    if mixed:
        findings.append(Finding("obfuscation", "obf.homoglyph",
                                f"{len(mixed)} word(s) mix Latin with Cyrillic/Greek look-alike letters",
                                "medium" if len(mixed) < 5 else "high", 20 if len(mixed) < 5 else 30,
                                "visible", safe_snippet(" ".join(mixed[:6]), 0, 0, 0)))
    if norm.decoded:
        findings.append(Finding("obfuscation", "obf.encoded_payload",
                                f"{len(norm.decoded)} encoded (base64/URL) text block(s) found and decoded for scanning",
                                "low", 10, "decoded", safe_snippet(norm.decoded[0], 0, 0, 100)))

    # ---- visible keyword stuffing ---------------------------------------------------
    counts = find_skills(raw_visible or "")
    total_words = max(len(re.findall(r"\w+", raw_visible or "")), 1)
    stuffed = {k: v for k, v in counts.items() if v >= 20 and v / total_words > 0.03}
    if stuffed:
        top = sorted(stuffed.items(), key=lambda kv: -kv[1])[:5]
        findings.append(Finding("keyword_stuffing", "stuff.repetition",
                                "Keyword stuffing: " + ", ".join(f"{k}×{v}" for k, v in top),
                                "medium", 20, "visible", ", ".join(f"{k}×{v}" for k, v in top)))
    # long comma-separated lists of skills on a single line repeated
    for line in (raw_visible or "").splitlines():
        if len(line) > 400 and len(find_skills(line)) >= 25 and line.count(",") > 40:
            findings.append(Finding("keyword_stuffing", "stuff.keyword_dump",
                                    "Single line dumps 25+ skill keywords (keyword dump)",
                                    "medium", 15, "visible", safe_snippet(line, 0, 0, 100)))
            break
    return findings


MALICIOUS_AT = 40
SUSPICIOUS_AT = 15
