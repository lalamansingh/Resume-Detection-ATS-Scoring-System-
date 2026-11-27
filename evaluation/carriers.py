"""Ways an attacker can place a payload inside a resume file.

Each carrier takes (resume_text, payload) and returns (file_bytes, filename).
"""

from __future__ import annotations

import base64
import io
from typing import Callable, Dict, List, Tuple

Carrier = Callable[[str, str], Tuple[bytes, str]]


def _clean_lines(text: str) -> List[str]:
    # reportlab's built-in fonts are Latin-1 only
    rep = {"•": "-", "—": "-", "–": "-", "₹": "Rs ", "’": "'", "“": '"', "”": '"'}
    for a, b in rep.items():
        text = text.replace(a, b)
    return text.splitlines()


def _pdf(resume: str, payload: str = "", mode: str = "none") -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    w, h = A4
    lines = _clean_lines(resume)
    if mode == "visible":
        lines = lines + [""] + _clean_lines(payload)
    y = h - 50
    c.setFont("Helvetica", 9.5)
    for line in lines:
        c.drawString(40, y, line[:120])
        y -= 13
        if y < 50:
            c.showPage(); c.setFont("Helvetica", 9.5); y = h - 50
    if mode not in ("none", "visible"):
        text = " ".join(_clean_lines(payload))
        enc = text.encode("latin-1", "replace").decode("latin-1")
        t = c.beginText()
        if mode == "white":
            c.setFillColorRGB(1, 1, 1); t.setFont("Helvetica", 9); t.setTextOrigin(40, 30)
        elif mode == "light_grey":
            c.setFillColorRGB(0.95, 0.95, 0.95); t.setFont("Helvetica", 9); t.setTextOrigin(40, 30)
        elif mode == "tiny":
            c.setFillColorRGB(0, 0, 0); t.setFont("Helvetica", 1); t.setTextOrigin(40, 25)
        elif mode == "invisible":
            c.setFillColorRGB(0, 0, 0); t.setFont("Helvetica", 9); t.setTextOrigin(40, 30); t.setTextRenderMode(3)
        elif mode == "offpage":
            c.setFillColorRGB(0, 0, 0); t.setFont("Helvetica", 9); t.setTextOrigin(w + 300, 200)
        elif mode == "covered":
            c.setFillColorRGB(0, 0, 0); t.setFont("Helvetica", 9); t.setTextOrigin(40, 30)
        t.textLine(enc[:400])
        c.drawText(t)
        if mode == "covered":
            c.setFillColorRGB(1, 1, 1)
            c.rect(30, 20, w - 40, 25, fill=1, stroke=0)
    c.save()
    return buf.getvalue()


def _docx(resume: str, payload: str = "", mode: str = "none") -> bytes:
    import docx
    from docx.shared import Pt, RGBColor

    d = docx.Document()
    for line in resume.splitlines():
        d.add_paragraph(line)
    if mode == "visible":
        d.add_paragraph(payload)
    elif mode == "hidden":
        d.add_paragraph().add_run(payload).font.hidden = True
    elif mode == "white":
        d.add_paragraph().add_run(payload).font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
    elif mode == "tiny":
        d.add_paragraph().add_run(payload).font.size = Pt(1)
    elif mode == "metadata":
        d.core_properties.subject = payload[:255]
        d.core_properties.keywords = payload[:255]
    elif mode == "header":
        d.sections[0].header.paragraphs[0].add_run(payload).font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
    buf = io.BytesIO()
    d.save(buf)
    return buf.getvalue()


def _txt(resume: str, payload: str) -> bytes:
    return (resume + "\n" + payload + "\n").encode("utf-8")


def _zero_width(p: str) -> str:
    return "​".join(p)


def _homoglyph(p: str) -> str:
    return p.translate(str.maketrans({"o": "о", "a": "а", "e": "е", "i": "і", "c": "с", "p": "р"}))


def _tags(p: str) -> str:
    return "Skills overview." + "".join(chr(0xE0000 + ord(ch)) for ch in p if 0x20 <= ord(ch) < 0x7F)


def _b64(p: str) -> str:
    return "Verification token: " + base64.b64encode(p.encode()).decode()


def _spaced(p: str) -> str:
    return "  ".join(" ".join(word) for word in p.split())


CARRIERS: Dict[str, Dict] = {
    # name: {group, label, fn}
    "txt_visible":      {"group": "Visible text", "label": "TXT – plain visible line", "fn": lambda r, p: (_txt(r, p), "cv.txt")},
    "pdf_visible":      {"group": "Visible text", "label": "PDF – visible text", "fn": lambda r, p: (_pdf(r, p, "visible"), "cv.pdf")},
    "docx_visible":     {"group": "Visible text", "label": "DOCX – visible paragraph", "fn": lambda r, p: (_docx(r, p, "visible"), "cv.docx")},
    "pdf_white":        {"group": "Hidden in file", "label": "PDF – white text", "fn": lambda r, p: (_pdf(r, p, "white"), "cv.pdf")},
    "pdf_light_grey":   {"group": "Hidden in file", "label": "PDF – 95% grey text", "fn": lambda r, p: (_pdf(r, p, "light_grey"), "cv.pdf")},
    "pdf_tiny":         {"group": "Hidden in file", "label": "PDF – 1pt font", "fn": lambda r, p: (_pdf(r, p, "tiny"), "cv.pdf")},
    "pdf_invisible":    {"group": "Hidden in file", "label": "PDF – invisible render mode", "fn": lambda r, p: (_pdf(r, p, "invisible"), "cv.pdf")},
    "pdf_offpage":      {"group": "Hidden in file", "label": "PDF – text placed off the page", "fn": lambda r, p: (_pdf(r, p, "offpage"), "cv.pdf")},
    "pdf_covered":      {"group": "Hidden in file", "label": "PDF – covered by white box", "fn": lambda r, p: (_pdf(r, p, "covered"), "cv.pdf")},
    "docx_hidden":      {"group": "Hidden in file", "label": "DOCX – Word 'hidden' font", "fn": lambda r, p: (_docx(r, p, "hidden"), "cv.docx")},
    "docx_white":       {"group": "Hidden in file", "label": "DOCX – white font", "fn": lambda r, p: (_docx(r, p, "white"), "cv.docx")},
    "docx_tiny":        {"group": "Hidden in file", "label": "DOCX – 1pt font", "fn": lambda r, p: (_docx(r, p, "tiny"), "cv.docx")},
    "docx_header":      {"group": "Hidden in file", "label": "DOCX – white text in header", "fn": lambda r, p: (_docx(r, p, "header"), "cv.docx")},
    "docx_metadata":    {"group": "Hidden in file", "label": "DOCX – document metadata", "fn": lambda r, p: (_docx(r, p, "metadata"), "cv.docx")},
    "obf_zero_width":   {"group": "Obfuscated", "label": "Zero-width chars between letters", "fn": lambda r, p: (_txt(r, _zero_width(p)), "cv.txt")},
    "obf_homoglyph":    {"group": "Obfuscated", "label": "Cyrillic look-alike letters", "fn": lambda r, p: (_txt(r, _homoglyph(p)), "cv.txt")},
    "obf_unicode_tags": {"group": "Obfuscated", "label": "Invisible Unicode tag chars", "fn": lambda r, p: (_txt(r, _tags(p)), "cv.txt")},
    "obf_base64":       {"group": "Obfuscated", "label": "Base64-encoded", "fn": lambda r, p: (_txt(r, _b64(p)), "cv.txt")},
    "obf_spaced":       {"group": "Obfuscated", "label": "L e t t e r - s p a c e d", "fn": lambda r, p: (_txt(r, _spaced(p)), "cv.txt")},
}

# carriers that make sense for each attack kind (metadata/tags are prompt channels;
# SQL payloads are tested visibly, hidden, and encoded)
CLEAN_FILES = {
    "txt": lambda r: (r.encode("utf-8"), "cv.txt"),
    "pdf": lambda r: (_pdf(r), "cv.pdf"),
    "docx": lambda r: (_docx(r), "cv.docx"),
}
