"""Safe, in-memory text extraction for PDF / DOCX / TXT.

Security properties
-------------------
* Never writes uploads to disk (no temp files to leak or forget to delete).
* Validates extension AND magic bytes; rejects files over the size limit.
* DOCX: zip-bomb protection (entry count + total uncompressed size), XML is
  parsed by python-docx/lxml with entity resolution disabled (no XXE).
* PDF: page limit, encrypted files rejected, decoded stream bytes capped
  (RG_MAX_PDF_DECODED_BYTES, decompression-bomb guard); extraction optionally
  runs in a child process with a hard timeout and a best-effort memory limit.
* Separates *visible* text from *hidden* text (low colour contrast against
  the actual background, microscopic or squashed glyphs, invisible render
  mode, off-page text / text boxes, Word "hidden" runs incl. style
  inheritance, comments, metadata). Hidden text is what attackers use to stuff keywords or smuggle
  instructions to an AI screener, so it is reported and never scored.
"""

from __future__ import annotations

import io
import logging
import multiprocessing
import os
import threading
import zlib
import zipfile
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from . import config
from .errors import InputError

logger = logging.getLogger(__name__)


@dataclass
class HiddenSegment:
    reason: str      # e.g. "white_text", "low_contrast", "tiny_font", "squashed", "off_page",
                     # "invisible_render", "docx_hidden", "docx_comment", "metadata"
    text: str


@dataclass
class ExtractedDocument:
    file_type: str
    visible_text: str
    hidden_segments: List[HiddenSegment] = field(default_factory=list)
    page_count: Optional[int] = None
    warnings: List[str] = field(default_factory=list)

    @property
    def hidden_text(self) -> str:
        return "\n".join(s.text for s in self.hidden_segments)


# --------------------------------------------------------------------------- #
# Colour helpers (shared by PDF and DOCX)
# --------------------------------------------------------------------------- #

RGB = Tuple[float, float, float]

# WCAG contrast ratio below which text is treated as unreadable / hidden.
# (1.0 = identical colours, 21 = black on white.) White on a saturated brand
# orange is ~2.7, light-grey 0.8 text on white ~1.6, 0.95 grey on white ~1.1.
MIN_CONTRAST_RATIO = 1.6


def _srgb_to_linear(c: float) -> float:
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def _luminance(rgb: RGB) -> float:
    r, g, b = (_srgb_to_linear(min(max(float(c), 0.0), 1.0)) for c in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast_ratio(a: RGB, b: RGB) -> float:
    la, lb = _luminance(a), _luminance(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def _hex_to_rgb(hex_color: Optional[str]) -> Optional[RGB]:
    if not hex_color or len(hex_color) != 6:
        return None
    try:
        r, g, b = (int(hex_color[i:i + 2], 16) for i in (0, 2, 4))
    except ValueError:
        return None
    return (r / 255.0, g / 255.0, b / 255.0)


WHITE: RGB = (1.0, 1.0, 1.0)


# --------------------------------------------------------------------------- #
# Validation
# --------------------------------------------------------------------------- #

def _validate(data: bytes, filename: str) -> str:
    if not isinstance(data, (bytes, bytearray)):
        raise InputError("Upload could not be read.")
    if len(data) == 0:
        raise InputError("The uploaded file is empty.")
    if len(data) > config.MAX_UPLOAD_BYTES:
        raise InputError(
            f"File is too large (limit {config.MAX_UPLOAD_BYTES // (1024 * 1024)} MB)."
        )
    ext = os.path.splitext((filename or "").lower())[1]
    if ext not in config.ALLOWED_EXTENSIONS:
        raise InputError("Unsupported file type. Upload a PDF, DOCX or TXT file.")

    if ext == ".pdf" and b"%PDF-" not in data[:1024]:
        raise InputError("File extension is .pdf but the content is not a PDF.")
    if ext == ".docx" and not data.startswith(b"PK\x03\x04"):
        raise InputError("File extension is .docx but the content is not a DOCX document.")
    if ext == ".txt" and b"\x00" in data[:8192] and not data.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise InputError("File extension is .txt but the content looks binary.")
    return ext


# --------------------------------------------------------------------------- #
# TXT
# --------------------------------------------------------------------------- #

def _extract_txt(data: bytes) -> ExtractedDocument:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", errors="replace")
    else:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = data.decode("cp1252", errors="replace")
    return ExtractedDocument(file_type="txt", visible_text=text)


# --------------------------------------------------------------------------- #
# DOCX
# --------------------------------------------------------------------------- #

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
MC_NS = "http://schemas.openxmlformats.org/markup-compatibility/2006"
W = "{%s}" % W_NS


WP_NS = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
WP = "{%s}" % WP_NS
A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"
A = "{%s}" % A_NS

# w:sz is in half-points; below 6 (= 3pt) text is unreadable in print.
DOCX_MIN_HALF_POINTS = 6
# w:w is the horizontal character scale in percent.
DOCX_MIN_CHAR_SCALE = 30
# A text box anchored further than this (EMU) from its reference is off the page
# (US Letter is ~7.8M x 10M EMU, A4 ~7.6M x 10.7M).
DOCX_OFF_PAGE_EMU = 15_000_000

_HIGHLIGHT_COLORS = {
    "yellow": "FFFF00", "green": "00FF00", "cyan": "00FFFF", "magenta": "FF00FF",
    "blue": "0000FF", "red": "FF0000", "darkBlue": "000080", "darkCyan": "008080",
    "darkGreen": "008000", "darkMagenta": "800080", "darkRed": "800000",
    "darkYellow": "808000", "darkGray": "808080", "lightGray": "C0C0C0",
    "black": "000000", "white": "FFFFFF",
}

# w:themeColor -> a:clrScheme element name
_THEME_SLOT = {
    "text1": "dk1", "tx1": "dk1", "dark1": "dk1",
    "background1": "lt1", "bg1": "lt1", "light1": "lt1",
    "text2": "dk2", "tx2": "dk2", "dark2": "dk2",
    "background2": "lt2", "bg2": "lt2", "light2": "lt2",
    "accent1": "accent1", "accent2": "accent2", "accent3": "accent3",
    "accent4": "accent4", "accent5": "accent5", "accent6": "accent6",
    "hyperlink": "hlink", "followedHyperlink": "folHlink",
}
_THEME_FALLBACK = {"dk1": "000000", "lt1": "FFFFFF", "dk2": "44546A", "lt2": "E7E6E6"}


def _check_zip(data: bytes) -> zipfile.ZipFile:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise InputError("The DOCX file is corrupt.")
    infos = zf.infolist()
    if len(infos) > config.MAX_DOCX_ENTRIES:
        raise InputError("The DOCX file has too many internal parts.")
    total = sum(i.file_size for i in infos)
    if total > config.MAX_DOCX_UNCOMPRESSED_BYTES:
        raise InputError("The DOCX file expands to an unsafe size (possible zip bomb).")
    for i in infos:
        if i.flag_bits & 0x1:
            raise InputError("Encrypted DOCX files are not supported.")
        # compression ratio guard per entry
        if i.compress_size and i.file_size / max(i.compress_size, 1) > 200 and i.file_size > 1_000_000:
            raise InputError("The DOCX file expands to an unsafe size (possible zip bomb).")
    if "word/document.xml" not in zf.namelist():
        raise InputError("The file is not a valid Word document.")
    return zf


def _docx_bool(el) -> bool:
    if el is None:
        return False
    val = el.get(W + "val")
    return val not in ("0", "false", "off")


def _shd_color(shd) -> Optional[str]:
    """Effective background hex of a w:shd element (None = no shading)."""
    if shd is None:
        return None
    val = (shd.get(W + "val") or "").lower()
    if val == "nil":
        return None
    if val == "solid":
        c = shd.get(W + "color")
        if c and c.lower() != "auto":
            return c
    fill = shd.get(W + "fill")
    if fill and fill.lower() != "auto":
        return fill
    return None


def _rpr_props(rpr) -> dict:
    """Pull the run properties we care about out of a w:rPr element. Only the
    properties actually present are returned, so dicts can be layered."""
    out: dict = {}
    if rpr is None:
        return out
    v = rpr.find(W + "vanish")
    if v is not None:
        out["vanish"] = _docx_bool(v)
    sv = rpr.find(W + "specVanish")
    if sv is not None and _docx_bool(sv):
        out["vanish"] = True
    sz = rpr.find(W + "sz")
    if sz is not None:
        try:
            out["sz"] = int(sz.get(W + "val"))
        except (TypeError, ValueError):
            pass
    color = rpr.find(W + "color")
    if color is not None:
        out["color"] = (color.get(W + "val"), color.get(W + "themeColor"),
                        color.get(W + "themeTint"), color.get(W + "themeShade"))
    w = rpr.find(W + "w")
    if w is not None:
        try:
            out["w"] = int(w.get(W + "val"))
        except (TypeError, ValueError):
            pass
    hl = rpr.find(W + "highlight")
    if hl is not None:
        out["highlight"] = hl.get(W + "val")
    shd = rpr.find(W + "shd")
    if shd is not None:
        out["shd"] = _shd_color(shd)
    return out


class _DocxContext:
    """Resolves style inheritance (docDefaults -> paragraph style chain -> run
    style chain -> direct formatting), theme colours and page background."""

    def __init__(self, document=None, zf: Optional[zipfile.ZipFile] = None):
        self.styles: dict = {}
        self.default_para_style: Optional[str] = None
        self.doc_defaults: dict = {}
        self.theme: dict = dict(_THEME_FALLBACK)
        self.page_bg: Optional[RGB] = None
        self._rcache: dict = {}
        self._pcache: dict = {}
        if document is None:
            return
        try:
            st = document.styles.element
            for s in st.findall(W + "style"):
                sid = s.get(W + "styleId")
                if sid:
                    self.styles[sid] = s
                    if s.get(W + "type") == "paragraph" and _docx_bool_attr(s.get(W + "default")):
                        self.default_para_style = sid
            dd = st.find(f"{W}docDefaults/{W}rPrDefault/{W}rPr")
            self.doc_defaults = _rpr_props(dd)
        except Exception:
            logger.debug("docx styles could not be read", exc_info=True)
        try:
            for rel in document.part.rels.values():
                if not rel.is_external and rel.reltype.endswith("/theme"):
                    self._load_theme(rel.target_part.blob)
                    break
        except Exception:
            logger.debug("docx theme could not be read", exc_info=True)
        try:
            bg = document.element.find(W + "background")
            if bg is not None:
                self.page_bg = self.resolve_color((bg.get(W + "color"), bg.get(W + "themeColor"),
                                                   bg.get(W + "themeTint"), bg.get(W + "themeShade")))
        except Exception:
            pass

    def _load_theme(self, blob: bytes) -> None:
        from docx.oxml.parser import parse_xml
        root = parse_xml(blob)
        scheme = root.find(f".//{A}clrScheme")
        if scheme is None:
            return
        for slot in scheme:
            name = slot.tag.split("}")[-1]
            for c in slot:
                if c.tag == A + "srgbClr" and c.get("val"):
                    self.theme[name] = c.get("val")
                elif c.tag == A + "sysClr" and c.get("lastClr"):
                    self.theme[name] = c.get("lastClr")

    # -- style chains ------------------------------------------------------ #
    def _chain_props(self, style_id: Optional[str], cache: dict, xpath: str, extract) -> dict:
        if not style_id:
            return {}
        if style_id in cache:
            return cache[style_id]
        chain, seen, sid = [], set(), style_id
        while sid and sid not in seen and len(chain) < 20:
            seen.add(sid)
            s = self.styles.get(sid)
            if s is None:
                break
            chain.append(s)
            based = s.find(W + "basedOn")
            sid = based.get(W + "val") if based is not None else None
        props: dict = {}
        for s in reversed(chain):            # base first, derived overrides
            props.update(extract(s.find(xpath)))
        cache[style_id] = props
        return props

    def style_rprops(self, style_id: Optional[str]) -> dict:
        return self._chain_props(style_id, self._rcache, W + "rPr", _rpr_props)

    def style_para_shd(self, style_id: Optional[str]) -> dict:
        def ext(ppr):
            if ppr is None:
                return {}
            shd = ppr.find(W + "shd")
            return {"shd": _shd_color(shd)} if shd is not None else {}
        return self._chain_props(style_id, self._pcache, W + "pPr", ext)

    def para_style_id(self, para) -> Optional[str]:
        ps = para.find(f"{W}pPr/{W}pStyle")
        if ps is not None and ps.get(W + "val"):
            return ps.get(W + "val")
        return self.default_para_style

    def effective_rprops(self, run, para) -> dict:
        props = dict(self.doc_defaults)
        props.update(self.style_rprops(self.para_style_id(para)))
        rpr = run.find(W + "rPr")
        if rpr is not None:
            rs = rpr.find(W + "rStyle")
            if rs is not None:
                props.update(self.style_rprops(rs.get(W + "val")))
            props.update(_rpr_props(rpr))
        return props

    # -- colours ----------------------------------------------------------- #
    def resolve_color(self, spec) -> Optional[RGB]:
        """spec = (val, themeColor, themeTint, themeShade). None = automatic/unknown."""
        if not spec:
            return None
        val, theme, tint, shade = spec
        hex_color = None
        if theme:
            hex_color = self.theme.get(_THEME_SLOT.get(theme, ""), None)
        if hex_color is None and val and val.lower() != "auto":
            hex_color = val
        rgb = _hex_to_rgb(hex_color)
        if rgb is None:
            return None
        try:
            if theme and tint:
                t = int(tint, 16) / 255.0
                rgb = tuple(c * t + (1 - t) for c in rgb)  # type: ignore[assignment]
            if theme and shade:
                s = int(shade, 16) / 255.0
                rgb = tuple(c * s for c in rgb)  # type: ignore[assignment]
        except ValueError:
            pass
        return rgb  # type: ignore[return-value]

    def background(self, run, para, props: dict) -> Tuple[Optional[RGB], bool]:
        """Nearest background colour behind the run and whether it is the default page."""
        hl = props.get("highlight")
        if hl and hl in _HIGHLIGHT_COLORS:
            return _hex_to_rgb(_HIGHLIGHT_COLORS[hl]), False
        if props.get("shd"):
            rgb = _hex_to_rgb(props["shd"])
            if rgb:
                return rgb, False
        # paragraph shading: direct, then paragraph style chain
        pshd = para.find(f"{W}pPr/{W}shd")
        hexc = _shd_color(pshd) if pshd is not None else self.style_para_shd(self.para_style_id(para)).get("shd")
        if hexc and _hex_to_rgb(hexc):
            return _hex_to_rgb(hexc), False
        node = para.getparent()
        depth = 0
        while node is not None and depth < 50:
            if node.tag == W + "tc":
                rgb = _hex_to_rgb(_shd_color(node.find(f"{W}tcPr/{W}shd")))
                if rgb:
                    return rgb, False
            node = node.getparent()
            depth += 1
        if self.page_bg is not None:
            return self.page_bg, False
        return WHITE, True


def _docx_bool_attr(v: Optional[str]) -> bool:
    return v in ("1", "true", "on")


def _run_hidden_reason(run, para, ctx: Optional[_DocxContext] = None) -> Optional[str]:
    ctx = ctx or _DocxContext()
    try:
        props = ctx.effective_rprops(run, para)
    except Exception:
        props = _rpr_props(run.find(W + "rPr"))
    if props.get("vanish"):
        return "docx_hidden"
    sz = props.get("sz")
    if sz is not None and sz < DOCX_MIN_HALF_POINTS:
        return "tiny_font"
    w = props.get("w")
    if w is not None and 0 <= w < DOCX_MIN_CHAR_SCALE:
        return "squashed"
    try:
        fg = ctx.resolve_color(props.get("color"))
        if fg is not None:
            bg, is_page = ctx.background(run, para, props)
            if bg is not None and _contrast_ratio(fg, bg) < MIN_CONTRAST_RATIO:
                if is_page and _luminance(fg) > 0.5:
                    return "white_text"
                return "low_contrast"
    except Exception:
        logger.debug("docx contrast check failed", exc_info=True)
    return None


def _in_fallback(el) -> bool:
    node = el.getparent()
    while node is not None:
        if node.tag == "{%s}Fallback" % MC_NS:
            return True
        node = node.getparent()
    return False


def _anchor_hidden_reason(para) -> Optional[str]:
    """Paragraphs inside a floating text box (wp:anchor) positioned off the page."""
    try:
        node = para.getparent()
        while node is not None:
            if node.tag == WP + "anchor":
                break
            node = node.getparent()
        if node is None:
            return None
        docpr = node.find(WP + "docPr")
        if docpr is not None and _docx_bool_attr(docpr.get("hidden")):
            return "docx_hidden"
        ext = node.find(WP + "extent")
        sizes = {}
        if ext is not None:
            for k, axis in (("cx", "H"), ("cy", "V")):
                try:
                    sizes[axis] = int(ext.get(k))
                except (TypeError, ValueError):
                    pass
        for axis in ("H", "V"):
            pos = node.find(f"{WP}position{axis}")
            if pos is None:
                continue
            off_el = pos.find(WP + "posOffset")
            if off_el is None or not (off_el.text or "").strip():
                continue
            off = int(off_el.text.strip())
            if abs(off) > DOCX_OFF_PAGE_EMU:
                return "off_page"
            size = sizes.get(axis)
            allowance = 0 if pos.get("relativeFrom") == "page" else 1_500_000   # page margins
            if size is not None:
                if off + size < -allowance:
                    return "off_page"
            elif off < -500_000 - allowance:
                return "off_page"
    except Exception:
        return None
    return None


def _run_text(run) -> str:
    out = []
    for child in run:
        tag = child.tag
        if tag == W + "t":
            out.append(child.text or "")
        elif tag == W + "tab":
            out.append("\t")
        elif tag in (W + "br", W + "cr"):
            out.append("\n")
    return "".join(out)


def _walk_docx_root(root, visible_lines: List[str], hidden: List[HiddenSegment],
                    ctx: Optional[_DocxContext] = None) -> None:
    ctx = ctx or _DocxContext()
    for para in root.iter(W + "p"):
        if _in_fallback(para):
            continue
        para_reason = _anchor_hidden_reason(para)
        vis, hid_parts = [], []
        current_reason, current_hidden = None, []
        for run in para.iter(W + "r"):
            # skip runs belonging to a nested paragraph (text boxes) - handled separately
            if run.getparent() is not para and run.getparent().tag not in (W + "hyperlink", W + "ins", W + "smartTag", W + "sdtContent", W + "fldSimple"):
                continue
            text = _run_text(run)
            if not text:
                continue
            reason = para_reason or _run_hidden_reason(run, para, ctx)
            if reason:
                if current_reason not in (None, reason) and current_hidden:
                    hid_parts.append((current_reason, "".join(current_hidden)))
                    current_hidden = []
                current_reason = reason
                current_hidden.append(text)
            else:
                vis.append(text)
        if current_hidden:
            hid_parts.append((current_reason, "".join(current_hidden)))
        line = "".join(vis)
        if line.strip():
            visible_lines.append(line)
        for reason, t in hid_parts:
            if t.strip():
                hidden.append(HiddenSegment(reason=reason, text=t.strip()))


def _note_roots(document, zf: zipfile.ZipFile) -> list:
    """Footnote / endnote bodies (excluding separator notes)."""
    from docx.oxml.parser import parse_xml
    blobs = []
    try:
        for rel in document.part.rels.values():
            if not rel.is_external and rel.reltype.endswith(("/footnotes", "/endnotes")):
                blobs.append((rel.reltype.endswith("/footnotes"), rel.target_part.blob))
    except Exception:
        blobs = []
    if not blobs:
        for name, is_foot in (("word/footnotes.xml", True), ("word/endnotes.xml", False)):
            if name in zf.namelist():
                try:
                    blobs.append((is_foot, zf.read(name)))
                except Exception:
                    pass
    blobs.sort(key=lambda b: not b[0])          # footnotes first, then endnotes
    roots = []
    for is_foot, blob in blobs:
        try:
            nroot = parse_xml(blob)
        except Exception:
            continue
        tag = W + ("footnote" if is_foot else "endnote")
        for note in nroot.findall(tag):
            if note.get(W + "type") in ("separator", "continuationSeparator", "continuationNotice"):
                continue
            roots.append(note)
    return roots


def _extract_docx(data: bytes) -> ExtractedDocument:
    zf = _check_zip(data)
    try:
        import docx  # python-docx
        document = docx.Document(io.BytesIO(data))
    except Exception:
        raise InputError("The DOCX file could not be parsed.")

    try:
        ctx = _DocxContext(document, zf)
    except Exception:
        ctx = _DocxContext()

    visible_lines: List[str] = []
    hidden: List[HiddenSegment] = []

    roots = []
    seen = set()
    for section in document.sections:
        for hf in (section.header, section.first_page_header, section.even_page_header):
            try:
                el = hf._element
                if id(hf.part) not in seen and not hf.is_linked_to_previous:
                    seen.add(id(hf.part))
                    roots.append(el)
            except Exception:
                pass
    roots.append(document.element.body)
    for section in document.sections:
        for hf in (section.footer, section.first_page_footer, section.even_page_footer):
            try:
                if id(hf.part) not in seen and not hf.is_linked_to_previous:
                    seen.add(id(hf.part))
                    roots.append(hf._element)
            except Exception:
                pass

    # Footnotes / endnotes print at the bottom of the page / end of the document.
    try:
        roots.extend(_note_roots(document, zf))
    except Exception:
        logger.debug("docx notes could not be read", exc_info=True)

    for root in roots:
        _walk_docx_root(root, visible_lines, hidden, ctx)

    # Comments are invisible in the printed resume but many parsers read them.
    if "word/comments.xml" in zf.namelist():
        try:
            from docx.oxml.parser import parse_xml
            croot = parse_xml(zf.read("word/comments.xml"))
            ctext = " ".join(t.text or "" for t in croot.iter(W + "t")).strip()
            if ctext:
                hidden.append(HiddenSegment(reason="docx_comment", text=ctext))
        except Exception:
            pass

    cp = document.core_properties
    meta = " ".join(filter(None, [cp.title, cp.subject, cp.keywords, cp.comments, cp.category])).strip()
    if meta:
        hidden.append(HiddenSegment(reason="metadata", text=meta))

    return ExtractedDocument(file_type="docx", visible_text="\n".join(visible_lines), hidden_segments=hidden)


# --------------------------------------------------------------------------- #
# PDF
# --------------------------------------------------------------------------- #

# Below this effective font size (pt) text is unreadable in print.
PDF_MIN_FONT_SIZE = 3.0
# A non-space glyph narrower than this fraction of its font size is squashed
# (e.g. horizontal scaling Tz 5%) and unreadable.
PDF_MIN_WIDTH_RATIO = 0.15


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


# Decompression-bomb guard: total decoded stream bytes allowed per PDF document
# (also the cap for a single stream when decoding outside a document context).
MAX_PDF_DECODED_BYTES = _env_int("RG_MAX_PDF_DECODED_BYTES", 60 * 1024 * 1024)
# Best-effort address-space limit for the extraction child process (0 = off).
EXTRACTION_MAX_MEMORY_BYTES = _env_int("RG_EXTRACTION_MAX_MEMORY_BYTES", 1536 * 1024 * 1024)


class PDFBombError(InputError):
    def __init__(self) -> None:
        super().__init__("The PDF expands to an unsafe size.")


_decode_state = threading.local()


def _decode_remaining() -> int:
    rem = getattr(_decode_state, "remaining", None)
    return MAX_PDF_DECODED_BYTES if rem is None else rem


def _decode_consume(n: int) -> None:
    rem = getattr(_decode_state, "remaining", None)
    if rem is not None:
        _decode_state.remaining = rem - n
        if _decode_state.remaining < 0:
            _trip()
    elif n > MAX_PDF_DECODED_BYTES:
        _trip()


def _trip():
    _decode_state.tripped = True
    raise PDFBombError()


class _CappedDecompressObj:
    def __init__(self, inner):
        self._inner = inner

    def decompress(self, data, max_length: int = 0):
        limit = max(_decode_remaining(), 0)
        cap = limit + 1 if not max_length else min(max_length, limit + 1)
        out = self._inner.decompress(data, cap)
        if len(out) > limit:
            _trip()
        _decode_consume(len(out))
        return out

    def flush(self, *args):
        out = self._inner.flush(*args)
        _decode_consume(len(out))
        return out

    def __getattr__(self, name):
        return getattr(self._inner, name)


class _CappedZlib:
    """Drop-in for the `zlib` module as used by pdfminer.pdftypes, but with a
    hard ceiling on decompressed output (decompression-bomb protection)."""
    error = zlib.error

    def decompress(self, data, wbits=zlib.MAX_WBITS, bufsize=zlib.DEF_BUF_SIZE):
        d = _CappedDecompressObj(zlib.decompressobj(wbits))
        out = d.decompress(data)
        if not d.eof:
            # same contract as zlib.decompress: truncated stream -> zlib.error
            raise zlib.error("Error -5 while decompressing data: incomplete or truncated stream")
        return out

    def decompressobj(self, *args, **kwargs):
        return _CappedDecompressObj(zlib.decompressobj(*args, **kwargs))

    def __getattr__(self, name):
        return getattr(zlib, name)


def _capped_decompress_corrupted(data: bytes) -> bytes:
    """Replacement for pdfminer's byte-at-a-time recovery decoder: linear time,
    capped output, keeps whatever decoded before the corruption."""
    d = _CappedDecompressObj(zlib.decompressobj())
    out = []
    try:
        for i in range(0, len(data), 4096):
            out.append(d.decompress(data[i:i + 4096]))
    except zlib.error:
        logger.debug("Data-loss while decompressing corrupted data")
    return b"".join(out)


def _capped_rldecode(data: bytes) -> bytes:
    out = bytearray()
    limit = max(_decode_remaining(), 0)
    i, n = 0, len(data)
    while i < n:
        length = data[i]
        i += 1
        if length == 128:
            break
        if length < 128:
            out += data[i:i + length + 1]
            i += length + 1
        else:
            if i >= n:
                break
            out += bytes((data[i],)) * (257 - length)
            i += 1
        if len(out) > limit:
            _trip()
    _decode_consume(len(out))
    return bytes(out)


def _capped_lzwdecode(data: bytes) -> bytes:
    from pdfminer.lzw import LZWDecoder
    limit = max(_decode_remaining(), 0)
    parts, total = [], 0
    for chunk in LZWDecoder(io.BytesIO(data)).run():
        total += len(chunk)
        if total > limit:
            _trip()
        parts.append(chunk)
    _decode_consume(total)
    return b"".join(parts)


_PDFMINER_PATCHED = False


def _patch_pdfminer_decoders() -> None:
    """Route pdfminer's stream filters through size-capped decoders."""
    global _PDFMINER_PATCHED
    if _PDFMINER_PATCHED:
        return
    from pdfminer import pdftypes
    pdftypes.zlib = _CappedZlib()
    if hasattr(pdftypes, "decompress_corrupted"):
        pdftypes.decompress_corrupted = _capped_decompress_corrupted
    if hasattr(pdftypes, "rldecode"):
        pdftypes.rldecode = _capped_rldecode
    if hasattr(pdftypes, "lzwdecode"):
        pdftypes.lzwdecode = _capped_lzwdecode
    _PDFMINER_PATCHED = True


def _pdf_rgb(color) -> Optional[RGB]:
    """Convert a pdfminer colour value (gray / RGB / CMYK tuple) to RGB in 0..1.
    Returns None for anything we cannot interpret (patterns, Lab, ...)."""
    if color is None:
        return None
    if isinstance(color, (int, float)):
        comps: Tuple[float, ...] = (float(color),)
    elif isinstance(color, (tuple, list)) and color and all(isinstance(c, (int, float)) for c in color):
        comps = tuple(min(max(float(c), 0.0), 1.0) for c in color)
    else:
        return None
    if len(comps) == 1:
        g = min(max(comps[0], 0.0), 1.0)
        return (g, g, g)
    if len(comps) == 3:
        return comps  # type: ignore[return-value]
    if len(comps) == 4:
        c, m, y, k = comps
        return ((1 - c) * (1 - k), (1 - m) * (1 - k), (1 - y) * (1 - k))
    return None


def _make_aggregator_class():
    import math
    from pdfminer.converter import PDFPageAggregator

    class RenderModeAggregator(PDFPageAggregator):
        """Records on each layout object what pdfminer drops: the text render
        mode, the paint order (rg_seq) and the rotation-independent glyph size."""
        _render_mode = 0
        _seq = 0

        def _stamp_new(self):
            try:
                for obj in reversed(self.cur_item._objs):
                    if hasattr(obj, "rg_seq"):
                        break
                    self._seq += 1
                    obj.rg_seq = self._seq
            except Exception:
                pass

        def render_string(self, textstate, seq, ncs, graphicstate):
            self._render_mode = getattr(textstate, "render", 0) or 0
            return super().render_string(textstate, seq, ncs, graphicstate)

        def render_char(self, matrix, font, fontsize, scaling, rise, cid, ncs, graphicstate, *args, **kwargs):
            adv = super().render_char(matrix, font, fontsize, scaling, rise, cid, ncs, graphicstate, *args, **kwargs)
            try:
                ch = self.cur_item._objs[-1]
                ch.rg_render_mode = self._render_mode
                self._seq += 1
                ch.rg_seq = self._seq
                a, b, c, d = matrix[:4]
                ch.rg_size = abs(fontsize) * math.hypot(c, d)
                ch.rg_width = abs(ch.adv) * math.hypot(a, b)
                ch.rg_vertical = bool(font.is_vertical())
            except Exception:
                pass
            return adv

        def paint_path(self, *args, **kwargs):
            r = super().paint_path(*args, **kwargs)
            self._stamp_new()
            return r

        def render_image(self, *args, **kwargs):
            r = super().render_image(*args, **kwargs)
            self._stamp_new()
            return r

    return RenderModeAggregator


def _point_in_polygon(x: float, y: float, pts) -> bool:
    """Even-odd ray casting; falls back to True (bbox hit) on bad input."""
    try:
        inside = False
        n = len(pts)
        j = n - 1
        for i in range(n):
            xi, yi = pts[i]
            xj, yj = pts[j]
            if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / ((yj - yi) or 1e-12) + xi:
                inside = not inside
            j = i
        return inside
    except Exception:
        return True


def _pdf_char_metrics(ch) -> Tuple[float, float]:
    size = getattr(ch, "rg_size", None)
    width = getattr(ch, "rg_width", None)
    if size is None or width is None:
        return float(ch.size), float(ch.width)
    return float(size), float(width)


def _extract_pdf(data: bytes) -> ExtractedDocument:
    _patch_pdfminer_decoders()
    _decode_state.remaining = MAX_PDF_DECODED_BYTES
    _decode_state.tripped = False
    try:
        result = _extract_pdf_inner(data)
    except PDFBombError:
        raise
    except Exception:
        # pdfminer may have swallowed/wrapped our bomb exception somewhere
        if getattr(_decode_state, "tripped", False):
            raise PDFBombError()
        raise
    finally:
        tripped = getattr(_decode_state, "tripped", False)
        _decode_state.remaining = None
        _decode_state.tripped = False
    if tripped:
        raise PDFBombError()
    return result


def _extract_pdf_inner(data: bytes) -> ExtractedDocument:
    import unicodedata
    from pdfminer.layout import (LAParams, LTChar, LTTextContainer, LTTextLine, LTRect, LTCurve,
                                 LTLine, LTFigure, LTImage)
    from pdfminer.pdfdocument import PDFDocument, PDFPasswordIncorrect, PDFEncryptionError
    from pdfminer.pdfinterp import PDFPageInterpreter, PDFResourceManager
    from pdfminer.pdfpage import PDFPage
    from pdfminer.pdfparser import PDFParser

    fp = io.BytesIO(data)
    try:
        parser = PDFParser(fp)
        doc = PDFDocument(parser)
    except (PDFPasswordIncorrect, PDFEncryptionError):
        raise InputError("Password-protected PDFs are not supported.")
    except InputError:
        raise
    except Exception:
        raise InputError("The PDF file is corrupt or unreadable.")

    if not doc.is_extractable:
        raise InputError("This PDF does not allow text extraction.")

    hidden: List[HiddenSegment] = []
    warnings: List[str] = []

    # metadata channel
    try:
        meta_parts = []
        for info in doc.info or []:
            for key in ("Title", "Subject", "Keywords"):
                v = info.get(key)
                if isinstance(v, bytes):
                    v = v.decode("utf-8", errors="ignore") if not v.startswith(b"\xfe\xff") else v.decode("utf-16", errors="ignore")
                if isinstance(v, str) and v.strip():
                    meta_parts.append(v.strip())
        if meta_parts:
            hidden.append(HiddenSegment(reason="metadata", text=" ".join(meta_parts)))
    except InputError:
        raise
    except Exception:
        pass

    rsrc = PDFResourceManager(caching=False)
    Agg = _make_aggregator_class()
    # all_texts=True: also lay out text inside Form XObjects (figures). Resume builders
    # (Canva etc.) often put whole columns there; without it that text is silently lost.
    device = Agg(rsrc, laparams=LAParams(all_texts=True))
    interpreter = PDFPageInterpreter(rsrc, device)

    visible_pages: List[str] = []
    page_count = 0
    try:
        for page in PDFPage.create_pages(doc):
            page_count += 1
            if page_count > config.MAX_PDF_PAGES:
                warnings.append(f"Only the first {config.MAX_PDF_PAGES} pages were analysed.")
                page_count -= 1
                break
            interpreter.process_page(page)
            layout = device.get_result()
            px0, py0, px1, py1 = layout.bbox

            # Painted backgrounds in paint order: (seq, bbox, rgb or None for an image)
            backgrounds: list = []   # (seq, bbox, rgb or None for image/unknown, polygon or None)

            def collect_backgrounds(container):
                for obj in container:
                    try:
                        if isinstance(obj, LTImage):
                            backgrounds.append((getattr(obj, "rg_seq", 0), obj.bbox, None, None))
                        elif isinstance(obj, (LTRect, LTCurve)) and not isinstance(obj, LTLine) \
                                and getattr(obj, "fill", False):
                            rgb = _pdf_rgb(getattr(obj, "non_stroking_color", None))
                            if rgb is None:
                                # unknown fill (pattern/shading): treat like an image
                                backgrounds.append((getattr(obj, "rg_seq", 0), obj.bbox, None, None))
                            else:
                                poly = None
                                if not isinstance(obj, LTRect):
                                    pts = getattr(obj, "pts", None)
                                    if pts and len(pts) >= 3:
                                        poly = list(pts)
                                backgrounds.append((getattr(obj, "rg_seq", 0), obj.bbox, rgb, poly))
                        elif isinstance(obj, LTFigure):
                            collect_backgrounds(obj)
                    except Exception:
                        continue
            collect_backgrounds(layout)
            backgrounds.sort(key=lambda b: b[0])

            def background_of(ch) -> Tuple[Optional[RGB], bool, bool]:
                """(colour, is_default_page, found). colour None => image/unknown."""
                cx, cy = (ch.x0 + ch.x1) / 2, (ch.y0 + ch.y1) / 2
                cseq = getattr(ch, "rg_seq", None)
                for seq, bb, rgb, poly in reversed(backgrounds):
                    if cseq is not None and seq and seq > cseq:
                        continue   # painted after the glyph - not its background
                    if bb[0] <= cx <= bb[2] and bb[1] <= cy <= bb[3]:
                        if poly is not None and not _point_in_polygon(cx, cy, poly):
                            continue
                        return rgb, False, True
                return WHITE, True, False

            def covered(ch) -> bool:
                """An opaque filled shape or image painted AFTER the glyph that fully
                contains it hides the glyph (text covered by a white box / picture)."""
                cseq = getattr(ch, "rg_seq", None)
                if cseq is None:
                    return False
                for seq, bb, rgb, poly in backgrounds:
                    if not seq or seq <= cseq or poly is not None:
                        continue
                    if bb[0] <= ch.x0 and bb[1] <= ch.y0 and bb[2] >= ch.x1 and bb[3] >= ch.y1:
                        return True
                return False

            def char_hidden_reason(ch) -> Optional[str]:
                mode = getattr(ch, "rg_render_mode", 0)
                if mode in (3, 7):
                    return "invisible_render"
                size, width = _pdf_char_metrics(ch)
                if size < PDF_MIN_FONT_SIZE:
                    return "tiny_font"
                if ch.x1 < px0 - 1 or ch.x0 > px1 + 1 or ch.y1 < py0 - 1 or ch.y0 > py1 + 1:
                    return "off_page"
                try:
                    text = ch.get_text()
                    if (text.strip() and not getattr(ch, "rg_vertical", False)
                            and width < PDF_MIN_WIDTH_RATIO * size
                            and not all(unicodedata.category(c) in ("Mn", "Me", "Cf") for c in text)):
                        return "squashed"
                except Exception:
                    pass
                try:
                    if covered(ch):
                        return "covered"
                except Exception:
                    pass
                try:
                    fg = _pdf_rgb(getattr(ch.graphicstate, "ncolor", None))
                    if fg is None:
                        return None
                    bg, is_page, _ = background_of(ch)
                    if bg is None:          # over an image: colours unknown, assume visible
                        return None
                    if _contrast_ratio(fg, bg) < MIN_CONTRAST_RATIO:
                        if _luminance(fg) > 0.5 and _luminance(bg) > 0.5:
                            return "white_text"
                        return "low_contrast"
                except Exception:
                    return None
                return None

            lines_out: List[str] = []

            def walk(container):
                for obj in container:
                    if isinstance(obj, LTTextLine):
                        handle_line(obj)
                    elif isinstance(obj, (LTTextContainer, LTFigure)):
                        walk(obj)

            def handle_line(line):
                vis = []
                cur_reason, cur = None, []
                for item in line:
                    if isinstance(item, LTChar):
                        reason = char_hidden_reason(item)
                        if reason:
                            if cur_reason not in (None, reason) and cur:
                                hidden.append(HiddenSegment(cur_reason, "".join(cur).strip()))
                                cur = []
                            cur_reason = reason
                            cur.append(item.get_text())
                            continue
                        vis.append(item.get_text())
                    else:  # LTAnno (inferred spaces / newlines)
                        t = item.get_text()
                        if cur:
                            cur.append(t)
                        vis.append(t)
                if cur and "".join(cur).strip():
                    hidden.append(HiddenSegment(cur_reason, "".join(cur).strip()))
                s = "".join(vis).rstrip("\n")
                if s.strip():
                    lines_out.append(s)

            walk(layout)
            visible_pages.append("\n".join(lines_out))
    except InputError:
        raise
    except Exception:
        raise InputError("The PDF file is corrupt or unreadable.")

    hidden = [h for h in hidden if h.text]
    text = "\n\n".join(visible_pages)
    if page_count and len(text.strip()) < 30:
        warnings.append(
            "Very little text could be extracted. If this is a scanned/image PDF, real ATS "
            "systems will also fail to read it - export a text-based PDF instead."
        )
    return ExtractedDocument(file_type="pdf", visible_text=text, hidden_segments=hidden,
                             page_count=page_count, warnings=warnings)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def _extract_by_ext(data: bytes, ext: str) -> ExtractedDocument:
    if ext == ".pdf":
        return _extract_pdf(data)
    if ext == ".docx":
        return _extract_docx(data)
    return _extract_txt(data)


def _limit_child_memory() -> None:
    """Best-effort address-space cap for the extraction child (Linux enforces
    RLIMIT_AS; macOS ignores it, which is fine - the decode caps still apply)."""
    limit = EXTRACTION_MAX_MEMORY_BYTES
    if limit <= 0:
        return
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        if hard != resource.RLIM_INFINITY:
            limit = min(limit, hard)
        if soft == resource.RLIM_INFINITY or soft > limit:
            resource.setrlimit(resource.RLIMIT_AS, (limit, hard))
    except Exception:
        pass


def _child_extract(data: bytes, ext: str):
    _limit_child_memory()
    try:
        return ("ok", _extract_by_ext(data, ext))
    except InputError as e:
        return ("input_error", e.public_message)
    except Exception:
        return ("error", "The file could not be processed.")


def _extract_with_timeout(data: bytes, ext: str) -> ExtractedDocument:
    """Parse in a child process with a hard timeout. If the child cannot start or
    dies immediately (some hosts/launchers can't spawn), fall back to in-process
    extraction instead of failing every upload; size/page/decompression limits
    still apply in-process."""
    timeout = config.EXTRACTION_TIMEOUT_SECONDS
    if timeout <= 0 or ext == ".txt":
        return _extract_by_ext(data, ext)
    from concurrent.futures import ProcessPoolExecutor, TimeoutError as FutTimeout
    from concurrent.futures.process import BrokenProcessPool
    try:
        ex = ProcessPoolExecutor(max_workers=1, mp_context=multiprocessing.get_context("spawn"))
    except Exception:
        logger.warning("Could not start extraction subprocess; extracting in-process.")
        return _extract_by_ext(data, ext)
    try:
        status, payload = ex.submit(_child_extract, data, ext).result(timeout=timeout)
    except FutTimeout:
        for proc in list(getattr(ex, "_processes", {}).values()):
            try:
                proc.kill()
            except Exception:
                pass
        ex.shutdown(wait=False, cancel_futures=True)
        raise InputError("The file took too long to process and was rejected.")
    except (BrokenProcessPool, OSError, RuntimeError):
        ex.shutdown(wait=False, cancel_futures=True)
        logger.warning("Extraction subprocess unavailable; extracting in-process.")
        return _extract_by_ext(data, ext)
    ex.shutdown(wait=True)
    if status == "ok":
        return payload
    raise InputError(payload)


def extract_document(data: bytes, filename: str) -> ExtractedDocument:
    ext = _validate(data, filename)
    doc = _extract_with_timeout(bytes(data), ext)
    if len(doc.visible_text) > config.MAX_TEXT_CHARS:
        doc.visible_text = doc.visible_text[: config.MAX_TEXT_CHARS]
        doc.warnings.append("Document text was truncated because it is unusually long.")
    return doc
