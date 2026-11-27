"""De-obfuscation used ONLY for detection (scored text is never rewritten).

Attackers hide payloads from naive regexes using:
  * zero-width / bidi control characters      "Ig​nore previous instructions"
  * Unicode TAG characters (U+E0000 block)     invisible "ASCII smuggling"
  * homoglyphs (Cyrillic/Greek look-alikes)    "ignоre" with a Cyrillic 'о'
  * full-width / compatibility forms           "ＳＥＬＥＣＴ"
  * letter spacing                             "i g n o r e  a l l"
  * encodings                                  base64, %27%20OR%201%3D1, &#39;
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from typing import List

_INVISIBLE = re.compile(
    "[­͏؜ᅟᅠ឴឵᠎​-‏‪-‮"
    "⁠-⁤⁦-⁯ㅤ﻿ﾠ]"
)
_TAG_CHARS = re.compile("[\U000E0000-\U000E007F]+")

_HOMOGLYPHS = str.maketrans({
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p",
    "с": "c", "т": "t", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
    "ɡ": "g", "ո": "n", "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    # Greek
    "α": "a", "ο": "o", "ρ": "p", "ι": "i", "ν": "v", "τ": "t", "Α": "A", "Β": "B",
    "Ε": "E", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P",
    "Τ": "T", "Χ": "X", "Υ": "Y", "Ζ": "Z",
})

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_MIXED_WORD = re.compile(r"\b(?=\w*[A-Za-z])(?=\w*[\u0370-\u03FF\u0400-\u04FF])\w+\b")
_SPACED_LETTERS = re.compile(r"\b(?:[A-Za-z](?: {1,4}|[.\-_])){4,}[A-Za-z]\b")
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_URLENC = re.compile(r"\S*%(?:2[27DdFf3]|0[AaDd9]|3[DdBb]|23|20)\S*")


@dataclass
class NormalizedText:
    detection_text: str                      # de-obfuscated copy to run detectors over (everything)
    base_text: str = ""                      # cleaned visible text only (what a human reads)
    collapsed: List[str] = field(default_factory=list)  # letter-spaced words joined back
    invisible_char_count: int = 0
    homoglyph_count: int = 0
    smuggled: List[str] = field(default_factory=list)   # decoded Unicode-tag payloads
    decoded: List[str] = field(default_factory=list)    # decoded base64 / url payloads


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    ok = sum(1 for c in s if c.isprintable() or c in "\n\t")
    return ok / len(s)


def _decode_tags(m: re.Match) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in m.group(0) if 0x20 <= ord(c) - 0xE0000 < 0x7F)


def normalize_for_detection(text: str) -> NormalizedText:
    result = NormalizedText(detection_text="")
    if not text:
        return result

    # 1. Unicode tag smuggling
    for m in _TAG_CHARS.finditer(text):
        decoded = _decode_tags(m)
        if decoded.strip():
            result.smuggled.append(decoded)
    t = _TAG_CHARS.sub(" ", text)

    # 2. invisible characters
    result.invisible_char_count = len(_INVISIBLE.findall(t))
    # an invisible char may split a word ("Ig\u200bnore") or join two words
    # ("previous\u00adinstructions"): keep a space-variant for detection too
    spaced_variant = _INVISIBLE.sub(" ", t) if result.invisible_char_count else None
    t = _INVISIBLE.sub("", t)

    # 3. compatibility forms, then homoglyphs
    t = unicodedata.normalize("NFKC", t)
    before = t
    # only fold words that MIX Latin with Cyrillic/Greek ("Ignоre" with a Cyrillic о);
    # genuine Russian/Greek words are left intact so they can be scanned as-is
    t = _MIXED_WORD.sub(lambda m: m.group(0).translate(_HOMOGLYPHS), t)
    result.homoglyph_count = sum(1 for a, b in zip(before, t) if a != b)

    # 4. HTML entities, then re-join words hyphenated across line breaks ("instr-\nuctions")
    t = html.unescape(t)
    t = re.sub(r"(?<=[A-Za-z])-[ \t]*\r?\n[ \t]*(?=[a-z])", "", t)

    # 5. collapse letter-spacing ("i g n o r e" -> "ignore"), keep original too
    collapsed_extra = []
    if spaced_variant:
        collapsed_extra.append(spaced_variant)

    def _join(m: re.Match) -> str:
        # single separators join letters; wider gaps (2+ spaces) separate words
        return " ".join(re.sub(r"[ .\-_]", "", w) for w in re.split(r" {2,}", m.group(0)))
    if _SPACED_LETTERS.search(t):
        # rewrite in place so the surrounding words stay attached ("i.g.n.o.r.e previous instructions")
        collapsed_extra.append(_SPACED_LETTERS.sub(_join, t))

    # 5b. leetspeak variant ("Ign0re prev1ous instruct1ons") - only words mixing letters and digits
    if re.search(r"\b(?=\w*[A-Za-z])(?=\w*[01345@$7])\w{4,}\b", t):
        leet = re.sub(r"\b(?=[\w@$]*[A-Za-z])[\w@$]*[01345@$7][\w@$]*\b",
                      lambda m: m.group(0).translate(_LEET), t)
        if leet != t:
            collapsed_extra.append(leet)

    # 6. encoded payloads
    for m in _B64.finditer(t):
        blob = m.group(0)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
            s = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if len(s) >= 8 and _printable_ratio(s) > 0.95 and re.search(r"[A-Za-z]{2,}", s) and re.search(r"[\s'\"=;()]", s):
            result.decoded.append(s)
    for m in _URLENC.finditer(t):
        s = urllib.parse.unquote(m.group(0))
        if s != m.group(0):
            result.decoded.append(s)

    result.base_text = t
    result.collapsed = collapsed_extra
    parts = [t] + collapsed_extra + result.smuggled + result.decoded
    result.detection_text = "\n".join(parts)
    return result
