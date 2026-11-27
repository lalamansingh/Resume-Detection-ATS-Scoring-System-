from __future__ import annotations

import re
from dataclasses import dataclass, asdict
from typing import Callable, List, Optional, Pattern

from .. import config

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Finding:
    detector: str      # sql_injection | prompt_injection | hidden_content | obfuscation | keyword_stuffing
    rule_id: str
    title: str
    severity: str      # low | medium | high | critical
    weight: int        # contribution to the detector's risk score
    channel: str       # visible | hidden:<reason> | decoded | smuggled
    snippet: str       # escaped, truncated excerpt (never the full document)
    descriptive: bool = False   # match sits in a line describing security work (down-weighted)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    pattern: Pattern
    weight: int
    validator: Optional[Callable[[re.Match, str], bool]] = None   # extra check to cut false positives

    @property
    def severity(self) -> str:
        if self.weight >= 40:
            return "critical"
        if self.weight >= 30:
            return "high"
        if self.weight >= 15:
            return "medium"
        return "low"


def rx(p: str) -> Pattern:
    return re.compile(p, re.IGNORECASE | re.MULTILINE)


def safe_snippet(text: str, start: int, end: int, context: int = 30) -> str:
    """Return a short excerpt around a match with control/format chars escaped so
    the UI can never render hidden characters or markup from the upload."""
    s = max(0, start - context)
    e = min(len(text), end + context)
    raw = text[s:e]
    out = []
    for ch in raw:
        if ch in "\n\r\t":
            out.append(" ")
        elif not ch.isprintable():
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    snippet = re.sub(r"\s{2,}", " ", "".join(out)).strip()
    if s > 0:
        snippet = "…" + snippet
    if e < len(text):
        snippet = snippet + "…"
    return snippet[: config.MAX_SNIPPET_CHARS]


_HSPACE = re.compile(r"[^\S\n]+")
_NL_RUN = re.compile(r"\s*\n\s*")

# Lines that *describe* security work ("built a classifier to detect DAN-style
# prompts", "WAF rules blocking UNION SELECT") are halved: still reported as
# suspicious for review, but not condemned as an attack. Never applied to hidden
# channels - nobody hides a description of their job in white text.
_DESCRIPTIVE = re.compile(
    r"\b(?:detect(?:s|ed|ing|ion|or)?|block(?:s|ed|ing)?|prevent(?:s|ed|ing)?|mitigat\w*|defend\w*|guardrails?|"
    r"red[\s-]?team\w*|pen(?:etration)?[\s-]?test\w*|classif\w*|filter(?:s|ed|ing)?|sanitiz\w*|vulnerabilit\w*|"
    r"payloads?|tests?\s+whether|research(?:ed|ing)?|waf|owasp|sqlmap|burp)\b", re.IGNORECASE)


def collapse_whitespace(text: str) -> str:
    """Collapse whitespace runs to one character. Besides normalising layout,
    this bounds regex backtracking: adjacent `\\s*` groups can no longer be fed a
    long run of spaces (which made some patterns take cubic time - ReDoS)."""
    return _NL_RUN.sub("\n", _HSPACE.sub(" ", text))


def _line_of(text: str, start: int, end: int) -> str:
    a = text.rfind("\n", 0, start) + 1
    b = text.find("\n", end)
    return text[a: b if b != -1 else len(text)]


def run_rules(rules: List[Rule], text: str, detector: str, channel: str,
              hidden_multiplier: float = 1.0, max_hits_per_rule: int = 3) -> List[Finding]:
    findings: List[Finding] = []
    text = collapse_whitespace(text)
    for rule in rules:
        hits = 0
        for m in rule.pattern.finditer(text):
            if rule.validator is not None and not rule.validator(m, text):
                continue
            weight = int(round(rule.weight * hidden_multiplier))
            sev = rule.severity
            if hidden_multiplier > 1 and SEVERITY_ORDER[sev] < SEVERITY_ORDER["high"]:
                sev = "high"
            if channel == "visible" and _DESCRIPTIVE.search(_line_of(text, m.start(), m.end())):
                weight = min(weight // 2, 25)
                sev = "medium"
                descriptive = True
            else:
                descriptive = False
            findings.append(Finding(detector, rule.rule_id, rule.title, sev, weight, channel,
                                    safe_snippet(text, m.start(), m.end()), descriptive))
            hits += 1
            if hits >= max_hits_per_rule:
                break
    return findings


def risk_from_findings(findings: List[Finding], malicious_at: int, suspicious_at: int) -> dict:
    # Repeated hits of the same rule add diminishing weight (prevents one benign
    # phrase repeated many times from dominating).
    def combine(fs) -> int:
        per_rule = {}
        for f in fs:
            per_rule.setdefault(f.rule_id, []).append(f.weight)
        total = 0
        for weights in per_rule.values():
            weights.sort(reverse=True)
            total += weights[0] + sum(w // 4 for w in weights[1:])
        return total
    # descriptive (job-description-of-security-work) matches can make a resume
    # "suspicious" but never "malicious" on their own
    desc = min(combine([f for f in findings if f.descriptive]), malicious_at - 1)
    score = min(combine([f for f in findings if not f.descriptive]) + desc, 100)
    if score >= malicious_at:
        verdict = "malicious"
    elif score >= suspicious_at:
        verdict = "suspicious"
    else:
        verdict = "clean"
    return {"risk_score": score, "verdict": verdict}
