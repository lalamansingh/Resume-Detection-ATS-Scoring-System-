"""End-to-end analysis: extract -> de-obfuscate -> scan every channel -> score.

Privacy: nothing is persisted or logged except sizes, timings and verdicts.
The returned report never contains the full resume text unless the caller
explicitly asks for it (local UI preview only).
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from typing import Dict, List, Optional

from . import config
from .detectors import detect_hidden_and_obfuscation, detect_prompt_injection, detect_sql_injection
from .detectors import hidden as hidden_mod, prompt as prompt_mod, sql as sql_mod
from .detectors.base import Finding, risk_from_findings, SEVERITY_ORDER
from .errors import InputError
from .extraction import ExtractedDocument, extract_document
from .normalize import normalize_for_detection
from .scorer import score_resume

logger = logging.getLogger("resume_guard")

_VERDICT_ORDER = {"clean": 0, "suspicious": 1, "malicious": 2}


def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen, out = set(), []
    for f in findings:
        key = (f.detector, f.rule_id, f.channel, f.snippet)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def _scan_channels(doc: ExtractedDocument):
    norm = normalize_for_detection(doc.visible_text)
    sql: List[Finding] = []
    pi: List[Finding] = []

    channels = [("visible", norm.base_text)] + [("visible", c) for c in norm.collapsed]
    channels += [("smuggled", s) for s in norm.smuggled] + [("decoded", d) for d in norm.decoded]
    by_reason: Dict[str, List[str]] = {}
    for seg in doc.hidden_segments:
        by_reason.setdefault(seg.reason, []).append(seg.text)
    for reason, texts in by_reason.items():
        # scan each segment AND all fragments of that kind joined together
        # (defeats payloads split into one-word fragments)
        for t in texts + ([" ".join(texts)] if len(texts) > 1 else []):
            channels.append((f"hidden:{reason}", normalize_for_detection(t).detection_text))

    for channel, text in channels:
        sql += detect_sql_injection(text, channel)
        pi += detect_prompt_injection(text, channel)

    other = detect_hidden_and_obfuscation(doc.visible_text, doc.hidden_segments, norm)
    return norm, _dedupe(sql), _dedupe(pi), _dedupe(other)


def _section(findings: List[Finding], malicious_at: int, suspicious_at: int) -> Dict:
    risk = risk_from_findings(findings, malicious_at, suspicious_at)
    findings = sorted(findings, key=lambda f: (-SEVERITY_ORDER[f.severity], -f.weight))
    return {**risk, "detected": risk["verdict"] != "clean", "findings": [f.to_dict() for f in findings]}


def _security_report(doc: ExtractedDocument):
    norm, sql, pi, other = _scan_channels(doc)
    report = {
        "sql_injection": _section(sql, sql_mod.MALICIOUS_AT, sql_mod.SUSPICIOUS_AT),
        "prompt_injection": _section(pi, prompt_mod.MALICIOUS_AT, prompt_mod.SUSPICIOUS_AT),
        "hidden_content": _section(other, hidden_mod.MALICIOUS_AT, hidden_mod.SUSPICIOUS_AT),
    }
    verdict = max((s["verdict"] for s in report.values()), key=_VERDICT_ORDER.get)
    report = {
        "verdict": verdict,
        "risk_score": max(s["risk_score"] for s in report.values()),
        **report,
        "hidden_text": {
            "detected": bool(doc.hidden_segments),
            "segments": len(doc.hidden_segments),
            "by_reason": _count_reasons(doc),
            "words": sum(len(s.text.split()) for s in doc.hidden_segments if s.reason != "metadata"),
        },
    }
    return norm, report


def _count_reasons(doc: ExtractedDocument) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for s in doc.hidden_segments:
        out[s.reason] = out.get(s.reason, 0) + 1
    return out


def _doc_info(doc: ExtractedDocument) -> Dict:
    return {
        "file_type": doc.file_type,
        "pages": doc.page_count,
        "visible_characters": len(doc.visible_text),
        "warnings": doc.warnings,
    }


def scan_resume(file_bytes: bytes, filename: str) -> Dict:
    """Security scan only (no job description needed)."""
    t0 = time.perf_counter()
    request_id = uuid.uuid4().hex[:12]
    doc = extract_document(file_bytes, filename)
    _, security = _security_report(doc)
    logger.info("scan id=%s type=%s bytes=%d verdict=%s ms=%d", request_id, doc.file_type,
                len(file_bytes), security["verdict"], (time.perf_counter() - t0) * 1000)
    return {"request_id": request_id, "document": _doc_info(doc), "security": security}


def analyze_resume(file_bytes: bytes, filename: str, job_description: Optional[str] = None,
                   jd_file_bytes: Optional[bytes] = None, jd_filename: Optional[str] = None,
                   include_text: bool = False) -> Dict:
    """Full analysis: security scan + ATS score against the job description."""
    t0 = time.perf_counter()
    request_id = uuid.uuid4().hex[:12]

    jd = (job_description or "").strip()
    if not jd and jd_file_bytes:
        jd = extract_document(jd_file_bytes, jd_filename or "").visible_text.strip()
    if not jd:
        raise InputError("A job description is required: paste it or upload it as a file.")
    if len(jd) > config.MAX_JD_CHARS:
        raise InputError(f"Job description is too long (limit {config.MAX_JD_CHARS:,} characters).")
    if len(re.findall(r"[A-Za-z\u0900-\u097F]{2,}", jd)) < 8:
        raise InputError("The job description is too short to score against (need at least a few sentences).")

    doc = extract_document(file_bytes, filename)
    norm, security = _security_report(doc)

    # Only the cleaned VISIBLE text is scored: hidden text / smuggled characters can
    # never raise the score.
    ats = score_resume(norm.base_text, jd)
    flags = []
    if security["hidden_content"]["detected"] or security["hidden_text"]["words"]:
        flags.append("Hidden/obfuscated text was found and EXCLUDED from scoring.")
    if security["prompt_injection"]["verdict"] == "malicious":
        flags.append("Prompt-injection aimed at AI screeners detected - a real employer would likely reject this resume.")
    if security["sql_injection"]["verdict"] == "malicious":
        flags.append("SQL-injection payload detected - a real employer system would likely quarantine this file.")
    if ats.get("excluded_lines", {}).get("copied_from_job_description"):
        flags.append("Lines copied from the job description were detected and ignored for scoring.")
    ats["integrity"] = {
        "status": "flagged" if security["verdict"] == "malicious" else
                  ("review" if security["verdict"] == "suspicious"
                   or ats.get("excluded_lines", {}).get("copied_from_job_description") else "ok"),
        "notes": flags,
    }

    result = {
        "request_id": request_id,
        "document": _doc_info(doc),
        "security": security,
        "ats": ats,
    }
    if include_text:
        result["extracted_text"] = norm.base_text
    logger.info("analyze id=%s type=%s bytes=%d verdict=%s score=%.1f ms=%d", request_id, doc.file_type,
                len(file_bytes), security["verdict"], ats["score"], (time.perf_counter() - t0) * 1000)
    return result
