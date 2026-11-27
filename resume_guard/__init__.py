"""Resume Guard: resume security scanning (SQL / prompt injection, hidden text)
and deterministic, explainable ATS scoring against a job description."""

from .pipeline import analyze_resume, scan_resume
from .errors import ResumeGuardError, InputError

__all__ = ["analyze_resume", "scan_resume", "ResumeGuardError", "InputError"]
__version__ = "2.0.0"
