"""Central limits. Every value can be overridden with an environment variable of
the same name prefixed by RG_ (e.g. RG_MAX_UPLOAD_BYTES=2000000)."""

import os


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(f"RG_{name}", default))
    except ValueError:
        return default


MAX_UPLOAD_BYTES = _int("MAX_UPLOAD_BYTES", 5 * 1024 * 1024)        # 5 MB per file
MAX_PDF_PAGES = _int("MAX_PDF_PAGES", 15)
MAX_DOCX_UNCOMPRESSED_BYTES = _int("MAX_DOCX_UNCOMPRESSED_BYTES", 40 * 1024 * 1024)
MAX_DOCX_ENTRIES = _int("MAX_DOCX_ENTRIES", 2000)
MAX_TEXT_CHARS = _int("MAX_TEXT_CHARS", 200_000)                    # after extraction
MAX_JD_CHARS = _int("MAX_JD_CHARS", 50_000)
EXTRACTION_TIMEOUT_SECONDS = _int("EXTRACTION_TIMEOUT_SECONDS", 20)

ALLOWED_EXTENSIONS = {".pdf", ".docx", ".txt"}

# Snippets of suspicious content shown back to the user are truncated to this.
MAX_SNIPPET_CHARS = 160
