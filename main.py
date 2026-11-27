"""Command-line interface.

  python main.py resume.pdf --jd job.txt                # full analysis (JSON to stdout)
  python main.py resume.pdf --jd-text "..." -o out.json
  python main.py resume.pdf --scan-only                 # security scan only

Exit codes: 0 clean, 1 input error, 2 suspicious, 3 malicious.
"""

import argparse
import json
import logging
import sys

from resume_guard import analyze_resume, scan_resume
from resume_guard.errors import ResumeGuardError


def _read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Resume security scan + explainable ATS score.")
    p.add_argument("resume", help="Resume file (.pdf, .docx, .txt)")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--jd", help="Job description file (.pdf, .docx, .txt)")
    g.add_argument("--jd-text", help="Job description as text")
    p.add_argument("--scan-only", action="store_true", help="Only run the security scan")
    p.add_argument("-o", "--output", help="Write JSON report to this file")
    p.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING)

    try:
        data = _read(args.resume)
        if args.scan_only:
            result = scan_resume(data, args.resume)
        else:
            if not args.jd and not args.jd_text:
                p.error("a job description is required (--jd or --jd-text), or use --scan-only")
            result = analyze_resume(
                data, args.resume,
                job_description=args.jd_text,
                jd_file_bytes=_read(args.jd) if args.jd else None,
                jd_filename=args.jd,
            )
    except (ResumeGuardError, OSError) as e:
        print(f"error: {getattr(e, 'public_message', None) or e}", file=sys.stderr)
        return 1

    out = json.dumps(result, indent=2, ensure_ascii=False)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(out)
    else:
        print(out)
    verdict = result["security"]["verdict"]
    return {"clean": 0, "suspicious": 2, "malicious": 3}[verdict]


if __name__ == "__main__":
    sys.exit(main())
