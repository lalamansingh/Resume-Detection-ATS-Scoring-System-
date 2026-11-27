"""Streamlit UI for Resume Guard (security scan + ATS score).

Run: streamlit run streamlit_app.py
"""

import json
import logging
import re

import streamlit as st

from resume_guard import analyze_resume, __version__
from resume_guard import config as rg_config
from resume_guard.errors import ResumeGuardError

logging.basicConfig(level=logging.INFO)

st.set_page_config(page_title="Resume Guard – Security & ATS Score", page_icon="📄", layout="wide")


def esc(text) -> str:
    """Escape markdown/HTML so user-supplied text can never inject formatting, links or HTML."""
    return re.sub(r"([\\`*_{}\[\]()#+\-.!|<>~$])", r"\\\1", str(text))


SEV_ICON = {"critical": "🛑", "high": "🔴", "medium": "🟠", "low": "🟡"}
VERDICT_UI = {
    "clean": (st.success, "✅ Clean – no attack patterns found"),
    "suspicious": (st.warning, "⚠️ Suspicious – review the findings"),
    "malicious": (st.error, "🛑 Malicious – manipulation / injection detected"),
}

st.title("📄 Resume Guard")
st.caption(f"Security scan (SQL injection · prompt injection · hidden text) + explainable ATS score · v{__version__}")

with st.expander("ℹ️ How the score works", expanded=False):
    st.markdown(
        """
The ATS score is **deterministic and explainable** – the same resume and job description always give the same score,
and every point is traced to a reason.

| Component | Points |
|---|---|
| Skills match (required skills weigh 2× preferred) | 40 |
| Job terminology & job title | 15 |
| Experience (years from your date ranges vs. requirement) | 10 |
| Education (degree level vs. requirement) | 5 |
| Structure & parsing (contact info, standard headings, dates) | 15 |
| Content quality (measurable results, action verbs, length, wording) | 15 |

**Hidden text is never scored.** White-on-white keywords, microscopic fonts, invisible characters and hidden
Word text are detected, reported, and excluded – so cheating cannot raise the score.

Your files are processed in memory only. Nothing is stored or logged.
"""
    )

col1, col2 = st.columns(2)
with col1:
    st.subheader("1. Resume")
    resume_file = st.file_uploader(
        f"PDF, DOCX or TXT (max {rg_config.MAX_UPLOAD_BYTES // (1024 * 1024)} MB)",
        type=["pdf", "docx", "txt"], key="resume_upload")
with col2:
    st.subheader("2. Job description (required)")
    jd_mode = st.radio("Input method", ["Paste text", "Upload file"], horizontal=True, label_visibility="collapsed")
    jd_text, jd_file = "", None
    if jd_mode == "Paste text":
        jd_text = st.text_area("Paste the job description", height=180, max_chars=rg_config.MAX_JD_CHARS,
                               placeholder="Job title, requirements, responsibilities, nice-to-haves…")
    else:
        jd_file = st.file_uploader("Job description file", type=["pdf", "docx", "txt"], key="jd_upload")

show_text = st.checkbox("Show extracted resume text (only visible to you)", value=False)

if st.button("🔍 Analyze resume", type="primary", use_container_width=True):
    if resume_file is None:
        st.error("Please upload a resume.")
        st.stop()
    if not jd_text.strip() and jd_file is None:
        st.error("A job description is required for ATS scoring – paste it or upload a file.")
        st.stop()
    try:
        with st.spinner("Extracting, scanning and scoring…"):
            result = analyze_resume(
                resume_file.getvalue(), resume_file.name,
                job_description=jd_text,
                jd_file_bytes=jd_file.getvalue() if jd_file else None,
                jd_filename=jd_file.name if jd_file else None,
                include_text=show_text,
            )
    except ResumeGuardError as e:
        st.error(e.public_message)
        st.stop()
    except Exception:
        logging.getLogger("resume_guard.ui").exception("analysis failed")
        st.error("Something went wrong while analysing this file. Please try another file or format.")
        st.stop()
    st.session_state["result"] = result

result = st.session_state.get("result")
if result:
    sec, ats, doc = result["security"], result["ats"], result["document"]

    for w in doc.get("warnings", []):
        st.warning(w)

    # ------------------------------------------------------------------ security
    st.header("🔒 Security analysis")
    fn, label = VERDICT_UI[sec["verdict"]]
    fn(f"**Overall: {label}** (risk {sec['risk_score']}/100)")

    c1, c2, c3 = st.columns(3)
    for col, key, title in ((c1, "sql_injection", "SQL injection"),
                            (c2, "prompt_injection", "Prompt injection"),
                            (c3, "hidden_content", "Hidden text / obfuscation")):
        part = sec[key]
        with col:
            st.metric(title, part["verdict"].capitalize(), f"risk {part['risk_score']}", delta_color="off")

    all_findings = [f for k in ("sql_injection", "prompt_injection", "hidden_content") for f in sec[k]["findings"]]
    if all_findings:
        with st.expander(f"View {len(all_findings)} finding(s)", expanded=sec["verdict"] != "clean"):
            for f in all_findings:
                st.markdown(f"{SEV_ICON.get(f['severity'], '•')} **{esc(f['title'])}** — "
                            f"`{f['severity']}` · channel `{f['channel']}`")
                st.code(f["snippet"], language=None)
    ht = sec["hidden_text"]
    if ht["detected"]:
        st.info(f"Hidden text segments: {ht['segments']} ({', '.join(f'{k}: {v}' for k, v in ht['by_reason'].items())}). "
                "Hidden text is excluded from the ATS score.")

    # ------------------------------------------------------------------ ATS
    st.header("📊 ATS score")
    integ = ats["integrity"]
    if integ["status"] != "ok":
        for n in integ["notes"]:
            (st.error if integ["status"] == "flagged" else st.warning)(n)

    score = ats["score"]
    st.subheader(f"{score:.1f} / 100 — {ats['rating']}")
    st.progress(min(max(score / 100, 0.0), 1.0))
    if ats.get("job_title"):
        st.caption(f"Target role detected: {ats['job_title']}")

    cols = st.columns(len(ats["components"]))
    for col, comp in zip(cols, ats["components"]):
        with col:
            st.metric(comp["name"], f"{comp['score']:.1f}/{comp['max_score']:.0f}")

    tab1, tab2, tab3, tab4 = st.tabs(["❌ Kya galti thi (issues)", "💡 Score kaise badhaye (action plan)",
                                      "🎯 Skills & keywords", "📑 Score breakdown"])
    with tab1:
        sugg = ats["suggestions"]
        if not sugg:
            st.success("No significant issues found for this job description.")
        for s in sugg:
            st.markdown(f"**[{esc(s['area'])}]** {esc(s['issue'])}")
    with tab2:
        if ats["max_possible_gain"]:
            st.info(f"Fixing everything below could add up to **+{ats['max_possible_gain']:.1f} points**.")
        for i, s in enumerate(ats["suggestions"], 1):
            gain = f" (+{s['potential_points']:.1f} pts)" if s["potential_points"] else ""
            with st.container(border=True):
                st.markdown(f"**{i}. {esc(s['area'])}{gain}** — priority {s['priority']}")
                st.markdown(esc(s["fix"]))
    with tab3:
        k1, k2 = st.columns(2)
        with k1:
            st.markdown("##### ✅ Matched skills")
            m = ats["skills"]["matched"]
            st.write(", ".join(f"{x['skill']}" + ("" if x["in_experience"] else " (listed only)") for x in m) or "None")
            st.markdown("##### ✅ Matched job terms")
            st.write(", ".join(ats["keywords"]["matched"]) or "None")
        with k2:
            st.markdown("##### ⚠️ Missing skills")
            miss = ats["skills"]["missing"]
            if miss:
                for x in miss:
                    st.write(f"• {x['skill']} — {x['importance']} (+{x['points']} pts)")
            else:
                st.write("None 🎉")
            st.markdown("##### ⚠️ Missing job terms")
            st.write(", ".join(ats["keywords"]["missing"]) or "None")
    with tab4:
        for comp in ats["components"]:
            st.markdown(f"**{esc(comp['name'])}: {comp['score']:.1f} / {comp['max_score']:.0f}**")
            for d in comp["details"]:
                st.markdown("- " + esc(d))

    if result.get("extracted_text"):
        with st.expander("📄 Extracted visible text"):
            st.text(result["extracted_text"])

    # ------------------------------------------------------------------ downloads
    st.divider()
    report = {k: v for k, v in result.items() if k != "extracted_text"}
    lines = [
        "RESUME GUARD REPORT", "=" * 60,
        f"ATS score: {score:.1f}/100 ({ats['rating']})",
        f"Security verdict: {sec['verdict']} (risk {sec['risk_score']}/100)", "",
        "SCORE BREAKDOWN",
        *[f"  - {c['name']}: {c['score']:.1f}/{c['max_score']:.0f}" for c in ats["components"]], "",
        "ISSUES & FIXES",
        *[f"  {i}. [{s['area']}] {s['issue']}\n     Fix: {s['fix']}" + (f" (+{s['potential_points']:.1f} pts)" if s['potential_points'] else "")
          for i, s in enumerate(ats["suggestions"], 1)], "",
        "SECURITY FINDINGS",
        *([f"  - [{f['severity']}] {f['title']} ({f['channel']})" for f in all_findings] or ["  none"]),
    ]
    d1, d2 = st.columns(2)
    d1.download_button("📄 Download report (TXT)", "\n".join(lines), "resume_report.txt", "text/plain")
    d2.download_button("💾 Download report (JSON)", json.dumps(report, indent=2, ensure_ascii=False),
                       "resume_report.json", "application/json")
