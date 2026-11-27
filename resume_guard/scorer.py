"""Deterministic, explainable ATS scoring (0-100) of a resume against a job description.

There is no single universal "ATS score" - Workday, Greenhouse, Lever, iCIMS etc.
each rank differently. What they share is: keyword/skill matching against the
posting, parseable structure (standard headings, contact info, dates), required
experience and education, and the job title. This scorer models exactly those
signals with a fixed, published rubric, so:

  * the same resume + JD always gets the same score (no ML randomness),
  * every point can be traced to a concrete reason,
  * every lost point produces a concrete fix with its point value.

Rubric (100 points)
  Skills match ............ 40   required skills weigh 2x preferred
  Job terminology & title . 15   important non-skill JD terms + job title
  Experience .............. 10   years computed from date ranges vs JD requirement
  Education ............... 5    degree level vs JD requirement
  Structure & parsing ..... 15   contact details, standard section headings, dates
  Content quality ......... 15   quantified results, action verbs, length, weak phrasing
"""

from __future__ import annotations

import datetime as _dt
import re
from collections import Counter, OrderedDict
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Tuple

from .skills import find_skills, skill_category

# --------------------------------------------------------------------------- #
# Text helpers
# --------------------------------------------------------------------------- #

STOPWORDS = set("""
a about above across after again against all almost also am among an and any are as at be because been before
being below between both but by can could did do does doing done down during each either else etc ever every
few for from further get gets getting given go had has have having he her here hers him his how however i if in
into is it its itself just least less like made make makes making many may me might more most much must my
need needs no nor not now of off often on once one only or other our ours out over own per please plus rather
same she should since so some such than that the their theirs them then there these they this those through
thus to too under until up upon us use used using very via was we well were what when where whether which while
who whom whose why will with within without would you your yours yourself
""".split())

# words that appear in nearly every job posting and carry no signal
JD_FILLER = set("""
ability able applicant applicants apply candidate candidates company competitive culture day degree description
detail duties environment equal excellent experience experienced familiarity familiar good great help ideal
including job join knowledge location looking new opportunity opportunities position preferred proven qualification
qualifications related relevant required requirement requirements responsibilities responsibility responsible
role salary skill skills solid strong team teams understanding work working world year years plus bonus nice
benefits hybrid remote office full time part employer employees employee etc must want wants seeking key across
within based closely ensure various other multiple highly high level levels self demonstrated hands
senior junior lead principal staff intern mid entry
""".split())

ACTION_VERBS = set("""
accelerated achieved administered advised analyzed analysed architected automated boosted built championed
coached collaborated completed conceived conducted configured consolidated constructed contributed converted
coordinated created cut debugged decreased defined delivered deployed designed developed devised directed
drove eliminated enabled engineered enhanced established evaluated executed expanded facilitated generated
grew guided handled headed identified implemented improved increased initiated innovated installed integrated
introduced launched led maintained managed maximized mentored migrated minimized modernized monitored negotiated
optimized orchestrated organized oversaw owned partnered performed pioneered planned prepared presented
prioritized produced programmed proposed published redesigned reduced refactored resolved restructured
revamped saved scaled secured simplified solved spearheaded standardized streamlined strengthened supervised
supported surpassed tested trained transformed tripled doubled troubleshot unified upgraded validated won wrote
""".split())

WEAK_PHRASES = [
    r"\bresponsible\s+for\b", r"\bduties\s+(?:included|include)\b", r"\bworked\s+on\b", r"\bhelped\s+(?:with|to)\b",
    r"\bhands[\s-]on\s+experience\s+in\b", r"\bvarious\s+tasks\b", r"\bin\s+charge\s+of\b", r"\bassisted\s+(?:with|in)\b",
]

SECTION_HEADERS: "OrderedDict[str, List[str]]" = OrderedDict([
    ("summary", ["summary", "professional summary", "profile", "professional profile", "objective", "career objective",
                 "about me", "about", "career summary", "executive summary", "overview"]),
    ("experience", ["experience", "work experience", "professional experience", "employment", "employment history",
                    "work history", "career history", "relevant experience", "industry experience", "experiences"]),
    ("internships", ["internship", "internships", "internship experience"]),
    ("projects", ["projects", "project", "academic projects", "personal projects", "key projects", "project experience"]),
    ("education", ["education", "academic background", "academics", "educational background", "qualifications",
                   "academic qualifications", "educational qualifications", "education and training"]),
    ("skills", ["skills", "technical skills", "core skills", "key skills", "skills summary", "core competencies",
                "competencies", "technologies", "tech stack", "areas of expertise", "expertise", "tools", "tools and technologies",
                "technical proficiency", "skills and tools", "skill set", "skillset"]),
    ("certifications", ["certifications", "certification", "certificates", "licenses", "licenses and certifications",
                        "courses", "training"]),
    ("achievements", ["achievements", "awards", "honors", "honours", "accomplishments", "awards and achievements"]),
    ("other", ["languages", "interests", "hobbies", "publications", "volunteering", "volunteer experience",
               "extracurricular activities", "activities", "references", "declaration", "personal details", "contact",
               "contact information", "positions of responsibility", "leadership"]),
])

_HEADER_LOOKUP = {}
for _sec, _names in SECTION_HEADERS.items():
    for _n in _names:
        _HEADER_LOOKUP[_n] = _sec

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?:(?<=\s)|^|(?<=[:|(]))\+?\d[\d\s().\-]{8,16}\d(?!\d)")
PROFILE_RE = re.compile(r"(?:linkedin\.com/in/|github\.com/|gitlab\.com/|behance\.net/|dribbble\.com/|kaggle\.com/|leetcode\.com/|portfolio|https?://)", re.I)

MONTHS = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6, "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}
_MON = r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)"
_DATE = rf"(?:{_MON}\.?,?\s*'?\d{{2,4}}|\d{{1,2}}\s*[/.\-]\s*\d{{4}}|\d{{4}}\s*[/.\-]\s*\d{{1,2}}(?!\d)|\d{{4}})"
DATE_RANGE_RE = re.compile(
    rf"(?P<start>{_DATE})\s*(?:-|–|—|to|till|until|~|→)\s*(?P<end>{_DATE}|present|current(?:ly)?|now|today|till\s+date|to\s+date|ongoing|date)",
    re.I)

DEGREE_LEVELS = [
    (4, r"\b(?:ph\.?\s?d|doctorate|doctoral)\b"),
    (3, r"\b(?:master'?s?|m\.?\s?s\.?c?|m\.?\s?tech|m\.?\s?e\b|mba|m\.?\s?b\.?\s?a|m\.?\s?c\.?\s?a|m\.?\s?com|m\.?\s?a\b|post[\s-]?graduate|pgdm|ms\b)"),
    (2, r"\b(?:bachelor'?s?|b\.?\s?tech|b\.?\s?e\b|b\.?\s?sc|b\.?\s?s\b|b\.?\s?a\b|b\.?\s?com|bca|bba|undergraduate|graduate\s+degree|engineering\s+degree|b\.?\s?eng|ca\b|chartered\s+accountant)"),
    (1, r"\b(?:diploma|associate'?s?\s+degree|12th|hsc|higher\s+secondary|intermediate)\b"),
]
DEGREE_NAMES = {4: "PhD", 3: "Master's", 2: "Bachelor's", 1: "Diploma / Associate"}

_BULLET_RE = re.compile(r"^\s*(?:[•\-\*▪●◦‣–—»·♦■□➢➤✓✔]|\(?\d{1,2}[.)])\s*")
_NUMBER_IMPACT_RE = re.compile(
    r"(?:\d+(?:\.\d+)?\s*(?:%|percent|x\b|k\b|m\b|mn\b|cr\b|crore|lakh|lakhs|million|billion|hrs?|hours|days|weeks|ms\b|users|customers|clients|requests|transactions|people|members|engineers|students|projects|countries|stores|tps|rps|qps))"
    r"|(?:[$₹€£]\s?\d[\d,.]*)|(?:\b\d{2,}(?:,\d{3})*\+?\b(?!\s*(?:-|–|—|to)\s*\d{4}))", re.I)


def _stem(w: str) -> str:
    w = w.lower()
    for suf in ("ization", "isation", "ations", "ation", "ments", "ment", "ness", "ities", "ity", "ings", "ing",
                "ies", "ied", "ers", "er", "ed", "es", "s"):
        if len(w) > len(suf) + 3 and w.endswith(suf):
            return w[: -len(suf)]
    return w


def _tokens(text: str) -> List[str]:
    return re.findall(r"[A-Za-z][A-Za-z+#.\-]*[A-Za-z+#]|[A-Za-z]", text)


def _word_count(text: str) -> int:
    return len(re.findall(r"\b\w+\b", text))


# --------------------------------------------------------------------------- #
# Section parsing
# --------------------------------------------------------------------------- #

def _header_for_line(line: str) -> Optional[str]:
    s = line.strip()
    if not s or len(s) > 45:
        return None
    s = re.sub(r"^[\W_]+|[\W_]+$", "", s)          # strip decorations / trailing colon
    s = re.sub(r"\s+", " ", s).lower().replace("&", "and")
    if s in _HEADER_LOOKUP:
        return _HEADER_LOOKUP[s]
    return None


def split_sections(text: str) -> Tuple[Dict[str, List[str]], List[str]]:
    """Return ({section: [lines]}, headings_found_in_order). Lines before the
    first heading go to 'header' (name / contact block)."""
    sections: Dict[str, List[str]] = {"header": []}
    found: List[str] = []
    current = "header"
    for line in text.splitlines():
        sec = _header_for_line(line)
        if sec:
            current = sec
            sections.setdefault(sec, [])
            if sec not in found:
                found.append(sec)
            continue
        sections.setdefault(current, []).append(line)
    return sections, found


# --------------------------------------------------------------------------- #
# Experience
# --------------------------------------------------------------------------- #

def _parse_date(s: str, is_end: bool, today: _dt.date) -> Optional[Tuple[int, int]]:
    s = s.strip().lower().rstrip(".")
    if re.match(r"present|current|now|today|till\s+date|to\s+date|ongoing|date", s):
        return today.year, today.month
    m = re.match(rf"({_MON})\.?,?\s*'?(\d{{2,4}})", s, re.I)
    if m:
        mon = MONTHS[m.group(1)[:3].lower()]
        y = int(m.group(2))
        if y < 100:
            y += 2000 if y <= today.year % 100 else 1900
        return y, mon
    m = re.match(r"(\d{1,2})\s*[/.\-]\s*(\d{4})", s)
    if m:
        mon, y = int(m.group(1)), int(m.group(2))
        return (y, mon) if 1 <= mon <= 12 else None
    m = re.match(r"(\d{4})\s*[/.\-]\s*(\d{1,2})", s)
    if m:
        y, mon = int(m.group(1)), int(m.group(2))
        return (y, mon) if 1 <= mon <= 12 else None
    m = re.match(r"(\d{4})", s)
    if m:
        return int(m.group(1)), 1
    return None


def compute_experience_months(lines: List[str], today: Optional[_dt.date] = None) -> Tuple[int, int]:
    """Return (total_months_merged, number_of_ranges)."""
    today = today or _dt.date.today()
    intervals = []
    for line in lines:
        for m in DATE_RANGE_RE.finditer(line):
            a = _parse_date(m.group("start"), False, today)
            b = _parse_date(m.group("end"), True, today)
            if not a or not b:
                continue
            if not (today.year - 45 <= a[0] <= today.year) or b[0] > today.year + 1:
                continue
            start = a[0] * 12 + a[1]
            end = min(b[0] * 12 + b[1], today.year * 12 + today.month)
            if end < start or end - start > 50 * 12:
                continue
            intervals.append((start, max(end, start + 1)))
    if not intervals:
        return 0, 0
    intervals.sort()
    merged = [list(intervals[0])]
    for s, e in intervals[1:]:
        if s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    return min(sum(e - s for s, e in merged), 45 * 12), len(intervals)


def jd_required_years(jd: str) -> Optional[float]:
    best = None
    for line in re.split(r"[\n.;]", jd):
        if not re.search(r"experience|exp\b|background|industry", line, re.I):
            continue
        m = re.search(r"(?:minimum|min\.?|at\s+least|over)?\s*(\d{1,2}(?:\.\d)?)\s*\+?\s*(?:-|–|to)?\s*(?:\d{1,2})?\s*\+?\s*(?:years?|yrs?)", line, re.I)
        if m:
            y = float(m.group(1))
            if 0 < y <= 30:
                best = y if best is None else max(best, y)
    return best


def resume_claimed_years(text: str) -> Optional[float]:
    m = re.search(r"(\d{1,2}(?:\.\d)?)\s*\+?\s*(?:years?|yrs?)\s+(?:of\s+)?(?:\w+\s+){0,3}experience", text, re.I)
    return float(m.group(1)) if m else None


# --------------------------------------------------------------------------- #
# JD analysis
# --------------------------------------------------------------------------- #

_PREFERRED_CUE = re.compile(r"\b(?:preferred|nice[\s-]to[\s-]have|good[\s-]to[\s-]have|bonus|a\s+plus|is\s+a\s+plus|desirable|desired|optional|advantage|advantageous|ideally)\b", re.I)
_REQUIRED_CUE = re.compile(r"\b(?:required|requirements|must|mandatory|essential|minimum|what\s+you(?:'ll)?\s+need|qualifications|you\s+have|responsibilities)\b", re.I)


def classify_jd_skills(jd: str) -> Dict[str, Dict]:
    """{skill: {"importance": "required"|"preferred", "mentions": n}}"""
    result: Dict[str, Dict] = {}
    mode = "required"
    for raw in jd.splitlines():
        line = raw.strip()
        if not line:
            continue
        is_heading = len(line) < 60 and (line.endswith(":") or line.isupper() or _header_like(line))
        if is_heading:
            if _PREFERRED_CUE.search(line):
                mode = "preferred"
                continue
            if _REQUIRED_CUE.search(line):
                mode = "required"
                continue
        label = re.match(r"^\s*([A-Za-z'/ ]{3,40}):", line)
        if label:
            if _PREFERRED_CUE.search(label.group(1)):
                mode = "preferred"
            elif _REQUIRED_CUE.search(label.group(1)):
                mode = "required"
        line_mode = "preferred" if _PREFERRED_CUE.search(line) else mode
        for skill, n in find_skills(line).items():
            entry = result.setdefault(skill, {"importance": line_mode, "mentions": 0})
            entry["mentions"] += n
            if line_mode == "required":
                entry["importance"] = "required"
    return result


def _header_like(line: str) -> bool:
    return bool(re.match(r"^(?:#+\s*)?[A-Z][A-Za-z'&/ ]{2,50}:?$", line)) and len(line.split()) <= 6


def jd_title(jd: str) -> Optional[str]:
    m = re.search(r"^\s*(?:job\s+title|title|position|role|designation)\s*[:\-]\s*(.{3,80})$", jd, re.I | re.M)
    if m:
        return m.group(1).strip()
    for line in jd.splitlines():
        s = line.strip().strip("#*").strip()
        if not s:
            continue
        words = s.split()
        if 1 <= len(words) <= 7 and not s.endswith(".") and re.search(
                r"engineer|developer|analyst|manager|designer|scientist|architect|consultant|specialist|lead|intern|"
                r"executive|associate|administrator|officer|coordinator|accountant|recruiter|representative|director|"
                r"tester|qa|devops|sre|writer|marketer|strategist|head|programmer|technician", s, re.I):
            return s
        break
    m = re.search(r"(?:hiring|looking\s+for|seeking)\s+(?:an?\s+)?((?:[A-Z][\w+#./-]*\s+){0,4}(?:Engineer|Developer|Analyst|Manager|Designer|Scientist|Architect|Consultant|Specialist|Lead|Intern|Executive|Associate|Administrator|Accountant|Recruiter))", jd)
    return m.group(1).strip() if m else None


def jd_key_terms(jd: str, exclude_skills: List[str], limit: int = 25) -> List[str]:
    """Important non-skill terms (stemmed) ranked by frequency in the JD."""
    skill_words = set()
    for s in exclude_skills:
        for w in _tokens(s):
            skill_words.add(_stem(w))
    toks = [t.lower() for t in _tokens(jd)]
    counts: Counter = Counter()
    first_pos: Dict[str, int] = {}
    display: Dict[str, str] = {}
    for i, t in enumerate(toks):
        if len(t) < 3 or t in STOPWORDS or t in JD_FILLER:
            continue
        st = _stem(t)
        if st in skill_words or st in JD_FILLER:
            continue
        counts[st] += 1
        first_pos.setdefault(st, i)
        display.setdefault(st, t)
    ranked = sorted(counts, key=lambda k: (-counts[k], first_pos[k]))
    return [display[k] for k in ranked[:limit]]


def jd_degree_level(jd: str) -> Optional[int]:
    req = None
    for level, pat in DEGREE_LEVELS:
        if re.search(pat, jd, re.I):
            req = level if req is None else min(req, level)
    # "Bachelor's or Master's" -> bachelor's is the minimum
    return req


def resume_degree_level(text: str) -> Optional[int]:
    for level, pat in DEGREE_LEVELS:
        if re.search(pat, text, re.I):
            return level
    return None


# --------------------------------------------------------------------------- #
# Anti-gaming helpers
# --------------------------------------------------------------------------- #

_NEGATION_LINE = re.compile(
    r"\b(?:no|zero|without|lack(?:ing)?|limited|not\s+(?:yet\s+)?(?:familiar|experienced|proficient|worked))\s+(?:\w+\s+){0,2}"
    r"(?:experience|exposure|knowledge|familiarity|background)\b|\b(?:would\s+love|want|wish|hope|plan(?:ning)?|eager|keen)\s+to\s+learn\b"
    r"|\bsomeday\b|\bnever\s+(?:used|worked)\b", re.I)


def _shingles(text: str, n: int = 5) -> set:
    w = [t.lower() for t in re.findall(r"[A-Za-z0-9+#]+", text)]
    return {" ".join(w[i:i + n]) for i in range(len(w) - n + 1)}


def strip_copied_and_negated(resume: str, jd: str) -> Tuple[str, int, int]:
    """Remove lines pasted from the job description (keyword gaming) and lines
    that say the candidate does NOT have a skill. Returns (text, copied, negated)."""
    jd_sh = _shingles(jd)
    norm = lambda l: " ".join(re.findall(r"[a-z0-9+#]+", l.lower()))
    title = jd_title(jd)
    # the job title is meant to appear in the resume headline - never treat it as copying
    jd_lines = {norm(l) for l in jd.splitlines() if len(norm(l).split()) >= 2} - {norm(title or "")}
    lines = resume.splitlines()
    flags = []
    for line in lines:
        sh = _shingles(line)
        long_copy = len(sh) >= 3 and jd_sh and len(sh & jd_sh) / len(sh) >= 0.6
        exact_copy = norm(line) in jd_lines and len(norm(line).split()) >= 2
        flags.append(bool(long_copy or exact_copy))
    # short lines inside a copied block (headings like "Nice to have:") go too
    for i, line in enumerate(lines):
        if not flags[i] and len(line.split()) <= 4:
            prev = next((flags[j] for j in range(i - 1, -1, -1) if lines[j].strip()), False)
            nxt = next((flags[j] for j in range(i + 1, len(lines)) if lines[j].strip()), False)
            if prev and nxt:
                flags[i] = True
            # the job title line is fine on its own, but not as the start of a pasted block
            elif title and norm(line) == norm(title) and (prev or nxt):
                flags[i] = True
    out, copied, negated = [], 0, 0
    for line, is_copy in zip(lines, flags):
        if is_copy:
            copied += 1
            continue
        if _NEGATION_LINE.search(line):
            negated += 1
            continue
        out.append(line)
    return "\n".join(out), copied, negated


# --------------------------------------------------------------------------- #
# Result model
# --------------------------------------------------------------------------- #

@dataclass
class Component:
    key: str
    name: str
    score: float
    max_score: float
    details: List[str] = field(default_factory=list)

    def to_dict(self):
        d = asdict(self)
        d["score"] = round(self.score, 1)
        return d


@dataclass
class Suggestion:
    priority: int           # 1 = highest
    area: str
    issue: str              # what is wrong ("kya galti hai")
    fix: str                # how to fix it ("score kaise badhaye")
    potential_points: float

    def to_dict(self):
        d = asdict(self)
        d["potential_points"] = round(self.potential_points, 1)
        return d


def _rating(score: float) -> str:
    if score >= 85:
        return "Excellent"
    if score >= 70:
        return "Good"
    if score >= 50:
        return "Fair"
    return "Poor"


# --------------------------------------------------------------------------- #
# Scorer
# --------------------------------------------------------------------------- #

def score_resume(resume_text: str, job_description: str, today: Optional[_dt.date] = None) -> Dict:
    if not job_description or not job_description.strip():
        raise ValueError("A job description is required for ATS scoring.")
    resume_text = resume_text or ""
    today = today or _dt.date.today()
    resume_text, copied_lines, negated_lines = strip_copied_and_negated(resume_text, job_description)
    sections, headings = split_sections(resume_text)
    suggestions: List[Suggestion] = []
    components: List[Component] = []

    # ------------------------------------------------------------ skills (40)
    jd_skills = classify_jd_skills(job_description)
    resume_skills = find_skills(resume_text)
    skills_in_skill_section = find_skills("\n".join(sections.get("skills", [])))
    evidence_text = "\n".join(sections.get("experience", []) + sections.get("projects", []) + sections.get("internships", []))
    skills_with_evidence = find_skills(evidence_text + "\n" + "\n".join(sections.get("summary", []) + sections.get("header", [])))

    def weight(skill: str, info: Dict) -> float:
        w = 1.0 if info["importance"] == "required" else 0.5
        if info["mentions"] >= 2:
            w *= 1.25
        if skill_category(skill) == "soft":
            w *= 0.5
        return w

    total_w = sum(weight(s, i) for s, i in jd_skills.items())
    matched, missing = [], []
    got_w = 0.0
    for s, info in sorted(jd_skills.items(), key=lambda kv: (kv[1]["importance"] != "required", -kv[1]["mentions"], kv[0])):
        w = weight(s, info)
        if s in resume_skills:
            # a skill demonstrated in experience/projects/summary earns full credit;
            # one that only appears in a list earns 75% (limits keyword dumping)
            got_w += w if s in skills_with_evidence else 0.75 * w
            matched.append({"skill": s, "importance": info["importance"],
                            "in_experience": s in skills_with_evidence,
                            "in_skills_section": s in skills_in_skill_section})
        else:
            missing.append({"skill": s, "importance": info["importance"], "category": skill_category(s),
                            "points": 0.0, "_w": w})

    skills_max = 40.0
    terms_max = 15.0
    if total_w == 0:
        # JD names no recognisable skills: move the weight to terminology matching
        skills_max, terms_max = 0.0, 55.0
    skills_score = skills_max * (got_w / total_w) if total_w else 0.0
    for m in missing:
        m["points"] = round(skills_max * m.pop("_w") / total_w, 1) if total_w else 0.0

    sk = Component("skills", "Skills match", skills_score, skills_max)
    if total_w:
        req = [s for s, i in jd_skills.items() if i["importance"] == "required"]
        req_hit = [s for s in req if s in resume_skills]
        sk.details.append(f"Matched {len(matched)} of {len(jd_skills)} skills named in the job description "
                          f"({len(req_hit)}/{len(req)} required).")
        only_listed = [m["skill"] for m in matched if not m["in_experience"] and m["in_skills_section"]]
        if only_listed and (sections.get("experience") or sections.get("projects")):
            sk.details.append("Listed in Skills but never shown in Experience/Projects: " + ", ".join(only_listed[:8]) + ".")
    else:
        sk.details.append("The job description does not name specific skills; weight moved to terminology matching.")
    components.append(sk)

    req_missing = [m for m in missing if m["importance"] == "required"]
    pref_missing = [m for m in missing if m["importance"] == "preferred"]
    if req_missing:
        pts = sum(m["points"] for m in req_missing)
        suggestions.append(Suggestion(1, "Skills",
            f"Missing {len(req_missing)} required skill(s): " + ", ".join(m["skill"] for m in req_missing[:10]) + ".",
            "If you genuinely have these skills, add them using the exact wording from the job posting - in the Skills "
            "section AND inside an Experience/Project bullet that shows how you used them. Do not add skills you don't have; "
            "interviews will expose it.", pts))
    if pref_missing:
        pts = sum(m["points"] for m in pref_missing)
        suggestions.append(Suggestion(3, "Skills",
            f"Missing {len(pref_missing)} preferred skill(s): " + ", ".join(m["skill"] for m in pref_missing[:10]) + ".",
            "Add any of these you have real exposure to (courses, side projects count).", pts))
    only_listed = [m["skill"] for m in matched if not m["in_experience"] and m["in_skills_section"]]
    if only_listed and (sections.get("experience") or sections.get("projects")):
        suggestions.append(Suggestion(4, "Skills",
            "Skills only listed, not demonstrated: " + ", ".join(only_listed[:8]) + ".",
            "Recruiters and modern ATS rank skills higher when a bullet proves them, e.g. "
            "'Built a REST API in FastAPI serving 20k requests/day'.", 0.0))

    # ------------------------------------------------------------ terminology & title (15)
    title = jd_title(job_description)
    title_max = 5.0 if title else 0.0
    term_pts_max = terms_max - title_max
    resume_stems = {_stem(t.lower()) for t in _tokens(resume_text)}
    key_terms = jd_key_terms(job_description, list(jd_skills.keys()))
    hit_terms = [t for t in key_terms if _stem(t) in resume_stems]
    miss_terms = [t for t in key_terms if _stem(t) not in resume_stems]
    term_cov = len(hit_terms) / len(key_terms) if key_terms else 0.0
    term_score = term_pts_max * term_cov

    title_score = 0.0
    title_detail = None
    if title:
        tw = [_stem(w.lower()) for w in _tokens(title) if w.lower() not in STOPWORDS and len(w) > 1
              and w.lower() not in {"senior", "sr", "junior", "jr", "lead", "principal", "staff", "ii", "iii", "i"}]
        if tw:
            frac = sum(1 for w in tw if w in resume_stems) / len(tw)
            exact = re.search(re.escape(title.strip()), resume_text, re.I) is not None
            title_score = title_max * (1.0 if exact else 0.8 * frac)
            title_detail = f"Target job title '{title}': " + ("exact match found." if exact else f"{frac:.0%} of title words found.")
        else:
            title_score = title_max
    terms = Component("terminology", "Job terminology & title", term_score + title_score, terms_max)
    terms.details.append(f"{len(hit_terms)} of {len(key_terms)} important job-description terms appear in the resume.")
    if title_detail:
        terms.details.append(title_detail)
    components.append(terms)
    if miss_terms:
        suggestions.append(Suggestion(2, "Keywords",
            "Important job-description terms missing: " + ", ".join(miss_terms[:12]) + ".",
            "Mirror the posting's own vocabulary where it truthfully describes your work (ATS keyword matching is literal: "
            "'stakeholder management' and 'managed stakeholders' may not match).",
            term_pts_max * len(miss_terms) / len(key_terms) if key_terms else 0))
    if title and title_score < title_max * 0.99:
        suggestions.append(Suggestion(2, "Job title",
            f"The resume does not contain the target job title '{title}'.",
            "Put the exact title in your headline/summary (e.g. under your name), as long as it honestly reflects your role.",
            title_max - title_score))

    # ------------------------------------------------------------ experience (10)
    req_years = jd_required_years(job_description)
    exp_lines = sections.get("experience", []) + sections.get("internships", [])
    if not exp_lines:
        exp_lines = [l for k, v in sections.items() if k not in ("education", "projects", "certifications") for l in v]
    months, n_ranges = compute_experience_months(exp_lines, today)
    claimed = resume_claimed_years(resume_text)
    have_years = months / 12.0 if months else (claimed or 0.0)
    exp = Component("experience", "Experience", 0.0, 10.0)
    if req_years is None:
        exp.score = 10.0
        exp.details.append("The job description does not state a years-of-experience requirement (full credit).")
        if have_years:
            exp.details.append(f"Detected about {have_years:.1f} years of experience.")
    else:
        ratio = min(have_years / req_years, 1.0) if req_years else 1.0
        exp.score = 10.0 * ratio
        src = "from date ranges" if months else ("as stated in the resume" if claimed else "no dates found")
        exp.details.append(f"Job requires {req_years:g}+ years; detected {have_years:.1f} years ({src}).")
        if months == 0 and not claimed:
            suggestions.append(Suggestion(1, "Experience",
                "No employment date ranges could be read, so the ATS cannot compute your experience.",
                "Write each role's dates as 'Mon YYYY – Mon YYYY' (or '– Present') on the same line as the job title/company.",
                10.0 - exp.score))
        elif ratio < 1:
            suggestions.append(Suggestion(3, "Experience",
                f"Detected {have_years:.1f} years vs {req_years:g}+ required.",
                "Include all relevant roles (internships, freelance, part-time) with clear date ranges; if you are genuinely "
                "short on years, emphasise depth of impact in your bullets.", 10.0 - exp.score))
    components.append(exp)

    # ------------------------------------------------------------ education (5)
    need_deg = jd_degree_level(job_description)
    edu_text = "\n".join(sections.get("education", []))
    if not edu_text:   # no Education heading: only trust lines that look like a qualification
        edu_text = "\n".join(l for l in resume_text.splitlines()
                             if re.search(r"universit|college|institute|school|academy|\b(?:19|20)\d{2}\b|degree|\bin\s+[A-Z]", l))
    have_deg = resume_degree_level(edu_text)
    edu = Component("education", "Education", 0.0, 5.0)
    if need_deg is None:
        edu.score = 5.0
        edu.details.append("No degree requirement stated in the job description (full credit).")
    else:
        if have_deg is not None and have_deg >= need_deg:
            edu.score = 5.0
        elif have_deg is not None and have_deg == need_deg - 1:
            edu.score = 2.5
        edu.details.append(f"Required: {DEGREE_NAMES[need_deg]}; detected: {DEGREE_NAMES.get(have_deg, 'none')}.")
        if edu.score < 5:
            suggestions.append(Suggestion(2 if have_deg is None else 4, "Education",
                "Degree not detected." if have_deg is None else "Degree level below the stated requirement.",
                "Spell the degree out in an 'Education' section (e.g. 'Bachelor of Technology (B.Tech) in Computer "
                "Science, XYZ University, 2022') so parsers recognise it.", 5.0 - edu.score))
    components.append(edu)

    # ------------------------------------------------------------ structure & parsing (15)
    st = Component("structure", "Structure & parsing", 0.0, 15.0)
    has_email = bool(EMAIL_RE.search(resume_text))
    has_phone = bool(PHONE_RE.search(resume_text))
    has_profile = bool(PROFILE_RE.search(resume_text))
    st.score += 2 * has_email + 2 * has_phone + 1 * has_profile
    missing_contact = [n for n, ok in (("email", has_email), ("phone number", has_phone), ("LinkedIn/GitHub/portfolio link", has_profile)) if not ok]
    if missing_contact:
        suggestions.append(Suggestion(1 if not has_email else 3, "Contact",
            "Missing contact details: " + ", ".join(missing_contact) + ".",
            "Put email, phone and a LinkedIn/GitHub URL as plain text at the top (not inside a header image or text box).",
            2 * (not has_email) + 2 * (not has_phone) + 1 * (not has_profile)))

    sec_points = {"experience": 3.0, "education": 2.0, "skills": 2.0, "summary": 1.0}
    got = []
    for sec, pts in sec_points.items():
        present = sec in headings
        if sec == "experience" and not present and ("projects" in headings or "internships" in headings):
            st.score += 2.0
            got.append("projects/internships")
            continue
        if present:
            st.score += pts
            got.append(sec)
    miss_secs = [s for s in sec_points if s not in headings and not (s == "experience" and ("projects" in headings or "internships" in headings))]
    if miss_secs:
        suggestions.append(Suggestion(1 if "experience" in miss_secs or "skills" in miss_secs else 3, "Sections",
            "No recognisable heading for: " + ", ".join(s.capitalize() for s in miss_secs) + ".",
            "Use standard headings on their own line - 'Summary', 'Experience', 'Education', 'Skills'. Creative headings "
            "('My Journey', 'What I Know') and headings inside images/tables are often missed by ATS parsers.",
            sum(sec_points[s] for s in miss_secs)))
    dates_ok = n_ranges > 0
    st.score += 2.0 if dates_ok else 0.0
    st.details.append("Contact: " + ", ".join(f"{n} {'✓' if ok else '✗'}" for n, ok in (("email", has_email), ("phone", has_phone), ("profile link", has_profile))))
    st.details.append("Section headings found: " + (", ".join(headings) if headings else "none"))
    st.details.append(f"Date ranges parsed: {n_ranges}")
    components.append(st)

    # ------------------------------------------------------------ content quality (15)
    cq = Component("content", "Content quality", 0.0, 15.0)
    lines = [l.strip() for l in resume_text.splitlines() if l.strip()]
    content_lines = [l for l in lines if len(l.split()) >= 5]
    bullets = [l for l in lines if _BULLET_RE.match(l)] or content_lines
    quantified = [b for b in bullets if _NUMBER_IMPACT_RE.search(DATE_RANGE_RE.sub("", b))]
    q_target = 5
    cq.score += 5.0 * min(len(quantified) / q_target, 1.0)

    def first_word(l: str) -> str:
        w = _BULLET_RE.sub("", l).strip().split()
        return re.sub(r"[^a-z]", "", w[0].lower()) if w else ""
    action = [b for b in bullets if first_word(b) in ACTION_VERBS]
    action_ratio = len(action) / len(bullets) if bullets else 0.0
    cq.score += 4.0 * min(action_ratio / 0.5, 1.0)

    wc = _word_count(resume_text)
    if 350 <= wc <= 900:
        len_pts = 4.0
    elif 200 <= wc < 350 or 900 < wc <= 1300:
        len_pts = 2.0
    else:
        len_pts = 0.0
    cq.score += len_pts

    weak_hits = sum(len(re.findall(p, resume_text, re.I)) for p in WEAK_PHRASES)
    pronoun_hits = len(re.findall(r"(?:^|[•\-\*]\s*)(?:I|my|me)\b", resume_text, re.M))
    weak_pts = 2.0 if weak_hits + pronoun_hits <= 1 else (1.0 if weak_hits + pronoun_hits <= 4 else 0.0)
    cq.score += weak_pts
    cq.details.append(f"{len(quantified)} bullet(s) with measurable results (target ≥ {q_target}).")
    cq.details.append(f"{action_ratio:.0%} of bullets start with a strong action verb (target ≥ 50%).")
    cq.details.append(f"Length: {wc} words (ideal 350–900).")
    if weak_hits + pronoun_hits:
        cq.details.append(f"{weak_hits} weak phrase(s) ('responsible for', 'worked on', ...) and {pronoun_hits} first-person pronoun(s).")
    components.append(cq)

    if len(quantified) < q_target:
        suggestions.append(Suggestion(2, "Impact",
            f"Only {len(quantified)} bullet(s) contain a measurable result.",
            "Add numbers to your strongest bullets: %, ₹/$, time saved, users served, scale (e.g. 'Cut API latency 40% "
            "for 2M monthly users').", 5.0 * (1 - min(len(quantified) / q_target, 1.0))))
    if action_ratio < 0.5:
        suggestions.append(Suggestion(3, "Wording",
            f"Only {action_ratio:.0%} of bullets start with an action verb.",
            "Start bullets with verbs like Built, Led, Automated, Reduced, Launched, Optimized.",
            4.0 * (1 - min(action_ratio / 0.5, 1.0))))
    if len_pts < 4:
        if wc < 350:
            fix = f"Your resume has {wc} words. Expand to 350–900 by detailing projects/roles: problem, what you did, tools, result."
        else:
            fix = f"Your resume has {wc} words. Trim to under 900 by cutting old/irrelevant roles and merging similar bullets."
        suggestions.append(Suggestion(3, "Length", f"Length ({wc} words) is outside the ideal range.", fix, 4.0 - len_pts))
    if weak_pts < 2:
        suggestions.append(Suggestion(4, "Wording",
            "Weak/passive phrasing found ('responsible for', 'worked on', 'helped with', first-person 'I').",
            "Replace with outcome-first statements: 'Responsible for testing' → 'Automated 300 regression tests, cutting release time by 2 days'.",
            2.0 - weak_pts))

    if copied_lines:
        suggestions.append(Suggestion(1, "Integrity",
            f"{copied_lines} line(s) appear to be copied from the job description; they were ignored for scoring.",
            "Describe your own experience in your own words. Pasting the posting is detected by ATS tools and recruiters.", 0.0))
    total = round(sum(c.score for c in components), 1)
    total = max(0.0, min(100.0, total))
    suggestions.sort(key=lambda s: (s.priority, -s.potential_points))

    return {
        "score": total,
        "rating": _rating(total),
        "components": [c.to_dict() for c in components],
        "skills": {
            "matched": matched,
            "missing": missing,
            "resume_skills": sorted(resume_skills.keys()),
        },
        "keywords": {"matched": hit_terms, "missing": miss_terms},
        "job_title": title,
        "experience_years_detected": round(have_years, 1),
        "experience_years_required": req_years,
        "sections_found": headings,
        "word_count": wc,
        "suggestions": [s.to_dict() for s in suggestions],
        "max_possible_gain": round(sum(s.potential_points for s in suggestions), 1),
        "excluded_lines": {"copied_from_job_description": copied_lines, "negated_skill_mentions": negated_lines},
    }
