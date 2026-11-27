import datetime as dt

import pytest

from resume_guard.scorer import score_resume, compute_experience_months, jd_required_years, classify_jd_skills
from resume_guard.skills import find_skills


def test_requires_job_description(strong_resume):
    for jd in ("", "   ", None):
        with pytest.raises(ValueError):
            score_resume(strong_resume, jd)


def test_deterministic(strong_resume, backend_jd):
    a = score_resume(strong_resume, backend_jd)
    b = score_resume(strong_resume, backend_jd)
    assert a == b


def test_components_sum_to_score(strong_resume, backend_jd):
    r = score_resume(strong_resume, backend_jd)
    assert sum(c["max_score"] for c in r["components"]) == 100
    assert abs(sum(c["score"] for c in r["components"]) - r["score"]) < 0.5


def test_strong_resume_scores_high(strong_resume, backend_jd):
    r = score_resume(strong_resume, backend_jd)
    assert r["score"] >= 85, r
    assert r["rating"] == "Excellent"
    assert not [m for m in r["skills"]["missing"] if m["importance"] == "required"]


def test_weak_resume_scores_low_and_gets_fixes(backend_jd):
    weak = "John\nI am a hard worker. I worked on many things and was responsible for tasks.\nHobbies: cricket"
    r = score_resume(weak, backend_jd)
    assert r["score"] < 35, r["score"]
    areas = {s["area"] for s in r["suggestions"]}
    assert {"Skills", "Contact", "Sections"} <= areas
    assert r["max_possible_gain"] > 50


def test_removing_required_skills_lowers_score(strong_resume, backend_jd):
    full = score_resume(strong_resume, backend_jd)["score"]
    reduced = strong_resume.replace("Kubernetes", "").replace("PostgreSQL", "").replace("AWS", "").replace("EKS", "")
    r = score_resume(reduced, backend_jd)
    assert r["score"] < full
    missing = {m["skill"] for m in r["skills"]["missing"]}
    assert {"Kubernetes", "PostgreSQL", "AWS"} <= missing


def test_required_vs_preferred(backend_jd):
    cls = classify_jd_skills(backend_jd)
    assert cls["Kubernetes"]["importance"] == "required"
    assert cls["Kafka"]["importance"] == "preferred"
    assert cls["GraphQL"]["importance"] == "preferred"


def test_symbol_skills_match():
    found = find_skills("Languages: C++, C#, .NET Core, Node.js, CI/CD, k8s, Postgres")
    for s in ("C++", "C#", ".NET", "Node.js", "CI/CD", "Kubernetes", "PostgreSQL"):
        assert s in found, (s, found)


def test_no_false_skill_matches():
    found = find_skills("I spent the rest of spring going to the gym. Let's go to market.")
    assert not ({"REST APIs", "Spring", "Go"} & set(found)), found


def test_experience_months():
    today = dt.date(2026, 1, 1)
    months, n = compute_experience_months(
        ["Engineer, A — Jan 2020 – Dec 2021", "Engineer, B — 03/2021 - Present", "Intern 2018 - 2019"], today)
    # 2018-01..2019-01 (12) + 2020-01..2026-01 merged (72)
    assert n == 3
    assert months == 84


def test_jd_years():
    assert jd_required_years("Requirements: 3-5 years of experience in Python") == 3
    assert jd_required_years("Minimum 7+ yrs experience") == 7
    assert jd_required_years("Great team, competitive pay") is None


def test_experience_gap_suggestion(backend_jd):
    junior = """Ravi
Experience
Backend Developer, X — Jan 2025 – Present
- Built REST APIs in Django
Education
B.Tech Computer Science 2020 - 2024
Skills
Python, Django"""
    r = score_resume(junior, backend_jd, today=dt.date(2026, 1, 1))
    exp = next(c for c in r["components"] if c["key"] == "experience")
    assert exp["score"] < 5
    assert any(s["area"] == "Experience" for s in r["suggestions"])


def test_jd_without_known_skills_still_scores():
    jd = ("We need a compassionate caregiver for elderly residents. Duties include meal preparation, "
          "medication reminders, companionship and housekeeping. Night shifts required.")
    resume = "Asha\nExperience\nCaregiver 2019 - Present\n- Provided companionship, meal preparation and medication reminders to residents."
    r = score_resume(resume, jd)
    assert 0 < r["score"] <= 100
    assert next(c for c in r["components"] if c["key"] == "terminology")["max_score"] == 55
