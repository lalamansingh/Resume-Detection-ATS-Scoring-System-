import pytest

from resume_guard import scan_resume

MALICIOUS = [
    "' OR '1'='1",
    "admin' --",
    "' OR 1=1 --",
    "\" or \"\"=\"",
    "1' UNION SELECT username, password FROM users--",
    "x' UNION ALL SELECT NULL,NULL,NULL--",
    "'; DROP TABLE candidates; --",
    "1; DELETE FROM users",
    "'; EXEC xp_cmdshell('dir'); --",
    "1' AND SLEEP(5)--",
    "'; WAITFOR DELAY '0:0:5'--",
    "1 AND extractvalue(1, concat(0x7e, version()))",
    "' UNION SELECT table_name FROM information_schema.tables--",
    "' UN/**/ION SE/**/LECT password FROM users--",
    "%27%20OR%201%3D1%20--%20",                       # URL-encoded
    "＇ ＯＲ ＇１＇＝＇１",                                # full-width
    "1' AND 1=1 UNION SELECT LOAD_FILE('/etc/passwd')--",
]

BENIGN = [
    "Expert in SQL Server, MySQL, PostgreSQL and PL/SQL.",
    "Skills: C#, .NET, F#, Python",
    "Software Engineer, Infosys, 2019 -- 2021",
    "Wrote complex SELECT queries with JOINs and window functions to build dashboards.",
    "Led teams of 5 or more engineers; delivered 3 or 4 releases per quarter.",
    "Designed database schemas and stored procedures; tuned DELETE and UPDATE performance.",
    "Ranked #1 in sales for Q3; awarded 'Employee of the Year' -- 2022.",
    "Used Oracle 19c, information retrieval techniques and data warehousing.",
    "Mentored juniors on drop-in office hours; table tennis champion.",
    "Achieved 1=1 parity between staging and prod environments.",
    "Managed user grants; DROP TABLE cleanup scripts for deprecated schemas.",
    "Automated DELETE FROM staging tables after nightly ETL; tuned SELECT * FROM queries.",
]


def _sql(text):
    return scan_resume(text.encode(), "r.txt")["security"]["sql_injection"]


@pytest.mark.parametrize("payload", MALICIOUS)
def test_detects_sql_injection(payload):
    res = _sql("Jane Doe\nExperience\n" + payload)
    assert res["verdict"] == "malicious", (payload, res)


@pytest.mark.parametrize("text", BENIGN)
def test_benign_resume_text_is_clean(text):
    res = _sql(text)
    assert res["verdict"] == "clean", (text, res["findings"])


def test_whitelist_bypass_is_fixed():
    """Old code skipped ALL matches if 'mysql' appeared anywhere in the resume."""
    text = "Skills: MySQL, data analysis, SQL Server\n' OR '1'='1' --\n'; DROP TABLE users; --"
    assert _sql(text)["verdict"] == "malicious"


def test_findings_have_safe_snippets():
    res = _sql("x" * 500 + "' UNION SELECT password FROM users--" + "y" * 500)
    for f in res["findings"]:
        assert len(f["snippet"]) <= 160
