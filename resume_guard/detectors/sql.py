"""SQL injection payload detection for resume text.

Design: resumes legitimately mention SQL ("Wrote complex SELECT queries in
PostgreSQL", "C#", "2019 -- 2021"). So we do NOT flag SQL keywords. We flag
*attack syntax*: quote break-outs, tautologies, UNION-based extraction, stacked
destructive statements, time-based/blind probes, comment truncation after a
quote, and DBMS-specific exploitation primitives. Each rule has a weight; the
verdict comes from the combined risk score, so one weak signal alone never
marks a resume malicious.
"""

from __future__ import annotations

import re
from typing import List

from .base import Finding, Rule, rx, run_rules

Q = r"['\"`‘’“”]"   # quote characters, incl. smart quotes

# a SQL identifier, optionally schema-qualified / quoted
_IDENT = r"[\w\[\]`\"\.]+"
# a statement really ends here (prose like "DROP TABLE cleanup scripts" does not)
_END = r"\s*(?:;|--|#|/\*|\)|'|\"|$|cascade\b)"


def _unbalanced_quote(m: re.Match, text: str) -> bool:
    """admin'-- has an odd number of quotes on its line (a break-out); a quoted
    phrase like 'Employee of the Year' -- 2022 is balanced and is not an attack."""
    q = m.group(1)
    start = text.rfind("\n", 0, m.start()) + 1
    end = text.find("\n", m.end())
    line = text[start: end if end != -1 else len(text)]
    # apostrophes inside words (O'Reilly, don't) are not quotes - unless it is the
    # quote that was matched (admin'--), which is followed by whitespace/comment
    qpos = m.start(1) - start
    line = "".join(" " if (c in "'’" and 0 < i < len(line) - 1 and line[i - 1].isalpha()
                           and line[i + 1].isalpha() and i != qpos) else c
                   for i, c in enumerate(line))
    if q in "'‘’":
        return sum(line.count(c) for c in "'‘’") % 2 == 1
    if q in "\"“”":
        return sum(line.count(c) for c in "\"“”") % 2 == 1
    return line.count(q) % 2 == 1

RULES: List[Rule] = [
    # --- tautologies / auth bypass -------------------------------------------------
    Rule("sqli.tautology_quoted", "Quote break-out followed by a tautology (e.g. ' OR '1'='1)",
         rx(Q + r"[\s)]*(?:or|and|\|\||&&)\s+\(*\s*" + Q + r"?\s*(\w+)\s*" + Q + r"?\s*(?:=|<>|!=|\blike\b|>=|<=)\s*" + Q + r"?\s*\w+"), 45),
    Rule("sqli.tautology_numeric", "Numeric tautology used for auth bypass (OR 1=1)",
         rx(r"\b(?:or|and)\s+\(?\s*(\d+)\s*=\s*\1\b(?!\s*(?:%|years?|people|members|engineers))"), 30),
    Rule("sqli.tautology_comment", "Tautology terminated by a SQL comment (OR 1=1 --)",
         rx(r"\b(?:or|and)\s+\(?\s*(\w+)\s*(?:=|>|<|>=|<=)\s*\w+\s*\)?\s?(?:--|#|/\*)"), 45),
    Rule("sqli.quote_bool_comparison", "Quote break-out + boolean operator + comparison/subquery",
         rx(Q + r"[\s)]*(?:or|and)\s+(?:\d+\s*(?:>|<|>=|<=|<>|!=)\s*\d+|\w+\s+is\s+not\s+null|\d+\s+in\s*\(\s*select|\w+\s*(?:=|>|<|like)\s*\(\s*select|\(\s*select\b)"), 45),
    Rule("sqli.concat_tautology", "String-concatenation break-out ('||'1'='1, '||(SELECT ...)||')",
         rx(Q + r"\s?\|\|\s?(?:" + Q + r"\w*" + Q + r"\s?=\s?" + Q + r"|\(\s*select\b)"), 45),
    Rule("sqli.or_true_comment", "OR TRUE / OR 1 followed by a SQL comment",
         rx(r"\bor\s+(?:true|1|not\s+false)\s*(?:--|#|/\*)"), 40),
    Rule("sqli.quote_comment", "Quote break-out terminated by a SQL comment (e.g. admin'--)",
         rx(r"\w(" + Q + r")[\s)]*;?\s?(?:--(?:\s|$)|#(?:\s|$)|/\*)"), 40, validator=_unbalanced_quote),
    Rule("sqli.empty_string_tautology", "Empty-string tautology (\" or \"\"=\")",
         rx(Q + r"\s*(?:or|\|\|)\s*" + Q + r"{2}\s*=\s*" + Q), 45),

    # --- UNION based ---------------------------------------------------------------
    Rule("sqli.union_select", "UNION SELECT data-extraction payload",
         rx(r"\bunion\b(?:\s+(?:all|distinct))?\s+\(?\s*select\b"), 45),
    Rule("sqli.select_null_list", "SELECT NULL,NULL,... column-count probing",
         rx(r"\bselect\s+(?:null\s*,\s*){2,}null\b"), 40),
    Rule("sqli.order_by_probe", "ORDER BY <n> column-count probing with comment",
         rx(r"\border\s+by\s+\d+\s*(?:--|#|/\*)"), 35),

    # --- stacked / destructive statements -----------------------------------------
    Rule("sqli.stacked_drop", "Stacked DROP statement",
         rx(r";\s*drop\s+(?:table|database|schema|user|view|procedure)\s+(?:if\s+exists\s+)?" + _IDENT + _END), 50),
    Rule("sqli.stacked_dml", "Stacked DELETE/INSERT/UPDATE/TRUNCATE statement",
         rx(r";\s*(?:delete\s+from\s+" + _IDENT + r"\s*(?:where\b|;|--|#|$)|insert\s+into\s+" + _IDENT + r"\s*(?:\(|values\b|select\b)"
            r"|update\s+" + _IDENT + r"\s+set\s+\w+\s*=|truncate\s+(?:table\s+)?" + _IDENT + _END + ")"), 45),
    Rule("sqli.stacked_ddl", "Stacked ALTER/CREATE/GRANT/SHUTDOWN statement",
         rx(r";\s*(?:alter\s+(?:table|user|login|database)|create\s+(?:user|login|table)|grant\s+\w+\s+on|shutdown\b|declare\s+@\w+)"), 45),
    Rule("sqli.drop_table", "DROP TABLE / DROP DATABASE statement",
         rx(r"\bdrop\s+(?:table|database)\s+(?:if\s+exists\s+)?" + _IDENT + _END), 30),

    # --- blind / time based --------------------------------------------------------
    Rule("sqli.time_based", "Time-based blind injection (SLEEP / PG_SLEEP / WAITFOR / BENCHMARK)",
         rx(r"(?:\b(?:and|or|select|then|else)\s+\(?|[;'\"(=]\s?)sleep\s*\(\s*\d+(?:\.\d+)?\s*\)|\bpg_sleep\s*\(\s*\d+|\bwaitfor\s+delay\s+" + Q + r"|\bbenchmark\s*\(\s*\d+\s*,|\bdbms_(?:lock\.sleep|pipe\.receive_message)\b"), 45),
    Rule("sqli.conditional_blind", "Boolean/conditional blind probe (IF(... ,SLEEP) / CASE WHEN ... THEN)",
         rx(r"\bif\s*\(\s*[^)]{1,60},\s*(?:sleep|benchmark)\s*\(|\bcase\s+when\s+\(?\s*\d+\s*=\s*\d+"), 40),

    Rule("sqli.blind_substring", "Blind extraction (ASCII(SUBSTRING((SELECT ...))))",
         rx(r"\b(?:ascii|ord|length|hex)\s*\(\s*(?:substr(?:ing)?|mid)\s*\(\s*\(?\s*select\b"), 45),
    Rule("sqli.subquery_probe", "Injected subquery reading data or DB metadata",
         rx(r"\(\s*select\s+(?:[\w*.,\s]{1,60}\s+from\s+\w+|@@\w+|\w*version\s*\(|user\s*\(|database\s*\(|current_user)"), 30),

    # --- error based / exploitation primitives ------------------------------------
    Rule("sqli.error_based", "Error-based extraction function (EXTRACTVALUE / UPDATEXML / CONVERT(int,...))",
         rx(r"\b(?:extractvalue|updatexml)\s*\(|\bconvert\s*\(\s*int\s*,\s*\(?\s*select\b"), 40),
    Rule("sqli.system_procs", "Dangerous stored procedure (xp_cmdshell, sp_executesql, ...)",
         rx(r"\b(?:xp_cmdshell|xp_regread|xp_dirtree|sp_executesql|sp_oacreate|sp_makewebtask|sp_configure)\b"), 50),
    Rule("sqli.file_access", "File read/write primitive (LOAD_FILE / INTO OUTFILE / COPY ... PROGRAM)",
         rx(r"\bload_file\s*\(|\binto\s+(?:out|dump)file\b|\bcopy\s+\w+\s+(?:from|to)\s+program\b"), 50),
    Rule("sqli.schema_enum", "Schema enumeration (information_schema, sqlite_master, @@version, ...)",
         rx(r"\binformation_schema\s*\.\s*(?:tables|columns|schemata)\b|\bsqlite_master\b|@@version\b|\bpg_catalog\s*\.\s*pg_\w+|\bmysql\s*\.\s*user\b|\bsys\s*\.\s*(?:objects|tables|databases|sql_logins)\b"), 35),
    Rule("sqli.char_encoding", "CHAR()/CONCAT(0x..) encoding typical of filter evasion",
         rx(r"\b(?:char|chr)\s*\(\s*\d{2,3}\s*(?:,\s*\d{2,3}\s*){3,}\)|\bconcat(?:_ws)?\s*\([^)]{0,40}0x[0-9a-f]{4,}"), 30),
    Rule("sqli.hex_blob", "Long hexadecimal literal (encoded payload)",
         rx(r"\b0x[0-9a-f]{24,}\b"), 15),

    # --- weaker signals (only matter in combination) ------------------------------
    Rule("sqli.select_where_literal", "Raw SELECT ... FROM ... WHERE query with quoted literal",
         rx(r"\bselect\s+[\w\*,\s\.]{1,80}\s+from\s+[\w\.\[\]`\"]+\s+where\s+[\w\.]+\s*=\s*" + Q), 15),
    Rule("sqli.comment_obfuscation", "Inline comment used to split keywords (UN/**/ION, SEL/**/ECT)",
         rx(r"\w/\*[^*]{0,10}\*/\w|\b(?:union|select|or|and)/\*[^*]{0,10}\*/"), 25),
]


_COMMENT_RULE = [r for r in RULES if r.rule_id == "sqli.comment_obfuscation"]
_MAIN_RULES = [r for r in RULES if r.rule_id != "sqli.comment_obfuscation"]


def detect_sql_injection(text: str, channel: str = "visible") -> List[Finding]:
    if not text:
        return []
    multiplier = 1.5 if channel != "visible" else 1.0
    # Inline comments are removed so "UNION/**/SELECT" is seen as "UNION SELECT";
    # the comment trick itself is detected on the original text.
    findings: List[Finding] = []
    # MySQL versioned comments /*!50000UNION*/ execute their content: unwrap them
    text = re.sub(r"/\*!\d{0,6}\s*([^*]{0,40}?)\s*\*/", r" \1 ", text)
    if re.search(r"/\*[^*]{0,10}\*/", text):
        # "UN/**/ION" must become UNION, "UNION/**/ALL/**/SELECT" must become
        # "UNION ALL SELECT": scan both variants (findings are de-duplicated later)
        variants = [re.sub(r"/\*[^*]{0,10}\*/", "", text), re.sub(r"/\*[^*]{0,10}\*/", " ", text)]
        findings += run_rules(_COMMENT_RULE, text, "sql_injection", channel, hidden_multiplier=multiplier)
    else:
        variants = [text]
    seen = set()
    for v in variants:
        for f in run_rules(_MAIN_RULES, v, "sql_injection", channel, hidden_multiplier=multiplier):
            if f.rule_id not in seen:
                seen.add(f.rule_id)
                findings.append(f)
    return findings


MALICIOUS_AT = 40
SUSPICIOUS_AT = 15
