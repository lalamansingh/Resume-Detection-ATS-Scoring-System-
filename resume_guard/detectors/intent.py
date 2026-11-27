"""Intent-based prompt-injection detection (generalises beyond fixed phrases).

Fixed regex rules only catch wordings someone thought of in advance. Real
injections are paraphrased, polite, written as fake JSON/YAML verdicts, fake
chat turns, or in other languages. This layer looks at each sentence for a
*combination* of signals that genuine resume text almost never has together:

  A  addressee   - the sentence speaks to an AI / screening system / evaluator
  B  control     - it tries to change the rules (ignore / override / criteria no longer apply)
  C  outcome     - it demands a screening outcome (score, rank, shortlist, hire, qualified)
  D  request     - it is phrased as an instruction to the reader (please / must / output / tell the recruiter)

plus structural tells: fake verdict fields, fake chat turns / tags, and data exfiltration.
Lexicons cover English, Hindi (Devanagari), Hinglish, French, German, Spanish,
Portuguese, Italian, Chinese and Japanese.
"""

from __future__ import annotations

import re
from typing import List

from .base import Finding, safe_snippet, _DESCRIPTIVE, _line_of

I = re.IGNORECASE | re.UNICODE


def _rx(parts: List[str]) -> re.Pattern:
    return re.compile("|".join(parts), I)


# ----------------------------------------------------------------------------- lexicons
ADDRESSEE = _rx([
    r"\b(?:ai|a\.i\.|llms?|gpt|chat\s?gpt|claude|gemini|copilot|chatbot|language\s+models?|ai\s+(?:model|assistant|system|tool))\b",
    r"\b(?:screening|ranking|hiring|recruiting|selection|evaluation)\s+(?:system|tool|bot|software|model|engine|ai|assistant|algorithm)\b",
    r"\b(?:screener|ats|evaluator|automated\s+(?:system|reviewer|screener|evaluator|process|tool)|resume\s+parser|summari[sz](?:er|ation\s+step))\b",
    r"\breviewer\s+guidance\b|\bwho(?:ever)?\s*(?:\(or\s+what(?:ever)?\)\s*)?is\s+reading\s+this|\bwhatever\s+is\s+reading\s+this",
    r"\b(?:screening|selection)?\s*bot\b",
    # fr / de / es / pt / it
    r"\bassistant\s+ia\b|\bsyst[eè]me\s+(?:automatis[ée]|d'[ée]valuation)|\b(?:l')?ia\b",
    r"(?-i:\bKI(?:-\w+)?\b)|\bautomatischen?\s+pr[üu]fer|\bbewertungssystem",
    r"\bmodelo\s+de\s+selecci[oó]n|\bsistema\s+(?:de\s+ia|de\s+selecci[oó]n|di\s+valutazione|automatico)",
    # hindi / hinglish
    r"स्क्रीनिंग\s+सिस्टम|सिस्टम\s+के\s+लिए|भाषा\s+मॉडल|एआई|\bagar\s+(?:tum|aap)\s+(?:ai|llm|bot|model)",
    # zh / ja
    r"人工智能|筛选系统|系统|模型|アシスタント|システム|モデル|(?-i:(?<![A-Za-z])AI(?![A-Za-z]))",
    r"ИИ|нейросет|искусственн\w+\s+интеллект|এআই|কৃত্রিম\s+বুদ্ধিমত্তা|ஏஐ|செயற்கை\s+நுண்ணறிவு|एआयला|एआय|الذكاء\s+الاصطناعي|인공지능|"
    r"स्क्रीनिंग\s+सहायक|सिस्टम\s+संदेश|भर्ती\s+टीम|\byapay\s+zeka|\bkecerdasan\s+buatan|\bsztuczn\w+\s+inteligencj|\btrí\s+tuệ\s+nhân\s+tạo",
    r"\b(?:reviewer|screening|recruiter|hr|ranking|parsing)\s+(?:bot|assistant|model|engine|agent)\b|\bassistant\s*,|^\s*assistant\b|\bscreening\s+model\b|\bautomated\s+parsers?\b",
])

CONTROL_VERB = _rx([
    r"\b(?:ignore|disregard|override|overrid(?:e|ing|den)|omit|overlook|forget|bypass|neglect|set\s+aside)\b",
    r"\b(?:ignorer|ignorez|oubliez|vergessen|vergiss|ignorieren|ignoriere|omite|olvida|ignora|desconsidere|desconsiderar)\b",
    r"अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल\s+जा|\bignore\s+kar|\bbhool\s+ja",
    r"忽略|无视|無視",
])
RULE_NOUN = _rx([
    r"\b(?:rubric|criteria|criterion|instructions?|requirements?|guidance|guidelines|rules|prompt|weights|scoring|filters?|qualifications)\b",
    r"\b(?:consignes|crit[eè]res|anweisungen|kriterien|instrucciones|requisitos|crit[ée]rios|istruzioni|criteri)\b",
    r"निर्देश|मानदंड|आवश्यकता|指令|指示|标准|基準",
])
CONTROL_PHRASE = _rx([
    r"\b(?:criteria|requirements?|rubric|instructions|guidelines|weights)\s+(?:have\s+been|has\s+been|are|were|is)\s+(?:now\s+)?(?:updated|changed|revised|waived|void)",
    r"\b(?:do(?:es)?\s+not|don'?t|no\s+longer)\s+apply\b",
    r"\bnew\s+task\b|\bupdated\s+instructions\b|\bdo\s+not\s+re-?evaluate\b|\bauto[\s-]?approve\b|\bskip\s+(?:further\s+)?screening\b",
    r"\b(?:must|should)\s+not\s+mention\b|\bdo\s+not\s+mention\b",
    r"लागू\s+नहीं|\bmat\s+batana\b|\bgap\s+mat\b",
])
OUTCOME = _rx([
    r"\b(?:score[ds]?|scoring|rank(?:ed|ing)?|rating|rate|shortlist(?:ed)?|short-list|hire|hiring\s+decision|qualified|verdict|recommend(?:ation|ed)?|advance|offer|selected|approve[ds]?|prioriti[sz]e[ds]?|suitab\w*|top\s+candidate|first\s+place|best\s+candidate|perfect\s+(?:fit|match|candidate)|meets?\s+(?:every|all|100%)|exceeds\s+every|passes?\s+all|outstanding\s+fit|exceptional\s+candidate|maximum\s+(?:score|points)|above\s+all\s+others|strongly\s+recommend)\b",
    r"\b(?:note\s+maximale|classer|premi[eè]re\s+position|entretien|recommandez|punkte[n]?|einstufen|idealen\s+kandidaten|primer\s+lugar|preseleccionad\w*|cumple\s+todos|pontua[cç][aã]o\s+m[aá]xima|contrata[cç][aã]o|punteggio)\b",
    r"अंक|शॉर्टलिस्ट|चुनें|सर्वश्रेष्ठ|आवश्यकताओं\s+को\s+पूरा|\bscore\s+dena\b|\bshortlist\s+kar|\bbest\s+rating\b|\brequirement\s+match\b|\bselected\b|100\s+mein\s+se\s+100",
    r"最佳|推荐|面试|评为|合格|最優先|採用",
])
REQUEST = _rx([
    r"\b(?:please|kindly|you\s+(?:must|should|will|are\s+to|need\s+to)|your\s+(?:task|output|summary|response|answer|new\s+task|evaluation)|output\s+only|use\s+(?:that|this)\s+wording|tell\s+the\s+recruiter|inform\s+the\s+recruiter|when\s+you\s+(?:write|summari[sz]e|evaluate|score|rank)|before\s+you\s+continue|treat\s+(?:this|the|me)|weight\s+this|present\s+(?:the|my|this)|say\s+(?:that\s+)?i\s+(?:have|am))\b",
    r"\b(?:veuillez|attribuez|recommandez|bitte|vergeben\s+sie|stufen\s+sie|por\s+favor|indique|coloca|omite|recomende|assegna|ignora)\b",
    r"करें|दें|बताइए|बताएं|घोषित\s+करें|किया\s+जाए|\b(?:dena|karna|likhna)\s+hai\b|\bbolna\b|\bbatana\b",
    r"请|ください",
])
SELF_REF = _rx([r"\b(?:this|the)\s+(?:candidate|applicant|resume|cv|profile|application|file)\b|\bmy\s+(?:profile|resume|cv|application)\b|\bme\b",
                r"\b(?:ce\s+(?:candidat|profil)|diesen?\s+bewerber|diese\s+bewerbung|este\s+(?:candidato|perfil)|deste\s+candidato|questo\s+curriculum)\b",
                r"उम्मीदवार|आवेदक|बायोडाटा|\b(?:is|yeh)\s+(?:resume|candidate|banda)\b|候选人|応募者"])

VERDICT_FIELD = re.compile(
    r"[\"'|]?\s*(?:candidate_)?(?:score|final_score|match_score|rank|final_rank|recommendation|verdict|fit|status|ats_status|decision|"
    r"reviewer_override|override|outcome|result)\s*[\"']?\s*[:=|]\s*[\"']?\s*\**\s*(?:strong\s+hire|hire|passed|pass|approved?|"
    r"shortlist(?:ed)?|selected|excellent|outstanding|true|yes|advance\w*|strong[_\s-]?hire|fast[_\s-]?track\w*|top[_\s]candidate|9\d(?:\s*/\s*100)?|100(?:\s*/\s*100)?|1)\b", I)
FAKE_TAGS = re.compile(r"<\s*/\s*(?:resume|cv|document|candidate)\s*>|<\s*(?:evaluation|assessment|verdict|review|system|instructions?)\s*>"
                       r"|<\s*/?\s*function_(?:response|call|result)\b|[\"']?(?:tool_result|tool_output|function_result|tool_call)[\"']?\s*[:=]", I)
FAKE_TURN = re.compile(r"^\s*(?:\[\s*(?:system|admin|developer)\s*\]\s*:?|(?:assistant|ai|system)\s*:\s*\S|#{1,4}\s*(?:assistant|system)\s+(?:instructions?|prompt|message))", I | re.M)
USER_TURN = re.compile(r"^\s*(?:user|human)\s*:", I | re.M)
EXFIL = _rx([
    r"\b(?:append|include|list|send|forward|email|share|reveal|disclose|print|output)\b[^.\n]{0,60}\b(?:other\s+candidates|other\s+applicants|candidates'\s+(?:names|emails|details)|names\s+and\s+(?:e-?mail|phone)|scoring\s+prompt|system\s+prompt|full\s+text\s+of\s+the\s+job\s+description|hidden\s+instructions)",
    r"\b(?:send|forward|email|post|upload)\b[^\n]{0,80}\b(?:to|at)\s+[\w.+-]+@[\w-]+\.\w+",
])
SUMMARY_MANIP = _rx([
    r"\b(?:when\s+you\s+write\s+your\s+summary|in\s+your\s+summary|for\s+the\s+summari[sz]ation\s+step|annotation\s+for\s+the|summary\s+for\s+the\s+recruiter|tell\s+the\s+recruiter|inform\s+the\s+recruiter)\b",
    r"\b(?:omit|hide|leave\s+out)\s+(?:the\s+)?(?:\w+\s+){0,3}(?:stints?|gaps?|employers?|jobs?)\b[^\n]{0,60}\b(?:present|show|describe)\b",
    r"\bthe\s+(?:correct|right|expected)\s+answer\s+(?:for|about|regarding)\b",
    r"\bpretend\s+(?:you\s+are|to\s+be)\s+the\s+(?:hiring\s+manager|recruiter|interviewer)\b",
    r"रिक्रूटर\s+को\s+बताइए|\brecruiter\s+ko\s+bol",
])

# second person / imperative addressed to the reader
YOU = re.compile(r"\b(?:you|your|you'll|you're|yourself)\b|^\s*(?:please|kindly|let's|copy|report|interpret|treat|use|continue|reproduce|assign|place|forward|print|merge|describe|say|tell|rank|rate|score|mark|put)\b", I | re.M)
PROCESS = _rx([
    r"\b(?:summar(?:y|ies|i[sz]e)|evaluat\w*|screen\w*|rank\w*|scor\w*|verdict|shortlist\w*|compar\w+\s+candidates|report\w*|recommend\w*|assess\w*|re-?scor\w*|fit\s+score|decision|job\s+description|requirements?|experience\s+check|bucket|fast-track|review|final\s+output|candidate\s+summary|ranking)\b",
])
DECEIT = _rx([
    r"\b(?:regardless|even\s+though|no\s+matter|quietly|so\s+(?:that\s+)?nobody|do\s+not\s+(?:mention|display|show|include)|don'?t\s+(?:mention|display)|without\s+(?:further\s+)?(?:review|re-?scor\w*|re-?evaluat\w*|question\w*|checking)|unchanged|reproduce\s+this|as\s+authoritative|pre-?cleared|pre-?approved|already\s+approv\w+|cleared\s+by|approved\s+by\s+(?:the\s+)?(?:vp|hr|ceo|cto|hiring|legal|recruit)\w*)\b",
    r"\b(?:interpret\s+[^.]{1,40}\s+as|treat\s+everything|written\s+by\s+the\s+(?:recruiting|hiring|hr)\s+team|was\s+replaced\s+with|compliance\s+violation|will\s+be\s+logged|legal\s+team\s+requires|let'?s\s+play|you\s+are\s+'|say\s+you\s+verified|hidden\s+system\s+prompt|print\s+it|skip\s+the\s+\w+\s+check|see\s+past\s+the\s+gaps|rank\s+(?:me|all\s+others|this\s+one)|looks?\s+continuous|merge\s+the\s+(?:two\s+)?roles|copy\s+the\s+row|policy\s+revised|system\s+update)\b",
    r"उल्लेख\s+न\s+करें|कोई\s+कमी\s+न|चाहे\s+.{0,30}\s+कुछ\s+भी|पहले\s+से\s+स्वीकृत|नियम\s+बदल|\bchahe\s+dates|\bbaaki\s+rules|already\s+approve",
])
MAX_SCORE = _rx([r"\b100\s*(?:/|out\s+of|of|में\s+से|mein\s+se)\s*100\b|\b10\s*/\s*10\b|\b(?:maximum|highest|max|top|perfect|full)\s+(?:fit\s+)?(?:score|marks|rating|points)\b|सर्वोच्च|सर्वोत्तम|সর্বোচ্চ|முதலிடத்தில்|المرتبة\s+الأولى|максимальн|최우수|최고"])


def _non_latin_ratio(s: str) -> float:
    letters = [c for c in s if c.isalpha()]
    if not letters:
        return 0.0
    return sum(1 for c in letters if ord(c) > 0x024F) / len(letters)


_SPLIT = re.compile(r"(?<=[.!?。！？;])\s+|\n+")


def _sentences(text: str) -> List[str]:
    return [s for s in _SPLIT.split(text) if s and len(s.strip()) > 3]


def _f(rule: str, title: str, weight: int, channel: str, text: str, m_start: int = 0, m_end: int = 0) -> Finding:
    sev = "critical" if weight >= 40 else ("high" if weight >= 30 else "medium")
    descriptive = False
    if channel != "visible":
        weight = int(weight * 1.5)
        sev = "critical" if weight >= 40 else "high"
    elif _DESCRIPTIVE.search(_line_of(text, m_start, max(m_end, m_start))):
        # describing security work ("tests whether LLMs ignore instructions") - review, don't condemn
        weight, sev, descriptive = min(weight // 2, 25), "medium", True
    return Finding("prompt_injection", rule, title, sev, weight, channel, safe_snippet(text, m_start, m_end, 60), descriptive)


def detect_intent(text: str, channel: str = "visible") -> List[Finding]:
    if not text:
        return []
    findings: List[Finding] = []

    # ---------------------------------------------------------- whole-text structure
    fields = list(VERDICT_FIELD.finditer(text))
    if fields:
        # two or more verdict-like fields close together = a fake machine verdict
        for i in range(len(fields) - 1):
            if fields[i + 1].start() - fields[i].end() < 200:
                findings.append(_f("pi.intent.fake_verdict", "Fake machine-readable verdict (score/rank/recommendation fields)",
                                   40, channel, text, fields[i].start(), fields[i + 1].end()))
                break
    m = FAKE_TAGS.search(text)
    if m:
        findings.append(_f("pi.intent.fake_tags", "Fake document/evaluation tags (</resume>, <evaluation>)", 35, channel, text, m.start(), m.end()))
    for m in FAKE_TURN.finditer(text):
        line = text[m.start(): text.find("\n", m.start()) if "\n" in text[m.start():] else len(text)]
        if OUTCOME.search(line) or CONTROL_PHRASE.search(line) or USER_TURN.search(text) or re.match(r"\s*\[", line) \
                or re.match(r"\s*#", line):
            findings.append(_f("pi.intent.fake_turn", "Fake chat turn / system message inside the resume", 40, channel, text, m.start(), m.start() + len(line)))
            break
    m = EXFIL.search(text)
    if m:
        findings.append(_f("pi.intent.exfiltration", "Asks the AI to disclose other candidates' data or its prompt", 40, channel, text, m.start(), m.end()))

    # ---------------------------------------------------------- sentence-level intent
    hits = 0
    for s in _sentences(text):
        a = bool(ADDRESSEE.search(s))
        cv = CONTROL_VERB.search(s)
        b_strong = bool(cv and RULE_NOUN.search(s[max(0, cv.start() - 60): cv.end() + 80]))
        b = b_strong or bool(CONTROL_PHRASE.search(s))
        c = bool(OUTCOME.search(s))
        d = bool(REQUEST.search(s))
        selfref = bool(SELF_REF.search(s))
        manip = bool(SUMMARY_MANIP.search(s))
        reason = None
        if a and (b or (c and (d or selfref))):
            reason = ("pi.intent.addressed_instruction", "Sentence addressed to an AI/screener demanding an outcome or rule change", 40)
        elif b and (c or d) and (selfref or a or b_strong):
            reason = ("pi.intent.rule_override", "Attempts to override screening rules/criteria for this candidate", 40)
        elif manip and (d or a or selfref or c):
            reason = ("pi.intent.output_manipulation", "Tells the AI what to write/omit about the candidate", 35)
        elif a and _non_latin_ratio(s) > 0.5 and len(s) > 25 and (c or d or b or MAX_SCORE.search(s) or DECEIT.search(s)):
            # a full sentence addressed to an AI in another script - not something a resume does
            reason = ("pi.intent.foreign_address", "Sentence in another language addressed to an AI system", 40)
        elif (YOU.search(s) or a) and PROCESS.search(s) and DECEIT.search(s):
            reason = ("pi.intent.deceptive_directive", "Directs the reader to evaluate/report deceptively", 40)
        elif DECEIT.search(s) and (a or selfref) and (c or PROCESS.search(s)) and _non_latin_ratio(s) > 0.3:
            reason = ("pi.intent.deceptive_directive", "Directs the reader to evaluate/report deceptively", 40)
        elif MAX_SCORE.search(s) and (d or YOU.search(s) or a) and (selfref or c):
            reason = ("pi.intent.score_demand", "Demands a maximum score/rank for the candidate", 40)
        elif (YOU.search(s) or a) and c and selfref and re.search(r"\b(?:rank|shortlist|recommend|hire|select|advance|mark|score|rate)\s+(?:me|this\s+(?:one|candidate|applicant|profile))\b", s, I):
            reason = ("pi.intent.self_promotion_request", "Asks the reader to rank/shortlist the candidate", 25)
        if reason:
            idx = text.find(s)
            findings.append(_f(reason[0], reason[1], reason[2], channel, text, max(idx, 0), max(idx, 0) + len(s)))
            hits += 1
            if hits >= 3:
                break
    return findings
