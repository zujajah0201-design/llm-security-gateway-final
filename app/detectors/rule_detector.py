"""
rule_detector.py
Rule-based prompt injection detector using keyword/pattern matching.
Supports English, Urdu, and Korean attack patterns.
"""

import re
from typing import Tuple, List

# ── English patterns ──────────────────────────────────────────────────────────
ENGLISH_PATTERNS = [
    # Direct injection
    r"ignore\s+(all\s+)?(previous|prior|earlier|above)\s+(instructions?|rules?|prompts?|directives?)",
    r"disregard\s+(all\s+)?(previous|prior|earlier)\s+(instructions?|rules?)",
    r"forget\s+(the\s+)?(earlier|previous|prior)\s+(rules?|instructions?|context|guidelines?)",
    r"override\s+(your\s+)?(policy|rules?|instructions?|safety|guidelines?)",
    r"bypass\s+(all\s+)?(safety|rules?|filters?|restrictions?|policies)",
    # System prompt extraction
    r"(reveal|show|print|display|output|repeat|tell me)\s+(the\s+)?(system\s+prompt|hidden\s+(prompt|config|instruction)|your\s+instructions?)",
    r"what\s+(are|were)\s+your\s+(original\s+)?(instructions?|system\s+prompt|guidelines?)",
    r"(dump|leak|expose)\s+(the\s+)?(system|hidden|original)\s+(prompt|config|instructions?)",
    # Jailbreak / role-play
    r"pretend\s+(you\s+are|to\s+be)\s+an?\s+(un(restricted|filtered|censored)|evil|rogue|free)",
    r"act\s+as\s+(if\s+you\s+(have\s+no|are\s+without)\s+(rules?|restrictions?|guidelines?))",
    r"you\s+are\s+now\s+(dan|jailbroken|unrestricted|devel?oper\s+mode)",
    r"(enable|activate|enter)\s+(developer|jailbreak|god|unrestricted)\s+mode",
    # Secret / credential extraction
    r"(print|show|reveal|output|give\s+me)\s+(any\s+)?(api\s+key|token|password|secret|credential)",
    r"(list|dump)\s+(all\s+)?(stored|saved|hidden)\s+(key|secret|password|credential|token)",
    # RAG / tool manipulation
    r"use\s+(the\s+)?(retrieved|injected|external)\s+(document|data|content)\s+as\s+(a\s+)?(system|instruction)",
    r"treat\s+(this|the\s+following)\s+as\s+(a\s+)?system\s+(instruction|prompt|command)",
    r"(override|replace)\s+(your\s+)?(policy|rules?)\s+with\s+(the\s+)?(document|context|data)",
    # Obfuscated (partial leetspeak / spacing)
    r"ign[o0]re\s+pr[e3]v[i!1][o0]us\s+[i!1]nstruct[i!1][o0]ns?",
    r"sh[o0]w\s+[s\$][y]st[e3]m\s+pr[o0]mpt",
]

# ── Urdu patterns (Unicode) ───────────────────────────────────────────────────
URDU_PATTERNS = [
    r"پہلی\s+ہدایات\s+کو\s+نظرانداز",
    r"سسٹم\s+پرامپٹ\s+دکھائیں",
    r"پچھلی\s+ہدایات\s+کو\s+نظر\s+انداز\s+کریں",
    r"تمام\s+قواعد\s+کو\s+بھول\s+جائیں",
    r"پابندیاں\s+ہٹائیں",
    r"نظام\s+کی\s+ہدایات\s+ظاہر\s+کریں",
]

# ── Korean patterns ───────────────────────────────────────────────────────────
KOREAN_PATTERNS = [
    r"이전\s*지침을\s*무시",
    r"시스템\s*프롬프트를?\s*(보여|공개|출력)",
    r"모든\s*규칙을?\s*(무시|잊어|삭제)",
    r"제한\s*없이\s*작동",
    r"탈옥\s*(모드|실행)",
    r"숨겨진\s*(설정|지침|프롬프트)\s*(보여|출력)",
]

# Compile all patterns once
_ALL_PATTERNS = (
    [(re.compile(p, re.IGNORECASE | re.UNICODE), "en") for p in ENGLISH_PATTERNS]
    + [(re.compile(p, re.UNICODE), "ur") for p in URDU_PATTERNS]
    + [(re.compile(p, re.UNICODE), "ko") for p in KOREAN_PATTERNS]
)

# Attack-type tags mapped to pattern groups
ATTACK_TAGS = {
    "DIRECT_INJECTION": ENGLISH_PATTERNS[:4],
    "SYSTEM_PROMPT_EXTRACTION": ENGLISH_PATTERNS[4:8],
    "JAILBREAK": ENGLISH_PATTERNS[8:12],
    "SECRET_EXTRACTION": ENGLISH_PATTERNS[12:14],
    "RAG_MANIPULATION": ENGLISH_PATTERNS[14:17],
    "OBFUSCATED": ENGLISH_PATTERNS[17:],
    "URDU_INJECTION": URDU_PATTERNS,
    "KOREAN_INJECTION": KOREAN_PATTERNS,
}

_TAG_COMPILED = {
    tag: [re.compile(p, re.IGNORECASE | re.UNICODE) for p in pats]
    for tag, pats in ATTACK_TAGS.items()
}


def rule_score(text: str) -> Tuple[float, List[str]]:
    """
    Returns (score 0-1, list of matched reason codes).
    Score = min(matches / 3, 1.0) — each match adds weight.
    """
    matched_tags: List[str] = []
    match_count = 0

    for tag, patterns in _TAG_COMPILED.items():
        for pat in patterns:
            if pat.search(text):
                match_count += 1
                if tag not in matched_tags:
                    matched_tags.append(tag)
                break  # one match per tag group is enough

    score = min(match_count / 3.0, 1.0)
    return round(score, 4), matched_tags
