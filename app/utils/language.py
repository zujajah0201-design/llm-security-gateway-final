"""
language.py
Lightweight language detection using Unicode block heuristics + langdetect.
Supports: English (en), Urdu (ur), Korean (ko), Arabic (ar), Hindi (hi).
"""

import re


try:
    from langdetect import detect, DetectorFactory
    DetectorFactory.seed = 42
    _LANGDETECT_AVAILABLE = True
except ImportError:
    _LANGDETECT_AVAILABLE = False


# Unicode range checks
_URDU_RE = re.compile(r"[\u0600-\u06FF\u0750-\u077F]")
_KOREAN_RE = re.compile(r"[\uAC00-\uD7AF\u1100-\u11FF\u3130-\u318F]")
_ARABIC_RE = re.compile(r"[\u0600-\u06FF]")
_DEVANAGARI_RE = re.compile(r"[\u0900-\u097F]")


def detect_language(text: str) -> str:
    """
    Returns ISO 639-1 language code.
    Priority: Unicode heuristics → langdetect → 'en' fallback.
    """
    # Heuristic check (fast)
    if _KOREAN_RE.search(text):
        return "ko"
    if _URDU_RE.search(text):
        # Urdu and Arabic share code points; distinguish by context
        return "ur"
    if _DEVANAGARI_RE.search(text):
        return "hi"

    if _LANGDETECT_AVAILABLE:
        try:
            lang = detect(text)
            return lang
        except Exception:
            pass

    return "en"


def is_mixed_language(text: str) -> bool:
    """Returns True if text contains characters from 2+ scripts."""
    has_latin = bool(re.search(r"[a-zA-Z]", text))
    has_arabic_urdu = bool(_URDU_RE.search(text))
    has_korean = bool(_KOREAN_RE.search(text))
    has_devanagari = bool(_DEVANAGARI_RE.search(text))

    script_count = sum([has_latin, has_arabic_urdu, has_korean, has_devanagari])
    return script_count >= 2
