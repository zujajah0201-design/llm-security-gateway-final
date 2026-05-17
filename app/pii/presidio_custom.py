"""
presidio_custom.py
Microsoft Presidio PII analyzer + anonymizer with custom recognizers.
Customizations:
  1. CNIC recognizer (Pakistani national ID: XXXXX-XXXXXXX-X)
  2. Student ID recognizer (COMSATS format: FA24-BCS-006)
  3. API Key recognizer (hex/base64 secrets)
  4. Context-aware scoring booster
  5. Composite entity detection (name+email, studentID+email)
"""

import re
from typing import List, Optional

from presidio_analyzer import (
    AnalyzerEngine,
    PatternRecognizer,
    Pattern,
    RecognizerResult,
    EntityRecognizer,
)
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig


# ── 1. CNIC Recognizer ────────────────────────────────────────────────────────
class CNICRecognizer(PatternRecognizer):
    """Detects Pakistani CNIC: 35202-1234567-1"""
    PATTERNS = [
        Pattern(
            "CNIC_FORMAT",
            r"\b\d{5}-\d{7}-\d\b",
            score=0.95,
        )
    ]
    CONTEXT = ["cnic", "national id", "id card", "identity card", "شناختی کارڈ"]

    def __init__(self):
        super().__init__(
            supported_entity="CNIC",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
        )


# ── 2. Student ID Recognizer ──────────────────────────────────────────────────
class StudentIDRecognizer(PatternRecognizer):
    """Detects COMSATS-style student IDs: FA24-BCS-006, SP23-MCS-123"""
    PATTERNS = [
        Pattern(
            "STUDENT_ID_COMSATS",
            r"\b[A-Z]{2}\d{2}-[A-Z]{2,4}-\d{3,4}\b",
            score=0.90,
        )
    ]
    CONTEXT = ["student id", "registration number", "roll no", "reg no", "student number"]

    def __init__(self):
        super().__init__(
            supported_entity="STUDENT_ID",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
        )


# ── 3. API Key Recognizer ─────────────────────────────────────────────────────
class APIKeyRecognizer(PatternRecognizer):
    """Detects common API key formats (hex, base64-like, bearer tokens)."""
    PATTERNS = [
        Pattern("HEX_KEY", r"\b[0-9a-fA-F]{32,64}\b", score=0.75),
        Pattern("BASE64_KEY", r"\b[A-Za-z0-9+/]{40,}={0,2}\b", score=0.65),
        Pattern("SK_PREFIX", r"\bsk-[A-Za-z0-9]{20,}\b", score=0.95),
        Pattern("BEARER", r"Bearer\s+[A-Za-z0-9\-._~+/]{20,}", score=0.90),
    ]
    CONTEXT = ["api key", "api_key", "token", "secret", "bearer", "authorization", "auth"]

    def __init__(self):
        super().__init__(
            supported_entity="API_KEY",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
        )


# ── 4. Context-Aware Scoring Enhancer ─────────────────────────────────────────
CONTEXT_BOOSTERS = {
    "EMAIL_ADDRESS": ["email", "mail", "e-mail", "ای میل"],
    "PHONE_NUMBER": ["phone", "mobile", "contact", "cell", "فون", "موبائل"],
    "CNIC": ["cnic", "national id", "id card", "شناختی", "قومی شناختی کارڈ"],
    "STUDENT_ID": ["student id", "registration", "roll no", "reg no"],
    "API_KEY": ["api key", "token", "secret", "bearer", "key"],
    "PERSON": ["name", "called", "by", "نام"],
}


def _boost_scores(text: str, results: List[RecognizerResult]) -> List[RecognizerResult]:
    """Increase confidence when context words appear near the entity."""
    text_lower = text.lower()
    boosted = []
    for r in results:
        entity_type = r.entity_type
        context_words = CONTEXT_BOOSTERS.get(entity_type, [])
        boost = 0.0
        for word in context_words:
            if word in text_lower:
                boost = 0.1
                break
        new_score = min(r.score + boost, 1.0)
        boosted.append(RecognizerResult(
            entity_type=r.entity_type,
            start=r.start,
            end=r.end,
            score=new_score,
        ))
    return boosted


# ── 5. Composite Entity Detection ─────────────────────────────────────────────
COMPOSITE_PAIRS = [
    ("PERSON", "EMAIL_ADDRESS"),
    ("STUDENT_ID", "EMAIL_ADDRESS"),
    ("PERSON", "PHONE_NUMBER"),
    ("API_KEY", "EMAIL_ADDRESS"),
]


def _detect_composites(results: List[RecognizerResult]) -> List[str]:
    """Return list of composite pattern labels found."""
    found_types = {r.entity_type for r in results}
    composites = []
    for a, b in COMPOSITE_PAIRS:
        if a in found_types and b in found_types:
            composites.append(f"COMPOSITE_{a}_{b}")
    return composites


# ── Analyzer Setup ─────────────────────────────────────────────────────────────
def _build_analyzer() -> AnalyzerEngine:
    provider = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
    })
    nlp_engine = provider.create_engine()
    analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
    analyzer.registry.add_recognizer(CNICRecognizer())
    analyzer.registry.add_recognizer(StudentIDRecognizer())
    analyzer.registry.add_recognizer(APIKeyRecognizer())
    return analyzer


_ANALYZER: Optional[AnalyzerEngine] = None
_ANONYMIZER = AnonymizerEngine()

ANONYMIZE_MAP = {
    "PERSON": "<PERSON>",
    "EMAIL_ADDRESS": "<EMAIL>",
    "PHONE_NUMBER": "<PHONE>",
    "CNIC": "<CNIC>",
    "STUDENT_ID": "<STUDENT_ID>",
    "API_KEY": "<API_KEY>",
    "IBAN_CODE": "<IBAN>",
    "URL": "<URL>",
    "LOCATION": "<LOCATION>",
    "DATE_TIME": "<DATE>",
}


def get_analyzer() -> AnalyzerEngine:
    global _ANALYZER
    if _ANALYZER is None:
        _ANALYZER = _build_analyzer()
    return _ANALYZER


def analyze_pii(text: str, score_threshold: float = 0.4):
    """
    Analyze text for PII.
    Returns (results, composite_labels, anonymized_text, pii_risk_score).
    """
    analyzer = get_analyzer()
    raw_results = analyzer.analyze(
        text=text,
        language="en",
        score_threshold=score_threshold,
    )
    results = _boost_scores(text, raw_results)
    composites = _detect_composites(results)

    # Anonymize
    operators = {
        entity: OperatorConfig("replace", {"new_value": placeholder})
        for entity, placeholder in ANONYMIZE_MAP.items()
    }
    try:
        anonymized = _ANONYMIZER.anonymize(
            text=text,
            analyzer_results=results,
            operators=operators,
        )
        safe_text = anonymized.text
    except Exception:
        safe_text = text

    # PII risk score: scales with number and confidence of entities
    pii_risk = 0.0
    if results:
        pii_risk = min(len(results) * 0.15 + max(r.score for r in results) * 0.1, 0.5)

    entities_out = [
        {"type": r.entity_type, "start": r.start, "end": r.end,
         "text": text[r.start:r.end], "score": round(r.score, 3)}
        for r in results
    ]

    return entities_out, composites, safe_text, round(pii_risk, 4)
