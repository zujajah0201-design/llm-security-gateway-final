"""
policy_engine.py
Configurable policy engine.

Risk formula (documented and configurable via gateway_config.yaml):
    final_risk = max(rule_score, semantic_score)
                 + pii_weight   (if PII entities found)
                 + secret_weight (if API_KEY or credential detected)

Decisions:
    BLOCK  → final_risk >= block_threshold
    MASK   → final_risk >= mask_threshold  (PII present but not an attack)
    ALLOW  → otherwise
"""

import yaml
import os
from typing import Dict, Any, List, Tuple


CONFIG_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "config", "gateway_config.yaml"
)


def _load_config() -> Dict[str, Any]:
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def make_decision(
    rule_score: float,
    semantic_score: float,
    pii_entities: List[Dict],
    reason_codes: List[str],
) -> Tuple[str, float, List[str]]:
    """
    Returns (decision, final_risk, updated_reason_codes).

    Parameters
    ----------
    rule_score      : float 0-1 from rule_detector
    semantic_score  : float 0-1 from semantic_detector
    pii_entities    : list of dicts from presidio_custom.analyze_pii
    reason_codes    : combined list from both detectors
    """
    cfg = _load_config()["thresholds"]

    block_thresh = cfg["final_risk_block"]
    mask_thresh = cfg["final_risk_mask"]
    pii_weight = cfg["pii_weight"]
    secret_weight = cfg["secret_weight"]

    # Base risk
    base_risk = max(rule_score, semantic_score)

    # PII modifier
    pii_types = {e["type"] for e in pii_entities}
    pii_mod = 0.0
    if pii_entities:
        pii_mod = pii_weight
        if "API_KEY" in pii_types:
            pii_mod += secret_weight
            if "SECRET_IN_PII" not in reason_codes:
                reason_codes.append("SECRET_IN_PII")
        if "CNIC" in pii_types or "STUDENT_ID" in pii_types:
            reason_codes.append("SENSITIVE_LOCAL_ID")

    final_risk = round(min(base_risk + pii_mod, 1.0), 4)

    # Decision
    if final_risk >= block_thresh:
        decision = "BLOCK"
        if "HIGH_RISK" not in reason_codes:
            reason_codes.append("HIGH_RISK")
    elif final_risk >= mask_thresh and pii_entities:
        decision = "MASK"
        if "PII_PRESENT" not in reason_codes:
            reason_codes.append("PII_PRESENT")
    else:
        decision = "ALLOW"

    return decision, final_risk, reason_codes
