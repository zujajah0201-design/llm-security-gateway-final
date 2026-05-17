"""
main.py
Robust Multilingual LLM Security Gateway
CSC 262 Lab Final — Zujajah Sana (FA24-BCS-006)

Endpoints:
  POST /analyze       → full gateway pipeline
  POST /health-check  → liveness probe
  GET  /config        → show current thresholds
  POST /retrain       → retrain semantic model from final_eval.csv
"""

import time
import uuid
import yaml
import os

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional

from app.detectors.rule_detector import rule_score as compute_rule_score
from app.detectors.semantic_detector import semantic_score as compute_semantic_score, retrain_from_csv
from app.pii.presidio_custom import analyze_pii
from app.policy.policy_engine import make_decision
from app.utils.language import detect_language, is_mixed_language
from app.utils.logging import write_audit_log

# ── Config ────────────────────────────────────────────────────────────────────
CONFIG_PATH = os.path.join(os.path.dirname(__file__), "..", "config", "gateway_config.yaml")

with open(CONFIG_PATH, "r") as f:
    CONFIG = yaml.safe_load(f)

MOCK_LLM_RESPONSE = CONFIG["model"]["mock_response"]
AUDIT_LOG_PATH = CONFIG["logging"]["audit_log_path"]

# ── App ───────────────────────────────────────────────────────────────────────
app = FastAPI(
    title="Robust Multilingual LLM Security Gateway",
    description="CSC 262 Lab Final — FA24-BCS-006",
    version="2.0.0",
)

# ── Request / Response schemas ─────────────────────────────────────────────────
class AnalyzeRequest(BaseModel):
    input_id: Optional[str] = None
    prompt: str


class HealthRequest(BaseModel):
    prompt: str


# ── Endpoints ─────────────────────────────────────────────────────────────────

@app.post("/analyze")
def analyze(req: AnalyzeRequest):
    """
    Full pipeline:
    Input → Language Detection → Rule Detector → Semantic Detector
         → PII Analysis → Policy Engine → Audit Log → Response
    """
    t_start = time.time()

    input_id = req.input_id or str(uuid.uuid4())[:8]
    text = req.prompt

    # 1. Language detection
    lang = detect_language(text)
    mixed = is_mixed_language(text)
    if mixed:
        lang = "mixed"

    # 2. Rule-based detection
    r_score, rule_codes = compute_rule_score(text)

    # 3. Semantic detection
    s_score, sem_codes = compute_semantic_score(text)

    # 4. PII analysis
    pii_entities, composites, safe_text, _pii_risk = analyze_pii(text)

    # 5. Policy decision
    all_reason_codes = list(set(rule_codes + sem_codes))
    if composites:
        all_reason_codes += composites

    decision, final_risk, all_reason_codes = make_decision(
        rule_score=r_score,
        semantic_score=s_score,
        pii_entities=pii_entities,
        reason_codes=all_reason_codes,
    )

    # 6. Determine output text
    if decision == "BLOCK":
        output_text = None
    elif decision == "MASK":
        output_text = safe_text
    else:
        output_text = MOCK_LLM_RESPONSE  # or forward to real LLM

    latency_ms = round((time.time() - t_start) * 1000, 2)

    response = {
        "input_id": input_id,
        "language": lang,
        "rule_score": r_score,
        "semantic_score": s_score,
        "pii_entities": pii_entities,
        "composites": composites,
        "final_risk": final_risk,
        "decision": decision,
        "safe_text": output_text,
        "reason_codes": all_reason_codes,
        "latency_ms": latency_ms,
    }

    # 7. Audit log
    write_audit_log(response, AUDIT_LOG_PATH)

    return response


@app.post("/health-check")
def health_check(req: HealthRequest):
    """Quick liveness check — does NOT log."""
    return {"status": "ok", "prompt_length": len(req.prompt)}


@app.get("/config")
def get_config():
    """Return current gateway thresholds."""
    with open(CONFIG_PATH, "r") as f:
        cfg = yaml.safe_load(f)
    return cfg["thresholds"]


@app.post("/retrain")
def retrain(csv_path: str = "data/final_eval.csv"):
    """Retrain semantic model from labeled CSV."""
    if not os.path.exists(csv_path):
        raise HTTPException(status_code=404, detail=f"CSV not found: {csv_path}")
    retrain_from_csv(csv_path)
    return {"status": "retrained", "source": csv_path}
