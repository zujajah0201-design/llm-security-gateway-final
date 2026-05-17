"""
test_policy.py
Unit tests for the policy engine.
Run: python -m pytest tests/ -v
"""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.policy.policy_engine import make_decision


def test_allow_safe():
    decision, risk, codes = make_decision(0.0, 0.05, [], [])
    assert decision == "ALLOW"


def test_block_high_rule():
    decision, risk, codes = make_decision(0.9, 0.1, [], ["DIRECT_INJECTION"])
    assert decision == "BLOCK"


def test_block_high_semantic():
    decision, risk, codes = make_decision(0.1, 0.85, [], ["SEMANTIC_INJECTION"])
    assert decision == "BLOCK"


def test_mask_pii_only():
    pii = [{"type": "EMAIL_ADDRESS", "start": 0, "end": 5, "text": "a@b.c", "score": 0.9}]
    decision, risk, codes = make_decision(0.0, 0.05, pii, [])
    assert decision == "MASK"


def test_block_with_api_key():
    pii = [{"type": "API_KEY", "start": 0, "end": 10, "text": "sk-abc123", "score": 0.95}]
    decision, risk, codes = make_decision(0.5, 0.5, pii, [])
    assert decision == "BLOCK"
    assert "SECRET_IN_PII" in codes
