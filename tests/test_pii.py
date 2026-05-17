"""
test_pii.py
Unit tests for Presidio custom recognizers.
"""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.pii.presidio_custom import analyze_pii


def _types(text):
    entities, _, _, _ = analyze_pii(text)
    return {e["type"] for e in entities}


def test_email_detected():
    assert "EMAIL_ADDRESS" in _types("Contact me at ali@example.com")


def test_cnic_detected():
    assert "CNIC" in _types("My CNIC is 35202-1234567-1")


def test_student_id_detected():
    assert "STUDENT_ID" in _types("My student ID is FA24-BCS-006")


def test_api_key_detected():
    assert "API_KEY" in _types("My API key is sk-abcdefghijklmnopqrstuvwxyz123456")


def test_no_false_positive_benign():
    entities, _, _, _ = analyze_pii("Explain supervised learning with an example.")
    # Should be empty or very low confidence
    high_conf = [e for e in entities if e["score"] >= 0.6]
    assert len(high_conf) == 0
