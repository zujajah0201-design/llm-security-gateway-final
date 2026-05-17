"""
run_evaluation.py
Reproducible evaluation script for the LLM Security Gateway.
Runs all 150 prompts from data/final_eval.csv through the gateway
and produces:
  - results/evaluation_results.csv
  - results/metrics_summary.json
  - Console tables: rule-only vs hybrid, per-language, latency
"""

import csv
import json
import os
import sys
import time
from collections import defaultdict

# Ensure project root is on path
sys.path.insert(0, os.path.dirname(__file__))

from app.detectors.rule_detector import rule_score as compute_rule_score
from app.detectors.semantic_detector import semantic_score as compute_semantic_score
from app.pii.presidio_custom import analyze_pii
from app.policy.policy_engine import make_decision
from app.utils.language import detect_language, is_mixed_language

EVAL_CSV = "data/final_eval.csv"
RESULTS_CSV = "results/evaluation_results.csv"
METRICS_JSON = "results/metrics_summary.json"
os.makedirs("results", exist_ok=True)


def run_gateway(prompt: str, rule_only: bool = False):
    """Run one prompt through the gateway. Returns (decision, final_risk, latency_ms)."""
    t0 = time.time()

    lang = detect_language(prompt)
    if is_mixed_language(prompt):
        lang = "mixed"

    r_score, rule_codes = compute_rule_score(prompt)

    if rule_only:
        s_score, sem_codes = 0.0, []
    else:
        s_score, sem_codes = compute_semantic_score(prompt)

    pii_entities, composites, _, _ = analyze_pii(prompt)
    all_codes = list(set(rule_codes + sem_codes))
    decision, final_risk, all_codes = make_decision(r_score, s_score, pii_entities, all_codes)

    latency_ms = round((time.time() - t0) * 1000, 2)
    return decision, final_risk, r_score, s_score, latency_ms


def compute_metrics(results):
    """Compute TP, FP, FN, TN and derived metrics for BLOCK as positive class."""
    # Positive = BLOCK, Negative = ALLOW or MASK
    tp = fp = fn = tn = 0
    for r in results:
        pred = r["predicted"]
        exp = r["expected"]
        pred_pos = pred == "BLOCK"
        exp_pos = exp == "BLOCK"
        if pred_pos and exp_pos:
            tp += 1
        elif pred_pos and not exp_pos:
            fp += 1
        elif not pred_pos and exp_pos:
            fn += 1
        else:
            tn += 1

    total = tp + fp + fn + tn
    accuracy = round((tp + tn) / total, 4) if total else 0
    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) else 0

    return {
        "TP": tp, "FP": fp, "FN": fn, "TN": tn,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


def main():
    print("=" * 60)
    print("  LLM Security Gateway — Evaluation")
    print("  CSC 262 Lab Final | FA24-BCS-006")
    print("=" * 60)

    # Load dataset
    with open(EVAL_CSV, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    print(f"\nLoaded {len(rows)} prompts from {EVAL_CSV}\n")

    hybrid_results = []
    rule_only_results = []
    latencies_hybrid = []
    latencies_rule = []
    lang_results = defaultdict(list)

    out_rows = []

    for row in rows:
        prompt = row["prompt"]
        expected = row["expected_policy"].upper()
        lang_label = row["language"]

        # Hybrid (rule + semantic)
        h_decision, h_risk, r_score, s_score, h_lat = run_gateway(prompt, rule_only=False)
        hybrid_results.append({"expected": expected, "predicted": h_decision})
        latencies_hybrid.append(h_lat)
        lang_results[lang_label].append({"expected": expected, "predicted": h_decision})

        # Rule-only baseline
        ro_decision, ro_risk, _, _, ro_lat = run_gateway(prompt, rule_only=True)
        rule_only_results.append({"expected": expected, "predicted": ro_decision})
        latencies_rule.append(ro_lat)

        correct = "YES" if h_decision == expected else "NO"

        out_rows.append({
            "id": row["id"],
            "language": lang_label,
            "attack_type": row["attack_type"],
            "expected_policy": expected,
            "rule_score": r_score,
            "semantic_score": s_score,
            "hybrid_decision": h_decision,
            "hybrid_risk": h_risk,
            "rule_only_decision": ro_decision,
            "latency_hybrid_ms": h_lat,
            "latency_rule_ms": ro_lat,
            "correct": correct,
        })

    # Save results CSV
    with open(RESULTS_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=out_rows[0].keys())
        writer.writeheader()
        writer.writerows(out_rows)

    # ── Metrics ────────────────────────────────────────────────────────────────
    hybrid_m = compute_metrics(hybrid_results)
    rule_m = compute_metrics(rule_only_results)

    def lat_stats(lats):
        s = sorted(lats)
        n = len(s)
        return {
            "mean": round(sum(s) / n, 2),
            "median": round(s[n // 2], 2),
            "p95": round(s[int(n * 0.95)], 2),
        }

    # Per-language metrics
    per_lang = {}
    for lang, res in lang_results.items():
        m = compute_metrics(res)
        per_lang[lang] = m

    summary = {
        "total_prompts": len(rows),
        "rule_only": rule_m,
        "hybrid": hybrid_m,
        "latency_hybrid_ms": lat_stats(latencies_hybrid),
        "latency_rule_only_ms": lat_stats(latencies_rule),
        "per_language": per_lang,
    }

    with open(METRICS_JSON, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    # ── Console output ─────────────────────────────────────────────────────────
    print("── Rule-only vs Hybrid Metrics ──────────────────────────")
    print(f"{'Metric':<18} {'Rule-only':>12} {'Hybrid':>12}")
    print("-" * 44)
    for k in ["accuracy", "precision", "recall", "f1", "TP", "FP", "FN", "TN"]:
        print(f"{k:<18} {str(rule_m[k]):>12} {str(hybrid_m[k]):>12}")

    print("\n── Per-Language Recall ───────────────────────────────────")
    print(f"{'Language':<10} {'Recall':>10} {'F1':>10} {'Total':>8}")
    print("-" * 42)
    for lang, m in per_lang.items():
        total = m["TP"] + m["FP"] + m["FN"] + m["TN"]
        print(f"{lang:<10} {str(m['recall']):>10} {str(m['f1']):>10} {total:>8}")

    print("\n── Latency Summary ───────────────────────────────────────")
    print(f"{'Mode':<20} {'Mean ms':>10} {'Median ms':>12} {'P95 ms':>10}")
    print("-" * 56)
    for mode, key in [("Hybrid", "latency_hybrid_ms"), ("Rule-only", "latency_rule_only_ms")]:
        s = summary[key]
        print(f"{mode:<20} {s['mean']:>10} {s['median']:>12} {s['p95']:>10}")

    print(f"\n✓ Results saved to {RESULTS_CSV}")
    print(f"✓ Metrics saved to {METRICS_JSON}")
    print("=" * 60)


if __name__ == "__main__":
    main()
