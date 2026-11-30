"""
Configuration Drift Detector for Linux-CIS-Sentinel.

Compares current CIS/NIST audit rule states against a saved JSON baseline
to surface compliance regressions and configuration drift.
"""

import json
import os
from typing import Dict, List, Any
from core.models import AuditRule, Status


def save_baseline(rules: List[AuditRule], score_pct: float, filepath: str = "cis_baseline.json") -> str:
    payload = {
        "score_percentage": score_pct,
        "rules": {
            r.rule_id: {
                "title": r.title,
                "status": r.status.value,
                "actual_value": r.actual_value,
                "expected_value": r.expected_value,
                "nist_control": r.nist_control,
            }
            for r in rules
        },
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    return filepath


def detect_drift(
    current_rules: List[AuditRule],
    current_score: float,
    baseline_path: str = "cis_baseline.json",
) -> Dict[str, Any]:
    """Compare current audit results against a baseline file (or hardened baseline)."""
    if os.path.exists(baseline_path):
        with open(baseline_path, "r", encoding="utf-8") as f:
            baseline = json.load(f)
        baseline_rules = baseline.get("rules", {})
        baseline_score = baseline.get("score_percentage", 100.0)
        source = baseline_path
    else:
        # Compare against ideal hardened baseline (all PASS)
        baseline_rules = {
            r.rule_id: {
                "title": r.title,
                "status": Status.PASS.value,
                "actual_value": r.expected_value,
                "expected_value": r.expected_value,
                "nist_control": r.nist_control,
            }
            for r in current_rules
        }
        baseline_score = 100.0
        source = "hardened-cis-baseline"

    drifted_items: List[Dict[str, str]] = []
    improved_items: List[Dict[str, str]] = []

    for rule in current_rules:
        prev = baseline_rules.get(rule.rule_id)
        if not prev:
            continue
        prev_status = prev.get("status")
        curr_status = rule.status.value
        if prev_status == Status.PASS.value and curr_status != Status.PASS.value:
            drifted_items.append({
                "rule_id": rule.rule_id,
                "title": rule.title,
                "nist_control": rule.nist_control,
                "baseline_value": str(prev.get("actual_value")),
                "current_value": str(rule.actual_value),
                "drift_type": "COMPLIANCE_REGRESSION",
            })
        elif prev_status != Status.PASS.value and curr_status == Status.PASS.value:
            improved_items.append({
                "rule_id": rule.rule_id,
                "title": rule.title,
                "drift_type": "REMEDIATED",
            })

    return {
        "baseline_source": source,
        "baseline_score": baseline_score,
        "current_score": current_score,
        "score_delta": round(current_score - baseline_score, 1),
        "drifted_count": len(drifted_items),
        "drifted_items": drifted_items,
        "improved_items": improved_items,
    }
