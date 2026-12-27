"""Evaluation helpers for the ground-truth-labelled synthetic dataset."""
from __future__ import annotations

from typing import Any

from .data_gen import ANOMALY_LABELS


def binary_metrics(y_true: list[int], y_pred: list[bool]) -> dict[str, Any]:
    tp = sum(1 for y, p in zip(y_true, y_pred) if y == 1 and p)
    fp = sum(1 for y, p in zip(y_true, y_pred) if y == 0 and p)
    fn = sum(1 for y, p in zip(y_true, y_pred) if y == 1 and not p)
    tn = len(y_true) - tp - fp - fn
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    accuracy = (tp + tn) / len(y_true) if y_true else 0.0
    return {
        "tp": int(tp), "fp": int(fp), "fn": int(fn), "tn": int(tn),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "accuracy": round(accuracy, 4),
        "support": int(tp + fn),
        "predicted_positive": int(tp + fp),
    }


def build_eval_bundle(rows: list[dict[str, Any]], analysis: dict[str, Any]) -> dict[str, Any]:
    """Compare Benford-only, Isolation Forest-only and the hybrid watchdog.

    Ground truth comes from the controlled injection generator and is never
    shown to (or used by) the detector. Uploaded datasets have no ground truth.
    """
    results = analysis["results"]
    y_true = [int(bool(r.get("is_injected"))) for r in results]
    anomalies = sum(y_true)
    has_gt = anomalies > 0 and anomalies < len(y_true)

    bundle: dict[str, Any] = {
        "has_ground_truth": bool(has_gt),
        "ground_truth_count": int(anomalies),
        "total": len(y_true),
        "ablation": [],
        "anomaly_types": [],
        "benford_split": analysis.get("benford_split") if has_gt else None,
    }
    if not has_gt:
        return bundle

    definitions = [
        (
            "benford",
            "Benford's Law saja",
            "Baris ditandai bila digit awal 8–9 (skor digit ≥ 0,975).",
            [bool(r["components"]["benford_flag"]) for r in results],
        ),
        (
            "isolation_forest",
            "Isolation Forest saja",
            "Baris ditandai bila model memprediksi outlier (−1) pada kontaminasi 5%.",
            [bool(r["components"]["if_flag"]) for r in results],
        ),
        (
            "hybrid",
            "Hibrida (Benford + IF + aturan)",
            "Baris ditandai bila skor risiko ≥ 50 (tingkat Sedang atau Kritis).",
            [r["risk_level"] != "Rendah" for r in results],
        ),
    ]
    for key, label, description, pred in definitions:
        bundle["ablation"].append({
            "key": key,
            "label": label,
            "description": description,
            "confusion": {
                "tp": sum(1 for y, p in zip(y_true, pred) if y == 1 and p),
                "fp": sum(1 for y, p in zip(y_true, pred) if y == 0 and p),
                "fn": sum(1 for y, p in zip(y_true, pred) if y == 1 and not p),
                "tn": sum(1 for y, p in zip(y_true, pred) if y == 0 and not p),
            },
            "metrics": binary_metrics(y_true, pred),
        })

    hybrid_pred = [r["risk_level"] != "Rendah" for r in results]
    type_order = ["markup", "duplikasi", "tengah_malam", "nominal_bulat"]
    for typ in type_order:
        idxs = [i for i, r in enumerate(results) if r.get("anomaly_type") == typ and y_true[i] == 1]
        if not idxs:
            continue
        detected = sum(1 for i in idxs if hybrid_pred[i])
        bundle["anomaly_types"].append({
            "type": typ,
            "label": ANOMALY_LABELS.get(typ, typ),
            "total": len(idxs),
            "detected": int(detected),
            "recall": round(detected / len(idxs), 4),
        })
    return bundle
