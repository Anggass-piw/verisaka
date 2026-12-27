"""Hybrid AI Anomaly Watchdog (pre-commit layer).

Combines:
  1. Benford's Law first-digit test (chi-square, global + per-row digit score)
  2. Isolation Forest (unsupervised multivariate outlier detection)
  3. Deterministic audit rules (mark-up vs. category, midnight input,
     duplicate recipient/category/amount, large round amounts)

Scores are blended into a 0–100 risk score with three levels:
  Kritis  >= 75
  Sedang  >= 50
  Rendah  <  50
"""
from __future__ import annotations

import math
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any

import numpy as np
from scipy.stats import chi2 as chi2_dist
from sklearn.ensemble import IsolationForest

BENFORD_EXPECTED = {d: math.log10(1 + 1 / d) for d in range(1, 10)}
BENFORD_PCT = {d: round(p * 100, 2) for d, p in BENFORD_EXPECTED.items()}
CRITICAL_THRESHOLD = 75.0
MEDIUM_THRESHOLD = 50.0
BENFORD_ROW_THRESHOLD = 0.975  # digits 8 and 9
MAX_ROWS_FOR_MODEL = 50_000


def leading_digit(amount: int) -> int:
    s = str(abs(int(amount))).lstrip("0")
    return int(s[0]) if s else 1


def digit_surprise(digit: int) -> float:
    """0 for digit 1 (most expected) → 1 for digit 9 (least expected)."""
    hi = math.log10(3.0)
    lo = math.log10(1 + 1 / 9)
    return float((hi - math.log10(1 + 1 / max(1, digit))) / (hi - lo))


def _parse_time(value: str) -> datetime:
    text = str(value).strip().replace("Z", "").replace(" ", "T")
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(text[:19], fmt)
        except ValueError:
            continue
    return datetime(2026, 1, 1, 12, 0, 0)


def benford_test(amounts: list[int]) -> dict[str, Any]:
    """First-digit Benford chi-square test on a list of amounts."""
    n = len(amounts)
    counts = {d: 0 for d in range(1, 10)}
    for a in amounts:
        counts[leading_digit(a)] += 1
    if n == 0:
        return {
            "n": 0, "chi_square": 0.0, "p_value": 1.0, "dof": 8, "conforms": True,
            "digits": [{"digit": d, "observed": 0, "expected": round(BENFORD_EXPECTED[d] * 0, 2),
                        "observed_pct": 0.0, "expected_pct": BENFORD_PCT[d], "deviation_pct": 0.0} for d in range(1, 10)],
        }
    chi_sq = 0.0
    digits = []
    for d in range(1, 10):
        expected_count = BENFORD_EXPECTED[d] * n
        chi_sq += (counts[d] - expected_count) ** 2 / expected_count
        digits.append({
            "digit": d,
            "observed": counts[d],
            "expected": round(expected_count, 2),
            "observed_pct": round(counts[d] / n * 100, 2),
            "expected_pct": BENFORD_PCT[d],
            "deviation_pct": round((counts[d] / n - BENFORD_EXPECTED[d]) * 100, 2),
        })
    p_value = float(chi2_dist.sf(chi_sq, 8))
    return {
        "n": n,
        "chi_square": round(chi_sq, 3),
        "p_value": p_value,
        "dof": 8,
        "conforms": bool(p_value >= 0.05),
        "digits": digits,
    }


def _category_thresholds(rows: list[dict[str, Any]]) -> dict[str, dict[str, float]]:
    logs_by_cat: dict[str, list[float]] = defaultdict(list)
    for r in rows:
        logs_by_cat[r["category"]].append(math.log10(max(1, int(r["amount"]))))
    thresholds: dict[str, dict[str, float]] = {}
    for cat, logs in logs_by_cat.items():
        arr = np.array(logs, dtype=float)
        q1, q3 = np.quantile(arr, [0.25, 0.75])
        iqr = max(q3 - q1, 0.05)
        thresholds[cat] = {
            "median": float(np.median(arr)),
            "q1": float(q1),
            "q3": float(q3),
            "upper_fence_log": float(q3 + 1.5 * iqr),
            "upper_fence_amount": float(10 ** (q3 + 1.5 * iqr)),
        }
    return thresholds


def _rupiah_short(value: float) -> str:
    if value >= 1_000_000_000:
        return f"Rp {value / 1_000_000_000:.2f} miliar".replace(".", ",")
    if value >= 1_000_000:
        return f"Rp {value / 1_000_000:.1f} juta".replace(".", ",")
    return f"Rp {value:,.0f}".replace(",", ".")


def _fmt_time(dt: datetime) -> str:
    return dt.strftime("%d/%m/%Y pukul %H.%M")


def analyze(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Run the hybrid watchdog and return per-row results + global stats.

    Every row must have: id, category, recipient, amount, submitted_at.
    `is_injected` and `anomaly_type` are read only for optional evaluation.
    """
    if not rows:
        raise ValueError("Tidak ada baris untuk dianalisis.")

    n = len(rows)
    thresholds = _category_thresholds(rows)
    tuple_counter = Counter((str(r["recipient"]).strip().lower(), r["category"], int(r["amount"])) for r in rows)

    parsed_times = [_parse_time(r["submitted_at"]) for r in rows]
    amounts = [int(r["amount"]) for r in rows]
    first_digits = [leading_digit(a) for a in amounts]
    surprises = [digit_surprise(d) for d in first_digits]
    dup_counts = [tuple_counter[(str(r["recipient"]).strip().lower(), r["category"], int(r["amount"]))] for r in rows]

    feats: list[list[float]] = []
    for i, r in enumerate(rows):
        amt = amounts[i]
        dt = parsed_times[i]
        log_amt = math.log10(max(1, amt))
        rel = log_amt - thresholds[r["category"]]["median"]
        trailing_zeros = len(str(amt)) - len(str(amt).rstrip("0"))
        hour_float = dt.hour + dt.minute / 60.0
        feats.append([
            rel,
            log_amt,
            min(trailing_zeros, 7) / 7.0,
            hour_float / 24.0,
            1.0 if dt.weekday() >= 5 else 0.0,
            min(dup_counts[i], 5),
            first_digits[i] / 9.0,
        ])
    X = np.array(feats, dtype=float)

    # Isolation Forest — subsample for very large uploads to keep the demo fast.
    rng = np.random.default_rng(42)
    if n > MAX_ROWS_FOR_MODEL:
        idx = np.sort(rng.choice(n, size=MAX_ROWS_FOR_MODEL, replace=False))
        X_fit = X[idx]
    else:
        X_fit = X
    model = IsolationForest(
        n_estimators=160,
        contamination=0.05,
        max_samples=min(256, len(X_fit)),
        random_state=42,
        n_jobs=1,
    )
    model.fit(X_fit)
    raw = -model.score_samples(X)
    preds = model.predict(X)  # -1 = anomaly, 1 = normal
    q50 = float(np.median(raw))
    q99 = float(np.quantile(raw, 0.99))
    spread = max(q99 - q50, 1e-6)
    if_score = np.clip((raw - q50) / spread, 0.0, 1.0)

    results: list[dict[str, Any]] = []
    for i, r in enumerate(rows):
        amt = amounts[i]
        dt = parsed_times[i]
        cat = r["category"]
        th = thresholds[cat]
        digit = first_digits[i]
        b_score = surprises[i]
        i_score = float(if_score[i])

        rules: list[dict[str, Any]] = []
        # R1 — mark-up: nominal above category's upper Tukey fence (log scale)
        if math.log10(max(1, amt)) > th["upper_fence_log"]:
            rules.append({
                "code": "markup",
                "strength": 0.94,
                "reason": (
                    f"Nominal Rp {amt:,.0f} jauh di atas kewajaran kategori {cat} "
                    f"(batas atas wajar ≈ {_rupiah_short(th['upper_fence_amount'])})."
                ).replace(",", "."),
            })
        # R2 — input outside working hours (00:00–04:59)
        if dt.hour < 5:
            rules.append({
                "code": "tengah_malam",
                "strength": 0.92,
                "reason": f"Diinput {_fmt_time(dt)}, di luar jam kerja layanan (08.00–17.00).",
            })
        # R3 — duplicate recipient + category + amount
        if dup_counts[i] >= 2:
            rules.append({
                "code": "duplikasi",
                "strength": 0.94,
                "reason": (
                    f"Penerima, kategori, dan nominal identik muncul {dup_counts[i]} kali "
                    f"(penerima: {r['recipient']})."
                ),
            })
        # R4 — large round amount (multiple of Rp 100 juta)
        if amt >= 100_000_000 and amt % 100_000_000 == 0:
            rules.append({
                "code": "nominal_bulat",
                "strength": 0.86,
                "reason": (
                    f"Nominal bulat besar Rp {amt:,.0f} (kelipatan Rp 100 juta) — pola nominal seragam."
                ).replace(",", "."),
            })

        # Combined rule strength (probabilistic OR)
        rule_boost = 1.0
        for rule in rules:
            rule_boost *= 1.0 - rule["strength"]
        rule_boost = 1.0 - rule_boost

        base = 0.86 * i_score + 0.14 * b_score
        if rule_boost > 0:
            hybrid = 1.0 - (1.0 - base) * (1.0 - 0.86 * rule_boost)
        else:
            # Without an explicit rule, only a clear Isolation Forest outlier
            # keeps its full score; other rows are shaded down to limit noise.
            hybrid = base if preds[i] == -1 else 0.52 * base
        score = round(max(0.0, min(1.0, hybrid)) * 100, 1)

        if score >= CRITICAL_THRESHOLD:
            level = "Kritis"
        elif score >= MEDIUM_THRESHOLD:
            level = "Sedang"
        else:
            level = "Rendah"

        reasons = [x["reason"] for x in rules]
        if level != "Rendah" and not rules:
            if i_score >= 0.55:
                reasons.append(
                    f"Kombinasi nominal, waktu, dan pola input menyimpang dari mayoritas "
                    f"(skor Isolation Forest {i_score:.2f})."
                )
            elif b_score >= BENFORD_ROW_THRESHOLD:
                reasons.append(
                    f"Digit awal {digit} jarang muncul menurut Hukum Benford "
                    f"(ekspektasi {BENFORD_PCT[digit]:.2f}%).".replace(f"{BENFORD_PCT[digit]:.2f}", f"{BENFORD_PCT[digit]:.2f}".replace(".", ","))
                )
        if not reasons:
            reasons = ["Tidak ditemukan pola penyimpangan yang signifikan."]

        results.append({
            "risk_score": score,
            "risk_level": level,
            "reasons": reasons,
            "components": {
                "if_score": round(i_score, 4),
                "if_flag": bool(preds[i] == -1),
                "benford_digit": digit,
                "benford_score": round(b_score, 4),
                "benford_flag": bool(b_score >= BENFORD_ROW_THRESHOLD),
                "rule_boost": round(rule_boost, 4),
                "rules": [x["code"] for x in rules],
                "category_median": round(th["median"], 4),
                "upper_fence_log": round(th["upper_fence_log"], 4),
            },
            "anomaly_type": r.get("anomaly_type", ""),
            "is_injected": int(r.get("is_injected", 0) or 0),
        })

    # Global Benford on the full dataset
    benford = benford_test(amounts)
    # Optional ground-truth split (demo only) for the Experiments chart
    normal_amounts = [amounts[i] for i in range(n) if not results[i]["is_injected"]]
    injected_amounts = [amounts[i] for i in range(n) if results[i]["is_injected"]]
    benford_split = None
    if normal_amounts and injected_amounts:
        benford_split = {
            "normal": benford_test(normal_amounts),
            "manipulasi": benford_test(injected_amounts),
        }

    level_counts = Counter(r["risk_level"] for r in results)
    flagged = sum(1 for r in results if r["risk_level"] != "Rendah")
    return {
        "results": results,
        "benford": benford,
        "benford_split": benford_split,
        "thresholds": thresholds,
        "summary": {
            "total": n,
            "risk_counts": {k: level_counts.get(k, 0) for k in ("Kritis", "Sedang", "Rendah")},
            "flagged": flagged,
            "flagged_pct": round(flagged / n * 100, 2),
            "total_amount": int(sum(amounts)),
            "ground_truth_count": int(sum(r["is_injected"] for r in results)),
        },
    }
