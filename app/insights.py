"""Follow-up insights: versions, calibration, villages, batch verification."""
from __future__ import annotations

import json
import statistics
from typing import Any

from .ledger import _connect, _get_meta, _parse_json, simulate_threshold, verify_record

MODEL_CARD = {
    "name": "VERISAKA AI Anomaly Watchdog",
    "version": "1.2.0",
    "purpose": "Menandai transaksi dana publik yang tidak wajar sebelum dikunci ke ledger.",
    "layers": [
        "Hukum Benford (digit pertama, chi-square)",
        "Isolation Forest (7 fitur, kontaminasi 5%)",
        "Aturan audit: mark-up kategori, input tengah malam, duplikasi, nominal bulat besar",
    ],
    "features": [
        "selisih log nominal terhadap median kategori",
        "log nominal",
        "jumlah angka nol di belakang",
        "jam input",
        "akhir pekan",
        "jumlah duplikasi penerima+kategori+nominal",
        "digit pertama",
    ],
    "default_thresholds": {"critical": 75.0, "medium": 50.0},
    "output": "Skor risiko 0–100 plus alasan yang dapat dibaca manusia.",
    "limitations": [
        "Ambang awal dikalibrasi untuk dataset sintetis demo, bukan data nyata.",
        "Skor adalah petunjuk untuk auditor manusia, bukan putusan hukum.",
        "Isolation Forest tidak menjelaskan sebab; alasan berasal dari aturan dan komponen skor.",
        "Data unggahan tanpa label hanya bisa memakai kalibrasi dari hasil review auditor.",
    ],
}


def get_versions(limit: int = 50) -> dict[str, Any]:
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT version, seq, dataset_id, dataset_name, root, previous_root, anchored_at, row_count, "
            "tree_height, reason, active, signature_json, witness_json, bulletin_seq, payload_json "
            "FROM dataset_versions ORDER BY seq DESC LIMIT ?",
            (max(1, min(200, int(limit))),),
        ).fetchall()
        total = conn.execute("SELECT COUNT(*) AS c FROM dataset_versions").fetchone()["c"]
    finally:
        conn.close()
    versions = []
    for r in rows:
        sig = _parse_json(r["signature_json"])
        wit = _parse_json(r["witness_json"])
        versions.append({
            "version": r["version"],
            "seq": r["seq"],
            "dataset_id": r["dataset_id"],
            "dataset_name": r["dataset_name"],
            "root": r["root"],
            "previous_root": r["previous_root"],
            "anchored_at": r["anchored_at"],
            "row_count": r["row_count"],
            "tree_height": r["tree_height"],
            "reason": r["reason"],
            "active": bool(r["active"]),
            "bulletin_seq": r["bulletin_seq"],
            "signature_key_id": (sig or {}).get("key_id"),
            "signature_valid": _verify_sig_safe(sig),
            "witness_source": (wit or {}).get("source"),
            "witness_key_id": (wit or {}).get("key_id"),
            "witness_valid": _verify_sig_safe(wit),
        })
    return {"versions": versions, "total": int(total)}


def _verify_sig_safe(sig: Any) -> bool:
    from . import trust

    return bool(trust.verify_signature(sig)) if sig else False


def get_calibration() -> dict[str, Any]:
    """Suggest thresholds from auditor review labels, else ground truth; add baselines."""
    conn = _connect()
    try:
        rows = [dict(r) for r in conn.execute(
            "SELECT t.id, t.category, t.village, t.amount, t.risk_score, t.risk_level, t.is_injected, "
            "COALESCE(rv.status, 'baru') AS review_status "
            "FROM transactions t LEFT JOIN reviews rv ON rv.record_id = t.id"
        ).fetchall()]
        ev = _get_meta(conn, "eval") or {}
        review_log_count = conn.execute("SELECT COUNT(*) AS c FROM review_log").fetchone()["c"]
    finally:
        conn.close()

    # Category baselines (always available)
    by_cat: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        by_cat.setdefault(str(r["category"]), []).append(r)
    baselines = []
    for cat, items in by_cat.items():
        amounts = sorted(int(x["amount"]) for x in items)
        n = len(amounts)
        p95 = amounts[min(n - 1, int(round(0.95 * (n - 1))))] if n else 0
        scores = [float(x["risk_score"]) for x in items]
        flagged = sum(1 for x in items if x["risk_level"] != "Rendah")
        baselines.append({
            "category": cat,
            "count": n,
            "total_amount": int(sum(amounts)),
            "median_amount": int(statistics.median(amounts)) if n else 0,
            "p95_amount": int(p95),
            "avg_risk_score": round(sum(scores) / n, 2) if n else 0.0,
            "flagged": flagged,
            "flagged_pct": round(flagged / n * 100, 2) if n else 0.0,
        })
    baselines.sort(key=lambda x: -x["total_amount"])

    labels: dict[str, int] = {}
    source = "none"
    review_pos = [r for r in rows if r["review_status"] == "tindak_lanjut"]
    review_neg = [r for r in rows if r["review_status"] == "false_positive"]
    if len(review_pos) >= 2 and len(review_neg) >= 2:
        source = "review"
        labels = {r["id"]: 1 for r in review_pos}
        labels.update({r["id"]: 0 for r in review_neg})
    elif bool(ev.get("has_ground_truth")):
        source = "ground_truth"
        labels = {r["id"]: int(bool(r["is_injected"])) for r in rows}
    elif len(review_pos) >= 1 and len(review_neg) >= 1:
        source = "review_kecil"
        labels = {r["id"]: 1 for r in review_pos}
        labels.update({r["id"]: 0 for r in review_neg})

    if not labels:
        return {
            "available": False,
            "source": source,
            "label_counts": {"positif": 0, "negatif": 0},
            "review_log_count": int(review_log_count),
            "baselines": baselines,
            "model_card": MODEL_CARD,
            "current_thresholds": {"critical": 75.0, "medium": 50.0},
            "current": simulate_threshold(75.0, 50.0),
            "note": (
                "Belum ada label yang cukup. Tandai minimal 2 temuan 'Tindak lanjut' dan 2 'False positive' "
                "untuk mengaktifkan kalibrasi dari hasil review."
            ),
        }

    labeled_rows = [r for r in rows if r["id"] in labels]

    def binary_metrics(threshold: float) -> dict[str, float]:
        tp = fp = fn = tn = 0
        for r in labeled_rows:
            pred = float(r["risk_score"]) >= threshold
            truth = labels[r["id"]] == 1
            if pred and truth:
                tp += 1
            elif pred and not truth:
                fp += 1
            elif not pred and truth:
                fn += 1
            else:
                tn += 1
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
        return {"precision": precision, "recall": recall, "f1": f1, "tp": tp, "fp": fp, "fn": fn, "tn": tn}

    best = None
    for medium in range(5, 96):
        m = binary_metrics(float(medium))
        key = (m["f1"], m["precision"], m["recall"], -abs(medium - 50))
        if best is None or key > best[0]:
            best = (key, medium, m)
    assert best is not None
    suggested_medium = best[1]
    best_m = best[2]

    # Critical threshold: maximize F1 for label "Kritis" (highest-scoring positives).
    # Fall back to medium + 25 when labels do not separate two levels.
    critical_candidates: list[tuple[tuple[float, float], int, dict[str, float]]] = []
    for critical in range(max(suggested_medium + 5, 30), 96):
        tp = fp = fn = tn = 0
        for r in labeled_rows:
            pred = float(r["risk_score"]) >= critical
            truth = labels[r["id"]] == 1 and float(r["risk_score"]) >= suggested_medium
            if pred and truth:
                tp += 1
            elif pred and not truth:
                fp += 1
            elif not pred and truth:
                fn += 1
            else:
                tn += 1
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
        critical_candidates.append(((f1, precision), critical, {"f1": f1}))
    suggested_critical = max(critical_candidates)[1] if critical_candidates else min(95, suggested_medium + 25)
    if not critical_candidates or max(critical_candidates)[0][0] <= 0:
        suggested_critical = min(95, suggested_medium + 25)

    current = simulate_threshold(75.0, 50.0)
    suggested_sim = simulate_threshold(float(suggested_critical), float(suggested_medium))
    positives = sum(1 for v in labels.values() if v == 1)
    negatives = sum(1 for v in labels.values() if v == 0)
    return {
        "available": True,
        "source": source,
        "label_counts": {"positif": positives, "negatif": negatives},
        "review_log_count": int(review_log_count),
        "baselines": baselines,
        "model_card": MODEL_CARD,
        "current_thresholds": {"critical": 75.0, "medium": 50.0},
        "current": current,
        "suggested": {
            "critical": float(suggested_critical),
            "medium": float(suggested_medium),
            "metrics": {
                "precision": round(best_m["precision"], 4),
                "recall": round(best_m["recall"], 4),
                "f1": round(best_m["f1"], 4),
                "tp": int(best_m["tp"]), "fp": int(best_m["fp"]),
                "fn": int(best_m["fn"]), "tn": int(best_m["tn"]),
            },
            "simulation": suggested_sim,
        },
        "note": (
            "Ambang disarankan dihitung dengan mencari F1 terbaik pada label "
            + ("review auditor" if source.startswith("review") else "ground truth dataset sintetis")
            + ". Terapkan lewat simulator; data dan level risiko tersimpan tidak berubah."
        ),
    }


def _review_counts_by_village(conn) -> dict[str, dict[str, int]]:
    rows = conn.execute(
        "SELECT t.village, "
        "SUM(CASE WHEN rv.status = 'tindak_lanjut' THEN 1 ELSE 0 END) AS follow_up, "
        "SUM(CASE WHEN rv.status = 'ditinjau' THEN 1 ELSE 0 END) AS reviewed, "
        "SUM(CASE WHEN rv.status = 'false_positive' THEN 1 ELSE 0 END) AS false_positive "
        "FROM transactions t JOIN reviews rv ON rv.record_id = t.id GROUP BY t.village"
    ).fetchall()
    return {
        r["village"]: {
            "follow_up": int(r["follow_up"] or 0),
            "reviewed": int(r["reviewed"] or 0),
            "false_positive": int(r["false_positive"] or 0),
        }
        for r in rows
    }


def get_public_villages() -> dict[str, Any]:
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT t.village, MAX(t.district) AS district, COUNT(*) AS total, "
            "COALESCE(SUM(t.amount), 0) AS total_amount, "
            "SUM(CASE WHEN t.risk_level = 'Kritis' THEN 1 ELSE 0 END) AS critical, "
            "SUM(CASE WHEN t.risk_level = 'Sedang' THEN 1 ELSE 0 END) AS medium, "
            "SUM(CASE WHEN t.risk_level = 'Rendah' THEN 1 ELSE 0 END) AS low, "
            "SUM(CASE WHEN t.risk_level != 'Rendah' THEN 1 ELSE 0 END) AS flagged, "
            "COALESCE(AVG(t.risk_score), 0) AS avg_score "
            "FROM transactions t GROUP BY t.village ORDER BY flagged DESC, total_amount DESC"
        ).fetchall()
        review_map = _review_counts_by_village(conn)
        top_cat_rows = conn.execute(
            "SELECT village, category, SUM(amount) AS amt FROM transactions "
            "GROUP BY village, category ORDER BY amt DESC"
        ).fetchall()
        top_cat: dict[str, str] = {}
        for r in top_cat_rows:
            top_cat.setdefault(r["village"], r["category"])
        anchor = conn.execute("SELECT root, anchored_at FROM anchors ORDER BY id DESC LIMIT 1").fetchone()
        dataset = _get_meta(conn, "dataset") or {}
    finally:
        conn.close()

    villages = []
    for r in rows:
        rv = review_map.get(r["village"], {})
        flagged = int(r["flagged"] or 0)
        total = int(r["total"] or 0)
        follow_up = int(rv.get("follow_up", 0))
        if flagged == 0:
            status = "aman"
            status_text = "Tidak ada transaksi yang ditandai AI."
        elif follow_up > 0:
            status = "ditindaklanjuti"
            status_text = f"{follow_up} temuan sudah masuk tindak lanjut."
        else:
            status = "perlu_dicek"
            status_text = f"{flagged} transaksi ditandai AI dan belum ditindaklanjuti."
        villages.append({
            "village": r["village"],
            "district": r["district"],
            "total": total,
            "total_amount": int(r["total_amount"] or 0),
            "critical": int(r["critical"] or 0),
            "medium": int(r["medium"] or 0),
            "low": int(r["low"] or 0),
            "flagged": flagged,
            "flagged_pct": round(flagged / total * 100, 2) if total else 0.0,
            "avg_risk_score": round(float(r["avg_score"] or 0), 1),
            "follow_up": follow_up,
            "reviewed": int(rv.get("reviewed", 0)),
            "false_positive": int(rv.get("false_positive", 0)),
            "top_category": top_cat.get(r["village"], "—"),
            "status": status,
            "status_text": status_text,
        })
    return {
        "villages": villages,
        "dataset": dataset,
        "anchor": {"root": anchor["root"] if anchor else None, "anchored_at": anchor["anchored_at"] if anchor else None},
        "totals": {
            "villages": len(villages),
            "transactions": sum(v["total"] for v in villages),
            "amount": sum(v["total_amount"] for v in villages),
            "flagged": sum(v["flagged"] for v in villages),
            "follow_up": sum(v["follow_up"] for v in villages),
        },
        "explanation": (
            "Skor AI adalah petunjuk untuk diperiksa, bukan bukti pelanggaran. "
            "'Tindak lanjut' berarti temuan sudah diteruskan untuk dicek lebih jauh."
        ),
    }


def get_village_detail(village: str) -> dict[str, Any] | None:
    name = str(village or "").strip()
    if not name:
        return None
    conn = _connect()
    try:
        base = conn.execute(
            "SELECT village, MAX(district) AS district, COUNT(*) AS total, COALESCE(SUM(amount), 0) AS total_amount, "
            "SUM(CASE WHEN risk_level = 'Kritis' THEN 1 ELSE 0 END) AS critical, "
            "SUM(CASE WHEN risk_level = 'Sedang' THEN 1 ELSE 0 END) AS medium, "
            "SUM(CASE WHEN risk_level = 'Rendah' THEN 1 ELSE 0 END) AS low, "
            "SUM(CASE WHEN risk_level != 'Rendah' THEN 1 ELSE 0 END) AS flagged, "
            "COALESCE(AVG(risk_score), 0) AS avg_score "
            "FROM transactions WHERE village = ? GROUP BY village",
            (name,),
        ).fetchone()
        if base is None:
            return None
        cats = conn.execute(
            "SELECT category, COUNT(*) AS count, COALESCE(SUM(amount), 0) AS amount, "
            "SUM(CASE WHEN risk_level != 'Rendah' THEN 1 ELSE 0 END) AS flagged "
            "FROM transactions WHERE village = ? GROUP BY category ORDER BY amount DESC",
            (name,),
        ).fetchall()
        findings = conn.execute(
            "SELECT t.id, t.category, t.recipient, t.amount, t.submitted_at, t.risk_level, t.risk_score, "
            "COALESCE(rv.status, 'baru') AS review_status "
            "FROM transactions t LEFT JOIN reviews rv ON rv.record_id = t.id "
            "WHERE t.village = ? AND t.risk_level != 'Rendah' "
            "ORDER BY t.risk_score DESC, t.amount DESC LIMIT 25",
            (name,),
        ).fetchall()
        review_row = conn.execute(
            "SELECT SUM(CASE WHEN rv.status = 'tindak_lanjut' THEN 1 ELSE 0 END) AS follow_up, "
            "SUM(CASE WHEN rv.status = 'ditinjau' THEN 1 ELSE 0 END) AS reviewed, "
            "SUM(CASE WHEN rv.status = 'false_positive' THEN 1 ELSE 0 END) AS false_positive "
            "FROM transactions t JOIN reviews rv ON rv.record_id = t.id WHERE t.village = ?",
            (name,),
        ).fetchone()
    finally:
        conn.close()
    return {
        "village": {
            "village": base["village"],
            "district": base["district"],
            "total": int(base["total"]),
            "total_amount": int(base["total_amount"]),
            "critical": int(base["critical"] or 0),
            "medium": int(base["medium"] or 0),
            "low": int(base["low"] or 0),
            "flagged": int(base["flagged"] or 0),
            "flagged_pct": round(int(base["flagged"] or 0) / int(base["total"]) * 100, 2) if base["total"] else 0.0,
            "avg_risk_score": round(float(base["avg_score"] or 0), 1),
            "follow_up": int(review_row["follow_up"] or 0) if review_row else 0,
            "reviewed": int(review_row["reviewed"] or 0) if review_row else 0,
            "false_positive": int(review_row["false_positive"] or 0) if review_row else 0,
        },
        "categories": [
            {"category": r["category"], "count": int(r["count"]), "amount": int(r["amount"]), "flagged": int(r["flagged"] or 0)}
            for r in cats
        ],
        "findings": [
            {
                "id": r["id"], "category": r["category"], "recipient": r["recipient"], "amount": int(r["amount"]),
                "submitted_at": r["submitted_at"], "risk_level": r["risk_level"], "risk_score": r["risk_score"],
                "review_status": r["review_status"],
            }
            for r in findings
        ],
        "explanation": (
            "Daftar ini memuat transaksi yang ditandai AI di desa ini. "
            "Buka halaman Verifier Publik dan pindai QR di laporan untuk memastikan data tidak berubah."
        ),
    }


def verify_records(record_ids: list[str], version: str | None = None) -> dict[str, Any]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in record_ids or []:
        rid = str(raw or "").strip()
        if not rid or rid in seen:
            continue
        seen.add(rid)
        cleaned.append(rid)
        if len(cleaned) >= 200:
            break
    results = []
    valid_count = invalid_count = missing_count = 0
    for rid in cleaned:
        try:
            res = verify_record(rid, version=version)
            ok = bool(res["valid"])
            valid_count += 1 if ok else 0
            invalid_count += 0 if ok else 1
            results.append({
                "record_id": rid, "status": res["status"], "valid": ok, "version": res.get("version"),
                "risk_level": (res.get("record") or {}).get("risk_level"),
                "risk_score": (res.get("record") or {}).get("risk_score"),
                "detail": res.get("detail"),
                "anchor_root": res.get("anchor_root"),
                "verification_ms": res.get("verification_ms"),
            })
        except KeyError:
            missing_count += 1
            results.append({"record_id": rid, "status": "TIDAK DITEMUKAN", "valid": False, "missing": True, "version": version})
        except ValueError as exc:
            invalid_count += 1
            results.append({"record_id": rid, "status": "TIDAK VALID", "valid": False, "detail": str(exc), "version": version})
    return {
        "checked": len(cleaned),
        "valid": valid_count,
        "invalid": invalid_count,
        "missing": missing_count,
        "version": version,
        "results": results,
    }
