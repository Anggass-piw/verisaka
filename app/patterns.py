"""Collusion-pattern detection: split payments, vendor networks, concentration."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Any

from .ledger import _connect

PATTERN_LABELS = {
    "pembayaran_terpecah": "Pembayaran terpecah",
    "jaringan_penerima": "Jaringan penerima",
    "konsentrasi_vendor": "Konsentrasi vendor",
}


def _parse_time(value: Any) -> datetime | None:
    text = str(value or "").strip().replace("Z", "").replace(" ", "T")
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(text[:19], fmt)
        except ValueError:
            continue
    return None


def _group_pattern(
    kind: str,
    *,
    recipient: str,
    category: str | None,
    village: str | None,
    rows: list[dict[str, Any]],
    span_days: int,
    reason: str,
    share: float | None = None,
) -> dict[str, Any]:
    total = sum(int(r["amount"]) for r in rows)
    ids = [r["id"] for r in rows]
    return {
        "type": kind,
        "label": PATTERN_LABELS.get(kind, kind),
        "recipient": recipient,
        "category": category,
        "village": village,
        "count": len(rows),
        "total_amount": total,
        "share": round(share, 4) if share is not None else None,
        "span_days": int(span_days),
        "max_risk": max((int(r["risk_score"]) for r in rows), default=0),
        "max_level": max((r["risk_level"] for r in rows), key=lambda lv: {"Kritis": 3, "Sedang": 2, "Rendah": 1}.get(lv, 0), default="Rendah"),
        "record_ids": ids[:25],
        "reason": reason,
    }


def detect_patterns(max_groups: int = 24) -> dict[str, Any]:
    """Find suspicious groups directly from the active ledger (read-only)."""
    conn = _connect()
    try:
        rows = [dict(r) for r in conn.execute(
            "SELECT idx, id, recipient, category, village, amount, submitted_at, risk_level, risk_score "
            "FROM transactions ORDER BY idx"
        ).fetchall()]
    finally:
        conn.close()

    group_key = lambda r: (str(r["recipient"]).strip().lower(), str(r["category"]).strip())  # noqa: E731
    by_recipient_category: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    by_recipient: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_village: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_recipient_category[group_key(r)].append(r)
        by_recipient[str(r["recipient"]).strip()].append(r)
        by_village[str(r["village"])].append(r)

    patterns: list[dict[str, Any]] = []

    # 1) Split payments: same recipient + category, >= 4 records within 45 days.
    for (low_rec, cat), items in by_recipient_category.items():
        if len(items) < 4:
            continue
        items_sorted = sorted(items, key=lambda r: str(r["submitted_at"]))
        times = [_parse_time(r["submitted_at"]) for r in items_sorted]
        valid_times = [t for t in times if t is not None]
        span = (max(valid_times) - min(valid_times)).days if len(valid_times) >= 2 else 0
        total = sum(int(r["amount"]) for r in items_sorted)
        if span > 45 or total < 150_000_000:
            continue
        # Split pattern: several payments, none dominating the total.
        max_share = max(int(r["amount"]) for r in items_sorted) / total if total else 0
        if max_share > 0.6:
            continue
        patterns.append(_group_pattern(
            "pembayaran_terpecah",
            recipient=str(items_sorted[0]["recipient"]).strip(),
            category=cat,
            village=str(items_sorted[0]["village"]),
            rows=items_sorted,
            span_days=span,
            reason=(
                f"{len(items_sorted)} pembayaran ke penerima yang sama untuk kategori {cat} dalam {span} hari "
                f"(total Rp {total:,.0f}). Tidak ada satu pembayaran yang mendominasi; pola ini sering dipakai "
                "untuk memecah nilai di bawah ambang persetujuan."
            ).replace(",", "."),
        ))

    # 2) Recipient network: one recipient appears across several villages or categories.
    for recipient, items in by_recipient.items():
        villages = {str(r["village"]) for r in items}
        categories = {str(r["category"]) for r in items}
        total = sum(int(r["amount"]) for r in items)
        if (len(villages) >= 2 or len(categories) >= 3) and len(items) >= 3 and total >= 120_000_000:
            times = [_parse_time(r["submitted_at"]) for r in items]
            valid = [t for t in times if t is not None]
            span = (max(valid) - min(valid)).days if len(valid) >= 2 else 0
            patterns.append(_group_pattern(
                "jaringan_penerima",
                recipient=recipient,
                category=None,
                village=None,
                rows=items,
                span_days=span,
                reason=(
                    f"Penerima yang sama menerima dana di {len(villages)} desa dan {len(categories)} kategori "
                    f"({len(items)} transaksi, total Rp {total:,.0f}). Perlu dicek hubungan penerima dengan pengelola desa."
                ).replace(",", "."),
            ))

    # 3) Vendor concentration inside one village.
    for village, items in by_village.items():
        total_village = sum(int(r["amount"]) for r in items)
        if total_village < 400_000_000:
            continue
        per_rec: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in items:
            per_rec[str(r["recipient"]).strip()].append(r)
        for recipient, recs in per_rec.items():
            if len(recs) < 2:
                continue
            total = sum(int(r["amount"]) for r in recs)
            share = total / total_village if total_village else 0
            if share >= 0.15 and total >= 150_000_000:
                times = [_parse_time(r["submitted_at"]) for r in recs]
                valid = [t for t in times if t is not None]
                span = (max(valid) - min(valid)).days if len(valid) >= 2 else 0
                patterns.append(_group_pattern(
                    "konsentrasi_vendor",
                    recipient=recipient,
                    category=None,
                    village=village,
                    rows=recs,
                    span_days=span,
                    share=share,
                    reason=(
                        f"{recipient} menerima {share * 100:.0f}% dari total penyaluran {village} "
                        f"(Rp {total:,.0f} dari Rp {total_village:,.0f}). Konsentrasi tinggi pada satu penerima."
                    ).replace(",", "."),
                ))

    # De-duplicate, keep the top groups of every type, then sort by value.
    seen: set[tuple[Any, ...]] = set()
    deduped: list[dict[str, Any]] = []
    patterns.sort(key=lambda p: (-p["total_amount"], p["type"], p["recipient"]))
    for p in patterns:
        key = (p["type"], p["recipient"].lower(), p["category"], p["village"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(p)
    per_type: dict[str, int] = defaultdict(int)
    diversified: list[dict[str, Any]] = []
    for p in deduped:
        if per_type[p["type"]] >= 8:
            continue
        per_type[p["type"]] += 1
        diversified.append(p)
    diversified.sort(key=lambda p: (-p["total_amount"], p["type"], p["recipient"]))
    unique = diversified[:max_groups]

    summary_counts: dict[str, int] = defaultdict(int)
    for p in unique:
        summary_counts[p["type"]] += 1
    return {
        "total_groups": len(unique),
        "totals": {
            "groups": len(unique),
            "records_involved": len({rid for p in unique for rid in p["record_ids"]}),
            "amount_involved": int(sum(p["total_amount"] for p in unique)),
        },
        "by_type": [
            {"type": key, "label": PATTERN_LABELS[key], "count": summary_counts.get(key, 0)}
            for key in PATTERN_LABELS
        ],
        "patterns": unique,
        "note": (
            "Deteksi pola memakai aturan transparan atas ledger aktif. Ini petunjuk untuk audit manusia, "
            "bukan putusan pelanggaran."
        ),
    }
