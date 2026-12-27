"""Deterministic synthetic generator for Dana Desa disbursement records.

All names, villages and transactions are fictional. The generator injects a
controlled share of anomalies and records the ground truth so the AI watchdog
can be evaluated in the Experiments tab. Ground truth is NEVER used by the
detector.
"""
from __future__ import annotations

import random
from collections import Counter
from datetime import date, datetime, timedelta
from typing import Any

REGION = "Kabupaten Nusantara Jaya"
PROGRAM = "Penyaluran Dana Desa Tahap II 2026"
PERIOD = "Juli – September 2026"
DATASET_SOURCE = "Sintetis (demo terkontrol)"
DEFAULT_SEED = 42
DEFAULT_SIZE = 1250
DEFAULT_INJECTION_RATE = 0.07

DISTRICTS: dict[str, list[str]] = {
    "Kec. Cendana": [
        "Desa Sukamaju", "Desa Sumber Rejo", "Desa Marga Asih",
        "Desa Cibening", "Desa Karang Anyar", "Desa Mekar Sari",
    ],
    "Kec. Arunika": [
        "Desa Tanjung Bunga", "Desa Pasir Putih", "Desa Bukit Harapan",
        "Desa Danau Biru", "Desa Rawa Makmur", "Desa Tanah Datar",
    ],
    "Kec. Bhumipala": [
        "Desa Sukamakmur", "Desa Sidomulyo", "Desa Wonorejo",
        "Desa Gondang", "Desa Tirtasari", "Desa Sumberagung",
    ],
    "Kec. Cakrawala": [
        "Desa Padang Bulan", "Desa Teluk Nyiur", "Desa Pantai Kasih",
        "Desa Lembah Hijau", "Desa Puncak Waringin", "Desa Muara Tunas",
    ],
}

# category: (low amount, high amount, sampling weight, recipient prefixes, recipient stems)
CATEGORIES: dict[str, dict[str, Any]] = {
    "Infrastruktur Desa": {
        "low": 85_000_000, "high": 850_000_000, "weight": 0.23,
        "prefixes": ["CV", "PT", "Koperasi"],
        "stems": ["Karya Mandiri", "Bangun Persada", "Tunas Jaya", "Sumber Beton",
                  "Griya Nusantara", "Mitra Konstruksi", "Baja Perkasa", "Cahaya Timur"],
    },
    "Bantuan Sosial": {
        "low": 15_000_000, "high": 150_000_000, "weight": 0.20,
        "prefixes": ["BUMDes", "Koperasi"],
        "stems": ["Sumber Rejeki", "Maju Bersama", "Sejahtera Bersama", "Tunas Harapan",
                  "Karya Bersama", "Mekar Jaya", "Amanah", "Gotong Royong"],
    },
    "Pendidikan": {
        "low": 12_000_000, "high": 120_000_000, "weight": 0.14,
        "prefixes": ["Yayasan", "CV", "Komite"],
        "stems": ["Cendekia Nusantara", "Bintang Ceria", "Ilmu Mandiri", "Harapan Bangsa",
                  "Taman Pintar", "Guru Karya", "Aksara Muda", "Cahaya Ilmu"],
    },
    "Kesehatan": {
        "low": 20_000_000, "high": 200_000_000, "weight": 0.14,
        "prefixes": ["CV", "Klinik", "Apotek"],
        "stems": ["Sehat Sentosa", "Medika Mandiri", "Sumber Husada", "Karya Farmasi",
                  "Prima Medika", "Bunda Sehat", "Tunas Medika", "Anugerah Husada"],
    },
    "Ketahanan Pangan": {
        "low": 25_000_000, "high": 250_000_000, "weight": 0.16,
        "prefixes": ["Kelompok Tani", "Koperasi", "BUMDes"],
        "stems": ["Tani Makmur", "Pangan Lestari", "Subur Jaya", "Harapan Tani",
                  "Mekar Tani", "Bumi Lestari", "Tani Mandiri", "Pangan Sejahtera"],
    },
    "Pemberdayaan UMKM": {
        "low": 8_000_000, "high": 80_000_000, "weight": 0.13,
        "prefixes": ["Koperasi", "BUMDes", "CV"],
        "stems": ["Usaha Maju", "Karya Wanita", "UMKM Bersatu", "Jaya Makmur",
                  "Kreatif Nusantara", "Wira Usaha", "Kerajinan Asri", "Niaga Mandiri"],
    },
}

CATEGORY_NAMES = list(CATEGORIES.keys())
WORK_HOURS = list(range(8, 17))
WORK_HOUR_WEIGHTS = [0.10, 0.14, 0.15, 0.13, 0.08, 0.12, 0.12, 0.10, 0.06]

ANOMALY_LABELS = {
    "markup": "Mark-up nominal",
    "duplikasi": "Duplikasi penerima",
    "tengah_malam": "Input tengah malam",
    "nominal_bulat": "Nominal bulat berulang",
}


def _round_amount(value: float, rng: random.Random) -> int:
    amount = int(round(value / 1000.0) * 1000)
    amount = max(1_000_000, amount)
    # Keep normal multiples of Rp 100 juta rare (they are a rule signal).
    if amount % 100_000_000 == 0:
        amount += rng.choice([127_000, 243_000, 319_000])
    return amount


def _working_day(rng: random.Random, start: date, span_days: int) -> date:
    while True:
        day = start + timedelta(days=rng.randrange(span_days))
        if day.weekday() < 5:
            return day


def _working_time(rng: random.Random, day: date) -> str:
    hour = rng.choices(WORK_HOURS, weights=WORK_HOUR_WEIGHTS, k=1)[0]
    minute = rng.randrange(0, 60)
    second = rng.randrange(0, 60)
    return datetime(day.year, day.month, day.day, hour, minute, second).strftime("%Y-%m-%dT%H:%M:%S")


def _recipient(category: str, rng: random.Random) -> str:
    spec = CATEGORIES[category]
    return f"{rng.choice(spec['prefixes'])} {rng.choice(spec['stems'])}"


def _random_category(rng: random.Random, exclude: set[str] | None = None) -> str:
    options = [c for c in CATEGORY_NAMES if not exclude or c not in exclude]
    weights = [CATEGORIES[c]["weight"] for c in options]
    return rng.choices(options, weights=weights, k=1)[0]


def _normal_amount(category: str, rng: random.Random) -> int:
    spec = CATEGORIES[category]
    low, high = spec["low"], spec["high"]
    # Log-uniform sampling produces a naturally Benford-like digit distribution.
    value = low * (high / low) ** rng.random()
    return _round_amount(value, rng)


def _normal_row(
    rng: random.Random,
    rng_used: set[tuple[str, str, int]],
    start: date,
    span_days: int,
    category: str | None = None,
) -> dict[str, Any]:
    category = category or _random_category(rng)
    district = rng.choice(list(DISTRICTS.keys()))
    village = rng.choice(DISTRICTS[district])
    for _ in range(40):
        recipient = _recipient(category, rng)
        amount = _normal_amount(category, rng)
        key = (recipient.lower(), category, amount)
        if key not in rng_used:
            rng_used.add(key)
            break
    day = _working_day(rng, start, span_days)
    return {
        "village": village,
        "district": district,
        "category": category,
        "recipient": recipient,
        "channel": "Transfer Bank" if rng.random() < 0.86 else "Tunai",
        "amount": amount,
        "submitted_at": _working_time(rng, day),
        "is_injected": 0,
        "anomaly_type": "",
    }


def _markup_row(rng: random.Random, used: set[tuple[str, str, int]], start: date, span_days: int) -> dict[str, Any]:
    # Mark-ups always start with digit 8 or 9 and sit far above the category's
    # normal range. Infrastruktur is excluded because high values are normal there.
    category = _random_category(rng, exclude={"Infrastruktur Desa"})
    spec = CATEGORIES[category]
    for _ in range(40):
        amount = _round_amount(rng.uniform(0.86, 0.995) * 1_000_000_000, rng)
        if amount % 100_000_000 == 0:
            continue
        recipient = _recipient(category, rng)
        key = (recipient.lower(), category, amount)
        if key not in used and str(amount)[0] in ("8", "9"):
            used.add(key)
            break
    district = rng.choice(list(DISTRICTS.keys()))
    village = rng.choice(DISTRICTS[district])
    return {
        "village": village,
        "district": district,
        "category": category,
        "recipient": recipient,
        "channel": "Transfer Bank",
        "amount": int(amount),
        "submitted_at": _working_time(rng, _working_day(rng, start, span_days)),
        "is_injected": 1,
        "anomaly_type": "markup",
    }


def generate_dataset(size: int = DEFAULT_SIZE, seed: int = DEFAULT_SEED, injection_rate: float = DEFAULT_INJECTION_RATE) -> list[dict[str, Any]]:
    """Generate `size` records (roughly `injection_rate` of them injected)."""
    size = max(20, int(size))
    seed = int(seed)
    injection_rate = min(0.25, max(0.0, float(injection_rate)))
    rng = random.Random(seed)
    start = date(2026, 7, 1)
    span_days = 92  # 1 July – 30 September 2026
    used: set[tuple[str, str, int]] = set()

    n_inject = int(round(size * injection_rate))
    if injection_rate > 0 and size >= 20:
        n_inject = max(4, n_inject)

    n_markup = int(round(n_inject * 0.40))
    n_midnight = int(round(n_inject * 0.20))
    n_round = int(round(n_inject * 0.14))
    n_dup_rows = max(0, n_inject - n_markup - n_midnight - n_round)
    n_dup_clusters = n_dup_rows // 3
    n_dup_rows = n_dup_clusters * 3
    n_normal = size - (n_markup + n_midnight + n_round + n_dup_rows)

    rows: list[dict[str, Any]] = []

    for _ in range(n_normal):
        rows.append(_normal_row(rng, used, start, span_days))

    for _ in range(n_markup):
        rows.append(_markup_row(rng, used, start, span_days))

    for _ in range(n_midnight):
        row = _normal_row(rng, used, start, span_days)
        day = start + timedelta(days=rng.randrange(span_days))
        hour = rng.randrange(0, 4)
        minute = rng.randrange(0, 60)
        second = rng.randrange(0, 60)
        row["submitted_at"] = datetime(day.year, day.month, day.day, hour, minute, second).strftime("%Y-%m-%dT%H:%M:%S")
        row["is_injected"] = 1
        row["anomaly_type"] = "tengah_malam"
        rows.append(row)

    for _ in range(n_round):
        category = _random_category(rng)
        district = rng.choice(list(DISTRICTS.keys()))
        village = rng.choice(DISTRICTS[district])
        for _attempt in range(40):
            amount = rng.choice([2, 3, 4, 5, 6, 7, 8, 9]) * 100_000_000
            recipient = _recipient(category, rng)
            key = (recipient.lower(), category, amount)
            if key not in used:
                used.add(key)
                break
        rows.append({
            "village": village,
            "district": district,
            "category": category,
            "recipient": recipient,
            "channel": "Transfer Bank",
            "amount": int(amount),
            "submitted_at": _working_time(rng, _working_day(rng, start, span_days)),
            "is_injected": 1,
            "anomaly_type": "nominal_bulat",
        })

    for _ in range(n_dup_clusters):
        category = _random_category(rng)
        district = rng.choice(list(DISTRICTS.keys()))
        village = rng.choice(DISTRICTS[district])
        for _attempt in range(60):
            amount = _normal_amount(category, rng)
            recipient = _recipient(category, rng)
            key = (recipient.lower(), category, amount)
            if key not in used:
                used.add(key)
                break
        channel = "Transfer Bank"
        base_day = _working_day(rng, start, span_days - 4)
        for j in range(3):
            day = base_day + timedelta(days=j)
            while day.weekday() >= 5:
                day += timedelta(days=1)
            rows.append({
                "village": village,
                "district": district,
                "category": category,
                "recipient": recipient,
                "channel": channel,
                "amount": int(amount),
                "submitted_at": _working_time(rng, day),
                "is_injected": 1,
                "anomaly_type": "duplikasi",
            })

    # Chronological ledger order, then sequential IDs.
    rows.sort(key=lambda r: r["submitted_at"])
    for i, row in enumerate(rows, start=1):
        row["id"] = f"DD-2026-{i:06d}"
    return rows


def dataset_summary(rows: list[dict[str, Any]]) -> dict[str, int]:
    return dict(Counter(r["anomaly_type"] for r in rows if r["is_injected"]))
