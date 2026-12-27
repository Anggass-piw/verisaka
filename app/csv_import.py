"""CSV import for uploaded public-fund datasets."""
from __future__ import annotations

import csv
import io
import re
from datetime import datetime
from typing import Any

MAX_CSV_BYTES = 8 * 1024 * 1024
MAX_ROWS = 25_000

HEADER_ALIASES: dict[str, tuple[str, ...]] = {
    "id": ("id", "kode", "kode_transaksi", "record_id", "no", "nomor"),
    "village": ("village", "desa", "nama_desa", "kelurahan"),
    "district": ("district", "kecamatan", "kec"),
    "category": ("category", "kategori", "jenis", "program", "jenis_bantuan"),
    "recipient": ("recipient", "penerima", "nama_penerima", "vendor", "penyedia"),
    "channel": ("channel", "metode", "metode_penyaluran", "kanal", "saluran"),
    "amount": ("amount", "nominal", "nilai", "jumlah", "nominal_rupiah"),
    "submitted_at": ("submitted_at", "waktu", "tanggal", "timestamp", "tgl", "waktu_input", "tanggal_input"),
}
REQUIRED = ("village", "category", "recipient", "amount", "submitted_at")


def _norm_header(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(text).strip().lower()).strip("_")


def _map_headers(raw_headers: list[str]) -> dict[str, int]:
    mapping: dict[str, int] = {}
    normalized = [_norm_header(h) for h in raw_headers]
    for field, aliases in HEADER_ALIASES.items():
        for alias in aliases:
            if alias in normalized:
                mapping[field] = normalized.index(alias)
                break
    missing = [f for f in REQUIRED if f not in mapping]
    if missing:
        raise ValueError(
            "Kolom wajib tidak ditemukan: " + ", ".join(missing) + ". "
            "Gunakan header: id, desa, kecamatan, kategori, penerima, metode, nominal, waktu."
        )
    return mapping


def parse_amount(raw: Any) -> int:
    text = str(raw if raw is not None else "").strip()
    if not text:
        raise ValueError("nominal kosong")
    negative = text.startswith("-") or text.startswith("(")
    cleaned = re.sub(r"[^0-9.,]", "", text)
    if not cleaned:
        raise ValueError(f"nominal tidak valid: {raw!r}")
    if "." in cleaned and "," in cleaned:
        if cleaned.rfind(",") > cleaned.rfind("."):
            # 1.250.000,50 -> 1250000.50
            cleaned = cleaned.replace(".", "").replace(",", ".")
        else:
            # 1,250,000.50
            cleaned = cleaned.replace(",", "")
    elif "," in cleaned:
        parts = cleaned.split(",")
        if len(parts) == 2 and 1 <= len(parts[1]) <= 2:
            cleaned = cleaned.replace(",", ".")
        else:
            cleaned = cleaned.replace(",", "")
    elif "." in cleaned:
        parts = cleaned.split(".")
        if len(parts) == 2 and 1 <= len(parts[1]) <= 2:
            pass  # decimal dot
        else:
            cleaned = cleaned.replace(".", "")
    try:
        value = float(cleaned)
    except ValueError as exc:
        raise ValueError(f"nominal tidak valid: {raw!r}") from exc
    if negative:
        value = -value
    amount = int(round(value))
    if amount <= 0 or amount > 10**15:
        raise ValueError(f"nominal harus lebih dari 0: {raw!r}")
    return amount


def parse_timestamp(raw: Any) -> str:
    text = str(raw if raw is not None else "").strip()
    if not text:
        raise ValueError("waktu kosong")
    text = re.sub(r"(Z|[+-]\d{2}:?\d{2})$", "", text).strip().replace("T", " ")
    text = re.sub(r"\.\d+$", "", text)
    for fmt in (
        "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d",
        "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%d/%m/%Y",
        "%d-%m-%Y %H:%M:%S", "%d-%m-%Y %H:%M", "%d-%m-%Y",
    ):
        try:
            dt = datetime.strptime(text, fmt)
            if fmt in ("%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y"):
                dt = dt.replace(hour=8, minute=0, second=0)
            return dt.strftime("%Y-%m-%dT%H:%M:%S")
        except ValueError:
            continue
    raise ValueError(f"format waktu tidak dikenali: {raw!r} (gunakan YYYY-MM-DD HH:MM:SS)")


def parse_csv(text: str) -> list[dict[str, Any]]:
    if not text or not text.strip():
        raise ValueError("File CSV kosong.")
    if len(text.encode("utf-8", errors="ignore")) > MAX_CSV_BYTES:
        raise ValueError("Ukuran CSV melebihi batas 8 MB.")
    text = text.lstrip("\ufeff")
    sample = text[:8192]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        delimiter = dialect.delimiter
    except csv.Error:
        delimiter = ";" if sample.count(";") > sample.count(",") else ","
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    all_rows = [row for row in reader if any(str(cell).strip() for cell in row)]
    if len(all_rows) < 2:
        raise ValueError("CSV harus berisi header dan minimal satu baris data.")
    header = all_rows[0]
    mapping = _map_headers(header)
    data_rows = all_rows[1:]
    if len(data_rows) > MAX_ROWS:
        raise ValueError(f"Jumlah baris melebihi batas {MAX_ROWS:,} baris.".replace(",", "."))

    rows: list[dict[str, Any]] = []
    used_ids: set[str] = set()
    auto_counter = 0

    def cell(row: list[str], field: str) -> str:
        idx = mapping.get(field)
        if idx is None or idx >= len(row):
            return ""
        return str(row[idx]).strip()

    for line_no, row in enumerate(data_rows, start=2):
        try:
            if len(row) < len(header):
                row = row + [""] * (len(header) - len(row))
            rid = cell(row, "id")
            if not rid:
                auto_counter += 1
                while True:
                    rid = f"UP-2026-{auto_counter:06d}"
                    if rid not in used_ids:
                        break
                    auto_counter += 1
            if rid in used_ids:
                raise ValueError(f"ID ganda: {rid}")
            used_ids.add(rid)
            amount = parse_amount(cell(row, "amount"))
            submitted_at = parse_timestamp(cell(row, "submitted_at"))
            village = cell(row, "village") or "-"
            category = cell(row, "category") or "Lainnya"
            recipient = cell(row, "recipient")
            if not recipient:
                raise ValueError("penerima kosong")
            rows.append({
                "id": rid[:64],
                "village": village[:120],
                "district": (cell(row, "district") or "-")[:120],
                "category": category[:100],
                "recipient": recipient[:180],
                "channel": (cell(row, "channel") or "Transfer Bank")[:60],
                "amount": amount,
                "submitted_at": submitted_at,
                "is_injected": 0,
                "anomaly_type": "",
            })
        except ValueError as exc:
            raise ValueError(f"Baris {line_no}: {exc}") from exc
    if not rows:
        raise ValueError("Tidak ada baris data yang valid.")
    return rows


TEMPLATE_CSV = """id,desa,kecamatan,kategori,penerima,metode,nominal,waktu
DD-2026-900001,Desa Sukamaju,Kec. Cendana,Infrastruktur Desa,CV Karya Mandiri,Transfer Bank,245600000,2026-07-02 09:15:00
DD-2026-900002,Desa Sumber Rejo,Kec. Cendana,Bantuan Sosial,BUMDes Sumber Rejeki,Transfer Bank,48500000,2026-07-02 10:40:00
DD-2026-900003,Desa Marga Asih,Kec. Cendana,Pendidikan,Yayasan Cendekia Nusantara,Transfer Bank,76300000,2026-07-03 13:20:00
DD-2026-900004,Desa Cibening,Kec. Cendana,Kesehatan,Klinik Sehat Sentosa,Transfer Bank,92500000,2026-07-03 14:05:00
DD-2026-900005,Desa Karang Anyar,Kec. Cendana,Ketahanan Pangan,Kelompok Tani Tani Makmur,Transfer Bank,38400000,2026-07-04 09:50:00
"""
