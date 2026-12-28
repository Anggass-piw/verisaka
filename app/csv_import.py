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
FIELD_LABELS: dict[str, str] = {
    "id": "ID record",
    "village": "Desa",
    "district": "Kecamatan",
    "category": "Kategori",
    "recipient": "Penerima",
    "channel": "Metode",
    "amount": "Nominal",
    "submitted_at": "Waktu input",
}
FIELD_ORDER = ("id", "village", "district", "category", "recipient", "channel", "amount", "submitted_at")


def _norm_header(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(text).strip().lower()).strip("_")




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


def _read_table(text: str) -> tuple[list[str], list[list[str]], str]:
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
    header = [str(h).strip() for h in all_rows[0]]
    data_rows = all_rows[1:]
    if len(data_rows) > MAX_ROWS:
        raise ValueError(f"Jumlah baris melebihi batas {MAX_ROWS:,} baris.".replace(",", "."))
    return header, data_rows, delimiter


def _suggest_mapping(header: list[str]) -> dict[str, int]:
    mapping: dict[str, int] = {}
    normalized = [_norm_header(h) for h in header]
    for field in FIELD_ORDER:
        for alias in HEADER_ALIASES.get(field, ()):
            if alias in normalized:
                mapping[field] = normalized.index(alias)
                break
    return mapping


def _resolve_mapping(
    header: list[str],
    mapping: dict[str, Any] | None = None,
    *,
    require: bool = True,
) -> tuple[dict[str, int], list[str]]:
    normalized = [_norm_header(h) for h in header]
    result: dict[str, int] = {}
    if mapping is None:
        result = _suggest_mapping(header)
    else:
        for field in FIELD_ORDER:
            raw = mapping.get(field)
            if raw in (None, ""):
                continue
            idx: int | None = None
            if isinstance(raw, bool):
                idx = None
            elif isinstance(raw, int):
                idx = raw
            elif isinstance(raw, str):
                text = raw.strip()
                if text in header:
                    idx = header.index(text)
                elif text.isdigit():
                    idx = int(text)
                elif _norm_header(text) in normalized:
                    idx = normalized.index(_norm_header(text))
                else:
                    raise ValueError(f"Kolom untuk {FIELD_LABELS.get(field, field)} tidak ditemukan: {text}")
            if idx is None or idx < 0 or idx >= len(header):
                raise ValueError(f"Kolom untuk {FIELD_LABELS.get(field, field)} tidak valid.")
            result[field] = idx
    used: dict[int, str] = {}
    for field, idx in result.items():
        if idx in used:
            raise ValueError(
                f"Kolom '{header[idx]}' dipakai untuk {FIELD_LABELS.get(used[idx], used[idx])} "
                f"dan {FIELD_LABELS.get(field, field)}."
            )
        used[idx] = field
    missing = [FIELD_LABELS[f] for f in REQUIRED if f not in result]
    if require and missing:
        raise ValueError(
            "Kolom wajib belum dipetakan: " + ", ".join(missing) + ". "
            "Petakan kolom wajib atau gunakan header: id, desa, kecamatan, kategori, penerima, metode, nominal, waktu."
        )
    return result, missing


def _parse_rows(
    header: list[str],
    data_rows: list[list[str]],
    mapping_idx: dict[str, int],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    used_ids: set[str] = set()
    auto_counter = 0

    def cell(row: list[str], field: str) -> str:
        idx = mapping_idx.get(field)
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
                    candidate = f"UP-2026-{auto_counter:06d}"
                    if candidate not in used_ids:
                        rid = candidate
                        break
                    auto_counter += 1
            if rid in used_ids:
                raise ValueError(f"ID ganda: {rid}")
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
            used_ids.add(rid[:64])
        except ValueError as exc:
            errors.append({"line": line_no, "message": str(exc)})
    return rows, errors


def parse_csv(text: str, mapping: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    header, data_rows, _ = _read_table(text)
    mapping_idx, _ = _resolve_mapping(header, mapping, require=True)
    rows, errors = _parse_rows(header, data_rows, mapping_idx)
    if errors:
        first = errors[0]
        raise ValueError(f"Baris {first['line']}: {first['message']}")
    if not rows:
        raise ValueError("Tidak ada baris data yang valid.")
    return rows


def preview_csv(text: str, mapping: dict[str, Any] | None = None, *, limit: int = 5) -> dict[str, Any]:
    header, data_rows, delimiter = _read_table(text)
    mapping_idx, missing = _resolve_mapping(header, mapping, require=False)
    rows: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    if not missing:
        parsed, all_errors = _parse_rows(header, data_rows, mapping_idx)
        rows = parsed
        errors = all_errors
    columns = []
    for field in FIELD_ORDER:
        idx = mapping_idx.get(field)
        columns.append({
            "field": field,
            "label": FIELD_LABELS[field],
            "required": field in REQUIRED,
            "index": idx if idx is not None else None,
            "header": header[idx] if idx is not None and idx < len(header) else None,
        })
    return {
        "headers": header,
        "header_options": [{"index": i, "label": h or f"Kolom {i + 1}"} for i, h in enumerate(header)],
        "delimiter": delimiter,
        "total_rows": len(data_rows),
        "valid_count": len(rows),
        "error_count": len(errors),
        "errors": errors[:30],
        "columns": columns,
        "required": list(REQUIRED),
        "field_labels": FIELD_LABELS,
        "missing_required": missing,
        "sample": rows[:limit],
        "valid": bool(not missing and not errors and rows),
    }


TEMPLATE_CSV = """id,desa,kecamatan,kategori,penerima,metode,nominal,waktu
DD-2026-900001,Desa Sukamaju,Kec. Cendana,Infrastruktur Desa,CV Karya Mandiri,Transfer Bank,245600000,2026-07-02 09:15:00
DD-2026-900002,Desa Sumber Rejo,Kec. Cendana,Bantuan Sosial,BUMDes Sumber Rejeki,Transfer Bank,48500000,2026-07-02 10:40:00
DD-2026-900003,Desa Marga Asih,Kec. Cendana,Pendidikan,Yayasan Cendekia Nusantara,Transfer Bank,76300000,2026-07-03 13:20:00
DD-2026-900004,Desa Cibening,Kec. Cendana,Kesehatan,Klinik Sehat Sentosa,Transfer Bank,92500000,2026-07-03 14:05:00
DD-2026-900005,Desa Karang Anyar,Kec. Cendana,Ketahanan Pangan,Kelompok Tani Tani Makmur,Transfer Bank,38400000,2026-07-04 09:50:00
"""
