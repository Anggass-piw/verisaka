"""VERISAKA — FastAPI application entry point."""
from __future__ import annotations

import csv
import hmac
import io
import os
import threading
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import qrcode
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from qrcode.image.svg import SvgPathImage

from . import monitor, patterns, trust
from .csv_import import TEMPLATE_CSV, parse_csv, preview_csv
from .data_gen import DEFAULT_INJECTION_RATE, DEFAULT_SEED, DEFAULT_SIZE, PROGRAM
from .experiments import experiments_summary, latency_experiment
from .insights import (
    get_calibration,
    get_public_villages,
    get_versions,
    get_village_detail,
    verify_records,
)
from .ledger import (
    REVIEW_LABELS,
    diagnose_damage,
    export_transactions,
    generate_and_store,
    get_anchor_receipt,
    get_overview,
    get_review_log,
    verify_review_log,
    get_proof,
    get_proof_neighbors,
    ingest_rows,
    init_db,
    list_transactions,
    make_dataset_meta,
    reset_dataset,
    set_review,
    simulate_threshold,
    tamper_record,
    verify_record,
)

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "app" / "static"
INDEX_FILE = STATIC_DIR / "index.html"


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    monitor.start_monitor()
    try:
        yield
    finally:
        monitor.stop_monitor()


api = FastAPI(
    title="VERISAKA API",
    description="Verifiable Integrity System & AI AuditWatch — Merkle Tree, hash-chain, dan AI Anomaly Watchdog untuk data publik.",
    version="1.1.0",
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url=None,
)

_RATE_BUCKETS: dict[tuple[str, str], deque[float]] = defaultdict(deque)
_RATE_LOCK = threading.Lock()


def _demo_mode_enabled() -> bool:
    return os.environ.get("VERISAKA_DEMO_MODE", "0").strip().lower() in ("1", "true", "yes", "on")


def _require_review_auth(request: Request) -> None:
    token = os.environ.get("VERISAKA_REVIEW_TOKEN", "").strip()
    if not token:
        return
    supplied = (request.headers.get("x-review-token") or "").strip()
    if not supplied or not hmac.compare_digest(supplied, token):
        raise HTTPException(status_code=403, detail="Token auditor diperlukan untuk mengubah tindak lanjut.")


def _require_demo(request: Request, bucket: str) -> None:
    """Gate destructive demo endpoints and apply a light per-IP rate limit."""
    if not _demo_mode_enabled():
        raise HTTPException(
            status_code=403,
            detail="Mode demo dinonaktifkan di server ini. Set VERISAKA_DEMO_MODE=1 untuk mengaktifkan aksi ubah data.",
        )
    admin_token = os.environ.get("VERISAKA_ADMIN_TOKEN", "").strip()
    if admin_token:
        supplied = (request.headers.get("x-admin-token") or "").strip()
        if supplied != admin_token:
            raise HTTPException(status_code=403, detail="Token admin diperlukan untuk aksi ini.")
    client = request.client.host if request.client else "unknown"
    key = (client, bucket)
    now = time.time()
    with _RATE_LOCK:
        q = _RATE_BUCKETS[key]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= 30:
            raise HTTPException(status_code=429, detail="Terlalu banyak permintaan. Coba lagi sebentar.")
        q.append(now)


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------

class GenerateRequest(BaseModel):
    size: int = Field(default=DEFAULT_SIZE, ge=20, le=25000)
    seed: int = Field(default=DEFAULT_SEED, ge=0, le=2_147_483_647)
    injection_rate: float = Field(default=DEFAULT_INJECTION_RATE, ge=0.0, le=0.25)


class UploadRequest(BaseModel):
    filename: str = "dataset.csv"
    csv_text: str
    mapping: dict[str, Any] | None = None


class ImportPreviewRequest(BaseModel):
    csv_text: str
    mapping: dict[str, Any] | None = None


class ReviewRequest(BaseModel):
    status: str = "baru"
    note: str = ""
    actor: str = "auditor"


class VerifyRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    record_id: str
    hash: str | None = Field(default=None, alias="hash")
    version: str | None = None


class BatchVerifyRequest(BaseModel):
    record_ids: list[str] = Field(default_factory=list)
    version: str | None = None


class SignatureVerifyRequest(BaseModel):
    signature: dict[str, Any]


class TamperRequest(BaseModel):
    record_id: str | None = None
    mode: str = "silent"
    index: int | None = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _bump_etag() -> None:
    """No-op placeholder: cache invalidation is handled in ledger.ingest_rows."""


def _items_url(base: str, **params: Any) -> str:
    query = "&".join(f"{k}={v}" for k, v in params.items() if v not in (None, ""))
    return f"{base}?{query}" if query else base


# ---------------------------------------------------------------------------
# Pages & static
# ---------------------------------------------------------------------------

@api.get("/", include_in_schema=False)
def index() -> FileResponse:
    if not INDEX_FILE.exists():
        raise HTTPException(status_code=500, detail="Frontend belum tersedia.")
    return FileResponse(INDEX_FILE, headers={"Cache-Control": "no-cache"})


@api.get("/warga", include_in_schema=False)
def warga_page() -> FileResponse:
    page = STATIC_DIR / "warga.html"
    if not page.exists():
        raise HTTPException(status_code=404, detail="Halaman warga belum tersedia.")
    return FileResponse(page, media_type="text/html; charset=utf-8", headers={"Cache-Control": "no-cache"})


@api.get("/verifier-offline", include_in_schema=False)
def verifier_offline_page() -> FileResponse:
    page = STATIC_DIR / "verifier-offline.html"
    if not page.exists():
        raise HTTPException(status_code=404, detail="Verifier luring belum tersedia.")
    return FileResponse(page, media_type="text/html; charset=utf-8", headers={"Cache-Control": "no-cache"})


@api.get("/sw.js", include_in_schema=False)
def service_worker() -> Response:
    file = STATIC_DIR / "sw.js"
    if not file.exists():
        return Response(status_code=204)
    return FileResponse(file, media_type="application/javascript; charset=utf-8", headers={"Cache-Control": "no-cache", "Service-Worker-Allowed": "/"})


@api.get("/manifest.webmanifest", include_in_schema=False)
def web_manifest() -> FileResponse:
    file = STATIC_DIR / "manifest.webmanifest"
    if not file.exists():
        raise HTTPException(status_code=404, detail="Manifest belum tersedia.")
    return FileResponse(file, media_type="application/manifest+json; charset=utf-8")


@api.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    icon = STATIC_DIR / "favicon.svg"
    if icon.exists():
        return FileResponse(icon, media_type="image/svg+xml")
    return Response(status_code=204)


# ---------------------------------------------------------------------------
# Health & overview
# ---------------------------------------------------------------------------

@api.get("/api/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "service": "VERISAKA", "version": "1.2.0"}


@api.get("/api/config")
def config() -> dict[str, Any]:
    return {
        "version": "1.2.0",
        "demo_mode": _demo_mode_enabled(),
        "admin_token_required": bool(os.environ.get("VERISAKA_ADMIN_TOKEN", "").strip()),
        "review_token_required": bool(os.environ.get("VERISAKA_REVIEW_TOKEN", "").strip()),
        "features": {
            "local_verify": True,
            "offline_proof": True,
            "anchor_receipt": True,
            "threshold_simulator": True,
            "review_workflow": True,
            "audit_report": True,
            "damage_diagnosis": True,
            "csv_mapping_preview": True,
            "guided_tour": True,
            "anchor_signatures": True,
            "public_bulletin": True,
            "ledger_versions": True,
            "offline_verifier_page": True,
            "review_audit_trail": True,
            "adaptive_calibration": True,
            "integrity_monitor": True,
            "batch_verify": True,
            "citizen_view": True,
            "collusion_patterns": True,
        },
    }


@api.get("/api/overview")
def overview() -> dict[str, Any]:
    try:
        return get_overview()
    except Exception as exc:  # pragma: no cover - defensive API boundary
        raise HTTPException(status_code=500, detail=f"Gagal memuat ringkasan: {exc}") from exc


# ---------------------------------------------------------------------------
# Dataset lifecycle
# ---------------------------------------------------------------------------

@api.post("/api/dataset/generate")
def dataset_generate(payload: GenerateRequest, request: Request) -> dict[str, Any]:
    _require_demo(request, "dataset-generate")
    try:
        result = generate_and_store(payload.size, payload.seed, payload.injection_rate)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Gagal membuat dataset: {exc}") from exc
    return {
        "message": (
            f"Dataset sintetis {payload.size:,} transaksi berhasil dibuat dan di-anchor.".replace(",", ".")
        ),
        "result": result,
        "overview": get_overview(),
    }


@api.post("/api/dataset/upload")
def dataset_upload(payload: UploadRequest, request: Request) -> dict[str, Any]:
    _require_demo(request, "dataset-upload")
    try:
        rows = parse_csv(payload.csv_text, payload.mapping)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    filename = Path(payload.filename or "dataset.csv").name
    stem = Path(filename).stem or "Data Unggahan"
    meta = make_dataset_meta(
        name=stem.replace("_", " ").replace("-", " ").strip() or "Data Unggahan",
        period="Data unggahan",
        region="—",
        source="Unggahan CSV",
        is_synthetic=False,
        seed=None,
        injection_rate=None,
        file_name=filename,
        description="Dataset publik yang diunggah pengguna. Tidak memiliki label ground truth.",
    )
    try:
        result = ingest_rows(rows, meta, save_snapshot=True, anchor_reason="Impor CSV")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "message": f"{len(rows):,} baris dari {filename} berhasil diaudit dan di-anchor.".replace(",", "."),
        "result": result,
        "overview": get_overview(),
    }


@api.post("/api/import/preview")
def import_preview(payload: ImportPreviewRequest) -> dict[str, Any]:
    try:
        return preview_csv(payload.csv_text, payload.mapping)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@api.post("/api/dataset/reset")
def dataset_reset(request: Request) -> dict[str, Any]:
    _require_demo(request, "dataset-reset")
    try:
        result = reset_dataset()
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Gagal memulihkan data: {exc}") from exc
    return {
        "message": "Ledger dipulihkan dari salinan bersih dan di-anchor ulang.",
        "result": result,
        "overview": get_overview(),
    }


@api.get("/api/transactions/export.csv")
def transactions_export(
    risk: str = Query("all"),
    search: str = Query(""),
    category: str = Query(""),
    review: str = Query("all"),
    sort: str = Query("ledger"),
) -> Response:
    rows, truncated = export_transactions(risk=risk, search=search, category=category, review=review, sort=sort)
    buf = io.StringIO()
    buf.write("\ufeff")
    writer = csv.writer(buf)
    writer.writerow([
        "id", "desa", "kecamatan", "kategori", "penerima", "metode", "nominal",
        "waktu_input", "risiko", "skor_risiko", "alasan", "tindak_lanjut", "catatan_tindak_lanjut",
    ])
    for row in rows:
        writer.writerow([
            row["id"], row["village"], row["district"], row["category"], row["recipient"],
            row["channel"], row["amount"], row["submitted_at"], row["risk_level"],
            row["risk_score"], " | ".join(row["reasons"]),
            REVIEW_LABELS.get(row.get("review_status"), "Baru"), row.get("review_note", ""),
        ])
    headers = {"Content-Disposition": 'attachment; filename="verisaka_audit.csv"'}
    if truncated:
        headers["X-Export-Truncated"] = "true"
    return Response(content=buf.getvalue(), media_type="text/csv; charset=utf-8", headers=headers)


@api.get("/api/template.csv")
def template_csv() -> Response:
    return Response(
        content=TEMPLATE_CSV,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="template_verisaka.csv"'},
    )


# ---------------------------------------------------------------------------
# Transactions (AI audit table)
# ---------------------------------------------------------------------------

@api.get("/api/transactions")
def transactions(
    page: int = Query(1, ge=1),
    page_size: int = Query(12, ge=1, le=100),
    risk: str = Query("all"),
    search: str = Query(""),
    category: str = Query(""),
    review: str = Query("all"),
    sort: str = Query("ledger"),
) -> dict[str, Any]:
    return list_transactions(
        page=page,
        page_size=page_size,
        risk=risk,
        search=search,
        category=category,
        review=review,
        sort=sort,
    )


# ---------------------------------------------------------------------------
# Merkle Inspector
# ---------------------------------------------------------------------------

@api.get("/api/ledger/proof")
def ledger_proof(
    record_id: str | None = Query(None),
    index: int | None = Query(None, ge=0),
    version: str | None = Query(None),
) -> dict[str, Any]:
    try:
        payload = get_proof(record_id=record_id, index=index, version=version)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Record atau versi tidak ditemukan: {exc.args[0]}") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if version and payload.get("archived"):
        payload["neighbors"] = {"index": payload["index"], "row_count": payload["row_count"], "prev_id": None, "next_id": None, "first_id": None, "last_id": None}
    else:
        payload["neighbors"] = get_proof_neighbors(record_id=record_id, index=index)
    return payload


@api.get("/api/ledger/diagnose")
def ledger_diagnose() -> dict[str, Any]:
    return diagnose_damage()


@api.get("/api/anchor/receipt")
def anchor_receipt(version: str | None = Query(None)) -> dict[str, Any]:
    try:
        return get_anchor_receipt(version=version)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Versi ledger tidak ditemukan: {exc.args[0]}") from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@api.put("/api/reviews/{record_id}")
def review_update(record_id: str, payload: ReviewRequest, request: Request) -> dict[str, Any]:
    _require_review_auth(request)
    try:
        review = set_review(record_id, payload.status, payload.note, actor=payload.actor)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Record tidak ditemukan: {exc.args[0]}") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"message": f"Tindak lanjut {record_id} disimpan.", "review": review}


@api.get("/api/reviews/log")
def review_log(record_id: str | None = Query(None), limit: int = Query(100, ge=1, le=500)) -> dict[str, Any]:
    return get_review_log(record_id=record_id, limit=limit)


@api.get("/api/reviews/verify")
def review_verify() -> dict[str, Any]:
    return verify_review_log()


@api.get("/api/threshold-sim")
def threshold_sim(
    critical: float = Query(75.0, ge=0.0, le=100.0),
    medium: float = Query(50.0, ge=0.0, le=100.0),
) -> dict[str, Any]:
    try:
        return simulate_threshold(critical=critical, medium=medium)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _clean_report_base(raw: str) -> str:
    base = (raw or "").strip()
    if not base or len(base) > 500 or any(ch.isspace() for ch in base) or "?" in base or "#" in base:
        return ""
    parts = urlsplit(base)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return ""
    return base


def _make_qr_svg(data: str) -> str:
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=2, image_factory=SvgPathImage)
    qr.add_data(data)
    qr.make(fit=True)
    return qr.make_image().to_string(encoding="unicode")


@api.get("/api/report")
def audit_report(
    risk: str = Query("all"),
    search: str = Query(""),
    category: str = Query(""),
    review: str = Query("all"),
    sort: str = Query("ledger"),
    base: str = Query(""),
) -> dict[str, Any]:
    ov = get_overview()
    listing = list_transactions(
        page=1, page_size=20, risk=risk, search=search, category=category, review=review, sort=sort,
    )
    safe_base = _clean_report_base(base)
    active_version = (ov.get("anchor") or {}).get("version")
    findings = []
    for item in listing["items"]:
        row = dict(item)
        if safe_base:
            verify_url = f"{safe_base}?record={quote(row['id'], safe='')}"
            if active_version:
                verify_url += f"&v={quote(str(active_version), safe='')}"
            row["verify_url"] = verify_url
            row["qr_svg"] = _make_qr_svg(verify_url)
        findings.append(row)
    try:
        pattern_report = patterns.detect_patterns(max_groups=8)
    except Exception:
        pattern_report = None
    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    return {
        "patterns": pattern_report,
        "anchor_signature": (ov.get("anchor") or {}).get("signature_key_id"),
        "generated_at": generated_at,
        "dataset": ov.get("dataset"),
        "anchor": ov.get("anchor"),
        "integrity": ov.get("integrity"),
        "audit": ov.get("audit"),
        "risk_breakdown": ov.get("risk_breakdown"),
        "benford": ov.get("benford"),
        "review_summary": ov.get("review_summary", {}),
        "anchor_history": (ov.get("anchor_history") or [])[:5],
        "filters": {"risk": risk, "search": search, "category": category, "review": review, "sort": sort},
        "filtered_total": listing["total"],
        "findings": findings,
    }


@api.post("/api/ledger/tamper")
def ledger_tamper(payload: TamperRequest, request: Request) -> dict[str, Any]:
    _require_demo(request, "ledger-tamper")
    try:
        result = tamper_record(record_id=payload.record_id, mode=payload.mode, index=payload.index)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Record tidak ditemukan: {exc.args[0]}") from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "message": result["message"],
        "result": result,
        "overview": get_overview(),
    }


# ---------------------------------------------------------------------------
# Public verifier
# ---------------------------------------------------------------------------

@api.post("/api/verify")
def verify(payload: VerifyRequest) -> dict[str, Any]:
    try:
        return verify_record(payload.record_id, payload.hash, version=payload.version)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Record atau versi '{exc.args[0]}' tidak ditemukan di ledger.") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@api.post("/api/verify/batch")
def verify_batch(payload: BatchVerifyRequest) -> dict[str, Any]:
    return verify_records(payload.record_ids, version=payload.version)


@api.get("/api/badge/{record_id}.svg")
def record_badge(record_id: str, version: str | None = Query(None)) -> Response:
    status = "TIDAK DITEMUKAN"
    score = "—"
    valid = False
    try:
        res = verify_record(record_id, version=version)
        valid = bool(res.get("valid"))
        status = "VALID" if valid else "DIMANIPULASI"
        score = str(res.get("record_id"))
    except (KeyError, ValueError):
        pass
    bg = "#0B3B2C" if valid else "#5A1F1A"
    accent = "#F2C76B" if valid else "#F7B4AD"
    label = "TERVERIFIKASI" if valid else "PERIKSA ULANG"
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="240" height="48" viewBox="0 0 240 48" role="img" '
        f'aria-label="Status VERISAKA: {status}">'
        f'<rect width="240" height="48" rx="12" fill="{bg}"/>'
        '<path d="M20 12l9 3.4v6.6c0 5.8-3.7 9.6-9 11.6-5.3-2-9-5.8-9-11.6v-6.6L20 12z" fill="none" stroke="#F7F2E4" stroke-width="1.8"/>'
        f'<path d="M16 23l3 3 5-6" fill="none" stroke="{accent}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>'
        '<text x="40" y="20" font-family="Plus Jakarta Sans, Arial, sans-serif" font-size="10" font-weight="700" fill="#F7F2E4" letter-spacing="1.2">VERISAKA</text>'
        f'<text x="40" y="35" font-family="IBM Plex Mono, monospace" font-size="11" font-weight="600" fill="{accent}">{status}</text>'
        f'<text x="232" y="20" text-anchor="end" font-family="Plus Jakarta Sans, Arial, sans-serif" font-size="7.5" fill="#DCD5C4" letter-spacing=".8">{label}</text>'
        f'<text x="232" y="34" text-anchor="end" font-family="IBM Plex Mono, monospace" font-size="8" fill="#DCD5C4">{score[:24]}</text>'
        '</svg>'
    )
    return Response(content=svg, media_type="image/svg+xml", headers={"Cache-Control": "no-store"})


@api.get("/api/trust")
def trust_info() -> dict[str, Any]:
    return trust.public_info()


@api.post("/api/trust/verify-signature")
def trust_verify_signature(payload: SignatureVerifyRequest) -> dict[str, Any]:
    return {"valid": trust.verify_signature(payload.signature)}


@api.get("/api/anchor/bulletin")
def anchor_bulletin(limit: int = Query(50, ge=1, le=500)) -> dict[str, Any]:
    return trust.get_bulletin(limit)


@api.get("/api/anchor/bulletin/verify")
def anchor_bulletin_verify() -> dict[str, Any]:
    data = trust.get_bulletin(500)
    entries = list(reversed(data["entries"]))
    return trust.verify_bulletin_chain(entries)


@api.get("/api/versions")
def ledger_versions(limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
    return get_versions(limit=limit)


@api.get("/api/calibration")
def calibration() -> dict[str, Any]:
    return get_calibration()


@api.get("/api/patterns")
def collusion_patterns() -> dict[str, Any]:
    return patterns.detect_patterns()


@api.get("/api/monitor/status")
def monitor_status() -> dict[str, Any]:
    return monitor.status()


@api.post("/api/monitor/check")
def monitor_check() -> dict[str, Any]:
    result = monitor.run_check(notify=True)
    return {"result": result, "status": monitor.status()}


@api.get("/api/public/villages")
def public_villages() -> dict[str, Any]:
    return get_public_villages()


@api.get("/api/public/villages/{village}")
def public_village_detail(village: str) -> dict[str, Any]:
    detail = get_village_detail(village)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Desa tidak ditemukan: {village}")
    return detail


# ---------------------------------------------------------------------------
# Experiments
# ---------------------------------------------------------------------------

@api.get("/api/experiments/summary")
def experiments_summary_route() -> dict[str, Any]:
    return experiments_summary()


@api.get("/api/experiments/latency")
def experiments_latency(
    max_n: int = Query(100_000, ge=500, le=150_000),
    fresh: bool = Query(False),
) -> dict[str, Any]:
    return latency_experiment(max_n, fresh=fresh)


if STATIC_DIR.exists():
    api.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# ASGI entry point: `uvicorn app.main:app`
app = api
