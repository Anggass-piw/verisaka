"""VERISAKA — FastAPI application entry point."""
from __future__ import annotations

import csv
import io
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from .csv_import import TEMPLATE_CSV, parse_csv
from .data_gen import DEFAULT_INJECTION_RATE, DEFAULT_SEED, DEFAULT_SIZE, PROGRAM
from .experiments import experiments_summary, latency_experiment
from .ledger import (
    export_transactions,
    generate_and_store,
    get_overview,
    get_proof,
    get_proof_neighbors,
    ingest_rows,
    init_db,
    list_transactions,
    make_dataset_meta,
    reset_dataset,
    tamper_record,
    verify_record,
)

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "app" / "static"
INDEX_FILE = STATIC_DIR / "index.html"


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


api = FastAPI(
    title="VERISAKA API",
    description="Verifiable Integrity System & AI AuditWatch — Merkle Tree, hash-chain, dan AI Anomaly Watchdog untuk data publik.",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url=None,
)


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


class VerifyRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    record_id: str
    hash: str | None = Field(default=None, alias="hash")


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
    return {"status": "ok", "service": "VERISAKA", "version": "1.0.0"}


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
def dataset_generate(payload: GenerateRequest) -> dict[str, Any]:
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
def dataset_upload(payload: UploadRequest) -> dict[str, Any]:
    try:
        rows = parse_csv(payload.csv_text)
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
        result = ingest_rows(rows, meta, save_snapshot=True)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "message": f"{len(rows):,} baris dari {filename} berhasil diaudit dan di-anchor.".replace(",", "."),
        "result": result,
        "overview": get_overview(),
    }


@api.post("/api/dataset/reset")
def dataset_reset() -> dict[str, Any]:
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
    sort: str = Query("ledger"),
) -> Response:
    rows, truncated = export_transactions(risk=risk, search=search, category=category, sort=sort)
    buf = io.StringIO()
    buf.write("\ufeff")
    writer = csv.writer(buf)
    writer.writerow([
        "id", "desa", "kecamatan", "kategori", "penerima", "metode", "nominal",
        "waktu_input", "risiko", "skor_risiko", "alasan",
    ])
    for row in rows:
        writer.writerow([
            row["id"], row["village"], row["district"], row["category"], row["recipient"],
            row["channel"], row["amount"], row["submitted_at"], row["risk_level"],
            row["risk_score"], " | ".join(row["reasons"]),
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
    sort: str = Query("ledger"),
) -> dict[str, Any]:
    return list_transactions(
        page=page,
        page_size=page_size,
        risk=risk,
        search=search,
        category=category,
        sort=sort,
    )


# ---------------------------------------------------------------------------
# Merkle Inspector
# ---------------------------------------------------------------------------

@api.get("/api/ledger/proof")
def ledger_proof(
    record_id: str | None = Query(None),
    index: int | None = Query(None, ge=0),
) -> dict[str, Any]:
    try:
        payload = get_proof(record_id=record_id, index=index)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Record tidak ditemukan: {exc.args[0]}") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    payload["neighbors"] = get_proof_neighbors(record_id=record_id, index=index)
    return payload


@api.post("/api/ledger/tamper")
def ledger_tamper(payload: TamperRequest) -> dict[str, Any]:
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
        return verify_record(payload.record_id, payload.hash)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Record dengan ID '{exc.args[0]}' tidak ditemukan di ledger.") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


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
