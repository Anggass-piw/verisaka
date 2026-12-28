"""SQLite ledger, ingestion, integrity checks and public verification."""
from __future__ import annotations

import json
import os
import random
import sqlite3
import statistics
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import trust
from .ai import analyze
from .crypto import (
    GENESIS,
    build_merkle_proof,
    canonical_payload,
    chain_hash,
    hash_chain,
    merkle_height,
    merkle_root,
    merkle_root_from_leaves,
    record_hash,
    sha256_hex,
    verify_merkle_proof,
)
from .data_gen import (
    DATASET_SOURCE,
    DEFAULT_INJECTION_RATE,
    DEFAULT_SEED,
    DEFAULT_SIZE,
    PERIOD,
    PROGRAM,
    REGION,
    generate_dataset,
)
from .evaluation import build_eval_bundle

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("VERISAKA_DATA_DIR", str(BASE_DIR / "data")))
DB_PATH = DATA_DIR / "verisaka.db"
SNAPSHOT_PATH = DATA_DIR / "snapshot.json"
MAX_UPLOAD_ROWS = 25_000
MAX_GENERATE_ROWS = 25_000

_WRITE_LOCK = threading.RLock()
_TREE_CACHE: dict[str, Any] = {}


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _connect(db_path: Path | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path or DB_PATH), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _set_meta(conn: sqlite3.Connection, key: str, value: Any) -> None:
    conn.execute(
        "INSERT INTO meta(key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, json.dumps(value, ensure_ascii=False)),
    )


def _get_meta(conn: sqlite3.Connection, key: str, default: Any = None) -> Any:
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    if row is None:
        return default
    try:
        return json.loads(row["value"])
    except (TypeError, json.JSONDecodeError):
        return default


def _row_fields(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "village": row["village"],
        "district": row["district"],
        "category": row["category"],
        "recipient": row["recipient"],
        "channel": row["channel"],
        "amount": int(row["amount"]),
        "submitted_at": row["submitted_at"],
    }


def make_dataset_meta(
    *,
    name: str,
    period: str = PERIOD,
    region: str = REGION,
    source: str = DATASET_SOURCE,
    is_synthetic: bool = True,
    seed: int | None = None,
    injection_rate: float | None = None,
    file_name: str | None = None,
    description: str = "",
) -> dict[str, Any]:
    return {
        "id": uuid.uuid4().hex[:12],
        "name": name,
        "period": period,
        "region": region,
        "source": source,
        "is_synthetic": bool(is_synthetic),
        "seed": seed,
        "injection_rate": injection_rate,
        "file_name": file_name,
        "description": description,
        "size": 0,
        "created_at": _utc_now(),
    }


# ---------------------------------------------------------------------------
# Schema & snapshot
# ---------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS anchors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    root TEXT NOT NULL,
    anchored_at TEXT NOT NULL,
    label TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS anchor_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    root TEXT NOT NULL,
    anchored_at TEXT NOT NULL,
    label TEXT NOT NULL,
    dataset_name TEXT,
    row_count INTEGER,
    reason TEXT
);
CREATE TABLE IF NOT EXISTS reviews (
    record_id TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'baru',
    note TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS transactions (
    idx INTEGER PRIMARY KEY,
    id TEXT NOT NULL UNIQUE,
    village TEXT NOT NULL,
    district TEXT NOT NULL,
    category TEXT NOT NULL,
    recipient TEXT NOT NULL,
    channel TEXT NOT NULL,
    amount INTEGER NOT NULL,
    submitted_at TEXT NOT NULL,
    record_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    chain_hash TEXT NOT NULL,
    risk_score REAL NOT NULL,
    risk_level TEXT NOT NULL,
    anomaly_type TEXT NOT NULL DEFAULT '',
    is_injected INTEGER NOT NULL DEFAULT 0,
    components_json TEXT NOT NULL,
    reasons_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tx_risk ON transactions(risk_level);
CREATE INDEX IF NOT EXISTS idx_tx_category ON transactions(category);
CREATE INDEX IF NOT EXISTS idx_tx_score ON transactions(risk_score);
CREATE TABLE IF NOT EXISTS dataset_versions (
    version TEXT PRIMARY KEY,
    seq INTEGER NOT NULL,
    dataset_id TEXT,
    dataset_name TEXT,
    root TEXT NOT NULL,
    previous_root TEXT,
    anchored_at TEXT NOT NULL,
    row_count INTEGER NOT NULL,
    tree_height INTEGER,
    reason TEXT,
    active INTEGER NOT NULL DEFAULT 0,
    signature_json TEXT,
    witness_json TEXT,
    bulletin_seq INTEGER,
    payload_json TEXT
);
CREATE TABLE IF NOT EXISTS archive_transactions (
    version_id TEXT NOT NULL,
    idx INTEGER NOT NULL,
    id TEXT NOT NULL,
    village TEXT NOT NULL,
    district TEXT NOT NULL,
    category TEXT NOT NULL,
    recipient TEXT NOT NULL,
    channel TEXT NOT NULL,
    amount INTEGER NOT NULL,
    submitted_at TEXT NOT NULL,
    record_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    chain_hash TEXT NOT NULL,
    risk_score REAL NOT NULL,
    risk_level TEXT NOT NULL,
    anomaly_type TEXT NOT NULL DEFAULT '',
    is_injected INTEGER NOT NULL DEFAULT 0,
    components_json TEXT NOT NULL,
    reasons_json TEXT NOT NULL,
    PRIMARY KEY (version_id, idx)
);
CREATE TABLE IF NOT EXISTS review_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id TEXT NOT NULL,
    status TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT 'auditor',
    created_at TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    signature_json TEXT
);
CREATE TABLE IF NOT EXISTS integrity_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    checked_at TEXT NOT NULL,
    intact INTEGER NOT NULL,
    mismatch_count INTEGER NOT NULL DEFAULT 0,
    root_current TEXT,
    anchor_root TEXT,
    notified INTEGER NOT NULL DEFAULT 0,
    detail_json TEXT
);
"""


def _save_snapshot(dataset_meta: dict[str, Any], rows: list[dict[str, Any]]) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    clean_rows = []
    for r in rows:
        item = _row_fields(r)
        item["is_injected"] = int(r.get("is_injected", 0) or 0)
        item["anomaly_type"] = str(r.get("anomaly_type") or "")
        clean_rows.append(item)
    tmp = SNAPSHOT_PATH.with_suffix(".json.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"dataset": dataset_meta, "rows": clean_rows}, fh, ensure_ascii=False)
    os.replace(tmp, SNAPSHOT_PATH)


def _load_snapshot() -> dict[str, Any] | None:
    if not SNAPSHOT_PATH.exists():
        return None
    try:
        with open(SNAPSHOT_PATH, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        if not isinstance(payload, dict) or not payload.get("rows"):
            return None
        return payload
    except (OSError, json.JSONDecodeError):
        return None


# ---------------------------------------------------------------------------
# Ingestion
# ---------------------------------------------------------------------------

def ingest_rows(
    rows: list[dict[str, Any]],
    dataset_meta: dict[str, Any],
    *,
    save_snapshot: bool = True,
    anchor_reason: str = "Dataset baru",
) -> dict[str, Any]:
    """Analyse, hash-chain, build the Merkle tree, commit to SQLite and anchor."""
    if not rows:
        raise ValueError("Dataset kosong.")
    if len(rows) > MAX_UPLOAD_ROWS:
        raise ValueError(f"Jumlah baris melebihi batas {MAX_UPLOAD_ROWS:,} baris.".replace(",", "."))

    t0 = time.perf_counter()
    cleaned: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for i, raw in enumerate(rows):
        rec = _row_fields(raw)
        if rec["id"] in seen_ids:
            raise ValueError(f"ID ganda ditemukan: {rec['id']}")
        if int(rec["amount"]) <= 0:
            raise ValueError(f"Nominal tidak valid pada baris {i + 1}.")
        seen_ids.add(rec["id"])
        rec["is_injected"] = int(raw.get("is_injected", 0) or 0)
        rec["anomaly_type"] = str(raw.get("anomaly_type") or "")
        cleaned.append(rec)

    dataset_meta = dict(dataset_meta)
    dataset_meta["size"] = len(cleaned)
    dataset_meta["created_at"] = _utc_now()

    # Layer 1 — AI Anomaly Watchdog (pre-commit)
    analysis = analyze(cleaned)
    results = analysis["results"]
    eval_bundle = build_eval_bundle(cleaned, analysis)

    # Layer 2 — canonicalisation + hash-chain
    hashes = hash_chain(cleaned)
    leaves = [h["chain_hash"] for h in hashes]

    # Layer 3 — Merkle tree
    t_tree = time.perf_counter()
    root, levels = merkle_root_from_leaves(leaves)
    tree_ms = (time.perf_counter() - t_tree) * 1000
    anchored_at = _utc_now()

    audit_meta = {
        "summary": analysis["summary"],
        "benford": analysis["benford"],
    }
    ledger_meta = {
        "root": root,
        "row_count": len(cleaned),
        "tree_height": len(levels) - 1,
        "proof_max_length": merkle_height(len(cleaned)),
        "algorithm": "SHA-256",
        "hash_bytes": 32,
        "chain_rule": "SHA256(prev_chain | record_hash)",
        "merkle_rule": "SHA256(left + right); odd node duplicated",
        "genesis": GENESIS,
        "anchored_at": anchored_at,
        "tree_build_ms": round(tree_ms, 3),
        "ingest_ms": round((time.perf_counter() - t0) * 1000, 3),
    }

    insert_rows = []
    for i, (rec, h, res) in enumerate(zip(cleaned, hashes, results)):
        insert_rows.append((
            i,
            rec["id"],
            rec["village"],
            rec["district"],
            rec["category"],
            rec["recipient"],
            rec["channel"],
            int(rec["amount"]),
            rec["submitted_at"],
            h["record_hash"],
            h["prev_hash"],
            h["chain_hash"],
            float(res["risk_score"]),
            res["risk_level"],
            res.get("anomaly_type", ""),
            int(res.get("is_injected", 0) or 0),
            json.dumps(res["components"], ensure_ascii=False),
            json.dumps(res["reasons"], ensure_ascii=False),
        ))

    with _WRITE_LOCK:
        conn = _connect()
        try:
            active = conn.execute("SELECT * FROM dataset_versions WHERE active = 1 ORDER BY seq DESC LIMIT 1").fetchone()
            last_ver = conn.execute("SELECT seq, root FROM dataset_versions ORDER BY seq DESC LIMIT 1").fetchone()
            seq = (last_ver["seq"] if last_ver else 0) + 1
            version = f"v{seq}"
            previous_root = last_ver["root"] if last_ver else None
            anchor_payload = {
                "version": version,
                "seq": seq,
                "root": root,
                "previous_root": previous_root,
                "anchored_at": anchored_at,
                "dataset_id": dataset_meta.get("id"),
                "dataset_name": dataset_meta.get("name"),
                "row_count": len(cleaned),
                "tree_height": len(levels) - 1,
                "reason": anchor_reason,
            }
            try:
                pub = trust.publish_anchor(anchor_payload)
            except Exception as exc:  # never block anchoring because publication failed
                pub = {
                    "bulletin_seq": None,
                    "payload": {**anchor_payload, "bulletin_seq": None},
                    "signature": trust.sign_object(anchor_payload),
                    "witness": None,
                    "error": str(exc),
                }
            signed_payload = pub.get("payload") or anchor_payload
            archive_cols = (
                "version_id, idx, id, village, district, category, recipient, channel, amount, submitted_at, "
                "record_hash, prev_hash, chain_hash, risk_score, risk_level, anomaly_type, is_injected, "
                "components_json, reasons_json"
            )
            source_cols = (
                "idx, id, village, district, category, recipient, channel, amount, submitted_at, "
                "record_hash, prev_hash, chain_hash, risk_score, risk_level, anomaly_type, is_injected, "
                "components_json, reasons_json"
            )
            with conn:
                if active:
                    conn.execute(
                        f"INSERT OR IGNORE INTO archive_transactions ({archive_cols}) "
                        f"SELECT ?, {source_cols} FROM transactions",
                        (active["version"],),
                    )
                    conn.execute("UPDATE dataset_versions SET active = 0 WHERE version = ?", (active["version"],))
                conn.execute("DELETE FROM transactions")
                conn.execute("DELETE FROM anchors")
                conn.execute("DELETE FROM reviews")
                conn.executemany(
                    "INSERT INTO transactions (idx, id, village, district, category, recipient, channel, "
                    "amount, submitted_at, record_hash, prev_hash, chain_hash, risk_score, risk_level, "
                    "anomaly_type, is_injected, components_json, reasons_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    insert_rows,
                )
                conn.execute(
                    "INSERT INTO anchors(root, anchored_at, label, version, previous_root, signature_json, witness_json, bulletin_seq) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (root, anchored_at, f"Anchor publik — {dataset_meta.get('name', 'Dataset')}", version,
                     previous_root, json.dumps(pub.get("signature"), ensure_ascii=False),
                     json.dumps(pub.get("witness"), ensure_ascii=False) if pub.get("witness") else None,
                     pub.get("bulletin_seq")),
                )
                conn.execute(
                    "INSERT INTO anchor_history(root, anchored_at, label, dataset_name, row_count, reason) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (root, anchored_at, f"Anchor publik — {dataset_meta.get('name', 'Dataset')}",
                     dataset_meta.get('name', 'Dataset'), len(cleaned), anchor_reason),
                )
                conn.execute(
                    "INSERT INTO dataset_versions(version, seq, dataset_id, dataset_name, root, previous_root, "
                    "anchored_at, row_count, tree_height, reason, active, signature_json, witness_json, "
                    "bulletin_seq, payload_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)",
                    (version, seq, dataset_meta.get("id"), dataset_meta.get("name"), root, previous_root,
                     anchored_at, len(cleaned), len(levels) - 1, anchor_reason,
                     json.dumps(pub.get("signature"), ensure_ascii=False),
                     json.dumps(pub.get("witness"), ensure_ascii=False) if pub.get("witness") else None,
                     pub.get("bulletin_seq"), json.dumps(signed_payload, ensure_ascii=False)),
                )
                _set_meta(conn, "dataset", dataset_meta)
                _set_meta(conn, "ledger", ledger_meta)
                _set_meta(conn, "audit", audit_meta)
                _set_meta(conn, "eval", eval_bundle)
        finally:
            conn.close()
        _TREE_CACHE.clear()
        if save_snapshot:
            _save_snapshot(dataset_meta, cleaned)

    return {
        "dataset": dataset_meta,
        "ledger": ledger_meta,
        "audit": audit_meta["summary"],
    }


def generate_and_store(size: int = DEFAULT_SIZE, seed: int = DEFAULT_SEED, injection_rate: float = DEFAULT_INJECTION_RATE) -> dict[str, Any]:
    size = int(size)
    seed = int(seed)
    rate = float(injection_rate)
    if size < 20 or size > MAX_GENERATE_ROWS:
        raise ValueError(f"Ukuran dataset harus 20–{MAX_GENERATE_ROWS} baris.")
    if not (0.0 <= rate <= 0.25):
        raise ValueError("Proporsi anomali harus 0–25%.")
    rows = generate_dataset(size=size, seed=seed, injection_rate=rate)
    meta = make_dataset_meta(
        name=PROGRAM,
        description="Data sintetis terkontrol untuk demonstrasi audit Dana Desa.",
        is_synthetic=True,
        seed=seed,
        injection_rate=round(rate, 4),
    )
    return ingest_rows(rows, meta, save_snapshot=True, anchor_reason="Generate data sintetis")


def reset_dataset() -> dict[str, Any]:
    with _WRITE_LOCK:
        conn = _connect()
        try:
            dataset_meta = _get_meta(conn, "dataset")
        finally:
            conn.close()
        snap = _load_snapshot()
        if snap and snap.get("rows"):
            meta = dict(snap.get("dataset") or dataset_meta or {})
            # Prefer current metadata identity when available.
            if dataset_meta:
                meta["id"] = dataset_meta.get("id", meta.get("id"))
                meta["name"] = dataset_meta.get("name", meta.get("name"))
            return ingest_rows(snap["rows"], meta, save_snapshot=False, anchor_reason="Pemulihan salinan bersih")
        if dataset_meta and dataset_meta.get("is_synthetic"):
            return generate_and_store(
                size=int(dataset_meta.get("size") or DEFAULT_SIZE),
                seed=int(dataset_meta.get("seed") or DEFAULT_SEED),
                injection_rate=float(dataset_meta.get("injection_rate") if dataset_meta.get("injection_rate") is not None else DEFAULT_INJECTION_RATE),
            )
        raise ValueError("Salinan bersih tidak ditemukan. Unggah ulang CSV untuk memulai ledger baru.")


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, ddl: str) -> None:
    cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def _ensure_active_version() -> None:
    """Sign and register an active version for pre-existing databases."""
    conn = _connect()
    try:
        active = conn.execute("SELECT 1 FROM dataset_versions WHERE active = 1 LIMIT 1").fetchone()
        if active:
            return
        anchor = conn.execute("SELECT * FROM anchors ORDER BY id DESC LIMIT 1").fetchone()
        if anchor is None:
            return
        dataset = _get_meta(conn, "dataset") or {}
        ledger = _get_meta(conn, "ledger") or {}
        row_count = conn.execute("SELECT COUNT(*) AS c FROM transactions").fetchone()["c"]
        if not row_count:
            return
        last_ver = conn.execute("SELECT seq, root FROM dataset_versions ORDER BY seq DESC LIMIT 1").fetchone()
        seq = (last_ver["seq"] if last_ver else 0) + 1
        version = f"v{seq}"
        previous_root = last_ver["root"] if last_ver else None
        payload = {
            "version": version,
            "seq": seq,
            "root": anchor["root"],
            "previous_root": previous_root,
            "anchored_at": anchor["anchored_at"],
            "dataset_id": dataset.get("id"),
            "dataset_name": dataset.get("name"),
            "row_count": int(row_count),
            "tree_height": ledger.get("tree_height"),
            "reason": "Versi aktif saat migrasi",
        }
        try:
            pub = trust.publish_anchor(payload)
        except Exception as exc:
            pub = {
                "bulletin_seq": None,
                "payload": {**payload, "bulletin_seq": None},
                "signature": trust.sign_object(payload),
                "witness": None,
                "error": str(exc),
            }
        signed_payload = pub.get("payload") or payload
        with conn:
            conn.execute(
                "INSERT INTO dataset_versions(version, seq, dataset_id, dataset_name, root, previous_root, "
                "anchored_at, row_count, tree_height, reason, active, signature_json, witness_json, "
                "bulletin_seq, payload_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)",
                (version, seq, dataset.get("id"), dataset.get("name"), anchor["root"], previous_root,
                 anchor["anchored_at"], int(row_count), ledger.get("tree_height"), "Versi aktif saat migrasi",
                 json.dumps(pub.get("signature"), ensure_ascii=False),
                 json.dumps(pub.get("witness"), ensure_ascii=False) if pub.get("witness") else None,
                 pub.get("bulletin_seq"), json.dumps(signed_payload, ensure_ascii=False)),
            )
            conn.execute(
                "UPDATE anchors SET version = ?, previous_root = ?, signature_json = ?, witness_json = ?, bulletin_seq = ? WHERE id = ?",
                (version, previous_root, json.dumps(pub.get("signature"), ensure_ascii=False),
                 json.dumps(pub.get("witness"), ensure_ascii=False) if pub.get("witness") else None,
                 pub.get("bulletin_seq"), anchor["id"]),
            )
    finally:
        conn.close()


def init_db() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = _connect()
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)
        for col, ddl in (
            ("version", "TEXT"),
            ("previous_root", "TEXT"),
            ("signature_json", "TEXT"),
            ("witness_json", "TEXT"),
            ("bulletin_seq", "INTEGER"),
        ):
            _ensure_column(conn, "anchors", col, ddl)
        conn.commit()
        dataset = _get_meta(conn, "dataset")
        count = conn.execute("SELECT COUNT(*) AS c FROM transactions").fetchone()["c"]
        existing_anchor = conn.execute("SELECT root, anchored_at, label FROM anchors ORDER BY id DESC LIMIT 1").fetchone()
        hist_count = conn.execute("SELECT COUNT(*) AS c FROM anchor_history").fetchone()["c"]
        if existing_anchor and hist_count == 0:
            with conn:
                conn.execute(
                    "INSERT INTO anchor_history(root, anchored_at, label, dataset_name, row_count, reason) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (existing_anchor["root"], existing_anchor["anchored_at"], existing_anchor["label"],
                     (dataset or {}).get("name", "Dataset"), count, "Anchor yang sudah ada"),
                )
    finally:
        conn.close()
    if not dataset or count == 0:
        generate_and_store(DEFAULT_SIZE, DEFAULT_SEED, DEFAULT_INJECTION_RATE)
    _ensure_active_version()


# ---------------------------------------------------------------------------
# Cached Merkle tree (committed leaves)
# ---------------------------------------------------------------------------

def _load_tree_cache(conn: sqlite3.Connection) -> dict[str, Any]:
    dataset = _get_meta(conn, "dataset") or {}
    ledger = _get_meta(conn, "ledger") or {}
    anchor = conn.execute(
        "SELECT root, anchored_at, version, previous_root, signature_json, witness_json, bulletin_seq "
        "FROM anchors ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if anchor is None:
        raise RuntimeError("Anchor belum tersedia.")
    key = (dataset.get("id"), anchor["root"], ledger.get("row_count"))
    if _TREE_CACHE.get("key") == key:
        return _TREE_CACHE

    rows = conn.execute("SELECT idx, id, record_hash, chain_hash FROM transactions ORDER BY idx").fetchall()
    leaves = [r["chain_hash"] for r in rows]
    rec_hashes = [r["record_hash"] for r in rows]
    ids = [r["id"] for r in rows]
    root, levels = merkle_root_from_leaves(leaves)

    def _load_json(raw: Any) -> Any:
        if not raw:
            return None
        try:
            return json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            return None

    cache = {
        "key": key,
        "dataset_id": dataset.get("id"),
        "ids": ids,
        "id_to_pos": {rid: i for i, rid in enumerate(ids)},
        "leaves": leaves,
        "rec_hashes": rec_hashes,
        "levels": levels,
        "root": root,
        "anchor_root": anchor["root"],
        "anchored_at": anchor["anchored_at"],
        "version": anchor["version"],
        "previous_root": anchor["previous_root"],
        "anchor_signature": _load_json(anchor["signature_json"]),
        "anchor_witness": _load_json(anchor["witness_json"]),
        "bulletin_seq": anchor["bulletin_seq"],
    }
    _TREE_CACHE.clear()
    _TREE_CACHE.update(cache)
    return cache


def _proof_from_levels(levels: list[list[str]], index: int) -> list[dict[str, str]]:
    proof: list[dict[str, str]] = []
    pos = index
    for level in levels[:-1]:
        sibling = pos ^ 1
        sib_hash = level[sibling] if sibling < len(level) else level[pos]
        proof.append({"position": "left" if sibling < pos else "right", "hash": sib_hash})
        pos //= 2
    return proof


# ---------------------------------------------------------------------------
# Integrity
# ---------------------------------------------------------------------------

def check_integrity(conn: sqlite3.Connection) -> dict[str, Any]:
    """Recompute every record hash, the hash-chain and the Merkle root.

    Compares the recomputed root with the anchored root and localises the
    first inconsistent record(s).
    """
    t0 = time.perf_counter()
    rows = conn.execute(
        "SELECT idx, id, village, district, category, recipient, channel, amount, submitted_at, "
        "record_hash, prev_hash, chain_hash FROM transactions ORDER BY idx"
    ).fetchall()
    anchor = conn.execute("SELECT root, anchored_at, label FROM anchors ORDER BY id DESC LIMIT 1").fetchone()
    if anchor is None:
        raise RuntimeError("Anchor belum tersedia.")
    anchor_root = anchor["root"]
    if not rows:
        return {
            "intact": False, "anchor_root": anchor_root, "root_stored": sha256_hex("EMPTY_TREE"),
            "root_current": sha256_hex("EMPTY_TREE"), "checked_rows": 0, "mismatches": [],
            "mismatch_count": 0, "tampered_ids": [], "note": "Ledger kosong.",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
            "anchored_at": anchor["anchored_at"], "anchor_label": anchor["label"],
        }

    stored_leaves = [r["chain_hash"] for r in rows]
    root_stored = merkle_root(stored_leaves)

    prev_computed = GENESIS
    current_leaves: list[str] = []
    field_mismatch: list[int] = []
    chain_break_idx: int | None = None
    for i, row in enumerate(rows):
        rh_now = record_hash(_row_fields(row))
        if rh_now != row["record_hash"]:
            field_mismatch.append(i)
        ch_now = chain_hash(prev_computed, rh_now)
        current_leaves.append(ch_now)
        if chain_break_idx is None and ch_now != row["chain_hash"]:
            chain_break_idx = i
        prev_computed = ch_now
    root_current = merkle_root(current_leaves)

    mismatches: list[dict[str, Any]] = []
    seen: set[int] = set()

    def add(idx: int, reason: str) -> None:
        if idx in seen:
            return
        seen.add(idx)
        mismatches.append({"idx": idx, "id": rows[idx]["id"], "reason": reason})

    for i in field_mismatch:
        add(i, "Isi record berubah sehingga hash record tidak cocok dengan hash yang dikomit.")

    if not field_mismatch and chain_break_idx is not None:
        i = chain_break_idx
        if i > 0 and (rows[i]["prev_hash"] != rows[i - 1]["chain_hash"] or rows[i - 1]["chain_hash"] != current_leaves[i - 1]):
            add(i - 1, "Hash baris ini dihitung ulang secara lokal; tautan hash-chain ke baris berikutnya terputus.")
        else:
            add(i, "Nilai hash-chain tidak cocok dengan hasil hitung ulang dari isi record.")

    root_stored_ok = root_stored == anchor_root
    root_current_ok = root_current == anchor_root
    intact = (not field_mismatch) and chain_break_idx is None and root_stored_ok and root_current_ok

    note = None
    if not intact and not mismatches:
        note = (
            "Merkle Root tidak cocok dengan anchor. Leaf atau hash kemungkinan diubah lalu dihitung ulang "
            "tanpa memperbarui anchor."
        )

    return {
        "intact": bool(intact),
        "anchor_root": anchor_root,
        "root_stored": root_stored,
        "root_current": root_current,
        "root_stored_matches_anchor": bool(root_stored_ok),
        "root_current_matches_anchor": bool(root_current_ok),
        "checked_rows": len(rows),
        "mismatches": mismatches,
        "mismatch_count": len(mismatches),
        "tampered_ids": [m["id"] for m in mismatches],
        "note": note,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
        "anchored_at": anchor["anchored_at"],
        "anchor_label": anchor["label"],
    }


# ---------------------------------------------------------------------------
# Read APIs
# ---------------------------------------------------------------------------

def get_overview() -> dict[str, Any]:
    conn = _connect()
    try:
        dataset = _get_meta(conn, "dataset") or {}
        ledger = _get_meta(conn, "ledger") or {}
        audit = _get_meta(conn, "audit") or {}
        ev = _get_meta(conn, "eval") or {}
        anchor = conn.execute(
            "SELECT id, root, anchored_at, label, version, previous_root, signature_json, witness_json, bulletin_seq "
            "FROM anchors ORDER BY id DESC LIMIT 1"
        ).fetchone()

        total_row = conn.execute(
            "SELECT COUNT(*) AS c, COALESCE(SUM(amount), 0) AS s FROM transactions"
        ).fetchone()
        risk_rows = conn.execute(
            "SELECT risk_level, COUNT(*) AS c, COALESCE(SUM(amount), 0) AS s "
            "FROM transactions GROUP BY risk_level"
        ).fetchall()
        risk_map = {r["risk_level"]: {"count": r["c"], "amount": r["s"]} for r in risk_rows}
        total = int(total_row["c"])
        risk_breakdown = []
        for level in ("Kritis", "Sedang", "Rendah"):
            item = risk_map.get(level, {"count": 0, "amount": 0})
            risk_breakdown.append({
                "level": level,
                "count": int(item["count"]),
                "amount": int(item["amount"]),
                "percentage": round(item["count"] / total * 100, 2) if total else 0.0,
            })

        cats = conn.execute(
            "SELECT category, COUNT(*) AS c, COALESCE(SUM(amount), 0) AS s, "
            "SUM(CASE WHEN risk_level != 'Rendah' THEN 1 ELSE 0 END) AS flagged "
            "FROM transactions GROUP BY category ORDER BY s DESC"
        ).fetchall()
        categories = [
            {"category": r["category"], "count": r["c"], "amount": int(r["s"]), "flagged": int(r["flagged"] or 0)}
            for r in cats
        ]

        top_flags = conn.execute(
            "SELECT id, village, category, recipient, amount, risk_level, risk_score "
            "FROM transactions WHERE risk_level != 'Rendah' ORDER BY risk_score DESC, amount DESC LIMIT 5"
        ).fetchall()

        integrity = check_integrity(conn)
        anchor_history = [dict(r) for r in conn.execute(
            "SELECT id, root, anchored_at, label, dataset_name, row_count, reason "
            "FROM anchor_history ORDER BY id DESC LIMIT 8"
        ).fetchall()]
        review_summary = {r["status"]: int(r["c"]) for r in conn.execute(
            "SELECT status, COUNT(*) AS c FROM reviews GROUP BY status"
        ).fetchall()}
        def _json_or_none(raw: Any) -> Any:
            if not raw:
                return None
            try:
                return json.loads(raw)
            except (TypeError, json.JSONDecodeError):
                return None

        anchor_sig = _json_or_none(anchor["signature_json"]) if anchor else None
        anchor_witness = _json_or_none(anchor["witness_json"]) if anchor else None
        versions_count = conn.execute("SELECT COUNT(*) AS c FROM dataset_versions").fetchone()["c"]
        anchor_info = {
            "id": anchor["id"] if anchor else None,
            "root": anchor["root"] if anchor else ledger.get("root"),
            "anchored_at": anchor["anchored_at"] if anchor else ledger.get("anchored_at"),
            "label": anchor["label"] if anchor else "",
            "version": anchor["version"] if anchor else None,
            "previous_root": anchor["previous_root"] if anchor else None,
            "bulletin_seq": anchor["bulletin_seq"] if anchor else None,
            "signature_key_id": (anchor_sig or {}).get("key_id"),
            "witness_source": (anchor_witness or {}).get("source"),
            "witness_key_id": (anchor_witness or {}).get("key_id"),
            "versions_count": int(versions_count),
        }
    finally:
        conn.close()

    summary = audit.get("summary", {})
    return {
        "dataset": dataset,
        "ledger": ledger,
        "anchor": anchor_info,
        "anchor_history": anchor_history,
        "review_summary": review_summary,
        "integrity": integrity,
        "audit": {
            "total": total,
            "total_amount": int(total_row["s"]),
            "flagged": summary.get("flagged", total - (risk_map.get("Rendah", {}).get("count", 0))),
            "flagged_pct": round((total - risk_map.get("Rendah", {}).get("count", 0)) / total * 100, 2) if total else 0.0,
            "risk_counts": {x["level"]: x["count"] for x in risk_breakdown},
            "ground_truth_count": ev.get("ground_truth_count", 0),
            "has_ground_truth": bool(ev.get("has_ground_truth")),
        },
        "risk_breakdown": risk_breakdown,
        "categories": categories,
        "benford": audit.get("benford"),
        "top_flags": [dict(r) for r in top_flags],
    }


VALID_REVIEWS = ("baru", "ditinjau", "tindak_lanjut", "false_positive")
REVIEW_LABELS = {
    "baru": "Baru",
    "ditinjau": "Ditinjau",
    "tindak_lanjut": "Tindak lanjut",
    "false_positive": "False positive",
}


def _transaction_order(sort: str) -> str:
    return {
        "risk": "t.risk_score DESC, t.idx ASC",
        "amount": "t.amount DESC, t.idx ASC",
        "recent": "t.submitted_at DESC, t.idx DESC",
    }.get(sort, "t.idx ASC")


def _transaction_where(*, risk: str, search: str, category: str, review: str) -> tuple[str, list[Any]]:
    where = ["1 = 1"]
    params: list[Any] = []
    if risk in ("Kritis", "Sedang", "Rendah"):
        where.append("t.risk_level = ?")
        params.append(risk)
    if category:
        where.append("t.category = ?")
        params.append(category)
    if review in VALID_REVIEWS:
        where.append("COALESCE(rv.status, 'baru') = ?")
        params.append(review)
    if search.strip():
        needle = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        where.append("(t.id LIKE ? ESCAPE '\\' OR t.recipient LIKE ? ESCAPE '\\' OR t.village LIKE ? ESCAPE '\\')")
        pattern = f"%{needle}%"
        params.extend([pattern, pattern, pattern])
    return " AND ".join(where), params


def list_transactions(
    *,
    page: int = 1,
    page_size: int = 12,
    risk: str = "all",
    search: str = "",
    category: str = "",
    review: str = "all",
    sort: str = "ledger",
) -> dict[str, Any]:
    page = max(1, int(page))
    page_size = max(1, min(100, int(page_size)))
    where_sql, params = _transaction_where(risk=risk, search=search, category=category, review=review)
    order_sql = _transaction_order(sort)
    joins = "FROM transactions t LEFT JOIN reviews rv ON rv.record_id = t.id"

    conn = _connect()
    try:
        total = conn.execute(f"SELECT COUNT(*) AS c {joins} WHERE {where_sql}", params).fetchone()["c"]
        pages = max(1, (total + page_size - 1) // page_size)
        page = min(page, pages)
        rows = conn.execute(
            f"SELECT t.idx, t.id, t.village, t.district, t.category, t.recipient, t.channel, t.amount, t.submitted_at, "
            f"t.risk_score, t.risk_level, t.reasons_json, t.components_json, "
            f"COALESCE(rv.status, 'baru') AS review_status, COALESCE(rv.note, '') AS review_note "
            f"{joins} WHERE {where_sql} ORDER BY {order_sql} LIMIT ? OFFSET ?",
            [*params, page_size, (page - 1) * page_size],
        ).fetchall()
    finally:
        conn.close()

    items = []
    for r in rows:
        items.append({
            "idx": r["idx"],
            "id": r["id"],
            "village": r["village"],
            "district": r["district"],
            "category": r["category"],
            "recipient": r["recipient"],
            "channel": r["channel"],
            "amount": int(r["amount"]),
            "submitted_at": r["submitted_at"],
            "risk_score": r["risk_score"],
            "risk_level": r["risk_level"],
            "reasons": json.loads(r["reasons_json"]),
            "components": json.loads(r["components_json"]),
            "review_status": r["review_status"],
            "review_note": r["review_note"],
        })
    return {"items": items, "total": int(total), "page": page, "pages": pages, "page_size": page_size}


def export_transactions(
    *,
    risk: str = "all",
    search: str = "",
    category: str = "",
    review: str = "all",
    sort: str = "ledger",
    limit: int = 25_000,
) -> tuple[list[dict[str, Any]], bool]:
    """Return all transactions matching the active audit filters for CSV export."""
    where_sql, params = _transaction_where(risk=risk, search=search, category=category, review=review)
    order_sql = _transaction_order(sort)
    joins = "FROM transactions t LEFT JOIN reviews rv ON rv.record_id = t.id"
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT t.id, t.village, t.district, t.category, t.recipient, t.channel, t.amount, t.submitted_at, "
            "t.risk_score, t.risk_level, t.reasons_json, COALESCE(rv.status, 'baru') AS review_status, "
            "COALESCE(rv.note, '') AS review_note "
            f"{joins} WHERE {where_sql} ORDER BY {order_sql} LIMIT ?",
            [*params, int(limit) + 1],
        ).fetchall()
    finally:
        conn.close()
    truncated = len(rows) > limit
    items = [
        {
            "id": r["id"],
            "village": r["village"],
            "district": r["district"],
            "category": r["category"],
            "recipient": r["recipient"],
            "channel": r["channel"],
            "amount": int(r["amount"]),
            "submitted_at": r["submitted_at"],
            "risk_score": r["risk_score"],
            "risk_level": r["risk_level"],
            "reasons": json.loads(r["reasons_json"]),
            "review_status": r["review_status"],
            "review_note": r["review_note"],
        }
        for r in rows[:limit]
    ]
    return items, truncated


def _record_public(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "idx": row["idx"],
        "id": row["id"],
        "village": row["village"],
        "district": row["district"],
        "category": row["category"],
        "recipient": row["recipient"],
        "channel": row["channel"],
        "amount": int(row["amount"]),
        "submitted_at": row["submitted_at"],
        "risk_score": row["risk_score"],
        "risk_level": row["risk_level"],
        "reasons": json.loads(row["reasons_json"]),
        "components": json.loads(row["components_json"]),
    }


def _parse_json(raw: Any) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return None


def _proof_core_archived(conn: sqlite3.Connection, vrow: sqlite3.Row, record_id: str | None = None, index: int | None = None) -> dict[str, Any]:
    """Build a proof for a dataset version archived outside the live table."""
    rows = conn.execute("SELECT * FROM archive_transactions WHERE version_id = ? ORDER BY idx", (vrow["version"],)).fetchall()
    if not rows:
        raise ValueError("Versi ledger kosong.")
    leaves = [r["chain_hash"] for r in rows]
    ids = [r["id"] for r in rows]
    rec_hashes = [r["record_hash"] for r in rows]
    root_built, levels = merkle_root_from_leaves(leaves)
    n = len(rows)
    if record_id:
        record_id = record_id.strip()
        try:
            pos = ids.index(record_id)
        except ValueError as exc:
            raise KeyError(record_id) from exc
    else:
        idx_raw = 0 if index is None else int(index)
        pos = min(max(0, idx_raw), n - 1)
        record_id = ids[pos]
    row = rows[pos]
    rec = _row_fields(row)
    canonical = canonical_payload(rec)
    rh_current = record_hash(rec)
    prev_committed = GENESIS if pos == 0 else leaves[pos - 1]
    leaf_current = chain_hash(prev_committed, rh_current)
    leaf_committed = leaves[pos]
    proof = _proof_from_levels(levels, pos)
    t0 = time.perf_counter()
    valid_current, trace = verify_merkle_proof(leaf_current, proof, vrow["root"])
    verify_ms = (time.perf_counter() - t0) * 1000
    valid_committed, _ = verify_merkle_proof(leaf_committed, proof, vrow["root"])
    return {
        "record": _record_public(row),
        "index": pos,
        "row_count": n,
        "proof": proof,
        "proof_length": len(proof),
        "tree_height": len(levels) - 1,
        "anchor_root": vrow["root"],
        "anchored_at": vrow["anchored_at"],
        "committed_leaf": leaf_committed,
        "current_leaf": leaf_current,
        "prev_chain": prev_committed,
        "current_record_hash": rh_current,
        "committed_record_hash": rec_hashes[pos],
        "canonical": canonical,
        "trace": trace,
        "proof_valid": bool(valid_current),
        "committed_proof_valid": bool(valid_committed),
        "leaf_matches_committed": leaf_current == leaf_committed,
        "tree_matches_anchor": root_built == vrow["root"],
        "verify_ms": round(verify_ms, 4),
        "version": vrow["version"],
        "previous_root": vrow["previous_root"],
        "anchor_signature": _parse_json(vrow["signature_json"]),
        "anchor_witness": _parse_json(vrow["witness_json"]),
        "bulletin_seq": vrow["bulletin_seq"],
        "active": False,
        "archived": True,
    }


def _proof_core(conn: sqlite3.Connection, record_id: str | None = None, index: int | None = None, version: str | None = None) -> dict[str, Any]:
    """Build proof from committed cache and check current fields — O(log n)."""
    if version:
        vrow = conn.execute("SELECT * FROM dataset_versions WHERE version = ?", (str(version).strip(),)).fetchone()
        if vrow is None:
            raise KeyError(version)
        if not vrow["active"]:
            return _proof_core_archived(conn, vrow, record_id=record_id, index=index)
    cache = _load_tree_cache(conn)
    n = len(cache["ids"])
    if n == 0:
        raise ValueError("Ledger kosong.")
    if record_id:
        record_id = record_id.strip()
        pos = cache["id_to_pos"].get(record_id)
        if pos is None:
            raise KeyError(record_id)
    else:
        idx_raw = 0 if index is None else int(index)
        pos = min(max(0, idx_raw), n - 1)
        record_id = cache["ids"][pos]

    row = conn.execute("SELECT * FROM transactions WHERE id = ?", (record_id,)).fetchone()
    if row is None:
        raise KeyError(record_id)
    rec = _row_fields(row)
    canonical = canonical_payload(rec)
    rh_current = record_hash(rec)
    prev_committed = GENESIS if pos == 0 else cache["leaves"][pos - 1]
    leaf_current = chain_hash(prev_committed, rh_current)
    leaf_committed = cache["leaves"][pos]
    proof = _proof_from_levels(cache["levels"], pos)

    t0 = time.perf_counter()
    valid_current, trace = verify_merkle_proof(leaf_current, proof, cache["anchor_root"])
    verify_ms = (time.perf_counter() - t0) * 1000
    valid_committed, _ = verify_merkle_proof(leaf_committed, proof, cache["anchor_root"])

    return {
        "record": _record_public(row),
        "index": pos,
        "row_count": n,
        "proof": proof,
        "proof_length": len(proof),
        "tree_height": len(cache["levels"]) - 1,
        "anchor_root": cache["anchor_root"],
        "anchored_at": cache["anchored_at"],
        "committed_leaf": leaf_committed,
        "current_leaf": leaf_current,
        "prev_chain": prev_committed,
        "current_record_hash": rh_current,
        "committed_record_hash": cache["rec_hashes"][pos],
        "canonical": canonical,
        "trace": trace,
        "proof_valid": bool(valid_current),
        "committed_proof_valid": bool(valid_committed),
        "leaf_matches_committed": leaf_current == leaf_committed,
        "tree_matches_anchor": cache["root"] == cache["anchor_root"],
        "verify_ms": round(verify_ms, 4),
        "version": cache.get("version"),
        "previous_root": cache.get("previous_root"),
        "anchor_signature": cache.get("anchor_signature"),
        "anchor_witness": cache.get("anchor_witness"),
        "bulletin_seq": cache.get("bulletin_seq"),
        "active": True,
        "archived": False,
    }


def get_proof(record_id: str | None = None, index: int | None = None, version: str | None = None) -> dict[str, Any]:
    conn = _connect()
    try:
        core = _proof_core(conn, record_id=record_id, index=index, version=version)
        integrity = check_integrity(conn)
    finally:
        conn.close()
    core["integrity"] = integrity
    core["prev_id"] = None
    core["next_id"] = None
    return core


def get_proof_neighbors(record_id: str | None = None, index: int | None = None) -> dict[str, Any]:
    conn = _connect()
    try:
        cache = _load_tree_cache(conn)
        n = len(cache["ids"])
        if record_id:
            pos = cache["id_to_pos"].get(record_id.strip())
        else:
            pos = min(max(0, int(index or 0)), n - 1)
        if pos is None:
            pos = 0
        return {
            "index": pos,
            "row_count": n,
            "prev_id": cache["ids"][pos - 1] if pos > 0 else None,
            "next_id": cache["ids"][pos + 1] if pos + 1 < n else None,
            "first_id": cache["ids"][0] if n else None,
            "last_id": cache["ids"][-1] if n else None,
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Demo tampering (direct SQLite edit, bypassing the application layer)
# ---------------------------------------------------------------------------

def _mutate_digit(amount: int) -> tuple[int, int, int, int]:
    s = list(str(int(amount)))
    order = list(range(len(s)))
    random.SystemRandom().shuffle(order)
    for p in order:
        old = int(s[p])
        choices = [d for d in range(10) if d != old and not (p == 0 and d == 0)]
        new = random.SystemRandom().choice(choices)
        candidate = s.copy()
        candidate[p] = str(new)
        new_amount = int("".join(candidate))
        if new_amount != amount and new_amount > 0:
            return new_amount, p, old, new
    return amount + 1000, len(s) - 1, 0, 1


def tamper_record(record_id: str | None = None, mode: str = "silent", index: int | None = None) -> dict[str, Any]:
    """Simulate a direct database modification for the Inspector demo.

    mode = "silent": change the amount only (hashes stay as committed).
    mode = "rehash": change the amount and recompute that row's own hashes.
    The anchor is never updated, so the next verification must fail.
    """
    mode = mode if mode in ("silent", "rehash") else "silent"
    with _WRITE_LOCK:
        conn = _connect()
        try:
            integrity_before = check_integrity(conn)
            if not integrity_before["intact"]:
                raise RuntimeError("Ledger sudah tidak utuh. Pulihkan data terlebih dahulu sebelum simulasi baru.")

            cache = _load_tree_cache(conn)
            n = len(cache["ids"])
            if n == 0:
                raise ValueError("Ledger kosong.")
            if record_id:
                record_id = record_id.strip()
                if record_id not in cache["id_to_pos"]:
                    raise KeyError(record_id)
            else:
                idx_raw = n // 2 if index is None else int(index)
                pos = min(max(0, idx_raw), n - 1)
                record_id = cache["ids"][pos]

            row = conn.execute("SELECT * FROM transactions WHERE id = ?", (record_id,)).fetchone()
            old_amount = int(row["amount"])
            new_amount, digit_pos, old_digit, new_digit = _mutate_digit(old_amount)
            rec = _row_fields(row)
            rec["amount"] = new_amount
            new_record_hash = record_hash(rec)

            with conn:
                if mode == "silent":
                    conn.execute("UPDATE transactions SET amount = ? WHERE id = ?", (new_amount, record_id))
                else:
                    new_chain = chain_hash(row["prev_hash"], new_record_hash)
                    conn.execute(
                        "UPDATE transactions SET amount = ?, record_hash = ?, chain_hash = ? WHERE id = ?",
                        (new_amount, new_record_hash, new_chain, record_id),
                    )
            integrity_after = check_integrity(conn)
            proof_after = _proof_core(conn, record_id=record_id)
        finally:
            conn.close()

    return {
        "record_id": record_id,
        "mode": mode,
        "old_amount": old_amount,
        "new_amount": new_amount,
        "changed_digit": {"position_from_left": digit_pos + 1, "old": old_digit, "new": new_digit},
        "integrity": integrity_after,
        "proof": proof_after,
        "message": "Nominal diubah langsung di SQLite tanpa memperbarui anchor." if mode == "silent"
        else "Nominal diubah dan hash baris dihitung ulang secara lokal; anchor tidak berubah.",
    }


# ---------------------------------------------------------------------------
# Public verification
# ---------------------------------------------------------------------------

def verify_record(record_id: str, provided_hash: str | None = None, version: str | None = None) -> dict[str, Any]:
    """Verify one record using its Merkle proof against the anchored root.

    Only O(log n) hashes are combined. No full-ledger scan is required.
    A ``version`` lets old published records stay verifiable after newer data
    replaces the live ledger.
    """
    record_id = str(record_id or "").strip()
    if not record_id:
        raise ValueError("ID record wajib diisi.")
    t0 = time.perf_counter()
    conn = _connect()
    try:
        core = _proof_core(conn, record_id=record_id, version=version)
    finally:
        conn.close()
    elapsed_ms = (time.perf_counter() - t0) * 1000

    supplied = (provided_hash or "").strip().lower().replace(" ", "")
    hash_provided = bool(supplied)
    hash_matches = True if not hash_provided else supplied in (core["committed_leaf"], core["committed_record_hash"])
    valid = bool(core["proof_valid"] and hash_matches)
    steps = len(core["proof"])

    if valid:
        detail = (
            "Bukti Merkle cocok dengan root yang di-anchor. Data record ini tidak berubah sejak dikomit."
        )
    elif not core["proof_valid"] and not hash_matches:
        detail = (
            "Leaf yang dihitung dari data saat ini tidak cocok dengan root anchor, dan hash yang diberikan "
            "juga tidak sama dengan hash yang dikomit."
        )
    elif not core["proof_valid"]:
        detail = (
            "Leaf yang dihitung dari data saat ini tidak menghasilkan Merkle Root yang di-anchor. "
            "Record ini berbeda dari versi yang dikomit."
        )
    else:
        detail = (
            "Hash yang diberikan tidak cocok dengan hash yang dikomit untuk record ini. "
            "Data record masih cocok dengan anchor, tetapi hash yang diperiksa salah."
        )

    return {
        "status": "VALID" if valid else "DIMANIPULASI",
        "valid": valid,
        "detail": detail,
        "record_id": record_id,
        "record": core["record"],
        "index": core["index"],
        "row_count": core["row_count"],
        "hash_provided": hash_provided,
        "provided_hash": supplied if hash_provided else None,
        "hash_matches": bool(hash_matches),
        "proof_valid": bool(core["proof_valid"]),
        "leaf_matches_committed": bool(core["leaf_matches_committed"]),
        "tree_matches_anchor": bool(core["tree_matches_anchor"]),
        "committed_leaf": core["committed_leaf"],
        "current_leaf": core["current_leaf"],
        "committed_record_hash": core["committed_record_hash"],
        "current_record_hash": core["current_record_hash"],
        "anchor_root": core["anchor_root"],
        "anchored_at": core["anchored_at"],
        "proof_length": steps,
        "proof_steps": steps,
        "tree_height": core["tree_height"],
        "proof": core["proof"],
        "canonical": core["canonical"],
        "prev_chain": core["prev_chain"],
        "checked_at": _utc_now(),
        "verification_ms": round(elapsed_ms, 3),
        "crypto_ms": core["verify_ms"],
        "complexity": f"O(log n) = {steps} langkah hash",
        "version": core.get("version"),
        "active_version": bool(core.get("active", True)),
        "archived": bool(core.get("archived")),
        "previous_root": core.get("previous_root"),
        "anchor_signature_key_id": (core.get("anchor_signature") or {}).get("key_id"),
        "anchor_witness_source": (core.get("anchor_witness") or {}).get("source"),
        "bulletin_seq": core.get("bulletin_seq"),
    }


def get_anchor_receipt(version: str | None = None) -> dict[str, Any]:
    """Self-contained, signed anchor receipt for safekeeping outside the server."""
    conn = _connect()
    try:
        if version:
            vrow = conn.execute("SELECT * FROM dataset_versions WHERE version = ?", (str(version).strip(),)).fetchone()
            if vrow is None:
                raise KeyError(version)
        else:
            vrow = conn.execute("SELECT * FROM dataset_versions WHERE active = 1 ORDER BY seq DESC LIMIT 1").fetchone()
            if vrow is None:
                anchor = conn.execute("SELECT * FROM anchors ORDER BY id DESC LIMIT 1").fetchone()
                if anchor is None:
                    raise RuntimeError("Anchor belum tersedia.")
                vrow = {
                    "version": anchor["version"], "seq": None, "root": anchor["root"],
                    "previous_root": anchor["previous_root"], "anchored_at": anchor["anchored_at"],
                    "row_count": conn.execute("SELECT COUNT(*) AS c FROM transactions").fetchone()["c"],
                    "tree_height": None, "signature_json": anchor["signature_json"],
                    "witness_json": anchor["witness_json"], "bulletin_seq": anchor["bulletin_seq"],
                    "payload_json": None,
                }
        dataset = _get_meta(conn, "dataset") or {}
        ledger = _get_meta(conn, "ledger") or {}
        anchor = conn.execute("SELECT label FROM anchors ORDER BY id DESC LIMIT 1").fetchone()
        history_count = conn.execute("SELECT COUNT(*) AS c FROM anchor_history").fetchone()["c"]
        row_count = int(vrow["row_count"] if vrow["row_count"] is not None else conn.execute("SELECT COUNT(*) AS c FROM transactions").fetchone()["c"])
    finally:
        conn.close()
    signature = _parse_json(vrow["signature_json"]) if not isinstance(vrow, sqlite3.Row) else _parse_json(vrow["signature_json"])
    witness = _parse_json(vrow["witness_json"])
    signed_payload = _parse_json(vrow["payload_json"]) if not isinstance(vrow, sqlite3.Row) else _parse_json(vrow["payload_json"])
    if signed_payload is None and signature and isinstance(signature.get("payload_canonical"), str):
        try:
            signed_payload = json.loads(signature["payload_canonical"])
        except json.JSONDecodeError:
            signed_payload = None
    return {
        "type": "verisaka-anchor-receipt",
        "version": 2,
        "ledger_version": vrow["version"],
        "seq": vrow["seq"],
        "root": vrow["root"],
        "previous_root": vrow["previous_root"],
        "anchored_at": vrow["anchored_at"],
        "label": (anchor["label"] if anchor else "Anchor publik"),
        "dataset": {
            "id": dataset.get("id"),
            "name": dataset.get("name"),
            "period": dataset.get("period"),
            "region": dataset.get("region"),
            "source": dataset.get("source"),
            "is_synthetic": dataset.get("is_synthetic"),
        },
        "row_count": row_count,
        "algorithm": "SHA-256",
        "hash_bytes": 32,
        "chain_rule": ledger.get("chain_rule", "SHA256(prev_chain | record_hash)"),
        "merkle_rule": ledger.get("merkle_rule", "SHA256(left + right); odd node duplicated"),
        "anchor_history_count": int(history_count),
        "bulletin_seq": vrow["bulletin_seq"],
        "signed_payload": signed_payload,
        "signature": signature,
        "witness": witness,
        "signature_valid": trust.verify_signature(signature),
        "witness_valid": trust.verify_signature(witness),
        "issued_at": _utc_now(),
        "note": (
            "Simpan file ini di luar server. Verifikasi proof luring memakai root ini, dan tanda tangan "
            "ECDSA P-256 dapat diperiksa langsung di browser pada verifier luring."
        ),
    }


def simulate_threshold(critical: float = 75.0, medium: float = 50.0) -> dict[str, Any]:
    """What-if risk threshold simulation over the active dataset."""
    c = float(critical)
    m = float(medium)
    if not (0 <= m < c <= 100):
        raise ValueError("Ambang harus memenuhi 0 ≤ Sedang < Kritis ≤ 100.")
    conn = _connect()
    try:
        rows = conn.execute("SELECT risk_score, amount, is_injected, risk_level FROM transactions").fetchall()
        ev = _get_meta(conn, "eval") or {}
    finally:
        conn.close()
    total = len(rows)
    counts = {"Kritis": 0, "Sedang": 0, "Rendah": 0}
    amounts = {"Kritis": 0, "Sedang": 0, "Rendah": 0}
    tp = fp = fn = tn = 0
    baseline_flagged = 0
    for r in rows:
        score = float(r["risk_score"])
        amount = int(r["amount"])
        if score >= c:
            level = "Kritis"
        elif score >= m:
            level = "Sedang"
        else:
            level = "Rendah"
        counts[level] += 1
        amounts[level] += amount
        flagged = level != "Rendah"
        injected = bool(r["is_injected"])
        if r["risk_level"] != "Rendah":
            baseline_flagged += 1
        if flagged and injected:
            tp += 1
        elif flagged and not injected:
            fp += 1
        elif not flagged and injected:
            fn += 1
        else:
            tn += 1
    has_gt = bool(ev.get("has_ground_truth"))
    metrics = None
    if has_gt:
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
        metrics = {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        }
    flagged = counts["Kritis"] + counts["Sedang"]
    return {
        "critical": c,
        "medium": m,
        "total": total,
        "counts": counts,
        "amounts": amounts,
        "flagged": flagged,
        "flagged_pct": round(flagged / total * 100, 2) if total else 0.0,
        "flagged_amount": amounts["Kritis"] + amounts["Sedang"],
        "baseline_flagged": baseline_flagged,
        "delta_flagged": flagged - baseline_flagged,
        "has_ground_truth": has_gt,
        "metrics": metrics,
    }


def diagnose_damage() -> dict[str, Any]:
    """Compare current rows with the clean snapshot and list exact field changes."""
    label_map = {
        "id": "ID", "village": "Desa", "district": "Kecamatan", "category": "Kategori",
        "recipient": "Penerima", "channel": "Metode", "amount": "Nominal", "submitted_at": "Waktu input",
    }
    fields = ("id", "village", "district", "category", "recipient", "channel", "amount", "submitted_at")
    conn = _connect()
    try:
        integrity = check_integrity(conn)
        current_meta = _get_meta(conn, "dataset") or {}
        current_rows = conn.execute(
            "SELECT idx, id, village, district, category, recipient, channel, amount, submitted_at "
            "FROM transactions ORDER BY idx"
        ).fetchall()
    finally:
        conn.close()
    snap = _load_snapshot()
    base = {
        "intact": integrity["intact"],
        "mismatch_count": integrity["mismatch_count"],
        "tampered_ids": integrity["tampered_ids"],
        "checked_rows": integrity["checked_rows"],
        "snapshot_rows": 0,
        "changes": [],
        "missing": [],
        "extra": [],
    }
    if not snap or not snap.get("rows"):
        base["available"] = False
        base["note"] = "Salinan bersih tidak tersedia untuk dibandingkan."
        return base
    snap_meta = snap.get("dataset") or {}
    snap_rows = snap["rows"]
    snap_by_id = {str(r.get("id")): r for r in snap_rows}
    current_ids = {str(r["id"]) for r in current_rows}
    changes = []
    for row in current_rows:
        rid = str(row["id"])
        before_row = snap_by_id.get(rid)
        if before_row is None:
            base["extra"].append(rid)
            continue
        diffs = []
        for field in fields:
            before = before_row.get(field)
            after = row["amount"] if field == "amount" else row[field]
            if field == "amount":
                before = int(before) if before is not None else None
                after = int(after)
            if before != after:
                diffs.append({"field": field, "label": label_map.get(field, field), "before": before, "after": after})
        if diffs:
            changes.append({"id": rid, "index": int(row["idx"]), "changes": diffs})
    base["missing"] = [str(r.get("id")) for r in snap_rows if str(r.get("id")) not in current_ids]
    base["available"] = True
    base["snapshot_rows"] = len(snap_rows)
    base["dataset_matches"] = (snap_meta.get("id") == current_meta.get("id")) if (snap_meta.get("id") and current_meta.get("id")) else True
    base["changes"] = changes
    if not base["dataset_matches"]:
        base["note"] = "Salinan bersih berasal dari dataset lain; perbandingan field tidak dapat dipakai."
    return base


def set_review(record_id: str, status: str, note: str = "", actor: str = "auditor") -> dict[str, Any]:
    rid = str(record_id or "").strip()
    if not rid:
        raise ValueError("ID record wajib diisi.")
    status = str(status or "baru").strip()
    if status not in VALID_REVIEWS:
        raise ValueError("Status tindak lanjut tidak dikenali.")
    note = str(note or "").strip()[:1000]
    actor = str(actor or "auditor").strip()[:80] or "auditor"
    conn = _connect()
    try:
        if conn.execute("SELECT 1 FROM transactions WHERE id = ?", (rid,)).fetchone() is None:
            raise KeyError(rid)
        now = _utc_now()
        with conn:
            if status == "baru" and not note:
                conn.execute("DELETE FROM reviews WHERE record_id = ?", (rid,))
            else:
                conn.execute(
                    "INSERT INTO reviews(record_id, status, note, updated_at) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(record_id) DO UPDATE SET status = excluded.status, note = excluded.note, updated_at = excluded.updated_at",
                    (rid, status, note, now),
                )
            # Append-only, hash-chained and signed audit trail for every review action.
            last = conn.execute("SELECT entry_hash FROM review_log ORDER BY id DESC LIMIT 1").fetchone()
            prev = last["entry_hash"] if last else GENESIS
            entry = {"record_id": rid, "status": status, "note": note, "actor": actor, "created_at": now, "prev_hash": prev}
            entry_hash = sha256_hex(canonical_payload_for_review(entry))
            signed = trust.sign_object({**entry, "entry_hash": entry_hash})
            conn.execute(
                "INSERT INTO review_log(record_id, status, note, actor, created_at, prev_hash, entry_hash, signature_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (rid, status, note, actor, now, prev, entry_hash, json.dumps(signed, ensure_ascii=False)),
            )
        log_id = conn.execute("SELECT id FROM review_log ORDER BY id DESC LIMIT 1").fetchone()["id"]
    finally:
        conn.close()
    return {
        "record_id": rid, "status": status, "note": note, "actor": actor, "updated_at": now,
        "label": REVIEW_LABELS[status], "log_id": log_id, "entry_hash": entry_hash,
    }


def canonical_payload_for_review(entry: dict[str, Any]) -> str:
    return f"{entry.get('prev_hash')}|{json.dumps({k: entry.get(k) for k in ('record_id', 'status', 'note', 'actor', 'created_at')}, ensure_ascii=False, sort_keys=True, separators=(',', ':'))}"


def get_review_log(record_id: str | None = None, limit: int = 100) -> dict[str, Any]:
    conn = _connect()
    try:
        if record_id:
            rows = conn.execute(
                "SELECT id, record_id, status, note, actor, created_at, prev_hash, entry_hash, signature_json "
                "FROM review_log WHERE record_id = ? ORDER BY id DESC LIMIT ?", (str(record_id).strip(), int(limit))
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, record_id, status, note, actor, created_at, prev_hash, entry_hash, signature_json "
                "FROM review_log ORDER BY id DESC LIMIT ?", (int(limit),)
            ).fetchall()
    finally:
        conn.close()
    return {
        "entries": [
            {**dict(r), "signature_key_id": (_parse_json(r["signature_json"]) or {}).get("key_id"), "signature_json": None}
            for r in rows
        ],
        "count": len(rows),
    }


def verify_review_log() -> dict[str, Any]:
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT id, record_id, status, note, actor, created_at, prev_hash, entry_hash, signature_json "
            "FROM review_log ORDER BY id ASC"
        ).fetchall()
    finally:
        conn.close()
    prev = GENESIS
    issues: list[dict[str, Any]] = []
    for r in rows:
        sig = _parse_json(r["signature_json"])
        entry = {
            "record_id": r["record_id"], "status": r["status"], "note": r["note"],
            "actor": r["actor"], "created_at": r["created_at"], "prev_hash": r["prev_hash"],
        }
        expected = sha256_hex(canonical_payload_for_review(entry))
        if r["prev_hash"] != prev:
            issues.append({"id": r["id"], "reason": "Tautan hash log review terputus."})
        if expected != r["entry_hash"]:
            issues.append({"id": r["id"], "reason": "Hash entri review tidak cocok."})
        if not trust.verify_signature(sig):
            issues.append({"id": r["id"], "reason": "Tanda tangan entri review tidak valid."})
        if isinstance(sig, dict):
            try:
                signed_payload = json.loads(sig.get("payload_canonical") or "{}")
                if signed_payload.get("entry_hash") != r["entry_hash"]:
                    issues.append({"id": r["id"], "reason": "Payload tanda tangan tidak cocok dengan entri."})
            except (TypeError, json.JSONDecodeError):
                issues.append({"id": r["id"], "reason": "Payload tanda tangan tidak terbaca."})
        prev = r["entry_hash"]
    return {"valid": not issues, "entries": len(rows), "issues": issues[:20], "chain_head": prev}


def verify_external(record_id: str, leaf_hash: str, proof: list[dict[str, str]], root: str) -> dict[str, Any]:
    """Optional stateless verifier used by tests / external auditors."""
    t0 = time.perf_counter()
    valid, trace = verify_merkle_proof(leaf_hash, proof, root)
    return {
        "valid": bool(valid),
        "trace": trace,
        "steps": len(proof),
        "ms": round((time.perf_counter() - t0) * 1000, 4),
    }
