"""Periodic integrity monitor with event log and optional webhook alerts."""
from __future__ import annotations

import json
import os
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

_STOP = threading.Event()
_THREAD: threading.Thread | None = None
_LOCK = threading.RLock()
_LAST: dict[str, Any] | None = None


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def interval_seconds() -> int:
    raw = os.environ.get("VERISAKA_MONITOR_INTERVAL", "60").strip()
    try:
        value = int(float(raw))
    except (TypeError, ValueError):
        return 60
    return max(0, min(86_400, value))


def _post_webhook(url: str, payload: dict[str, Any]) -> dict[str, Any]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:  # noqa: S310 - operator-configured URL
            return {"ok": True, "status": resp.status}
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return {"ok": False, "error": str(exc)[:160]}


def run_check(notify: bool = True) -> dict[str, Any]:
    """Run one integrity check, store an event on state change, send alerts."""
    from .ledger import _connect, check_integrity

    global _LAST
    with _LOCK:
        conn = _connect()
        try:
            integ = check_integrity(conn)
            prev_event = conn.execute(
                "SELECT intact FROM integrity_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_intact = bool(prev_event["intact"]) if prev_event else True
            now = _utc_now()
            changed = bool(integ["intact"]) != prev_intact
            notified = False
            webhook_url = os.environ.get("VERISAKA_ALERT_WEBHOOK", "").strip()
            event_row_id = None
            if changed:
                detail = {
                    "mismatch_count": integ.get("mismatch_count", 0),
                    "tampered_ids": (integ.get("tampered_ids") or [])[:10],
                }
                with conn:
                    cur = conn.execute(
                        "INSERT INTO integrity_events(checked_at, intact, mismatch_count, root_current, anchor_root, notified, detail_json) "
                        "VALUES (?, ?, ?, ?, ?, 0, ?)",
                        (
                            now, 1 if integ["intact"] else 0, int(integ.get("mismatch_count") or 0),
                            integ.get("root_current"), integ.get("anchor_root"), json.dumps(detail, ensure_ascii=False),
                        ),
                    )
                    event_row_id = cur.lastrowid
                if notify and not integ["intact"] and webhook_url:
                    hook = _post_webhook(webhook_url, {
                        "event": "verisaka.integrity_broken",
                        "checked_at": now,
                        "intact": False,
                        "mismatch_count": integ.get("mismatch_count", 0),
                        "tampered_ids": (integ.get("tampered_ids") or [])[:10],
                        "root_current": integ.get("root_current"),
                        "anchor_root": integ.get("anchor_root"),
                    })
                    notified = bool(hook.get("ok"))
                    if event_row_id is not None:
                        with conn:
                            conn.execute("UPDATE integrity_events SET notified = ? WHERE id = ?", (1 if notified else 0, event_row_id))
                elif notify and integ["intact"] and webhook_url:
                    hook = _post_webhook(webhook_url, {
                        "event": "verisaka.integrity_restored",
                        "checked_at": now,
                        "intact": True,
                    })
                    notified = bool(hook.get("ok"))
            _LAST = {
                "checked_at": now,
                "intact": bool(integ["intact"]),
                "mismatch_count": int(integ.get("mismatch_count") or 0),
                "tampered_ids": (integ.get("tampered_ids") or [])[:10],
                "root_current": integ.get("root_current"),
                "anchor_root": integ.get("anchor_root"),
                "elapsed_ms": integ.get("elapsed_ms"),
                "changed": changed,
                "alert_sent": notified,
            }
            return _LAST
        finally:
            conn.close()


def _loop() -> None:
    while not _STOP.is_set():
        interval = interval_seconds()
        if interval <= 0:
            return
        if _STOP.wait(interval):
            return
        try:
            run_check(notify=True)
        except Exception:
            # Monitor must never crash the app; the next tick retries.
            continue


def start_monitor() -> None:
    global _THREAD
    if interval_seconds() <= 0:
        return
    with _LOCK:
        if _THREAD is not None and _THREAD.is_alive():
            return
        _STOP.clear()
        _THREAD = threading.Thread(target=_loop, name="verisaka-integrity-monitor", daemon=True)
        _THREAD.start()


def stop_monitor() -> None:
    _STOP.set()


def status() -> dict[str, Any]:
    from .ledger import _connect

    conn = _connect()
    try:
        events = [dict(r) for r in conn.execute(
            "SELECT id, checked_at, intact, mismatch_count, root_current, anchor_root, notified, detail_json "
            "FROM integrity_events ORDER BY id DESC LIMIT 20"
        ).fetchall()]
    finally:
        conn.close()
    for ev in events:
        try:
            ev["detail"] = json.loads(ev.pop("detail_json") or "{}")
        except (TypeError, json.JSONDecodeError):
            ev["detail"] = {}
        ev["intact"] = bool(ev["intact"])
        ev["notified"] = bool(ev["notified"])
    alive = bool(_THREAD is not None and _THREAD.is_alive())
    return {
        "running": alive and interval_seconds() > 0,
        "interval_seconds": interval_seconds(),
        "webhook_configured": bool(os.environ.get("VERISAKA_ALERT_WEBHOOK", "").strip()),
        "last_check": _LAST,
        "events": events,
    }
