"""Trust layer: ECDSA signatures, independent bulletin, witness cosign.

Keys live on disk outside SQLite. Anchors are signed with the server key and
cosigned by a separate witness key (demo) or an external witness URL. Every
anchor is appended to an append-only bulletin file and optionally forwarded
to an external webhook (``VERISAKA_BULLETIN_WEBHOOK``).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("VERISAKA_DATA_DIR", str(BASE_DIR / "data")))
KEY_DIR = DATA_DIR / "keys"
BULLETIN_PATH = DATA_DIR / "bulletin.jsonl"

ALG = "ECDSA-P256-SHA256"
_LOCK = threading.RLock()
_KEYS: dict[str, Any] = {}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padded = str(text or "").strip()
    padded += "=" * (-len(padded) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def canonical_json(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _key_paths() -> dict[str, Path]:
    return {
        "server": KEY_DIR / "server_key.pem",
        "witness": KEY_DIR / "witness_key.pem",
    }


def _get_private_key(signer: str = "server"):
    signer = "witness" if signer == "witness" else "server"
    with _LOCK:
        if signer in _KEYS:
            return _KEYS[signer]
        path = _key_paths()[signer]
        KEY_DIR.mkdir(parents=True, exist_ok=True)
        if path.exists():
            private = serialization.load_pem_private_key(path.read_bytes(), password=None)
        else:
            private = ec.generate_private_key(ec.SECP256R1())
            path.write_bytes(
                private.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        _KEYS[signer] = private
        return private


def _public_key(private) -> Any:
    return private.public_key()


def public_jwk(private) -> dict[str, str]:
    numbers = private.public_key().public_numbers()
    x = numbers.x.to_bytes(32, "big")
    y = numbers.y.to_bytes(32, "big")
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": _b64url(x),
        "y": _b64url(y),
        "ext": True,
        "key_ops": ["verify"],
    }


def key_fingerprint(private) -> str:
    numbers = private.public_key().public_numbers()
    raw = numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")
    return hashlib.sha256(raw).hexdigest()[:16]


def _sign_raw(private, payload_canonical: str) -> str:
    der = private.sign(payload_canonical.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return _b64url(raw)


def sign_object(payload: dict[str, Any], signer: str = "server") -> dict[str, Any]:
    """Sign a JSON object. Signature is raw r||s (Web Crypto compatible)."""
    private = _get_private_key(signer)
    canon = canonical_json(payload)
    raw = _sign_raw(private, canon)
    signer = "witness" if signer == "witness" else "server"
    return {
        "alg": ALG,
        "key_id": f"verisaka-{signer}-{key_fingerprint(private)}",
        "signature": raw,
        "payload_canonical": canon,
        "payload_sha256": hashlib.sha256(canon.encode("utf-8")).hexdigest(),
        "public_key": public_jwk(private),
        "signed_at": _utc_now(),
    }


def verify_signature(sig: dict[str, Any] | None) -> bool:
    """Verify one signature object produced by :func:`sign_object`."""
    if not isinstance(sig, dict):
        return False
    canon = sig.get("payload_canonical")
    raw_text = sig.get("signature")
    jwk = sig.get("public_key")
    if not isinstance(canon, str) or not isinstance(raw_text, str) or not isinstance(jwk, dict):
        return False
    try:
        x = int.from_bytes(_b64url_decode(jwk.get("x", "")), "big")
        y = int.from_bytes(_b64url_decode(jwk.get("y", "")), "big")
        public = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        raw = _b64url_decode(raw_text)
        if len(raw) != 64:
            return False
        der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        public.verify(der, canon.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
    except Exception:
        return False


def public_info() -> dict[str, Any]:
    server = _get_private_key("server")
    witness = _get_private_key("witness")
    return {
        "algorithm": ALG,
        "server_key": {
            "key_id": f"verisaka-server-{key_fingerprint(server)}",
            "fingerprint": key_fingerprint(server),
            "public_key": public_jwk(server),
        },
        "witness_key": {
            "key_id": f"verisaka-witness-{key_fingerprint(witness)}",
            "fingerprint": key_fingerprint(witness),
            "public_key": public_jwk(witness),
        },
        "bulletin_file": str(BULLETIN_PATH.name),
        "external_witness_configured": bool(os.environ.get("VERISAKA_WITNESS_URL", "").strip()),
        "bulletin_webhook_configured": bool(os.environ.get("VERISAKA_BULLETIN_WEBHOOK", "").strip()),
    }


def _post_json(url: str, payload: dict[str, Any], timeout: float = 2.5) -> dict[str, Any]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - operator-configured URL
        raw = resp.read().decode("utf-8", errors="replace")
        try:
            return {"ok": True, "status": resp.status, "data": json.loads(raw)}
        except json.JSONDecodeError:
            return {"ok": True, "status": resp.status, "data": raw}


def _external_witness(payload: dict[str, Any]) -> dict[str, Any] | None:
    url = os.environ.get("VERISAKA_WITNESS_URL", "").strip()
    if not url:
        return None
    try:
        res = _post_json(url, payload)
        data = res.get("data")
        if isinstance(data, dict) and data.get("signature") and data.get("public_key"):
            canon = canonical_json(payload)
            data.setdefault("alg", ALG)
            data.setdefault("key_id", "external-witness")
            data.setdefault("payload_canonical", canon)
            data.setdefault("payload_sha256", hashlib.sha256(canon.encode("utf-8")).hexdigest())
            data["source"] = "external"
            data["verified_locally"] = verify_signature(data)
            return data
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        pass
    return None


def _next_bulletin_seq() -> int:
    if not BULLETIN_PATH.exists():
        return 1
    max_seq = 0
    try:
        with open(BULLETIN_PATH, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    max_seq = max(max_seq, int(entry.get("bulletin_seq") or 0))
                except (json.JSONDecodeError, ValueError, TypeError):
                    continue
    except OSError:
        pass
    return max_seq + 1


def publish_anchor(payload: dict[str, Any]) -> dict[str, Any]:
    """Sign, cosign and append one anchor entry to the public bulletin."""
    with _LOCK:
        seq = _next_bulletin_seq()
        signed_payload = dict(payload)
        signed_payload["bulletin_seq"] = seq
        signed_payload.setdefault("published_at", _utc_now())
        signature = sign_object(signed_payload, "server")
        external = _external_witness(signed_payload)
        if external is not None:
            witness = external
        else:
            witness = sign_object(signed_payload, "witness")
            witness["source"] = "demo-witness"
            witness["note"] = (
                "Cosign memakai kunci witness terpisah di server demo. "
                "Untuk produksi, atur VERISAKA_WITNESS_URL ke pihak independen."
            )
        record = {
            **signed_payload,
            "server_signature": signature,
            "witness": witness,
        }
        webhook = None
        hook_url = os.environ.get("VERISAKA_BULLETIN_WEBHOOK", "").strip()
        if hook_url:
            try:
                hook_res = _post_json(hook_url, record)
                webhook = {"ok": bool(hook_res.get("ok")), "status": hook_res.get("status")}
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
                webhook = {"ok": False, "error": str(exc)[:160]}
        if webhook is not None:
            record["external_webhook"] = webhook
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with open(BULLETIN_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
        return {
            "bulletin_seq": seq,
            "payload": signed_payload,
            "signature": signature,
            "witness": witness,
            "webhook": webhook,
        }


def get_bulletin(limit: int = 50) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    if BULLETIN_PATH.exists():
        try:
            with open(BULLETIN_PATH, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entries.append(json.loads(line))
                    except json.JSONDecodeError:
                        entries.append({"error": "Baris buletin rusak (JSON tidak valid)."})
        except OSError:
            entries = []
    total = len(entries)
    limit = max(1, min(500, int(limit or 50)))
    recent = entries[-limit:]
    for entry in recent:
        if "server_signature" in entry:
            entry["server_signature_valid"] = verify_signature(entry.get("server_signature"))
        if isinstance(entry.get("witness"), dict):
            entry["witness_valid"] = verify_signature(entry.get("witness"))
    return {"count": total, "entries": list(reversed(recent)), "file": BULLETIN_PATH.name, "public": public_info()}


def verify_bulletin_chain(entries: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Verify every bulletin entry signature and the root chain links."""
    if entries is None:
        entries = list(reversed(get_bulletin(500)["entries"]))
    broken: list[Any] = []
    prev_root = None
    last_seq = 0
    for i, entry in enumerate(entries):
        seq = entry.get("bulletin_seq")
        if not isinstance(seq, int) or seq != last_seq + 1:
            broken.append({"seq": seq, "reason": "Nomor urut buletin tidak berurutan."})
        if entry.get("previous_root") != prev_root:
            broken.append({"seq": seq, "reason": "previous_root tidak cocok dengan root entri sebelumnya."})
        if not entry.get("server_signature_valid", verify_signature(entry.get("server_signature"))):
            broken.append({"seq": seq, "reason": "Tanda tangan server tidak valid."})
        if not entry.get("witness_valid", verify_signature(entry.get("witness"))):
            broken.append({"seq": seq, "reason": "Cosign witness tidak valid."})
        prev_root = entry.get("root")
        if isinstance(seq, int):
            last_seq = seq
    return {"valid": not broken, "entries": len(entries), "issues": broken[:20]}
