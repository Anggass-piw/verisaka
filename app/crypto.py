"""Cryptographic primitives for VERISAKA.

- Canonical JSON encoding of one public-fund record
- SHA-256 record hashing
- Hash-chaining (each leaf commits to the previous leaf)
- Merkle tree, Merkle proof and O(log n) inclusion verification
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable

GENESIS = "GENESIS"
HASH_ALGO = "SHA-256"

CANONICAL_FIELDS = (
    "id",
    "village",
    "district",
    "category",
    "recipient",
    "channel",
    "amount",
    "submitted_at",
)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_payload(record: dict[str, Any]) -> str:
    """Stable, human-reproducible byte representation of one record."""
    obj = {
        "id": str(record["id"]),
        "village": str(record["village"]),
        "district": str(record["district"]),
        "category": str(record["category"]),
        "recipient": str(record["recipient"]),
        "channel": str(record["channel"]),
        "amount": int(record["amount"]),
        "submitted_at": str(record["submitted_at"]),
    }
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def record_hash(record: dict[str, Any]) -> str:
    return sha256_hex(canonical_payload(record))


def chain_hash(prev_hash: str, rec_hash: str) -> str:
    return sha256_hex(f"{prev_hash}|{rec_hash}")


def hash_chain(records: Iterable[dict[str, Any]]) -> list[dict[str, str]]:
    """Return per-record hashes linked to the previous record."""
    out: list[dict[str, str]] = []
    prev = GENESIS
    for rec in records:
        rh = record_hash(rec)
        ch = chain_hash(prev, rh)
        out.append({"record_hash": rh, "prev_hash": prev, "chain_hash": ch})
        prev = ch
    return out


# ---------------------------------------------------------------------------
# Merkle tree
# ---------------------------------------------------------------------------

def merkle_root_from_leaves(leaves: list[str]) -> tuple[str, list[list[str]]]:
    """Build a Merkle tree (odd node duplicated) and return (root, levels).

    levels[0] is the leaf level, levels[-1] is [root].
    """
    if not leaves:
        empty = sha256_hex("EMPTY_TREE")
        return empty, [[empty]]
    levels: list[list[str]] = [list(leaves)]
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [sha256_hex(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
        levels.append(level)
    return levels[-1][0], levels


def merkle_root(leaves: list[str]) -> str:
    root, _ = merkle_root_from_leaves(leaves)
    return root


def merkle_height(leaf_count: int) -> int:
    if leaf_count <= 1:
        return 0
    return (leaf_count - 1).bit_length()


def build_merkle_proof(leaves: list[str], index: int) -> list[dict[str, str]]:
    """Build the sibling path for leaves[index]. Cost: O(log n) hashes after tree."""
    if index < 0 or index >= len(leaves):
        raise IndexError("leaf index out of range")
    proof: list[dict[str, str]] = []
    level = list(leaves)
    idx = index
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        sibling = idx ^ 1
        position = "left" if sibling < idx else "right"
        proof.append({"position": position, "hash": level[sibling]})
        level = [sha256_hex(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
        idx //= 2
    return proof


def verify_merkle_proof(leaf: str, proof: list[dict[str, str]], root: str) -> tuple[bool, list[dict[str, Any]]]:
    """Verify a proof. Returns (is_valid, trace).

    The trace powers the Inspector UI: every hash combination is shown.
    """
    current = leaf
    trace: list[dict[str, Any]] = []
    for step in proof:
        sibling = step.get("hash", "")
        position = step.get("position")
        left, right = (sibling, current) if position == "left" else (current, sibling)
        parent = sha256_hex(left + right)
        trace.append(
            {
                "position": position,
                "sibling": sibling,
                "input": current,
                "left": left,
                "right": right,
                "parent": parent,
            }
        )
        current = parent
    return current == root, trace
