"""Append-only, hash-chained audit log for AgentNet."""

import sqlite3
import time
from typing import Any

from agentnet.common.crypto import canonical_json, sha256_hex

GENESIS_HASH = "0" * 64


def _compute_entry_hash(
    timestamp: float,
    actor: str,
    action: str,
    target: str,
    details_json: str,
    prev_hash: str,
) -> str:
    payload = canonical_json(
        {
            "timestamp": round(timestamp, 6),
            "actor": actor,
            "action": action,
            "target": target,
            "details_json": details_json,
            "prev_hash": prev_hash,
        }
    )
    return sha256_hex(payload)


def append_audit(
    conn: sqlite3.Connection,
    actor: str,
    action: str,
    target: str,
    details: dict[str, Any] | None = None,
) -> str:
    """Append a single tamper-evident record to audit_log and return its hash."""
    row = conn.execute(
        "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
    ).fetchone()
    prev_hash = row["entry_hash"] if row else GENESIS_HASH
    ts = round(time.time(), 6)
    details_json = canonical_json(details or {}).decode("utf-8")
    entry_hash = _compute_entry_hash(ts, actor, action, target, details_json, prev_hash)
    conn.execute(
        """
        INSERT INTO audit_log (timestamp, actor, action, target, details_json, prev_hash, entry_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (ts, actor, action, target, details_json, prev_hash, entry_hash),
    )
    conn.commit()
    return entry_hash


def verify_audit_chain(conn: sqlite3.Connection) -> tuple[bool, int, str]:
    """Verify every row's hash and link to the previous row.

    Returns (ok, checked_count, message).
    """
    rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
    expected_prev = GENESIS_HASH
    for idx, row in enumerate(rows, start=1):
        if row["prev_hash"] != expected_prev:
            return False, idx, f"Chain broken at audit id={row['id']}: prev_hash mismatch"
        recomputed = _compute_entry_hash(
            row["timestamp"],
            row["actor"],
            row["action"],
            row["target"],
            row["details_json"],
            row["prev_hash"],
        )
        if row["entry_hash"] != recomputed:
            return False, idx, f"Tampering detected at audit id={row['id']}: entry_hash mismatch"
        expected_prev = row["entry_hash"]
    return True, len(rows), "OK"
