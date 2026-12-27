"""Request authentication (Ed25519 signature, clock skew, replay protection, permissions)."""

import hmac
import json
import sqlite3
import time
from typing import Any, Mapping

from fastapi import HTTPException

from agentnet.common.crypto import build_request_signing_payload, verify_signature
from agentnet.config import MAX_CLOCK_SKEW_SECONDS, NONCE_TTL_SECONDS
from agentnet.hub.audit import append_audit


def verify_admin_token(provided: str | None, expected: str) -> None:
    """Constant-time check for the human admin token."""
    if not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(status_code=403, detail="Invalid or missing admin token")


def _prune_old_nonces(conn: sqlite3.Connection, now: float) -> None:
    cutoff = now - NONCE_TTL_SECONDS
    conn.execute("DELETE FROM nonces WHERE seen_at < ?", (cutoff,))


def verify_agent_request(
    conn: sqlite3.Connection,
    method: str,
    path_with_query: str,
    body_bytes: bytes,
    headers: Mapping[str, str],
    required_permission: str | None = None,
) -> dict[str, Any]:
    """Authenticate and authorize a signed HTTP request from an agent.

    Rejects:
      - missing authentication headers
      - clock skew > MAX_CLOCK_SKEW_SECONDS
      - unknown agent
      - invalid Ed25519 signature (including modified body/method/path/timestamp/nonce)
      - reused nonce (replay attack)
      - stopped agent
      - missing permission

    Unauthenticated forgeries are logged in audit_log without penalizing any agent.
    """
    # Case-insensitive header lookup
    lower_headers = {k.lower(): v for k, v in headers.items()}
    agent_id = lower_headers.get("x-agent-id", "")
    timestamp_str = lower_headers.get("x-timestamp", "")
    nonce = lower_headers.get("x-nonce", "")
    signature = lower_headers.get("x-signature", "")

    if not all([agent_id, timestamp_str, nonce, signature]):
        raise HTTPException(status_code=401, detail="Missing authentication headers")

    # 1. Timestamp / clock skew check
    try:
        req_ts = int(timestamp_str)
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid X-Timestamp header")

    now = time.time()
    if abs(now - req_ts) > MAX_CLOCK_SKEW_SECONDS:
        append_audit(
            conn,
            actor="unauthenticated",
            action="auth_rejected_expired",
            target=agent_id,
            details={"path": path_with_query, "skew_seconds": round(now - req_ts, 2)},
        )
        raise HTTPException(status_code=401, detail="Request timestamp expired (clock skew > 60s)")

    # 2. Agent lookup
    agent = conn.execute("SELECT * FROM agents WHERE agent_id = ?", (agent_id,)).fetchone()
    if not agent:
        append_audit(
            conn,
            actor="unauthenticated",
            action="auth_rejected_unknown_agent",
            target=agent_id,
            details={"path": path_with_query},
        )
        raise HTTPException(status_code=401, detail="Unknown agent")

    # 3. Signature verification (covers method, path+query, body SHA-256, timestamp, nonce)
    payload = build_request_signing_payload(method, path_with_query, body_bytes, timestamp_str, nonce)
    if not verify_signature(agent["public_key"], payload, signature):
        append_audit(
            conn,
            actor="unauthenticated",
            action="auth_rejected_bad_signature",
            target=agent_id,
            details={"path": path_with_query},
        )
        raise HTTPException(status_code=401, detail="Invalid request signature")

    # 4. Replay protection (atomic unique insert on (agent_id, nonce))
    _prune_old_nonces(conn, now)
    try:
        conn.execute(
            "INSERT INTO nonces (agent_id, nonce, seen_at) VALUES (?, ?, ?)",
            (agent_id, nonce, now),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        append_audit(
            conn,
            actor="unauthenticated",
            action="auth_rejected_replay",
            target=agent_id,
            details={"path": path_with_query, "nonce": nonce},
        )
        raise HTTPException(status_code=401, detail="Replayed nonce detected")

    # 5. Stopped check (enforced by Hub on every request)
    if agent["stopped"]:
        append_audit(
            conn,
            actor=agent_id,
            action="auth_rejected_stopped",
            target=agent_id,
            details={"path": path_with_query},
        )
        raise HTTPException(status_code=403, detail="Agent is stopped by admin")

    # 6. Permission check
    permissions = json.loads(agent["permissions_json"])
    if required_permission and required_permission not in permissions:
        append_audit(
            conn,
            actor=agent_id,
            action="auth_rejected_permission",
            target=agent_id,
            details={"path": path_with_query, "required": required_permission},
        )
        raise HTTPException(
            status_code=403,
            detail=f"Missing required permission: {required_permission}",
        )

    return dict(agent)
