"""Owner and agent registration with Ed25519 proof of possession and name uniqueness."""

import json
import sqlite3
import time
from typing import Any

from agentnet.common.crypto import (
    canonical_json,
    derive_id,
    normalize_name,
    owner_registration_payload,
    verify_signature,
)
from agentnet.common.models import AgentCard
from agentnet.config import (
    REPUTATION_PRIOR_GOOD,
    REPUTATION_PRIOR_TOTAL,
    VALID_PERMISSIONS,
    VALID_TASK_TYPES,
)
from agentnet.hub.audit import append_audit


class RegistryError(Exception):
    """Domain error with an HTTP status code."""

    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def register_owner(
    conn: sqlite3.Connection,
    name: str,
    public_key: str,
    timestamp: str,
    owner_signature: str,
) -> dict[str, Any]:
    """Register a new owner after verifying proof of possession of the owner private key."""
    payload = owner_registration_payload(name, public_key, timestamp)
    if not verify_signature(public_key, payload, owner_signature):
        append_audit(
            conn,
            actor="unauthenticated",
            action="owner_register_rejected",
            target=name,
            details={"reason": "invalid_owner_proof_of_possession"},
        )
        raise RegistryError(401, "Invalid owner proof-of-possession signature")

    owner_id = derive_id(public_key, prefix="owner")
    existing = conn.execute(
        "SELECT owner_id FROM owners WHERE owner_id = ? OR public_key = ?",
        (owner_id, public_key),
    ).fetchone()
    if existing:
        raise RegistryError(409, "Owner already registered")

    now = time.time()
    conn.execute(
        """
        INSERT INTO owners (owner_id, name, public_key, approved, created_at)
        VALUES (?, ?, ?, 0, ?)
        """,
        (owner_id, name.strip(), public_key, now),
    )
    conn.commit()
    append_audit(
        conn,
        actor=owner_id,
        action="owner_registered",
        target=owner_id,
        details={"name": name.strip(), "approved": False},
    )
    return {"owner_id": owner_id, "name": name.strip(), "approved": False}


def approve_owner(conn: sqlite3.Connection, owner_id: str, actor: str = "admin") -> dict[str, Any]:
    """Approve an owner so its agents may accept work and submit reviews."""
    row = conn.execute("SELECT * FROM owners WHERE owner_id = ?", (owner_id,)).fetchone()
    if not row:
        raise RegistryError(404, "Owner not found")
    now = time.time()
    conn.execute(
        "UPDATE owners SET approved = 1, approved_at = ? WHERE owner_id = ?",
        (now, owner_id),
    )
    conn.commit()
    append_audit(conn, actor=actor, action="owner_approved", target=owner_id, details={})
    return {"owner_id": owner_id, "name": row["name"], "approved": True}


def register_agent(
    conn: sqlite3.Connection,
    card: AgentCard,
    owner_signature: str,
    agent_signature: str,
) -> dict[str, Any]:
    """Register an agent with an owner-signed card and agent proof of possession."""
    owner = conn.execute(
        "SELECT * FROM owners WHERE owner_id = ?", (card.owner_id,)
    ).fetchone()
    if not owner:
        raise RegistryError(404, "Owner not found")

    card_bytes = canonical_json(card.model_dump())

    # 1. Verify owner signed the agent card
    if not verify_signature(owner["public_key"], card_bytes, owner_signature):
        append_audit(
            conn,
            actor="unauthenticated",
            action="agent_register_rejected",
            target=card.name,
            details={"reason": "invalid_owner_signature", "owner_id": card.owner_id},
        )
        raise RegistryError(401, "Invalid owner signature on agent card")

    # 2. Verify agent proves possession of its private key
    if not verify_signature(card.agent_public_key, card_bytes, agent_signature):
        append_audit(
            conn,
            actor=card.owner_id,
            action="agent_register_rejected",
            target=card.name,
            details={"reason": "invalid_agent_proof_of_possession"},
        )
        raise RegistryError(401, "Invalid agent proof-of-possession signature")

    # 3. Validate permissions and task types
    for perm in card.permissions:
        if perm not in VALID_PERMISSIONS:
            raise RegistryError(400, f"Invalid permission: {perm}")
    for task_type in card.allowed_task_types:
        if task_type not in VALID_TASK_TYPES:
            raise RegistryError(400, f"Invalid task type: {task_type}")

    # 4. Enforce unique normalized name (blocks case, spacing, and lookalike spoofs)
    norm_name = normalize_name(card.name)
    if not norm_name:
        raise RegistryError(400, "Agent name must contain alphanumeric characters")
    dup_name = conn.execute(
        "SELECT agent_id, name FROM agents WHERE normalized_name = ?",
        (norm_name,),
    ).fetchone()
    if dup_name:
        append_audit(
            conn,
            actor=card.owner_id,
            action="agent_register_rejected",
            target=card.name,
            details={
                "reason": "lookalike_or_duplicate_name",
                "normalized_name": norm_name,
                "existing_name": dup_name["name"],
            },
        )
        raise RegistryError(409, f"Agent name conflicts with existing agent '{dup_name['name']}'")

    agent_id = derive_id(card.agent_public_key, prefix="agent")
    dup_key = conn.execute(
        "SELECT agent_id FROM agents WHERE agent_id = ? OR public_key = ?",
        (agent_id, card.agent_public_key),
    ).fetchone()
    if dup_key:
        raise RegistryError(409, "Agent public key already registered")

    starting_score = REPUTATION_PRIOR_GOOD / REPUTATION_PRIOR_TOTAL
    now = time.time()
    conn.execute(
        """
        INSERT INTO agents (
            agent_id, owner_id, name, normalized_name, public_key,
            capabilities_json, permissions_json, allowed_task_types_json,
            qualified, stopped, suspended, good_count, bad_count, failure_count,
            review_delta, score, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, 0.0, 0.0, 0, 0.0, ?, ?)
        """,
        (
            agent_id,
            card.owner_id,
            card.name.strip(),
            norm_name,
            card.agent_public_key,
            json.dumps(sorted(set(card.capabilities))),
            json.dumps(sorted(set(card.permissions))),
            json.dumps(sorted(set(card.allowed_task_types))),
            starting_score,
            now,
        ),
    )
    conn.commit()
    append_audit(
        conn,
        actor=card.owner_id,
        action="agent_registered",
        target=agent_id,
        details={"name": card.name.strip(), "capabilities": card.capabilities, "permissions": card.permissions},
    )
    return get_agent_profile(conn, agent_id)


def row_to_profile(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "agent_id": row["agent_id"],
        "owner_id": row["owner_id"],
        "name": row["name"],
        "capabilities": json.loads(row["capabilities_json"]),
        "permissions": json.loads(row["permissions_json"]),
        "allowed_task_types": json.loads(row["allowed_task_types_json"]),
        "qualified": bool(row["qualified"]),
        "stopped": bool(row["stopped"]),
        "suspended": bool(row["suspended"]),
        "score": round(float(row["score"]), 4),
    }


def get_agent_profile(conn: sqlite3.Connection, agent_id: str) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM agents WHERE agent_id = ?", (agent_id,)).fetchone()
    if not row:
        raise RegistryError(404, "Agent not found")
    return row_to_profile(row)


def list_agents(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM agents ORDER BY created_at ASC").fetchall()
    return [row_to_profile(r) for r in rows]
