"""Agent discovery and qualification logic.

Discovery picks eligible partners without human selection and logs WHY each partner
was chosen (all candidates, their scores, active task counts, and the decision reason).
"""

import json
import sqlite3
import time
from typing import Any

from agentnet.hub.audit import append_audit


def _count_active_tasks(conn: sqlite3.Connection, agent_id: str) -> int:
    row = conn.execute(
        """
        SELECT COUNT(*) AS cnt FROM tasks
        WHERE assignee_id = ? AND status IN ('pending', 'assigned')
        """,
        (agent_id,),
    ).fetchone()
    return int(row["cnt"]) if row else 0


def discover_partners(
    conn: sqlite3.Connection,
    capability: str,
    requester_id: str | None = None,
    requester_owner_id: str | None = None,
    different_owner_only: bool = False,
    required_task_type: str | None = None,
) -> dict[str, Any]:
    """Find and rank eligible agents for a capability.

    Eligibility rules:
      - has the requested capability
      - has 'accept_task' permission
      - allowed_task_types contains required_task_type (if specified)
      - qualified == 1
      - stopped == 0 and suspended == 0
      - owner approved == 1
      - not the requester itself
      - different owner (if different_owner_only=True)

    Ranking: score DESC, active_tasks ASC, agent_id ASC.
    """
    rows = conn.execute(
        """
        SELECT a.*, o.approved AS owner_approved
        FROM agents a
        JOIN owners o ON o.owner_id = a.owner_id
        ORDER BY a.agent_id ASC
        """
    ).fetchall()

    candidates: list[dict[str, Any]] = []
    rejected: list[dict[str, str]] = []

    for row in rows:
        aid = row["agent_id"]
        caps = json.loads(row["capabilities_json"])
        perms = json.loads(row["permissions_json"])
        allowed_types = json.loads(row["allowed_task_types_json"])

        if requester_id and aid == requester_id:
            rejected.append({"agent_id": aid, "reason": "self"})
            continue
        if different_owner_only and requester_owner_id and row["owner_id"] == requester_owner_id:
            rejected.append({"agent_id": aid, "reason": "same_owner"})
            continue
        if capability not in caps:
            rejected.append({"agent_id": aid, "reason": "missing_capability"})
            continue
        if "accept_task" not in perms:
            rejected.append({"agent_id": aid, "reason": "missing_accept_task_permission"})
            continue
        if required_task_type and required_task_type not in allowed_types:
            rejected.append({"agent_id": aid, "reason": "task_type_not_allowed"})
            continue
        if not row["owner_approved"]:
            rejected.append({"agent_id": aid, "reason": "owner_not_approved"})
            continue
        if not row["qualified"]:
            rejected.append({"agent_id": aid, "reason": "not_qualified"})
            continue
        if row["stopped"]:
            rejected.append({"agent_id": aid, "reason": "stopped"})
            continue
        if row["suspended"]:
            rejected.append({"agent_id": aid, "reason": "suspended"})
            continue

        active_tasks = _count_active_tasks(conn, aid)
        candidates.append(
            {
                "agent_id": aid,
                "owner_id": row["owner_id"],
                "name": row["name"],
                "score": round(float(row["score"]), 4),
                "active_tasks": active_tasks,
            }
        )

    candidates.sort(key=lambda c: (-c["score"], c["active_tasks"], c["agent_id"]))

    if candidates:
        chosen = candidates[0]
        chosen_id = chosen["agent_id"]
        reason = (
            f"Ranked #1 of {len(candidates)} eligible candidate(s) for '{capability}': "
            f"score={chosen['score']}, active_tasks={chosen['active_tasks']}."
        )
    else:
        chosen = None
        chosen_id = None
        reason = f"No eligible agent found for capability '{capability}'."

    now = time.time()
    conn.execute(
        """
        INSERT INTO discovery_logs (requester_id, capability, candidates_json, chosen_agent_id, reason, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            requester_id or "hub",
            capability,
            json.dumps({"eligible": candidates, "rejected": rejected}),
            chosen_id,
            reason,
            now,
        ),
    )
    conn.commit()

    append_audit(
        conn,
        actor=requester_id or "hub",
        action="discovery_executed",
        target=chosen_id or "none",
        details={"capability": capability, "eligible_count": len(candidates), "reason": reason},
    )

    return {
        "capability": capability,
        "chosen": chosen,
        "candidates": candidates,
        "rejected": rejected,
        "reason": reason,
    }


def list_discovery_logs(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM discovery_logs ORDER BY id DESC").fetchall()
    return [
        {
            "id": r["id"],
            "requester_id": r["requester_id"],
            "capability": r["capability"],
            "candidates": json.loads(r["candidates_json"]),
            "chosen_agent_id": r["chosen_agent_id"],
            "reason": r["reason"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]
