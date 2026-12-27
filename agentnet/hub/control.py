"""Human control actions: stop/resume agents, stop all, cancel job, and dashboard queries."""

import json
import sqlite3
import time
from typing import Any

from agentnet.hub.audit import append_audit


class ControlError(Exception):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def stop_agent(conn: sqlite3.Connection, agent_id: str, actor: str = "admin") -> dict[str, Any]:
    row = conn.execute("SELECT agent_id FROM agents WHERE agent_id = ?", (agent_id,)).fetchone()
    if not row:
        raise ControlError(404, "Agent not found")
    conn.execute("UPDATE agents SET stopped = 1 WHERE agent_id = ?", (agent_id,))
    conn.commit()
    append_audit(conn, actor=actor, action="agent_stopped", target=agent_id, details={})
    return {"agent_id": agent_id, "stopped": True}


def resume_agent(conn: sqlite3.Connection, agent_id: str, actor: str = "admin") -> dict[str, Any]:
    row = conn.execute("SELECT agent_id FROM agents WHERE agent_id = ?", (agent_id,)).fetchone()
    if not row:
        raise ControlError(404, "Agent not found")
    conn.execute("UPDATE agents SET stopped = 0 WHERE agent_id = ?", (agent_id,))
    conn.commit()
    append_audit(conn, actor=actor, action="agent_resumed", target=agent_id, details={})
    return {"agent_id": agent_id, "stopped": False}


def stop_all_agents(conn: sqlite3.Connection, actor: str = "admin") -> dict[str, Any]:
    cur = conn.execute("UPDATE agents SET stopped = 1 WHERE stopped = 0")
    conn.commit()
    count = cur.rowcount
    append_audit(conn, actor=actor, action="all_agents_stopped", target="all", details={"count": count})
    return {"stopped_all": True, "newly_stopped": count}


def cancel_job(conn: sqlite3.Connection, job_id: str, actor: str = "admin") -> dict[str, Any]:
    job = conn.execute("SELECT job_id, status FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
    if not job:
        raise ControlError(404, "Job not found")
    now = time.time()
    conn.execute("UPDATE jobs SET status = 'cancelled', completed_at = ? WHERE job_id = ?", (now, job_id))
    cur = conn.execute(
        """
        UPDATE tasks SET status = 'cancelled', updated_at = ?
        WHERE job_id = ? AND status IN ('pending', 'assigned')
        """,
        (now, job_id),
    )
    conn.commit()
    append_audit(
        conn,
        actor=actor,
        action="job_cancelled",
        target=job_id,
        details={"cancelled_tasks": cur.rowcount},
    )
    return {"job_id": job_id, "status": "cancelled", "cancelled_tasks": cur.rowcount}


def list_owners(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT owner_id, name, approved, created_at FROM owners ORDER BY created_at ASC").fetchall()
    return [
        {
            "owner_id": r["owner_id"],
            "name": r["name"],
            "approved": bool(r["approved"]),
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def list_jobs(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT job_id, status, created_at, completed_at FROM jobs ORDER BY created_at DESC").fetchall()
    return [dict(r) for r in rows]


def get_timeline(conn: sqlite3.Connection, limit: int = 100) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT id, timestamp, actor, action, target, details_json, prev_hash, entry_hash FROM audit_log ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [
        {
            "id": r["id"],
            "timestamp": r["timestamp"],
            "actor": r["actor"],
            "action": r["action"],
            "target": r["target"],
            "details": json.loads(r["details_json"]),
            "entry_hash": r["entry_hash"][:12],
        }
        for r in rows
    ]
