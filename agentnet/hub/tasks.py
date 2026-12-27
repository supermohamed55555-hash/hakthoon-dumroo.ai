"""Task lifecycle, delegation, inbox polling, and qualification tasks."""

import json
import sqlite3
import time
import uuid
from typing import Any

from agentnet.hub.audit import append_audit

# Deterministic qualification challenge with a known answer
QUALIFICATION_LOGS = [
    "L1 2026-12-27T10:00:01Z SSH FAILED src=192.0.2.44 user=root",
    "L2 2026-12-27T10:00:10Z SSH FAILED src=192.0.2.44 user=admin",
    "L3 2026-12-27T10:00:20Z SSH FAILED src=192.0.2.44 user=root",
    "L4 2026-12-27T10:00:30Z SSH FAILED src=192.0.2.44 user=test",
    "L5 2026-12-27T10:00:40Z SSH FAILED src=192.0.2.44 user=root",
    "L6 2026-12-27T10:00:45Z HTTP GET /index.html 200 src=198.51.100.12",
]
QUALIFICATION_EXPECTED_IP = "192.0.2.44"
QUALIFICATION_EXPECTED_COUNT = 5


class TaskError(Exception):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def create_qualification_task(conn: sqlite3.Connection, agent_id: str) -> dict[str, Any]:
    """Create a small qualification task for a new agent."""
    task_id = f"qual_{uuid.uuid4().hex[:12]}"
    payload = {
        "instruction": "Count failed SSH logins for the brute-forcing IP and return {source_ip, failed_count}.",
        "lines": QUALIFICATION_LOGS,
    }
    now = time.time()
    conn.execute(
        """
        INSERT INTO tasks (
            task_id, job_id, stage, task_type, requester_id, assignee_id,
            payload_json, status, retries, created_at, updated_at
        )
        VALUES (?, NULL, 'qualification', 'qualification', 'hub', ?, ?, 'assigned', 0, ?, ?)
        """,
        (task_id, agent_id, json.dumps(payload), now, now),
    )
    conn.commit()
    append_audit(conn, actor="hub", action="qualification_issued", target=agent_id, details={"task_id": task_id})
    return {"task_id": task_id, "stage": "qualification", "payload": payload}


def submit_qualification(
    conn: sqlite3.Connection,
    agent_id: str,
    task_id: str,
    answer: dict[str, Any],
) -> dict[str, Any]:
    """Grade a qualification task submission and mark the agent qualified if correct."""
    task = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
    if not task or task["stage"] != "qualification":
        raise TaskError(404, "Qualification task not found")
    if task["assignee_id"] != agent_id:
        raise TaskError(403, "Task is assigned to a different agent")
    if task["status"] != "assigned":
        raise TaskError(409, f"Task is already {task['status']}")

    passed = (
        answer.get("source_ip") == QUALIFICATION_EXPECTED_IP
        and answer.get("failed_count") == QUALIFICATION_EXPECTED_COUNT
    )
    now = time.time()
    new_status = "completed" if passed else "failed"
    conn.execute(
        "UPDATE tasks SET result_json = ?, status = ?, updated_at = ? WHERE task_id = ?",
        (json.dumps(answer), new_status, now, task_id),
    )
    if passed:
        conn.execute("UPDATE agents SET qualified = 1 WHERE agent_id = ?", (agent_id,))
    conn.commit()

    append_audit(
        conn,
        actor=agent_id,
        action="qualification_passed" if passed else "qualification_failed",
        target=agent_id,
        details={"task_id": task_id, "passed": passed},
    )
    return {"task_id": task_id, "qualified": passed, "status": new_status}


def create_task(
    conn: sqlite3.Connection,
    stage: str,
    task_type: str,
    requester_id: str,
    assignee_id: str,
    payload: dict[str, Any],
    job_id: str | None = None,
) -> dict[str, Any]:
    """Create and assign a new task to an eligible agent."""
    assignee = conn.execute(
        """
        SELECT a.*, o.approved AS owner_approved
        FROM agents a JOIN owners o ON o.owner_id = a.owner_id
        WHERE a.agent_id = ?
        """,
        (assignee_id,),
    ).fetchone()
    if not assignee:
        raise TaskError(404, "Assignee agent not found")
    if assignee["stopped"]:
        raise TaskError(409, "Assignee agent is stopped")
    if assignee["suspended"]:
        raise TaskError(409, "Assignee agent is suspended")
    if not assignee["owner_approved"]:
        raise TaskError(403, "Assignee owner is not approved")

    task_id = f"task_{uuid.uuid4().hex[:12]}"
    now = time.time()
    conn.execute(
        """
        INSERT INTO tasks (
            task_id, job_id, stage, task_type, requester_id, assignee_id,
            payload_json, status, retries, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, 'assigned', 0, ?, ?)
        """,
        (task_id, job_id, stage, task_type, requester_id, assignee_id, json.dumps(payload), now, now),
    )
    conn.commit()
    append_audit(
        conn,
        actor=requester_id,
        action="task_delegated",
        target=assignee_id,
        details={"task_id": task_id, "stage": stage, "task_type": task_type, "job_id": job_id},
    )
    return get_task(conn, task_id)


def get_inbox(conn: sqlite3.Connection, agent_id: str) -> list[dict[str, Any]]:
    """Return currently assigned tasks for an agent."""
    rows = conn.execute(
        """
        SELECT * FROM tasks
        WHERE assignee_id = ? AND status = 'assigned'
        ORDER BY created_at ASC
        """,
        (agent_id,),
    ).fetchall()
    return [_row_to_task(r) for r in rows]


def submit_task_result(
    conn: sqlite3.Connection,
    task_id: str,
    agent_id: str,
    result: dict[str, Any],
) -> dict[str, Any]:
    """Accept a task result strictly from its assigned agent."""
    task = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
    if not task:
        raise TaskError(404, "Task not found")
    if task["assignee_id"] != agent_id:
        append_audit(
            conn,
            actor=agent_id,
            action="task_submit_wrong_assignee",
            target=task_id,
            details={"expected_assignee": task["assignee_id"]},
        )
        raise TaskError(403, "You are not the assigned agent for this task")
    if task["status"] != "assigned":
        raise TaskError(409, f"Task is not accepting submissions (status={task['status']})")

    receipt_id = f"rcpt_{uuid.uuid4().hex[:12]}"
    now = time.time()
    conn.execute(
        """
        UPDATE tasks
        SET result_json = ?, status = 'completed', receipt_id = ?, updated_at = ?
        WHERE task_id = ?
        """,
        (json.dumps(result), receipt_id, now, task_id),
    )
    conn.commit()
    append_audit(
        conn,
        actor=agent_id,
        action="task_submitted",
        target=task_id,
        details={"receipt_id": receipt_id, "stage": task["stage"]},
    )
    return get_task(conn, task_id)


def get_task(conn: sqlite3.Connection, task_id: str) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
    if not row:
        raise TaskError(404, "Task not found")
    return _row_to_task(row)


def _row_to_task(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "task_id": row["task_id"],
        "job_id": row["job_id"],
        "stage": row["stage"],
        "task_type": row["task_type"],
        "requester_id": row["requester_id"],
        "assignee_id": row["assignee_id"],
        "payload": json.loads(row["payload_json"]),
        "result": json.loads(row["result_json"]) if row["result_json"] else None,
        "status": row["status"],
        "retries": row["retries"],
        "receipt_id": row["receipt_id"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }
