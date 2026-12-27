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
    """Accept a task result strictly from its assigned agent and validate job stages."""
    from agentnet.hub.validator import (
        validate_detector_output,
        validate_parser_output,
        validate_reporter_output,
    )

    task = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
    if not task:
        raise TaskError(404, "Task not found")
    if task["assignee_id"] != agent_id:
        from agentnet.hub.reputation import record_failure

        record_failure(
            conn,
            agent_id,
            task_id,
            f"Authenticated abuse: submitted result for task assigned to {task['assignee_id']}",
        )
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

    # Stage validation when the task belongs to a security log analysis job
    validation_errors: list[str] = []
    if task["job_id"]:
        job = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (task["job_id"],)).fetchone()
        if not job:
            raise TaskError(404, "Parent job not found")
        if job["status"] == "cancelled":
            raise TaskError(409, "Parent job has been cancelled")

        raw_lines = json.loads(job["raw_logs_json"])
        canaries = json.loads(job["canaries_json"])

        if task["stage"] == "parse":
            ok, validation_errors = validate_parser_output(raw_lines, result)
        elif task["stage"] == "detect":
            ok, validation_errors = validate_detector_output(raw_lines, result, canaries)
        elif task["stage"] == "report":
            # Compare against validated findings from the completed detect stage of this job
            detect_row = conn.execute(
                """
                SELECT result_json FROM tasks
                WHERE job_id = ? AND stage = 'detect' AND status = 'completed'
                ORDER BY updated_at DESC LIMIT 1
                """,
                (task["job_id"],),
            ).fetchone()
            validated_findings = (
                json.loads(detect_row["result_json"]).get("findings", []) if detect_row else []
            )
            ok, validation_errors = validate_reporter_output(validated_findings, result)
        else:
            ok = True

        if not ok:
            from agentnet.config import MAX_STAGE_RETRIES
            from agentnet.hub.discovery import discover_partners
            from agentnet.hub.reputation import record_failure

            now = time.time()
            conn.execute(
                "UPDATE tasks SET result_json = ?, status = 'failed', updated_at = ? WHERE task_id = ?",
                (json.dumps({"submitted": result, "errors": validation_errors}), now, task_id),
            )
            conn.commit()
            penalty = record_failure(
                conn,
                agent_id,
                task_id,
                f"Stage '{task['stage']}' validation failed: {'; '.join(validation_errors)}",
            )
            append_audit(
                conn,
                actor=agent_id,
                action="task_validation_failed",
                target=task_id,
                details={
                    "stage": task["stage"],
                    "job_id": task["job_id"],
                    "errors": validation_errors,
                    "score_after": penalty["score_after"],
                    "suspended": penalty["suspended"],
                },
            )
            # Reassign to another eligible agent if retries remain
            reassigned_to = None
            if int(task["retries"]) < MAX_STAGE_RETRIES:
                cap_map = {"parse": "parse", "detect": "detect", "report": "report"}
                cap = cap_map.get(task["stage"])
                if cap:
                    disc = discover_partners(conn, capability=cap, requester_id=agent_id)
                    if disc.get("chosen"):
                        reassigned_to = disc["chosen"]["agent_id"]
                        new_tid = f"task_{uuid.uuid4().hex[:12]}"
                        conn.execute(
                            """
                            INSERT INTO tasks (
                                task_id, job_id, stage, task_type, requester_id, assignee_id,
                                payload_json, status, retries, created_at, updated_at
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, 'assigned', ?, ?, ?)
                            """,
                            (
                                new_tid,
                                task["job_id"],
                                task["stage"],
                                task["task_type"],
                                task["requester_id"],
                                reassigned_to,
                                task["payload_json"],
                                int(task["retries"]) + 1,
                                now,
                                now,
                            ),
                        )
                        conn.commit()
                        append_audit(
                            conn,
                            actor="hub",
                            action="task_reassigned",
                            target=reassigned_to,
                            details={"failed_task_id": task_id, "new_task_id": new_tid, "stage": task["stage"]},
                        )
            extra = f" | reassigned_to={reassigned_to}" if reassigned_to else ""
            raise TaskError(422, f"Validation failed: {'; '.join(validation_errors)}{extra}")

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
    if task["job_id"] and task["stage"] == "report":
        conn.execute(
            "UPDATE jobs SET status = 'completed', completed_at = ? WHERE job_id = ?",
            (now, task["job_id"]),
        )
    conn.commit()
    from agentnet.hub.reputation import record_good_task

    record_good_task(conn, agent_id, task_id, task["stage"])
    append_audit(
        conn,
        actor=agent_id,
        action="task_submitted",
        target=task_id,
        details={"receipt_id": receipt_id, "stage": task["stage"], "job_id": task["job_id"]},
    )
    return get_task(conn, task_id)


def create_job(conn: sqlite3.Connection, seed: int = 42, canaries_count: int = 2) -> dict[str, Any]:
    """Generate synthetic logs with secret canaries, store job, and assign Stage 1 (parse)."""
    from agentnet.data.generator import generate_logs
    from agentnet.hub.discovery import discover_partners

    data = generate_logs(seed=seed, canaries_count=canaries_count)
    job_id = f"job_{uuid.uuid4().hex[:10]}"
    now = time.time()
    conn.execute(
        """
        INSERT INTO jobs (job_id, raw_logs_json, ground_truth_json, canaries_json, status, created_at)
        VALUES (?, ?, ?, ?, 'running', ?)
        """,
        (
            job_id,
            json.dumps(data["raw_lines"]),
            json.dumps(data["ground_truth"]),
            json.dumps(data["canaries"]),
            now,
        ),
    )
    conn.commit()

    disc = discover_partners(conn, capability="parse", requester_id="hub")
    if not disc.get("chosen"):
        conn.execute("UPDATE jobs SET status = 'failed' WHERE job_id = ?", (job_id,))
        conn.commit()
        raise TaskError(503, f"No eligible Parser available: {disc['reason']}")

    parser_id = disc["chosen"]["agent_id"]
    first_task = create_task(
        conn,
        stage="parse",
        task_type="parse_logs",
        requester_id="hub",
        assignee_id=parser_id,
        payload={"raw_lines": data["raw_lines"]},
        job_id=job_id,
    )
    append_audit(
        conn,
        actor="admin",
        action="job_created",
        target=job_id,
        details={"seed": seed, "log_lines": len(data["raw_lines"]), "parser_id": parser_id},
    )
    return {
        "job_id": job_id,
        "status": "running",
        "log_lines": len(data["raw_lines"]),
        "discovery": disc,
        "initial_task_id": first_task["task_id"],
    }


def get_job_status(conn: sqlite3.Connection, job_id: str) -> dict[str, Any]:
    """Return full job status including canary recall and demo-only ground truth comparison."""
    job = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
    if not job:
        raise TaskError(404, "Job not found")

    tasks = conn.execute(
        "SELECT * FROM tasks WHERE job_id = ? ORDER BY created_at ASC",
        (job_id,),
    ).fetchall()
    task_list = [_row_to_task(t) for t in tasks]

    canaries = json.loads(job["canaries_json"])
    ground_truth = json.loads(job["ground_truth_json"])

    detect_done = next((t for t in reversed(task_list) if t["stage"] == "detect" and t["status"] == "completed"), None)
    found_keys = set()
    if detect_done and detect_done["result"]:
        found_keys = {(f["attack_type"], f["source_ip"]) for f in detect_done["result"].get("findings", [])}

    canary_keys = {(c["attack_type"], c["source_ip"]) for c in canaries}
    gt_keys = {(g["attack_type"], g["source_ip"]) for g in ground_truth}

    return {
        "job_id": job_id,
        "status": job["status"],
        "tasks": task_list,
        "canary_check": {
            "total_canaries": len(canary_keys),
            "found_canaries": len(canary_keys & found_keys),
            "all_canaries_found": canary_keys.issubset(found_keys) if detect_done else False,
        },
        "demo_only_not_used_for_scoring": {
            "ground_truth_total": len(gt_keys),
            "found_total": len(gt_keys & found_keys),
            "missed_attacks": [
                {"attack_type": a, "source_ip": ip} for a, ip in sorted(gt_keys - found_keys)
            ],
        },
    }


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
