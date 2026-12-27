"""Reputation engine for AgentNet.

Formula:
  base_score = (good + REPUTATION_PRIOR_GOOD) / (good + bad + REPUTATION_PRIOR_TOTAL)
  final_score = clamp(base_score + clamp(review_delta, -0.10, +0.10), 0.0, 1.0)

Newcomers start at 1/4 = 0.25.
Each failure/fraud event adds FAILURE_BAD_WEIGHT (3.0) to bad and increments failure_count.
An agent is suspended when final_score <= SUSPEND_SCORE_THRESHOLD (0.10)
AND failure_count >= SUSPEND_MIN_FAILURES (2).

Rejected reviews penalize the SENDER only (never the target).
"""

import sqlite3
import time
from typing import Any

from agentnet.config import (
    FAILURE_BAD_WEIGHT,
    GOOD_TASK_WEIGHT,
    MAX_REVIEW_ADJUSTMENT,
    MAX_REVIEWS_PER_OWNER_PAIR,
    REPUTATION_PRIOR_GOOD,
    REPUTATION_PRIOR_TOTAL,
    REVIEWER_SCORE_BASELINE,
    SUSPEND_MIN_FAILURES,
    SUSPEND_SCORE_THRESHOLD,
)
from agentnet.hub.audit import append_audit


def _clamp(val: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, val))


def compute_score(good_count: float, bad_count: float, review_delta: float) -> float:
    """Pure reputation formula — easy to unit test and explain live."""
    base = (good_count + REPUTATION_PRIOR_GOOD) / (good_count + bad_count + REPUTATION_PRIOR_TOTAL)
    clamped_rev = _clamp(review_delta, -MAX_REVIEW_ADJUSTMENT, MAX_REVIEW_ADJUSTMENT)
    return round(_clamp(base + clamped_rev, 0.0, 1.0), 4)


def _record_event(
    conn: sqlite3.Connection,
    agent_id: str,
    event_type: str,
    delta_good: float,
    delta_bad: float,
    delta_review: float,
    reason: str,
    task_id: str | None = None,
    count_as_failure: bool = False,
) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM agents WHERE agent_id = ?", (agent_id,)).fetchone()
    if not row:
        raise ValueError(f"Agent not found: {agent_id}")

    score_before = float(row["score"])
    new_good = float(row["good_count"]) + delta_good
    new_bad = float(row["bad_count"]) + delta_bad
    new_failures = int(row["failure_count"]) + (1 if count_as_failure else 0)
    new_review_delta = _clamp(
        float(row["review_delta"]) + delta_review,
        -MAX_REVIEW_ADJUSTMENT,
        MAX_REVIEW_ADJUSTMENT,
    )
    score_after = compute_score(new_good, new_bad, new_review_delta)

    suspended = int(row["suspended"])
    newly_suspended = False
    if score_after <= SUSPEND_SCORE_THRESHOLD and new_failures >= SUSPEND_MIN_FAILURES:
        if not suspended:
            newly_suspended = True
        suspended = 1

    now = time.time()
    conn.execute(
        """
        UPDATE agents
        SET good_count = ?, bad_count = ?, failure_count = ?,
            review_delta = ?, score = ?, suspended = ?
        WHERE agent_id = ?
        """,
        (new_good, new_bad, new_failures, new_review_delta, score_after, suspended, agent_id),
    )
    conn.execute(
        """
        INSERT INTO reputation_events (
            agent_id, event_type, delta_good, delta_bad, delta_review,
            score_before, score_after, reason, task_id, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            agent_id,
            event_type,
            delta_good,
            delta_bad,
            delta_review,
            score_before,
            score_after,
            reason,
            task_id,
            now,
        ),
    )
    conn.commit()

    append_audit(
        conn,
        actor="hub",
        action="reputation_updated",
        target=agent_id,
        details={
            "event_type": event_type,
            "score_before": round(score_before, 4),
            "score_after": score_after,
            "suspended": bool(suspended),
            "reason": reason,
        },
    )
    if newly_suspended:
        append_audit(
            conn,
            actor="hub",
            action="agent_suspended",
            target=agent_id,
            details={"score": score_after, "failures": new_failures},
        )

    return {
        "agent_id": agent_id,
        "event_type": event_type,
        "score_before": round(score_before, 4),
        "score_after": score_after,
        "failure_count": new_failures,
        "suspended": bool(suspended),
        "reason": reason,
    }


def record_good_task(conn: sqlite3.Connection, agent_id: str, task_id: str, stage: str) -> dict[str, Any]:
    return _record_event(
        conn,
        agent_id=agent_id,
        event_type="task_validated",
        delta_good=GOOD_TASK_WEIGHT,
        delta_bad=0.0,
        delta_review=0.0,
        reason=f"Completed and passed Hub validation for stage '{stage}'",
        task_id=task_id,
        count_as_failure=False,
    )


def record_failure(conn: sqlite3.Connection, agent_id: str, task_id: str | None, reason: str) -> dict[str, Any]:
    return _record_event(
        conn,
        agent_id=agent_id,
        event_type="failure_or_abuse",
        delta_good=0.0,
        delta_bad=FAILURE_BAD_WEIGHT,
        delta_review=0.0,
        reason=reason,
        task_id=task_id,
        count_as_failure=True,
    )


def _reject_review(
    conn: sqlite3.Connection,
    reviewer: sqlite3.Row,
    target_id: str,
    receipt_id: str | None,
    rating: float,
    reason: str,
    task_id: str | None = None,
) -> dict[str, Any]:
    """Log rejected review and penalize SENDER only (never target)."""
    target = conn.execute("SELECT owner_id FROM agents WHERE agent_id = ?", (target_id,)).fetchone()
    target_owner_id = target["owner_id"] if target else "unknown"
    now = time.time()
    # Avoid UNIQUE constraint error on duplicate receipt_id attempts by storing NULL for rejected duplicates
    safe_receipt = None
    conn.execute(
        """
        INSERT INTO reviews (
            task_id, receipt_id, reviewer_id, reviewer_owner_id,
            target_id, target_owner_id, rating, weight, accepted, reject_reason, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, 0.0, 0, ?, ?)
        """,
        (
            task_id,
            safe_receipt,
            reviewer["agent_id"],
            reviewer["owner_id"],
            target_id,
            target_owner_id,
            rating,
            reason,
            now,
        ),
    )
    conn.commit()
    penalty = record_failure(conn, reviewer["agent_id"], task_id, f"Rejected review: {reason}")
    append_audit(
        conn,
        actor=reviewer["agent_id"],
        action="review_rejected",
        target=target_id,
        details={"reason": reason, "receipt_id": receipt_id, "sender_penalty": penalty["score_after"]},
    )
    return {
        "accepted": False,
        "reason": reason,
        "sender_reputation": penalty,
    }


def submit_review(
    conn: sqlite3.Connection,
    reviewer_id: str,
    target_id: str,
    receipt_id: str | None,
    rating: float,
) -> dict[str, Any]:
    """Validate and apply a secondary peer review using strict anti-gaming rules."""
    if rating < 1.0 or rating > 5.0:
        raise ValueError("Rating must be between 1 and 5")

    reviewer = conn.execute(
        """
        SELECT a.*, o.approved AS owner_approved
        FROM agents a JOIN owners o ON o.owner_id = a.owner_id
        WHERE a.agent_id = ?
        """,
        (reviewer_id,),
    ).fetchone()
    if not reviewer:
        raise ValueError("Reviewer not found")

    if not reviewer["owner_approved"]:
        return _reject_review(conn, reviewer, target_id, receipt_id, rating, "unapproved_reviewer_owner")

    if not receipt_id:
        return _reject_review(conn, reviewer, target_id, receipt_id, rating, "missing_task_receipt")

    task = conn.execute("SELECT * FROM tasks WHERE receipt_id = ?", (receipt_id,)).fetchone()
    if not task or task["status"] != "completed":
        return _reject_review(conn, reviewer, target_id, receipt_id, rating, "invalid_or_uncompleted_receipt")

    if task["requester_id"] != reviewer_id:
        return _reject_review(
            conn, reviewer, target_id, receipt_id, rating, "reviewer_was_not_task_requester", task["task_id"]
        )

    if task["assignee_id"] != target_id:
        return _reject_review(
            conn, reviewer, target_id, receipt_id, rating, "target_was_not_task_assignee", task["task_id"]
        )

    target = conn.execute("SELECT * FROM agents WHERE agent_id = ?", (target_id,)).fetchone()
    if not target:
        return _reject_review(conn, reviewer, target_id, receipt_id, rating, "target_not_found", task["task_id"])

    if reviewer["owner_id"] == target["owner_id"]:
        return _reject_review(
            conn, reviewer, target_id, receipt_id, rating, "same_owner_review_forbidden", task["task_id"]
        )

    dup_receipt = conn.execute(
        "SELECT id FROM reviews WHERE receipt_id = ? AND accepted = 1", (receipt_id,)
    ).fetchone()
    if dup_receipt:
        return _reject_review(
            conn, reviewer, target_id, receipt_id, rating, "duplicate_review_for_receipt", task["task_id"]
        )

    pair_count_row = conn.execute(
        """
        SELECT COUNT(*) AS cnt FROM reviews
        WHERE reviewer_owner_id = ? AND target_id = ? AND accepted = 1
        """,
        (reviewer["owner_id"], target_id),
    ).fetchone()
    if pair_count_row and int(pair_count_row["cnt"]) >= MAX_REVIEWS_PER_OWNER_PAIR:
        return _reject_review(
            conn, reviewer, target_id, receipt_id, rating, "owner_pair_review_limit_reached", task["task_id"]
        )

    # Secondary weight: newcomers (0.25) have weight 0.0
    weight = max(0.0, float(reviewer["score"]) - REVIEWER_SCORE_BASELINE)
    normalized_rating = (rating - 3.0) / 2.0  # 1->-1.0, 3->0.0, 5->+1.0
    delta_review = round(weight * normalized_rating * 0.20, 4)

    now = time.time()
    conn.execute(
        """
        INSERT INTO reviews (
            task_id, receipt_id, reviewer_id, reviewer_owner_id,
            target_id, target_owner_id, rating, weight, accepted, reject_reason, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, NULL, ?)
        """,
        (
            task["task_id"],
            receipt_id,
            reviewer_id,
            reviewer["owner_id"],
            target_id,
            target["owner_id"],
            rating,
            weight,
            now,
        ),
    )
    conn.commit()

    rep_change = _record_event(
        conn,
        agent_id=target_id,
        event_type="peer_review",
        delta_good=0.0,
        delta_bad=0.0,
        delta_review=delta_review,
        reason=f"Accepted review (rating={rating}, weight={round(weight, 4)}) from {reviewer_id}",
        task_id=task["task_id"],
        count_as_failure=False,
    )
    return {
        "accepted": True,
        "weight": round(weight, 4),
        "delta_review": delta_review,
        "target_reputation": rep_change,
    }


def list_reputation_events(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM reputation_events ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]
