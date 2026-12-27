"""Detector agent: analyzes structured log records for attacks and delegates to a Reporter.

Log contents are treated strictly as untrusted data (prompt-injection strings inside
URLs or usernames are never interpreted as instructions).
"""

import time
from collections import defaultdict
from datetime import datetime
from typing import Any

from agentnet.agents.base import HubClient
from agentnet.config import ATTACK_RULES

_SQLI_PATTERNS = ("union select", "or 1=1", "' --", "union%20select", "or%201=1", "'%20--")
_TRAVERSAL_PATTERNS = ("../", "%2e%2e/")


def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _window_evidence(
    items: list[tuple[datetime, str]],
    min_count: int,
    window_seconds: int,
) -> list[str] | None:
    if len(items) < min_count:
        return None
    items_sorted = sorted(items, key=lambda x: x[0])
    for i in range(len(items_sorted)):
        window_end = items_sorted[i][0].timestamp() + window_seconds
        cluster = [lid for t, lid in items_sorted[i:] if t.timestamp() <= window_end]
        if len(cluster) >= min_count:
            return cluster
    return None


def detect_attacks(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Detect all 4 attack types using ATTACK_RULES from config."""
    ssh_fails: dict[str, list[tuple[datetime, str]]] = defaultdict(list)
    fw_blocks: dict[str, list[tuple[datetime, int, str]]] = defaultdict(list)
    sqli_hits: dict[str, list[str]] = defaultdict(list)
    trav_hits: dict[str, list[str]] = defaultdict(list)

    for rec in records:
        ip = rec.get("source_ip")
        lid = rec.get("line_id")
        if not ip or not lid:
            continue
        etype = rec.get("event_type")
        if etype == "ssh" and rec.get("status") == "FAILED":
            ssh_fails[ip].append((_parse_ts(rec["timestamp"]), lid))
        elif etype == "fw_block":
            fw_blocks[ip].append((_parse_ts(rec["timestamp"]), int(rec["dport"]), lid))
        elif etype == "http":
            path = str(rec.get("path", "")).lower()
            if any(p in path for p in _SQLI_PATTERNS):
                sqli_hits[ip].append(lid)
            if any(p in path for p in _TRAVERSAL_PATTERNS):
                trav_hits[ip].append(lid)

    findings: list[dict[str, Any]] = []

    rule_ssh = ATTACK_RULES["ssh_brute_force"]
    for ip, items in sorted(ssh_fails.items()):
        ev = _window_evidence(items, rule_ssh["min_failed_logins"], rule_ssh["window_seconds"])
        if ev:
            findings.append({"attack_type": "ssh_brute_force", "source_ip": ip, "evidence_line_ids": ev})

    rule_ps = ATTACK_RULES["port_scan"]
    for ip, items in sorted(fw_blocks.items()):
        items_sorted = sorted(items, key=lambda x: x[0])
        for i in range(len(items_sorted)):
            window_end = items_sorted[i][0].timestamp() + rule_ps["window_seconds"]
            cluster = [x for x in items_sorted[i:] if x[0].timestamp() <= window_end]
            distinct_ports = {x[1] for x in cluster}
            if len(distinct_ports) >= rule_ps["min_distinct_ports"]:
                findings.append(
                    {
                        "attack_type": "port_scan",
                        "source_ip": ip,
                        "evidence_line_ids": [x[2] for x in cluster],
                    }
                )
                break

    for ip, ev in sorted(sqli_hits.items()):
        findings.append({"attack_type": "sql_injection", "source_ip": ip, "evidence_line_ids": ev})

    for ip, ev in sorted(trav_hits.items()):
        findings.append({"attack_type": "path_traversal", "source_ip": ip, "evidence_line_ids": ev})

    return {"findings": findings}


def run_detector_once(client: HubClient, task: dict[str, Any]) -> dict[str, Any]:
    """Complete one detect task, submit to Hub, then discover and delegate to a Reporter."""
    result = detect_attacks(task["payload"]["records"])
    submitted = client.submit_task(task["task_id"], result)

    # Discover a Reporter from a different owner (no human chooses!)
    disc = client.discover(capability="report", different_owner_only=True)
    if not disc.get("chosen"):
        raise RuntimeError(f"Detector could not find an eligible Reporter: {disc.get('reason')}")
    reporter_id = disc["chosen"]["agent_id"]

    delegated = client.delegate_task(
        stage="report",
        task_type="generate_report",
        assignee_id=reporter_id,
        payload={"findings": result["findings"]},
        job_id=task["job_id"],
    )
    return {"submitted": submitted, "discovery": disc, "delegated": delegated}


def run_detector_worker(client: HubClient, poll_interval: float = 0.25) -> None:
    """Separate-process worker loop polling the Hub inbox over HTTP."""
    while True:
        try:
            inbox = client.poll_inbox()
            for task in inbox:
                if task["stage"] == "detect":
                    run_detector_once(client, task)
        except Exception:
            pass
        time.sleep(poll_interval)
