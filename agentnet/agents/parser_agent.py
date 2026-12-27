"""Parser agent: converts raw log lines into structured records and delegates to a Detector."""

import time
from typing import Any

from agentnet.agents.base import HubClient
from agentnet.hub.validator import parse_single_line


def parse_log_lines(raw_lines: list[dict[str, str]]) -> dict[str, Any]:
    """Parse every raw log line deterministically into structured records."""
    records = [parse_single_line(line["line_id"], line["text"]) for line in raw_lines]
    return {"records": records}


def run_parser_once(client: HubClient, task: dict[str, Any]) -> dict[str, Any]:
    """Complete one parse task, submit to Hub, then discover and delegate to a Detector."""
    result = parse_log_lines(task["payload"]["raw_lines"])
    submitted = client.submit_task(task["task_id"], result)

    # Discover a Detector from a different owner (no human chooses!)
    disc = client.discover(capability="detect", different_owner_only=True)
    if not disc.get("chosen"):
        raise RuntimeError(f"Parser could not find an eligible Detector: {disc.get('reason')}")
    detector_id = disc["chosen"]["agent_id"]

    delegated = client.delegate_task(
        stage="detect",
        task_type="detect_attacks",
        assignee_id=detector_id,
        payload={"records": result["records"]},
        job_id=task["job_id"],
    )
    return {"submitted": submitted, "discovery": disc, "delegated": delegated}


def run_parser_worker(client: HubClient, poll_interval: float = 0.25) -> None:
    """Separate-process worker loop polling the Hub inbox over HTTP."""
    while True:
        try:
            inbox = client.poll_inbox()
            for task in inbox:
                if task["stage"] == "parse":
                    run_parser_once(client, task)
        except Exception:
            pass
        time.sleep(poll_interval)
