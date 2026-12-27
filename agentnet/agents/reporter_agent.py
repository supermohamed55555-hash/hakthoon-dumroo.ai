"""Reporter agent: turns validated findings into JSON + concise Markdown report."""

import time
from typing import Any

from agentnet.agents.base import HubClient
from agentnet.llm.provider import get_llm_provider


def build_report(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Produce structured JSON and a Markdown report using the configured LLMProvider."""
    count = len(findings)
    if count >= 4:
        severity = "high"
    elif count >= 1:
        severity = "medium"
    else:
        severity = "low"

    llm = get_llm_provider()
    md = llm.generate_report_markdown(findings, severity)
    summary = f"Detected {count} validated security finding(s); overall severity: {severity}."
    recommendation = "Rate-limit/block offending IPs, enforce SSH keys, and harden HTTP input handling."

    return {
        "summary": summary,
        "severity": severity,
        "findings": findings,
        "markdown_report": md,
        "recommendation": recommendation,
    }


def run_reporter_once(client: HubClient, task: dict[str, Any]) -> dict[str, Any]:
    """Complete one report task and submit it to the Hub."""
    result = build_report(task["payload"]["findings"])
    return client.submit_task(task["task_id"], result)


def run_reporter_worker(client: HubClient, poll_interval: float = 0.25) -> None:
    """Separate-process worker loop polling the Hub inbox over HTTP."""
    while True:
        try:
            inbox = client.poll_inbox()
            for task in inbox:
                if task["stage"] == "report":
                    run_reporter_once(client, task)
        except Exception:
            pass
        time.sleep(poll_interval)
