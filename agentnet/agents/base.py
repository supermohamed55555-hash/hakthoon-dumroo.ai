"""Reusable HTTP client base class for AgentNet agents.

Each agent holds only its own Ed25519 keypair and talks to the Hub over HTTP only.
"""

import json
import time
from typing import Any

import httpx

from agentnet.common.crypto import (
    canonical_json,
    derive_id,
    generate_keypair,
    owner_registration_payload,
    sign_bytes,
    sign_request_headers,
)


class HubClient:
    """Thin signed HTTP client used by separate-process agents."""

    def __init__(self, hub_url: str, agent_id: str, private_key: str):
        self.hub_url = hub_url.rstrip("/")
        self.agent_id = agent_id
        self.private_key = private_key

    def signed_request(
        self,
        method: str,
        path_with_query: str,
        json_body: dict[str, Any] | None = None,
    ) -> httpx.Response:
        body_bytes = (
            json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            if json_body is not None
            else b""
        )
        headers = sign_request_headers(
            agent_id=self.agent_id,
            private_key_b64=self.private_key,
            method=method,
            path_with_query=path_with_query,
            body_bytes=body_bytes,
        )
        if json_body is not None:
            headers["Content-Type"] = "application/json"
        with httpx.Client(base_url=self.hub_url, timeout=10.0) as client:
            return client.request(method, path_with_query, content=body_bytes, headers=headers)

    def poll_inbox(self) -> list[dict[str, Any]]:
        resp = self.signed_request("GET", f"/agents/{self.agent_id}/inbox")
        resp.raise_for_status()
        return resp.json()

    def discover(self, capability: str, different_owner_only: bool = True) -> dict[str, Any]:
        resp = self.signed_request(
            "POST",
            "/discover",
            {"capability": capability, "different_owner_only": different_owner_only},
        )
        resp.raise_for_status()
        return resp.json()

    def delegate_task(
        self,
        stage: str,
        task_type: str,
        assignee_id: str,
        payload: dict[str, Any],
        job_id: str | None = None,
    ) -> dict[str, Any]:
        resp = self.signed_request(
            "POST",
            "/tasks/delegate",
            {
                "stage": stage,
                "task_type": task_type,
                "assignee_id": assignee_id,
                "payload": payload,
                "job_id": job_id,
            },
        )
        resp.raise_for_status()
        return resp.json()

    def submit_task(self, task_id: str, result: dict[str, Any]) -> dict[str, Any]:
        resp = self.signed_request(
            "POST",
            f"/tasks/{task_id}/submit",
            {"result": result},
        )
        resp.raise_for_status()
        return resp.json()

    def qualify_auto(self) -> dict[str, Any]:
        """Request and solve the Hub qualification challenge."""
        req = self.signed_request("POST", "/qualification/request", {})
        req.raise_for_status()
        data = req.json()
        # Count failed SSH logins per source IP from the challenge lines
        counts: dict[str, int] = {}
        for line in data["payload"]["lines"]:
            if "SSH FAILED" in line and "src=" in line:
                ip = line.split("src=", 1)[1].split()[0]
                counts[ip] = counts.get(ip, 0) + 1
        top_ip, top_count = max(counts.items(), key=lambda kv: kv[1])
        sub = self.signed_request(
            "POST",
            "/qualification/submit",
            {
                "task_id": data["task_id"],
                "answer": {"source_ip": top_ip, "failed_count": top_count},
            },
        )
        sub.raise_for_status()
        return sub.json()


def create_and_register_owner(hub_url: str, name: str) -> tuple[str, str, str]:
    """Create a fresh Ed25519 owner keypair and register it with proof of possession."""
    priv, pub = generate_keypair()
    ts = str(int(time.time()))
    sig = sign_bytes(priv, owner_registration_payload(name, pub, ts))
    with httpx.Client(base_url=hub_url.rstrip("/"), timeout=10.0) as client:
        resp = client.post(
            "/owners/register",
            json={"name": name, "public_key": pub, "timestamp": ts, "owner_signature": sig},
        )
        resp.raise_for_status()
        return resp.json()["owner_id"], priv, pub


def create_and_register_agent(
    hub_url: str,
    owner_id: str,
    owner_priv: str,
    name: str,
    capabilities: list[str],
    permissions: list[str],
    allowed_task_types: list[str],
) -> HubClient:
    """Create an agent keypair, sign the agent card with both keys, and register it."""
    a_priv, a_pub = generate_keypair()
    card = {
        "owner_id": owner_id,
        "agent_public_key": a_pub,
        "name": name,
        "capabilities": capabilities,
        "permissions": permissions,
        "allowed_task_types": allowed_task_types,
    }
    card_bytes = canonical_json(card)
    with httpx.Client(base_url=hub_url.rstrip("/"), timeout=10.0) as client:
        resp = client.post(
            "/agents/register",
            json={
                "card": card,
                "owner_signature": sign_bytes(owner_priv, card_bytes),
                "agent_signature": sign_bytes(a_priv, card_bytes),
            },
        )
        resp.raise_for_status()
        agent_id = resp.json()["agent_id"]
    assert agent_id == derive_id(a_pub, prefix="agent")
    return HubClient(hub_url=hub_url, agent_id=agent_id, private_key=a_priv)
