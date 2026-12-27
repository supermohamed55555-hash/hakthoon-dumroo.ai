"""Phase 3 tests: qualification, discovery ranking/explanations, task states, inbox polling."""

import json
import time

import pytest
from fastapi.testclient import TestClient

from agentnet.common.crypto import (
    canonical_json,
    generate_keypair,
    owner_registration_payload,
    sign_bytes,
    sign_request_headers,
)
from agentnet.hub.app import create_app


@pytest.fixture()
def env(tmp_path):
    admin_token = "test-admin-token"
    app = create_app(db_path=tmp_path / "test_p3.db", admin_token=admin_token)
    client = TestClient(app)
    return client, app, admin_token


def _signed(client: TestClient, agent_id: str, priv: str, method: str, path: str, payload=None):
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload is not None else b""
    headers = sign_request_headers(agent_id, priv, method, path, body)
    if payload is not None:
        headers["Content-Type"] = "application/json"
    return client.request(method, path, content=body, headers=headers)


def _setup_owner(client: TestClient, admin_token: str, name: str, approve: bool = True):
    priv, pub = generate_keypair()
    ts = str(int(time.time()))
    sig = sign_bytes(priv, owner_registration_payload(name, pub, ts))
    r = client.post(
        "/owners/register",
        json={"name": name, "public_key": pub, "timestamp": ts, "owner_signature": sig},
    )
    assert r.status_code == 200
    owner_id = r.json()["owner_id"]
    if approve:
        a = client.post(f"/admin/owners/{owner_id}/approve", headers={"X-Admin-Token": admin_token})
        assert a.status_code == 200
    return owner_id, priv


def _setup_agent(
    client: TestClient,
    owner_id: str,
    owner_priv: str,
    name: str,
    capabilities=None,
    permissions=None,
    allowed_task_types=None,
    qualify: bool = False,
):
    a_priv, a_pub = generate_keypair()
    card = {
        "owner_id": owner_id,
        "agent_public_key": a_pub,
        "name": name,
        "capabilities": capabilities or ["detect"],
        "permissions": permissions if permissions is not None else ["accept_task", "delegate"],
        "allowed_task_types": allowed_task_types or ["detect_attacks"],
    }
    cb = canonical_json(card)
    r = client.post(
        "/agents/register",
        json={
            "card": card,
            "owner_signature": sign_bytes(owner_priv, cb),
            "agent_signature": sign_bytes(a_priv, cb),
        },
    )
    assert r.status_code == 200, r.text
    agent_id = r.json()["agent_id"]

    if qualify:
        qr = _signed(client, agent_id, a_priv, "POST", "/qualification/request", {})
        assert qr.status_code == 200
        q_task_id = qr.json()["task_id"]
        qs = _signed(
            client,
            agent_id,
            a_priv,
            "POST",
            "/qualification/submit",
            {"task_id": q_task_id, "answer": {"source_ip": "192.0.2.44", "failed_count": 5}},
        )
        assert qs.status_code == 200
        assert qs.json()["qualified"] is True

    return agent_id, a_priv


def test_discovery_excludes_unqualified_unapproved_stopped_and_self(env):
    client, app, admin_token = env
    o1, o1p = _setup_owner(client, admin_token, "OwnerOne", approve=True)
    o2, o2p = _setup_owner(client, admin_token, "OwnerTwo", approve=True)
    o3, o3p = _setup_owner(client, admin_token, "OwnerUnapproved", approve=False)
    o4, o4p = _setup_owner(client, admin_token, "OwnerFour", approve=True)

    requester_id, req_priv = _setup_agent(client, o1, o1p, "Requester", capabilities=["parse", "detect"], qualify=True)
    _setup_agent(client, o2, o2p, "Unqualified", capabilities=["detect"], qualify=False)
    _setup_agent(client, o3, o3p, "UnapprovedOwner", capabilities=["detect"], qualify=True)
    stopped_id, _ = _setup_agent(client, o4, o4p, "StoppedAgent", capabilities=["detect"], qualify=True)
    client.post(f"/admin/agents/{stopped_id}/stop", headers={"X-Admin-Token": admin_token})

    good_id, _ = _setup_agent(client, o4, o4p, "GoodDetector", capabilities=["detect"], qualify=True)

    resp = _signed(client, requester_id, req_priv, "POST", "/discover", {"capability": "detect"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["chosen"]["agent_id"] == good_id
    assert len(data["candidates"]) == 1
    assert "Ranked #1" in data["reason"]

    # Discovery log persisted with explanation
    logs = client.get("/admin/discovery-logs", headers={"X-Admin-Token": admin_token})
    assert logs.status_code == 200
    assert logs.json()[0]["chosen_agent_id"] == good_id


def test_discovery_ranks_by_score_then_active_tasks(env):
    client, app, admin_token = env
    o_req, o_req_p = _setup_owner(client, admin_token, "ReqOwner")
    o_a, o_a_p = _setup_owner(client, admin_token, "OwnerA")
    o_b, o_b_p = _setup_owner(client, admin_token, "OwnerB")

    req_id, req_priv = _setup_agent(client, o_req, o_req_p, "Parser", capabilities=["parse"], qualify=True)
    id_low, _ = _setup_agent(client, o_a, o_a_p, "DetLow", capabilities=["detect"], qualify=True)
    id_high, _ = _setup_agent(client, o_b, o_b_p, "DetHigh", capabilities=["detect"], qualify=True)

    # Boost DetHigh reputation directly in DB for ranking unit test
    app.state.conn.execute("UPDATE agents SET score = 0.75 WHERE agent_id = ?", (id_high,))
    app.state.conn.commit()

    r1 = _signed(client, req_id, req_priv, "POST", "/discover", {"capability": "detect"})
    assert r1.json()["chosen"]["agent_id"] == id_high

    # Equalize scores and assign 1 active task to id_high -> id_low should win
    app.state.conn.execute("UPDATE agents SET score = 0.50 WHERE agent_id IN (?, ?)", (id_low, id_high))
    app.state.conn.commit()
    d = _signed(
        client,
        req_id,
        req_priv,
        "POST",
        "/tasks/delegate",
        {"stage": "detect", "task_type": "detect_attacks", "assignee_id": id_high, "payload": {"x": 1}},
    )
    assert d.status_code == 200

    r2 = _signed(client, req_id, req_priv, "POST", "/discover", {"capability": "detect"})
    assert r2.json()["chosen"]["agent_id"] == id_low


def test_task_delegate_poll_submit_and_access_checks(env):
    client, _, admin_token = env
    o1, o1p = _setup_owner(client, admin_token, "Owner1")
    o2, o2p = _setup_owner(client, admin_token, "Owner2")
    o3, o3p = _setup_owner(client, admin_token, "Owner3")

    p_id, p_priv = _setup_agent(client, o1, o1p, "Parser", capabilities=["parse"], qualify=True)
    d_id, d_priv = _setup_agent(client, o2, o2p, "Detector", capabilities=["detect"], qualify=True)
    other_id, other_priv = _setup_agent(client, o3, o3p, "Other", capabilities=["detect"], qualify=True)

    # Parser delegates a task to Detector
    del_resp = _signed(
        client,
        p_id,
        p_priv,
        "POST",
        "/tasks/delegate",
        {
            "stage": "detect",
            "task_type": "detect_attacks",
            "assignee_id": d_id,
            "payload": {"records": [{"id": "L1"}]},
        },
    )
    assert del_resp.status_code == 200
    task_id = del_resp.json()["task_id"]

    # Other agent cannot read Detector's inbox
    snoop = _signed(client, other_id, other_priv, "GET", f"/agents/{d_id}/inbox")
    assert snoop.status_code == 403

    # Detector polls its inbox and sees the task
    inbox = _signed(client, d_id, d_priv, "GET", f"/agents/{d_id}/inbox")
    assert inbox.status_code == 200
    assert len(inbox.json()) == 1
    assert inbox.json()[0]["task_id"] == task_id

    # Other agent cannot submit a result for Detector's task
    spoof_sub = _signed(client, other_id, other_priv, "POST", f"/tasks/{task_id}/submit", {"result": {"fake": True}})
    assert spoof_sub.status_code == 403

    # Detector submits validly
    sub = _signed(client, d_id, d_priv, "POST", f"/tasks/{task_id}/submit", {"result": {"findings": []}})
    assert sub.status_code == 200
    assert sub.json()["status"] == "completed"
    assert sub.json()["receipt_id"].startswith("rcpt_")

    # Inbox is now empty
    inbox_after = _signed(client, d_id, d_priv, "GET", f"/agents/{d_id}/inbox")
    assert inbox_after.json() == []


def test_delegate_requires_delegate_permission(env):
    client, _, admin_token = env
    o1, o1p = _setup_owner(client, admin_token, "O1")
    o2, o2p = _setup_owner(client, admin_token, "O2")
    no_del_id, no_del_priv = _setup_agent(
        client, o1, o1p, "WorkerOnly", permissions=["accept_task"], qualify=True
    )
    target_id, _ = _setup_agent(client, o2, o2p, "Target", qualify=True)

    r = _signed(
        client,
        no_del_id,
        no_del_priv,
        "POST",
        "/tasks/delegate",
        {"stage": "detect", "task_type": "detect_attacks", "assignee_id": target_id, "payload": {}},
    )
    assert r.status_code == 403
    assert "delegate" in r.json()["detail"].lower()
