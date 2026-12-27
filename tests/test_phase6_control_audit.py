"""Phase 6 tests: human control (stop/stop-all/cancel), dashboard XSS escaping, audit chain tamper detection."""

import json
import time

from fastapi.testclient import TestClient

from agentnet.agents.parser_agent import parse_log_lines
from agentnet.common.crypto import (
    canonical_json,
    generate_keypair,
    owner_registration_payload,
    sign_bytes,
    sign_request_headers,
)
from agentnet.hub.app import create_app
from agentnet.hub.audit import verify_audit_chain


def _signed(client: TestClient, aid: str, priv: str, method: str, path: str, payload=None):
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload is not None else b""
    hdrs = sign_request_headers(aid, priv, method, path, body)
    if payload is not None:
        hdrs["Content-Type"] = "application/json"
    return client.request(method, path, content=body, headers=hdrs)


def _setup_agent(client: TestClient, admin_token: str, owner_name: str, agent_name: str, cap: str):
    op, opu = generate_keypair()
    ts = str(int(time.time()))
    oid = client.post(
        "/owners/register",
        json={"name": owner_name, "public_key": opu, "timestamp": ts, "owner_signature": sign_bytes(op, owner_registration_payload(owner_name, opu, ts))},
    ).json()["owner_id"]
    client.post(f"/admin/owners/{oid}/approve", headers={"X-Admin-Token": admin_token})
    ap, apu = generate_keypair()
    card = {
        "owner_id": oid,
        "agent_public_key": apu,
        "name": agent_name,
        "capabilities": [cap],
        "permissions": ["accept_task", "delegate"],
        "allowed_task_types": ["parse_logs", "detect_attacks"],
    }
    cb = canonical_json(card)
    aid = client.post(
        "/agents/register",
        json={"card": card, "owner_signature": sign_bytes(op, cb), "agent_signature": sign_bytes(ap, cb)},
    ).json()["agent_id"]
    q = _signed(client, aid, ap, "POST", "/qualification/request", {}).json()
    _signed(client, aid, ap, "POST", "/qualification/submit", {"task_id": q["task_id"], "answer": {"source_ip": "192.0.2.44", "failed_count": 5}})
    return aid, ap


def test_stop_in_flight_agent_and_stop_all_and_cancel_job(tmp_path):
    adm = "adm-p6"
    app = create_app(db_path=tmp_path / "p6.db", admin_token=adm)
    client = TestClient(app)

    p_id, p_priv = _setup_agent(client, adm, "OwnerP", "Parser-1", "parse")
    d_id, d_priv = _setup_agent(client, adm, "OwnerD", "Detector-1", "detect")

    # Post job -> Parser has an in-flight task
    job = client.post("/admin/jobs?seed=42", headers={"X-Admin-Token": adm}).json()
    job_id = job["job_id"]
    p_task = _signed(client, p_id, p_priv, "GET", f"/agents/{p_id}/inbox").json()[0]
    parsed = parse_log_lines(p_task["payload"]["raw_lines"])

    # Admin stops Parser WHILE task is in-flight
    assert client.post(f"/admin/agents/{p_id}/stop", headers={"X-Admin-Token": adm}).status_code == 200
    sub_blocked = _signed(client, p_id, p_priv, "POST", f"/tasks/{p_task['task_id']}/submit", {"result": parsed})
    assert sub_blocked.status_code == 403
    assert "stopped" in sub_blocked.json()["detail"].lower()

    # Cancel job -> task marked cancelled
    c_resp = client.post(f"/admin/jobs/{job_id}/cancel", headers={"X-Admin-Token": adm})
    assert c_resp.status_code == 200
    assert c_resp.json()["status"] == "cancelled"
    assert c_resp.json()["cancelled_tasks"] == 1

    # Resume Parser, then STOP ALL stops both agents
    assert client.post(f"/admin/agents/{p_id}/resume", headers={"X-Admin-Token": adm}).status_code == 200
    sa = client.post("/admin/stop-all", headers={"X-Admin-Token": adm})
    assert sa.status_code == 200
    assert sa.json()["newly_stopped"] == 2
    assert _signed(client, d_id, d_priv, "GET", f"/agents/{d_id}/inbox").status_code == 403


def test_dashboard_served_and_admin_endpoints_require_token(tmp_path):
    adm = "adm-p6"
    app = create_app(db_path=tmp_path / "p6_ui.db", admin_token=adm)
    client = TestClient(app)

    page = client.get("/")
    assert page.status_code == 200
    assert "escapeHtml" in page.text
    assert "STOP ALL AGENTS" in page.text

    # Wrong/missing admin token rejected
    assert client.get("/admin/timeline").status_code == 403
    assert client.get("/admin/timeline", headers={"X-Admin-Token": "wrong"}).status_code == 403
    assert client.get("/admin/timeline", headers={"X-Admin-Token": adm}).status_code == 200


def test_audit_chain_detects_tampering(tmp_path):
    adm = "adm-p6"
    app = create_app(db_path=tmp_path / "p6_audit.db", admin_token=adm)
    client = TestClient(app)
    _setup_agent(client, adm, "OwnerA", "AgentA", "parse")

    ok, checked, msg = verify_audit_chain(app.state.conn)
    assert ok is True
    assert checked >= 3
    assert msg == "OK"

    # Directly tamper with one audit row in SQLite
    app.state.conn.execute("UPDATE audit_log SET action = 'tampered_action' WHERE id = 1")
    app.state.conn.commit()

    ok2, _, msg2 = verify_audit_chain(app.state.conn)
    assert ok2 is False
    assert "tampering" in msg2.lower() or "mismatch" in msg2.lower()
