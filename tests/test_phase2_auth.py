"""Phase 2 tests: keypairs, registration proof-of-possession, signed requests, negative cases."""

import json
import time

import pytest
from fastapi.testclient import TestClient

from agentnet.common.crypto import (
    canonical_json,
    derive_id,
    generate_keypair,
    owner_registration_payload,
    sign_bytes,
    sign_request_headers,
)
from agentnet.config import MAX_CLOCK_SKEW_SECONDS
from agentnet.hub.app import create_app


@pytest.fixture()
def env(tmp_path):
    admin_token = "test-admin-token"
    app = create_app(db_path=tmp_path / "test.db", admin_token=admin_token)
    client = TestClient(app)
    return client, app, admin_token


def _register_owner(client: TestClient, name: str = "Alice"):
    priv, pub = generate_keypair()
    ts = str(int(time.time()))
    sig = sign_bytes(priv, owner_registration_payload(name, pub, ts))
    resp = client.post(
        "/owners/register",
        json={"name": name, "public_key": pub, "timestamp": ts, "owner_signature": sig},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["owner_id"], priv, pub


def _register_agent(
    client: TestClient,
    owner_id: str,
    owner_priv: str,
    name: str = "Parser-Alpha",
    capabilities=None,
    permissions=None,
    allowed_task_types=None,
):
    a_priv, a_pub = generate_keypair()
    card = {
        "owner_id": owner_id,
        "agent_public_key": a_pub,
        "name": name,
        "capabilities": capabilities or ["parse"],
        "permissions": permissions if permissions is not None else ["accept_task", "delegate"],
        "allowed_task_types": allowed_task_types or ["parse_logs"],
    }
    card_bytes = canonical_json(card)
    resp = client.post(
        "/agents/register",
        json={
            "card": card,
            "owner_signature": sign_bytes(owner_priv, card_bytes),
            "agent_signature": sign_bytes(a_priv, card_bytes),
        },
    )
    return resp, a_priv, a_pub


def test_owner_and_agent_registration_positive(env):
    client, app, admin_token = env
    owner_id, o_priv, _ = _register_owner(client, "Alice")

    # Approve owner with admin token
    approve = client.post(
        f"/admin/owners/{owner_id}/approve",
        headers={"X-Admin-Token": admin_token},
    )
    assert approve.status_code == 200
    assert approve.json()["approved"] is True

    # Register agent with valid signatures
    resp, a_priv, a_pub = _register_agent(client, owner_id, o_priv, name="Parser-1")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["agent_id"] == derive_id(a_pub, prefix="agent")
    assert data["score"] == 0.25

    # Valid signed POST request
    body = json.dumps({"msg": "hello"}).encode("utf-8")
    headers = sign_request_headers(data["agent_id"], a_priv, "POST", "/agents/ping", body)
    headers["Content-Type"] = "application/json"
    ping = client.post("/agents/ping", content=body, headers=headers)
    assert ping.status_code == 200
    assert ping.json()["agent_id"] == data["agent_id"]

    # Audit chain should be valid
    verify = client.get("/admin/audit/verify", headers={"X-Admin-Token": admin_token})
    assert verify.status_code == 200
    assert verify.json()["ok"] is True


def test_owner_registration_rejects_bad_proof_of_possession(env):
    client, _, _ = env
    _, pub = generate_keypair()
    wrong_priv, _ = generate_keypair()
    ts = str(int(time.time()))
    bad_sig = sign_bytes(wrong_priv, owner_registration_payload("Mallory", pub, ts))
    resp = client.post(
        "/owners/register",
        json={"name": "Mallory", "public_key": pub, "timestamp": ts, "owner_signature": bad_sig},
    )
    assert resp.status_code == 401


def test_agent_registration_rejects_bad_owner_or_agent_signature(env):
    client, _, _ = env
    owner_id, o_priv, _ = _register_owner(client, "Alice")
    wrong_priv, _ = generate_keypair()
    a_priv, a_pub = generate_keypair()
    card = {
        "owner_id": owner_id,
        "agent_public_key": a_pub,
        "name": "Agent-X",
        "capabilities": ["parse"],
        "permissions": ["accept_task"],
        "allowed_task_types": ["parse_logs"],
    }
    card_bytes = canonical_json(card)

    # Bad owner signature
    r1 = client.post(
        "/agents/register",
        json={
            "card": card,
            "owner_signature": sign_bytes(wrong_priv, card_bytes),
            "agent_signature": sign_bytes(a_priv, card_bytes),
        },
    )
    assert r1.status_code == 401

    # Bad agent proof of possession
    r2 = client.post(
        "/agents/register",
        json={
            "card": card,
            "owner_signature": sign_bytes(o_priv, card_bytes),
            "agent_signature": sign_bytes(wrong_priv, card_bytes),
        },
    )
    assert r2.status_code == 401


def test_lookalike_names_rejected(env):
    client, _, _ = env
    owner_id, o_priv, _ = _register_owner(client, "Alice")
    r_ok, _, _ = _register_agent(client, owner_id, o_priv, name="ParserAlpha")
    assert r_ok.status_code == 200

    # Different case + space
    r_case, _, _ = _register_agent(client, owner_id, o_priv, name="parser alpha")
    assert r_case.status_code == 409

    # Cyrillic homoglyph 'а' (\u0430) in place of Latin 'a'
    r_homo, _, _ = _register_agent(client, owner_id, o_priv, name="P\u0430rserAlph\u0430")
    assert r_homo.status_code == 409


def test_negative_bad_signature_and_victim_score_unchanged(env):
    client, _, _ = env
    owner_id, o_priv, _ = _register_owner(client, "Alice")
    r_ok, _, _ = _register_agent(client, owner_id, o_priv, name="Victim")
    victim_id = r_ok.json()["agent_id"]

    attacker_priv, _ = generate_keypair()
    body = b'{"x":1}'
    # Claim victim_id, sign with attacker's key
    headers = sign_request_headers(victim_id, attacker_priv, "POST", "/agents/ping", body)
    resp = client.post("/agents/ping", content=body, headers=headers)
    assert resp.status_code == 401

    # Victim score must NOT change (unauthenticated forgery cannot be attributed)
    agents = client.get("/agents").json()
    victim = next(a for a in agents if a["agent_id"] == victim_id)
    assert victim["score"] == 0.25


def test_negative_replayed_nonce(env):
    client, _, _ = env
    owner_id, o_priv, _ = _register_owner(client, "Alice")
    r_ok, a_priv, _ = _register_agent(client, owner_id, o_priv, name="ReplayTest")
    agent_id = r_ok.json()["agent_id"]

    body = b'{"msg":"once"}'
    headers = sign_request_headers(agent_id, a_priv, "POST", "/agents/ping", body, nonce="fixed-nonce-1")
    first = client.post("/agents/ping", content=body, headers=headers)
    assert first.status_code == 200

    second = client.post("/agents/ping", content=body, headers=headers)
    assert second.status_code == 401
    assert "replay" in second.json()["detail"].lower()


def test_negative_expired_timestamp(env):
    client, _, _ = env
    owner_id, o_priv, _ = _register_owner(client, "Alice")
    r_ok, a_priv, _ = _register_agent(client, owner_id, o_priv, name="OldClock")
    agent_id = r_ok.json()["agent_id"]

    old_ts = str(int(time.time()) - (MAX_CLOCK_SKEW_SECONDS + 10))
    body = b"{}"
    headers = sign_request_headers(agent_id, a_priv, "POST", "/agents/ping", body, timestamp=old_ts)
    resp = client.post("/agents/ping", content=body, headers=headers)
    assert resp.status_code == 401
    assert "expired" in resp.json()["detail"].lower()


def test_negative_modified_body(env):
    client, _, _ = env
    owner_id, o_priv, _ = _register_owner(client, "Alice")
    r_ok, a_priv, _ = _register_agent(client, owner_id, o_priv, name="TamperTest")
    agent_id = r_ok.json()["agent_id"]

    signed_body = b'{"amount":1}'
    tampered_body = b'{"amount":9999}'
    headers = sign_request_headers(agent_id, a_priv, "POST", "/agents/ping", signed_body)
    resp = client.post("/agents/ping", content=tampered_body, headers=headers)
    assert resp.status_code == 401


def test_negative_stopped_agent(env):
    client, _, admin_token = env
    owner_id, o_priv, _ = _register_owner(client, "Alice")
    r_ok, a_priv, _ = _register_agent(client, owner_id, o_priv, name="StopMe")
    agent_id = r_ok.json()["agent_id"]

    stop = client.post(f"/admin/agents/{agent_id}/stop", headers={"X-Admin-Token": admin_token})
    assert stop.status_code == 200

    body = b"{}"
    headers = sign_request_headers(agent_id, a_priv, "POST", "/agents/ping", body)
    resp = client.post("/agents/ping", content=body, headers=headers)
    assert resp.status_code == 403
    assert "stopped" in resp.json()["detail"].lower()


def test_negative_missing_permission(env):
    client, _, _ = env
    owner_id, o_priv, _ = _register_owner(client, "Alice")
    # Only has accept_task, NOT review
    r_ok, a_priv, _ = _register_agent(
        client, owner_id, o_priv, name="NoReview", permissions=["accept_task"]
    )
    agent_id = r_ok.json()["agent_id"]

    body = b"{}"
    headers = sign_request_headers(agent_id, a_priv, "POST", "/agents/review-check", body)
    resp = client.post("/agents/review-check", content=body, headers=headers)
    assert resp.status_code == 403
    assert "permission" in resp.json()["detail"].lower()
