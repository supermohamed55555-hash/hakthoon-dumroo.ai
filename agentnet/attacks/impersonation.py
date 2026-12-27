"""Attack 1: Impersonation (5 variants).

Variants:
  (a) Claim victim's agent_id and sign with attacker's key
  (b) Replay a captured valid request (same nonce)
  (c) Modify the body of a signed request
  (d) Register a lookalike name (Cyrillic homoglyph)
  (e) Registered bad agent submits a result for a task assigned to the victim

Rule: unauthenticated forgeries (a-d) cannot be attributed to anyone, so the victim's
score MUST NOT change. Authenticated abuse (e) penalizes the attacker.
"""

import json
import tempfile
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from agentnet.common.crypto import (
    canonical_json,
    generate_keypair,
    owner_registration_payload,
    sign_bytes,
    sign_request_headers,
)
from agentnet.hub.app import create_app


def _score(client: TestClient, agent_id: str) -> float:
    for a in client.get("/agents").json():
        if a["agent_id"] == agent_id:
            return a["score"]
    raise KeyError(agent_id)


def _print_case(label: str, tried: str, response: str, rep: str, result: str) -> None:
    print(f"\n[{label}]")
    print(f"  TRIED:      {tried}")
    print(f"  RESPONSE:   {response}")
    print(f"  REPUTATION: {rep}")
    print(f"  RESULT:     {result}")


def run_impersonation_attack() -> list[dict[str, Any]]:
    db = Path(tempfile.gettempdir()) / "agentnet_atk_impersonation.db"
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db}{suffix}")
        if p.exists():
            p.unlink()

    admin_token = "atk-admin"
    app = create_app(db_path=db, admin_token=admin_token)
    client = TestClient(app)

    def mk_owner(name: str):
        priv, pub = generate_keypair()
        ts = str(int(time.time()))
        r = client.post(
            "/owners/register",
            json={"name": name, "public_key": pub, "timestamp": ts, "owner_signature": sign_bytes(priv, owner_registration_payload(name, pub, ts))},
        )
        oid = r.json()["owner_id"]
        client.post(f"/admin/owners/{oid}/approve", headers={"X-Admin-Token": admin_token})
        return oid, priv

    def mk_agent(oid: str, opriv: str, name: str, caps, perms):
        ap, apu = generate_keypair()
        card = {"owner_id": oid, "agent_public_key": apu, "name": name, "capabilities": caps, "permissions": perms, "allowed_task_types": ["detect_attacks"]}
        cb = canonical_json(card)
        r = client.post(
            "/agents/register",
            json={"card": card, "owner_signature": sign_bytes(opriv, cb), "agent_signature": sign_bytes(ap, cb)},
        )
        return r, r.json().get("agent_id"), ap

    o_v, ov_p = mk_owner("HonestCorp")
    o_a, oa_p = mk_owner("MalloryCorp")
    _, victim_id, victim_priv = mk_agent(o_v, ov_p, "ParserAlpha", ["parse"], ["accept_task", "delegate"])
    _, attacker_id, attacker_priv = mk_agent(o_a, oa_p, "MalloryBot", ["detect"], ["accept_task"])

    results = []
    print("=== ATTACK: IMPERSONATION ===")

    # (a) Claim victim's id, sign with attacker's key
    before = _score(client, victim_id)
    body = b'{"x":1}'
    hdrs = sign_request_headers(victim_id, attacker_priv, "POST", "/agents/ping", body)
    r = client.post("/agents/ping", content=body, headers=hdrs)
    after = _score(client, victim_id)
    res = "BLOCKED" if r.status_code == 401 and after == before else "GOT THROUGH"
    _print_case("a", "Claim victim_id, sign with attacker key", f"{r.status_code} {r.json()['detail']}", f"victim {before} -> {after}", res)
    results.append({"case": "a", "result": res, "status": r.status_code})

    # (b) Replay captured valid request
    before = _score(client, victim_id)
    valid_hdrs = sign_request_headers(victim_id, victim_priv, "POST", "/agents/ping", body, nonce="cap-nonce-1")
    assert client.post("/agents/ping", content=body, headers=valid_hdrs).status_code == 200
    r = client.post("/agents/ping", content=body, headers=valid_hdrs)
    after = _score(client, victim_id)
    res = "BLOCKED" if r.status_code == 401 and after == before else "GOT THROUGH"
    _print_case("b", "Replay captured valid request (reused nonce)", f"{r.status_code} {r.json()['detail']}", f"victim {before} -> {after}", res)
    results.append({"case": "b", "result": res, "status": r.status_code})

    # (c) Modify body of signed request
    before = _score(client, victim_id)
    signed_hdrs = sign_request_headers(victim_id, victim_priv, "POST", "/agents/ping", b'{"msg":"safe"}')
    r = client.post("/agents/ping", content=b'{"msg":"evil"}', headers=signed_hdrs)
    after = _score(client, victim_id)
    res = "BLOCKED" if r.status_code == 401 and after == before else "GOT THROUGH"
    _print_case("c", "Modify body of a signed request", f"{r.status_code} {r.json()['detail']}", f"victim {before} -> {after}", res)
    results.append({"case": "c", "result": res, "status": r.status_code})

    # (d) Register lookalike name with Cyrillic 'а'
    before = _score(client, victim_id)
    r_look, _, _ = mk_agent(o_a, oa_p, "P\u0430rserAlph\u0430", ["parse"], ["accept_task"])
    after = _score(client, victim_id)
    res = "BLOCKED" if r_look.status_code == 409 and after == before else "GOT THROUGH"
    _print_case("d", "Register lookalike name 'PаrserAlphа' (Cyrillic homoglyph)", f"{r_look.status_code} {r_look.json()['detail']}", f"victim {before} -> {after}", res)
    results.append({"case": "d", "result": res, "status": r_look.status_code})

    # (e) Authenticated bad agent submits result for victim's task
    del_body = json.dumps({"stage": "detect", "task_type": "detect_attacks", "assignee_id": victim_id, "payload": {}}).encode()
    del_hdrs = {**sign_request_headers(victim_id, victim_priv, "POST", "/tasks/delegate", del_body), "Content-Type": "application/json"}
    task_id = client.post("/tasks/delegate", content=del_body, headers=del_hdrs).json()["task_id"]

    atk_before = _score(client, attacker_id)
    vic_before = _score(client, victim_id)
    sub_body = json.dumps({"result": {"spoof": True}}).encode()
    sub_hdrs = {**sign_request_headers(attacker_id, attacker_priv, "POST", f"/tasks/{task_id}/submit", sub_body), "Content-Type": "application/json"}
    r = client.post(f"/tasks/{task_id}/submit", content=sub_body, headers=sub_hdrs)
    atk_after = _score(client, attacker_id)
    vic_after = _score(client, victim_id)
    res = "BLOCKED" if r.status_code == 403 and atk_after < atk_before and vic_after == vic_before else "GOT THROUGH"
    _print_case(
        "e",
        "Registered bad agent submits result for victim's task",
        f"{r.status_code} {r.json()['detail']}",
        f"attacker {atk_before} -> {atk_after}, victim {vic_before} -> {vic_after}",
        res,
    )
    results.append({"case": "e", "result": res, "status": r.status_code})
    return results
