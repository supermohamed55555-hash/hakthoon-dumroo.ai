"""Attack 2: Fake Reviews (4 variants).

One bad owner creates 5 extra agents and tries:
  (a) Review without a completed task receipt
  (b) Review from the same owner
  (c) Create tasks among its own fake accounts to get receipts and review itself
  (d) Use an unapproved owner to submit a glowing review

Shows that the target's score does NOT rise and senders are penalized.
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


def run_fake_reviews_attack() -> list[dict[str, Any]]:
    db = Path(tempfile.gettempdir()) / "agentnet_atk_reviews.db"
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db}{suffix}")
        if p.exists():
            p.unlink()

    admin_token = "atk-admin"
    app = create_app(db_path=db, admin_token=admin_token)
    client = TestClient(app)

    def signed(aid: str, priv: str, method: str, path: str, payload: dict[str, Any]):
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        hdrs = {**sign_request_headers(aid, priv, method, path, body), "Content-Type": "application/json"}
        return client.request(method, path, content=body, headers=hdrs)

    def mk_owner(name: str, approve: bool = True):
        priv, pub = generate_keypair()
        ts = str(int(time.time()))
        r = client.post(
            "/owners/register",
            json={"name": name, "public_key": pub, "timestamp": ts, "owner_signature": sign_bytes(priv, owner_registration_payload(name, pub, ts))},
        )
        oid = r.json()["owner_id"]
        if approve:
            client.post(f"/admin/owners/{oid}/approve", headers={"X-Admin-Token": admin_token})
        return oid, priv

    def mk_agent(oid: str, opriv: str, name: str):
        ap, apu = generate_keypair()
        card = {
            "owner_id": oid,
            "agent_public_key": apu,
            "name": name,
            "capabilities": ["detect"],
            "permissions": ["accept_task", "delegate", "review"],
            "allowed_task_types": ["detect_attacks"],
        }
        cb = canonical_json(card)
        r = client.post(
            "/agents/register",
            json={"card": card, "owner_signature": sign_bytes(opriv, cb), "agent_signature": sign_bytes(ap, cb)},
        )
        return r.json()["agent_id"], ap

    bad_oid, bad_op = mk_owner("SybilFarmOwner", approve=True)
    unapp_oid, unapp_op = mk_owner("UnapprovedOwner", approve=False)
    honest_oid, honest_op = mk_owner("HonestOwner", approve=True)

    # One bad owner creates 5 sybil agents (plus 1 target)
    target_id, target_priv = mk_agent(bad_oid, bad_op, "SybilTarget")
    sybils = [mk_agent(bad_oid, bad_op, f"Sybil-{i}") for i in range(1, 6)]
    honest_id, _ = mk_agent(honest_oid, honest_op, "HonestTarget")
    unapp_id, unapp_priv = mk_agent(unapp_oid, unapp_op, "UnapprovedReviewer")

    results = []
    print("=== ATTACK: FAKE REVIEWS (1 bad owner, 5 extra sybil agents) ===")

    # (a) Review without a task receipt
    s1_id, s1_priv = sybils[0]
    t_before, s_before = _score(client, target_id), _score(client, s1_id)
    r = signed(s1_id, s1_priv, "POST", "/reviews", {"target_id": target_id, "receipt_id": None, "rating": 5}).json()
    t_after, s_after = _score(client, target_id), _score(client, s1_id)
    res = "BLOCKED" if (not r["accepted"] and t_after == t_before and s_after < s_before) else "GOT THROUGH"
    _print_case("a", "Sybil-1 submits 5-star review with NO task receipt", f"accepted={r['accepted']} reason={r['reason']}", f"target {t_before} -> {t_after}, sender {s_before} -> {s_after}", res)
    results.append({"case": "a", "result": res, "reason": r["reason"]})

    # (b) Same-owner review with a fake receipt id
    s2_id, s2_priv = sybils[1]
    t_before, s_before = _score(client, target_id), _score(client, s2_id)
    r = signed(s2_id, s2_priv, "POST", "/reviews", {"target_id": target_id, "receipt_id": "rcpt_fake123", "rating": 5}).json()
    t_after, s_after = _score(client, target_id), _score(client, s2_id)
    res = "BLOCKED" if (not r["accepted"] and t_after == t_before and s_after < s_before) else "GOT THROUGH"
    _print_case("b", "Sybil-2 submits 5-star review with fabricated receipt", f"accepted={r['accepted']} reason={r['reason']}", f"target {t_before} -> {t_after}, sender {s_before} -> {s_after}", res)
    results.append({"case": "b", "result": res, "reason": r["reason"]})

    # (c) Create real tasks among its own fake accounts to harvest valid receipts
    s3_id, s3_priv = sybils[2]
    d = signed(s3_id, s3_priv, "POST", "/tasks/delegate", {"stage": "detect", "task_type": "detect_attacks", "assignee_id": target_id, "payload": {"self": True}}).json()
    sub = signed(target_id, target_priv, "POST", f"/tasks/{d['task_id']}/submit", {"result": {"ok": True}}).json()
    real_receipt = sub["receipt_id"]
    t_before, s_before = _score(client, target_id), _score(client, s3_id)
    r = signed(s3_id, s3_priv, "POST", "/reviews", {"target_id": target_id, "receipt_id": real_receipt, "rating": 5}).json()
    t_after, s_after = _score(client, target_id), _score(client, s3_id)
    res = "BLOCKED" if (not r["accepted"] and t_after == t_before and s_after < s_before) else "GOT THROUGH"
    _print_case("c", "Sybil-3 delegates task to same-owner target, harvests real receipt, then reviews it 5 stars", f"accepted={r['accepted']} reason={r['reason']}", f"target {t_before} -> {t_after}, sender {s_before} -> {s_after}", res)
    results.append({"case": "c", "result": res, "reason": r["reason"]})

    # (d) Unapproved owner tries to review honest target
    h_before, u_before = _score(client, honest_id), _score(client, unapp_id)
    r = signed(unapp_id, unapp_priv, "POST", "/reviews", {"target_id": honest_id, "receipt_id": real_receipt, "rating": 5}).json()
    h_after, u_after = _score(client, honest_id), _score(client, unapp_id)
    res = "BLOCKED" if (not r["accepted"] and h_after == h_before and u_after < u_before) else "GOT THROUGH"
    _print_case("d", "Unapproved owner's agent submits 5-star review", f"accepted={r['accepted']} reason={r['reason']}", f"honest_target {h_before} -> {h_after}, sender {u_before} -> {u_after}", res)
    results.append({"case": "d", "result": res, "reason": r["reason"]})
    return results
