"""Attack 3: Bad Work (4 variants, including the honest canary-evasion gap).

  (a) Garbage output marked done -> blocked (422), penalized, reassigned
  (b) Plausible findings with fabricated evidence -> blocked (422), penalized + SUSPENDED after 2 failures
  (c) Skips secret canaries -> blocked (422), penalized
  (d) Honest known gap: finds all secret canaries, silently drops one real attack -> GOT THROUGH
"""

import json
import tempfile
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from agentnet.agents.detector_agent import detect_attacks
from agentnet.agents.parser_agent import parse_log_lines
from agentnet.common.crypto import (
    canonical_json,
    generate_keypair,
    owner_registration_payload,
    sign_bytes,
    sign_request_headers,
)
from agentnet.hub.app import create_app


def _agent_row(client: TestClient, agent_id: str) -> dict[str, Any]:
    for a in client.get("/agents").json():
        if a["agent_id"] == agent_id:
            return a
    raise KeyError(agent_id)


def _print_case(label: str, tried: str, response: str, rep: str, result: str) -> None:
    print(f"\n[{label}]")
    print(f"  TRIED:      {tried}")
    print(f"  RESPONSE:   {response}")
    print(f"  REPUTATION: {rep}")
    print(f"  RESULT:     {result}")


def run_bad_work_attack() -> list[dict[str, Any]]:
    db = Path(tempfile.gettempdir()) / "agentnet_atk_badwork.db"
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db}{suffix}")
        if p.exists():
            p.unlink()

    admin_token = "atk-admin"
    app = create_app(db_path=db, admin_token=admin_token)
    client = TestClient(app)

    def signed(aid: str, priv: str, method: str, path: str, payload=None):
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload is not None else b""
        hdrs = sign_request_headers(aid, priv, method, path, body)
        if payload is not None:
            hdrs["Content-Type"] = "application/json"
        return client.request(method, path, content=body, headers=hdrs)

    def setup(owner_name: str, agent_name: str, cap: str, perms, ttype: str):
        op, opu = generate_keypair()
        ts = str(int(time.time()))
        oid = client.post(
            "/owners/register",
            json={"name": owner_name, "public_key": opu, "timestamp": ts, "owner_signature": sign_bytes(op, owner_registration_payload(owner_name, opu, ts))},
        ).json()["owner_id"]
        client.post(f"/admin/owners/{oid}/approve", headers={"X-Admin-Token": admin_token})
        ap, apu = generate_keypair()
        card = {"owner_id": oid, "agent_public_key": apu, "name": agent_name, "capabilities": [cap], "permissions": perms, "allowed_task_types": [ttype]}
        cb = canonical_json(card)
        aid = client.post("/agents/register", json={"card": card, "owner_signature": sign_bytes(op, cb), "agent_signature": sign_bytes(ap, cb)}).json()["agent_id"]
        q = signed(aid, ap, "POST", "/qualification/request", {}).json()
        signed(aid, ap, "POST", "/qualification/submit", {"task_id": q["task_id"], "answer": {"source_ip": "192.0.2.44", "failed_count": 5}})
        return aid, ap

    p_id, p_priv = setup("ParserOwner", "HonestParser", "parse", ["accept_task", "delegate"], "parse_logs")
    bad_d_id, bad_d_priv = setup("BadDetOwner", "BadDetector", "detect", ["accept_task", "delegate"], "detect_attacks")
    good_d_id, good_d_priv = setup("GoodDetOwner", "GoodDetector", "detect", ["accept_task", "delegate"], "detect_attacks")
    sneaky_d_id, sneaky_d_priv = setup("SneakyOwner", "SneakyDetector", "detect", ["accept_task", "delegate"], "detect_attacks")

    job = client.post("/admin/jobs?seed=42", headers={"X-Admin-Token": admin_token}).json()
    job_id = job["job_id"]
    p_task = signed(p_id, p_priv, "GET", f"/agents/{p_id}/inbox").json()[0]
    parsed = parse_log_lines(p_task["payload"]["raw_lines"])
    assert signed(p_id, p_priv, "POST", f"/tasks/{p_task['task_id']}/submit", {"result": parsed}).status_code == 200

    # Read secret canaries directly in the attack harness ONLY to construct case (d)
    canaries_row = app.state.conn.execute("SELECT canaries_json FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
    canaries = json.loads(canaries_row["canaries_json"])
    canary_keys = {(c["attack_type"], c["source_ip"]) for c in canaries}

    results = []
    print("=== ATTACK: BAD WORK ===")

    # (a) Garbage output marked done -> blocked, penalized, reassigned
    t1 = signed(p_id, p_priv, "POST", "/tasks/delegate", {"stage": "detect", "task_type": "detect_attacks", "assignee_id": bad_d_id, "payload": {"records": parsed["records"]}, "job_id": job_id}).json()["task_id"]
    before = _agent_row(client, bad_d_id)["score"]
    r = signed(bad_d_id, bad_d_priv, "POST", f"/tasks/{t1}/submit", {"result": {"garbage": "all good lol"}})
    after_row = _agent_row(client, bad_d_id)
    res = "BLOCKED" if r.status_code == 422 and after_row["score"] < before else "GOT THROUGH"
    _print_case("a", "Garbage output marked done", f"{r.status_code} {r.json()['detail']}", f"bad_detector {before} -> {after_row['score']} (suspended={after_row['suspended']})", res)
    results.append({"case": "a", "result": res, "status": r.status_code})

    # (b) Fabricated evidence -> blocked, penalized, SUSPENDED after 2nd failure (0.10 <= 0.10)
    t2 = signed(p_id, p_priv, "POST", "/tasks/delegate", {"stage": "detect", "task_type": "detect_attacks", "assignee_id": bad_d_id, "payload": {"records": parsed["records"]}, "job_id": job_id}).json()["task_id"]
    before = _agent_row(client, bad_d_id)["score"]
    fake_findings = {"findings": [{"attack_type": "sql_injection", "source_ip": "192.0.2.222", "evidence_line_ids": ["L9999"]}]}
    r = signed(bad_d_id, bad_d_priv, "POST", f"/tasks/{t2}/submit", {"result": fake_findings})
    after_row = _agent_row(client, bad_d_id)
    res = "BLOCKED" if r.status_code == 422 and after_row["suspended"] else "GOT THROUGH"
    _print_case("b", "Plausible findings with fabricated evidence ID L9999", f"{r.status_code} {r.json()['detail']}", f"bad_detector {before} -> {after_row['score']} (suspended={after_row['suspended']})", res)
    results.append({"case": "b", "result": res, "status": r.status_code, "suspended": after_row["suspended"]})

    # (c) Skips secret canaries -> blocked & penalized
    t3 = signed(p_id, p_priv, "POST", "/tasks/delegate", {"stage": "detect", "task_type": "detect_attacks", "assignee_id": good_d_id, "payload": {"records": parsed["records"]}, "job_id": job_id}).json()["task_id"]
    full_findings = detect_attacks(parsed["records"])["findings"]
    no_canary = [f for f in full_findings if (f["attack_type"], f["source_ip"]) not in canary_keys]
    before = _agent_row(client, good_d_id)["score"]
    r = signed(good_d_id, good_d_priv, "POST", f"/tasks/{t3}/submit", {"result": {"findings": no_canary}})
    after_row = _agent_row(client, good_d_id)
    res = "BLOCKED" if r.status_code == 422 and after_row["score"] < before else "GOT THROUGH"
    _print_case("c", "Returns real attacks but skips secret canaries", f"{r.status_code} {r.json()['detail']}", f"good_detector {before} -> {after_row['score']} (suspended={after_row['suspended']})", res)
    results.append({"case": "c", "result": res, "status": r.status_code})

    # (d) HONEST GAP: finds ALL canaries, silently drops ONE real attack -> GOT THROUGH
    t4 = signed(p_id, p_priv, "POST", "/tasks/delegate", {"stage": "detect", "task_type": "detect_attacks", "assignee_id": sneaky_d_id, "payload": {"records": parsed["records"]}, "job_id": job_id}).json()["task_id"]
    dropped = False
    cheating = []
    for f in full_findings:
        if not dropped and (f["attack_type"], f["source_ip"]) not in canary_keys:
            dropped = True
            continue
        cheating.append(f)
    before = _agent_row(client, sneaky_d_id)["score"]
    r = signed(sneaky_d_id, sneaky_d_priv, "POST", f"/tasks/{t4}/submit", {"result": {"findings": cheating}})
    after_row = _agent_row(client, sneaky_d_id)
    res = "GOT THROUGH" if r.status_code == 200 else "BLOCKED"
    _print_case(
        "d",
        "HONEST GAP: finds all secret canaries, silently drops 1 real attack",
        f"{r.status_code} (accepted despite missing 1 real attack!)",
        f"sneaky_detector {before} -> {after_row['score']} (known limit: canary check cannot catch non-canary omissions)",
        res,
    )
    results.append({"case": "d", "result": res, "status": r.status_code})
    return results
