"""Phase 4 tests: generator, stage validators, secret canaries, and honest known-limit test."""

import json
import time

import pytest
from fastapi.testclient import TestClient

from agentnet.agents.detector_agent import detect_attacks
from agentnet.agents.parser_agent import parse_log_lines
from agentnet.agents.reporter_agent import build_report
from agentnet.common.crypto import (
    canonical_json,
    generate_keypair,
    owner_registration_payload,
    sign_bytes,
    sign_request_headers,
)
from agentnet.data.generator import generate_logs
from agentnet.hub.app import create_app
from agentnet.hub.validator import (
    validate_detector_output,
    validate_parser_output,
    validate_reporter_output,
)


def test_generator_uses_rfc5737_and_interleaves_canaries():
    data = generate_logs(seed=123, canaries_count=2)
    assert len(data["raw_lines"]) > 20
    assert len(data["canaries"]) == 2
    assert len(data["ground_truth"]) == 6  # 4 real + 2 canaries

    # All IPs in raw lines must be documentation-only RFC 5737 ranges
    for line in data["raw_lines"]:
        if "src=" in line["text"]:
            ip = line["text"].split("src=", 1)[1].split()[0]
            assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113."))

    # Sequential line IDs L0001..LNNNN
    ids = [line["line_id"] for line in data["raw_lines"]]
    assert ids == [f"L{i:04d}" for i in range(1, len(ids) + 1)]


def test_validators_accept_honest_outputs_and_reject_bad_ones():
    data = generate_logs(seed=42, canaries_count=2)
    raw = data["raw_lines"]
    canaries = data["canaries"]

    parsed = parse_log_lines(raw)
    ok, errs = validate_parser_output(raw, parsed)
    assert ok, errs

    # Bad parser output (dropped line)
    ok_bad, _ = validate_parser_output(raw, {"records": parsed["records"][:-1]})
    assert not ok_bad

    detected = detect_attacks(parsed["records"])
    ok, errs = validate_detector_output(raw, detected, canaries)
    assert ok, errs

    # Bad detector output (fabricated evidence ID)
    fake_det = {
        "findings": [
            {"attack_type": "sql_injection", "source_ip": "192.0.2.99", "evidence_line_ids": ["L9999"]}
        ]
    }
    ok_bad_det, _ = validate_detector_output(raw, fake_det, canaries)
    assert not ok_bad_det

    report = build_report(detected["findings"])
    ok, errs = validate_reporter_output(detected["findings"], report)
    assert ok, errs

    # Bad reporter output (dropped one finding)
    bad_report = dict(report, findings=report["findings"][:-1])
    ok_bad_rep, _ = validate_reporter_output(detected["findings"], bad_report)
    assert not ok_bad_rep


def test_honest_known_limit_canary_evasion_gets_through():
    """Demonstrates truthfully: finding all secret canaries while dropping a real attack PASSES."""
    data = generate_logs(seed=42, canaries_count=2)
    raw = data["raw_lines"]
    canaries = data["canaries"]
    canary_keys = {(c["attack_type"], c["source_ip"]) for c in canaries}

    parsed = parse_log_lines(raw)
    full_findings = detect_attacks(parsed["records"])["findings"]

    # Keep ALL canaries, silently drop ONE real (non-canary) attack
    dropped_one = False
    cheating_findings = []
    for f in full_findings:
        key = (f["attack_type"], f["source_ip"])
        if not dropped_one and key not in canary_keys:
            dropped_one = True
            continue
        cheating_findings.append(f)

    assert dropped_one is True
    assert len(cheating_findings) == len(full_findings) - 1

    # Known limit: Hub validation accepts this because all canaries were found
    # and all cited evidence is valid.
    ok, errs = validate_detector_output(raw, {"findings": cheating_findings}, canaries)
    assert ok is True, errs


def test_end_to_end_pipeline_via_hub(tmp_path):
    admin_token = "adm-p4"
    app = create_app(db_path=tmp_path / "p4.db", admin_token=admin_token)
    client = TestClient(app)

    def signed(aid, priv, method, path, payload=None):
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload is not None else b""
        hdrs = sign_request_headers(aid, priv, method, path, body)
        if payload is not None:
            hdrs["Content-Type"] = "application/json"
        return client.request(method, path, content=body, headers=hdrs)

    def setup(owner_name, agent_name, cap, perms, ttype):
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
            "permissions": perms,
            "allowed_task_types": [ttype],
        }
        cb = canonical_json(card)
        aid = client.post(
            "/agents/register",
            json={"card": card, "owner_signature": sign_bytes(op, cb), "agent_signature": sign_bytes(ap, cb)},
        ).json()["agent_id"]
        q = signed(aid, ap, "POST", "/qualification/request", {}).json()
        signed(aid, ap, "POST", "/qualification/submit", {"task_id": q["task_id"], "answer": {"source_ip": "192.0.2.44", "failed_count": 5}})
        return aid, ap

    p_id, p_priv = setup("Alice", "Parser-1", "parse", ["accept_task", "delegate"], "parse_logs")
    d_id, d_priv = setup("Bob", "Detector-1", "detect", ["accept_task", "delegate"], "detect_attacks")
    r_id, r_priv = setup("Carol", "Reporter-1", "report", ["accept_task"], "generate_report")

    job = client.post("/admin/jobs?seed=7", headers={"X-Admin-Token": admin_token}).json()
    job_id = job["job_id"]

    # Stage 1: Parser polls, parses, submits, discovers Detector, delegates
    p_task = signed(p_id, p_priv, "GET", f"/agents/{p_id}/inbox").json()[0]
    parsed = parse_log_lines(p_task["payload"]["raw_lines"])
    assert signed(p_id, p_priv, "POST", f"/tasks/{p_task['task_id']}/submit", {"result": parsed}).status_code == 200
    d_disc = signed(p_id, p_priv, "POST", "/discover", {"capability": "detect"}).json()
    assert d_disc["chosen"]["agent_id"] == d_id
    signed(p_id, p_priv, "POST", "/tasks/delegate", {"stage": "detect", "task_type": "detect_attacks", "assignee_id": d_id, "payload": {"records": parsed["records"]}, "job_id": job_id})

    # Stage 2: Detector polls, detects, submits, discovers Reporter, delegates
    d_task = signed(d_id, d_priv, "GET", f"/agents/{d_id}/inbox").json()[0]
    detected = detect_attacks(d_task["payload"]["records"])
    assert signed(d_id, d_priv, "POST", f"/tasks/{d_task['task_id']}/submit", {"result": detected}).status_code == 200
    r_disc = signed(d_id, d_priv, "POST", "/discover", {"capability": "report"}).json()
    assert r_disc["chosen"]["agent_id"] == r_id
    signed(d_id, d_priv, "POST", "/tasks/delegate", {"stage": "report", "task_type": "generate_report", "assignee_id": r_id, "payload": {"findings": detected["findings"]}, "job_id": job_id})

    # Stage 3: Reporter polls, builds report, submits
    r_task = signed(r_id, r_priv, "GET", f"/agents/{r_id}/inbox").json()[0]
    report = build_report(r_task["payload"]["findings"])
    assert signed(r_id, r_priv, "POST", f"/tasks/{r_task['task_id']}/submit", {"result": report}).status_code == 200

    status = client.get(f"/admin/jobs/{job_id}", headers={"X-Admin-Token": admin_token}).json()
    assert status["status"] == "completed"
    assert status["canary_check"]["all_canaries_found"] is True
    assert status["demo_only_not_used_for_scoring"]["missed_attacks"] == []
