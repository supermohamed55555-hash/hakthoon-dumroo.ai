"""CLI entry point for AgentNet (`python -m agentnet demo`, etc.)."""

import argparse
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
import uvicorn

from agentnet.agents.base import HubClient, create_and_register_agent, create_and_register_owner
from agentnet.agents.detector_agent import run_detector_worker
from agentnet.agents.parser_agent import run_parser_worker
from agentnet.agents.reporter_agent import run_reporter_worker
from agentnet.config import DEFAULT_DB_PATH, DEFAULT_HOST, DEFAULT_PORT
from agentnet.hub.app import create_app
from agentnet.hub.audit import verify_audit_chain
from agentnet.hub.db import init_db


def _wait_for_hub(hub_url: str, timeout: float = 8.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = httpx.get(f"{hub_url}/health", timeout=1.0)
            if r.status_code == 200:
                return
        except Exception:
            pass
        time.sleep(0.15)
    raise RuntimeError("Hub failed to start in time.")


def _spawn_python(*args: str, extra_env: dict[str, str] | None = None) -> subprocess.Popen:
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    return subprocess.Popen([sys.executable, "-m", "agentnet", *args], env=env)


def run_demo(seed: int = 42, port: int = 8010) -> None:
    """Start Hub + 3 separate agent processes and run one full security log job end-to-end."""
    db_file = Path(tempfile.gettempdir()) / "agentnet_demo.db"
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_file}{suffix}")
        if p.exists():
            p.unlink()

    admin_token = "demo-admin-token"
    hub_url = f"http://{DEFAULT_HOST}:{port}"

    procs: list[subprocess.Popen] = []
    try:
        hub_proc = _spawn_python(
            "_hub",
            "--db",
            str(db_file),
            "--port",
            str(port),
            extra_env={"AGENTNET_ADMIN_TOKEN": admin_token},
        )
        procs.append(hub_proc)
        _wait_for_hub(hub_url)
        print(f"[Hub] Running on {hub_url} (clean DB: {db_file.name})")

        # Register and approve 3 different owners
        owners = {}
        for name in ("AliceCorp", "BobSec", "CarolReports"):
            oid, opriv, _ = create_and_register_owner(hub_url, name)
            r = httpx.post(
                f"{hub_url}/admin/owners/{oid}/approve",
                headers={"X-Admin-Token": admin_token},
                timeout=5.0,
            )
            r.raise_for_status()
            owners[name] = (oid, opriv)
        print("[Owners] Registered & approved 3 distinct owners: AliceCorp, BobSec, CarolReports")

        # Register & qualify 3 agents, then launch each as a SEPARATE OS process
        specs = [
            ("parse", owners["AliceCorp"], "Parser-Alpha", ["parse"], ["accept_task", "delegate"], ["parse_logs"]),
            ("detect", owners["BobSec"], "Detector-Beta", ["detect"], ["accept_task", "delegate"], ["detect_attacks"]),
            ("report", owners["CarolReports"], "Reporter-Gamma", ["report"], ["accept_task"], ["generate_report"]),
        ]
        for role, (oid, opriv), name, caps, perms, ttypes in specs:
            agent = create_and_register_agent(hub_url, oid, opriv, name, caps, perms, ttypes)
            q = agent.qualify_auto()
            assert q["qualified"], f"{name} failed qualification"
            p = _spawn_python(
                "_worker",
                "--role",
                role,
                "--hub",
                hub_url,
                "--agent-id",
                agent.agent_id,
                extra_env={"AGENTNET_AGENT_PRIVATE_KEY": agent.private_key},
            )
            procs.append(p)
            print(f"[Agent] Started separate process: {name} ({agent.agent_id}) [qualified]")

        # Human admin posts one job
        job_resp = httpx.post(
            f"{hub_url}/admin/jobs?seed={seed}",
            headers={"X-Admin-Token": admin_token},
            timeout=10.0,
        )
        job_resp.raise_for_status()
        job = job_resp.json()
        job_id = job["job_id"]
        print(f"\n[Job] Created {job_id} ({job['log_lines']} log lines, seed={seed})")
        print(f"[Discovery -> Parser] {job['discovery']['reason']}")

        # Poll until all 3 stages complete
        deadline = time.time() + 15.0
        status = None
        while time.time() < deadline:
            sr = httpx.get(
                f"{hub_url}/admin/jobs/{job_id}",
                headers={"X-Admin-Token": admin_token},
                timeout=5.0,
            )
            sr.raise_for_status()
            status = sr.json()
            if status["status"] in ("completed", "failed"):
                break
            time.sleep(0.25)

        if not status or status["status"] != "completed":
            raise RuntimeError(f"Job did not complete: {status}")

        print("\n--- Pipeline Stages (All Validated by Hub) ---")
        for t in status["tasks"]:
            print(f"  Stage={t['stage']:<6} status={t['status']:<9} assignee={t['assignee_id']} receipt={t['receipt_id']}")

        disc_logs = httpx.get(
            f"{hub_url}/admin/discovery-logs",
            headers={"X-Admin-Token": admin_token},
            timeout=5.0,
        ).json()
        print("\n--- Discovery Decisions ---")
        for entry in reversed(disc_logs):
            print(f"  {entry['requester_id']} -> {entry['capability']} => {entry['chosen_agent_id']} ({entry['reason']})")

        cc = status["canary_check"]
        gt = status["demo_only_not_used_for_scoring"]
        print(f"\n[Secret Canaries] Found {cc['found_canaries']}/{cc['total_canaries']} (all_found={cc['all_canaries_found']})")
        print(
            f"[Ground Truth — demo only, not used for scoring] "
            f"Found {gt['found_total']}/{gt['ground_truth_total']} (missed={gt['missed_attacks']})"
        )

        report_task = next(t for t in status["tasks"] if t["stage"] == "report")
        print("\n--- Final Report ---")
        print(report_task["result"]["markdown_report"])
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    p.kill()


def main() -> None:
    parser = argparse.ArgumentParser(prog="agentnet", description="AgentNet CLI")
    sub = parser.add_subparsers(dest="command")

    demo_p = sub.add_parser("demo", help="Run Hub + 3 separate agent processes end-to-end.")
    demo_p.add_argument("--seed", type=int, default=42)
    demo_p.add_argument("--port", type=int, default=8010)

    atk_p = sub.add_parser("attack", help="Run security attacks against AgentNet.")
    atk_p.add_argument("name", choices=("impersonation", "fake-reviews", "bad-work", "all"))

    srv_p = sub.add_parser("serve", help="Start the Hub + Human Control Dashboard on 127.0.0.1.")
    srv_p.add_argument("--port", type=int, default=DEFAULT_PORT)
    srv_p.add_argument("--db", default=DEFAULT_DB_PATH)
    srv_p.add_argument("--clean", action="store_true", help="Start from a fresh database.")

    aud_p = sub.add_parser("audit", help="Audit log utilities.")
    aud_sub = aud_p.add_subparsers(dest="audit_cmd")
    aud_ver = aud_sub.add_parser("verify", help="Verify hash chain integrity of audit_log.")
    aud_ver.add_argument("--db", default=DEFAULT_DB_PATH)

    # Internal subprocess helpers (cross-platform, no multiprocessing spawn pickling)
    hub_p = sub.add_parser("_hub")
    hub_p.add_argument("--db", required=True)
    hub_p.add_argument("--port", type=int, required=True)

    wrk_p = sub.add_parser("_worker")
    wrk_p.add_argument("--role", required=True, choices=("parse", "detect", "report"))
    wrk_p.add_argument("--hub", required=True)
    wrk_p.add_argument("--agent-id", required=True)

    args = parser.parse_args()
    if args.command == "demo":
        run_demo(seed=args.seed, port=args.port)
    elif args.command == "attack":
        from agentnet.attacks.bad_work import run_bad_work_attack
        from agentnet.attacks.fake_reviews import run_fake_reviews_attack
        from agentnet.attacks.impersonation import run_impersonation_attack

        if args.name in ("impersonation", "all"):
            run_impersonation_attack()
        if args.name in ("fake-reviews", "all"):
            run_fake_reviews_attack()
        if args.name in ("bad-work", "all"):
            run_bad_work_attack()
    elif args.command == "serve":
        if args.clean:
            for suffix in ("", "-wal", "-shm"):
                p = Path(f"{args.db}{suffix}")
                if p.exists():
                    p.unlink()
        admin_token = os.environ.get("AGENTNET_ADMIN_TOKEN") or secrets.token_urlsafe(24)
        print(f"[AgentNet] Dashboard:   http://{DEFAULT_HOST}:{args.port}/")
        print(f"[AgentNet] Database:    {args.db}")
        print(f"[AgentNet] Admin Token: {admin_token}")
        app = create_app(db_path=args.db, admin_token=admin_token)
        uvicorn.run(app, host=DEFAULT_HOST, port=args.port, log_level="warning")
    elif args.command == "audit" and args.audit_cmd == "verify":
        if not Path(args.db).exists():
            print(f"[Audit] Database not found: {args.db}")
            sys.exit(1)
        conn = init_db(args.db)
        ok, checked, msg = verify_audit_chain(conn)
        print(f"[Audit Verify] ok={ok} checked={checked} message={msg}")
        sys.exit(0 if ok else 2)
    elif args.command == "_hub":
        app = create_app(db_path=args.db, admin_token=os.environ.get("AGENTNET_ADMIN_TOKEN"))
        uvicorn.run(app, host=DEFAULT_HOST, port=args.port, log_level="warning")
    elif args.command == "_worker":
        priv_key = os.environ["AGENTNET_AGENT_PRIVATE_KEY"]
        client = HubClient(hub_url=args.hub, agent_id=args.agent_id, private_key=priv_key)
        if args.role == "parse":
            run_parser_worker(client, poll_interval=0.2)
        elif args.role == "detect":
            run_detector_worker(client, poll_interval=0.2)
        elif args.role == "report":
            run_reporter_worker(client, poll_interval=0.2)
    else:
        parser.print_help()
        sys.exit(0)


if __name__ == "__main__":
    main()
