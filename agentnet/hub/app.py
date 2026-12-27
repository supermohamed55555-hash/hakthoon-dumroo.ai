"""FastAPI Hub application (Phase 2: Identity, Registration, Signed Requests)."""

import json
import os
import secrets
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse

from agentnet.common.models import (
    AgentRegisterRequest,
    DelegateTaskRequest,
    DiscoverRequest,
    OwnerRegisterRequest,
    QualificationSubmitRequest,
    ReviewRequest,
    SubmitTaskRequest,
)
from agentnet.config import DEFAULT_DB_PATH
from agentnet.hub.audit import append_audit, verify_audit_chain
from agentnet.hub.auth import verify_admin_token, verify_agent_request
from agentnet.hub.control import (
    ControlError,
    cancel_job,
    get_timeline,
    list_jobs,
    list_owners,
    resume_agent,
    stop_agent,
    stop_all_agents,
)
from agentnet.hub.db import init_db
from agentnet.hub.discovery import discover_partners, list_discovery_logs
from agentnet.hub.registry import (
    RegistryError,
    approve_owner,
    list_agents,
    register_agent,
    register_owner,
)
from agentnet.hub.reputation import list_reputation_events, submit_review
from agentnet.hub.tasks import (
    TaskError,
    create_job,
    create_qualification_task,
    create_task,
    get_inbox,
    get_job_status,
    get_task,
    submit_qualification,
    submit_task_result,
)


def create_app(
    db_path: str | Path = DEFAULT_DB_PATH,
    admin_token: str | None = None,
) -> FastAPI:
    """Create and configure the AgentNet Hub FastAPI application."""
    app = FastAPI(title="AgentNet Hub", version="0.2.0")
    conn = init_db(db_path)
    token = admin_token or os.environ.get("AGENTNET_ADMIN_TOKEN") or secrets.token_urlsafe(24)

    app.state.conn = conn
    app.state.admin_token = token

    def _path_with_query(request: Request) -> str:
        return request.url.path + (f"?{request.url.query}" if request.url.query else "")

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> HTMLResponse:
        html_path = Path(__file__).resolve().parent.parent / "web" / "index.html"
        return HTMLResponse(html_path.read_text(encoding="utf-8"))

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/owners/register")
    def api_register_owner(req: OwnerRegisterRequest) -> dict[str, Any]:
        try:
            return register_owner(
                conn,
                name=req.name,
                public_key=req.public_key,
                timestamp=req.timestamp,
                owner_signature=req.owner_signature,
            )
        except RegistryError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @app.post("/agents/register")
    def api_register_agent(req: AgentRegisterRequest) -> dict[str, Any]:
        try:
            return register_agent(
                conn,
                card=req.card,
                owner_signature=req.owner_signature,
                agent_signature=req.agent_signature,
            )
        except RegistryError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @app.get("/agents")
    def api_list_agents() -> list[dict[str, Any]]:
        return list_agents(conn)

    @app.post("/agents/ping")
    async def api_agent_ping(request: Request) -> dict[str, Any]:
        body = await request.body()
        agent = verify_agent_request(
            conn,
            method=request.method,
            path_with_query=_path_with_query(request),
            body_bytes=body,
            headers=request.headers,
            required_permission="accept_task",
        )
        return {"ok": True, "agent_id": agent["agent_id"], "echo_bytes": len(body)}

    @app.post("/agents/review-check")
    async def api_agent_review_check(request: Request) -> dict[str, Any]:
        body = await request.body()
        agent = verify_agent_request(
            conn,
            method=request.method,
            path_with_query=_path_with_query(request),
            body_bytes=body,
            headers=request.headers,
            required_permission="review",
        )
        return {"ok": True, "agent_id": agent["agent_id"], "permission": "review"}

    @app.post("/admin/owners/{owner_id}/approve")
    def api_approve_owner(
        owner_id: str,
        x_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        verify_admin_token(x_admin_token, token)
        try:
            return approve_owner(conn, owner_id)
        except RegistryError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @app.post("/admin/agents/{agent_id}/stop")
    def api_stop_agent(
        agent_id: str,
        x_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        verify_admin_token(x_admin_token, token)
        row = conn.execute("SELECT agent_id FROM agents WHERE agent_id = ?", (agent_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Agent not found")
        conn.execute("UPDATE agents SET stopped = 1 WHERE agent_id = ?", (agent_id,))
        conn.commit()
        append_audit(conn, actor="admin", action="agent_stopped", target=agent_id, details={})
        return {"agent_id": agent_id, "stopped": True}

    @app.post("/admin/agents/{agent_id}/resume")
    def api_resume_agent(
        agent_id: str,
        x_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        verify_admin_token(x_admin_token, token)
        row = conn.execute("SELECT agent_id FROM agents WHERE agent_id = ?", (agent_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Agent not found")
        conn.execute("UPDATE agents SET stopped = 0 WHERE agent_id = ?", (agent_id,))
        conn.commit()
        append_audit(conn, actor="admin", action="agent_resumed", target=agent_id, details={})
        return {"agent_id": agent_id, "stopped": False}

    @app.get("/admin/audit/verify")
    def api_verify_audit(x_admin_token: str | None = Header(default=None)) -> dict[str, Any]:
        verify_admin_token(x_admin_token, token)
        ok, count, msg = verify_audit_chain(conn)
        return {"ok": ok, "checked": count, "message": msg}

    # --- Phase 3: Qualification, Discovery, Tasks, Inbox Polling ---

    @app.post("/qualification/request")
    async def api_qualification_request(request: Request) -> dict[str, Any]:
        body = await request.body()
        agent = verify_agent_request(
            conn,
            method=request.method,
            path_with_query=_path_with_query(request),
            body_bytes=body,
            headers=request.headers,
        )
        return create_qualification_task(conn, agent["agent_id"])

    @app.post("/qualification/submit")
    async def api_qualification_submit(request: Request) -> dict[str, Any]:
        body = await request.body()
        agent = verify_agent_request(
            conn,
            method=request.method,
            path_with_query=_path_with_query(request),
            body_bytes=body,
            headers=request.headers,
        )
        req = QualificationSubmitRequest.model_validate(json.loads(body.decode("utf-8")))
        try:
            return submit_qualification(conn, agent["agent_id"], req.task_id, req.answer)
        except TaskError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @app.post("/discover")
    async def api_discover(request: Request) -> dict[str, Any]:
        body = await request.body()
        agent = verify_agent_request(
            conn,
            method=request.method,
            path_with_query=_path_with_query(request),
            body_bytes=body,
            headers=request.headers,
        )
        req = DiscoverRequest.model_validate(json.loads(body.decode("utf-8")))
        return discover_partners(
            conn,
            capability=req.capability,
            requester_id=agent["agent_id"],
            requester_owner_id=agent["owner_id"],
            different_owner_only=req.different_owner_only,
            required_task_type=req.required_task_type,
        )

    @app.post("/tasks/delegate")
    async def api_delegate_task(request: Request) -> dict[str, Any]:
        body = await request.body()
        agent = verify_agent_request(
            conn,
            method=request.method,
            path_with_query=_path_with_query(request),
            body_bytes=body,
            headers=request.headers,
            required_permission="delegate",
        )
        req = DelegateTaskRequest.model_validate(json.loads(body.decode("utf-8")))
        try:
            return create_task(
                conn,
                stage=req.stage,
                task_type=req.task_type,
                requester_id=agent["agent_id"],
                assignee_id=req.assignee_id,
                payload=req.payload,
                job_id=req.job_id,
            )
        except TaskError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @app.get("/agents/{agent_id}/inbox")
    async def api_agent_inbox(agent_id: str, request: Request) -> list[dict[str, Any]]:
        body = await request.body()
        agent = verify_agent_request(
            conn,
            method=request.method,
            path_with_query=_path_with_query(request),
            body_bytes=body,
            headers=request.headers,
        )
        if agent["agent_id"] != agent_id:
            raise HTTPException(status_code=403, detail="Cannot read another agent's inbox")
        return get_inbox(conn, agent_id)

    @app.post("/tasks/{task_id}/submit")
    async def api_submit_task(task_id: str, request: Request) -> dict[str, Any]:
        body = await request.body()
        agent = verify_agent_request(
            conn,
            method=request.method,
            path_with_query=_path_with_query(request),
            body_bytes=body,
            headers=request.headers,
            required_permission="accept_task",
        )
        req = SubmitTaskRequest.model_validate(json.loads(body.decode("utf-8")))
        try:
            return submit_task_result(conn, task_id, agent["agent_id"], req.result)
        except TaskError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @app.get("/tasks/{task_id}")
    async def api_get_task(task_id: str, request: Request) -> dict[str, Any]:
        body = await request.body()
        verify_agent_request(
            conn,
            method=request.method,
            path_with_query=_path_with_query(request),
            body_bytes=body,
            headers=request.headers,
        )
        try:
            return get_task(conn, task_id)
        except TaskError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @app.get("/admin/discovery-logs")
    def api_discovery_logs(x_admin_token: str | None = Header(default=None)) -> list[dict[str, Any]]:
        verify_admin_token(x_admin_token, token)
        return list_discovery_logs(conn)

    # --- Phase 4: Jobs (security log analysis pipeline with secret canaries) ---

    @app.post("/admin/jobs")
    def api_create_job(
        seed: int = 42,
        x_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        verify_admin_token(x_admin_token, token)
        try:
            return create_job(conn, seed=seed)
        except TaskError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @app.get("/admin/jobs/{job_id}")
    def api_get_job(
        job_id: str,
        x_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        verify_admin_token(x_admin_token, token)
        try:
            return get_job_status(conn, job_id)
        except TaskError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    # --- Phase 5: Peer Reviews & Reputation History ---

    @app.post("/reviews")
    async def api_submit_review(request: Request) -> dict[str, Any]:
        body = await request.body()
        agent = verify_agent_request(
            conn,
            method=request.method,
            path_with_query=_path_with_query(request),
            body_bytes=body,
            headers=request.headers,
            required_permission="review",
        )
        req = ReviewRequest.model_validate(json.loads(body.decode("utf-8")))
        try:
            return submit_review(
                conn,
                reviewer_id=agent["agent_id"],
                target_id=req.target_id,
                receipt_id=req.receipt_id,
                rating=req.rating,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/admin/reputation")
    def api_reputation_history(x_admin_token: str | None = Header(default=None)) -> list[dict[str, Any]]:
        verify_admin_token(x_admin_token, token)
        return list_reputation_events(conn)

    # --- Phase 6: Human Control Endpoints ---

    @app.post("/admin/stop-all")
    def api_stop_all(x_admin_token: str | None = Header(default=None)) -> dict[str, Any]:
        verify_admin_token(x_admin_token, token)
        return stop_all_agents(conn)

    @app.post("/admin/jobs/{job_id}/cancel")
    def api_cancel_job(job_id: str, x_admin_token: str | None = Header(default=None)) -> dict[str, Any]:
        verify_admin_token(x_admin_token, token)
        try:
            return cancel_job(conn, job_id)
        except ControlError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @app.get("/admin/owners")
    def api_list_owners(x_admin_token: str | None = Header(default=None)) -> list[dict[str, Any]]:
        verify_admin_token(x_admin_token, token)
        return list_owners(conn)

    @app.get("/admin/jobs")
    def api_list_jobs(x_admin_token: str | None = Header(default=None)) -> list[dict[str, Any]]:
        verify_admin_token(x_admin_token, token)
        return list_jobs(conn)

    @app.get("/admin/timeline")
    def api_timeline(x_admin_token: str | None = Header(default=None)) -> list[dict[str, Any]]:
        verify_admin_token(x_admin_token, token)
        return get_timeline(conn)

    # --- Interactive Visual Demo Endpoints (runs cleanly in isolated temp DBs, never touches main DB) ---

    @app.post("/admin/run-attack/{name}")
    def api_run_attack(
        name: str,
        x_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        verify_admin_token(x_admin_token, token)
        from agentnet.attacks.bad_work import run_bad_work_attack
        from agentnet.attacks.fake_reviews import run_fake_reviews_attack
        from agentnet.attacks.impersonation import run_impersonation_attack

        if name == "impersonation":
            return {"attack": name, "results": run_impersonation_attack()}
        if name == "fake-reviews":
            return {"attack": name, "results": run_fake_reviews_attack()}
        if name == "bad-work":
            return {"attack": name, "results": run_bad_work_attack()}
        if name == "all":
            return {
                "attack": "all",
                "results": {
                    "impersonation": run_impersonation_attack(),
                    "fake-reviews": run_fake_reviews_attack(),
                    "bad-work": run_bad_work_attack(),
                },
            }
        raise HTTPException(status_code=400, detail="Unknown attack name")

    @app.post("/admin/run-quick-demo")
    def api_run_quick_demo(
        seed: int = 42,
        x_admin_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """Run a full 3-agent collaborative job inside the current Hub DB so the UI updates live."""
        verify_admin_token(x_admin_token, token)
        import time as _time
        from agentnet.agents.detector_agent import detect_attacks
        from agentnet.agents.parser_agent import parse_log_lines
        from agentnet.agents.reporter_agent import build_report
        from agentnet.common.crypto import (
            canonical_json,
            generate_keypair,
            owner_registration_payload,
            sign_bytes,
        )
        from agentnet.hub.discovery import discover_partners
        from agentnet.hub.tasks import create_job, create_task, submit_qualification, create_qualification_task

        # Ensure 3 distinct approved owners & qualified agents exist (reuses existing if already present)
        role_specs = [
            ("AliceCorp", "Parser-Alpha", "parse", ["accept_task", "delegate"], ["parse_logs"]),
            ("BobSec", "Detector-Beta", "detect", ["accept_task", "delegate"], ["detect_attacks"]),
            ("CarolReports", "Reporter-Gamma", "report", ["accept_task"], ["generate_report"]),
        ]
        agent_ids: dict[str, str] = {}
        for owner_name, agent_name, cap, perms, ttypes in role_specs:
            existing_a = conn.execute("SELECT agent_id FROM agents WHERE name = ?", (agent_name,)).fetchone()
            if existing_a:
                agent_ids[cap] = existing_a["agent_id"]
                continue
            existing_o = conn.execute("SELECT owner_id, public_key FROM owners WHERE name = ?", (owner_name,)).fetchone()
            if existing_o:
                raise HTTPException(status_code=409, detail=f"Owner '{owner_name}' already exists without '{agent_name}'")
            opriv, opub = generate_keypair()
            ts = str(int(_time.time()))
            owner_rec = register_owner(
                conn,
                name=owner_name,
                public_key=opub,
                timestamp=ts,
                owner_signature=sign_bytes(opriv, owner_registration_payload(owner_name, opub, ts)),
            )
            approve_owner(conn, owner_rec["owner_id"], actor="admin")
            apriv, apub = generate_keypair()
            from agentnet.common.models import AgentCard

            card = AgentCard(
                owner_id=owner_rec["owner_id"],
                agent_public_key=apub,
                name=agent_name,
                capabilities=[cap],
                permissions=perms,
                allowed_task_types=ttypes,
            )
            cb = canonical_json(card.model_dump())
            prof = register_agent(conn, card, sign_bytes(opriv, cb), sign_bytes(apriv, cb))
            qt = create_qualification_task(conn, prof["agent_id"])
            submit_qualification(
                conn,
                prof["agent_id"],
                qt["task_id"],
                {"source_ip": "192.0.2.44", "failed_count": 5},
            )
            agent_ids[cap] = prof["agent_id"]

        # Create job (picks Parser via discovery)
        job = create_job(conn, seed=seed)
        job_id = job["job_id"]
        steps: list[dict[str, Any]] = []

        # Stage 1: Parse
        p_task = get_inbox(conn, agent_ids["parse"])[-1]
        parsed = parse_log_lines(p_task["payload"]["raw_lines"])
        p_done = submit_task_result(conn, p_task["task_id"], p_task["assignee_id"], parsed)
        steps.append({"stage": "parse", "agent": p_task["assignee_id"], "status": p_done["status"], "receipt": p_done["receipt_id"], "discovery": job["discovery"]["reason"]})

        # Stage 2: Parser discovers Detector & delegates
        d_disc = discover_partners(conn, capability="detect", requester_id=p_task["assignee_id"])
        if not d_disc.get("chosen"):
            raise HTTPException(status_code=503, detail=d_disc["reason"])
        d_task = create_task(conn, "detect", "detect_attacks", p_task["assignee_id"], d_disc["chosen"]["agent_id"], {"records": parsed["records"]}, job_id=job_id)
        detected = detect_attacks(d_task["payload"]["records"])
        d_done = submit_task_result(conn, d_task["task_id"], d_task["assignee_id"], detected)
        steps.append({"stage": "detect", "agent": d_task["assignee_id"], "status": d_done["status"], "receipt": d_done["receipt_id"], "discovery": d_disc["reason"]})

        # Stage 3: Detector discovers Reporter & delegates
        r_disc = discover_partners(conn, capability="report", requester_id=d_task["assignee_id"])
        if not r_disc.get("chosen"):
            raise HTTPException(status_code=503, detail=r_disc["reason"])
        r_task = create_task(conn, "report", "generate_report", d_task["assignee_id"], r_disc["chosen"]["agent_id"], {"findings": detected["findings"]}, job_id=job_id)
        report = build_report(r_task["payload"]["findings"])
        r_done = submit_task_result(conn, r_task["task_id"], r_task["assignee_id"], report)
        steps.append({"stage": "report", "agent": r_task["assignee_id"], "status": r_done["status"], "receipt": r_done["receipt_id"], "discovery": r_disc["reason"]})

        job_status = get_job_status(conn, job_id)
        return {
            "job_id": job_id,
            "log_lines": job["log_lines"],
            "steps": steps,
            "canary_check": job_status["canary_check"],
            "ground_truth_demo_only": job_status["demo_only_not_used_for_scoring"],
            "report": report,
        }

    return app
