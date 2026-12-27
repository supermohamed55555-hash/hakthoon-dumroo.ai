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

    return app
