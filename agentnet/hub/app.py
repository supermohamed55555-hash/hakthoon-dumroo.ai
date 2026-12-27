"""FastAPI Hub application (Phase 2: Identity, Registration, Signed Requests)."""

import os
import secrets
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request

from agentnet.common.models import AgentRegisterRequest, OwnerRegisterRequest
from agentnet.config import DEFAULT_DB_PATH
from agentnet.hub.audit import append_audit, verify_audit_chain
from agentnet.hub.auth import verify_admin_token, verify_agent_request
from agentnet.hub.db import init_db
from agentnet.hub.registry import (
    RegistryError,
    approve_owner,
    list_agents,
    register_agent,
    register_owner,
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

    return app
