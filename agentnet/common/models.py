"""Pydantic models for AgentNet API requests and responses."""

from pydantic import BaseModel, Field


class OwnerRegisterRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    public_key: str = Field(..., min_length=1)
    timestamp: str = Field(..., min_length=1)
    owner_signature: str = Field(..., min_length=1)


class OwnerResponse(BaseModel):
    owner_id: str
    name: str
    approved: bool


class AgentCard(BaseModel):
    owner_id: str = Field(..., min_length=1)
    agent_public_key: str = Field(..., min_length=1)
    name: str = Field(..., min_length=1, max_length=64)
    capabilities: list[str] = Field(default_factory=list)
    permissions: list[str] = Field(default_factory=list)
    allowed_task_types: list[str] = Field(default_factory=list)


class AgentRegisterRequest(BaseModel):
    card: AgentCard
    owner_signature: str = Field(..., min_length=1)
    agent_signature: str = Field(..., min_length=1)


class AgentProfileResponse(BaseModel):
    agent_id: str
    owner_id: str
    name: str
    capabilities: list[str]
    permissions: list[str]
    allowed_task_types: list[str]
    qualified: bool
    stopped: bool
    suspended: bool
    score: float
