"""Independent Approval Service FastAPI app (APR-01, ADR-008)."""

from __future__ import annotations

from typing import Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict

from agentshield.approvals import (
    ApprovalError,
    ApprovalReceipt,
    ApprovalRequest,
    ApprovalService,
    generate_ed25519_keypair,
)
from agentshield.approvals.service import public_key_to_b64


class CreateApprovalBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str
    agent_id: str
    requester_user_id: str
    qualified_tool_id: str
    tool_fingerprint: str
    validated_arguments: dict[str, object]
    policy_version: str
    risk_level: Literal["low", "medium", "high", "critical"] = "high"
    untrusted_origin_highlights: tuple[str, ...] = ()


class ApproveBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approver_user_id: str
    ttl_seconds: int = 300


def create_approval_app(service: ApprovalService | None = None) -> FastAPI:
    """Create the separate Approval Service FastAPI app."""
    active_service = service
    if active_service is None:
        priv, _ = generate_ed25519_keypair()
        active_service = ApprovalService(priv)

    app = FastAPI(title="AgentShield Approval Service", version="0.1.0")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "agentshield-approval"}

    @app.get("/public-key")
    async def public_key() -> dict[str, str]:
        return {
            "algorithm": "Ed25519",
            "public_key_b64": public_key_to_b64(active_service.public_key),
        }

    @app.post("/requests", response_model=ApprovalRequest, status_code=201)
    async def create_request(body: CreateApprovalBody) -> ApprovalRequest:
        return active_service.create_request(**body.model_dump())

    @app.get("/requests", response_model=list[ApprovalRequest])
    async def list_requests(status: str | None = None) -> list[ApprovalRequest]:
        return active_service.list_requests(status=status)

    @app.post("/requests/{request_id}/approve", response_model=ApprovalReceipt)
    async def approve_request(request_id: str, body: ApproveBody) -> ApprovalReceipt:
        try:
            return active_service.approve(
                request_id,
                approver_user_id=body.approver_user_id,
                ttl_seconds=body.ttl_seconds,
            )
        except ApprovalError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.post("/requests/{request_id}/reject", response_model=ApprovalRequest)
    async def reject_request(request_id: str) -> ApprovalRequest:
        try:
            return active_service.reject(request_id)
        except ApprovalError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    return app


app = create_approval_app()
