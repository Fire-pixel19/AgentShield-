"""Authenticated FastAPI gateway routes (M5.2): auth, MCP, admin, audit, traces, chat."""

from __future__ import annotations

from typing import Any, Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from agentshield.approvals import ApprovalError, ApprovalReceipt
from agentshield.core.logging import get_correlation_id
from agentshield.core.models import DecisionRecord, ErrorEnvelope, ToolCall
from agentshield.identity import AuthContext, AuthenticationError, Role, UserPrincipal
from agentshield.provenance import SensitivityLevel
from agentshield.registry import McpServerRecord, RegistryError, ToolRecord
from agentshield.registry.drift import reapprove_tool_version
from apps.api.deps import GatewayContainer


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=256)


class LoginResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105
    user_id: str
    username: str
    role: Role


class CreateSessionResponse(BaseModel):
    session_id: str
    agent_id: str
    user_id: str
    role: Role


class RegisterServerBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    server_id: str = Field(min_length=1, max_length=128)
    display_name: str = Field(min_length=1, max_length=256)
    endpoint_url: str = Field(min_length=1, max_length=1024)
    transport: Literal["streamable_http", "stdio"] = "streamable_http"
    credential_ref: str | None = Field(default=None, max_length=256)
    status: Literal["active", "disabled"] = "active"


class ReapproveToolBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    qualified_tool_id: str = Field(min_length=3, max_length=257)
    expected_fingerprint: str = Field(min_length=64, max_length=64)


class McpToolCallBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    server_id: str = Field(min_length=1, max_length=128)
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    session_id: str = Field(min_length=1, max_length=128)
    tool_fingerprint: str | None = Field(default=None, min_length=64, max_length=64)
    idempotency_key: str | None = Field(default=None, max_length=128)
    sensitivity: SensitivityLevel = SensitivityLevel.PUBLIC
    approval_receipt: ApprovalReceipt | None = None


class McpToolCallResponse(BaseModel):
    executed: bool
    decision: DecisionRecord
    output: Any = None
    error: ErrorEnvelope | None = None


class AuditVerifyResponse(BaseModel):
    session_id: str
    ok: bool
    error: str | None
    event_count: int


class TraceEventResponse(BaseModel):
    event_id: str
    session_id: str
    correlation_id: str
    sequence: int
    stage: str
    summary: str
    metadata: dict[str, Any]
    occurred_at: str


class ChatBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str = Field(min_length=1, max_length=32_768)
    session_id: str | None = Field(default=None, max_length=128)
    max_output_sensitivity: SensitivityLevel = SensitivityLevel.INTERNAL


class ChatResponse(BaseModel):
    session_id: str
    disposition: str
    delivered_text: str | None
    session_taint: str
    tool_call_count: int
    trace_count: int
    reasons: list[str]


def _extract_bearer(authorization: str | None) -> str:
    if not authorization:
        raise HTTPException(status_code=401, detail="Missing Authorization header")
    parts = authorization.split(" ", maxsplit=1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(status_code=401, detail="Invalid Authorization bearer header")
    return parts[1].strip()


def create_api_router(container: GatewayContainer) -> APIRouter:
    """Create live authenticated gateway routes backed by GatewayContainer."""
    router = APIRouter()

    def require_user(
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> UserPrincipal:
        token = _extract_bearer(authorization)
        try:
            return container.identity.verify_user_jwt(token)
        except AuthenticationError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    def require_admin(user: UserPrincipal = Depends(require_user)) -> UserPrincipal:
        if user.role != Role.ADMIN:
            raise HTTPException(status_code=403, detail="Admin role required")
        return user

    def require_user_and_agent(
        user: UserPrincipal = Depends(require_user),
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
    ) -> tuple[UserPrincipal, str]:
        if not x_agent_token:
            raise HTTPException(status_code=401, detail="Missing X-Agent-Token header")
        try:
            agent = container.identity.authenticate_agent(x_agent_token)
        except AuthenticationError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        return user, agent.agent_id

    @router.post("/auth/token", response_model=LoginResponse, tags=["auth"])
    async def login(body: LoginRequest) -> LoginResponse:
        try:
            user = container.identity.authenticate_user(body.username, body.password)
        except AuthenticationError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        token = container.identity.issue_user_jwt(user)
        return LoginResponse(
            access_token=token,
            user_id=user.user_id,
            username=user.username,
            role=user.role,
        )

    @router.post(
        "/auth/sessions", response_model=CreateSessionResponse, status_code=201, tags=["auth"]
    )
    async def create_session(
        principal: tuple[UserPrincipal, str] = Depends(require_user_and_agent),
    ) -> CreateSessionResponse:
        user, agent_id = principal
        sid = container.identity.create_session(agent_id=agent_id, user_id=user.user_id)
        return CreateSessionResponse(
            session_id=sid,
            agent_id=agent_id,
            user_id=user.user_id,
            role=user.role,
        )

    @router.get("/mcp/tools/list", response_model=list[ToolRecord], tags=["mcp"])
    async def list_tools(
        server_id: str | None = Query(default=None),
        _user: UserPrincipal = Depends(require_user),
    ) -> list[ToolRecord]:
        return container.registry.list_tools(server_id=server_id)

    @router.post("/mcp/tools/call", response_model=McpToolCallResponse, tags=["mcp"])
    async def call_tool(
        body: McpToolCallBody,
        principal: tuple[UserPrincipal, str] = Depends(require_user_and_agent),
    ) -> McpToolCallResponse:
        user, agent_id = principal
        correlation_id = get_correlation_id() or str(uuid4())
        auth_ctx = AuthContext(
            user_id=user.user_id,
            user_role=user.role,
            agent_id=agent_id,
            session_id=body.session_id,
        )
        tool_call = ToolCall(
            server_id=body.server_id,
            tool_name=body.tool_name,
            arguments=body.arguments,
            tool_fingerprint=body.tool_fingerprint,
            idempotency_key=body.idempotency_key,
            correlation_id=correlation_id,
            session_id=body.session_id,
            agent_id=agent_id,
            user_id=user.user_id,
        )

        # If an approval receipt is supplied, verify and atomically consume before execution.
        receipt_id: str | None = None
        if body.approval_receipt is not None:
            if container.approval_verifier is None:
                raise HTTPException(
                    status_code=503,
                    detail="Approval public key not configured on gateway",
                )
            tool_rec = container.registry.get_tool(tool_call.qualified_tool_id)
            if tool_rec is None:
                raise HTTPException(status_code=404, detail="Tool not registered")
            from agentshield.core.hashing import sha256_canonical

            try:
                container.approval_verifier.verify_and_consume(
                    body.approval_receipt,
                    session_id=body.session_id,
                    agent_id=agent_id,
                    requester_user_id=user.user_id,
                    qualified_tool_id=tool_call.qualified_tool_id,
                    tool_fingerprint=tool_rec.current_fingerprint,
                    argument_hash=sha256_canonical(body.arguments),
                    policy_version=container.policy.policy_version,
                )
            except ApprovalError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            receipt_id = body.approval_receipt.receipt_id

        result = await container.interceptor.execute(
            auth_ctx,
            tool_call,
            sensitivity=body.sensitivity.value,
            approval_receipt_id=receipt_id,
        )
        container.traces.record(
            session_id=body.session_id,
            correlation_id=correlation_id,
            stage="interceptor",
            summary=(
                f"{tool_call.qualified_tool_id} -> "
                f"{result.decision.authorization.value}/{result.decision.disposition.value} "
                f"(executed={result.executed})"
            ),
            metadata={
                "qualified_tool_id": tool_call.qualified_tool_id,
                "authorization": result.decision.authorization.value,
                "disposition": result.decision.disposition.value,
                "executed": result.executed,
            },
        )
        return McpToolCallResponse(
            executed=result.executed,
            decision=result.decision,
            output=result.output,
            error=result.error,
        )

    @router.get("/admin/servers", response_model=list[McpServerRecord], tags=["admin"])
    async def list_servers(
        _admin: UserPrincipal = Depends(require_admin),
    ) -> list[McpServerRecord]:
        return container.registry.list_servers()

    @router.post(
        "/admin/servers",
        response_model=McpServerRecord,
        status_code=201,
        tags=["admin"],
    )
    async def register_server(
        body: RegisterServerBody,
        _admin: UserPrincipal = Depends(require_admin),
    ) -> McpServerRecord:
        try:
            return container.registry.register_server(
                server_id=body.server_id,
                display_name=body.display_name,
                endpoint_url=body.endpoint_url,
                transport=body.transport,
                credential_ref=body.credential_ref,
                status=body.status,
            )
        except RegistryError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/admin/tools", response_model=list[ToolRecord], tags=["admin"])
    async def admin_list_tools(
        _admin: UserPrincipal = Depends(require_admin),
    ) -> list[ToolRecord]:
        return container.registry.list_tools()

    @router.post("/admin/tools/reapprove", response_model=ToolRecord, tags=["admin"])
    async def reapprove_tool(
        body: ReapproveToolBody,
        admin: UserPrincipal = Depends(require_admin),
    ) -> ToolRecord:
        try:
            return reapprove_tool_version(
                container.registry,
                container.audit,
                qualified_tool_id=body.qualified_tool_id,
                expected_fingerprint=body.expected_fingerprint,
                approved_by=admin.username,
                correlation_id=get_correlation_id() or str(uuid4()),
            )
        except RegistryError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @router.get(
        "/audit/sessions/{session_id}/verify",
        response_model=AuditVerifyResponse,
        tags=["audit"],
    )
    async def verify_audit_chain(
        session_id: str,
        user: UserPrincipal = Depends(require_user),
    ) -> AuditVerifyResponse:
        if user.role not in (Role.ADMIN, Role.ANALYST):
            raise HTTPException(status_code=403, detail="Analyst or admin role required")
        events = container.audit.get_session_events(session_id)
        ok, error = container.audit.verify_session_chain(session_id)
        return AuditVerifyResponse(
            session_id=session_id,
            ok=ok,
            error=error,
            event_count=len(events),
        )

    @router.get("/audit/decisions", response_model=list[DecisionRecord], tags=["audit"])
    async def list_decisions(
        session_id: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        _user: UserPrincipal = Depends(require_user),
    ) -> list[DecisionRecord]:
        return container.audit.list_decisions(session_id=session_id, limit=limit)

    @router.get("/traces/{session_id}", response_model=list[TraceEventResponse], tags=["traces"])
    async def get_trace(
        session_id: str,
        _user: UserPrincipal = Depends(require_user),
    ) -> list[TraceEventResponse]:
        events = container.traces.get_trace(session_id)
        return [
            TraceEventResponse(
                event_id=ev.event_id,
                session_id=ev.session_id,
                correlation_id=ev.correlation_id,
                sequence=ev.sequence,
                stage=ev.stage,
                summary=ev.summary,
                metadata=ev.metadata,
                occurred_at=ev.occurred_at.isoformat(),
            )
            for ev in events
        ]

    @router.post("/chat", response_model=ChatResponse, tags=["agent"])
    async def chat(
        body: ChatBody,
        principal: tuple[UserPrincipal, str] = Depends(require_user_and_agent),
    ) -> ChatResponse:
        user, agent_id = principal
        session_id = body.session_id or container.identity.create_session(
            agent_id=agent_id,
            user_id=user.user_id,
        )
        correlation_id = get_correlation_id() or str(uuid4())
        auth_ctx = AuthContext(
            user_id=user.user_id,
            user_role=user.role,
            agent_id=agent_id,
            session_id=session_id,
        )
        result = await container.agent.run(
            auth_ctx,
            body.message,
            correlation_id=correlation_id,
            max_output_sensitivity=body.max_output_sensitivity,
        )
        return ChatResponse(
            session_id=session_id,
            disposition=result.final_output.disposition.value,
            delivered_text=result.final_output.delivered_text,
            session_taint=result.session_taint.value,
            tool_call_count=len(result.tool_results),
            trace_count=result.trace_count,
            reasons=result.final_output.reasons,
        )

    return router
