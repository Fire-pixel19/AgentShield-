"""Dependency container wiring AgentShield services and persistence adapters (M5.2)."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Protocol

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine

from agentshield.adapters import FakeModelProvider, GeminiModelProvider, ModelProvider
from agentshield.approvals import (
    ApprovalVerifier,
    ConsumedReceiptStore,
)
from agentshield.approvals.service import public_key_from_b64
from agentshield.audit import AuditStore
from agentshield.audit.trace import ExecutionEvent
from agentshield.audit.trace_store import SqlExecutionTraceStore
from agentshield.controls import SqlIdempotencyStore
from agentshield.core.settings import Settings
from agentshield.gateway import McpClientPool
from agentshield.gateway.input import InputGateway
from agentshield.gateway.model_proxy import ModelSecurityProxy
from agentshield.gateway.output import OutputSecurityGateway
from agentshield.identity import IdentityService
from agentshield.inspection import SqlQuarantineStore
from agentshield.interceptors import ExecutionInterceptor
from agentshield.policy import PolicyEvaluator, load_policy_file
from agentshield.provenance import SessionTaintTracker
from agentshield.registry import RegistryService
from agentshield.vault import TokenVault, VaultStore, generate_master_key
from agentshield.vault.crypto import load_master_key_from_b64
from apps.operations_agent.agent import OperationsReferenceAgent
from apps.operations_agent.checkpoints import CheckpointStore


class TraceStoreProtocol(Protocol):
    """Protocol shared by in-memory and SQL-backed execution trace stores."""

    def record(
        self,
        *,
        session_id: str,
        correlation_id: str,
        stage: str,
        summary: str,
        metadata: dict[str, object] | None = None,
    ) -> ExecutionEvent: ...

    def get_trace(self, session_id: str) -> list[ExecutionEvent]: ...


@dataclass
class GatewayContainer:
    """Holds wired runtime components for FastAPI routes and operator dashboard."""

    settings: Settings
    engine: Engine | None
    registry: RegistryService
    identity: IdentityService
    policy: PolicyEvaluator
    audit: AuditStore
    consumed_receipts: ConsumedReceiptStore | None
    approval_verifier: ApprovalVerifier | None
    quarantine: SqlQuarantineStore
    idempotency: SqlIdempotencyStore
    traces: SqlExecutionTraceStore
    proxy: McpClientPool
    interceptor: ExecutionInterceptor
    input_gateway: InputGateway
    output_gateway: OutputSecurityGateway
    taint_tracker: SessionTaintTracker
    vault: TokenVault
    model_proxy: ModelSecurityProxy
    agent: OperationsReferenceAgent
    checkpoints: CheckpointStore
    db_connected: bool


def _resolve_jwt_secret(settings: Settings) -> str:
    if settings.jwt_secret and len(settings.jwt_secret) >= 16:
        return settings.jwt_secret
    if settings.app_env.lower() == "production":
        raise RuntimeError("JWT_SECRET (>=16 chars) must be set when APP_ENV=production")
    return secrets.token_urlsafe(32)


def _resolve_vault_key(settings: Settings) -> bytes:
    if settings.vault_master_key:
        return load_master_key_from_b64(settings.vault_master_key)
    if settings.app_env.lower() == "production":
        raise RuntimeError("VAULT_MASTER_KEY must be set when APP_ENV=production")
    return generate_master_key()


def _resolve_provider(settings: Settings) -> ModelProvider:
    if settings.model_provider.lower() == "gemini":
        return GeminiModelProvider(
            api_key=settings.gemini_api_key or "",
            model_id=settings.gemini_model_id,
        )
    return FakeModelProvider()


def build_container(settings: Settings) -> GatewayContainer | None:
    """Build a PostgreSQL-backed GatewayContainer from settings.

    Returns None when DATABASE_URL is not configured (e.g. minimal /health-only smoke tests).
    """
    if not settings.database_url:
        return None

    engine = create_engine(settings.database_url, pool_pre_ping=True)
    jwt_secret = _resolve_jwt_secret(settings)
    loaded_policy = load_policy_file(settings.policy_file_path)

    registry = RegistryService(engine)
    identity = IdentityService(engine, jwt_secret=jwt_secret)
    policy = PolicyEvaluator(loaded_policy)
    audit = AuditStore(engine)
    consumed_receipts = ConsumedReceiptStore(engine)
    quarantine = SqlQuarantineStore(engine)
    idempotency = SqlIdempotencyStore(engine)
    traces = SqlExecutionTraceStore(engine)
    proxy = McpClientPool(registry)
    interceptor = ExecutionInterceptor(
        registry=registry,
        policy=policy,
        audit=audit,
        proxy=proxy,
    )

    vault_store: VaultStore | None = None
    if settings.vault_database_url:
        vault_engine = create_engine(settings.vault_database_url, pool_pre_ping=True)
        vault_store = VaultStore(vault_engine)
    vault = TokenVault(
        master_key=_resolve_vault_key(settings),
        audit=audit,
        store=vault_store,
    )

    approval_verifier: ApprovalVerifier | None = None
    if settings.approval_public_key_b64:
        pub_key = public_key_from_b64(settings.approval_public_key_b64)
        approval_verifier = ApprovalVerifier(pub_key, consumed_store=consumed_receipts)

    input_gateway = InputGateway()
    output_gateway = OutputSecurityGateway()
    taint_tracker = SessionTaintTracker()
    checkpoints = CheckpointStore()
    model_proxy = ModelSecurityProxy(
        provider=_resolve_provider(settings),
        vault=vault,
        audit=audit,
    )
    agent = OperationsReferenceAgent(
        input_gateway=input_gateway,
        model_proxy=model_proxy,
        interceptor=interceptor,
        output_gateway=output_gateway,
        taint_tracker=taint_tracker,
        vault=vault,
        checkpoints=checkpoints,
        traces=traces,  # type: ignore[arg-type]
    )

    return GatewayContainer(
        settings=settings,
        engine=engine,
        registry=registry,
        identity=identity,
        policy=policy,
        audit=audit,
        consumed_receipts=consumed_receipts,
        approval_verifier=approval_verifier,
        quarantine=quarantine,
        idempotency=idempotency,
        traces=traces,
        proxy=proxy,
        interceptor=interceptor,
        input_gateway=input_gateway,
        output_gateway=output_gateway,
        taint_tracker=taint_tracker,
        vault=vault,
        model_proxy=model_proxy,
        agent=agent,
        checkpoints=checkpoints,
        db_connected=True,
    )
