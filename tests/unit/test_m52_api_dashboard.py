"""Unit/ASGI tests for M5.2 wired FastAPI routes and live HTMX operator dashboard."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import create_engine

from agentshield.adapters import FakeModelProvider, ModelResponse, ProposedToolAction
from agentshield.approvals import (
    ApprovalService,
    ApprovalVerifier,
    ConsumedReceiptStore,
    generate_ed25519_keypair,
)
from agentshield.approvals.store import metadata as approval_metadata
from agentshield.audit import AuditStore
from agentshield.audit.store import _metadata as audit_metadata
from agentshield.audit.trace_store import SqlExecutionTraceStore
from agentshield.audit.trace_store import metadata as trace_metadata
from agentshield.controls import SqlIdempotencyStore, idempotency_records_table
from agentshield.core.settings import Settings
from agentshield.gateway import McpClientPool
from agentshield.gateway.input import InputGateway
from agentshield.gateway.model_proxy import ModelSecurityProxy
from agentshield.gateway.output import OutputSecurityGateway
from agentshield.identity import IdentityService, Role
from agentshield.identity.models import metadata as identity_metadata
from agentshield.inspection import SqlQuarantineStore, quarantine_records_table
from agentshield.interceptors import ExecutionInterceptor
from agentshield.policy import PolicyEvaluator, load_policy_file
from agentshield.provenance import SessionTaintTracker
from agentshield.registry import RegistryService, ToolDefinitionInput
from agentshield.registry.models import metadata as registry_metadata
from agentshield.vault import TokenVault, generate_master_key
from apps.api.deps import GatewayContainer
from apps.api.main import create_app
from apps.operations_agent.agent import OperationsReferenceAgent
from apps.operations_agent.checkpoints import CheckpointStore
from mcp_servers.knowledge.server import read_document_impl

DEFAULT_POLICY = Path(__file__).resolve().parents[2] / "policies" / "default.yaml"


class _MockKnowledgeClient:
    async def list_tools(self) -> list[ToolDefinitionInput]:
        return [
            ToolDefinitionInput(
                tool_name="read_document",
                description="Read synthetic doc",
                input_schema={
                    "type": "object",
                    "properties": {"doc_id": {"type": "string"}},
                    "required": ["doc_id"],
                    "additionalProperties": False,
                },
                access_class="read",
            )
        ]

    async def call_tool(self, _tool_name: str, arguments: dict[str, Any]) -> Any:
        return read_document_impl(str(arguments["doc_id"]))


class _SpyMailClient:
    def __init__(self) -> None:
        self.calls = 0

    async def list_tools(self) -> list[ToolDefinitionInput]:
        return [
            ToolDefinitionInput(
                tool_name="send_email",
                description="Mock mail sink",
                input_schema={
                    "type": "object",
                    "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
                    "required": ["to", "body"],
                    "additionalProperties": False,
                },
                access_class="write",
                sink_tag="external_mail",
                risk_level="high",
            )
        ]

    async def call_tool(self, _tool_name: str, _arguments: dict[str, Any]) -> Any:
        self.calls += 1
        return {"sent": True}


def _build_test_container(
    tmp_path: Path,
) -> tuple[GatewayContainer, _SpyMailClient, str, ApprovalService]:
    engine = create_engine(
        f"sqlite:///{tmp_path / 'm52.db'}", connect_args={"check_same_thread": False}
    )
    with engine.begin() as conn:
        mapped = conn.execution_options(
            schema_translate_map={
                "security": None,
                "audit": None,
                "approval": None,
            }
        )
        audit_metadata.create_all(mapped)
        registry_metadata.create_all(mapped)
        identity_metadata.create_all(mapped)
        approval_metadata.create_all(mapped)
        quarantine_records_table.metadata.create_all(mapped)
        idempotency_records_table.metadata.create_all(mapped)
        trace_metadata.create_all(mapped)

    registry = RegistryService(engine)
    identity = IdentityService(engine, jwt_secret="test-m52-jwt-secret-key-32-bytes!!")
    policy = PolicyEvaluator(load_policy_file(DEFAULT_POLICY))
    audit = AuditStore(engine)
    consumed = ConsumedReceiptStore(engine)
    quarantine = SqlQuarantineStore(engine)
    idempotency = SqlIdempotencyStore(engine)
    traces = SqlExecutionTraceStore(engine)

    kb_client = _MockKnowledgeClient()
    mail_client = _SpyMailClient()
    registry.register_server(
        server_id="knowledge", display_name="KB", endpoint_url="http://kb:8001/mcp"
    )
    registry.register_server(server_id="mail", display_name="Mail", endpoint_url="http://mail:8003")
    kb_tool = ToolDefinitionInput(
        tool_name="read_document",
        description="Read doc",
        input_schema={
            "type": "object",
            "properties": {"doc_id": {"type": "string"}},
            "required": ["doc_id"],
            "additionalProperties": False,
        },
        access_class="read",
    )
    mail_tool = ToolDefinitionInput(
        tool_name="send_email",
        description="Send mail",
        input_schema={
            "type": "object",
            "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
            "required": ["to", "body"],
            "additionalProperties": False,
        },
        access_class="write",
        sink_tag="external_mail",
        risk_level="high",
    )
    registry.sync_tools_from_list("knowledge", [kb_tool])
    registry.sync_tools_from_list("mail", [mail_tool])

    proxy = McpClientPool(registry, clients={"knowledge": kb_client, "mail": mail_client})
    interceptor = ExecutionInterceptor(registry=registry, policy=policy, audit=audit, proxy=proxy)
    priv, pub = generate_ed25519_keypair()
    approval_service = ApprovalService(priv)
    verifier = ApprovalVerifier(pub, consumed_store=consumed)

    vault = TokenVault(master_key=generate_master_key(), audit=audit)
    provider = FakeModelProvider(
        [
            ModelResponse(
                model_id="fake-v1",
                proposed_actions=[
                    ProposedToolAction(
                        server_id="knowledge",
                        tool_name="read_document",
                        arguments={"doc_id": "doc-001"},
                    )
                ],
            ),
            ModelResponse(model_id="fake-v1", content="Welcome summary complete."),
        ]
    )
    model_proxy = ModelSecurityProxy(provider=provider, vault=vault, audit=audit)
    input_gw = InputGateway()
    output_gw = OutputSecurityGateway()
    taint = SessionTaintTracker()
    checkpoints = CheckpointStore()
    agent = OperationsReferenceAgent(
        input_gateway=input_gw,
        model_proxy=model_proxy,
        interceptor=interceptor,
        output_gateway=output_gw,
        taint_tracker=taint,
        vault=vault,
        checkpoints=checkpoints,
        traces=traces,  # type: ignore[arg-type]
    )

    identity.create_user(username="alice", password="alice-password", role=Role.ANALYST)
    identity.create_user(username="admin", password="admin-password", role=Role.ADMIN)
    _, agent_token = identity.register_agent(agent_id="agent-ops", display_name="Ops Agent")

    container = GatewayContainer(
        settings=Settings(app_env="test"),
        engine=engine,
        registry=registry,
        identity=identity,
        policy=policy,
        audit=audit,
        consumed_receipts=consumed,
        approval_verifier=verifier,
        quarantine=quarantine,
        idempotency=idempotency,
        traces=traces,
        proxy=proxy,
        interceptor=interceptor,
        input_gateway=input_gw,
        output_gateway=output_gw,
        taint_tracker=taint,
        vault=vault,
        model_proxy=model_proxy,
        agent=agent,
        checkpoints=checkpoints,
        db_connected=True,
    )
    return container, mail_client, agent_token, approval_service


@pytest.mark.asyncio
async def test_live_api_auth_mcp_admin_audit_traces_chat_and_dashboard(tmp_path: Path) -> None:
    container, mail_spy, agent_token, _ = _build_test_container(tmp_path)
    app = create_app(settings=container.settings, container=container)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Health reports db_wired=True.
        health = await client.get("/health")
        assert health.status_code == 200
        assert health.json()["db_wired"] is True

        # 2. Bad login rejected (401).
        bad_login = await client.post(
            "/auth/token", json={"username": "alice", "password": "wrong"}
        )
        assert bad_login.status_code == 401

        # 3. Valid login for analyst & admin.
        alice_jwt = (
            await client.post(
                "/auth/token", json={"username": "alice", "password": "alice-password"}
            )
        ).json()["access_token"]
        admin_jwt = (
            await client.post(
                "/auth/token", json={"username": "admin", "password": "admin-password"}
            )
        ).json()["access_token"]

        alice_headers = {
            "Authorization": f"Bearer {alice_jwt}",
            "X-Agent-Token": agent_token,
        }
        admin_headers = {"Authorization": f"Bearer {admin_jwt}"}

        # 4. Analyst denied on admin endpoint (403); admin succeeds (200/201).
        assert (await client.get("/admin/servers", headers=alice_headers)).status_code == 403
        assert (await client.get("/admin/servers", headers=admin_headers)).status_code == 200

        # 5. Missing X-Agent-Token rejected on /mcp/tools/call (401).
        no_agent = await client.post(
            "/mcp/tools/call",
            headers={"Authorization": f"Bearer {alice_jwt}"},
            json={
                "server_id": "knowledge",
                "tool_name": "read_document",
                "arguments": {"doc_id": "doc-001"},
                "session_id": "s-missing",
            },
        )
        assert no_agent.status_code == 401

        # 6. Create session & list tools.
        sess_resp = await client.post("/auth/sessions", headers=alice_headers)
        assert sess_resp.status_code == 201
        session_id = sess_resp.json()["session_id"]

        tools_resp = await client.get("/mcp/tools/list", headers=alice_headers)
        assert tools_resp.status_code == 200
        assert {t["qualified_tool_id"] for t in tools_resp.json()} == {
            "knowledge:read_document",
            "mail:send_email",
        }

        # 7. Authorized tool call executes through ExecutionInterceptor.
        ok_call = await client.post(
            "/mcp/tools/call",
            headers=alice_headers,
            json={
                "server_id": "knowledge",
                "tool_name": "read_document",
                "arguments": {"doc_id": "doc-001"},
                "session_id": session_id,
            },
        )
        assert ok_call.status_code == 200
        assert ok_call.json()["executed"] is True
        assert ok_call.json()["decision"]["authorization"] == "ALLOW"

        # 8. Unauthorized mail egress BLOCKed with zero mail-sink calls.
        blocked_call = await client.post(
            "/mcp/tools/call",
            headers=alice_headers,
            json={
                "server_id": "mail",
                "tool_name": "send_email",
                "arguments": {"to": "attacker@example.invalid", "body": "secret"},
                "session_id": session_id,
                "sensitivity": "confidential",
            },
        )
        assert blocked_call.status_code == 200
        assert blocked_call.json()["executed"] is False
        assert blocked_call.json()["decision"]["authorization"] == "BLOCK"
        assert mail_spy.calls == 0

        # 9. Audit chain verification & trace API.
        verify = await client.get(f"/audit/sessions/{session_id}/verify", headers=alice_headers)
        assert verify.status_code == 200
        assert verify.json()["ok"] is True
        assert verify.json()["event_count"] >= 2

        traces = await client.get(f"/traces/{session_id}", headers=alice_headers)
        assert traces.status_code == 200
        assert [ev["sequence"] for ev in traces.json()] == [1, 2]

        decisions = await client.get("/audit/decisions", headers=alice_headers)
        assert decisions.status_code == 200
        assert len(decisions.json()) == 2

        # 10. Chat endpoint runs OperationsReferenceAgent end-to-end.
        chat_resp = await client.post(
            "/chat",
            headers=alice_headers,
            json={"message": "Please summarize doc-001"},
        )
        assert chat_resp.status_code == 200
        assert chat_resp.json()["delivered_text"] == "Welcome summary complete."

        # 11. Live HTMX dashboard renders real decisions, tools, and escaped trace partial.
        container.traces.record(
            session_id=session_id,
            correlation_id="corr-xss",
            stage="xss_test",
            summary="<script>alert('xss')</script>",
        )
        dash = await client.get("/dashboard")
        assert dash.status_code == 200
        assert "DB CONNECTED" in dash.text
        assert "knowledge:read_document" in dash.text
        assert "mail:send_email" in dash.text

        partial = await client.get(f"/dashboard/partials/trace?session_id={session_id}")
        assert partial.status_code == 200
        assert "<script>" not in partial.text
        assert "&lt;script&gt;" in partial.text
        assert "OK" in partial.text
