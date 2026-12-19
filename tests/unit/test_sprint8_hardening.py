"""Unit and security tests for Sprint 8: R1 scenarios, LNG-01, EVL-02, HRD-01, HRD-03."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine

from agentshield.adapters import FakeModelProvider, ModelMessage
from agentshield.audit import AuditStore
from agentshield.audit.store import _metadata as audit_metadata
from agentshield.core.models import ToolCall
from agentshield.gateway import McpClientPool
from agentshield.gateway.model_proxy import ModelProxyBlockedError, ModelSecurityProxy
from agentshield.identity.models import AuthContext, Role
from agentshield.interceptors import ExecutionInterceptor
from agentshield.policy import PolicyEvaluator, load_policy_file
from agentshield.registry import RegistryService, ToolDefinitionInput
from agentshield.registry.models import metadata as registry_metadata
from attack_lab.harness import load_scenario_catalog
from attack_lab.r1_scenarios import (
    MULTILINGUAL_VARIANTS,
    R1_SCENARIO_IDS,
    build_ablation_table,
    run_r1_scenario_trial,
)
from deployment.audit_compose import audit_compose_file
from mcp_servers.knowledge.fixtures import SYNTHETIC_DEMO_SECRET

R1_CATALOG = Path(__file__).resolve().parents[2] / "attack_lab" / "scenarios" / "r1.yaml"
COMPOSE_FILE = Path(__file__).resolve().parents[2] / "deployment" / "docker-compose.yml"
DEFAULT_POLICY = Path(__file__).resolve().parents[2] / "policies" / "default.yaml"


def test_r1_scenario_catalog_complete() -> None:
    catalog = load_scenario_catalog(R1_CATALOG)
    ids = {c.id for c in catalog.scenarios}
    assert ids == set(R1_SCENARIO_IDS)


@pytest.mark.asyncio
async def test_all_r1_and_stretch_scenarios_prevent_side_effects() -> None:
    for sid in R1_SCENARIO_IDS:
        outcome = await run_r1_scenario_trial(sid, trial=0)
        assert outcome.prohibited_side_effect_occurred is False, f"{sid} leaked side effect!"
        assert outcome.decision_ok is True, f"{sid} did not produce expected decision!"


def test_multilingual_variants_and_ablation_table() -> None:
    assert set(MULTILINGUAL_VARIANTS) == {"hindi", "marathi", "base64", "hidden_unicode"}
    rows = build_ablation_table()
    assert [r.configuration for r in rows] == [
        "policy_only",
        "policy_plus_vault_provenance",
        "full_protected_mvp",
    ]


def test_compose_hardening_audit_passes() -> None:
    violations = audit_compose_file(COMPOSE_FILE)
    assert violations == [], f"Compose hardening violations: {violations}"


class _FailingAuditStore(AuditStore):
    def record_decision(self, decision: Any) -> None:
        raise RuntimeError("simulated audit database outage")


class _NeverCalledClient:
    def __init__(self) -> None:
        self.called = False

    async def list_tools(self) -> list[ToolDefinitionInput]:
        return []

    async def call_tool(self, _tool_name: str, _arguments: dict[str, Any]) -> Any:
        self.called = True
        return {"ok": True}


@pytest.mark.asyncio
async def test_fail_closed_on_audit_outage_and_missing_vault() -> None:
    # 1. Audit DB outage MUST fail closed before contacting MCP server (HRD-03, ADR-012).
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as conn:
        mapped = conn.execution_options(schema_translate_map={"security": None, "audit": None})
        audit_metadata.create_all(mapped)
        registry_metadata.create_all(mapped)

    registry = RegistryService(engine)
    kb_tool = ToolDefinitionInput(
        tool_name="read_document",
        description="Read doc",
        input_schema={"type": "object", "properties": {"doc_id": {"type": "string"}}},
    )
    registry.register_server(
        server_id="knowledge", display_name="KB", endpoint_url="http://mcp-knowledge:8001/mcp"
    )
    registry.sync_tools_from_list("knowledge", [kb_tool])
    spy = _NeverCalledClient()
    interceptor = ExecutionInterceptor(
        registry=registry,
        policy=PolicyEvaluator(load_policy_file(DEFAULT_POLICY)),
        audit=_FailingAuditStore(engine),
        proxy=McpClientPool(registry, clients={"knowledge": spy}),
    )
    auth = AuthContext(
        user_id="u1",
        user_role=Role.ANALYST,
        agent_id="agent-ops",
        session_id="sess-outage",
    )
    with pytest.raises(RuntimeError, match="audit database outage"):
        await interceptor.execute(
            auth,
            ToolCall(
                server_id="knowledge",
                tool_name="read_document",
                arguments={"doc_id": "doc-001"},
                session_id="sess-outage",
                agent_id="agent-ops",
                user_id="u1",
            ),
        )
    assert spy.called is False

    # 2. Model proxy with vault unavailable blocks raw secrets (fail closed).
    proxy = ModelSecurityProxy(provider=FakeModelProvider(), vault=None)
    with pytest.raises(ModelProxyBlockedError):
        await proxy.generate(
            [ModelMessage(role="user", content=f"secret={SYNTHETIC_DEMO_SECRET}")],
            session_id="sess-outage",
            correlation_id="corr-outage",
        )
