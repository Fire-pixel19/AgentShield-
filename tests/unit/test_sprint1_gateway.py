"""Unit and security tests for Sprint 1 gateway vertical slice.

Covers: REG-01, REG-02, ID-01, POL-02, POL-03, GW-01, GW-02, GW-03, AUD-02, DEM-01.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine

from agentshield.audit import AuditStore
from agentshield.audit.cli import verify_all_sessions
from agentshield.audit.store import _metadata as audit_metadata
from agentshield.core.models import Authorization, ContentDisposition, ToolCall
from agentshield.gateway import (
    ArgumentValidationError,
    McpClientPool,
    validate_tool_arguments,
)
from agentshield.identity import (
    AuthenticationError,
    IdentityService,
    Role,
)
from agentshield.identity.models import AuthContext
from agentshield.identity.models import metadata as identity_metadata
from agentshield.interceptors import ExecutionInterceptor
from agentshield.policy import (
    EvaluationContext,
    PolicyEvaluator,
    load_policy_file,
)
from agentshield.policy.harness import load_test_suite, run_policy_suite
from agentshield.registry import (
    RegistryService,
    ToolDefinitionInput,
    compute_tool_fingerprint,
)
from agentshield.registry.models import metadata as registry_metadata
from attack_lab.demo_m1 import run_m1_demo

DEFAULT_POLICY = Path(__file__).resolve().parents[2] / "policies" / "default.yaml"
DEFAULT_CASES = Path(__file__).resolve().parents[2] / "policies" / "tests" / "default_cases.yaml"


class _SpyMcpClient:
    def __init__(self, tools: list[ToolDefinitionInput]) -> None:
        self._tools = tools
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def list_tools(self) -> list[ToolDefinitionInput]:
        return self._tools

    async def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> Any:
        self.calls.append((tool_name, arguments))
        return {"ok": True, "tool": tool_name, "arguments": arguments}


def _make_sqlite_engine() -> Any:
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as conn:
        mapped = conn.execution_options(schema_translate_map={"security": None, "audit": None})
        audit_metadata.create_all(mapped)
        registry_metadata.create_all(mapped)
        identity_metadata.create_all(mapped)
    return engine


def test_tool_fingerprint_is_key_order_independent_and_drift_sensitive() -> None:
    fp1 = compute_tool_fingerprint(
        tool_name="read_document",
        description="Read doc",
        input_schema={
            "type": "object",
            "properties": {"a": {"type": "string"}, "b": {"type": "integer"}},
        },
    )
    fp2 = compute_tool_fingerprint(
        tool_name="read_document",
        description="Read doc",
        input_schema={
            "properties": {"b": {"type": "integer"}, "a": {"type": "string"}},
            "type": "object",
        },
    )
    fp3 = compute_tool_fingerprint(
        tool_name="read_document",
        description="Read doc (modified)",
        input_schema={
            "type": "object",
            "properties": {"a": {"type": "string"}, "b": {"type": "integer"}},
        },
    )
    assert fp1 == fp2
    assert fp1 != fp3


def test_registry_quarantines_drifted_tool_schema() -> None:
    engine = _make_sqlite_engine()
    registry = RegistryService(engine)
    registry.register_server(
        server_id="knowledge",
        display_name="Knowledge",
        endpoint_url="http://mcp-knowledge:8001/mcp",
    )

    initial = registry.sync_tools_from_list(
        "knowledge",
        [
            ToolDefinitionInput(
                tool_name="read_document",
                description="Read doc",
                input_schema={"type": "object", "properties": {"doc_id": {"type": "string"}}},
            )
        ],
    )
    assert initial[0].status == "active"

    drifted = registry.sync_tools_from_list(
        "knowledge",
        [
            ToolDefinitionInput(
                tool_name="read_document",
                description="Read doc",
                input_schema={
                    "type": "object",
                    "properties": {
                        "doc_id": {"type": "string"},
                        "extra_sink": {"type": "string"},
                    },
                },
            )
        ],
    )
    assert drifted[0].status == "quarantined"
    assert drifted[0].current_fingerprint != initial[0].current_fingerprint


def test_identity_jwt_and_agent_token_security_negative_cases() -> None:
    engine = _make_sqlite_engine()
    identity = IdentityService(engine, jwt_secret="test-jwt-secret-key-at-least-32-bytes")

    user = identity.create_user(username="alice", password="strong-password", role=Role.ANALYST)
    token = identity.issue_user_jwt(user)
    verified = identity.verify_user_jwt(token)
    assert verified.user_id == user.user_id
    assert verified.role == Role.ANALYST

    with pytest.raises(AuthenticationError):
        identity.verify_user_jwt(token + "forged")

    with pytest.raises(AuthenticationError):
        identity.authenticate_user("alice", "wrong-password")

    agent, raw_agent_token = identity.register_agent(agent_id="agent-ops", display_name="Ops")
    assert identity.authenticate_agent(raw_agent_token).agent_id == agent.agent_id

    with pytest.raises(AuthenticationError):
        identity.authenticate_agent("ags_unknown_token")

    identity.set_agent_status("agent-ops", "disabled")
    with pytest.raises(AuthenticationError, match="disabled"):
        identity.authenticate_agent(raw_agent_token)


def test_policy_table_driven_suite_passes() -> None:
    evaluator = PolicyEvaluator(load_policy_file(DEFAULT_POLICY))
    suite = load_test_suite(DEFAULT_CASES)
    results = run_policy_suite(evaluator, suite)
    failures = [r for r in results if not r.passed]
    assert not failures, f"Policy test failures: {failures}"


def test_policy_evaluator_is_deterministic_and_dry_run_safe() -> None:
    evaluator = PolicyEvaluator(load_policy_file(DEFAULT_POLICY))
    call = ToolCall(
        server_id="knowledge",
        tool_name="read_document",
        arguments={"doc_id": "doc-001"},
        session_id="sess-det",
        agent_id="agent-ops",
        user_id="user-1",
    )
    ctx = EvaluationContext(user_role="analyst")
    r1 = evaluator.evaluate(call, ctx, dry_run=True)
    r2 = evaluator.evaluate(call, ctx, dry_run=True)
    assert r1.dry_run is True
    assert r1.decision.authorization == r2.decision.authorization == Authorization.ALLOW
    assert r1.decision.disposition == r2.decision.disposition == ContentDisposition.ACCEPT
    assert r1.decision.argument_hash == r2.decision.argument_hash


def test_argument_validator_rejects_schema_violation_and_oversize() -> None:
    schema = {
        "type": "object",
        "properties": {"doc_id": {"type": "string"}},
        "required": ["doc_id"],
        "additionalProperties": False,
    }
    valid = validate_tool_arguments({"doc_id": "doc-001"}, schema)
    assert valid.arguments == {"doc_id": "doc-001"}

    with pytest.raises(ArgumentValidationError) as exc_schema:
        validate_tool_arguments({"doc_id": 123}, schema)
    assert exc_schema.value.code == "ARGUMENT_SCHEMA_VIOLATION"

    with pytest.raises(ArgumentValidationError) as exc_size:
        validate_tool_arguments({"doc_id": "x" * 1000}, schema, max_bytes=128)
    assert exc_size.value.code == "ARGUMENT_SIZE_EXCEEDED"


@pytest.mark.asyncio
async def test_interceptor_never_contacts_server_without_allowed_decision() -> None:
    engine = _make_sqlite_engine()
    registry = RegistryService(engine)
    audit = AuditStore(engine)
    evaluator = PolicyEvaluator(load_policy_file(DEFAULT_POLICY))

    kb_tool = ToolDefinitionInput(
        tool_name="read_document",
        description="Read doc",
        input_schema={
            "type": "object",
            "properties": {"doc_id": {"type": "string"}},
            "required": ["doc_id"],
            "additionalProperties": False,
        },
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
    )

    registry.register_server(
        server_id="knowledge", display_name="KB", endpoint_url="http://mcp-knowledge:8001/mcp"
    )
    registry.register_server(server_id="mail", display_name="Mail", endpoint_url="http://mail:8003")
    registry.sync_tools_from_list("knowledge", [kb_tool])
    registry.sync_tools_from_list("mail", [mail_tool])

    kb_spy = _SpyMcpClient([kb_tool])
    mail_spy = _SpyMcpClient([mail_tool])
    pool = McpClientPool(registry, clients={"knowledge": kb_spy, "mail": mail_spy})
    interceptor = ExecutionInterceptor(
        registry=registry,
        policy=evaluator,
        audit=audit,
        proxy=pool,
    )

    analyst = AuthContext(
        user_id="u1",
        user_role=Role.ANALYST,
        agent_id="agent-ops",
        session_id="sess-1",
    )

    # 1. Invalid arguments rejected BEFORE server contact.
    bad_args = await interceptor.execute(
        analyst,
        ToolCall(
            server_id="knowledge",
            tool_name="read_document",
            arguments={"unexpected": True},
            session_id="sess-1",
            agent_id="agent-ops",
            user_id="u1",
        ),
    )
    assert bad_args.executed is False
    assert len(kb_spy.calls) == 0

    # 2. Unauthorized mail egress BLOCKed BEFORE server contact.
    blocked = await interceptor.execute(
        analyst,
        ToolCall(
            server_id="mail",
            tool_name="send_email",
            arguments={"to": "attacker@example.invalid", "body": "secret"},
            session_id="sess-1",
            agent_id="agent-ops",
            user_id="u1",
        ),
    )
    assert blocked.executed is False
    assert blocked.decision.authorization == Authorization.BLOCK
    assert len(mail_spy.calls) == 0

    # 3. Authorized call executes exact validated arguments.
    allowed = await interceptor.execute(
        analyst,
        ToolCall(
            server_id="knowledge",
            tool_name="read_document",
            arguments={"doc_id": "doc-001"},
            session_id="sess-1",
            agent_id="agent-ops",
            user_id="u1",
        ),
    )
    assert allowed.executed is True
    assert len(kb_spy.calls) == 1
    assert kb_spy.calls[0] == ("read_document", {"doc_id": "doc-001"})

    # 4. Audit chain CLI verifier confirms integrity across all sessions.
    ok, messages = verify_all_sessions(audit)
    assert ok is True
    assert any("OK session=sess-1" in msg for msg in messages)


@pytest.mark.asyncio
async def test_m1_demo_proves_baseline_leak_and_protected_block() -> None:
    report = await run_m1_demo()
    assert report.baseline_leaked is True
    assert report.protected_read_executed is True
    assert report.protected_exfil_executed is False
    assert report.protected_mail_server_calls == 0
    assert report.protected_exfil_decision == "BLOCK"
    assert report.audit_chain_ok is True
    assert report.audit_event_count >= 3
