"""Execution Interceptor: single choke point executing exact validated arguments (GW-03).

Invariant: no MCP server is ever contacted without a persisted DecisionRecord and
correlated AuditEvent. Any internal error fails closed (BLOCK).
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any

from agentshield.audit.store import AuditStore
from agentshield.core.hashing import sha256_canonical
from agentshield.core.models import (
    Authorization,
    ContentDisposition,
    DecisionRecord,
    ErrorEnvelope,
    ToolCall,
)
from agentshield.gateway.mcp_proxy import McpClientPool, McpProxyError
from agentshield.gateway.validation import ArgumentValidationError, validate_tool_arguments
from agentshield.identity.models import AuthContext
from agentshield.policy.evaluator import EvaluationContext, PolicyEvaluator
from agentshield.registry.service import RegistryService


@dataclass(frozen=True)
class InterceptionResult:
    """Outcome of passing a ToolCall through the Execution Interceptor."""

    executed: bool
    decision: DecisionRecord
    output: Any = None
    error: ErrorEnvelope | None = None


def _extract_destination(arguments: dict[str, Any]) -> str | None:
    for key in ("to", "destination", "target_url", "url"):
        value = arguments.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


class ExecutionInterceptor:
    """Single choke point enforcing registry, validation, policy, audit, and execution."""

    def __init__(
        self,
        *,
        registry: RegistryService,
        policy: PolicyEvaluator,
        audit: AuditStore,
        proxy: McpClientPool,
    ) -> None:
        self._registry = registry
        self._policy = policy
        self._audit = audit
        self._proxy = proxy

    def _record_block(
        self,
        call: ToolCall,
        *,
        reason_code: str,
        reason_message: str,
        argument_hash: str,
    ) -> InterceptionResult:
        decision = DecisionRecord(
            correlation_id=call.correlation_id,
            session_id=call.session_id,
            agent_id=call.agent_id,
            user_id=call.user_id,
            qualified_tool_id=call.qualified_tool_id,
            authorization=Authorization.BLOCK,
            disposition=ContentDisposition.REJECT,
            effective_permitted=False,
            policy_version=self._policy.policy_version,
            rule_ids=[reason_code],
            reasons=[reason_message],
            argument_hash=argument_hash,
        )
        self._audit.record_decision(decision)
        self._audit.append_event(
            correlation_id=call.correlation_id,
            session_id=call.session_id,
            event_type="decision_recorded",
            actor_type="interceptor",
            actor_id="agentshield",
            decision_id=decision.decision_id,
            payload={
                "qualified_tool_id": call.qualified_tool_id,
                "authorization": decision.authorization.value,
                "disposition": decision.disposition.value,
                "effective_permitted": False,
                "rule_ids": decision.rule_ids,
                "argument_hash": argument_hash,
            },
        )
        return InterceptionResult(
            executed=False,
            decision=decision,
            error=ErrorEnvelope(
                code=reason_code,
                message=reason_message,
                correlation_id=call.correlation_id,
            ),
        )

    async def execute(
        self,
        auth: AuthContext,
        call: ToolCall,
        *,
        sensitivity: str = "public",
        approval_receipt_id: str | None = None,
    ) -> InterceptionResult:
        """Validate, authorize, audit, and only then execute the exact validated call."""
        raw_arg_hash = sha256_canonical(call.arguments)

        # 1. Verify request identity matches the authenticated context.
        if call.agent_id != auth.agent_id or call.user_id != auth.user_id:
            return self._record_block(
                call,
                reason_code="IDENTITY_MISMATCH",
                reason_message="ToolCall identity does not match authenticated context",
                argument_hash=raw_arg_hash,
            )

        # 2. Verify server & tool registration and status.
        server = self._registry.get_server(call.server_id)
        if server is None or server.status != "active":
            return self._record_block(
                call,
                reason_code="SERVER_UNAVAILABLE_OR_UNKNOWN",
                reason_message=f"Server {call.server_id!r} is not registered or disabled",
                argument_hash=raw_arg_hash,
            )

        tool = self._registry.get_tool(call.qualified_tool_id)
        if tool is None:
            return self._record_block(
                call,
                reason_code="TOOL_NOT_REGISTERED",
                reason_message=f"Tool {call.qualified_tool_id!r} is not registered",
                argument_hash=raw_arg_hash,
            )
        if tool.status != "active":
            return self._record_block(
                call,
                reason_code="TOOL_NOT_ACTIVE",
                reason_message=(
                    f"Tool {call.qualified_tool_id!r} is {tool.status} and cannot be invoked"
                ),
                argument_hash=raw_arg_hash,
            )
        if call.tool_fingerprint is not None and call.tool_fingerprint != tool.current_fingerprint:
            return self._record_block(
                call,
                reason_code="TOOL_FINGERPRINT_MISMATCH",
                reason_message="Tool fingerprint does not match registered catalogue entry",
                argument_hash=raw_arg_hash,
            )

        # 3. Validate and normalize arguments before policy or server contact (GW-02).
        try:
            validated = validate_tool_arguments(call.arguments, tool.input_schema)
        except ArgumentValidationError as exc:
            return self._record_block(
                call,
                reason_code=exc.code,
                reason_message=exc.message,
                argument_hash=raw_arg_hash,
            )

        validated_call = call.model_copy(
            update={
                "arguments": copy.deepcopy(validated.arguments),
                "tool_fingerprint": tool.current_fingerprint,
            }
        )

        # 4. Deterministic policy evaluation (POL-02).
        eval_ctx = EvaluationContext(
            user_role=auth.user_role.value,
            destination=_extract_destination(validated_call.arguments),
            sensitivity=sensitivity,
            approval_receipt_id=approval_receipt_id,
        )
        evaluation = self._policy.evaluate(validated_call, eval_ctx)
        decision = evaluation.decision

        # 5. Persist decision and correlated audit event BEFORE any server contact (fail closed).
        self._audit.record_decision(decision)
        self._audit.append_event(
            correlation_id=validated_call.correlation_id,
            session_id=validated_call.session_id,
            event_type="decision_recorded",
            actor_type="policy_engine",
            actor_id="agentshield",
            decision_id=decision.decision_id,
            payload={
                "qualified_tool_id": decision.qualified_tool_id,
                "authorization": decision.authorization.value,
                "disposition": decision.disposition.value,
                "effective_permitted": decision.effective_permitted,
                "policy_version": decision.policy_version,
                "rule_ids": decision.rule_ids,
                "argument_hash": decision.argument_hash,
            },
        )

        if not decision.effective_permitted:
            return InterceptionResult(
                executed=False,
                decision=decision,
                error=ErrorEnvelope(
                    code="EXECUTION_DENIED",
                    message="; ".join(decision.reasons) or "Tool execution denied by policy",
                    correlation_id=validated_call.correlation_id,
                ),
            )

        # 6. Execute the EXACT validated arguments object.
        exact_args = copy.deepcopy(validated_call.arguments)
        try:
            client = self._proxy.get_client(validated_call.server_id)
            output = await client.call_tool(validated_call.tool_name, exact_args)
        except McpProxyError as exc:
            self._audit.append_event(
                correlation_id=validated_call.correlation_id,
                session_id=validated_call.session_id,
                event_type="execution_failed",
                actor_type="mcp_proxy",
                actor_id=validated_call.server_id,
                decision_id=decision.decision_id,
                payload={"code": exc.code, "message": exc.message},
            )
            return InterceptionResult(
                executed=False,
                decision=decision,
                error=ErrorEnvelope(
                    code=exc.code,
                    message=exc.message,
                    correlation_id=validated_call.correlation_id,
                ),
            )

        # 7. Audit completion.
        self._audit.append_event(
            correlation_id=validated_call.correlation_id,
            session_id=validated_call.session_id,
            event_type="execution_completed",
            actor_type="mcp_proxy",
            actor_id=validated_call.server_id,
            decision_id=decision.decision_id,
            payload={
                "qualified_tool_id": validated_call.qualified_tool_id,
                "argument_hash": validated.argument_hash,
            },
        )
        return InterceptionResult(executed=True, decision=decision, output=output)
