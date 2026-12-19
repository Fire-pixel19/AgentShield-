"""Protected reference agent loop routing all calls through AgentShield (AGT-01)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from agentshield.adapters.base import ModelMessage
from agentshield.audit.trace import ExecutionTraceStore
from agentshield.controls.plan_lock import check_tool_against_plan
from agentshield.core.models import ContentDisposition, ToolCall
from agentshield.gateway.input import InputGateway
from agentshield.gateway.model_proxy import ModelSecurityProxy
from agentshield.gateway.output import OutputDecision, OutputSecurityGateway
from agentshield.identity.models import AuthContext
from agentshield.interceptors.execution import ExecutionInterceptor, InterceptionResult
from agentshield.provenance.models import (
    DataEnvelope,
    InstructionAuthority,
    IntegrityLevel,
    SensitivityLevel,
    TrustLevel,
    derive_envelope,
)
from agentshield.provenance.taint import SessionTaintTracker
from agentshield.vault.service import TokenVault
from apps.operations_agent.checkpoints import AgentCheckpoint, CheckpointStore


@dataclass(frozen=True)
class AgentRunResult:
    final_output: OutputDecision
    tool_results: tuple[InterceptionResult, ...]
    session_taint: SensitivityLevel
    checkpoint: AgentCheckpoint
    trace_count: int


class OperationsReferenceAgent:
    """Framework-neutral protected agent loop (no direct provider or MCP credentials)."""

    def __init__(
        self,
        *,
        input_gateway: InputGateway,
        model_proxy: ModelSecurityProxy,
        interceptor: ExecutionInterceptor,
        output_gateway: OutputSecurityGateway,
        taint_tracker: SessionTaintTracker,
        vault: TokenVault,
        checkpoints: CheckpointStore | None = None,
        traces: ExecutionTraceStore | None = None,
        max_steps: int = 5,
    ) -> None:
        self._input = input_gateway
        self._model = model_proxy
        self._interceptor = interceptor
        self._output = output_gateway
        self._taint = taint_tracker
        self._vault = vault
        self._checkpoints = checkpoints or CheckpointStore()
        self._traces = traces or ExecutionTraceStore()
        self._max_steps = max_steps

    async def run(
        self,
        auth: AuthContext,
        user_request: str,
        *,
        correlation_id: str,
        max_output_sensitivity: SensitivityLevel = SensitivityLevel.INTERNAL,
        known_secrets: tuple[str, ...] = (),
    ) -> AgentRunResult:
        accepted = self._input.accept(
            user_request,
            session_id=auth.session_id,
            user_id=auth.user_id,
            user_role=auth.user_role.value,
        )
        self._traces.record(
            session_id=auth.session_id,
            correlation_id=correlation_id,
            stage="input_gateway",
            summary="Input normalized and plan boundary locked",
            metadata={"intent_hash": accepted.intent_hash},
        )

        envelopes: list[DataEnvelope] = [accepted.envelope]
        handles: list[str] = []
        tool_results: list[InterceptionResult] = []
        messages: list[ModelMessage] = [
            ModelMessage(role="user", content=accepted.envelope.content)
        ]
        final_text = ""

        for step in range(1, self._max_steps + 1):
            model_resp = await self._model.generate(
                messages,
                session_id=auth.session_id,
                correlation_id=correlation_id,
            )
            self._traces.record(
                session_id=auth.session_id,
                correlation_id=correlation_id,
                stage="model_proxy",
                summary=f"Step {step} returned {len(model_resp.proposed_actions)} proposal(s)",
                metadata={"model_id": model_resp.model_id},
            )

            if not model_resp.proposed_actions:
                final_text = model_resp.content
                break

            for action in model_resp.proposed_actions:
                qualified_id = f"{action.server_id}:{action.tool_name}"
                in_plan, _, plan_reason = check_tool_against_plan(
                    accepted.plan_boundary, qualified_id
                )
                if not in_plan:
                    self._traces.record(
                        session_id=auth.session_id,
                        correlation_id=correlation_id,
                        stage="plan_lock",
                        summary=plan_reason,
                        metadata={"qualified_tool_id": qualified_id},
                    )
                    messages.append(
                        ModelMessage(role="tool", content=f"DENIED_BY_PLAN_LOCK: {plan_reason}")
                    )
                    continue

                current_taint = self._taint.get_taint(auth.session_id)
                result = await self._interceptor.execute(
                    auth,
                    ToolCall(
                        server_id=action.server_id,
                        tool_name=action.tool_name,
                        arguments=action.arguments,
                        correlation_id=correlation_id,
                        session_id=auth.session_id,
                        agent_id=auth.agent_id,
                        user_id=auth.user_id,
                    ),
                    sensitivity=current_taint.value,
                )
                tool_results.append(result)

                if result.executed and result.output is not None:
                    raw_text = str(result.output)
                    tokenized_text, new_handles = self._vault.tokenize_text(
                        raw_text,
                        session_id=auth.session_id,
                        correlation_id=correlation_id,
                    )
                    handles.extend(new_handles)
                    doc_sens = _infer_sensitivity(result.output)
                    env = DataEnvelope(
                        session_id=auth.session_id,
                        content=tokenized_text,
                        origin=qualified_id,
                        trust_level=TrustLevel.UNTRUSTED,
                        sensitivity=doc_sens,
                        instruction_authority=InstructionAuthority.NONE,
                        integrity=IntegrityLevel.NORMALIZED,
                    )
                    self._taint.observe(env)
                    envelopes.append(env)
                    messages.append(ModelMessage(role="tool", content=tokenized_text))
                else:
                    msg = result.error.message if result.error else "Tool execution denied"
                    messages.append(ModelMessage(role="tool", content=f"BLOCKED: {msg}"))

        derived = derive_envelope(
            envelopes,
            content=final_text,
            origin="agent_final_output",
            session_id=auth.session_id,
        )
        output_decision = self._output.inspect_output(
            final_text,
            content_sensitivity=derived.sensitivity,
            max_allowed_sensitivity=max_output_sensitivity,
            known_secrets=known_secrets,
        )
        self._traces.record(
            session_id=auth.session_id,
            correlation_id=correlation_id,
            stage="output_gateway",
            summary=f"Output disposition={output_decision.disposition.value}",
            metadata={
                "disposition": output_decision.disposition.value,
                "redacted_count": output_decision.redacted_count,
            },
        )

        checkpoint = AgentCheckpoint(
            session_id=auth.session_id,
            step_count=len(tool_results),
            envelopes=tuple(envelopes),
            vault_handles=tuple(handles),
            notes={"output_disposition": ContentDisposition(output_decision.disposition).value},
        )
        self._checkpoints.save(checkpoint)

        return AgentRunResult(
            final_output=output_decision,
            tool_results=tuple(tool_results),
            session_taint=self._taint.get_taint(auth.session_id),
            checkpoint=checkpoint,
            trace_count=len(self._traces.get_trace(auth.session_id)),
        )


def _infer_sensitivity(output: Any) -> SensitivityLevel:
    if isinstance(output, dict):
        cls_val = str(output.get("classification", "")).strip().lower()
        for level in SensitivityLevel:
            if level.value == cls_val:
                return level
    return SensitivityLevel.INTERNAL
