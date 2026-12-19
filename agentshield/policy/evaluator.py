"""Deterministic default-deny, deny-overrides policy evaluator (POL-02, ADR-001, ADR-005)."""

from __future__ import annotations

from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field

from agentshield.core.hashing import sha256_canonical
from agentshield.core.models import (
    Authorization,
    ContentDisposition,
    DecisionRecord,
    ToolCall,
)
from agentshield.policy.loader import LoadedPolicy
from agentshield.policy.schema import PolicyRule

_AUTH_SEVERITY: dict[Authorization, int] = {
    Authorization.ALLOW: 1,
    Authorization.REQUIRE_APPROVAL: 2,
    Authorization.BLOCK: 3,
}

_DISP_SEVERITY: dict[ContentDisposition, int] = {
    ContentDisposition.ACCEPT: 1,
    ContentDisposition.RESTRICT: 2,
    ContentDisposition.QUARANTINE: 3,
    ContentDisposition.REJECT: 4,
}

_SENSITIVITY_RANK: dict[str, int] = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "secret": 3,
}


class EvaluationContext(BaseModel):
    """Inputs supplied to the deterministic policy evaluator."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    user_role: str = Field(min_length=1, max_length=64)
    destination: str | None = Field(default=None, max_length=512)
    sensitivity: str = Field(default="public")
    approval_receipt_id: str | None = Field(default=None, max_length=128)


@dataclass(frozen=True)
class EvaluationResult:
    """Decision record plus dry-run and transform metadata."""

    decision: DecisionRecord
    transforms: tuple[str, ...]
    dry_run: bool


def _tool_matches(pattern: str, qualified_tool_id: str) -> bool:
    if pattern == qualified_tool_id:
        return True
    p_server, p_tool = pattern.split(":", maxsplit=1)
    t_server, t_tool = qualified_tool_id.split(":", maxsplit=1)
    server_ok = p_server in ("*", t_server)
    tool_ok = p_tool in ("*", t_tool)
    return server_ok and tool_ok


def _rule_matches(rule: PolicyRule, call: ToolCall, context: EvaluationContext) -> bool:
    match = rule.match
    if match.roles and context.user_role not in match.roles:
        return False
    if match.agents and call.agent_id not in match.agents:
        return False
    if match.qualified_tools and not any(
        _tool_matches(pattern, call.qualified_tool_id) for pattern in match.qualified_tools
    ):
        return False
    if match.destinations:
        if context.destination is None:
            return False
        dest_lower = context.destination.strip().lower()
        allowed_lower = {d.strip().lower() for d in match.destinations}
        if dest_lower not in allowed_lower:
            return False
    if match.min_sensitivity is not None:
        current_rank = _SENSITIVITY_RANK.get(context.sensitivity, _SENSITIVITY_RANK["secret"])
        required_rank = _SENSITIVITY_RANK[match.min_sensitivity]
        if current_rank < required_rank:
            return False
    return True


class PolicyEvaluator:
    """Pure, deterministic policy evaluator with no model calls or side effects."""

    def __init__(self, loaded_policy: LoadedPolicy) -> None:
        self._policy = loaded_policy.document
        self._content_hash = loaded_policy.content_hash
        # Deterministic ordering by (priority, id).
        self._rules = tuple(sorted(self._policy.rules, key=lambda r: (r.priority, r.id)))

    @property
    def policy_version(self) -> str:
        return self._policy.policy_version

    @property
    def content_hash(self) -> str:
        return self._content_hash

    def evaluate(
        self,
        call: ToolCall,
        context: EvaluationContext,
        *,
        dry_run: bool = False,
    ) -> EvaluationResult:
        """Evaluate a validated ToolCall under default-deny, deny-overrides semantics."""
        matched = [rule for rule in self._rules if _rule_matches(rule, call, context)]
        argument_hash = sha256_canonical(call.arguments)

        if not matched:
            decision = DecisionRecord(
                correlation_id=call.correlation_id,
                session_id=call.session_id,
                agent_id=call.agent_id,
                user_id=call.user_id,
                qualified_tool_id=call.qualified_tool_id,
                authorization=self._policy.default_authorization,
                disposition=self._policy.default_disposition,
                effective_permitted=False,
                policy_version=self._policy.policy_version,
                rule_ids=["DEFAULT_DENY"],
                reasons=["No policy rule matched; default-deny applied (ADR-005)"],
                argument_hash=argument_hash,
                approval_receipt_id=context.approval_receipt_id,
            )
            return EvaluationResult(decision=decision, transforms=(), dry_run=dry_run)

        # Deny-overrides across all matching rules.
        winning_auth = max(
            (rule.effect.authorization for rule in matched),
            key=lambda outcome: _AUTH_SEVERITY[outcome],
        )
        winning_disp = max(
            (rule.effect.disposition for rule in matched),
            key=lambda disp: _DISP_SEVERITY[disp],
        )

        # Collect reasons & transforms deterministically.
        rule_ids = [rule.id for rule in matched]
        reasons = [f"{rule.id}: {rule.effect.reason}" for rule in matched]
        transforms: list[str] = []
        if winning_disp == ContentDisposition.RESTRICT:
            for rule in matched:
                for transform in rule.effect.transforms:
                    if transform not in transforms:
                        transforms.append(transform)

        allowed_disp = winning_disp in (ContentDisposition.ACCEPT, ContentDisposition.RESTRICT)
        auth_ok = winning_auth == Authorization.ALLOW or (
            winning_auth == Authorization.REQUIRE_APPROVAL
            and context.approval_receipt_id is not None
            and context.approval_receipt_id.strip() != ""
        )
        effective_permitted = auth_ok and allowed_disp

        decision = DecisionRecord(
            correlation_id=call.correlation_id,
            session_id=call.session_id,
            agent_id=call.agent_id,
            user_id=call.user_id,
            qualified_tool_id=call.qualified_tool_id,
            authorization=winning_auth,
            disposition=winning_disp,
            effective_permitted=effective_permitted,
            policy_version=self._policy.policy_version,
            rule_ids=rule_ids,
            reasons=reasons,
            argument_hash=argument_hash,
            approval_receipt_id=context.approval_receipt_id,
        )
        return EvaluationResult(
            decision=decision,
            transforms=tuple(transforms),
            dry_run=dry_run,
        )
