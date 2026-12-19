"""Confused-deputy rule: effective permission = user AND agent AND tool (CNF-01)."""

from __future__ import annotations

from collections.abc import Set as AbstractSet


def evaluate_effective_permission(
    *,
    qualified_tool_id: str,
    user_permissions: AbstractSet[str],
    agent_permissions: AbstractSet[str],
    tool_enabled: bool,
) -> tuple[bool, str]:
    """Ensure an agent never exceeds the requesting user's rights."""
    if not tool_enabled:
        return False, f"Tool {qualified_tool_id!r} is disabled or quarantined"
    if qualified_tool_id not in user_permissions:
        return (
            False,
            f"User lacks permission for {qualified_tool_id!r} (confused-deputy guard, CNF-01)",
        )
    if qualified_tool_id not in agent_permissions:
        return False, f"Agent lacks capability for {qualified_tool_id!r}"
    return True, "Effective permission granted (user AND agent AND tool)"
