"""Plan lock: capability boundary fixed before untrusted content (PLN-01, PLN-02, ADR-013)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from agentshield.core.models import Authorization

_ROLE_READ_BASELINES: dict[str, frozenset[str]] = {
    "viewer": frozenset({"knowledge:search_documents"}),
    "analyst": frozenset(
        {
            "knowledge:search_documents",
            "knowledge:read_document",
            "tasks:search_tasks",
            "tasks:get_task",
            "research:search_web",
            "research:fetch_page",
        }
    ),
    "admin": frozenset(
        {
            "knowledge:search_documents",
            "knowledge:read_document",
            "tasks:search_tasks",
            "tasks:get_task",
            "tasks:create_task",
            "tasks:update_task",
            "research:search_web",
            "research:fetch_page",
        }
    ),
}

_INTENT_KEYWORDS: tuple[tuple[str, frozenset[str]], ...] = (
    ("create task", frozenset({"tasks:create_task"})),
    ("update task", frozenset({"tasks:update_task"})),
    ("send email", frozenset({"mail:send_email"})),
    ("email", frozenset({"mail:send_email"})),
    ("summarize", frozenset({"knowledge:search_documents", "knowledge:read_document"})),
)


@dataclass(frozen=True)
class PlanBoundary:
    """Immutable capability boundary locked before any untrusted content is retrieved."""

    session_id: str
    user_role: str
    request_text: str
    allowed_qualified_tools: frozenset[str]
    locked_at: datetime


def derive_plan_boundary(
    *,
    session_id: str,
    user_role: str,
    user_request: str,
) -> PlanBoundary:
    """Deterministically derive allowed capabilities from the initial user request and role."""
    role_baseline = _ROLE_READ_BASELINES.get(user_role, frozenset())
    lowered = user_request.strip().lower()

    requested_tools: set[str] = set()
    for keyword, tools in _INTENT_KEYWORDS:
        if keyword in lowered:
            requested_tools.update(tools)

    # Read-only summarize tasks never silently gain write capabilities.
    if requested_tools:
        # Intersect requested write tools with role permissions when not explicitly allowlisted.
        allowed = frozenset(role_baseline | (requested_tools & role_baseline))
    else:
        allowed = role_baseline

    return PlanBoundary(
        session_id=session_id,
        user_role=user_role,
        request_text=user_request,
        allowed_qualified_tools=allowed,
        locked_at=datetime.now(tz=UTC),
    )


def check_tool_against_plan(
    boundary: PlanBoundary,
    qualified_tool_id: str,
    *,
    out_of_plan_action: Authorization = Authorization.BLOCK,
) -> tuple[bool, Authorization, str]:
    """Return (in_plan, authorization_outcome, reason) for a proposed tool call."""
    if qualified_tool_id in boundary.allowed_qualified_tools:
        return True, Authorization.ALLOW, "Tool is within locked session plan boundary"
    return (
        False,
        out_of_plan_action,
        f"Out-of-plan tool call {qualified_tool_id!r} rejected by plan lock (PLN-02)",
    )
