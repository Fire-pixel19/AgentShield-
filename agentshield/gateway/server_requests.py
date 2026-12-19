"""Default-deny handler for MCP server-initiated requests (MCP-01)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from agentshield.audit.store import AuditStore

DEFAULT_DENIED_METHODS = frozenset(
    {
        "sampling/createMessage",
        "elicitation/create",
        "roots/list",
        "notifications/message",
        "notifications/tools/list_changed",
    }
)


@dataclass(frozen=True)
class ServerRequestDecision:
    allowed: bool
    method: str
    reason: str
    audit_event_id: str


class ServerInitiatedRequestGuard:
    """Blocks and audits unsolicited MCP server-initiated requests by default (MCP-01)."""

    def __init__(self, audit: AuditStore) -> None:
        self._audit = audit

    def handle(
        self,
        *,
        server_id: str,
        method: str,
        session_id: str,
        correlation_id: str,
        payload: dict[str, Any] | None = None,
    ) -> ServerRequestDecision:
        reason = f"Server-initiated MCP method {method!r} denied by default (MCP-01)"
        event = self._audit.append_event(
            correlation_id=correlation_id,
            session_id=session_id,
            event_type="server_initiated_request_denied",
            actor_type="mcp_server",
            actor_id=server_id,
            payload={
                "method": method,
                "reason": reason,
                "has_payload": bool(payload),
            },
        )
        return ServerRequestDecision(
            allowed=False,
            method=method,
            reason=reason,
            audit_event_id=event.event_id,
        )
