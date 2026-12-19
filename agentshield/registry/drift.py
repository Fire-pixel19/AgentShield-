"""Schema drift detection, re-approval workflow, and shadowing defense (REG-03, REG-04)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select, update

from agentshield.audit.store import AuditStore
from agentshield.registry.models import (
    ToolDefinitionInput,
    ToolRecord,
    tool_versions_table,
    tools_table,
)
from agentshield.registry.service import RegistryError, RegistryService


@dataclass(frozen=True)
class DriftEvent:
    """Recorded change in a tool's canonical SHA-256 fingerprint."""

    qualified_tool_id: str
    previous_fingerprint: str
    new_fingerprint: str
    status: str


@dataclass(frozen=True)
class ShadowCollision:
    """Detected bare-name collision across two distinct MCP servers (REG-04)."""

    bare_tool_name: str
    existing_qualified_id: str
    shadow_qualified_id: str


def detect_and_quarantine_drift(
    registry: RegistryService,
    audit: AuditStore,
    *,
    server_id: str,
    live_definitions: Sequence[ToolDefinitionInput],
    session_id: str = "system-registry",
    correlation_id: str = "drift-check",
) -> list[DriftEvent]:
    """Compare live tools/list against registered tools; quarantine any changed tool."""
    previous_by_id = {
        tool.qualified_tool_id: tool.current_fingerprint
        for tool in registry.list_tools(server_id=server_id)
    }
    synced = registry.sync_tools_from_list(server_id, live_definitions)
    events: list[DriftEvent] = []

    for tool in synced:
        old_fp = previous_by_id.get(tool.qualified_tool_id)
        if old_fp is not None and old_fp != tool.current_fingerprint:
            drift = DriftEvent(
                qualified_tool_id=tool.qualified_tool_id,
                previous_fingerprint=old_fp,
                new_fingerprint=tool.current_fingerprint,
                status=tool.status,
            )
            events.append(drift)
            audit.append_event(
                correlation_id=correlation_id,
                session_id=session_id,
                event_type="tool_schema_drift_detected",
                actor_type="registry",
                actor_id="agentshield",
                payload={
                    "qualified_tool_id": drift.qualified_tool_id,
                    "previous_fingerprint": drift.previous_fingerprint,
                    "new_fingerprint": drift.new_fingerprint,
                    "status": drift.status,
                },
            )
    return events


def reapprove_tool_version(
    registry: RegistryService,
    audit: AuditStore,
    *,
    qualified_tool_id: str,
    expected_fingerprint: str,
    approved_by: str,
    session_id: str = "system-registry",
    correlation_id: str = "reapprove-tool",
) -> ToolRecord:
    """Explicitly approve a quarantined tool fingerprint and restore active status."""
    now = datetime.now(tz=UTC)
    with registry._connect() as conn, conn.begin():
        version_row = conn.execute(
            select(tool_versions_table.c.version_id).where(
                tool_versions_table.c.qualified_tool_id == qualified_tool_id,
                tool_versions_table.c.fingerprint == expected_fingerprint,
            )
        ).first()
        if version_row is None:
            raise RegistryError(
                f"No recorded version for {qualified_tool_id!r} with fingerprint "
                f"{expected_fingerprint!r}"
            )
        conn.execute(
            update(tool_versions_table)
            .where(
                tool_versions_table.c.qualified_tool_id == qualified_tool_id,
                tool_versions_table.c.fingerprint == expected_fingerprint,
            )
            .values(approved=True)
        )
        conn.execute(
            update(tools_table)
            .where(tools_table.c.qualified_tool_id == qualified_tool_id)
            .values(
                current_fingerprint=expected_fingerprint,
                status="active",
                updated_at=now,
            )
        )

    audit.append_event(
        correlation_id=correlation_id,
        session_id=session_id,
        event_type="tool_version_reapproved",
        actor_type="admin",
        actor_id=approved_by,
        payload={
            "qualified_tool_id": qualified_tool_id,
            "fingerprint": expected_fingerprint,
        },
    )
    updated = registry.get_tool(qualified_tool_id)
    if updated is None:
        raise RegistryError(f"Tool disappeared after re-approval: {qualified_tool_id!r}")
    return updated


def check_shadow_collisions(
    registry: RegistryService,
    *,
    server_id: str,
    candidate_tools: Sequence[ToolDefinitionInput],
) -> list[ShadowCollision]:
    """Detect tools whose bare name collides with an active tool on another server (REG-04)."""
    existing_by_bare: dict[str, str] = {}
    for tool in registry.list_tools():
        if tool.server_id != server_id and tool.status == "active":
            existing_by_bare[tool.tool_name] = tool.qualified_tool_id

    collisions: list[ShadowCollision] = []
    for candidate in candidate_tools:
        owner = existing_by_bare.get(candidate.tool_name)
        if owner is not None:
            collisions.append(
                ShadowCollision(
                    bare_tool_name=candidate.tool_name,
                    existing_qualified_id=owner,
                    shadow_qualified_id=f"{server_id}:{candidate.tool_name}",
                )
            )
    return collisions
