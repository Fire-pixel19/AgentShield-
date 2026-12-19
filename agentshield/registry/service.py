"""Registry service for MCP servers and fingerprinted tool catalogue (REG-01, REG-02)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, Literal, cast
from uuid import uuid4

from sqlalchemy import select, update
from sqlalchemy.engine import Engine

from agentshield.core.hashing import sha256_canonical
from agentshield.registry.models import (
    McpServerRecord,
    ToolDefinitionInput,
    ToolRecord,
    mcp_servers_table,
    tool_versions_table,
    tools_table,
)


class RegistryError(ValueError):
    """Raised on invalid registry operations or missing records."""


def compute_tool_fingerprint(
    *,
    tool_name: str,
    description: str,
    input_schema: dict[str, Any],
) -> str:
    """Compute a key-order-independent SHA-256 fingerprint over a tool definition."""
    return sha256_canonical(
        {
            "tool_name": tool_name,
            "description": description,
            "input_schema": input_schema,
        }
    )


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class RegistryService:
    """Manages registered MCP servers, tools, and immutable tool schema versions."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def _connect(self) -> Any:
        conn = self._engine.connect()
        if self._engine.dialect.name == "sqlite":
            return conn.execution_options(schema_translate_map={"security": None})
        return conn

    def register_server(
        self,
        *,
        server_id: str,
        display_name: str,
        endpoint_url: str,
        transport: Literal["streamable_http", "stdio"] = "streamable_http",
        credential_ref: str | None = None,
        status: Literal["active", "disabled"] = "active",
    ) -> McpServerRecord:
        if ":" in server_id or server_id.strip() != server_id or not server_id:
            raise RegistryError(f"Invalid server_id: {server_id!r}")
        now = datetime.now(tz=UTC)
        with self._connect() as conn, conn.begin():
            existing = conn.execute(
                select(mcp_servers_table.c.created_at).where(
                    mcp_servers_table.c.server_id == server_id
                )
            ).first()
            if existing is None:
                conn.execute(
                    mcp_servers_table.insert().values(
                        server_id=server_id,
                        display_name=display_name,
                        endpoint_url=endpoint_url,
                        transport=transport,
                        status=status,
                        credential_ref=credential_ref,
                        created_at=now,
                        updated_at=now,
                    )
                )
                created_at = now
            else:
                conn.execute(
                    update(mcp_servers_table)
                    .where(mcp_servers_table.c.server_id == server_id)
                    .values(
                        display_name=display_name,
                        endpoint_url=endpoint_url,
                        transport=transport,
                        status=status,
                        credential_ref=credential_ref,
                        updated_at=now,
                    )
                )
                created_at = _as_utc(existing.created_at)

        return McpServerRecord(
            server_id=server_id,
            display_name=display_name,
            endpoint_url=endpoint_url,
            transport=transport,
            status=status,
            credential_ref=credential_ref,
            created_at=created_at,
            updated_at=now,
        )

    def get_server(self, server_id: str) -> McpServerRecord | None:
        with self._connect() as conn:
            row = (
                conn.execute(
                    select(mcp_servers_table).where(mcp_servers_table.c.server_id == server_id)
                )
                .mappings()
                .first()
            )
            if row is None:
                return None
            return McpServerRecord(
                server_id=row["server_id"],
                display_name=row["display_name"],
                endpoint_url=row["endpoint_url"],
                transport=cast(Literal["streamable_http", "stdio"], row["transport"]),
                status=cast(Literal["active", "disabled"], row["status"]),
                credential_ref=row["credential_ref"],
                created_at=_as_utc(row["created_at"]),
                updated_at=_as_utc(row["updated_at"]),
            )

    def list_servers(self) -> list[McpServerRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                select(mcp_servers_table).order_by(mcp_servers_table.c.server_id.asc())
            ).mappings()
            return [
                McpServerRecord(
                    server_id=row["server_id"],
                    display_name=row["display_name"],
                    endpoint_url=row["endpoint_url"],
                    transport=cast(Literal["streamable_http", "stdio"], row["transport"]),
                    status=cast(Literal["active", "disabled"], row["status"]),
                    credential_ref=row["credential_ref"],
                    created_at=_as_utc(row["created_at"]),
                    updated_at=_as_utc(row["updated_at"]),
                )
                for row in rows
            ]

    def set_server_status(self, server_id: str, status: Literal["active", "disabled"]) -> None:
        with self._connect() as conn, conn.begin():
            result = conn.execute(
                update(mcp_servers_table)
                .where(mcp_servers_table.c.server_id == server_id)
                .values(status=status, updated_at=datetime.now(tz=UTC))
            )
            if result.rowcount == 0:
                raise RegistryError(f"Unknown server_id: {server_id!r}")

    def sync_tools_from_list(
        self,
        server_id: str,
        definitions: Sequence[ToolDefinitionInput],
        *,
        approve_new: bool = True,
    ) -> list[ToolRecord]:
        """Register discovered tools with server-qualified IDs and SHA-256 fingerprints.

        If an already-registered tool changes schema/description, it is **not** silently
        auto-approved — its status becomes `quarantined` pending explicit re-approval.
        """
        if self.get_server(server_id) is None:
            raise RegistryError(f"Cannot register tools for unknown server: {server_id!r}")

        now = datetime.now(tz=UTC)
        results: list[ToolRecord] = []

        with self._connect() as conn, conn.begin():
            for tool_def in definitions:
                if ":" in tool_def.tool_name:
                    raise RegistryError(f"Invalid tool_name: {tool_def.tool_name!r}")
                qualified_id = f"{server_id}:{tool_def.tool_name}"
                fingerprint = compute_tool_fingerprint(
                    tool_name=tool_def.tool_name,
                    description=tool_def.description,
                    input_schema=tool_def.input_schema,
                )

                existing = (
                    conn.execute(
                        select(tools_table).where(tools_table.c.qualified_tool_id == qualified_id)
                    )
                    .mappings()
                    .first()
                )

                if existing is None:
                    status: Literal["active", "quarantined", "disabled"] = (
                        "active" if approve_new else "quarantined"
                    )
                    conn.execute(
                        tools_table.insert().values(
                            qualified_tool_id=qualified_id,
                            server_id=server_id,
                            tool_name=tool_def.tool_name,
                            description=tool_def.description,
                            input_schema=tool_def.input_schema,
                            current_fingerprint=fingerprint,
                            access_class=tool_def.access_class,
                            sink_tag=tool_def.sink_tag,
                            risk_level=tool_def.risk_level,
                            status=status,
                            updated_at=now,
                        )
                    )
                    conn.execute(
                        tool_versions_table.insert().values(
                            version_id=str(uuid4()),
                            qualified_tool_id=qualified_id,
                            fingerprint=fingerprint,
                            description=tool_def.description,
                            input_schema=tool_def.input_schema,
                            approved=approve_new,
                            recorded_at=now,
                        )
                    )
                elif existing["current_fingerprint"] == fingerprint:
                    status = cast(Literal["active", "quarantined", "disabled"], existing["status"])
                else:
                    # Schema or description drift: quarantine instead of auto-accepting.
                    status = "quarantined"
                    conn.execute(
                        update(tools_table)
                        .where(tools_table.c.qualified_tool_id == qualified_id)
                        .values(
                            description=tool_def.description,
                            input_schema=tool_def.input_schema,
                            current_fingerprint=fingerprint,
                            status=status,
                            updated_at=now,
                        )
                    )
                    version_exists = conn.execute(
                        select(tool_versions_table.c.version_id).where(
                            tool_versions_table.c.qualified_tool_id == qualified_id,
                            tool_versions_table.c.fingerprint == fingerprint,
                        )
                    ).first()
                    if version_exists is None:
                        conn.execute(
                            tool_versions_table.insert().values(
                                version_id=str(uuid4()),
                                qualified_tool_id=qualified_id,
                                fingerprint=fingerprint,
                                description=tool_def.description,
                                input_schema=tool_def.input_schema,
                                approved=False,
                                recorded_at=now,
                            )
                        )

                results.append(
                    ToolRecord(
                        qualified_tool_id=qualified_id,
                        server_id=server_id,
                        tool_name=tool_def.tool_name,
                        description=tool_def.description,
                        input_schema=tool_def.input_schema,
                        current_fingerprint=fingerprint,
                        access_class=tool_def.access_class,
                        sink_tag=tool_def.sink_tag,
                        risk_level=tool_def.risk_level,
                        status=status,
                        updated_at=now,
                    )
                )

        return results

    def get_tool(self, qualified_tool_id: str) -> ToolRecord | None:
        with self._connect() as conn:
            row = (
                conn.execute(
                    select(tools_table).where(tools_table.c.qualified_tool_id == qualified_tool_id)
                )
                .mappings()
                .first()
            )
            if row is None:
                return None
            return ToolRecord(
                qualified_tool_id=row["qualified_tool_id"],
                server_id=row["server_id"],
                tool_name=row["tool_name"],
                description=row["description"],
                input_schema=row["input_schema"],
                current_fingerprint=row["current_fingerprint"],
                access_class=cast(Literal["read", "write"], row["access_class"]),
                sink_tag=row["sink_tag"],
                risk_level=cast(Literal["low", "medium", "high", "critical"], row["risk_level"]),
                status=cast(Literal["active", "quarantined", "disabled"], row["status"]),
                updated_at=_as_utc(row["updated_at"]),
            )

    def list_tools(self, server_id: str | None = None) -> list[ToolRecord]:
        with self._connect() as conn:
            stmt = select(tools_table).order_by(tools_table.c.qualified_tool_id.asc())
            if server_id is not None:
                stmt = stmt.where(tools_table.c.server_id == server_id)
            rows = conn.execute(stmt).mappings()
            return [
                ToolRecord(
                    qualified_tool_id=row["qualified_tool_id"],
                    server_id=row["server_id"],
                    tool_name=row["tool_name"],
                    description=row["description"],
                    input_schema=row["input_schema"],
                    current_fingerprint=row["current_fingerprint"],
                    access_class=cast(Literal["read", "write"], row["access_class"]),
                    sink_tag=row["sink_tag"],
                    risk_level=cast(
                        Literal["low", "medium", "high", "critical"], row["risk_level"]
                    ),
                    status=cast(Literal["active", "quarantined", "disabled"], row["status"]),
                    updated_at=_as_utc(row["updated_at"]),
                )
                for row in rows
            ]
