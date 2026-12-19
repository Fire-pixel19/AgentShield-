"""SQLAlchemy tables and Pydantic models for MCP server and tool registries (REG-01, REG-02)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
)

metadata = MetaData()

mcp_servers_table = Table(
    "mcp_servers",
    metadata,
    Column("server_id", String(128), primary_key=True),
    Column("display_name", String(256), nullable=False),
    Column("endpoint_url", String(1024), nullable=False),
    Column("transport", String(32), nullable=False),
    Column("status", String(32), nullable=False),
    Column("credential_ref", String(256), nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    schema="security",
)

tools_table = Table(
    "tools",
    metadata,
    Column("qualified_tool_id", String(257), primary_key=True),
    Column("server_id", String(128), nullable=False, index=True),
    Column("tool_name", String(128), nullable=False),
    Column("description", Text, nullable=False),
    Column("input_schema", JSON, nullable=False),
    Column("current_fingerprint", String(64), nullable=False),
    Column("access_class", String(16), nullable=False),
    Column("sink_tag", String(64), nullable=True),
    Column("risk_level", String(16), nullable=False),
    Column("status", String(32), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    schema="security",
)

tool_versions_table = Table(
    "tool_versions",
    metadata,
    Column("version_id", String(128), primary_key=True),
    Column("qualified_tool_id", String(257), nullable=False, index=True),
    Column("fingerprint", String(64), nullable=False),
    Column("description", Text, nullable=False),
    Column("input_schema", JSON, nullable=False),
    Column("approved", Boolean, nullable=False),
    Column("recorded_at", DateTime(timezone=True), nullable=False),
    UniqueConstraint("qualified_tool_id", "fingerprint", name="uq_tool_versions_id_fp"),
    schema="security",
)


class McpServerRecord(BaseModel):
    """Registered MCP server entry (never exposes raw downstream credentials)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str = Field(min_length=1, max_length=128)
    display_name: str = Field(min_length=1, max_length=256)
    endpoint_url: str = Field(min_length=1, max_length=1024)
    transport: Literal["streamable_http", "stdio"] = "streamable_http"
    status: Literal["active", "disabled"] = "active"
    credential_ref: str | None = Field(default=None, max_length=256)
    created_at: datetime
    updated_at: datetime


class ToolDefinitionInput(BaseModel):
    """Tool definition discovered from an MCP server's tools/list response."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=4096)
    input_schema: dict[str, Any] = Field(default_factory=lambda: {"type": "object"})
    access_class: Literal["read", "write"] = "read"
    sink_tag: str | None = Field(default=None, max_length=64)
    risk_level: Literal["low", "medium", "high", "critical"] = "low"


class ToolRecord(BaseModel):
    """Registered tool with server-qualified ID and canonical SHA-256 fingerprint."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    qualified_tool_id: str
    server_id: str
    tool_name: str
    description: str
    input_schema: dict[str, Any]
    current_fingerprint: str = Field(min_length=64, max_length=64)
    access_class: Literal["read", "write"]
    sink_tag: str | None = None
    risk_level: Literal["low", "medium", "high", "critical"]
    status: Literal["active", "quarantined", "disabled"]
    updated_at: datetime
