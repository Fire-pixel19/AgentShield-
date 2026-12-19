"""SQLAlchemy tables and Pydantic models for users, agents, and sessions (ID-01)."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    MetaData,
    String,
    Table,
)

metadata = MetaData()

users_table = Table(
    "users",
    metadata,
    Column("user_id", String(128), primary_key=True),
    Column("username", String(128), nullable=False, unique=True),
    Column("password_hash", String(512), nullable=False),
    Column("role", String(32), nullable=False),
    Column("active", Boolean, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    schema="security",
)

agents_table = Table(
    "agents",
    metadata,
    Column("agent_id", String(128), primary_key=True),
    Column("display_name", String(256), nullable=False),
    Column("token_hash", String(64), nullable=False, unique=True),
    Column("status", String(32), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    schema="security",
)

agent_sessions_table = Table(
    "agent_sessions",
    metadata,
    Column("session_id", String(128), primary_key=True),
    Column("agent_id", String(128), nullable=False, index=True),
    Column("user_id", String(128), nullable=False, index=True),
    Column("status", String(32), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    schema="security",
)


class Role(StrEnum):
    """MVP role model (ADR-009)."""

    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class UserPrincipal(BaseModel):
    """Authenticated human user identity."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    user_id: str = Field(min_length=1, max_length=128)
    username: str = Field(min_length=1, max_length=128)
    role: Role
    active: bool


class AgentPrincipal(BaseModel):
    """Authenticated AI agent identity (raw service token never stored)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    agent_id: str = Field(min_length=1, max_length=128)
    display_name: str = Field(min_length=1, max_length=256)
    status: Literal["active", "disabled"]


class AuthContext(BaseModel):
    """Resolved request identity passed to policy evaluation and interceptor."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    user_id: str = Field(min_length=1, max_length=128)
    user_role: Role
    agent_id: str = Field(min_length=1, max_length=128)
    session_id: str = Field(min_length=1, max_length=128)
    created_at: datetime | None = None
