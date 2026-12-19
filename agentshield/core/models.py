"""Core Pydantic v2 boundary models for AgentShield (FND-05, ADR-001)."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def _utc_now() -> datetime:
    return datetime.now(tz=UTC)


def _new_id() -> str:
    return str(uuid4())


class Authorization(StrEnum):
    """Deterministic authorization outcomes produced by the policy engine only (ADR-001)."""

    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class ContentDisposition(StrEnum):
    """Content-handling dispositions produced at inspection and output boundaries (ADR-001)."""

    ACCEPT = "ACCEPT"
    RESTRICT = "RESTRICT"
    QUARANTINE = "QUARANTINE"
    REJECT = "REJECT"


class ToolCall(BaseModel):
    """Validated tool invocation request crossing a trust boundary."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str = Field(min_length=1, max_length=128)
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    tool_fingerprint: str | None = Field(default=None, min_length=64, max_length=64)
    idempotency_key: str | None = Field(default=None, max_length=128)
    correlation_id: str = Field(default_factory=_new_id, min_length=1, max_length=128)
    session_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    user_id: str = Field(min_length=1, max_length=128)

    @field_validator("server_id", "tool_name")
    @classmethod
    def _reject_colon_in_identifier(cls, value: str) -> str:
        if ":" in value or value.strip() != value:
            raise ValueError("identifier must not contain ':' or leading/trailing whitespace")
        return value

    @property
    def qualified_tool_id(self) -> str:
        """Server-qualified tool identity (never trust bare tool names)."""
        return f"{self.server_id}:{self.tool_name}"


class DecisionRecord(BaseModel):
    """Authoritative record capturing both authorization and content disposition (ADR-001)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    decision_id: str = Field(default_factory=_new_id, min_length=1, max_length=128)
    correlation_id: str = Field(min_length=1, max_length=128)
    session_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    user_id: str = Field(min_length=1, max_length=128)
    qualified_tool_id: str = Field(min_length=3, max_length=257)
    authorization: Authorization
    disposition: ContentDisposition
    effective_permitted: bool
    policy_version: str = Field(min_length=1, max_length=128)
    rule_ids: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    argument_hash: str = Field(min_length=64, max_length=64)
    transform_hashes: list[str] = Field(default_factory=list)
    approval_receipt_id: str | None = Field(default=None, max_length=128)
    decided_at: datetime = Field(default_factory=_utc_now)

    @field_validator("qualified_tool_id")
    @classmethod
    def _must_be_qualified(cls, value: str) -> str:
        parts = value.split(":")
        if len(parts) != 2 or not all(parts):
            raise ValueError("qualified_tool_id must have the form '<server_id>:<tool_name>'")
        return value

    @model_validator(mode="after")
    def _enforce_decision_invariant(self) -> DecisionRecord:
        """Enforce ADR-001 interaction rules between authorization and disposition."""
        allowed_disposition = self.disposition in (
            ContentDisposition.ACCEPT,
            ContentDisposition.RESTRICT,
        )
        auth_ok = self.authorization == Authorization.ALLOW or (
            self.authorization == Authorization.REQUIRE_APPROVAL
            and self.approval_receipt_id is not None
            and self.approval_receipt_id.strip() != ""
        )
        expected = auth_ok and allowed_disposition
        if self.effective_permitted != expected:
            raise ValueError(
                f"effective_permitted={self.effective_permitted} violates ADR-001 for "
                f"authorization={self.authorization}, disposition={self.disposition}, "
                f"approval_receipt_id={self.approval_receipt_id!r}"
            )
        return self


class AuditEvent(BaseModel):
    """Append-only, hash-chained audit record (ADR-012)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str = Field(default_factory=_new_id, min_length=1, max_length=128)
    correlation_id: str = Field(min_length=1, max_length=128)
    session_id: str = Field(min_length=1, max_length=128)
    sequence_number: int = Field(ge=1)
    event_type: str = Field(min_length=1, max_length=128)
    actor_type: str = Field(min_length=1, max_length=64)
    actor_id: str = Field(min_length=1, max_length=128)
    decision_id: str | None = Field(default=None, max_length=128)
    payload: dict[str, Any] = Field(default_factory=dict)
    occurred_at: datetime = Field(default_factory=_utc_now)
    prev_hash: str = Field(min_length=64, max_length=64)
    event_hash: str = Field(min_length=64, max_length=64)


class ErrorEnvelope(BaseModel):
    """Structured error response returned across all API and proxy boundaries."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    code: str = Field(min_length=1, max_length=64)
    message: str = Field(min_length=1, max_length=1024)
    correlation_id: str = Field(min_length=1, max_length=128)
    details: dict[str, Any] = Field(default_factory=dict)
