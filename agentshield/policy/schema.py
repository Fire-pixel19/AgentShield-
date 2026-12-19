"""Strict YAML policy schema (ADR-001, ADR-005)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from agentshield.core.models import Authorization, ContentDisposition


class RuleMatch(BaseModel):
    """Deterministic match predicates for a policy rule."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    roles: list[str] = Field(default_factory=list)
    agents: list[str] = Field(default_factory=list)
    qualified_tools: list[str] = Field(default_factory=list)
    destinations: list[str] = Field(default_factory=list)
    min_sensitivity: Literal["public", "internal", "confidential", "secret"] | None = None

    @field_validator("qualified_tools")
    @classmethod
    def _validate_tool_patterns(cls, patterns: list[str]) -> list[str]:
        for pattern in patterns:
            parts = pattern.split(":")
            if len(parts) != 2 or not all(parts):
                raise ValueError(
                    f"tool pattern {pattern!r} must have form '<server_id>:<tool_name_or_wildcard>'"
                )
        return patterns


class RuleEffect(BaseModel):
    """Separate authorization outcome and content disposition (ADR-001)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    authorization: Authorization
    disposition: ContentDisposition = ContentDisposition.ACCEPT
    transforms: list[str] = Field(default_factory=list)
    reason: str = Field(min_length=1, max_length=512)

    @model_validator(mode="after")
    def _transforms_require_restrict(self) -> RuleEffect:
        if self.transforms and self.disposition != ContentDisposition.RESTRICT:
            raise ValueError("transforms are permitted only when disposition is RESTRICT (ADR-001)")
        return self


class PolicyRule(BaseModel):
    """Single deterministic policy rule."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(min_length=2, max_length=64, pattern=r"^[A-Z0-9_-]+$")
    description: str = Field(min_length=1, max_length=512)
    priority: int = Field(default=100, ge=0, le=10000)
    match: RuleMatch
    effect: RuleEffect


class DestinationAllowlist(BaseModel):
    """Named allowlist of permitted outbound destinations."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1, max_length=64)
    allowed_targets: list[str] = Field(default_factory=list)


class PolicyDocument(BaseModel):
    """Root policy document loaded from YAML and versioned in PostgreSQL."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["v1"]
    policy_version: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1, max_length=512)
    default_authorization: Literal[Authorization.BLOCK] = Authorization.BLOCK
    default_disposition: ContentDisposition = ContentDisposition.REJECT
    conflict_resolution: Literal["deny_overrides"] = "deny_overrides"
    destination_allowlists: list[DestinationAllowlist] = Field(default_factory=list)
    rules: list[PolicyRule] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique_ids(self) -> PolicyDocument:
        rule_ids = [rule.id for rule in self.rules]
        if len(rule_ids) != len(set(rule_ids)):
            raise ValueError("policy rule IDs must be unique")
        list_names = [entry.name for entry in self.destination_allowlists]
        if len(list_names) != len(set(list_names)):
            raise ValueError("destination allowlist names must be unique")
        return self
