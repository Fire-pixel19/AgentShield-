"""YAML policy loader and immutable policy_versions repository (POL-01)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import yaml
from pydantic import ValidationError
from sqlalchemy import Column, DateTime, MetaData, String, Table, Text, select
from sqlalchemy.engine import Engine

from agentshield.core.hashing import sha256_canonical
from agentshield.policy.schema import PolicyDocument

_metadata = MetaData()

policy_versions_table = Table(
    "policy_versions",
    _metadata,
    Column("id", String(64), primary_key=True),
    Column("policy_version", String(64), nullable=False, unique=True),
    Column("schema_version", String(16), nullable=False),
    Column("content_hash", String(64), nullable=False),
    Column("raw_yaml", Text, nullable=False),
    Column("loaded_by", String(128), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    schema="security",
)


class PolicyLoadError(ValueError):
    """Raised when a YAML policy cannot be parsed or fails schema validation."""


@dataclass(frozen=True)
class LoadedPolicy:
    """Validated policy document paired with its raw YAML and canonical SHA-256 hash."""

    document: PolicyDocument
    raw_yaml: str
    content_hash: str


def load_policy_text(raw_yaml: str) -> LoadedPolicy:
    """Parse and validate policy YAML text without executing arbitrary tags."""
    try:
        parsed = yaml.safe_load(raw_yaml)
    except yaml.YAMLError as exc:
        raise PolicyLoadError(f"Invalid policy YAML syntax: {exc}") from exc

    if not isinstance(parsed, dict):
        raise PolicyLoadError("Policy YAML root must be a mapping")

    try:
        document = PolicyDocument.model_validate(parsed)
    except ValidationError as exc:
        raise PolicyLoadError(f"Policy schema validation failed: {exc}") from exc

    content_hash = sha256_canonical(document.model_dump(mode="json"))
    return LoadedPolicy(document=document, raw_yaml=raw_yaml, content_hash=content_hash)


def load_policy_file(path: str | Path) -> LoadedPolicy:
    """Read, parse, and validate a policy YAML file from disk."""
    policy_path = Path(path)
    if not policy_path.is_file():
        raise PolicyLoadError(f"Policy file does not exist: {policy_path}")
    return load_policy_text(policy_path.read_text(encoding="utf-8"))


class PolicyVersionRepository:
    """Stores immutable policy versions in the security.policy_versions table."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def record_version(self, loaded: LoadedPolicy, loaded_by: str) -> str:
        """Insert a policy version row or verify hash match if the version already exists."""
        conn_ctx = self._engine.connect()
        if self._engine.dialect.name == "sqlite":
            conn_ctx = conn_ctx.execution_options(schema_translate_map={"security": None})
        with conn_ctx as conn, conn.begin():
            existing = conn.execute(
                select(policy_versions_table.c.id, policy_versions_table.c.content_hash).where(
                    policy_versions_table.c.policy_version == loaded.document.policy_version
                )
            ).first()
            if existing is not None:
                if existing.content_hash != loaded.content_hash:
                    raise PolicyLoadError(
                        f"Policy version {loaded.document.policy_version!r} already exists "
                        "with a different content hash"
                    )
                return str(existing.id)

            row_id = str(uuid4())
            conn.execute(
                policy_versions_table.insert().values(
                    id=row_id,
                    policy_version=loaded.document.policy_version,
                    schema_version=loaded.document.schema_version,
                    content_hash=loaded.content_hash,
                    raw_yaml=loaded.raw_yaml,
                    loaded_by=loaded_by,
                    created_at=datetime.now(tz=UTC),
                )
            )
            return row_id
