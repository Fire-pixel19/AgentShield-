"""Unit tests for YAML policy schema, loader, and version repository (POL-01)."""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import create_engine

from agentshield.policy import (
    PolicyLoadError,
    PolicyVersionRepository,
    load_policy_file,
    load_policy_text,
)
from agentshield.policy.loader import _metadata as policy_metadata

DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[2] / "policies" / "default.yaml"


def test_default_policy_file_loads_and_hashes_deterministically() -> None:
    first = load_policy_file(DEFAULT_POLICY_PATH)
    second = load_policy_file(DEFAULT_POLICY_PATH)
    assert first.content_hash == second.content_hash
    assert first.document.default_authorization.value == "BLOCK"
    assert first.document.conflict_resolution == "deny_overrides"
    assert len(first.document.rules) >= 3


@pytest.mark.parametrize(
    "bad_yaml",
    [
        "not: [valid: yaml",
        "- a list root",
        """
schema_version: v1
policy_version: "1.0"
description: "default allow forbidden"
default_authorization: ALLOW
rules:
  - id: R1
    description: "bad"
    match: {}
    effect:
      authorization: BLOCK
      reason: "no"
""",
        """
schema_version: v1
policy_version: "1.0"
description: "transforms require RESTRICT"
default_authorization: BLOCK
rules:
  - id: R1
    description: "bad transform"
    match: {}
    effect:
      authorization: ALLOW
      disposition: ACCEPT
      transforms: [redact_email]
      reason: "illegal"
""",
        """
schema_version: v1
policy_version: "1.0"
description: "duplicate rule ids"
default_authorization: BLOCK
rules:
  - id: DUP-1
    description: "first"
    match: {}
    effect:
      authorization: BLOCK
      reason: "one"
  - id: DUP-1
    description: "second"
    match: {}
    effect:
      authorization: BLOCK
      reason: "two"
""",
    ],
)
def test_invalid_policies_fail_to_load(bad_yaml: str) -> None:
    with pytest.raises(PolicyLoadError):
        load_policy_text(bad_yaml)


def test_policy_version_repository_persists_and_rejects_hash_conflict() -> None:
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as conn:
        conn = conn.execution_options(schema_translate_map={"security": None})
        policy_metadata.create_all(conn)

    repo = PolicyVersionRepository(engine)
    loaded = load_policy_file(DEFAULT_POLICY_PATH)

    first_id = repo.record_version(loaded, loaded_by="unit-test")
    same_id = repo.record_version(loaded, loaded_by="unit-test")
    assert first_id == same_id

    tampered = load_policy_text(
        loaded.raw_yaml.replace("Read-only synthetic knowledge access", "Tampered reason")
    )
    with pytest.raises(PolicyLoadError, match="different content hash"):
        repo.record_version(tampered, loaded_by="unit-test")
