"""Checkpoint store preserving provenance DataEnvelopes and vault handles (AGT-02, A12)."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agentshield.provenance.models import DataEnvelope


class AgentCheckpoint(BaseModel):
    """Serializable agent state retaining all provenance labels across restarts."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    session_id: str
    step_count: int = 0
    envelopes: tuple[DataEnvelope, ...] = Field(default_factory=tuple)
    vault_handles: tuple[str, ...] = Field(default_factory=tuple)
    notes: dict[str, Any] = Field(default_factory=dict)


class CheckpointStore:
    """JSON-serialized checkpoint store guaranteeing provenance survival (ADR-006, AGT-02)."""

    def __init__(self) -> None:
        self._blobs: dict[str, str] = {}

    def save(self, checkpoint: AgentCheckpoint) -> str:
        raw = checkpoint.model_dump_json()
        self._blobs[checkpoint.session_id] = raw
        return raw

    def restore(self, session_id: str) -> AgentCheckpoint | None:
        raw = self._blobs.get(session_id)
        if raw is None:
            return None
        # Round-trip through JSON to verify no in-memory object aliasing hides label loss.
        parsed = json.loads(raw)
        return AgentCheckpoint.model_validate(parsed)
