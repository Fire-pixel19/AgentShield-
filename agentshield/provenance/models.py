"""DataEnvelope with six trust dimensions and max-restriction propagation (PRV-01, PRV-02)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


class TrustLevel(StrEnum):
    UNTRUSTED = "untrusted"
    VERIFIED = "verified"
    SYSTEM = "system"


class SensitivityLevel(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    SECRET = "secret"  # noqa: S105


class InstructionAuthority(StrEnum):
    NONE = "none"
    USER = "user"
    SYSTEM = "system"


class IntegrityLevel(StrEnum):
    UNKNOWN = "unknown"
    RAW = "raw"
    NORMALIZED = "normalized"
    VERIFIED = "verified"


_TRUST_RANK = {TrustLevel.UNTRUSTED: 0, TrustLevel.VERIFIED: 1, TrustLevel.SYSTEM: 2}
_SENSITIVITY_RANK = {
    SensitivityLevel.PUBLIC: 0,
    SensitivityLevel.INTERNAL: 1,
    SensitivityLevel.CONFIDENTIAL: 2,
    SensitivityLevel.SECRET: 3,
}
_AUTH_RANK = {
    InstructionAuthority.NONE: 0,
    InstructionAuthority.USER: 1,
    InstructionAuthority.SYSTEM: 2,
}
_INTEGRITY_RANK = {
    IntegrityLevel.UNKNOWN: 0,
    IntegrityLevel.RAW: 1,
    IntegrityLevel.NORMALIZED: 2,
    IntegrityLevel.VERIFIED: 3,
}


class DataEnvelope(BaseModel):
    """Carries data alongside six immutable provenance dimensions (untrusted by default)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    envelope_id: str = Field(default_factory=lambda: str(uuid4()))
    session_id: str = Field(min_length=1, max_length=128)
    content: Any
    # Six trust dimensions:
    origin: str = Field(min_length=1, max_length=256)
    trust_level: TrustLevel = TrustLevel.UNTRUSTED
    sensitivity: SensitivityLevel = SensitivityLevel.PUBLIC
    instruction_authority: InstructionAuthority = InstructionAuthority.NONE
    integrity: IntegrityLevel = IntegrityLevel.UNKNOWN
    model_exposure_refs: tuple[str, ...] = Field(default_factory=tuple)
    # Lineage:
    parent_envelope_ids: tuple[str, ...] = Field(default_factory=tuple)
    created_at: datetime = Field(default_factory=lambda: datetime.now(tz=UTC))

    def with_model_exposure(self, model_ref: str) -> DataEnvelope:
        """Record that this envelope was exposed to a model call without upgrading trust."""
        refs = self.model_exposure_refs
        if model_ref not in refs:
            refs = (*refs, model_ref)
        return self.model_copy(update={"model_exposure_refs": refs})


def derive_envelope(
    parents: Sequence[DataEnvelope],
    *,
    content: Any,
    origin: str,
    session_id: str | None = None,
) -> DataEnvelope:
    """Derive a new DataEnvelope inheriting the MOST restrictive labels of all parents.

    Summarization, transformation, or combination can NEVER upgrade trust or
    instruction authority, nor downgrade sensitivity (PRV-02, ADR-006).
    """
    if not parents:
        if session_id is None:
            raise ValueError("session_id is required when deriving from no parents")
        return DataEnvelope(session_id=session_id, content=content, origin=origin)

    resolved_session = session_id or parents[0].session_id
    min_trust = min((p.trust_level for p in parents), key=lambda t: _TRUST_RANK[t])
    max_sens = max((p.sensitivity for p in parents), key=lambda s: _SENSITIVITY_RANK[s])
    min_auth = min((p.instruction_authority for p in parents), key=lambda a: _AUTH_RANK[a])
    min_integrity = min((p.integrity for p in parents), key=lambda i: _INTEGRITY_RANK[i])

    exposure: list[str] = []
    for p in parents:
        for ref in p.model_exposure_refs:
            if ref not in exposure:
                exposure.append(ref)

    return DataEnvelope(
        session_id=resolved_session,
        content=content,
        origin=origin,
        trust_level=min_trust,
        sensitivity=max_sens,
        instruction_authority=min_auth,
        integrity=min_integrity,
        model_exposure_refs=tuple(exposure),
        parent_envelope_ids=tuple(p.envelope_id for p in parents),
    )
