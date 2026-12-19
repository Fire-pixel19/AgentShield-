"""Session high-water-mark taint state (PRV-03, ADR-006)."""

from __future__ import annotations

from agentshield.provenance.models import DataEnvelope, SensitivityLevel

_SENSITIVITY_RANK = {
    SensitivityLevel.PUBLIC: 0,
    SensitivityLevel.INTERNAL: 1,
    SensitivityLevel.CONFIDENTIAL: 2,
    SensitivityLevel.SECRET: 3,
}


class SessionTaintTracker:
    """Monotonic high-water-mark taint tracker per session (never decreases)."""

    def __init__(self) -> None:
        self._marks: dict[str, SensitivityLevel] = {}

    def observe(self, envelope: DataEnvelope) -> SensitivityLevel:
        """Update session taint if the observed envelope is more sensitive."""
        current = self._marks.get(envelope.session_id, SensitivityLevel.PUBLIC)
        if _SENSITIVITY_RANK[envelope.sensitivity] > _SENSITIVITY_RANK[current]:
            self._marks[envelope.session_id] = envelope.sensitivity
            return envelope.sensitivity
        return current

    def get_taint(self, session_id: str) -> SensitivityLevel:
        """Return the highest sensitivity observed in this session so far."""
        return self._marks.get(session_id, SensitivityLevel.PUBLIC)
