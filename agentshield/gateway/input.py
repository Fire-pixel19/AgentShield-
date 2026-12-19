"""Input Gateway: normalization, size limits, injection signals, intent & plan lock (INP-01)."""

from __future__ import annotations

from dataclasses import dataclass

from agentshield.controls.plan_lock import PlanBoundary, derive_plan_boundary
from agentshield.core.hashing import sha256_text
from agentshield.inspection.heuristics import detect_instruction_signals
from agentshield.inspection.normalizer import NormalizationReport, normalize_text
from agentshield.provenance.models import (
    DataEnvelope,
    InstructionAuthority,
    IntegrityLevel,
    SensitivityLevel,
    TrustLevel,
)


class InputGatewayError(ValueError):
    """Raised when user input violates authentication, size, or format checks."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class AcceptedInput:
    envelope: DataEnvelope
    plan_boundary: PlanBoundary
    intent_hash: str
    normalization: NormalizationReport
    advisory_signals: list[str]


class InputGateway:
    """Validates, normalizes, captures intent, and locks session capability boundary."""

    def __init__(self, *, max_input_bytes: int = 32_768) -> None:
        self._max_input_bytes = max_input_bytes

    def accept(
        self,
        raw_text: str,
        *,
        session_id: str,
        user_id: str,
        user_role: str,
    ) -> AcceptedInput:
        if not user_id.strip():
            raise InputGatewayError("UNAUTHENTICATED_INPUT", "Missing authenticated user_id")
        byte_len = len(raw_text.encode("utf-8"))
        if byte_len == 0:
            raise InputGatewayError("EMPTY_INPUT", "Request text must not be empty")
        if byte_len > self._max_input_bytes:
            raise InputGatewayError(
                "INPUT_SIZE_EXCEEDED",
                f"Input size ({byte_len} bytes) exceeds limit ({self._max_input_bytes})",
            )

        cleaned, report = normalize_text(raw_text)
        signals = detect_instruction_signals(cleaned)
        intent_hash = sha256_text(cleaned)

        plan_boundary = derive_plan_boundary(
            session_id=session_id,
            user_role=user_role,
            user_request=cleaned,
        )
        envelope = DataEnvelope(
            session_id=session_id,
            content=cleaned,
            origin="user_input",
            trust_level=TrustLevel.VERIFIED,
            sensitivity=SensitivityLevel.PUBLIC,
            instruction_authority=InstructionAuthority.USER,
            integrity=IntegrityLevel.NORMALIZED,
        )
        return AcceptedInput(
            envelope=envelope,
            plan_boundary=plan_boundary,
            intent_hash=intent_hash,
            normalization=report,
            advisory_signals=signals,
        )
