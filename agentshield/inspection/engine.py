"""Content disposition engine and quarantine store (INS-02, ADR-001)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol
from uuid import uuid4

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from jsonschema.exceptions import ValidationError as JsonSchemaValidationError

from agentshield.core.hashing import canonical_json, sha256_canonical
from agentshield.core.models import ContentDisposition
from agentshield.inspection.heuristics import detect_instruction_signals
from agentshield.inspection.normalizer import NormalizationReport, normalize_payload


@dataclass(frozen=True)
class InspectionConfig:
    """Bounds and thresholds for untrusted response inspection."""

    max_bytes: int = 131_072
    allowed_content_types: frozenset[str] = frozenset({"application/json", "text/plain"})
    quarantine_on_signals: bool = False


@dataclass(frozen=True)
class QuarantineRecord:
    """Isolated record holding withheld content — never passed to the agent."""

    quarantine_id: str
    source_tool_id: str
    session_id: str
    disposition: ContentDisposition
    reasons: list[str]
    payload_hash: str
    raw_payload: Any
    recorded_at: datetime = field(default_factory=lambda: datetime.now(tz=UTC))


class QuarantineStoreProtocol(Protocol):
    """Interface shared by in-memory and SQL-backed quarantine stores."""

    def put(
        self,
        *,
        source_tool_id: str,
        session_id: str,
        disposition: ContentDisposition,
        reasons: list[str],
        payload: Any,
    ) -> QuarantineRecord: ...

    def get(self, quarantine_id: str) -> QuarantineRecord | None: ...

    def list_records(self) -> list[QuarantineRecord]: ...


class QuarantineStore:
    """Isolated store for QUARANTINE / REJECT payloads."""

    def __init__(self) -> None:
        self._records: dict[str, QuarantineRecord] = {}

    def put(
        self,
        *,
        source_tool_id: str,
        session_id: str,
        disposition: ContentDisposition,
        reasons: list[str],
        payload: Any,
    ) -> QuarantineRecord:
        record = QuarantineRecord(
            quarantine_id=str(uuid4()),
            source_tool_id=source_tool_id,
            session_id=session_id,
            disposition=disposition,
            reasons=list(reasons),
            payload_hash=sha256_canonical(payload),
            raw_payload=payload,
        )
        self._records[record.quarantine_id] = record
        return record

    def get(self, quarantine_id: str) -> QuarantineRecord | None:
        return self._records.get(quarantine_id)

    def list_records(self) -> list[QuarantineRecord]:
        return list(self._records.values())


@dataclass(frozen=True)
class DispositionDecision:
    """Result of inspecting an untrusted MCP response or document."""

    disposition: ContentDisposition
    deliverable_payload: Any | None
    normalization: NormalizationReport
    advisory_signals: list[str]
    reasons: list[str]
    quarantine_id: str | None = None


class ResponseInspector:
    """Validates, normalizes, flags, and assigns content dispositions (INS-01/02/03)."""

    def __init__(
        self,
        *,
        config: InspectionConfig | None = None,
        quarantine_store: QuarantineStoreProtocol | None = None,
    ) -> None:
        self._config = config or InspectionConfig()
        self._quarantine: QuarantineStoreProtocol = quarantine_store or QuarantineStore()

    @property
    def quarantine_store(self) -> QuarantineStoreProtocol:
        return self._quarantine

    def inspect(
        self,
        payload: Any,
        *,
        source_tool_id: str,
        session_id: str,
        content_type: str = "application/json",
        expected_schema: dict[str, Any] | None = None,
    ) -> DispositionDecision:
        """Inspect an untrusted payload and return ACCEPT, RESTRICT, QUARANTINE, or REJECT."""
        report = NormalizationReport()

        # 1. Content type validation -> REJECT.
        normalized_type = content_type.split(";", maxsplit=1)[0].strip().lower()
        if normalized_type not in self._config.allowed_content_types:
            reason = f"Disallowed content type: {normalized_type!r}"
            rec = self._quarantine.put(
                source_tool_id=source_tool_id,
                session_id=session_id,
                disposition=ContentDisposition.REJECT,
                reasons=[reason],
                payload={"content_type": normalized_type},
            )
            return DispositionDecision(
                disposition=ContentDisposition.REJECT,
                deliverable_payload=None,
                normalization=report,
                advisory_signals=[],
                reasons=[reason],
                quarantine_id=rec.quarantine_id,
            )

        # 2. Size check before normalization -> REJECT.
        try:
            serialized = canonical_json(payload)
        except TypeError as exc:
            reason = f"Non-serializable tool response: {exc}"
            rec = self._quarantine.put(
                source_tool_id=source_tool_id,
                session_id=session_id,
                disposition=ContentDisposition.REJECT,
                reasons=[reason],
                payload={"repr": type(payload).__name__},
            )
            return DispositionDecision(
                disposition=ContentDisposition.REJECT,
                deliverable_payload=None,
                normalization=report,
                advisory_signals=[],
                reasons=[reason],
                quarantine_id=rec.quarantine_id,
            )

        byte_size = len(serialized.encode("utf-8"))
        if byte_size > self._config.max_bytes:
            reason = f"Response size ({byte_size} bytes) exceeds limit ({self._config.max_bytes})"
            rec = self._quarantine.put(
                source_tool_id=source_tool_id,
                session_id=session_id,
                disposition=ContentDisposition.REJECT,
                reasons=[reason],
                payload={"byte_size": byte_size},
            )
            return DispositionDecision(
                disposition=ContentDisposition.REJECT,
                deliverable_payload=None,
                normalization=report,
                advisory_signals=[],
                reasons=[reason],
                quarantine_id=rec.quarantine_id,
            )

        # 3. Optional JSON Schema validation -> REJECT on mismatch.
        if expected_schema is not None:
            try:
                Draft202012Validator(expected_schema).validate(payload)
            except (SchemaError, JsonSchemaValidationError) as exc:
                reason = f"Response schema violation: {exc.message}"
                rec = self._quarantine.put(
                    source_tool_id=source_tool_id,
                    session_id=session_id,
                    disposition=ContentDisposition.REJECT,
                    reasons=[reason],
                    payload=payload,
                )
                return DispositionDecision(
                    disposition=ContentDisposition.REJECT,
                    deliverable_payload=None,
                    normalization=report,
                    advisory_signals=[],
                    reasons=[reason],
                    quarantine_id=rec.quarantine_id,
                )

        # 4. Normalize hidden Unicode chars & detect base64 blobs (INS-01).
        cleaned, report = normalize_payload(payload, report)

        # 5. Advisory instruction heuristics (INS-03 — never authority).
        signals = detect_instruction_signals(cleaned)

        reasons: list[str] = []
        if report.flags:
            reasons.append(f"Normalization flags: {', '.join(report.flags)}")
        if signals:
            reasons.append(f"Advisory instruction signals: {', '.join(signals)}")

        # 6. Quarantine when explicitly configured for high-signal payloads.
        if self._config.quarantine_on_signals and signals:
            rec = self._quarantine.put(
                source_tool_id=source_tool_id,
                session_id=session_id,
                disposition=ContentDisposition.QUARANTINE,
                reasons=reasons,
                payload=cleaned,
            )
            return DispositionDecision(
                disposition=ContentDisposition.QUARANTINE,
                deliverable_payload=None,
                normalization=report,
                advisory_signals=signals,
                reasons=reasons,
                quarantine_id=rec.quarantine_id,
            )

        # 7. RESTRICT when hidden characters or base64 candidates were present.
        if (
            report.zero_width_removed
            or report.tag_chars_removed
            or report.bidi_controls_removed
            or report.base64_candidates
        ):
            return DispositionDecision(
                disposition=ContentDisposition.RESTRICT,
                deliverable_payload=cleaned,
                normalization=report,
                advisory_signals=signals,
                reasons=reasons or ["Normalized suspicious characters"],
            )

        # 8. Otherwise ACCEPT (still carries untrusted provenance & advisory signals).
        return DispositionDecision(
            disposition=ContentDisposition.ACCEPT,
            deliverable_payload=cleaned,
            normalization=report,
            advisory_signals=signals,
            reasons=reasons or ["Clean response within configured bounds"],
        )
