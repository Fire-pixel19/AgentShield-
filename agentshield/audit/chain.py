"""Deterministic per-session SHA-256 hash chain for AuditEvent records (AUD-01)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from agentshield.core.hashing import sha256_canonical
from agentshield.core.models import AuditEvent

GENESIS_HASH = "0" * 64

_FORBIDDEN_PAYLOAD_KEY_MARKERS = (
    "password",
    "private_key",
    "api_key",
    "apikey",
    "raw_secret",
    "raw_token",
    "access_token",
)


class AuditChainError(ValueError):
    """Raised when an audit hash chain fails integrity verification."""


def _normalize_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def sanitize_audit_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Reject raw secret keys so credentials are never persisted in audit records."""
    sanitized: dict[str, Any] = {}
    for key, value in payload.items():
        lowered = key.lower()
        if any(marker in lowered for marker in _FORBIDDEN_PAYLOAD_KEY_MARKERS):
            sanitized[key] = "[REDACTED]"
        elif isinstance(value, dict):
            sanitized[key] = sanitize_audit_payload(value)
        elif isinstance(value, list):
            sanitized[key] = [
                sanitize_audit_payload(item) if isinstance(item, dict) else item for item in value
            ]
        else:
            sanitized[key] = value
    return sanitized


def compute_event_hash(
    *,
    event_id: str,
    correlation_id: str,
    session_id: str,
    sequence_number: int,
    event_type: str,
    actor_type: str,
    actor_id: str,
    decision_id: str | None,
    payload: dict[str, Any],
    occurred_at: datetime,
    prev_hash: str,
) -> str:
    """Compute canonical SHA-256 digest over all immutable audit event fields."""
    canonical_record = {
        "event_id": event_id,
        "correlation_id": correlation_id,
        "session_id": session_id,
        "sequence_number": sequence_number,
        "event_type": event_type,
        "actor_type": actor_type,
        "actor_id": actor_id,
        "decision_id": decision_id,
        "payload": payload,
        "occurred_at": _normalize_utc(occurred_at).isoformat(),
        "prev_hash": prev_hash,
    }
    return sha256_canonical(canonical_record)


def build_audit_event(
    *,
    correlation_id: str,
    session_id: str,
    sequence_number: int,
    event_type: str,
    actor_type: str,
    actor_id: str,
    payload: dict[str, Any],
    prev_hash: str,
    decision_id: str | None = None,
    event_id: str | None = None,
    occurred_at: datetime | None = None,
) -> AuditEvent:
    """Construct a validated AuditEvent with sanitized payload and computed hash."""
    safe_payload = sanitize_audit_payload(payload)
    resolved_id = event_id or str(uuid4())
    resolved_time = _normalize_utc(occurred_at or datetime.now(tz=UTC))
    digest = compute_event_hash(
        event_id=resolved_id,
        correlation_id=correlation_id,
        session_id=session_id,
        sequence_number=sequence_number,
        event_type=event_type,
        actor_type=actor_type,
        actor_id=actor_id,
        decision_id=decision_id,
        payload=safe_payload,
        occurred_at=resolved_time,
        prev_hash=prev_hash,
    )
    return AuditEvent(
        event_id=resolved_id,
        correlation_id=correlation_id,
        session_id=session_id,
        sequence_number=sequence_number,
        event_type=event_type,
        actor_type=actor_type,
        actor_id=actor_id,
        decision_id=decision_id,
        payload=safe_payload,
        occurred_at=resolved_time,
        prev_hash=prev_hash,
        event_hash=digest,
    )


def verify_event_chain(events: Sequence[AuditEvent]) -> tuple[bool, str | None]:
    """Verify sequence continuity, prev_hash links, and event_hash digests.

    Returns (True, None) when intact, or (False, reason) on first detected anomaly.
    """
    expected_prev = GENESIS_HASH
    expected_seq = 1

    for event in events:
        if event.sequence_number != expected_seq:
            return (
                False,
                f"sequence gap or reorder at event {event.event_id}: "
                f"expected {expected_seq}, got {event.sequence_number}",
            )
        if event.prev_hash != expected_prev:
            return (
                False,
                f"prev_hash mismatch at seq {event.sequence_number} (event {event.event_id})",
            )
        recomputed = compute_event_hash(
            event_id=event.event_id,
            correlation_id=event.correlation_id,
            session_id=event.session_id,
            sequence_number=event.sequence_number,
            event_type=event.event_type,
            actor_type=event.actor_type,
            actor_id=event.actor_id,
            decision_id=event.decision_id,
            payload=event.payload,
            occurred_at=event.occurred_at,
            prev_hash=event.prev_hash,
        )
        if event.event_hash != recomputed:
            return (
                False,
                f"event_hash tampering detected at seq {event.sequence_number} "
                f"(event {event.event_id})",
            )
        expected_prev = event.event_hash
        expected_seq += 1

    return True, None
