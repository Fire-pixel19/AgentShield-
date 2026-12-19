"""Ordered execution trace store per session (TRC-01)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4


@dataclass(frozen=True)
class ExecutionEvent:
    event_id: str
    session_id: str
    correlation_id: str
    sequence: int
    stage: str
    summary: str
    metadata: dict[str, Any] = field(default_factory=dict)
    occurred_at: datetime = field(default_factory=lambda: datetime.now(tz=UTC))


class ExecutionTraceStore:
    """Stores ordered per-session trace events without raw secrets."""

    def __init__(self) -> None:
        self._events: dict[str, list[ExecutionEvent]] = {}

    def record(
        self,
        *,
        session_id: str,
        correlation_id: str,
        stage: str,
        summary: str,
        metadata: dict[str, Any] | None = None,
    ) -> ExecutionEvent:
        bucket = self._events.setdefault(session_id, [])
        event = ExecutionEvent(
            event_id=str(uuid4()),
            session_id=session_id,
            correlation_id=correlation_id,
            sequence=len(bucket) + 1,
            stage=stage,
            summary=summary,
            metadata=dict(metadata) if metadata else {},
        )
        bucket.append(event)
        return event

    def get_trace(self, session_id: str) -> list[ExecutionEvent]:
        return list(self._events.get(session_id, ()))
