"""SQLAlchemy append-only persistence adapter for execution traces (M5.1, TRC-01)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
    select,
    text,
)
from sqlalchemy.engine import Engine

from agentshield.audit.chain import sanitize_audit_payload
from agentshield.audit.trace import ExecutionEvent

metadata = MetaData()

execution_events_table = Table(
    "execution_events",
    metadata,
    Column("event_id", String(128), primary_key=True),
    Column("session_id", String(128), nullable=False, index=True),
    Column("correlation_id", String(128), nullable=False, index=True),
    Column("sequence", Integer, nullable=False),
    Column("stage", String(128), nullable=False),
    Column("summary", Text, nullable=False),
    Column("metadata", JSON, nullable=False),
    Column("occurred_at", DateTime(timezone=True), nullable=False),
    UniqueConstraint("session_id", "sequence", name="uq_execution_events_session_seq"),
    schema="audit",
)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class SqlExecutionTraceStore:
    """Append-only SQL-backed ordered trace store preserving secret sanitization."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def _connect(self) -> Any:
        conn = self._engine.connect()
        if self._engine.dialect.name == "sqlite":
            return conn.execution_options(schema_translate_map={"audit": None})
        return conn

    def record(
        self,
        *,
        session_id: str,
        correlation_id: str,
        stage: str,
        summary: str,
        metadata: dict[str, Any] | None = None,
    ) -> ExecutionEvent:
        safe_metadata = sanitize_audit_payload(dict(metadata) if metadata else {})
        event_id = str(uuid4())
        occurred_at = datetime.now(tz=UTC)

        with self._connect() as conn, conn.begin():
            if self._engine.dialect.name == "postgresql":
                # Separate lock namespace from audit_events to avoid lock contention.
                conn.execute(
                    text("SELECT pg_advisory_xact_lock(hashtext(:lock_key))"),
                    {"lock_key": f"{session_id}:trace"},
                )

            last_seq = conn.execute(
                select(execution_events_table.c.sequence)
                .where(execution_events_table.c.session_id == session_id)
                .order_by(execution_events_table.c.sequence.desc())
                .limit(1)
            ).scalar()
            next_seq = 1 if last_seq is None else int(last_seq) + 1

            conn.execute(
                execution_events_table.insert().values(
                    event_id=event_id,
                    session_id=session_id,
                    correlation_id=correlation_id,
                    sequence=next_seq,
                    stage=stage,
                    summary=summary,
                    metadata=safe_metadata,
                    occurred_at=occurred_at,
                )
            )

        return ExecutionEvent(
            event_id=event_id,
            session_id=session_id,
            correlation_id=correlation_id,
            sequence=next_seq,
            stage=stage,
            summary=summary,
            metadata=safe_metadata,
            occurred_at=occurred_at,
        )

    def get_trace(self, session_id: str) -> list[ExecutionEvent]:
        with self._connect() as conn:
            rows = conn.execute(
                select(execution_events_table)
                .where(execution_events_table.c.session_id == session_id)
                .order_by(execution_events_table.c.sequence.asc())
            ).mappings()
            return [
                ExecutionEvent(
                    event_id=str(row["event_id"]),
                    session_id=str(row["session_id"]),
                    correlation_id=str(row["correlation_id"]),
                    sequence=int(row["sequence"]),
                    stage=str(row["stage"]),
                    summary=str(row["summary"]),
                    metadata=dict(row["metadata"]),
                    occurred_at=_as_utc(row["occurred_at"]),
                )
                for row in rows
            ]
