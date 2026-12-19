"""SQLAlchemy append-only store for audit_events and security_decisions (AUD-01)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Integer,
    MetaData,
    String,
    Table,
    UniqueConstraint,
    select,
    text,
)
from sqlalchemy.engine import Engine

from agentshield.audit.chain import GENESIS_HASH, build_audit_event, verify_event_chain
from agentshield.core.models import AuditEvent, DecisionRecord

_metadata = MetaData()

audit_events_table = Table(
    "audit_events",
    _metadata,
    Column("event_id", String(128), primary_key=True),
    Column("correlation_id", String(128), nullable=False, index=True),
    Column("session_id", String(128), nullable=False, index=True),
    Column("sequence_number", Integer, nullable=False),
    Column("event_type", String(128), nullable=False),
    Column("actor_type", String(64), nullable=False),
    Column("actor_id", String(128), nullable=False),
    Column("decision_id", String(128), nullable=True, index=True),
    Column("payload", JSON, nullable=False),
    Column("occurred_at", DateTime(timezone=True), nullable=False),
    Column("prev_hash", String(64), nullable=False),
    Column("event_hash", String(64), nullable=False),
    UniqueConstraint("session_id", "sequence_number", name="uq_audit_events_session_seq"),
    schema="audit",
)

security_decisions_table = Table(
    "security_decisions",
    _metadata,
    Column("decision_id", String(128), primary_key=True),
    Column("correlation_id", String(128), nullable=False, index=True),
    Column("session_id", String(128), nullable=False, index=True),
    Column("agent_id", String(128), nullable=False),
    Column("user_id", String(128), nullable=False),
    Column("qualified_tool_id", String(257), nullable=False),
    Column("authorization", String(32), nullable=False),
    Column("disposition", String(32), nullable=False),
    Column("effective_permitted", Boolean, nullable=False),
    Column("policy_version", String(128), nullable=False),
    Column("rule_ids", JSON, nullable=False),
    Column("reasons", JSON, nullable=False),
    Column("argument_hash", String(64), nullable=False),
    Column("transform_hashes", JSON, nullable=False),
    Column("approval_receipt_id", String(128), nullable=True),
    Column("decided_at", DateTime(timezone=True), nullable=False),
    schema="audit",
)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class AuditStore:
    """Append-only repository with per-session hash chaining.

    Works against PostgreSQL (`audit` schema) and SQLite unit-test engines
    using `schema_translate_map` when the dialect does not support schemas.
    """

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def _connect(self) -> Any:
        if self._engine.dialect.name == "sqlite":
            return self._engine.connect().execution_options(schema_translate_map={"audit": None})
        return self._engine.connect()

    def append_event(
        self,
        *,
        correlation_id: str,
        session_id: str,
        event_type: str,
        actor_type: str,
        actor_id: str,
        payload: dict[str, Any],
        decision_id: str | None = None,
    ) -> AuditEvent:
        """Atomically append the next hash-chained event for a session."""
        with self._connect() as conn, conn.begin():
            if self._engine.dialect.name == "postgresql":
                # Serialize per-session chain appends to avoid sequence/hash races (R-17).
                conn.execute(
                    text("SELECT pg_advisory_xact_lock(hashtext(:sid))"),
                    {"sid": session_id},
                )

            last_row = conn.execute(
                select(
                    audit_events_table.c.sequence_number,
                    audit_events_table.c.event_hash,
                )
                .where(audit_events_table.c.session_id == session_id)
                .order_by(audit_events_table.c.sequence_number.desc())
                .limit(1)
            ).first()

            next_seq = 1 if last_row is None else int(last_row.sequence_number) + 1
            prev_hash = GENESIS_HASH if last_row is None else str(last_row.event_hash)

            event = build_audit_event(
                correlation_id=correlation_id,
                session_id=session_id,
                sequence_number=next_seq,
                event_type=event_type,
                actor_type=actor_type,
                actor_id=actor_id,
                decision_id=decision_id,
                payload=payload,
                prev_hash=prev_hash,
            )

            conn.execute(
                audit_events_table.insert().values(
                    event_id=event.event_id,
                    correlation_id=event.correlation_id,
                    session_id=event.session_id,
                    sequence_number=event.sequence_number,
                    event_type=event.event_type,
                    actor_type=event.actor_type,
                    actor_id=event.actor_id,
                    decision_id=event.decision_id,
                    payload=event.payload,
                    occurred_at=_as_utc(event.occurred_at),
                    prev_hash=event.prev_hash,
                    event_hash=event.event_hash,
                )
            )
            return event

    def record_decision(self, decision: DecisionRecord) -> None:
        """Persist an immutable security decision record."""
        with self._connect() as conn, conn.begin():
            conn.execute(
                security_decisions_table.insert().values(
                    decision_id=decision.decision_id,
                    correlation_id=decision.correlation_id,
                    session_id=decision.session_id,
                    agent_id=decision.agent_id,
                    user_id=decision.user_id,
                    qualified_tool_id=decision.qualified_tool_id,
                    authorization=decision.authorization.value,
                    disposition=decision.disposition.value,
                    effective_permitted=decision.effective_permitted,
                    policy_version=decision.policy_version,
                    rule_ids=decision.rule_ids,
                    reasons=decision.reasons,
                    argument_hash=decision.argument_hash,
                    transform_hashes=decision.transform_hashes,
                    approval_receipt_id=decision.approval_receipt_id,
                    decided_at=_as_utc(decision.decided_at),
                )
            )

    def get_session_events(self, session_id: str) -> list[AuditEvent]:
        """Load ordered AuditEvents for a given session."""
        with self._connect() as conn:
            rows = conn.execute(
                select(audit_events_table)
                .where(audit_events_table.c.session_id == session_id)
                .order_by(audit_events_table.c.sequence_number.asc())
            ).mappings()
            return [
                AuditEvent(
                    event_id=row["event_id"],
                    correlation_id=row["correlation_id"],
                    session_id=row["session_id"],
                    sequence_number=row["sequence_number"],
                    event_type=row["event_type"],
                    actor_type=row["actor_type"],
                    actor_id=row["actor_id"],
                    decision_id=row["decision_id"],
                    payload=row["payload"],
                    occurred_at=_as_utc(row["occurred_at"]),
                    prev_hash=row["prev_hash"],
                    event_hash=row["event_hash"],
                )
                for row in rows
            ]

    def verify_session_chain(self, session_id: str) -> tuple[bool, str | None]:
        """Verify integrity of all audit events in a session."""
        return verify_event_chain(self.get_session_events(session_id))

    def list_decisions(
        self,
        *,
        session_id: str | None = None,
        limit: int = 50,
    ) -> list[DecisionRecord]:
        """Return recent security decisions ordered newest first."""
        stmt = (
            select(security_decisions_table)
            .order_by(security_decisions_table.c.decided_at.desc())
            .limit(max(1, min(limit, 500)))
        )
        if session_id is not None:
            stmt = stmt.where(security_decisions_table.c.session_id == session_id)
        with self._connect() as conn:
            rows = conn.execute(stmt).mappings()
            return [
                DecisionRecord(
                    decision_id=str(row["decision_id"]),
                    correlation_id=str(row["correlation_id"]),
                    session_id=str(row["session_id"]),
                    agent_id=str(row["agent_id"]),
                    user_id=str(row["user_id"]),
                    qualified_tool_id=str(row["qualified_tool_id"]),
                    authorization=row["authorization"],
                    disposition=row["disposition"],
                    effective_permitted=bool(row["effective_permitted"]),
                    policy_version=str(row["policy_version"]),
                    rule_ids=list(row["rule_ids"]),
                    reasons=list(row["reasons"]),
                    argument_hash=str(row["argument_hash"]),
                    transform_hashes=list(row["transform_hashes"]),
                    approval_receipt_id=row["approval_receipt_id"],
                    decided_at=_as_utc(row["decided_at"]),
                )
                for row in rows
            ]

    def list_session_ids(self, *, limit: int = 50) -> list[str]:
        """Return distinct audit session IDs."""
        stmt = (
            select(audit_events_table.c.session_id)
            .distinct()
            .order_by(audit_events_table.c.session_id.asc())
            .limit(max(1, min(limit, 500)))
        )
        with self._connect() as conn:
            return [str(row[0]) for row in conn.execute(stmt).all()]
