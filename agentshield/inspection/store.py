"""SQLAlchemy persistence adapter for quarantined/rejected tool responses (M5.1, INS-02)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import (
    JSON,
    CheckConstraint,
    Column,
    DateTime,
    MetaData,
    String,
    Table,
    select,
)
from sqlalchemy.engine import Engine

from agentshield.core.hashing import sha256_canonical
from agentshield.core.models import ContentDisposition
from agentshield.inspection.engine import QuarantineRecord

metadata = MetaData()

quarantine_records_table = Table(
    "quarantine_records",
    metadata,
    Column("quarantine_id", String(128), primary_key=True),
    Column("source_tool_id", String(257), nullable=False, index=True),
    Column("session_id", String(128), nullable=False, index=True),
    Column("disposition", String(32), nullable=False),
    Column("reasons", JSON, nullable=False),
    Column("payload_hash", String(64), nullable=False, index=True),
    Column("raw_payload", JSON, nullable=False),
    Column("recorded_at", DateTime(timezone=True), nullable=False, index=True),
    CheckConstraint(
        "disposition IN ('QUARANTINE', 'REJECT')",
        name="ck_quarantine_records_disposition",
    ),
    schema="security",
)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _row_to_record(row: Any) -> QuarantineRecord:
    return QuarantineRecord(
        quarantine_id=str(row["quarantine_id"]),
        source_tool_id=str(row["source_tool_id"]),
        session_id=str(row["session_id"]),
        disposition=ContentDisposition(str(row["disposition"])),
        reasons=[str(r) for r in row["reasons"]],
        payload_hash=str(row["payload_hash"]),
        raw_payload=row["raw_payload"],
        recorded_at=_as_utc(row["recorded_at"]),
    )


class SqlQuarantineStore:
    """Append-only SQL-backed quarantine store implementing the QuarantineStore interface."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def _connect(self) -> Any:
        conn = self._engine.connect()
        if self._engine.dialect.name == "sqlite":
            return conn.execution_options(schema_translate_map={"security": None})
        return conn

    def put(
        self,
        *,
        source_tool_id: str,
        session_id: str,
        disposition: ContentDisposition,
        reasons: list[str],
        payload: Any,
    ) -> QuarantineRecord:
        if disposition not in (ContentDisposition.QUARANTINE, ContentDisposition.REJECT):
            raise ValueError(
                f"Only QUARANTINE or REJECT payloads may be quarantined, got {disposition.value}"
            )
        record = QuarantineRecord(
            quarantine_id=str(uuid4()),
            source_tool_id=source_tool_id,
            session_id=session_id,
            disposition=disposition,
            reasons=list(reasons),
            payload_hash=sha256_canonical(payload),
            raw_payload=payload,
            recorded_at=datetime.now(tz=UTC),
        )
        with self._connect() as conn, conn.begin():
            conn.execute(
                quarantine_records_table.insert().values(
                    quarantine_id=record.quarantine_id,
                    source_tool_id=record.source_tool_id,
                    session_id=record.session_id,
                    disposition=record.disposition.value,
                    reasons=record.reasons,
                    payload_hash=record.payload_hash,
                    raw_payload=record.raw_payload,
                    recorded_at=_as_utc(record.recorded_at),
                )
            )
        return record

    def get(self, quarantine_id: str) -> QuarantineRecord | None:
        with self._connect() as conn:
            row = (
                conn.execute(
                    select(quarantine_records_table).where(
                        quarantine_records_table.c.quarantine_id == quarantine_id
                    )
                )
                .mappings()
                .first()
            )
            return None if row is None else _row_to_record(row)

    def list_records(self) -> list[QuarantineRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                select(quarantine_records_table).order_by(
                    quarantine_records_table.c.recorded_at.asc()
                )
            ).mappings()
            return [_row_to_record(row) for row in rows]
