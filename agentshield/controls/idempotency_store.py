"""SQLAlchemy persistence adapter for operation idempotency records (M5.1, IDM-01)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal, cast

from sqlalchemy import (
    JSON,
    CheckConstraint,
    Column,
    DateTime,
    MetaData,
    String,
    Table,
    select,
    update,
)
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError

from agentshield.controls.idempotency import IdempotencyRecord

metadata = MetaData()

idempotency_records_table = Table(
    "idempotency_records",
    metadata,
    Column("idempotency_key", String(256), primary_key=True),
    Column("status", String(32), nullable=False),
    Column("result", JSON, nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False, index=True),
    CheckConstraint(
        "status IN ('in_progress', 'completed', 'failed')",
        name="ck_idempotency_records_status",
    ),
    schema="security",
)


def _row_to_record(row: Any) -> IdempotencyRecord:
    return IdempotencyRecord(
        idempotency_key=str(row["idempotency_key"]),
        status=cast(Literal["in_progress", "completed", "failed"], row["status"]),
        result=row["result"],
    )


class SqlIdempotencyStore:
    """Atomic SQL-backed idempotency registry preserving guarantees across restarts."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def _connect(self) -> Any:
        conn = self._engine.connect()
        if self._engine.dialect.name == "sqlite":
            return conn.execution_options(schema_translate_map={"security": None})
        return conn

    def begin(self, key: str) -> tuple[bool, IdempotencyRecord]:
        """Atomically claim an idempotency key. Returns (is_new, record)."""
        now = datetime.now(tz=UTC)
        try:
            with self._connect() as conn, conn.begin():
                conn.execute(
                    idempotency_records_table.insert().values(
                        idempotency_key=key,
                        status="in_progress",
                        result=None,
                        created_at=now,
                        updated_at=now,
                    )
                )
            return True, IdempotencyRecord(idempotency_key=key, status="in_progress", result=None)
        except IntegrityError:
            with self._connect() as conn:
                row = (
                    conn.execute(
                        select(idempotency_records_table).where(
                            idempotency_records_table.c.idempotency_key == key
                        )
                    )
                    .mappings()
                    .first()
                )
                if row is None:
                    raise
                return False, _row_to_record(row)

    def complete(self, key: str, result: Any) -> IdempotencyRecord:
        return self._transition(key, status="completed", result=result)

    def fail(self, key: str, error: Any) -> IdempotencyRecord:
        return self._transition(key, status="failed", result=error)

    def _transition(
        self,
        key: str,
        *,
        status: Literal["completed", "failed"],
        result: Any,
    ) -> IdempotencyRecord:
        now = datetime.now(tz=UTC)
        with self._connect() as conn, conn.begin():
            existing = conn.execute(
                select(idempotency_records_table.c.idempotency_key).where(
                    idempotency_records_table.c.idempotency_key == key
                )
            ).first()
            if existing is None:
                conn.execute(
                    idempotency_records_table.insert().values(
                        idempotency_key=key,
                        status=status,
                        result=result,
                        created_at=now,
                        updated_at=now,
                    )
                )
            else:
                conn.execute(
                    update(idempotency_records_table)
                    .where(idempotency_records_table.c.idempotency_key == key)
                    .values(status=status, result=result, updated_at=now)
                )
        return IdempotencyRecord(idempotency_key=key, status=status, result=result)
