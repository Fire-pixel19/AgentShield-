"""PostgreSQL role-privilege and append-only trigger tests (FND-04, AUD-01).

Run with:
    GATEWAY_DATABASE_URL=postgresql+psycopg://... pytest -m integration
"""

from __future__ import annotations

import os

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError, ProgrammingError

from agentshield.audit import AuditStore

pytestmark = pytest.mark.integration


def test_gateway_role_cannot_update_or_delete_audit_events() -> None:
    db_url = os.environ.get("GATEWAY_DATABASE_URL")
    if not db_url:
        pytest.skip("GATEWAY_DATABASE_URL not set (requires live PostgreSQL Compose service)")

    engine = create_engine(db_url)
    store = AuditStore(engine)

    event = store.append_event(
        correlation_id="corr-int-1",
        session_id="sess-int-1",
        event_type="role_test",
        actor_type="test",
        actor_id="pytest",
        payload={"ok": True},
    )

    with engine.begin() as conn, pytest.raises((ProgrammingError, DBAPIError)):
        conn.execute(
            text("UPDATE audit.audit_events SET event_type = 'tampered' WHERE event_id = :id"),
            {"id": event.event_id},
        )

    with engine.begin() as conn, pytest.raises((ProgrammingError, DBAPIError)):
        conn.execute(
            text("DELETE FROM audit.audit_events WHERE event_id = :id"),
            {"id": event.event_id},
        )
