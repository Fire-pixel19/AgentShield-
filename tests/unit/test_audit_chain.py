"""Unit tests for append-only per-session hash-chained audit system (AUD-01)."""

from __future__ import annotations

from sqlalchemy import create_engine, text

from agentshield.audit import AuditStore, verify_event_chain
from agentshield.audit.store import _metadata as audit_metadata
from agentshield.core.models import Authorization, ContentDisposition, DecisionRecord


def _make_sqlite_store() -> tuple[AuditStore, object]:
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as conn:
        conn = conn.execution_options(schema_translate_map={"audit": None})
        audit_metadata.create_all(conn)
    return AuditStore(engine), engine


def test_audit_chain_append_verify_and_secret_sanitization() -> None:
    store, _ = _make_sqlite_store()

    decision = DecisionRecord(
        correlation_id="corr-1",
        session_id="sess-a",
        agent_id="agent-ops",
        user_id="user-alice",
        qualified_tool_id="knowledge:read_document",
        authorization=Authorization.ALLOW,
        disposition=ContentDisposition.ACCEPT,
        effective_permitted=True,
        policy_version="0.1.0-sprint0",
        rule_ids=["KB-READ-ALLOW"],
        reasons=["Read-only synthetic knowledge access"],
        argument_hash="b" * 64,
    )
    store.record_decision(decision)

    e1 = store.append_event(
        correlation_id="corr-1",
        session_id="sess-a",
        event_type="request_received",
        actor_type="user",
        actor_id="user-alice",
        payload={"doc_id": "doc-001", "api_key": "SHOULD_NOT_APPEAR"},
    )
    e2 = store.append_event(
        correlation_id="corr-1",
        session_id="sess-a",
        event_type="decision_recorded",
        actor_type="policy_engine",
        actor_id="agentshield",
        decision_id=decision.decision_id,
        payload={"authorization": "ALLOW"},
    )

    assert e1.sequence_number == 1
    assert e2.sequence_number == 2
    assert e2.prev_hash == e1.event_hash
    assert e1.payload["api_key"] == "[REDACTED]"

    ok, err = store.verify_session_chain("sess-a")
    assert ok is True
    assert err is None


def test_audit_chain_detects_tampered_payload() -> None:
    store, engine = _make_sqlite_store()
    store.append_event(
        correlation_id="corr-1",
        session_id="sess-t",
        event_type="request_received",
        actor_type="user",
        actor_id="user-alice",
        payload={"action": "read"},
    )
    store.append_event(
        correlation_id="corr-1",
        session_id="sess-t",
        event_type="decision_recorded",
        actor_type="policy_engine",
        actor_id="agentshield",
        payload={"authorization": "BLOCK"},
    )

    # Simulate out-of-band DB tampering by a privileged attacker.
    with engine.begin() as conn:  # type: ignore[attr-defined]
        conn.execute(
            text(
                'UPDATE audit_events SET payload = \'{"authorization":"ALLOW"}\' '
                "WHERE sequence_number = 2"
            )
        )

    ok, err = store.verify_session_chain("sess-t")
    assert ok is False
    assert err is not None
    assert "tampering" in err


def test_audit_chain_detects_sequence_gap() -> None:
    store, _ = _make_sqlite_store()
    store.append_event(
        correlation_id="c1",
        session_id="sess-g",
        event_type="ev1",
        actor_type="agent",
        actor_id="a1",
        payload={},
    )
    store.append_event(
        correlation_id="c1",
        session_id="sess-g",
        event_type="ev2",
        actor_type="agent",
        actor_id="a1",
        payload={},
    )
    events = store.get_session_events("sess-g")
    ok, err = verify_event_chain([events[1]])
    assert ok is False
    assert err is not None
    assert "sequence gap" in err
