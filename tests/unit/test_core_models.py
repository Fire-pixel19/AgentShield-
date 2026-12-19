"""Unit tests for core Pydantic v2 models and structured logging (FND-05)."""

from __future__ import annotations

import json
import logging

import pytest
from pydantic import ValidationError

from agentshield.core.hashing import sha256_canonical
from agentshield.core.logging import JsonFormatter, set_correlation_id
from agentshield.core.models import (
    AuditEvent,
    Authorization,
    ContentDisposition,
    DecisionRecord,
    ErrorEnvelope,
    ToolCall,
)


def test_tool_call_round_trip_and_qualified_id() -> None:
    call = ToolCall(
        server_id="knowledge",
        tool_name="read_document",
        arguments={"doc_id": "doc-001"},
        session_id="sess-1",
        agent_id="agent-ops",
        user_id="user-alice",
    )
    assert call.qualified_tool_id == "knowledge:read_document"
    restored = ToolCall.model_validate_json(call.model_dump_json())
    assert restored == call


@pytest.mark.parametrize("bad_server", ["bad:id", " lead", "trail ", ""])
def test_tool_call_rejects_invalid_server_id(bad_server: str) -> None:
    with pytest.raises(ValidationError):
        ToolCall(
            server_id=bad_server,
            tool_name="read_document",
            session_id="sess-1",
            agent_id="agent-ops",
            user_id="user-alice",
        )


def test_decision_record_allows_valid_combinations() -> None:
    arg_hash = sha256_canonical({"doc_id": "doc-001"})

    allowed = DecisionRecord(
        correlation_id="corr-1",
        session_id="sess-1",
        agent_id="agent-ops",
        user_id="user-alice",
        qualified_tool_id="knowledge:read_document",
        authorization=Authorization.ALLOW,
        disposition=ContentDisposition.RESTRICT,
        effective_permitted=True,
        policy_version="0.1.0-sprint0",
        argument_hash=arg_hash,
    )
    assert allowed.effective_permitted is True

    approved = DecisionRecord(
        correlation_id="corr-2",
        session_id="sess-1",
        agent_id="agent-ops",
        user_id="user-alice",
        qualified_tool_id="mail:send_email",
        authorization=Authorization.REQUIRE_APPROVAL,
        disposition=ContentDisposition.RESTRICT,
        effective_permitted=True,
        policy_version="0.1.0-sprint0",
        argument_hash=arg_hash,
        approval_receipt_id="rcpt-123",
    )
    assert approved.effective_permitted is True


@pytest.mark.parametrize(
    ("auth", "disp", "receipt"),
    [
        (Authorization.BLOCK, ContentDisposition.ACCEPT, None),
        (Authorization.BLOCK, ContentDisposition.ACCEPT, "rcpt-123"),
        (Authorization.REQUIRE_APPROVAL, ContentDisposition.ACCEPT, None),
        (Authorization.ALLOW, ContentDisposition.QUARANTINE, None),
        (Authorization.ALLOW, ContentDisposition.REJECT, None),
    ],
)
def test_decision_record_rejects_illegal_effective_permitted_true(
    auth: Authorization,
    disp: ContentDisposition,
    receipt: str | None,
) -> None:
    with pytest.raises(ValidationError):
        DecisionRecord(
            correlation_id="corr-neg",
            session_id="sess-1",
            agent_id="agent-ops",
            user_id="user-alice",
            qualified_tool_id="mail:send_email",
            authorization=auth,
            disposition=disp,
            effective_permitted=True,
            policy_version="0.1.0-sprint0",
            argument_hash="a" * 64,
            approval_receipt_id=receipt,
        )


def test_decision_record_rejects_invalid_enum() -> None:
    with pytest.raises(ValidationError):
        DecisionRecord.model_validate(
            {
                "correlation_id": "corr-1",
                "session_id": "sess-1",
                "agent_id": "agent-ops",
                "user_id": "user-alice",
                "qualified_tool_id": "knowledge:read_document",
                "authorization": "REDACT",  # Forbidden by ADR-001
                "disposition": "ACCEPT",
                "effective_permitted": True,
                "policy_version": "0.1.0",
                "argument_hash": "a" * 64,
            }
        )


def test_error_envelope_and_audit_event_forbid_extra_fields() -> None:
    envelope = ErrorEnvelope(code="DENIED", message="Blocked", correlation_id="corr-1")
    assert envelope.model_dump()["code"] == "DENIED"

    with pytest.raises(ValidationError):
        ErrorEnvelope(
            code="DENIED",
            message="Blocked",
            correlation_id="corr-1",
            unexpected="boom",  # type: ignore[call-arg]
        )

    with pytest.raises(ValidationError):
        AuditEvent(
            correlation_id="corr-1",
            session_id="sess-1",
            sequence_number=0,  # Must be >= 1
            event_type="tool_call",
            actor_type="agent",
            actor_id="agent-ops",
            prev_hash="0" * 64,
            event_hash="a" * 64,
        )


def test_json_formatter_redacts_sensitive_keys() -> None:
    set_correlation_id("corr-log-1")
    formatter = JsonFormatter()
    record = logging.LogRecord(
        name="agentshield.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="request processed",
        args=(),
        exc_info=None,
    )
    record.extra_fields = {
        "user": "alice",
        "api_key": "DO_NOT_LOG",
        "nested": {"secret_value": "DO_NOT_LOG_2"},
    }
    parsed = json.loads(formatter.format(record))
    assert parsed["correlation_id"] == "corr-log-1"
    assert parsed["fields"]["user"] == "alice"
    assert parsed["fields"]["api_key"] == "[REDACTED]"
    assert parsed["fields"]["nested"]["secret_value"] == "[REDACTED]"
