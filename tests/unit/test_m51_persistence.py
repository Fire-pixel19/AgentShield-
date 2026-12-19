"""Unit tests for M5.1 persistent stores using file-backed SQLite (restart recovery)."""

from __future__ import annotations

import base64
import concurrent.futures
import time
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError

from agentshield.approvals import (
    ApprovalError,
    ApprovalService,
    ApprovalStore,
    ApprovalVerifier,
    ConsumedReceiptStore,
    generate_ed25519_keypair,
)
from agentshield.approvals.store import metadata as approval_metadata
from agentshield.audit import AuditStore
from agentshield.audit.store import _metadata as audit_metadata
from agentshield.audit.trace_store import SqlExecutionTraceStore
from agentshield.audit.trace_store import metadata as trace_metadata
from agentshield.controls import SqlIdempotencyStore, idempotency_records_table
from agentshield.core.hashing import sha256_canonical
from agentshield.core.models import ContentDisposition
from agentshield.inspection import (
    InspectionConfig,
    ResponseInspector,
    SqlQuarantineStore,
    quarantine_records_table,
)
from agentshield.vault import (
    TokenVault,
    VaultAuthorizationError,
    VaultStore,
    generate_master_key,
    scan_for_known_secrets,
)
from agentshield.vault.store import metadata as vault_metadata
from mcp_servers.knowledge.fixtures import SYNTHETIC_DEMO_SECRET
from mcp_servers.malicious_fixtures import injected_response_payload


def _make_file_engine(db_path: Path) -> Any:
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    with engine.begin() as conn:
        mapped = conn.execution_options(
            schema_translate_map={
                "approval": None,
                "vault": None,
                "security": None,
                "audit": None,
            }
        )
        approval_metadata.create_all(mapped)
        vault_metadata.create_all(mapped)
        quarantine_records_table.metadata.create_all(mapped)
        idempotency_records_table.metadata.create_all(mapped)
        audit_metadata.create_all(mapped)
        trace_metadata.create_all(mapped)
    return engine


def test_approval_persistence_restart_replay_tamper_and_expiry(tmp_path: Path) -> None:
    db_path = tmp_path / "m51_approvals.db"
    priv, pub = generate_ed25519_keypair()
    other_priv, _ = generate_ed25519_keypair()

    engine_1 = _make_file_engine(db_path)
    svc_1 = ApprovalService(priv, store=ApprovalStore(engine_1))
    args = {"to": "security-team@example.invalid", "body": "summary"}
    req = svc_1.create_request(
        session_id="sess-m51",
        agent_id="agent-ops",
        requester_user_id="alice",
        qualified_tool_id="mail:send_email",
        tool_fingerprint="a" * 64,
        validated_arguments=args,
        policy_version="0.1.0-sprint0",
        risk_level="high",
    )

    # Separation of duties violation must NOT mutate DB status away from pending.
    with pytest.raises(ApprovalError, match="Separation of duties"):
        svc_1.approve(req.request_id, approver_user_id="alice")
    assert svc_1.get_request(req.request_id).status == "pending"  # type: ignore[union-attr]

    # Simulate service restart with a brand-new engine & service instance.
    engine_1.dispose()
    engine_2 = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    svc_2 = ApprovalService(priv, store=ApprovalStore(engine_2))
    persisted_req = svc_2.get_request(req.request_id)
    assert persisted_req is not None
    assert persisted_req.status == "pending"

    receipt = svc_2.approve(req.request_id, approver_user_id="bob", ttl_seconds=60)
    assert svc_2.get_request(req.request_id).status == "approved"  # type: ignore[union-attr]
    # Double-approve must fail after restart.
    with pytest.raises(ApprovalError, match="already approved"):
        svc_2.approve(req.request_id, approver_user_id="bob")

    arg_hash = sha256_canonical(args)
    wrong_verifier = ApprovalVerifier(
        other_priv.public_key(), consumed_store=ConsumedReceiptStore(engine_2)
    )
    with pytest.raises(ApprovalError, match="signature"):
        wrong_verifier.verify_and_consume(
            receipt,
            session_id="sess-m51",
            agent_id="agent-ops",
            requester_user_id="alice",
            qualified_tool_id="mail:send_email",
            tool_fingerprint="a" * 64,
            argument_hash=arg_hash,
            policy_version="0.1.0-sprint0",
        )

    verifier_1 = ApprovalVerifier(pub, consumed_store=ConsumedReceiptStore(engine_2))
    with pytest.raises(ApprovalError, match="argument_hash"):
        verifier_1.verify_and_consume(
            receipt,
            session_id="sess-m51",
            agent_id="agent-ops",
            requester_user_id="alice",
            qualified_tool_id="mail:send_email",
            tool_fingerprint="a" * 64,
            argument_hash="f" * 64,
            policy_version="0.1.0-sprint0",
        )

    verifier_1.verify_and_consume(
        receipt,
        session_id="sess-m51",
        agent_id="agent-ops",
        requester_user_id="alice",
        qualified_tool_id="mail:send_email",
        tool_fingerprint="a" * 64,
        argument_hash=arg_hash,
        policy_version="0.1.0-sprint0",
    )

    # Simulate gateway restart: replay MUST still be blocked by consumed_receipts!
    engine_2.dispose()
    engine_3 = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    verifier_2 = ApprovalVerifier(pub, consumed_store=ConsumedReceiptStore(engine_3))
    with pytest.raises(ApprovalError, match="replay"):
        verifier_2.verify_and_consume(
            receipt,
            session_id="sess-m51",
            agent_id="agent-ops",
            requester_user_id="alice",
            qualified_tool_id="mail:send_email",
            tool_fingerprint="a" * 64,
            argument_hash=arg_hash,
            policy_version="0.1.0-sprint0",
        )

    # Expired receipt rejected after restart.
    svc_3 = ApprovalService(priv, store=ApprovalStore(engine_3))
    req_exp = svc_3.create_request(
        session_id="sess-m51",
        agent_id="agent-ops",
        requester_user_id="alice",
        qualified_tool_id="mail:send_email",
        tool_fingerprint="a" * 64,
        validated_arguments=args,
        policy_version="0.1.0-sprint0",
    )
    exp_receipt = svc_3.approve(req_exp.request_id, approver_user_id="bob", ttl_seconds=0)
    time.sleep(0.01)
    with pytest.raises(ApprovalError, match="expired"):
        verifier_2.verify_and_consume(
            exp_receipt,
            session_id="sess-m51",
            agent_id="agent-ops",
            requester_user_id="alice",
            qualified_tool_id="mail:send_email",
            tool_fingerprint="a" * 64,
            argument_hash=arg_hash,
            policy_version="0.1.0-sprint0",
        )
    engine_3.dispose()


def test_vault_persistence_restart_no_plaintext_and_ttl(tmp_path: Path) -> None:
    db_path = tmp_path / "m51_vault.db"
    master_key = generate_master_key()
    master_key_b64 = base64.b64encode(master_key).decode("ascii")

    engine_1 = _make_file_engine(db_path)
    vault_1 = TokenVault(
        master_key=master_key,
        audit=AuditStore(engine_1),
        store=VaultStore(engine_1),
    )
    handle = vault_1.register_and_tokenize(
        SYNTHETIC_DEMO_SECRET,
        session_id="sess-v1",
        label="synthetic_demo_key",
        permitted_destinations=frozenset({"security-team@example.invalid"}),
        permitted_operations=frozenset({"mail:send_email"}),
        ttl_seconds=60,
    )
    exp_handle = vault_1.register_and_tokenize(
        SYNTHETIC_DEMO_SECRET,
        session_id="sess-v1",
        label="synthetic_demo_key",
        permitted_destinations=frozenset({"security-team@example.invalid"}),
        permitted_operations=frozenset({"mail:send_email"}),
        ttl_seconds=0,
    )

    # Raw DB bytes must NEVER contain plaintext secret or master key.
    raw_rows = str(engine_1.connect().execute(text("SELECT * FROM vault_secrets")).fetchall())
    assert scan_for_known_secrets(raw_rows, [SYNTHETIC_DEMO_SECRET, master_key_b64]) == []
    engine_1.dispose()

    # Restart simulation with fresh engine and TokenVault instance.
    time.sleep(0.01)
    engine_2 = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    store_2 = VaultStore(engine_2)
    vault_2 = TokenVault(master_key=master_key, audit=AuditStore(engine_2), store=store_2)

    assert vault_2.get_metadata(handle) is not None
    with pytest.raises(VaultAuthorizationError, match="expired"):
        vault_2.detokenize(
            exp_handle,
            session_id="sess-v1",
            destination="security-team@example.invalid",
            operation="mail:send_email",
            authorized=True,
        )
    with pytest.raises(VaultAuthorizationError, match="Destination"):
        vault_2.detokenize(
            handle,
            session_id="sess-v1",
            destination="attacker@example.invalid",
            operation="mail:send_email",
            authorized=True,
        )
    assert (
        vault_2.detokenize(
            handle,
            session_id="sess-v1",
            destination="security-team@example.invalid",
            operation="mail:send_email",
            authorized=True,
        )
        == SYNTHETIC_DEMO_SECRET
    )
    assert store_2.delete_expired() == 1
    engine_2.dispose()


def test_quarantine_idempotency_and_trace_persistence_across_restarts(tmp_path: Path) -> None:
    db_path = tmp_path / "m51_ops.db"
    engine_1 = _make_file_engine(db_path)

    # Quarantine via ResponseInspector.
    q_store_1 = SqlQuarantineStore(engine_1)
    inspector = ResponseInspector(
        config=InspectionConfig(quarantine_on_signals=True),
        quarantine_store=q_store_1,
    )
    decision = inspector.inspect(
        injected_response_payload(),
        source_tool_id="knowledge:read_document",
        session_id="sess-q",
    )
    assert decision.disposition == ContentDisposition.QUARANTINE
    assert decision.quarantine_id is not None

    with pytest.raises(ValueError, match="Only QUARANTINE or REJECT"):
        q_store_1.put(
            source_tool_id="knowledge:read_document",
            session_id="sess-q",
            disposition=ContentDisposition.ACCEPT,
            reasons=["invalid"],
            payload={"ok": True},
        )

    # Idempotency.
    idem_1 = SqlIdempotencyStore(engine_1)
    is_new, rec = idem_1.begin("write-key-1")
    assert is_new is True and rec.status == "in_progress"
    idem_1.complete("write-key-1", {"task_id": "t-1"})

    # Traces (with secret sanitization).
    trace_1 = SqlExecutionTraceStore(engine_1)
    trace_1.record(
        session_id="sess-tr",
        correlation_id="corr-1",
        stage="input",
        summary="received",
        metadata={"api_key": "DO_NOT_STORE"},
    )
    trace_1.record(
        session_id="sess-tr",
        correlation_id="corr-1",
        stage="policy",
        summary="ALLOW",
    )
    engine_1.dispose()

    # Restart simulation.
    engine_2 = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    q_rec = SqlQuarantineStore(engine_2).get(decision.quarantine_id)
    assert q_rec is not None
    assert q_rec.disposition == ContentDisposition.QUARANTINE
    assert len(SqlQuarantineStore(engine_2).list_records()) == 1

    is_new_after, rec_after = SqlIdempotencyStore(engine_2).begin("write-key-1")
    assert is_new_after is False
    assert rec_after.status == "completed"
    assert rec_after.result == {"task_id": "t-1"}

    trace_after = SqlExecutionTraceStore(engine_2).get_trace("sess-tr")
    assert [e.sequence for e in trace_after] == [1, 2]
    assert trace_after[0].correlation_id == "corr-1"
    assert trace_after[0].metadata["api_key"] == "[REDACTED]"
    engine_2.dispose()


def test_persistent_stores_fail_closed_on_db_outage(tmp_path: Path) -> None:
    db_path = tmp_path / "m51_outage.db"
    engine = _make_file_engine(db_path)
    # Drop tables to simulate DB failure / missing schema.
    with engine.begin() as conn:
        for table_name in (
            "consumed_receipts",
            "vault_secrets",
            "quarantine_records",
            "idempotency_records",
            "execution_events",
        ):
            conn.execute(text(f"DROP TABLE {table_name}"))

    priv, pub = generate_ed25519_keypair()
    svc_mem = ApprovalService(priv)
    req = svc_mem.create_request(
        session_id="s1",
        agent_id="a1",
        requester_user_id="alice",
        qualified_tool_id="mail:send_email",
        tool_fingerprint="a" * 64,
        validated_arguments={"to": "x@example.invalid"},
        policy_version="v1",
    )
    valid_receipt = svc_mem.approve(req.request_id, approver_user_id="bob")

    verifier = ApprovalVerifier(pub, consumed_store=ConsumedReceiptStore(engine))
    with pytest.raises(OperationalError):
        verifier.verify_and_consume(
            valid_receipt,
            session_id="s1",
            agent_id="a1",
            requester_user_id="alice",
            qualified_tool_id="mail:send_email",
            tool_fingerprint="a" * 64,
            argument_hash=sha256_canonical({"to": "x@example.invalid"}),
            policy_version="v1",
        )

    vault = TokenVault(master_key=generate_master_key(), store=VaultStore(engine))
    with pytest.raises(OperationalError):
        vault.register_and_tokenize(SYNTHETIC_DEMO_SECRET, session_id="s1")

    with pytest.raises(OperationalError):
        SqlIdempotencyStore(engine).begin("k1")

    with pytest.raises(OperationalError):
        SqlExecutionTraceStore(engine).record(
            session_id="s1", correlation_id="c1", stage="x", summary="y"
        )

    with pytest.raises(OperationalError):
        SqlQuarantineStore(engine).put(
            source_tool_id="kb:read",
            session_id="s1",
            disposition=ContentDisposition.QUARANTINE,
            reasons=["r"],
            payload={},
        )
    engine.dispose()


def test_concurrent_sql_idempotency_claims_exactly_once(tmp_path: Path) -> None:
    db_path = tmp_path / "m51_idem_race.db"
    engine = _make_file_engine(db_path)
    store = SqlIdempotencyStore(engine)

    def _claim(_idx: int) -> bool:
        is_new, _ = store.begin("shared-key")
        return is_new

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        outcomes = list(pool.map(_claim, range(6)))

    assert outcomes.count(True) == 1
    assert outcomes.count(False) == 5
    engine.dispose()
