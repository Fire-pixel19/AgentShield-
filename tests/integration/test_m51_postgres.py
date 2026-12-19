"""Live PostgreSQL integration tests for M5.1 persistent stores and RBAC.

Requires live PostgreSQL with migrations 0001..0003 applied and roles created via init-roles.sh.
Run via docker network `agentshield_db_net` or with the role URL env vars set:
    APPROVAL_DATABASE_URL, VAULT_DATABASE_URL, GATEWAY_DATABASE_URL, READONLY_DATABASE_URL
"""

from __future__ import annotations

import base64
import concurrent.futures
import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError, ProgrammingError

from agentshield.approvals import (
    ApprovalError,
    ApprovalService,
    ApprovalStore,
    ApprovalVerifier,
    ConsumedReceiptStore,
    generate_ed25519_keypair,
)
from agentshield.audit import AuditStore
from agentshield.audit.trace_store import SqlExecutionTraceStore
from agentshield.controls import SqlIdempotencyStore
from agentshield.core.hashing import sha256_canonical
from agentshield.core.models import ContentDisposition
from agentshield.inspection import SqlQuarantineStore
from agentshield.vault import (
    TokenVault,
    VaultStore,
    generate_master_key,
    scan_for_known_secrets,
)
from mcp_servers.knowledge.fixtures import SYNTHETIC_DEMO_SECRET

pytestmark = pytest.mark.integration


def _require_url(env_name: str) -> str:
    url = os.environ.get(env_name)
    if not url:
        pytest.skip(f"{env_name} not set (requires live PostgreSQL Compose stack)")
    return url


def _assert_denied(engine: object, sql: str, params: dict[str, object] | None = None) -> None:
    with pytest.raises((ProgrammingError, DBAPIError)), engine.begin() as conn:  # type: ignore[attr-defined]
        conn.execute(text(sql), params or {})


def test_m51_postgres_roles_concurrency_and_restart_recovery() -> None:
    ap_url = _require_url("APPROVAL_DATABASE_URL")
    vt_url = _require_url("VAULT_DATABASE_URL")
    gw_url = _require_url("GATEWAY_DATABASE_URL")
    ro_url = _require_url("READONLY_DATABASE_URL")

    ap_engine = create_engine(ap_url)
    vt_engine = create_engine(vt_url)
    gw_engine = create_engine(gw_url)
    ro_engine = create_engine(ro_url)

    run_id = uuid4().hex[:8]
    session_id = f"sess-m51-pg-{run_id}"

    # 1. ApprovalService (agentshield_approval) creates and signs a receipt.
    priv, pub = generate_ed25519_keypair()
    ap_service = ApprovalService(priv, store=ApprovalStore(ap_engine))
    args = {"to": "security-team@example.invalid", "run_id": run_id}
    req = ap_service.create_request(
        session_id=session_id,
        agent_id="agent-ops",
        requester_user_id="alice",
        qualified_tool_id="mail:send_email",
        tool_fingerprint="a" * 64,
        validated_arguments=args,
        policy_version="0.1.0-sprint0",
        risk_level="high",
    )
    receipt = ap_service.approve(req.request_id, approver_user_id="bob", ttl_seconds=120)

    # Approval role: cannot mutate/delete receipts, cannot insert consumed_receipts, no vault.
    _assert_denied(
        ap_engine,
        "UPDATE approval.approval_receipts SET approved_by = 'mallory' WHERE receipt_id = :id",
        {"id": receipt.receipt_id},
    )
    _assert_denied(
        ap_engine,
        "DELETE FROM approval.approval_receipts WHERE receipt_id = :id",
        {"id": receipt.receipt_id},
    )
    _assert_denied(ap_engine, "SELECT * FROM vault.vault_secrets LIMIT 1")
    _assert_denied(
        ap_engine,
        "INSERT INTO approval.consumed_receipts "
        "(receipt_id, nonce, session_id, qualified_tool_id, argument_hash, consumed_at) "
        "VALUES (:r, :n, :s, 't:x', :h, NOW())",
        {"r": f"forged-{run_id}", "n": f"n-{run_id}", "s": session_id, "h": "0" * 64},
    )

    # 2. Gateway role: concurrent consumption of receipt allows EXACTLY 1 of 10.
    arg_hash = sha256_canonical(args)

    def _consume(_idx: int) -> bool:
        verifier = ApprovalVerifier(pub, consumed_store=ConsumedReceiptStore(gw_engine))
        try:
            verifier.verify_and_consume(
                receipt,
                session_id=session_id,
                agent_id="agent-ops",
                requester_user_id="alice",
                qualified_tool_id="mail:send_email",
                tool_fingerprint="a" * 64,
                argument_hash=arg_hash,
                policy_version="0.1.0-sprint0",
            )
            return True
        except ApprovalError:
            return False

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_consume, range(10)))
    assert results.count(True) == 1
    assert results.count(False) == 9

    # Gateway role: cannot touch approval_requests/receipts, cannot mutate consumed_receipts,
    # cannot touch vault_secrets.
    _assert_denied(gw_engine, "SELECT * FROM approval.approval_requests LIMIT 1")
    _assert_denied(gw_engine, "SELECT * FROM approval.approval_receipts LIMIT 1")
    _assert_denied(
        gw_engine,
        "DELETE FROM approval.consumed_receipts WHERE receipt_id = :id",
        {"id": receipt.receipt_id},
    )
    _assert_denied(gw_engine, "SELECT * FROM vault.vault_secrets LIMIT 1")

    # 3. Vault role: ciphertext only, no plaintext or master key, isolated from approval schema.
    master_key = generate_master_key()
    master_b64 = base64.b64encode(master_key).decode("ascii")
    vault = TokenVault(master_key=master_key, store=VaultStore(vt_engine))
    handle = vault.register_and_tokenize(
        SYNTHETIC_DEMO_SECRET,
        session_id=session_id,
        label="synthetic_demo_key",
        permitted_destinations=frozenset({"security-team@example.invalid"}),
        permitted_operations=frozenset({"mail:send_email"}),
    )
    with vt_engine.connect() as conn:
        raw_row = conn.execute(
            text("SELECT * FROM vault.vault_secrets WHERE handle = :h"), {"h": handle}
        ).first()
    assert raw_row is not None
    assert scan_for_known_secrets(str(raw_row), [SYNTHETIC_DEMO_SECRET, master_b64]) == []
    _assert_denied(vt_engine, "SELECT * FROM approval.approval_requests LIMIT 1")
    _assert_denied(
        vt_engine,
        "UPDATE vault.vault_secrets SET label = 'tampered' WHERE handle = :h",
        {"h": handle},
    )
    assert (
        TokenVault(master_key=master_key, store=VaultStore(vt_engine)).detokenize(
            handle,
            session_id=session_id,
            destination="security-team@example.invalid",
            operation="mail:send_email",
            authorized=True,
        )
        == SYNTHETIC_DEMO_SECRET
    )

    # 4. Quarantine, Idempotency, Execution Traces via gateway role + append-only checks.
    q_store = SqlQuarantineStore(gw_engine)
    q_rec = q_store.put(
        source_tool_id="knowledge:read_document",
        session_id=session_id,
        disposition=ContentDisposition.QUARANTINE,
        reasons=["pg-test"],
        payload={"flagged": True},
    )
    assert SqlQuarantineStore(gw_engine).get(q_rec.quarantine_id) is not None
    _assert_denied(
        gw_engine,
        "DELETE FROM security.quarantine_records WHERE quarantine_id = :id",
        {"id": q_rec.quarantine_id},
    )

    idem_key = f"idem-pg-{run_id}"
    is_new, _ = SqlIdempotencyStore(gw_engine).begin(idem_key)
    assert is_new is True
    SqlIdempotencyStore(gw_engine).complete(idem_key, {"ok": True})
    is_dup, dup_rec = SqlIdempotencyStore(gw_engine).begin(idem_key)
    assert is_dup is False and dup_rec.status == "completed"
    _assert_denied(
        gw_engine,
        "DELETE FROM security.idempotency_records WHERE idempotency_key = :k",
        {"k": idem_key},
    )

    trace_store = SqlExecutionTraceStore(gw_engine)
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        list(
            pool.map(
                lambda i: trace_store.record(
                    session_id=session_id,
                    correlation_id=f"corr-{run_id}",
                    stage=f"step-{i}",
                    summary="ok",
                    metadata={"api_key": "SHOULD_BE_REDACTED"},
                ),
                range(6),
            )
        )
    events = trace_store.get_trace(session_id)
    assert [e.sequence for e in events] == [1, 2, 3, 4, 5, 6]
    assert all(e.metadata["api_key"] == "[REDACTED]" for e in events)
    _assert_denied(
        gw_engine,
        "DELETE FROM audit.execution_events WHERE session_id = :s",
        {"s": session_id},
    )

    # 5. Readonly role: can SELECT approval/ops/audit, CANNOT access vault or write anywhere.
    with ro_engine.connect() as conn:
        assert (
            conn.execute(
                text("SELECT count(*) FROM approval.approval_requests WHERE session_id = :s"),
                {"s": session_id},
            ).scalar()
            == 1
        )
        assert (
            conn.execute(
                text("SELECT count(*) FROM audit.execution_events WHERE session_id = :s"),
                {"s": session_id},
            ).scalar()
            == 6
        )
    _assert_denied(ro_engine, "SELECT * FROM vault.vault_secrets LIMIT 1")
    _assert_denied(
        ro_engine,
        "DELETE FROM audit.execution_events WHERE session_id = :s",
        {"s": session_id},
    )

    # Audit store hash chain still intact on PostgreSQL.
    audit_store = AuditStore(gw_engine)
    audit_store.append_event(
        correlation_id=f"corr-{run_id}",
        session_id=session_id,
        event_type="m51_pg_verified",
        actor_type="test",
        actor_id="pytest",
        payload={"ok": True},
    )
    ok, err = audit_store.verify_session_chain(session_id)
    assert ok is True and err is None
