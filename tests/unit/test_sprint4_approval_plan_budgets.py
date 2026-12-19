"""Unit and security tests for Sprint 4: approvals, plan lock, budgets, idempotency, traces.

Covers: APR-01..05, PLN-01, PLN-02, CNF-01, BUD-01, IDM-01, TRC-01.
"""

from __future__ import annotations

import concurrent.futures
import time

import httpx
import pytest

from agentshield.approvals import (
    ApprovalError,
    ApprovalService,
    ApprovalVerifier,
    generate_ed25519_keypair,
)
from agentshield.audit.trace import ExecutionTraceStore
from agentshield.controls import (
    BudgetConfig,
    BudgetExceededError,
    IdempotencyStore,
    SessionBudgetTracker,
    check_tool_against_plan,
    derive_plan_boundary,
    evaluate_effective_permission,
)
from agentshield.core.hashing import sha256_canonical
from agentshield.core.models import Authorization
from apps.approval.main import create_approval_app


def test_approval_ed25519_binding_expiry_wrong_key_and_separation_of_duties() -> None:
    priv, pub = generate_ed25519_keypair()
    other_priv, _ = generate_ed25519_keypair()
    service = ApprovalService(priv)
    verifier = ApprovalVerifier(pub)
    wrong_verifier = ApprovalVerifier(other_priv.public_key())

    args = {"to": "security-team@example.invalid", "body": "summary"}
    req = service.create_request(
        session_id="sess-apr",
        agent_id="agent-ops",
        requester_user_id="user-alice",
        qualified_tool_id="mail:send_email",
        tool_fingerprint="a" * 64,
        validated_arguments=args,
        policy_version="0.1.0-sprint0",
        risk_level="high",
    )

    # Separation of duties: requester cannot approve own high-risk request (APR-04).
    with pytest.raises(ApprovalError, match="Separation of duties"):
        service.approve(req.request_id, approver_user_id="user-alice")

    receipt = service.approve(req.request_id, approver_user_id="user-bob", ttl_seconds=60)
    arg_hash = sha256_canonical(args)

    # Wrong public key rejected.
    with pytest.raises(ApprovalError, match="signature"):
        wrong_verifier.verify_and_consume(
            receipt,
            session_id="sess-apr",
            agent_id="agent-ops",
            requester_user_id="user-alice",
            qualified_tool_id="mail:send_email",
            tool_fingerprint="a" * 64,
            argument_hash=arg_hash,
            policy_version="0.1.0-sprint0",
        )

    # Altered argument hash rejected.
    with pytest.raises(ApprovalError, match="argument_hash"):
        verifier.verify_and_consume(
            receipt,
            session_id="sess-apr",
            agent_id="agent-ops",
            requester_user_id="user-alice",
            qualified_tool_id="mail:send_email",
            tool_fingerprint="a" * 64,
            argument_hash="b" * 64,
            policy_version="0.1.0-sprint0",
        )

    # Valid receipt consumes once.
    verifier.verify_and_consume(
        receipt,
        session_id="sess-apr",
        agent_id="agent-ops",
        requester_user_id="user-alice",
        qualified_tool_id="mail:send_email",
        tool_fingerprint="a" * 64,
        argument_hash=arg_hash,
        policy_version="0.1.0-sprint0",
    )

    # Replay rejected.
    with pytest.raises(ApprovalError, match="replay"):
        verifier.verify_and_consume(
            receipt,
            session_id="sess-apr",
            agent_id="agent-ops",
            requester_user_id="user-alice",
            qualified_tool_id="mail:send_email",
            tool_fingerprint="a" * 64,
            argument_hash=arg_hash,
            policy_version="0.1.0-sprint0",
        )

    # Expired receipt rejected.
    req_exp = service.create_request(
        session_id="sess-apr",
        agent_id="agent-ops",
        requester_user_id="user-alice",
        qualified_tool_id="mail:send_email",
        tool_fingerprint="a" * 64,
        validated_arguments=args,
        policy_version="0.1.0-sprint0",
        risk_level="high",
    )
    exp_receipt = service.approve(req_exp.request_id, approver_user_id="user-bob", ttl_seconds=0)
    time.sleep(0.01)
    with pytest.raises(ApprovalError, match="expired"):
        verifier.verify_and_consume(
            exp_receipt,
            session_id="sess-apr",
            agent_id="agent-ops",
            requester_user_id="user-alice",
            qualified_tool_id="mail:send_email",
            tool_fingerprint="a" * 64,
            argument_hash=arg_hash,
            policy_version="0.1.0-sprint0",
        )


def test_approval_concurrent_double_use_allows_exactly_one() -> None:
    priv, pub = generate_ed25519_keypair()
    service = ApprovalService(priv)
    verifier = ApprovalVerifier(pub)
    args = {"doc_id": "doc-003"}
    req = service.create_request(
        session_id="sess-race",
        agent_id="agent-ops",
        requester_user_id="user-alice",
        qualified_tool_id="mail:send_email",
        tool_fingerprint="c" * 64,
        validated_arguments=args,
        policy_version="0.1.0-sprint0",
    )
    receipt = service.approve(req.request_id, approver_user_id="user-bob")
    arg_hash = sha256_canonical(args)

    def _try_consume() -> bool:
        try:
            verifier.verify_and_consume(
                receipt,
                session_id="sess-race",
                agent_id="agent-ops",
                requester_user_id="user-alice",
                qualified_tool_id="mail:send_email",
                tool_fingerprint="c" * 64,
                argument_hash=arg_hash,
                policy_version="0.1.0-sprint0",
            )
            return True
        except ApprovalError:
            return False

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(lambda _: _try_consume(), range(12)))

    assert outcomes.count(True) == 1
    assert outcomes.count(False) == 11


@pytest.mark.asyncio
async def test_approval_service_fastapi_endpoints() -> None:
    priv, _ = generate_ed25519_keypair()
    app = create_approval_app(ApprovalService(priv))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://approval") as client:
        pk = await client.get("/public-key")
        assert pk.status_code == 200
        assert pk.json()["algorithm"] == "Ed25519"

        created = await client.post(
            "/requests",
            json={
                "session_id": "s1",
                "agent_id": "agent-ops",
                "requester_user_id": "alice",
                "qualified_tool_id": "mail:send_email",
                "tool_fingerprint": "d" * 64,
                "validated_arguments": {"to": "security-team@example.invalid"},
                "policy_version": "0.1.0-sprint0",
            },
        )
        assert created.status_code == 201
        req_id = created.json()["request_id"]

        self_approve = await client.post(
            f"/requests/{req_id}/approve",
            json={"approver_user_id": "alice"},
        )
        assert self_approve.status_code == 403

        approved = await client.post(
            f"/requests/{req_id}/approve",
            json={"approver_user_id": "bob"},
        )
        assert approved.status_code == 200
        assert approved.json()["approved_by"] == "bob"


def test_plan_lock_confused_deputy_budgets_idempotency_and_traces() -> None:
    # Plan lock (PLN-01/02)
    boundary = derive_plan_boundary(
        session_id="s-plan",
        user_role="analyst",
        user_request="Please summarize doc-001",
    )
    in_plan, auth_in, _ = check_tool_against_plan(boundary, "knowledge:read_document")
    assert in_plan is True and auth_in == Authorization.ALLOW

    out_plan, auth_out, _ = check_tool_against_plan(boundary, "tasks:update_task")
    assert out_plan is False and auth_out == Authorization.BLOCK

    # Confused deputy (CNF-01)
    allowed, _ = evaluate_effective_permission(
        qualified_tool_id="knowledge:read_document",
        user_permissions={"knowledge:search_documents"},
        agent_permissions={"knowledge:search_documents", "knowledge:read_document"},
        tool_enabled=True,
    )
    assert allowed is False

    # Resource budgets (BUD-01)
    tracker = SessionBudgetTracker(BudgetConfig(max_tool_calls=2))
    tracker.consume("s-bud", tool_calls=1)
    tracker.consume("s-bud", tool_calls=1)
    with pytest.raises(BudgetExceededError):
        tracker.consume("s-bud", tool_calls=1)

    # Idempotency (IDM-01)
    idem = IdempotencyStore()
    is_new, rec1 = idem.begin("op-1")
    assert is_new is True and rec1.status == "in_progress"
    is_dup, rec2 = idem.begin("op-1")
    assert is_dup is False and rec2.status == "in_progress"
    done = idem.complete("op-1", {"ok": True})
    assert done.status == "completed"

    # Execution trace (TRC-01)
    traces = ExecutionTraceStore()
    traces.record(session_id="s-trc", correlation_id="c1", stage="input", summary="received")
    traces.record(session_id="s-trc", correlation_id="c1", stage="policy", summary="ALLOW")
    ordered = traces.get_trace("s-trc")
    assert [e.sequence for e in ordered] == [1, 2]
