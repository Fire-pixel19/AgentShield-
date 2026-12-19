"""SQLAlchemy persistence adapters for approvals and single-use consumption (M5.1, ADR-008)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Literal, cast

from sqlalchemy import (
    JSON,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
    select,
    update,
)
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError

from agentshield.approvals.service import ApprovalError, ApprovalReceipt, ApprovalRequest

metadata = MetaData()

approval_requests_table = Table(
    "approval_requests",
    metadata,
    Column("request_id", String(128), primary_key=True),
    Column("session_id", String(128), nullable=False, index=True),
    Column("agent_id", String(128), nullable=False),
    Column("requester_user_id", String(128), nullable=False),
    Column("qualified_tool_id", String(257), nullable=False),
    Column("tool_fingerprint", String(64), nullable=False),
    Column("validated_arguments", JSON, nullable=False),
    Column("argument_hash", String(64), nullable=False),
    Column("policy_version", String(128), nullable=False),
    Column("risk_level", String(16), nullable=False),
    Column("untrusted_origin_highlights", JSON, nullable=False),
    Column("status", String(16), nullable=False, index=True),
    Column("created_at", DateTime(timezone=True), nullable=False),
    CheckConstraint(
        "status IN ('pending', 'approved', 'rejected')",
        name="ck_approval_requests_status",
    ),
    CheckConstraint(
        "risk_level IN ('low', 'medium', 'high', 'critical')",
        name="ck_approval_requests_risk_level",
    ),
    schema="approval",
)

approval_receipts_table = Table(
    "approval_receipts",
    metadata,
    Column("receipt_id", String(128), primary_key=True),
    Column(
        "request_id",
        String(128),
        ForeignKey("approval.approval_requests.request_id", ondelete="RESTRICT"),
        nullable=False,
    ),
    Column("session_id", String(128), nullable=False, index=True),
    Column("agent_id", String(128), nullable=False),
    Column("requester_user_id", String(128), nullable=False),
    Column("qualified_tool_id", String(257), nullable=False),
    Column("tool_fingerprint", String(64), nullable=False),
    Column("argument_hash", String(64), nullable=False),
    Column("policy_version", String(128), nullable=False),
    Column("nonce", String(128), nullable=False),
    Column("approved_by", String(128), nullable=False),
    Column("issued_at", DateTime(timezone=True), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False, index=True),
    Column("signature_b64", Text, nullable=False),
    UniqueConstraint("request_id", name="uq_approval_receipts_request_id"),
    UniqueConstraint("nonce", name="uq_approval_receipts_nonce"),
    schema="approval",
)

consumed_receipts_table = Table(
    "consumed_receipts",
    metadata,
    Column("receipt_id", String(128), primary_key=True),
    Column("nonce", String(128), nullable=False),
    Column("session_id", String(128), nullable=False, index=True),
    Column("qualified_tool_id", String(257), nullable=False),
    Column("argument_hash", String(64), nullable=False),
    Column("consumed_at", DateTime(timezone=True), nullable=False),
    UniqueConstraint("nonce", name="uq_consumed_receipts_nonce"),
    schema="approval",
)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _row_to_request(row: Any) -> ApprovalRequest:
    highlights = row["untrusted_origin_highlights"]
    return ApprovalRequest(
        request_id=str(row["request_id"]),
        session_id=str(row["session_id"]),
        agent_id=str(row["agent_id"]),
        requester_user_id=str(row["requester_user_id"]),
        qualified_tool_id=str(row["qualified_tool_id"]),
        tool_fingerprint=str(row["tool_fingerprint"]),
        validated_arguments=dict(row["validated_arguments"]),
        argument_hash=str(row["argument_hash"]),
        policy_version=str(row["policy_version"]),
        risk_level=cast(Literal["low", "medium", "high", "critical"], row["risk_level"]),
        untrusted_origin_highlights=tuple(str(h) for h in highlights),
        status=cast(Literal["pending", "approved", "rejected"], row["status"]),
        created_at=_as_utc(row["created_at"]),
    )


def _row_to_receipt(row: Any) -> ApprovalReceipt:
    return ApprovalReceipt(
        receipt_id=str(row["receipt_id"]),
        request_id=str(row["request_id"]),
        session_id=str(row["session_id"]),
        agent_id=str(row["agent_id"]),
        requester_user_id=str(row["requester_user_id"]),
        qualified_tool_id=str(row["qualified_tool_id"]),
        tool_fingerprint=str(row["tool_fingerprint"]),
        argument_hash=str(row["argument_hash"]),
        policy_version=str(row["policy_version"]),
        nonce=str(row["nonce"]),
        approved_by=str(row["approved_by"]),
        issued_at=_as_utc(row["issued_at"]),
        expires_at=_as_utc(row["expires_at"]),
        signature_b64=str(row["signature_b64"]),
    )


class ApprovalStore:
    """Persistence adapter for approval_requests and approval_receipts (agentshield_approval).

    Holds no signing keys and makes no policy decisions; transactional locking
    ensures each pending request transitions at most once.
    """

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def _connect(self) -> Any:
        conn = self._engine.connect()
        if self._engine.dialect.name == "sqlite":
            return conn.execution_options(schema_translate_map={"approval": None})
        return conn

    def create_request(self, request: ApprovalRequest) -> ApprovalRequest:
        with self._connect() as conn, conn.begin():
            conn.execute(
                approval_requests_table.insert().values(
                    request_id=request.request_id,
                    session_id=request.session_id,
                    agent_id=request.agent_id,
                    requester_user_id=request.requester_user_id,
                    qualified_tool_id=request.qualified_tool_id,
                    tool_fingerprint=request.tool_fingerprint,
                    validated_arguments=request.validated_arguments,
                    argument_hash=request.argument_hash,
                    policy_version=request.policy_version,
                    risk_level=request.risk_level,
                    untrusted_origin_highlights=list(request.untrusted_origin_highlights),
                    status=request.status,
                    created_at=_as_utc(request.created_at),
                )
            )
        return request

    def get_request(self, request_id: str) -> ApprovalRequest | None:
        with self._connect() as conn:
            row = (
                conn.execute(
                    select(approval_requests_table).where(
                        approval_requests_table.c.request_id == request_id
                    )
                )
                .mappings()
                .first()
            )
            return None if row is None else _row_to_request(row)

    def list_requests(self, *, status: str | None = None) -> list[ApprovalRequest]:
        with self._connect() as conn:
            stmt = select(approval_requests_table).order_by(
                approval_requests_table.c.created_at.asc()
            )
            if status is not None:
                stmt = stmt.where(approval_requests_table.c.status == status)
            rows = conn.execute(stmt).mappings()
            return [_row_to_request(row) for row in rows]

    def approve_request(
        self,
        request_id: str,
        *,
        validate_and_sign: Callable[[ApprovalRequest], ApprovalReceipt],
    ) -> ApprovalReceipt:
        """Atomically lock a pending request, delegate checks/signing, and store the receipt."""
        with self._connect() as conn, conn.begin():
            stmt = select(approval_requests_table).where(
                approval_requests_table.c.request_id == request_id
            )
            if self._engine.dialect.name == "postgresql":
                stmt = stmt.with_for_update()
            row = conn.execute(stmt).mappings().first()
            if row is None:
                raise ApprovalError(f"Unknown approval request: {request_id!r}")
            req = _row_to_request(row)
            if req.status != "pending":
                raise ApprovalError(f"Approval request {request_id!r} is already {req.status}")

            # Policy check (e.g. separation of duties) and signing remain in ApprovalService.
            receipt = validate_and_sign(req)

            result = conn.execute(
                update(approval_requests_table)
                .where(
                    approval_requests_table.c.request_id == request_id,
                    approval_requests_table.c.status == "pending",
                )
                .values(status="approved")
            )
            if result.rowcount != 1:
                raise ApprovalError(f"Approval request {request_id!r} is no longer pending")

            conn.execute(
                approval_receipts_table.insert().values(
                    receipt_id=receipt.receipt_id,
                    request_id=receipt.request_id,
                    session_id=receipt.session_id,
                    agent_id=receipt.agent_id,
                    requester_user_id=receipt.requester_user_id,
                    qualified_tool_id=receipt.qualified_tool_id,
                    tool_fingerprint=receipt.tool_fingerprint,
                    argument_hash=receipt.argument_hash,
                    policy_version=receipt.policy_version,
                    nonce=receipt.nonce,
                    approved_by=receipt.approved_by,
                    issued_at=_as_utc(receipt.issued_at),
                    expires_at=_as_utc(receipt.expires_at),
                    signature_b64=receipt.signature_b64,
                )
            )
            return receipt

    def reject_request(self, request_id: str) -> ApprovalRequest:
        with self._connect() as conn, conn.begin():
            stmt = select(approval_requests_table).where(
                approval_requests_table.c.request_id == request_id
            )
            if self._engine.dialect.name == "postgresql":
                stmt = stmt.with_for_update()
            row = conn.execute(stmt).mappings().first()
            if row is None:
                raise ApprovalError(f"Unknown approval request: {request_id!r}")
            req = _row_to_request(row)
            if req.status != "pending":
                raise ApprovalError(f"Approval request {request_id!r} is already {req.status}")

            conn.execute(
                update(approval_requests_table)
                .where(
                    approval_requests_table.c.request_id == request_id,
                    approval_requests_table.c.status == "pending",
                )
                .values(status="rejected")
            )
            return req.model_copy(update={"status": "rejected"})

    def get_receipt(self, receipt_id: str) -> ApprovalReceipt | None:
        with self._connect() as conn:
            row = (
                conn.execute(
                    select(approval_receipts_table).where(
                        approval_receipts_table.c.receipt_id == receipt_id
                    )
                )
                .mappings()
                .first()
            )
            return None if row is None else _row_to_receipt(row)


class ConsumedReceiptStore:
    """Gateway-side atomic single-use consumption ledger (agentshield_gateway, ADR-008).

    Enforces replay protection across restarts and concurrent workers via
    PRIMARY KEY (receipt_id) and UNIQUE (nonce). Never touches approval_receipts.
    """

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def _connect(self) -> Any:
        conn = self._engine.connect()
        if self._engine.dialect.name == "sqlite":
            return conn.execution_options(schema_translate_map={"approval": None})
        return conn

    def consume(self, receipt: ApprovalReceipt, *, consumed_at: datetime | None = None) -> None:
        ts = _as_utc(consumed_at or datetime.now(tz=UTC))
        try:
            with self._connect() as conn, conn.begin():
                conn.execute(
                    consumed_receipts_table.insert().values(
                        receipt_id=receipt.receipt_id,
                        nonce=receipt.nonce,
                        session_id=receipt.session_id,
                        qualified_tool_id=receipt.qualified_tool_id,
                        argument_hash=receipt.argument_hash,
                        consumed_at=ts,
                    )
                )
        except IntegrityError as exc:
            raise ApprovalError(
                "Approval receipt or nonce has already been consumed (replay)"
            ) from exc

    def is_consumed(self, receipt_id: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                select(consumed_receipts_table.c.receipt_id).where(
                    consumed_receipts_table.c.receipt_id == receipt_id
                )
            ).first()
            return row is not None
