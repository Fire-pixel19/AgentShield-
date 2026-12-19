"""Ed25519 approval requests, separation of duties, and atomic single-use receipts (APR-01..05)."""

from __future__ import annotations

import base64
import secrets
import threading
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Literal
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict, Field

from agentshield.core.hashing import canonical_json, sha256_canonical

if TYPE_CHECKING:
    from agentshield.approvals.store import ApprovalStore, ConsumedReceiptStore


class ApprovalError(PermissionError):
    """Raised when an approval request or receipt violates integrity or policy rules."""


def generate_ed25519_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate an Ed25519 keypair (Approval Service holds private; gateway holds public only)."""
    private_key = Ed25519PrivateKey.generate()
    return private_key, private_key.public_key()


def public_key_to_b64(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def public_key_from_b64(encoded: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(encoded.encode("ascii")))


class ApprovalRequest(BaseModel):
    """Approval request displaying raw validated arguments and origin highlights (APR-05)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str = Field(default_factory=lambda: str(uuid4()))
    session_id: str
    agent_id: str
    requester_user_id: str
    qualified_tool_id: str
    tool_fingerprint: str = Field(min_length=64, max_length=64)
    # Raw validated arguments only — never model-written prose as the operation.
    validated_arguments: dict[str, Any]
    argument_hash: str = Field(min_length=64, max_length=64)
    policy_version: str
    risk_level: Literal["low", "medium", "high", "critical"] = "high"
    untrusted_origin_highlights: tuple[str, ...] = Field(default_factory=tuple)
    status: Literal["pending", "approved", "rejected"] = "pending"
    created_at: datetime = Field(default_factory=lambda: datetime.now(tz=UTC))


class ApprovalReceipt(BaseModel):
    """Ed25519-signed, expiring, single-use receipt bound to the exact operation (APR-02)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    receipt_id: str
    request_id: str
    session_id: str
    agent_id: str
    requester_user_id: str
    qualified_tool_id: str
    tool_fingerprint: str = Field(min_length=64, max_length=64)
    argument_hash: str = Field(min_length=64, max_length=64)
    policy_version: str
    nonce: str = Field(min_length=16)
    approved_by: str
    issued_at: datetime
    expires_at: datetime
    signature_b64: str

    def signed_payload_bytes(self) -> bytes:
        data = {
            "receipt_id": self.receipt_id,
            "request_id": self.request_id,
            "session_id": self.session_id,
            "agent_id": self.agent_id,
            "requester_user_id": self.requester_user_id,
            "qualified_tool_id": self.qualified_tool_id,
            "tool_fingerprint": self.tool_fingerprint,
            "argument_hash": self.argument_hash,
            "policy_version": self.policy_version,
            "nonce": self.nonce,
            "approved_by": self.approved_by,
            "issued_at": self.issued_at.astimezone(UTC).isoformat(),
            "expires_at": self.expires_at.astimezone(UTC).isoformat(),
        }
        return canonical_json(data).encode("utf-8")


class ApprovalService:
    """Issuer holding the Ed25519 private key (runs in its own service boundary, ADR-008)."""

    def __init__(
        self,
        private_key: Ed25519PrivateKey,
        *,
        store: ApprovalStore | None = None,
    ) -> None:
        self._private_key = private_key
        self._store = store
        self._requests: dict[str, ApprovalRequest] = {}
        self._lock = threading.Lock()

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._private_key.public_key()

    def create_request(
        self,
        *,
        session_id: str,
        agent_id: str,
        requester_user_id: str,
        qualified_tool_id: str,
        tool_fingerprint: str,
        validated_arguments: dict[str, Any],
        policy_version: str,
        risk_level: Literal["low", "medium", "high", "critical"] = "high",
        untrusted_origin_highlights: tuple[str, ...] = (),
    ) -> ApprovalRequest:
        req = ApprovalRequest(
            session_id=session_id,
            agent_id=agent_id,
            requester_user_id=requester_user_id,
            qualified_tool_id=qualified_tool_id,
            tool_fingerprint=tool_fingerprint,
            validated_arguments=validated_arguments,
            argument_hash=sha256_canonical(validated_arguments),
            policy_version=policy_version,
            risk_level=risk_level,
            untrusted_origin_highlights=untrusted_origin_highlights,
        )
        if self._store is not None:
            return self._store.create_request(req)
        with self._lock:
            self._requests[req.request_id] = req
        return req

    def list_requests(self, *, status: str | None = None) -> list[ApprovalRequest]:
        if self._store is not None:
            return self._store.list_requests(status=status)
        with self._lock:
            items = list(self._requests.values())
        if status is not None:
            return [r for r in items if r.status == status]
        return items

    def get_request(self, request_id: str) -> ApprovalRequest | None:
        if self._store is not None:
            return self._store.get_request(request_id)
        with self._lock:
            return self._requests.get(request_id)

    def _validate_and_sign(
        self,
        req: ApprovalRequest,
        *,
        approver_user_id: str,
        ttl_seconds: int,
    ) -> ApprovalReceipt:
        if req.risk_level in ("high", "critical") and approver_user_id == req.requester_user_id:
            raise ApprovalError(
                "Separation of duties violation: requester cannot approve own high-risk request"
            )
        issued_at = datetime.now(tz=UTC)
        expires_at = issued_at + timedelta(seconds=ttl_seconds)
        unsigned = ApprovalReceipt(
            receipt_id=str(uuid4()),
            request_id=req.request_id,
            session_id=req.session_id,
            agent_id=req.agent_id,
            requester_user_id=req.requester_user_id,
            qualified_tool_id=req.qualified_tool_id,
            tool_fingerprint=req.tool_fingerprint,
            argument_hash=req.argument_hash,
            policy_version=req.policy_version,
            nonce=secrets.token_urlsafe(18),
            approved_by=approver_user_id,
            issued_at=issued_at,
            expires_at=expires_at,
            signature_b64="",
        )
        sig = self._private_key.sign(unsigned.signed_payload_bytes())
        return unsigned.model_copy(update={"signature_b64": base64.b64encode(sig).decode("ascii")})

    def approve(
        self,
        request_id: str,
        *,
        approver_user_id: str,
        ttl_seconds: int = 300,
    ) -> ApprovalReceipt:
        """Issue a signed single-use receipt, enforcing separation of duties (APR-04)."""
        if self._store is not None:
            return self._store.approve_request(
                request_id,
                validate_and_sign=lambda req: self._validate_and_sign(
                    req,
                    approver_user_id=approver_user_id,
                    ttl_seconds=ttl_seconds,
                ),
            )
        with self._lock:
            req = self._requests.get(request_id)
            if req is None:
                raise ApprovalError(f"Unknown approval request: {request_id!r}")
            if req.status != "pending":
                raise ApprovalError(f"Approval request {request_id!r} is already {req.status}")
            receipt = self._validate_and_sign(
                req,
                approver_user_id=approver_user_id,
                ttl_seconds=ttl_seconds,
            )
            self._requests[request_id] = req.model_copy(update={"status": "approved"})
            return receipt

    def reject(self, request_id: str) -> ApprovalRequest:
        if self._store is not None:
            return self._store.reject_request(request_id)
        with self._lock:
            req = self._requests.get(request_id)
            if req is None:
                raise ApprovalError(f"Unknown approval request: {request_id!r}")
            if req.status != "pending":
                raise ApprovalError(f"Approval request {request_id!r} is already {req.status}")
            updated = req.model_copy(update={"status": "rejected"})
            self._requests[request_id] = updated
            return updated


class ApprovalVerifier:
    """Gateway-side verifier holding ONLY the Ed25519 public key (APR-03, ADR-008)."""

    def __init__(
        self,
        public_key: Ed25519PublicKey,
        *,
        consumed_store: ConsumedReceiptStore | None = None,
    ) -> None:
        self._public_key = public_key
        self._consumed_store = consumed_store
        self._consumed_receipts: set[str] = set()
        self._consumed_nonces: set[str] = set()
        self._lock = threading.Lock()

    def verify_and_consume(
        self,
        receipt: ApprovalReceipt,
        *,
        session_id: str,
        agent_id: str,
        requester_user_id: str,
        qualified_tool_id: str,
        tool_fingerprint: str,
        argument_hash: str,
        policy_version: str,
    ) -> None:
        """Verify signature, all bound fields, expiry, and atomically consume single-use receipt."""
        try:
            signature = base64.b64decode(receipt.signature_b64.encode("ascii"))
            self._public_key.verify(signature, receipt.signed_payload_bytes())
        except (InvalidSignature, ValueError) as exc:
            raise ApprovalError("Invalid Ed25519 approval receipt signature") from exc

        now = datetime.now(tz=UTC)
        if now >= receipt.expires_at.astimezone(UTC):
            raise ApprovalError("Approval receipt has expired")

        checks = (
            ("session_id", receipt.session_id, session_id),
            ("agent_id", receipt.agent_id, agent_id),
            ("requester_user_id", receipt.requester_user_id, requester_user_id),
            ("qualified_tool_id", receipt.qualified_tool_id, qualified_tool_id),
            ("tool_fingerprint", receipt.tool_fingerprint, tool_fingerprint),
            ("argument_hash", receipt.argument_hash, argument_hash),
            ("policy_version", receipt.policy_version, policy_version),
        )
        for field_name, actual, expected in checks:
            if actual != expected:
                raise ApprovalError(f"Approval receipt binding mismatch on {field_name}")

        # Atomic single-use consumption (prevents concurrent replay races, R-09).
        if self._consumed_store is not None:
            self._consumed_store.consume(receipt, consumed_at=now)
            return

        with self._lock:
            if (
                receipt.receipt_id in self._consumed_receipts
                or receipt.nonce in self._consumed_nonces
            ):
                raise ApprovalError("Approval receipt or nonce has already been consumed (replay)")
            self._consumed_receipts.add(receipt.receipt_id)
            self._consumed_nonces.add(receipt.nonce)
