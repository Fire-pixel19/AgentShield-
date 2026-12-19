"""Token Vault service: session-bound handles, TTL, authorized detokenization (VLT-01..05)."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from agentshield.audit.store import AuditStore
from agentshield.vault.crypto import EncryptedSecret, decrypt_secret, encrypt_secret
from agentshield.vault.detectors import detect_secret_matches

if TYPE_CHECKING:
    from agentshield.vault.store import VaultStore


class VaultAuthorizationError(PermissionError):
    """Raised when handle resolution is expired, cross-session, or unauthorized."""


@dataclass(frozen=True)
class VaultSecretMeta:
    """Non-secret metadata for a vaulted entry."""

    handle: str
    session_id: str
    label: str
    owner: str
    permitted_destinations: frozenset[str]
    permitted_operations: frozenset[str]
    expires_at: datetime


@dataclass(frozen=True)
class _VaultEntry:
    meta: VaultSecretMeta
    encrypted: EncryptedSecret


class TokenVault:
    """Stores encrypted secrets and enforces policy-gated detokenization (ADR-007)."""

    def __init__(
        self,
        *,
        master_key: bytes,
        audit: AuditStore | None = None,
        store: VaultStore | None = None,
    ) -> None:
        if len(master_key) != 32:
            raise ValueError("TokenVault requires a 32-byte AES-256 master key")
        self._master_key = master_key
        self._audit = audit
        self._store = store
        self._entries: dict[str, _VaultEntry] = {}

    def _emit(
        self,
        *,
        event_type: str,
        session_id: str,
        correlation_id: str,
        payload: dict[str, object],
    ) -> None:
        if self._audit is not None:
            self._audit.append_event(
                correlation_id=correlation_id,
                session_id=session_id,
                event_type=event_type,
                actor_type="vault",
                actor_id="token-vault",
                payload=payload,
            )

    def register_and_tokenize(
        self,
        raw_value: str,
        *,
        session_id: str,
        label: str = "secret",
        owner: str = "system",
        permitted_destinations: frozenset[str] = frozenset(),
        permitted_operations: frozenset[str] = frozenset(),
        ttl_seconds: int = 900,
        correlation_id: str = "vault-tokenize",
    ) -> str:
        """Encrypt a secret at rest and return an opaque session-bound handle."""
        handle = f"{{{{vault:v1:{secrets.token_urlsafe(16)}}}}}"
        aad = f"{session_id}|{handle}|{label}"
        encrypted = encrypt_secret(self._master_key, raw_value, aad=aad)
        meta = VaultSecretMeta(
            handle=handle,
            session_id=session_id,
            label=label,
            owner=owner,
            permitted_destinations=frozenset(d.strip().lower() for d in permitted_destinations),
            permitted_operations=frozenset(op.strip().lower() for op in permitted_operations),
            expires_at=datetime.now(tz=UTC) + timedelta(seconds=ttl_seconds),
        )
        if self._store is not None:
            self._store.put(meta, encrypted)
        else:
            self._entries[handle] = _VaultEntry(meta=meta, encrypted=encrypted)
        self._emit(
            event_type="vault_secret_tokenized",
            session_id=session_id,
            correlation_id=correlation_id,
            payload={
                "handle": handle,
                "label": label,
                "owner": owner,
                "ttl_seconds": ttl_seconds,
            },
        )
        return handle

    def tokenize_text(
        self,
        text: str,
        *,
        session_id: str,
        permitted_destinations: frozenset[str] = frozenset(),
        permitted_operations: frozenset[str] = frozenset(),
        ttl_seconds: int = 900,
        correlation_id: str = "vault-tokenize-text",
    ) -> tuple[str, list[str]]:
        """Replace detected secret patterns in model-bound text with opaque vault handles."""
        matches = detect_secret_matches(text)
        tokenized = text
        handles: list[str] = []
        for match in matches:
            handle = self.register_and_tokenize(
                match.value,
                session_id=session_id,
                label=match.kind,
                permitted_destinations=permitted_destinations,
                permitted_operations=permitted_operations,
                ttl_seconds=ttl_seconds,
                correlation_id=correlation_id,
            )
            tokenized = tokenized.replace(match.value, handle)
            handles.append(handle)
        return tokenized, handles

    def detokenize(
        self,
        handle: str,
        *,
        session_id: str,
        destination: str,
        operation: str,
        authorized: bool,
        correlation_id: str = "vault-detokenize",
    ) -> str:
        """Resolve a vault handle ONLY when authorized and destination/operation match."""
        if self._store is not None:
            loaded = self._store.get(handle)
            entry = None if loaded is None else _VaultEntry(meta=loaded[0], encrypted=loaded[1])
        else:
            entry = self._entries.get(handle)
        if entry is None:
            self._emit(
                event_type="vault_detokenize_denied",
                session_id=session_id,
                correlation_id=correlation_id,
                payload={"handle": handle, "reason": "handle_not_found"},
            )
            raise VaultAuthorizationError("Unknown vault handle")

        meta = entry.meta
        if not authorized:
            self._emit(
                event_type="vault_detokenize_denied",
                session_id=session_id,
                correlation_id=correlation_id,
                payload={"handle": handle, "reason": "not_authorized"},
            )
            raise VaultAuthorizationError("Detokenization requires prior ALLOW or valid approval")

        if meta.session_id != session_id:
            self._emit(
                event_type="vault_detokenize_denied",
                session_id=session_id,
                correlation_id=correlation_id,
                payload={"handle": handle, "reason": "cross_session_handle"},
            )
            raise VaultAuthorizationError("Vault handle does not belong to this session")

        if datetime.now(tz=UTC) >= meta.expires_at:
            self._emit(
                event_type="vault_detokenize_denied",
                session_id=session_id,
                correlation_id=correlation_id,
                payload={"handle": handle, "reason": "handle_expired"},
            )
            raise VaultAuthorizationError("Vault handle has expired")

        dest_norm = destination.strip().lower()
        op_norm = operation.strip().lower()
        if dest_norm not in meta.permitted_destinations:
            self._emit(
                event_type="vault_detokenize_denied",
                session_id=session_id,
                correlation_id=correlation_id,
                payload={
                    "handle": handle,
                    "destination": dest_norm,
                    "reason": "destination_not_permitted",
                },
            )
            raise VaultAuthorizationError(f"Destination {destination!r} is not permitted")

        if op_norm not in meta.permitted_operations:
            self._emit(
                event_type="vault_detokenize_denied",
                session_id=session_id,
                correlation_id=correlation_id,
                payload={
                    "handle": handle,
                    "operation": op_norm,
                    "reason": "operation_not_permitted",
                },
            )
            raise VaultAuthorizationError(f"Operation {operation!r} is not permitted")

        plaintext = decrypt_secret(self._master_key, entry.encrypted)
        self._emit(
            event_type="vault_detokenize_allowed",
            session_id=session_id,
            correlation_id=correlation_id,
            payload={"handle": handle, "destination": dest_norm, "operation": op_norm},
        )
        return plaintext

    def get_metadata(self, handle: str) -> VaultSecretMeta | None:
        if self._store is not None:
            loaded = self._store.get(handle)
            entry = None if loaded is None else _VaultEntry(meta=loaded[0], encrypted=loaded[1])
        else:
            entry = self._entries.get(handle)
        return entry.meta if entry is not None else None
