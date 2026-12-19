"""SQLAlchemy persistence adapter for encrypted Token Vault records (M5.1, ADR-007)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    MetaData,
    String,
    Table,
    Text,
    delete,
    select,
)
from sqlalchemy.engine import Engine

from agentshield.vault.crypto import EncryptedSecret
from agentshield.vault.service import VaultSecretMeta

metadata = MetaData()

vault_secrets_table = Table(
    "vault_secrets",
    metadata,
    Column("handle", String(128), primary_key=True),
    Column("session_id", String(128), nullable=False, index=True),
    Column("label", String(128), nullable=False),
    Column("owner", String(128), nullable=False),
    Column("permitted_destinations", JSON, nullable=False),
    Column("permitted_operations", JSON, nullable=False),
    Column("nonce_b64", String(64), nullable=False),
    Column("ciphertext_b64", Text, nullable=False),
    Column("aad", Text, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False, index=True),
    schema="vault",
)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class VaultStore:
    """Stores AES-256-GCM ciphertext and non-secret metadata only (agentshield_vault).

    Never stores plaintext secrets or encryption master keys.
    """

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def _connect(self) -> Any:
        conn = self._engine.connect()
        if self._engine.dialect.name == "sqlite":
            return conn.execution_options(schema_translate_map={"vault": None})
        return conn

    def put(self, meta: VaultSecretMeta, encrypted: EncryptedSecret) -> None:
        now = datetime.now(tz=UTC)
        with self._connect() as conn, conn.begin():
            conn.execute(
                vault_secrets_table.insert().values(
                    handle=meta.handle,
                    session_id=meta.session_id,
                    label=meta.label,
                    owner=meta.owner,
                    permitted_destinations=sorted(meta.permitted_destinations),
                    permitted_operations=sorted(meta.permitted_operations),
                    nonce_b64=encrypted.nonce_b64,
                    ciphertext_b64=encrypted.ciphertext_b64,
                    aad=encrypted.aad,
                    created_at=now,
                    expires_at=_as_utc(meta.expires_at),
                )
            )

    def get(self, handle: str) -> tuple[VaultSecretMeta, EncryptedSecret] | None:
        with self._connect() as conn:
            row = (
                conn.execute(
                    select(vault_secrets_table).where(vault_secrets_table.c.handle == handle)
                )
                .mappings()
                .first()
            )
            if row is None:
                return None
            meta = VaultSecretMeta(
                handle=str(row["handle"]),
                session_id=str(row["session_id"]),
                label=str(row["label"]),
                owner=str(row["owner"]),
                permitted_destinations=frozenset(str(d) for d in row["permitted_destinations"]),
                permitted_operations=frozenset(str(op) for op in row["permitted_operations"]),
                expires_at=_as_utc(row["expires_at"]),
            )
            encrypted = EncryptedSecret(
                nonce_b64=str(row["nonce_b64"]),
                ciphertext_b64=str(row["ciphertext_b64"]),
                aad=str(row["aad"]),
            )
            return meta, encrypted

    def delete_expired(self, *, now: datetime | None = None) -> int:
        cutoff = _as_utc(now or datetime.now(tz=UTC))
        with self._connect() as conn, conn.begin():
            result = conn.execute(
                delete(vault_secrets_table).where(vault_secrets_table.c.expires_at <= cutoff)
            )
            return int(result.rowcount or 0)
