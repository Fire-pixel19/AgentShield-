"""M5.1: Persistent storage for approvals, vault, quarantine, idempotency, and execution traces.

Revision ID: 0003_m51_persistent_stores
Revises: 0002_sprint1_registry_identity
Create Date: 2026-12-19
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_m51_persistent_stores"
down_revision: str | None = "0002_sprint1_registry_identity"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Ensure schemas exist (created in 0001, guarded for safety).
    for schema_name in ("security", "vault", "approval", "audit"):
        op.execute(f"CREATE SCHEMA IF NOT EXISTS {schema_name}")

    # 1. Approval schema (ADR-008): requests, issued receipts, and gateway consumption ledger.
    op.create_table(
        "approval_requests",
        sa.Column("request_id", sa.String(length=128), primary_key=True),
        sa.Column("session_id", sa.String(length=128), nullable=False),
        sa.Column("agent_id", sa.String(length=128), nullable=False),
        sa.Column("requester_user_id", sa.String(length=128), nullable=False),
        sa.Column("qualified_tool_id", sa.String(length=257), nullable=False),
        sa.Column("tool_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("validated_arguments", sa.JSON(), nullable=False),
        sa.Column("argument_hash", sa.String(length=64), nullable=False),
        sa.Column("policy_version", sa.String(length=128), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("untrusted_origin_highlights", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('pending', 'approved', 'rejected')",
            name="ck_approval_requests_status",
        ),
        sa.CheckConstraint(
            "risk_level IN ('low', 'medium', 'high', 'critical')",
            name="ck_approval_requests_risk_level",
        ),
        schema="approval",
    )
    op.create_index(
        "ix_approval_requests_session_id",
        "approval_requests",
        ["session_id"],
        schema="approval",
    )
    op.create_index(
        "ix_approval_requests_status",
        "approval_requests",
        ["status"],
        schema="approval",
    )

    op.create_table(
        "approval_receipts",
        sa.Column("receipt_id", sa.String(length=128), primary_key=True),
        sa.Column(
            "request_id",
            sa.String(length=128),
            sa.ForeignKey("approval.approval_requests.request_id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("session_id", sa.String(length=128), nullable=False),
        sa.Column("agent_id", sa.String(length=128), nullable=False),
        sa.Column("requester_user_id", sa.String(length=128), nullable=False),
        sa.Column("qualified_tool_id", sa.String(length=257), nullable=False),
        sa.Column("tool_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("argument_hash", sa.String(length=64), nullable=False),
        sa.Column("policy_version", sa.String(length=128), nullable=False),
        sa.Column("nonce", sa.String(length=128), nullable=False),
        sa.Column("approved_by", sa.String(length=128), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("signature_b64", sa.Text(), nullable=False),
        sa.UniqueConstraint("request_id", name="uq_approval_receipts_request_id"),
        sa.UniqueConstraint("nonce", name="uq_approval_receipts_nonce"),
        schema="approval",
    )
    op.create_index(
        "ix_approval_receipts_session_id",
        "approval_receipts",
        ["session_id"],
        schema="approval",
    )
    op.create_index(
        "ix_approval_receipts_expires_at",
        "approval_receipts",
        ["expires_at"],
        schema="approval",
    )

    op.create_table(
        "consumed_receipts",
        sa.Column("receipt_id", sa.String(length=128), primary_key=True),
        sa.Column("nonce", sa.String(length=128), nullable=False),
        sa.Column("session_id", sa.String(length=128), nullable=False),
        sa.Column("qualified_tool_id", sa.String(length=257), nullable=False),
        sa.Column("argument_hash", sa.String(length=64), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("nonce", name="uq_consumed_receipts_nonce"),
        schema="approval",
    )
    op.create_index(
        "ix_consumed_receipts_session_id",
        "consumed_receipts",
        ["session_id"],
        schema="approval",
    )

    # 2. Vault schema (ADR-007): encrypted secrets & non-secret metadata only.
    op.create_table(
        "vault_secrets",
        sa.Column("handle", sa.String(length=128), primary_key=True),
        sa.Column("session_id", sa.String(length=128), nullable=False),
        sa.Column("label", sa.String(length=128), nullable=False),
        sa.Column("owner", sa.String(length=128), nullable=False),
        sa.Column("permitted_destinations", sa.JSON(), nullable=False),
        sa.Column("permitted_operations", sa.JSON(), nullable=False),
        sa.Column("nonce_b64", sa.String(length=64), nullable=False),
        sa.Column("ciphertext_b64", sa.Text(), nullable=False),
        sa.Column("aad", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        schema="vault",
    )
    op.create_index(
        "ix_vault_secrets_session_id",
        "vault_secrets",
        ["session_id"],
        schema="vault",
    )
    op.create_index(
        "ix_vault_secrets_expires_at",
        "vault_secrets",
        ["expires_at"],
        schema="vault",
    )

    # 3. Security schema: quarantine store (INS-02) and operation idempotency (IDM-01).
    op.create_table(
        "quarantine_records",
        sa.Column("quarantine_id", sa.String(length=128), primary_key=True),
        sa.Column("source_tool_id", sa.String(length=257), nullable=False),
        sa.Column("session_id", sa.String(length=128), nullable=False),
        sa.Column("disposition", sa.String(length=32), nullable=False),
        sa.Column("reasons", sa.JSON(), nullable=False),
        sa.Column("payload_hash", sa.String(length=64), nullable=False),
        sa.Column("raw_payload", sa.JSON(), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "disposition IN ('QUARANTINE', 'REJECT')",
            name="ck_quarantine_records_disposition",
        ),
        schema="security",
    )
    op.create_index(
        "ix_quarantine_records_source_tool_id",
        "quarantine_records",
        ["source_tool_id"],
        schema="security",
    )
    op.create_index(
        "ix_quarantine_records_session_id",
        "quarantine_records",
        ["session_id"],
        schema="security",
    )
    op.create_index(
        "ix_quarantine_records_payload_hash",
        "quarantine_records",
        ["payload_hash"],
        schema="security",
    )
    op.create_index(
        "ix_quarantine_records_recorded_at",
        "quarantine_records",
        ["recorded_at"],
        schema="security",
    )

    op.create_table(
        "idempotency_records",
        sa.Column("idempotency_key", sa.String(length=256), primary_key=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("result", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('in_progress', 'completed', 'failed')",
            name="ck_idempotency_records_status",
        ),
        schema="security",
    )
    op.create_index(
        "ix_idempotency_records_updated_at",
        "idempotency_records",
        ["updated_at"],
        schema="security",
    )

    # 4. Audit schema: ordered execution traces (TRC-01, append-only ADR-012).
    op.create_table(
        "execution_events",
        sa.Column("event_id", sa.String(length=128), primary_key=True),
        sa.Column("session_id", sa.String(length=128), nullable=False),
        sa.Column("correlation_id", sa.String(length=128), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("stage", sa.String(length=128), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("session_id", "sequence", name="uq_execution_events_session_seq"),
        schema="audit",
    )
    op.create_index(
        "ix_execution_events_session_id",
        "execution_events",
        ["session_id"],
        schema="audit",
    )
    op.create_index(
        "ix_execution_events_correlation_id",
        "execution_events",
        ["correlation_id"],
        schema="audit",
    )

    # Reuse append-only trigger function created in 0001_sprint0_baseline.
    op.execute(
        """
        CREATE TRIGGER trg_approval_receipts_append_only
        BEFORE UPDATE OR DELETE ON approval.approval_receipts
        FOR EACH ROW EXECUTE FUNCTION audit.prevent_mutation();
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_consumed_receipts_append_only
        BEFORE UPDATE OR DELETE ON approval.consumed_receipts
        FOR EACH ROW EXECUTE FUNCTION audit.prevent_mutation();
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_execution_events_append_only
        BEFORE UPDATE OR DELETE ON audit.execution_events
        FOR EACH ROW EXECUTE FUNCTION audit.prevent_mutation();
        """
    )

    # Least-privilege role grants (ADR-007, ADR-008, ADR-012).
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_approval') THEN
                GRANT USAGE ON SCHEMA approval TO agentshield_approval;
                GRANT SELECT, INSERT, UPDATE ON approval.approval_requests
                    TO agentshield_approval;
                REVOKE DELETE, TRUNCATE ON approval.approval_requests FROM agentshield_approval;
                GRANT SELECT, INSERT ON approval.approval_receipts TO agentshield_approval;
                REVOKE UPDATE, DELETE, TRUNCATE ON approval.approval_receipts
                    FROM agentshield_approval;
                GRANT SELECT ON approval.consumed_receipts TO agentshield_approval;
                REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON approval.consumed_receipts
                    FROM agentshield_approval;
                REVOKE ALL ON SCHEMA vault FROM agentshield_approval;
                REVOKE ALL ON vault.vault_secrets FROM agentshield_approval;
            END IF;

            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_vault') THEN
                GRANT USAGE ON SCHEMA vault TO agentshield_vault;
                GRANT SELECT, INSERT, DELETE ON vault.vault_secrets TO agentshield_vault;
                REVOKE UPDATE, TRUNCATE ON vault.vault_secrets FROM agentshield_vault;
                REVOKE ALL ON SCHEMA approval FROM agentshield_vault;
                REVOKE ALL ON approval.approval_requests FROM agentshield_vault;
                REVOKE ALL ON approval.approval_receipts FROM agentshield_vault;
                REVOKE ALL ON approval.consumed_receipts FROM agentshield_vault;
            END IF;

            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_gateway') THEN
                -- Gateway can atomically insert into consumed_receipts ONLY; it cannot
                -- read, create, modify, or delete approval requests or signed receipts.
                GRANT USAGE ON SCHEMA approval TO agentshield_gateway;
                REVOKE ALL ON approval.approval_requests FROM agentshield_gateway;
                REVOKE ALL ON approval.approval_receipts FROM agentshield_gateway;
                GRANT SELECT, INSERT ON approval.consumed_receipts TO agentshield_gateway;
                REVOKE UPDATE, DELETE, TRUNCATE ON approval.consumed_receipts
                    FROM agentshield_gateway;

                -- Vault is strictly isolated to agentshield_vault.
                REVOKE ALL ON SCHEMA vault FROM agentshield_gateway;
                REVOKE ALL ON vault.vault_secrets FROM agentshield_gateway;

                -- Quarantine (append-only) and idempotency in security schema.
                GRANT SELECT, INSERT ON security.quarantine_records TO agentshield_gateway;
                REVOKE UPDATE, DELETE, TRUNCATE ON security.quarantine_records
                    FROM agentshield_gateway;
                GRANT SELECT, INSERT, UPDATE ON security.idempotency_records
                    TO agentshield_gateway;
                REVOKE DELETE, TRUNCATE ON security.idempotency_records FROM agentshield_gateway;

                -- Execution trace events (append-only) in audit schema.
                GRANT SELECT, INSERT ON audit.execution_events TO agentshield_gateway;
                REVOKE UPDATE, DELETE, TRUNCATE ON audit.execution_events FROM agentshield_gateway;
            END IF;

            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_readonly') THEN
                GRANT USAGE ON SCHEMA approval TO agentshield_readonly;
                GRANT SELECT ON approval.approval_requests TO agentshield_readonly;
                GRANT SELECT ON approval.approval_receipts TO agentshield_readonly;
                GRANT SELECT ON approval.consumed_receipts TO agentshield_readonly;
                GRANT SELECT ON security.quarantine_records TO agentshield_readonly;
                GRANT SELECT ON security.idempotency_records TO agentshield_readonly;
                GRANT SELECT ON audit.execution_events TO agentshield_readonly;
                REVOKE ALL ON SCHEMA vault FROM agentshield_readonly;
                REVOKE ALL ON vault.vault_secrets FROM agentshield_readonly;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_execution_events_append_only ON audit.execution_events")
    op.execute(
        "DROP TRIGGER IF EXISTS trg_consumed_receipts_append_only ON approval.consumed_receipts"
    )
    op.execute(
        "DROP TRIGGER IF EXISTS trg_approval_receipts_append_only ON approval.approval_receipts"
    )
    op.drop_table("execution_events", schema="audit")
    op.drop_table("idempotency_records", schema="security")
    op.drop_table("quarantine_records", schema="security")
    op.drop_table("vault_secrets", schema="vault")
    op.drop_table("consumed_receipts", schema="approval")
    op.drop_table("approval_receipts", schema="approval")
    op.drop_table("approval_requests", schema="approval")
