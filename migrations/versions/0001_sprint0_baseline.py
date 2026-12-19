"""Sprint 0 baseline: schemas, policy_versions, append-only audit tables and triggers.

Revision ID: 0001_sprint0_baseline
Revises:
Create Date: 2026-12-19
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_sprint0_baseline"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    for schema_name in ("security", "vault", "approval", "audit"):
        op.execute(f"CREATE SCHEMA IF NOT EXISTS {schema_name}")

    op.create_table(
        "policy_versions",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("policy_version", sa.String(length=64), nullable=False, unique=True),
        sa.Column("schema_version", sa.String(length=16), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column("raw_yaml", sa.Text(), nullable=False),
        sa.Column("loaded_by", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        schema="security",
    )

    op.create_table(
        "audit_events",
        sa.Column("event_id", sa.String(length=128), primary_key=True),
        sa.Column("correlation_id", sa.String(length=128), nullable=False),
        sa.Column("session_id", sa.String(length=128), nullable=False),
        sa.Column("sequence_number", sa.Integer(), nullable=False),
        sa.Column("event_type", sa.String(length=128), nullable=False),
        sa.Column("actor_type", sa.String(length=64), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=False),
        sa.Column("decision_id", sa.String(length=128), nullable=True),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("event_hash", sa.String(length=64), nullable=False),
        sa.UniqueConstraint("session_id", "sequence_number", name="uq_audit_events_session_seq"),
        schema="audit",
    )
    op.create_index(
        "ix_audit_events_correlation_id",
        "audit_events",
        ["correlation_id"],
        schema="audit",
    )
    op.create_index(
        "ix_audit_events_session_id",
        "audit_events",
        ["session_id"],
        schema="audit",
    )
    op.create_index(
        "ix_audit_events_decision_id",
        "audit_events",
        ["decision_id"],
        schema="audit",
    )

    op.create_table(
        "security_decisions",
        sa.Column("decision_id", sa.String(length=128), primary_key=True),
        sa.Column("correlation_id", sa.String(length=128), nullable=False),
        sa.Column("session_id", sa.String(length=128), nullable=False),
        sa.Column("agent_id", sa.String(length=128), nullable=False),
        sa.Column("user_id", sa.String(length=128), nullable=False),
        sa.Column("qualified_tool_id", sa.String(length=257), nullable=False),
        sa.Column("authorization", sa.String(length=32), nullable=False),
        sa.Column("disposition", sa.String(length=32), nullable=False),
        sa.Column("effective_permitted", sa.Boolean(), nullable=False),
        sa.Column("policy_version", sa.String(length=128), nullable=False),
        sa.Column("rule_ids", sa.JSON(), nullable=False),
        sa.Column("reasons", sa.JSON(), nullable=False),
        sa.Column("argument_hash", sa.String(length=64), nullable=False),
        sa.Column("transform_hashes", sa.JSON(), nullable=False),
        sa.Column("approval_receipt_id", sa.String(length=128), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        schema="audit",
    )
    op.create_index(
        "ix_security_decisions_correlation_id",
        "security_decisions",
        ["correlation_id"],
        schema="audit",
    )
    op.create_index(
        "ix_security_decisions_session_id",
        "security_decisions",
        ["session_id"],
        schema="audit",
    )

    # Defense-in-depth append-only enforcement on PostgreSQL.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION audit.prevent_mutation()
        RETURNS TRIGGER AS $$
        BEGIN
            RAISE EXCEPTION 'audit table % is append-only (ADR-012)', TG_TABLE_NAME;
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_audit_events_append_only
        BEFORE UPDATE OR DELETE ON audit.audit_events
        FOR EACH ROW EXECUTE FUNCTION audit.prevent_mutation();
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_security_decisions_append_only
        BEFORE UPDATE OR DELETE ON audit.security_decisions
        FOR EACH ROW EXECUTE FUNCTION audit.prevent_mutation();
        """
    )

    # Apply least-privilege grants when role definitions exist (init-roles.sh).
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_gateway') THEN
                GRANT SELECT, INSERT ON security.policy_versions TO agentshield_gateway;
                GRANT SELECT, INSERT ON audit.audit_events TO agentshield_gateway;
                GRANT SELECT, INSERT ON audit.security_decisions TO agentshield_gateway;
                REVOKE UPDATE, DELETE, TRUNCATE ON audit.audit_events
                    FROM agentshield_gateway;
                REVOKE UPDATE, DELETE, TRUNCATE ON audit.security_decisions
                    FROM agentshield_gateway;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_approval') THEN
                GRANT SELECT, INSERT ON audit.audit_events TO agentshield_approval;
                REVOKE UPDATE, DELETE, TRUNCATE ON audit.audit_events FROM agentshield_approval;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_readonly') THEN
                GRANT SELECT ON ALL TABLES IN SCHEMA audit TO agentshield_readonly;
                GRANT SELECT ON ALL TABLES IN SCHEMA security TO agentshield_readonly;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute(
        "DROP TRIGGER IF EXISTS trg_security_decisions_append_only ON audit.security_decisions"
    )
    op.execute("DROP TRIGGER IF EXISTS trg_audit_events_append_only ON audit.audit_events")
    op.execute("DROP FUNCTION IF EXISTS audit.prevent_mutation()")
    op.drop_table("security_decisions", schema="audit")
    op.drop_table("audit_events", schema="audit")
    op.drop_table("policy_versions", schema="security")
