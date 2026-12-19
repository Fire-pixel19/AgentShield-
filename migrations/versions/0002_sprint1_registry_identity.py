"""Sprint 1: MCP server registry, tool catalogue, users, agents, and sessions.

Revision ID: 0002_sprint1_registry_identity
Revises: 0001_sprint0_baseline
Create Date: 2026-12-19
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_sprint1_registry_identity"
down_revision: str | None = "0001_sprint0_baseline"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "mcp_servers",
        sa.Column("server_id", sa.String(length=128), primary_key=True),
        sa.Column("display_name", sa.String(length=256), nullable=False),
        sa.Column("endpoint_url", sa.String(length=1024), nullable=False),
        sa.Column("transport", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("credential_ref", sa.String(length=256), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        schema="security",
    )

    op.create_table(
        "tools",
        sa.Column("qualified_tool_id", sa.String(length=257), primary_key=True),
        sa.Column("server_id", sa.String(length=128), nullable=False),
        sa.Column("tool_name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("input_schema", sa.JSON(), nullable=False),
        sa.Column("current_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("access_class", sa.String(length=16), nullable=False),
        sa.Column("sink_tag", sa.String(length=64), nullable=True),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        schema="security",
    )
    op.create_index("ix_tools_server_id", "tools", ["server_id"], schema="security")

    op.create_table(
        "tool_versions",
        sa.Column("version_id", sa.String(length=128), primary_key=True),
        sa.Column("qualified_tool_id", sa.String(length=257), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("input_schema", sa.JSON(), nullable=False),
        sa.Column("approved", sa.Boolean(), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("qualified_tool_id", "fingerprint", name="uq_tool_versions_id_fp"),
        schema="security",
    )
    op.create_index(
        "ix_tool_versions_qualified_tool_id",
        "tool_versions",
        ["qualified_tool_id"],
        schema="security",
    )

    op.create_table(
        "users",
        sa.Column("user_id", sa.String(length=128), primary_key=True),
        sa.Column("username", sa.String(length=128), nullable=False, unique=True),
        sa.Column("password_hash", sa.String(length=512), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        schema="security",
    )

    op.create_table(
        "agents",
        sa.Column("agent_id", sa.String(length=128), primary_key=True),
        sa.Column("display_name", sa.String(length=256), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False, unique=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        schema="security",
    )

    op.create_table(
        "agent_sessions",
        sa.Column("session_id", sa.String(length=128), primary_key=True),
        sa.Column("agent_id", sa.String(length=128), nullable=False),
        sa.Column("user_id", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        schema="security",
    )
    op.create_index("ix_agent_sessions_agent_id", "agent_sessions", ["agent_id"], schema="security")
    op.create_index("ix_agent_sessions_user_id", "agent_sessions", ["user_id"], schema="security")

    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_gateway') THEN
                GRANT SELECT, INSERT, UPDATE ON security.mcp_servers TO agentshield_gateway;
                GRANT SELECT, INSERT, UPDATE ON security.tools TO agentshield_gateway;
                GRANT SELECT, INSERT ON security.tool_versions TO agentshield_gateway;
                GRANT SELECT, INSERT, UPDATE ON security.users TO agentshield_gateway;
                GRANT SELECT, INSERT, UPDATE ON security.agents TO agentshield_gateway;
                GRANT SELECT, INSERT, UPDATE ON security.agent_sessions TO agentshield_gateway;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_readonly') THEN
                GRANT SELECT ON ALL TABLES IN SCHEMA security TO agentshield_readonly;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.drop_table("agent_sessions", schema="security")
    op.drop_table("agents", schema="security")
    op.drop_table("users", schema="security")
    op.drop_table("tool_versions", schema="security")
    op.drop_table("tools", schema="security")
    op.drop_table("mcp_servers", schema="security")
