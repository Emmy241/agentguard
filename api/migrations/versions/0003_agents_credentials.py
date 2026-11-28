"""Agent registry and hashed agent credentials (ADR-002).

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-28
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

agent_status = postgresql.ENUM(
    "active", "suspended", "revoked", name="agent_status", create_type=False
)
agent_environment = postgresql.ENUM(
    "development", "staging", "production", name="agent_environment", create_type=False
)


def _user_fk(column: str, table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        [column], ["users.id"], name=f"fk_{table}_{column}_users", ondelete="SET NULL"
    )


def upgrade() -> None:
    agent_status.create(op.get_bind(), checkfirst=False)
    agent_environment.create(op.get_bind(), checkfirst=False)

    op.create_table(
        "agents",
        sa.Column("id", sa.Uuid()),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(64), nullable=False),
        sa.Column("description", sa.String(500), nullable=False, server_default=""),
        sa.Column("owner_user_id", sa.Uuid(), nullable=True),
        sa.Column("environment", agent_environment, nullable=False),
        sa.Column("labels", sa.JSON(), nullable=False),
        sa.Column("granted_scopes", sa.JSON(), nullable=False),
        sa.Column("status", agent_status, nullable=False, server_default="active"),
        sa.Column("status_reason", sa.String(500), nullable=True),
        sa.Column("status_changed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.PrimaryKeyConstraint("id", name="pk_agents"),
        sa.UniqueConstraint("tenant_id", "name", name="uq_agents_tenant_name"),
        sa.CheckConstraint("name ~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'", name="name_format"),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name="fk_agents_tenant_id_tenants", ondelete="CASCADE"
        ),
        _user_fk("owner_user_id", "agents"),
        _user_fk("created_by", "agents"),
    )
    op.create_index("ix_agents_tenant_id", "agents", ["tenant_id"])

    op.create_table(
        "agent_credentials",
        sa.Column("id", sa.Uuid()),
        sa.Column("agent_id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("key_id", sa.String(16), nullable=False),
        sa.Column("secret_sha256", sa.String(64), nullable=False),
        sa.Column("label", sa.String(100), nullable=False, server_default=""),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by", sa.Uuid(), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_agent_credentials"),
        sa.UniqueConstraint("key_id", name="uq_agent_credentials_key_id"),
        sa.CheckConstraint("key_id ~ '^[0-9a-f]{16}$'", name="key_id_format"),
        sa.CheckConstraint("secret_sha256 ~ '^[0-9a-f]{64}$'", name="secret_hash_format"),
        sa.ForeignKeyConstraint(
            ["agent_id"],
            ["agents.id"],
            name="fk_agent_credentials_agent_id_agents",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_agent_credentials_tenant_id_tenants",
            ondelete="CASCADE",
        ),
        _user_fk("created_by", "agent_credentials"),
        _user_fk("revoked_by", "agent_credentials"),
    )
    op.create_index("ix_agent_credentials_agent_id", "agent_credentials", ["agent_id"])


def downgrade() -> None:
    op.drop_table("agent_credentials")
    op.drop_table("agents")
    agent_environment.drop(op.get_bind(), checkfirst=False)
    agent_status.drop(op.get_bind(), checkfirst=False)
