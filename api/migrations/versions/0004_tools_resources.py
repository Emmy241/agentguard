"""Tool registry with immutable versions, and the synthetic resource directory.

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-28
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

risk_tier = postgresql.ENUM(
    "low", "medium", "high", "critical", name="risk_tier", create_type=False
)


def _now() -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(
        "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
    )


def upgrade() -> None:
    risk_tier.create(op.get_bind(), checkfirst=False)

    op.create_table(
        "tools",
        sa.Column("id", sa.Uuid()),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(64), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("current_version_id", sa.Uuid(), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        _now(),
        sa.PrimaryKeyConstraint("id", name="pk_tools"),
        sa.UniqueConstraint("tenant_id", "name", name="uq_tools_tenant_name"),
        sa.CheckConstraint(
            "name ~ '^[a-z][a-z0-9_]{0,30}(\\.[a-z][a-z0-9_]{0,30}){1,2}$'", name="name_format"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name="fk_tools_tenant_id_tenants", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name="fk_tools_created_by_users", ondelete="SET NULL"
        ),
    )
    op.create_index("ix_tools_tenant_id", "tools", ["tenant_id"])

    op.create_table(
        "tool_versions",
        sa.Column("id", sa.Uuid()),
        sa.Column("tool_id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("adapter", sa.String(32), nullable=False),
        sa.Column("action", sa.String(16), nullable=False),
        sa.Column("resource_type", sa.String(32), nullable=False),
        sa.Column("resource_arg", sa.String(32), nullable=True),
        sa.Column("description", sa.String(500), nullable=False, server_default=""),
        sa.Column("input_schema", sa.JSON(), nullable=False),
        sa.Column("schema_sha256", sa.String(64), nullable=False),
        sa.Column("risk_tier", risk_tier, nullable=False),
        sa.Column("required_scopes", sa.JSON(), nullable=False),
        sa.Column("timeout_ms", sa.Integer(), nullable=False),
        sa.Column("rate_limit_per_min", sa.Integer(), nullable=False),
        sa.Column("change_note", sa.String(200), nullable=False, server_default=""),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        _now(),
        sa.PrimaryKeyConstraint("id", name="pk_tool_versions"),
        sa.UniqueConstraint("tool_id", "version", name="uq_tool_versions_number"),
        sa.CheckConstraint("version >= 1", name="version_positive"),
        sa.CheckConstraint("timeout_ms BETWEEN 100 AND 10000", name="timeout_bounds"),
        sa.CheckConstraint("rate_limit_per_min BETWEEN 1 AND 600", name="rate_bounds"),
        sa.ForeignKeyConstraint(
            ["tool_id"], ["tools.id"], name="fk_tool_versions_tool_id_tools", ondelete="CASCADE"
        ),
    )
    op.create_index("ix_tool_versions_tool_id", "tool_versions", ["tool_id"])
    op.create_foreign_key(
        "fk_tools_current_version_id_tool_versions",
        "tools",
        "tool_versions",
        ["current_version_id"],
        ["id"],
        ondelete="SET NULL",
    )
    # Immutable versions: an approval (M5) bound to a version must mean exactly that version.
    op.execute(
        """
        CREATE FUNCTION tool_versions_immutable() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'tool_versions is immutable (% rejected)', TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER tool_versions_no_update_delete
        BEFORE UPDATE OR DELETE ON tool_versions
        FOR EACH ROW EXECUTE FUNCTION tool_versions_immutable();
        """
    )

    op.create_table(
        "resources",
        sa.Column("id", sa.Uuid()),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("type", sa.String(32), nullable=False),
        sa.Column("external_id", sa.String(64), nullable=False),
        sa.Column("attributes", sa.JSON(), nullable=False),
        sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.PrimaryKeyConstraint("id", name="pk_resources"),
        sa.UniqueConstraint("type", "external_id", name="uq_resources_type_external"),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name="fk_resources_tenant_id_tenants", ondelete="CASCADE"
        ),
    )
    op.create_index("ix_resources_tenant_id", "resources", ["tenant_id"])


def downgrade() -> None:
    op.drop_table("resources")
    op.drop_constraint("fk_tools_current_version_id_tool_versions", "tools", type_="foreignkey")
    op.execute("DROP TRIGGER IF EXISTS tool_versions_no_update_delete ON tool_versions")
    op.execute("DROP FUNCTION IF EXISTS tool_versions_immutable()")
    op.drop_table("tool_versions")
    op.drop_table("tools")
    risk_tier.drop(op.get_bind(), checkfirst=False)
