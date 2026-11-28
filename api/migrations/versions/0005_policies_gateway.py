"""Policy versions, gateway rate counters and gateway decision columns on the audit trail.

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-28
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

policy_status = postgresql.ENUM(
    "draft", "active", "retired", name="policy_status", create_type=False
)

AUDIT_COLUMNS = [
    sa.Column("tool_id", sa.Uuid(), nullable=True),
    sa.Column("tool_version_id", sa.Uuid(), nullable=True),
    sa.Column("decision", sa.String(24), nullable=True),
    sa.Column("reason_code", sa.String(48), nullable=True),
    sa.Column("policy_version_id", sa.Uuid(), nullable=True),
    sa.Column("policy_sha256", sa.String(64), nullable=True),
    sa.Column("bundle_version", sa.String(32), nullable=True),
    sa.Column("params_sha256", sa.String(64), nullable=True),
    sa.Column("latency_ms", sa.Integer(), nullable=True),
]


def upgrade() -> None:
    policy_status.create(op.get_bind(), checkfirst=False)
    op.create_table(
        "policy_versions",
        sa.Column("id", sa.Uuid()),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("document", sa.JSON(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("status", policy_status, nullable=False, server_default="draft"),
        sa.Column("note", sa.String(200), nullable=False, server_default=""),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column("activated_by", sa.Uuid(), nullable=True),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_policy_versions"),
        sa.UniqueConstraint("tenant_id", "version", name="uq_policy_versions_number"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_policy_versions_tenant_id_tenants",
            ondelete="CASCADE",
        ),
    )
    op.create_index("ix_policy_versions_tenant_id", "policy_versions", ["tenant_id"])
    op.create_index(
        "uq_policy_versions_one_active",
        "policy_versions",
        ["tenant_id"],
        unique=True,
        postgresql_where=sa.text("status = 'active'"),
    )
    # The rules a decision was made under must never change afterwards: only the status
    # (and activation metadata) of a version may be updated.
    op.execute(
        """
        CREATE FUNCTION policy_versions_document_immutable() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' OR NEW.document::text IS DISTINCT FROM OLD.document::text
               OR NEW.sha256 IS DISTINCT FROM OLD.sha256 OR NEW.version <> OLD.version
               OR NEW.tenant_id <> OLD.tenant_id THEN
                RAISE EXCEPTION 'policy documents are immutable (% rejected)', TG_OP
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER policy_versions_immutable
        BEFORE UPDATE OR DELETE ON policy_versions
        FOR EACH ROW EXECUTE FUNCTION policy_versions_document_immutable();
        """
    )

    op.create_table(
        "rate_counters",
        sa.Column("agent_id", sa.Uuid(), nullable=False),
        sa.Column("tool_id", sa.Uuid(), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("agent_id", "tool_id", "window_start", name="pk_rate_counters"),
    )

    for column in AUDIT_COLUMNS:
        op.add_column("audit_events", column)
    op.create_index("ix_audit_events_decision", "audit_events", ["tenant_id", "decision"])


def downgrade() -> None:
    op.drop_index("ix_audit_events_decision", table_name="audit_events")
    for column in reversed(AUDIT_COLUMNS):
        op.drop_column("audit_events", column.name)
    op.drop_table("rate_counters")
    op.execute("DROP TRIGGER IF EXISTS policy_versions_immutable ON policy_versions")
    op.execute("DROP FUNCTION IF EXISTS policy_versions_document_immutable()")
    op.drop_table("policy_versions")
    policy_status.drop(op.get_bind(), checkfirst=False)
