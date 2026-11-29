"""Approval requests bound to exact calls (ADR-003).

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-28
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

approval_status = postgresql.ENUM(
    "pending",
    "approved",
    "denied",
    "consumed",
    "cancelled",
    name="approval_status",
    create_type=False,
)


def upgrade() -> None:
    approval_status.create(op.get_bind(), checkfirst=False)
    op.create_table(
        "approvals",
        sa.Column("id", sa.Uuid()),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("agent_id", sa.Uuid(), nullable=False),
        sa.Column("credential_key_id", sa.String(16), nullable=False),
        sa.Column("tool_id", sa.Uuid(), nullable=False),
        sa.Column("tool_name", sa.String(64), nullable=False),
        sa.Column("tool_version_id", sa.Uuid(), nullable=False),
        sa.Column("tool_version", sa.Integer(), nullable=False),
        sa.Column("risk_tier", sa.String(16), nullable=False),
        sa.Column("params_canonical", sa.Text(), nullable=False),
        sa.Column("params_sha256", sa.String(64), nullable=False),
        sa.Column("resource_type", sa.String(32), nullable=False),
        sa.Column("resource_ref", sa.String(254), nullable=False),
        sa.Column("policy_version_id", sa.Uuid(), nullable=True),
        sa.Column("reason_code", sa.String(48), nullable=False),
        sa.Column("correlation_id", sa.String(64), nullable=True),
        sa.Column("status", approval_status, nullable=False, server_default="pending"),
        sa.Column(
            "requested_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_by", sa.Uuid(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_note", sa.String(500), nullable=False, server_default=""),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_approvals"),
        sa.CheckConstraint("params_sha256 ~ '^[0-9a-f]{64}$'", name="params_hash_format"),
        sa.CheckConstraint("expires_at > requested_at", name="expiry_after_request"),
        sa.CheckConstraint(
            "(status = 'consumed') = (consumed_at IS NOT NULL)", name="consumed_iff_timestamp"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name="fk_approvals_tenant_id_tenants", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["agent_id"], ["agents.id"], name="fk_approvals_agent_id_agents", ondelete="CASCADE"
        ),
    )
    op.create_index("ix_approvals_tenant_id", "approvals", ["tenant_id"])
    op.create_index("ix_approvals_agent_id", "approvals", ["agent_id"])
    # Binding fields never change after creation; only the decision fields move.
    op.execute(
        """
        CREATE FUNCTION approvals_binding_immutable() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE'
               OR NEW.tenant_id <> OLD.tenant_id OR NEW.agent_id <> OLD.agent_id
               OR NEW.tool_version_id <> OLD.tool_version_id
               OR NEW.params_canonical <> OLD.params_canonical
               OR NEW.params_sha256 <> OLD.params_sha256
               OR NEW.resource_ref <> OLD.resource_ref
               OR NEW.expires_at <> OLD.expires_at THEN
                RAISE EXCEPTION 'approval bindings are immutable (% rejected)', TG_OP
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF OLD.status IN ('consumed', 'denied', 'cancelled') AND NEW.status <> OLD.status THEN
                RAISE EXCEPTION 'approval % is final', OLD.status
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER approvals_immutable
        BEFORE UPDATE OR DELETE ON approvals
        FOR EACH ROW EXECUTE FUNCTION approvals_binding_immutable();
        """
    )
    op.add_column("audit_events", sa.Column("approval_id", sa.Uuid(), nullable=True))


def downgrade() -> None:
    op.drop_column("audit_events", "approval_id")
    op.execute("DROP TRIGGER IF EXISTS approvals_immutable ON approvals")
    op.execute("DROP FUNCTION IF EXISTS approvals_binding_immutable()")
    op.drop_table("approvals")
    approval_status.drop(op.get_bind(), checkfirst=False)
