"""Test Lab runs and results (M6).

Revision ID: 0007
Revises: 0006
Create Date: 2026-11-29
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "lab_runs",
        sa.Column("id", sa.Uuid()),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("started_by", sa.Uuid(), nullable=True),
        sa.Column(
            "started_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(16), nullable=False, server_default="running"),
        sa.Column("total", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("passed", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("failed", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("skipped", sa.Integer(), nullable=False, server_default="0"),
        sa.PrimaryKeyConstraint("id", name="pk_lab_runs"),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name="fk_lab_runs_tenant_id_tenants", ondelete="CASCADE"
        ),
    )
    op.create_index("ix_lab_runs_tenant_id", "lab_runs", ["tenant_id"])
    # At most one run in progress per tenant: concurrent runs would share the tenant's
    # execution counter and corrupt each other's deltas. Enforced here, not by a SELECT.
    op.create_index(
        "ux_lab_runs_one_running",
        "lab_runs",
        ["tenant_id"],
        unique=True,
        postgresql_where=sa.text("status = 'running'"),
    )
    op.create_table(
        "lab_results",
        sa.Column("id", sa.Uuid()),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("scenario_id", sa.String(32), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("threat", sa.String(200), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("expected", sa.JSON(), nullable=False),
        sa.Column("actual", sa.JSON(), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("note", sa.String(500), nullable=False, server_default=""),
        sa.PrimaryKeyConstraint("id", name="pk_lab_results"),
        sa.CheckConstraint("outcome IN ('passed', 'failed', 'skipped')", name="outcome_values"),
        sa.ForeignKeyConstraint(
            ["run_id"], ["lab_runs.id"], name="fk_lab_results_run_id_lab_runs", ondelete="CASCADE"
        ),
    )
    op.create_index("ix_lab_results_run_id", "lab_results", ["run_id"])
    op.create_index("ix_audit_events_occurred_at", "audit_events", ["tenant_id", "occurred_at"])


def downgrade() -> None:
    op.drop_index("ix_audit_events_occurred_at", table_name="audit_events")
    op.drop_table("lab_results")
    op.drop_index("ux_lab_runs_one_running", table_name="lab_runs")
    op.drop_table("lab_runs")
