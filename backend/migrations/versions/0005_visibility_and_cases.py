"""Private imports, who escalated an alert and whether its case is still open

Add-only: new columns, existing alerts stay public, and the importer of existing manual
imports is copied from raw_data into the new owner column.

Revision ID: 0005_visibility_and_cases
Revises: 0004_thehive_index_name
Create Date: 2026-11-03
"""
from alembic import op
import sqlalchemy as sa

revision = "0005_visibility_and_cases"
down_revision = "0004_thehive_index_name"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Who can see the alert: everyone ("public") or only the analyst who imported it ("private")
    op.add_column("alerts_v2", sa.Column("visibility", sa.String(16), nullable=False, server_default="public"))
    # The account that imported it by hand (none for SIEM alerts)
    op.add_column("alerts_v2", sa.Column("owner", sa.String(), nullable=True))
    op.create_index("ix_alerts_v2_owner", "alerts_v2", ["owner"])
    op.execute(
        "UPDATE alerts_v2 SET owner = raw_data->>'_injected_by_user' "
        "WHERE raw_data->>'_injected_by_user' IS NOT NULL"
    )

    # Who sent it to the SOAR: an analyst's name and account, or "System" (automatic escalation)
    op.add_column("alerts_v2", sa.Column("escalated_by", sa.String(), nullable=True))
    op.add_column("alerts_v2", sa.Column("escalated_by_user", sa.String(), nullable=True))
    op.add_column("alerts_v2", sa.Column("escalated_at", sa.DateTime(timezone=True), nullable=True))
    # Whether the case is still open in the SOAR ("open" / "closed"), and when that was last checked
    op.add_column("alerts_v2", sa.Column("case_status", sa.String(16), nullable=True))
    op.add_column("alerts_v2", sa.Column("case_checked_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("alerts_v2", "case_checked_at")
    op.drop_column("alerts_v2", "case_status")
    op.drop_column("alerts_v2", "escalated_at")
    op.drop_column("alerts_v2", "escalated_by_user")
    op.drop_column("alerts_v2", "escalated_by")
    op.drop_index("ix_alerts_v2_owner", table_name="alerts_v2")
    op.drop_column("alerts_v2", "owner")
    op.drop_column("alerts_v2", "visibility")
