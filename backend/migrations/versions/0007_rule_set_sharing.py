"""Rule sets shared with chosen people (view or edit), and what everyone may do when shared with all

Add-only: one new table and one new column with a default; existing rule sets keep their access
(private stays private; "shared" stays readable by everyone, as before).

Revision ID: 0007_rule_set_sharing
Revises: 0006_rule_sets
Create Date: 2026-12-06
"""
from alembic import op
import sqlalchemy as sa

revision = "0007_rule_set_sharing"
down_revision = "0006_rule_sets"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("rule_sets", sa.Column("share_role", sa.String(8), nullable=False, server_default="view"))
    op.create_table(
        "rule_set_shares",
        sa.Column("set_id", sa.String(36), sa.ForeignKey("rule_sets.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("username", sa.String(), primary_key=True),
        sa.Column("name", sa.String(), nullable=True),
        sa.Column("role", sa.String(8), nullable=False, server_default="view"),
        sa.Column("shared_by", sa.String(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_rule_set_shares_username", "rule_set_shares", ["username"])


def downgrade() -> None:
    op.drop_index("ix_rule_set_shares_username", table_name="rule_set_shares")
    op.drop_table("rule_set_shares")
    op.drop_column("rule_sets", "share_role")
