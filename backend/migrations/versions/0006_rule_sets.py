"""Rule sets: SIEM rule exports mapped to MITRE ATT&CK (Statistics > Rules mapping)

Add-only: one new table; nothing existing changes.

Revision ID: 0006_rule_sets
Revises: 0005_visibility_and_cases
Create Date: 2026-11-28
"""
from alembic import op
import sqlalchemy as sa

revision = "0006_rule_sets"
down_revision = "0005_visibility_and_cases"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "rule_sets",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("owner", sa.String(), nullable=False),
        sa.Column("owner_name", sa.String(), nullable=True),
        sa.Column("visibility", sa.String(16), nullable=False, server_default="private"),
        sa.Column("sources", sa.JSON(), nullable=True),
        sa.Column("rules", sa.JSON(), nullable=True),
        sa.Column("summary", sa.JSON(), nullable=True),
        sa.Column("ai_job", sa.JSON(), nullable=True),
        sa.Column("attack_version", sa.String(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_rule_sets_owner", "rule_sets", ["owner"])


def downgrade() -> None:
    op.drop_index("ix_rule_sets_owner", table_name="rule_sets")
    op.drop_table("rule_sets")
