"""Indicators flagged by threat intelligence, kept so later scans reuse the answers instead of asking again

Add-only: one new table.

Revision ID: 0009_malicious_iocs
Revises: 0008_ask_questions
Create Date: 2026-12-12
"""
from alembic import op
import sqlalchemy as sa

revision = "0009_malicious_iocs"
down_revision = "0008_ask_questions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "malicious_iocs",
        sa.Column("key", sa.String(600), primary_key=True),
        sa.Column("ioc", sa.String(512), nullable=False),
        sa.Column("ioc_type", sa.String(16), nullable=False),
        sa.Column("level", sa.String(16), nullable=False),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("records", sa.JSON(), nullable=True),
        sa.Column("first_alert_id", sa.String(), nullable=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("first_flagged_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("reused", sa.Integer(), nullable=False, server_default="0"),
    )


def downgrade() -> None:
    op.drop_table("malicious_iocs")
