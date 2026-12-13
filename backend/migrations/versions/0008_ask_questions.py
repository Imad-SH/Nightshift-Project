"""Ask Nightshift: the questions analysts ask, with what was searched and the answer

Add-only: one new table.

Revision ID: 0008_ask_questions
Revises: 0007_rule_set_sharing
Create Date: 2026-12-12
"""
from alembic import op
import sqlalchemy as sa

revision = "0008_ask_questions"
down_revision = "0007_rule_set_sharing"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ask_questions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("username", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=True),
        sa.Column("question", sa.Text(), nullable=False),
        sa.Column("alert_id", sa.String(), nullable=True),
        sa.Column("response", sa.JSON(), nullable=True),
        sa.Column("hidden", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_ask_questions_username", "ask_questions", ["username"])
    op.create_index("ix_ask_questions_created_at", "ask_questions", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_ask_questions_created_at", table_name="ask_questions")
    op.drop_index("ix_ask_questions_username", table_name="ask_questions")
    op.drop_table("ask_questions")
