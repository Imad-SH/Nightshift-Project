"""Ask Nightshift conversations: questions asked one after the other, private to their owner

Add-only: one new table and one new nullable column. Questions asked before this become one conversation
each, so every analyst keeps their list.

Revision ID: 0010_ask_conversations
Revises: 0009_malicious_iocs
Create Date: 2026-12-12
"""
from alembic import op
import sqlalchemy as sa

revision = "0010_ask_conversations"
down_revision = "0009_malicious_iocs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ask_conversations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("username", sa.String(), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("alert_id", sa.String(), nullable=True),
        sa.Column("hidden", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_ask_conversations_username", "ask_conversations", ["username"])
    op.create_index("ix_ask_conversations_updated_at", "ask_conversations", ["updated_at"])
    op.add_column("ask_questions", sa.Column("conversation_id", sa.String(36), nullable=True))
    op.create_index("ix_ask_questions_conversation_id", "ask_questions", ["conversation_id"])
    # Earlier questions: one conversation each, with the same id and visibility
    op.execute(
        "INSERT INTO ask_conversations (id, username, title, alert_id, hidden, created_at, updated_at) "
        "SELECT id, username, substr(question, 1, 120), alert_id, hidden, created_at, created_at FROM ask_questions"
    )
    op.execute("UPDATE ask_questions SET conversation_id = id WHERE conversation_id IS NULL")


def downgrade() -> None:
    op.drop_index("ix_ask_questions_conversation_id", table_name="ask_questions")
    op.drop_column("ask_questions", "conversation_id")
    op.drop_index("ix_ask_conversations_updated_at", table_name="ask_conversations")
    op.drop_index("ix_ask_conversations_username", table_name="ask_conversations")
    op.drop_table("ask_conversations")
