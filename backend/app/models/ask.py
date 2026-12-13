from sqlalchemy import Boolean, Column, DateTime, JSON, String, Text
from sqlalchemy.sql import func

from app.core.database import Base


class AskConversationModel(Base):
    """
    A conversation in Ask Nightshift: the questions an analyst asked one after the other, each answered with
    the earlier ones in mind. Private: only its owner can list, open, rename or delete it. Deleting it only
    hides it (the questions stay in the record of searches for a year, see AskQuestionModel).
    """
    __tablename__ = "ask_conversations"

    id = Column(String(36), primary_key=True)
    username = Column(String, nullable=False, index=True)   # the owner (preferred_username)
    title = Column(String(200), nullable=False)
    alert_id = Column(String, nullable=True)                # the alert open when it started, if any
    hidden = Column(Boolean, nullable=False, default=False, server_default="false")  # deleted by the owner
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)


class AskQuestionModel(Base):
    """
    A question asked in Ask Nightshift, with what was searched and the answer shown. Each analyst sees
    only their own history. Every question is kept for a year as a record of who searched what: clearing
    the history only hides questions from the analyst's list.
    """
    __tablename__ = "ask_questions"

    id = Column(String(36), primary_key=True)
    username = Column(String, nullable=False, index=True)   # account (preferred_username)
    name = Column(String, nullable=True)                    # display name at the time
    question = Column(Text, nullable=False)
    alert_id = Column(String, nullable=True)                # the alert open when it was asked, if any
    conversation_id = Column(String(36), nullable=True, index=True)   # the conversation it belongs to
    response = Column(JSON)                                 # the answer, the searches and their results
    hidden = Column(Boolean, nullable=False, default=False, server_default="false")  # cleared from the list
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)
