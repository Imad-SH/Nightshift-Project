from sqlalchemy import Column, DateTime, ForeignKey, JSON, String
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.core.database import Base


class RuleSetShareModel(Base):
    """One person a rule set is shared with, and what they may do: "view" or "edit"."""
    __tablename__ = "rule_set_shares"

    set_id = Column(String(36), ForeignKey("rule_sets.id", ondelete="CASCADE"), primary_key=True)
    username = Column(String, primary_key=True, index=True)     # account (preferred_username)
    name = Column(String, nullable=True)                        # display name when it was shared
    role = Column(String(8), nullable=False, default="view", server_default="view")
    shared_by = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class RuleSetModel(Base):
    """
    A SIEM rules export mapped to MITRE ATT&CK (the Detection Coverage section). Private to the analyst
    who imported it (the owner) unless they share it: with chosen people ("shares"), each able to view
    or edit, and/or with everyone on the platform (visibility "shared", with the role in "share_role").
    Only the owner deletes it or changes who has access.
    """
    __tablename__ = "rule_sets"

    id = Column(String(36), primary_key=True)
    name = Column(String, nullable=False)
    owner = Column(String, nullable=False, index=True)          # account (preferred_username)
    owner_name = Column(String, nullable=True)                  # display name
    visibility = Column(String(16), nullable=False, default="private", server_default="private")
    # What everyone may do when visibility is "shared": "view" or "edit"
    share_role = Column(String(8), nullable=False, default="view", server_default="view")
    sources = Column(JSON)        # [{"file", "format", "rules", "warnings"}]
    rules = Column(JSON)          # see app/services/rules_mapping/mapping.py
    summary = Column(JSON)        # counts and coverage per tactic, for the list
    ai_job = Column(JSON, nullable=True)   # progress of the AI suggestions
    attack_version = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    # Loaded with the set (async code cannot load it lazily)
    shares = relationship(RuleSetShareModel, lazy="selectin", cascade="all, delete-orphan",
                          passive_deletes=True, order_by=RuleSetShareModel.created_at)
