from sqlalchemy import Column, DateTime, JSON, String
from sqlalchemy.sql import func

from app.core.database import Base


class RuleSetModel(Base):
    """
    A SIEM rules export mapped to MITRE ATT&CK (Statistics > Rules mapping). Private to the analyst
    who imported it unless they share it; only that analyst changes it.
    """
    __tablename__ = "rule_sets"

    id = Column(String(36), primary_key=True)
    name = Column(String, nullable=False)
    owner = Column(String, nullable=False, index=True)          # account (preferred_username)
    owner_name = Column(String, nullable=True)                  # display name
    visibility = Column(String(16), nullable=False, default="private", server_default="private")
    sources = Column(JSON)        # [{"file", "format", "rules", "warnings"}]
    rules = Column(JSON)          # see app/services/rules_mapping/mapping.py
    summary = Column(JSON)        # counts and coverage per tactic, for the list
    ai_job = Column(JSON, nullable=True)   # progress of the AI suggestions
    attack_version = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
