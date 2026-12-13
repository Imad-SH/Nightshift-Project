from sqlalchemy import Column, DateTime, Integer, JSON, String, Text
from sqlalchemy.sql import func

from app.core.database import Base


class MaliciousIocModel(Base):
    """
    An indicator the threat-intelligence services flagged (strong or moderate in the Threat intel summary),
    with the answers they gave. Later scans reuse these answers instead of looking the indicator up again;
    an analyst can check it again, which replaces them (or removes the indicator when it comes back clean).
    """
    __tablename__ = "malicious_iocs"

    key = Column(String(600), primary_key=True)          # "<type>:<value in lower case>"
    ioc = Column(String(512), nullable=False)
    ioc_type = Column(String(16), nullable=False)
    level = Column(String(16), nullable=False)           # strong | moderate
    summary = Column(Text, nullable=True)                # the Threat intel summary line at the time
    records = Column(JSON)                               # the services' answers (refined records)
    first_alert_id = Column(String, nullable=True)       # the alert it was first flagged in
    checked_at = Column(DateTime(timezone=True), nullable=False)   # when the services were last asked
    first_flagged_at = Column(DateTime(timezone=True), server_default=func.now())
    reused = Column(Integer, nullable=False, default=0, server_default="0")   # scans that reused it
