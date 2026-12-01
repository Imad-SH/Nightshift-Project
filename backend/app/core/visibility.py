"""
Private imports: alerts an analyst imported by hand and kept to themselves. Only that analyst sees
them, wherever the server hands out alerts (history, live events, statistics). Everything else is
public, as before.

The owners of private alerts are kept in memory as well, so the Socket.IO server can send live
events about one (AI progress, reports) to its owner's connections only (see app/core/socket.py).
"""
from typing import Dict, Optional

from sqlalchemy import or_, select

from app.models.alert import AlertModel

PUBLIC = "public"
PRIVATE = "private"

# Private alert id -> the username of its owner
_private: Dict[str, str] = {}


def normalize(value: Optional[str], default: str = PRIVATE) -> str:
    """A visibility from a request; anything unexpected falls back to the default."""
    value = (value or "").strip().lower()
    return value if value in (PUBLIC, PRIVATE) else default


def user_room(username: str) -> str:
    """The Socket.IO room holding every connection of one account."""
    return f"user:{username}"


def private_owner(alert_id: Optional[str]) -> Optional[str]:
    """The owner of a private alert; None for a public (or unknown) alert."""
    return _private.get(alert_id) if alert_id else None


def can_see(alert_id: Optional[str], username: Optional[str]) -> bool:
    owner = private_owner(alert_id)
    return owner is None or owner == username


def remember(alert_id: str, visibility: str, owner: Optional[str]) -> None:
    """Record an alert's visibility after it is stored or changed."""
    if visibility == PRIVATE and owner:
        _private[alert_id] = owner
    else:
        _private.pop(alert_id, None)


def forget(alert_id: str) -> None:
    _private.pop(alert_id, None)


def visible_to(username: Optional[str]):
    """SQL condition: the alerts this account may see (public ones, and its own private ones)."""
    if not username:
        return AlertModel.visibility != PRIVATE
    return or_(AlertModel.visibility != PRIVATE, AlertModel.owner == username)


async def load(db) -> None:
    """Fill the in-memory owners from the database (at startup)."""
    rows = (await db.execute(
        select(AlertModel.wazuh_id, AlertModel.owner).where(AlertModel.visibility == PRIVATE)
    )).all()
    _private.clear()
    _private.update({wazuh_id: owner for wazuh_id, owner in rows if owner})
