"""
The indicators threat intelligence flagged (strong or moderate), with the services' answers: later scans
reuse them instead of asking the services again. See app/models/malicious_ioc.py.
"""
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import delete, select, update

from app.models.malicious_ioc import MaliciousIocModel

KEPT_LEVELS = ("strong", "moderate")


def key_of(ioc: str, ioc_type: str = "") -> str:
    """One key per indicator, whatever a service calls its type ("md5", "file(md5)"...): its kind from the value."""
    from app.services.threat_intel import normalize_type
    kind = normalize_type(ioc, ioc_type)
    if kind in ("md5", "sha1", "sha256", "sha512"):
        kind = "hash"
    return f"{kind}:{ioc.strip().lower()}"[:600]


async def known(db, candidates: List[Dict[str, str]]) -> Dict[str, MaliciousIocModel]:
    """The stored entries among these indicators, by key."""
    keys = [key_of(c["ioc"], c["type"]) for c in candidates]
    if not keys:
        return {}
    rows = (await db.execute(select(MaliciousIocModel).where(MaliciousIocModel.key.in_(keys)))).scalars().all()
    return {r.key: r for r in rows}


async def mark_reused(db, keys: List[str]) -> None:
    if keys:
        await db.execute(update(MaliciousIocModel).where(MaliciousIocModel.key.in_(keys))
                         .values(reused=MaliciousIocModel.reused + 1))
        await db.commit()


async def remember(db, summaries: List[Dict[str, Any]], records: List[Dict[str, Any]], alert_id: Optional[str],
                   checked_at: Optional[datetime] = None, skip_keys: Optional[set] = None) -> List[str]:
    """Store (or refresh) the flagged indicators from a fresh lookup; returns their keys."""
    checked_at = checked_at or datetime.now(timezone.utc)
    stored = []
    for s in summaries:
        if s.get("level") not in KEPT_LEVELS:
            continue
        key = key_of(s["ioc"], s.get("type") or "")
        if skip_keys and key in skip_keys:
            continue
        mine = [r for r in records if str(r.get("ioc") or "") == s["ioc"]]
        row = await db.get(MaliciousIocModel, key)
        if row is None:
            db.add(MaliciousIocModel(key=key, ioc=s["ioc"][:512], ioc_type=(s.get("type") or "")[:16], level=s["level"],
                                     summary=s.get("text"), records=mine, first_alert_id=alert_id, checked_at=checked_at))
        else:
            row.level, row.summary, row.records, row.checked_at = s["level"], s.get("text"), mine, checked_at
        stored.append(key)
    if stored:
        await db.commit()
    return stored


async def forget(db, ioc: str, ioc_type: str) -> None:
    await db.execute(delete(MaliciousIocModel).where(MaliciousIocModel.key == key_of(ioc, ioc_type)))
    await db.commit()
