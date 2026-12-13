"""Searches in the alerts Nightshift received: title, host, AI verdict, case, severity. Private imports are
only searched for their owner, as everywhere else."""
import time
from typing import Any, Dict, List, Optional

from sqlalchemy import and_, func, or_, select

from app.core import visibility
from app.models.alert import AlertModel
from app.services.ask.plan import AlertQuery

# How the stored verdict is written for each verdict an analyst asks about
VERDICT_MATCH = {
    "Malicious": ["malicious"],
    "Suspicious": ["suspicious"],
    "False Positive": ["false positive", "false_positive", "benign"],
    "Already Blocked": ["already blocked"],
}


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _conditions(q: AlertQuery, username: Optional[str]) -> List[Any]:
    conds: List[Any] = [visibility.visible_to(username), AlertModel.timestamp >= q.start, AlertModel.timestamp <= q.end]
    if q.text:
        conds.append(AlertModel.title.ilike(f"%{_escape_like(q.text)}%", escape="\\"))
    if q.host:
        conds.append(AlertModel.source.ilike(f"%{_escape_like(q.host)}%", escape="\\"))
    if q.min_level is not None:
        conds.append(AlertModel.rule_level >= q.min_level)
    if q.escalated is True:
        conds.append(or_(AlertModel.case_id.isnot(None), AlertModel.thehive_id.isnot(None), AlertModel.flowintel_id.isnot(None)))
    elif q.escalated is False:
        conds.append(and_(AlertModel.case_id.is_(None), AlertModel.thehive_id.is_(None), AlertModel.flowintel_id.is_(None)))
    if q.verdicts:
        parts = []
        for v in q.verdicts:
            if v == "Not analysed":
                parts.append(or_(AlertModel.verdict.is_(None), AlertModel.verdict == ""))
            else:
                parts += [func.lower(AlertModel.verdict).like(f"{m}%") for m in VERDICT_MATCH.get(v, [])]
        if parts:
            conds.append(or_(*parts))
    return conds


async def search(db, q: AlertQuery, username: Optional[str]) -> Dict[str, Any]:
    started = time.monotonic()
    conds = _conditions(q, username)
    total = (await db.execute(select(func.count(AlertModel.id)).where(*conds))).scalar() or 0
    rows = (await db.execute(
        select(AlertModel.wazuh_id, AlertModel.timestamp, AlertModel.title, AlertModel.source, AlertModel.rule_level,
               AlertModel.verdict, AlertModel.case_system, AlertModel.case_id, AlertModel.thehive_id, AlertModel.flowintel_id)
        .where(*conds).order_by(AlertModel.timestamp.desc()).limit(q.size))).all()
    verdicts = (await db.execute(
        select(AlertModel.verdict, func.count(AlertModel.id)).where(*conds).group_by(AlertModel.verdict)
        .order_by(func.count(AlertModel.id).desc()).limit(8))).all()
    hosts = (await db.execute(
        select(AlertModel.source, func.count(AlertModel.id)).where(*conds).group_by(AlertModel.source)
        .order_by(func.count(AlertModel.id).desc()).limit(8))).all()
    alerts = [{
        "id": r.wazuh_id,
        "time": r.timestamp.isoformat() if r.timestamp else None,
        "title": (r.title or "")[:220],
        "host": (r.source or "").split(" (")[0],
        "level": r.rule_level or 0,
        "verdict": r.verdict or "",
        "case": r.case_id or r.thehive_id or r.flowintel_id or None,
    } for r in rows]
    return {
        "total": int(total),
        "alerts": alerts,
        "facets": {
            "verdict": [{"value": v or "Not analysed", "count": int(c)} for v, c in verdicts],
            "host": [{"value": (h or "").split(" (")[0], "count": int(c)} for h, c in hosts if h],
        },
        "took_ms": int((time.monotonic() - started) * 1000),
    }
