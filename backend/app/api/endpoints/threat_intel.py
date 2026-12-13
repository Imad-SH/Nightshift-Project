"""
Threat-intelligence lookups on request: "Check again" on an indicator whose stored answers a scan reused, and
"Check anyway" on one that was not worth a lookup. The answers replace the stored ones (or remove the
indicator from the store when it comes back clean) and update the alert's results.
"""
import copy
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from app.core import visibility
from app.core.database import get_db
from app.core.security import get_current_user

router = APIRouter(prefix="/threat-intel", tags=["threat-intel"])

RATE_PER_MINUTE = 20
_recent: Dict[str, Deque[float]] = defaultdict(deque)


class CheckBody(BaseModel):
    ioc: str = Field(..., min_length=1, max_length=512)
    type: str = Field(..., max_length=16)
    alert_id: Optional[str] = Field(None, max_length=200)


def _rate(username: str) -> None:
    now = time.monotonic()
    q = _recent[username]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= RATE_PER_MINUTE:
        raise HTTPException(status_code=429, detail="Too many lookups in the last minute. Wait a moment.")
    q.append(now)


@router.post("/check")
async def check(body: CheckBody, user: Dict[str, Any] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    from app.agents.agent_investigator import AgentInvestigator
    from app.services import ioc_store
    from app.services.ioc_triage import LOOKUP_TYPES
    from app.services.threat_intel import summarize

    username = user.get("preferred_username") or user.get("sub") or ""
    if body.type not in LOOKUP_TYPES:
        raise HTTPException(status_code=400, detail=f"{body.type} indicators are not looked up in threat intelligence.")
    if body.alert_id and not visibility.can_see(body.alert_id, username):
        raise HTTPException(status_code=404, detail="Alert not found.")
    _rate(username)

    agent = AgentInvestigator()
    try:
        records = await agent._query_external_sources([{"ioc": body.ioc.strip(), "type": body.type}], body.alert_id or "manual", "000")
    finally:
        await agent.close()
    if not records:
        raise HTTPException(status_code=400, detail="No threat-intelligence service is set up for this kind of indicator.")
    summaries = summarize(records)
    summary = summaries[0] if summaries else None
    if summary is None:
        raise HTTPException(status_code=502, detail="The services gave no usable answer.")
    now = datetime.now(timezone.utc)
    name = user.get("name") or username
    summary["checked"] = {"at": now.isoformat(), "by": name}
    if summary["level"] in ioc_store.KEPT_LEVELS:
        await ioc_store.remember(db, [summary], records, body.alert_id, checked_at=now)
    else:
        await ioc_store.forget(db, body.ioc, body.type)

    if body.alert_id:
        await _update_alert(db, body.alert_id, body.ioc, body.type, summary, name)
    return {"summary": summary}


async def _update_alert(db, alert_id: str, ioc: str, ioc_type: str, summary: Dict[str, Any], name: str) -> None:
    """The alert's stored results get the fresh answer (so it shows after a reload too)."""
    from app.models.alert import AlertModel
    alert = (await db.execute(select(AlertModel).where(AlertModel.wazuh_id == alert_id))).scalar_one_or_none()
    if alert is None or not isinstance(alert.raw_data, dict):
        return
    raw = copy.deepcopy(alert.raw_data)
    inv = ((raw.get("ai_analysis_results") or {}).get("agent_investigator"))
    if not isinstance(inv, dict):
        return
    intel = [s for s in (inv.get("threat_intel") or []) if s.get("ioc") != summary["ioc"]]
    inv["threat_intel"] = [summary] + intel
    for d in inv.get("ioc_triage") or []:
        if d.get("ioc") == ioc and d.get("type") == ioc_type:
            d["decision"], d["why"], d["by"] = "check", f"Checked on request by {name}.", "analyst"
    alert.raw_data = raw
    flag_modified(alert, "raw_data")
    await db.commit()
