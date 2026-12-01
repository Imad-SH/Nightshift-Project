"""
Case status: whether the case each escalation created is still open in the SOAR (TheHive,
Flowintel). Checked in the background every CHECK_INTERVAL_SECONDS, and sooner when an analyst opens
the Open cases list; a change is saved on the alert and sent live (case_status).
"""
import asyncio
import logging
import time
from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import or_, select

from app.connectors import registry
from app.connectors.base import CASE_CLOSED, SoarConnector
from app.core.database import AsyncSessionLocal
from app.models.alert import AlertModel

logger = logging.getLogger(__name__)

CHECK_INTERVAL_SECONDS = 120
# A closed case can be reopened in the SOAR: closed ones are looked at again every this many rounds
RECHECK_CLOSED_EVERY = 15
# Cases asked about per round, least recently checked first, so a large backlog is spread out
MAX_PER_ROUND = 200
CONCURRENCY = 5
# An analyst opening the Open cases list triggers a round at most this often
MIN_REQUEST_GAP_SECONDS = 20

_task: Optional[asyncio.Task] = None
_wake = asyncio.Event()
_last_request = 0.0


def tracked_systems() -> List[str]:
    """The SOARs that can tell whether a case is still open."""
    return [c.id for c in registry.SOAR.values() if type(c).case_status is not SoarConnector.case_status]


def request_check() -> None:
    """Check now rather than at the next round (throttled)."""
    global _last_request
    now = time.monotonic()
    if now - _last_request >= MIN_REQUEST_GAP_SECONDS:
        _last_request = now
        _wake.set()


async def check_cases(include_closed: bool = False) -> int:
    """One round: ask the SOAR about escalated alerts whose case is open or not checked yet (closed
    ones too when include_closed). Returns how many changed."""
    from app.services import integrations
    from app.core.socket import sio

    async with AsyncSessionLocal() as db:
        query = select(AlertModel).where(AlertModel.case_id.isnot(None),
                                         AlertModel.case_system.in_(tracked_systems()))
        if not include_closed:
            query = query.where(or_(AlertModel.case_status.is_(None), AlertModel.case_status != CASE_CLOSED))
        query = query.order_by(AlertModel.case_checked_at.asc().nullsfirst()).limit(MAX_PER_ROUND)
        alerts = (await db.execute(query)).scalars().all()
        if not alerts:
            return 0

        gate = asyncio.Semaphore(CONCURRENCY)

        async def status_of(alert: AlertModel) -> Optional[str]:
            connector = registry.SOAR[alert.case_system]
            async with gate:
                return await connector.case_status(alert.case_id, integrations.config_for(connector))

        results = await asyncio.gather(*(status_of(a) for a in alerts), return_exceptions=True)
        now = datetime.now(timezone.utc)
        changed = []
        for alert, status in zip(alerts, results):
            alert.case_checked_at = now
            if isinstance(status, str) and status != alert.case_status:
                alert.case_status = status
                changed.append(alert)
        await db.commit()

    for alert in changed:
        await sio.emit('case_status', {'alert_id': alert.wazuh_id, 'case_status': alert.case_status})
    if changed:
        logger.info(f"[Cases] {len(changed)} case status change(s)")
    return len(changed)


async def _run() -> None:
    await asyncio.sleep(15)  # let the application finish starting
    rounds = 0
    while True:
        try:
            await check_cases(include_closed=rounds % RECHECK_CLOSED_EVERY == 0)
        except Exception as e:
            logger.warning(f"[Cases] Status check failed: {e}")
        rounds += 1
        _wake.clear()
        try:
            await asyncio.wait_for(_wake.wait(), timeout=CHECK_INTERVAL_SECONDS)
        except asyncio.TimeoutError:
            pass


def start() -> None:
    global _task
    if _task is None or _task.done():
        _task = asyncio.create_task(_run())
