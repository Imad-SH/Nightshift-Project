from fastapi import APIRouter, Depends, Query, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List, Optional
from app.core import visibility
from app.core.database import get_db
from app.core.presence import display_name
from app.core.security import get_current_user
from app.services.alert_service import AlertService

router = APIRouter(prefix="/alerts", tags=["Alerts"])

@router.get("/history")
async def get_alert_history(
    limit: int = 100,
    skip: int = 0,
    db: AsyncSession = Depends(get_db),
    user: dict = Depends(get_current_user)
):
    """
    Get historical alerts from PostgreSQL
    """
    db_alerts = await AlertService.get_alerts(db, limit, skip, viewer=user.get("preferred_username"))
    
    # Map back to StandardAlert schema or similar
    # The frontend expects {id, title, timestamp, ...}
    
    formatted_alerts = []
    for alert in db_alerts:
        formatted_alerts.append({
            "id": str(alert.wazuh_id),
            "title": alert.title,
            "timestamp": alert.timestamp.isoformat(),
            "level": alert.level,
            "source": alert.source,
            "status": alert.status,
            "thehive_id": alert.thehive_id,
            "flowintel_id": alert.flowintel_id,
            "raw_data": alert.raw_data
        })
        
    return formatted_alerts
    
@router.get("/stats/severity")
async def get_severity_stats(
    timeframe: Optional[str] = Query(None, description="TODAY, THIS_MONTH, or ALL"),
    start_date: Optional[str] = Query(None),
    end_date: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    user: dict = Depends(get_current_user)
):
    """
    Get aggregated severity statistics for all alerts in the DB
    """
    from datetime import datetime, timezone
    
    start_time = None
    end_time = None
    now = datetime.now(timezone.utc)
    
    if timeframe == 'TODAY':
        start_time = now.replace(hour=0, minute=0, second=0, microsecond=0)
    elif timeframe == 'THIS_MONTH':
        start_time = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    elif start_date:
        try:
            start_time = datetime.fromisoformat(start_date.replace('Z', '+00:00'))
            if end_date:
                end_time = datetime.fromisoformat(end_date.replace('Z', '+00:00'))
        except ValueError:
            pass # Fallback to None
    
    stats = await AlertService.get_severity_distribution(db, start_time, end_time, viewer=user.get("preferred_username"))
    return stats

@router.get("/stats/mitre")
async def get_mitre_stats(
    timeframe: Optional[str] = Query(None, description="TODAY, THIS_MONTH, or ALL"),
    start_date: Optional[str] = Query(None),
    end_date: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    user: dict = Depends(get_current_user)
):
    """
    Get aggregated MITRE ATT&CK statistics
    """
    from datetime import datetime, timezone
    
    start_time = None
    end_time = None
    now = datetime.now(timezone.utc)
    
    if timeframe == 'TODAY':
        start_time = now.replace(hour=0, minute=0, second=0, microsecond=0)
    elif timeframe == 'THIS_MONTH':
        start_time = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    elif start_date:
        try:
            start_time = datetime.fromisoformat(start_date.replace('Z', '+00:00'))
            if end_date:
                end_time = datetime.fromisoformat(end_date.replace('Z', '+00:00'))
        except ValueError:
            pass
    
    stats = await AlertService.get_mitre_distribution(db, start_time, end_time, viewer=user.get("preferred_username"))
    return stats



@router.get("/stats/kpis")
async def get_dashboard_kpis(
    timeframe: Optional[str] = Query(None, description="TODAY, THIS_MONTH, or ALL"),
    start_date: Optional[str] = Query(None),
    end_date: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    user: dict = Depends(get_current_user)
):
    """
    Get high-level dashboard KPIs (FP Rate, Dominant Vector, Threat Count)
    """
    from datetime import datetime, timezone
    
    start_time = None
    end_time = None
    now = datetime.now(timezone.utc)
    
    if timeframe == 'TODAY':
        start_time = now.replace(hour=0, minute=0, second=0, microsecond=0)
    elif timeframe == 'THIS_MONTH':
        start_time = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    elif start_date:
        try:
            start_time = datetime.fromisoformat(start_date.replace('Z', '+00:00'))
            if end_date:
                end_time = datetime.fromisoformat(end_date.replace('Z', '+00:00'))
        except ValueError:
            pass
            
    stats = await AlertService.get_kpi_stats(db, start_time, end_time, viewer=user.get("preferred_username"))
    return stats


MAX_BULK_IMPORT = 500  # alerts per bulk request; the interface sends larger imports in batches


def stamp_importer(alert_data: dict, user: dict) -> None:
    """Record who added an alert by hand, from the signed-in account rather than the request body:
    _injected_by_user is the account allowed to delete it (see can_delete), _injected_by the name
    shown under its card."""
    alert_data["_injected_by_user"] = user.get("preferred_username")
    alert_data["_injected_by"] = display_name(user)


def is_importer(raw: dict, user: dict) -> bool:
    """Whether the signed-in analyst added this alert by hand. That is the account recorded at import;
    alerts imported before accounts were recorded carry only a name, so for those it is the analyst
    whose name is exactly that one."""
    if not isinstance(raw, dict) or not raw.get("_injected_by"):
        return False
    owner = raw.get("_injected_by_user")
    return owner == user.get("preferred_username") if owner else raw.get("_injected_by") == display_name(user)


def can_delete(raw: dict, user: dict) -> tuple:
    """(allowed, reason) for deleting an alert: only alerts added by hand, and only by the analyst who
    added them (see is_importer)."""
    if not isinstance(raw, dict) or not raw.get("_injected_by"):
        return False, "Only alerts added by hand can be deleted"
    if not is_importer(raw, user):
        return False, "Only the analyst who added this alert can delete it"
    return True, ""


async def _import_alert(db: AsyncSession, raw_json, user: dict, visible_as: str = visibility.PRIVATE) -> dict:
    """
    One manual import: the same intake as SIEM alerts, without an AI scan. Accepts a Wazuh alert as
    Wazuh writes it (alerts.json) or an OpenSearch export of one; any other JSON is refused, so a
    random file never shows up as an alert. Returns the ingest result; raises HTTPException with the
    reason when the alert is not imported.
    visible_as: "private" (only the importer sees it, the default) or "public".
    """
    import uuid
    from datetime import datetime, timezone
    from app.connectors import registry
    from app.connectors.siem.wazuh import is_wazuh_alert
    from app.services import ingest

    if not isinstance(raw_json, dict):
        raise HTTPException(status_code=400, detail="The alert must be a JSON object")

    # Unwrap common envelope formats
    if isinstance(raw_json.get('_source'), dict):
        # OpenSearch / Elasticsearch document envelope (exported from Wazuh/OpenSearch Dashboards)
        alert_data = raw_json['_source']
    elif isinstance(raw_json.get('payload'), dict):
        alert_data = raw_json['payload']
    elif isinstance(raw_json.get('alert'), dict):
        alert_data = raw_json['alert']
    else:
        alert_data = raw_json
    if alert_data is not raw_json:
        # Carry over the importer metadata the interface stamps on the outer envelope
        for _k in ('_injected_by', '_injected_at'):
            if _k in raw_json:
                alert_data[_k] = raw_json[_k]

    stamp_importer(alert_data, user)

    if not is_wazuh_alert(alert_data):
        raise HTTPException(
            status_code=400,
            detail="Not a Wazuh alert: it needs a rule with an id, a level and a description, "
                   "as Wazuh writes it (alerts.json).",
        )

    # Assign a unique ID only if the JSON has none
    if not alert_data.get('id'):
        alert_data['id'] = f"manual-{uuid.uuid4().hex[:12]}"

    # Stamp with current time if no timestamp provided
    if not alert_data.get('timestamp') and not alert_data.get('@timestamp'):
        alert_data['timestamp'] = datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')

    connector = registry.SIEM['wazuh']
    try:
        result = await ingest.ingest(db, connector, alert_data, trigger_scan=False, origin="manual",
                                     visibility=visible_as, owner=user.get("preferred_username"))
    except ValueError as e:
        raise HTTPException(status_code=422, detail=f"Could not parse alert: {e}")
    if result.get("status") != "success":
        message = result.get("message", "Alert not accepted")
        if result.get("visibility") == visibility.PRIVATE and result.get("owner") != user.get("preferred_username"):
            # It exists, but this analyst cannot see it: say why it does not show up
            message = "Already imported by another analyst, who kept it private"
        raise HTTPException(status_code=409, detail=message)
    return result


@router.post("/manual-upload")
async def manual_alert_upload(request: Request, visibility_choice: Optional[str] = Query(None, alias="visibility"),
                              db: AsyncSession = Depends(get_db), user: dict = Depends(get_current_user)):
    """Manually inject one Wazuh alert into the live stream (see _import_alert); ?visibility=public
    shares it with everyone, otherwise only the importer sees it."""
    try:
        raw_json = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON body")
    result = await _import_alert(db, raw_json, user, visibility.normalize(visibility_choice))
    return {"status": "ok", "alert_id": result["alert_id"], "alert": result["alert"], "message": "Alert injected into live stream"}


@router.post("/manual-upload/bulk")
async def manual_alert_upload_bulk(request: Request, db: AsyncSession = Depends(get_db), user: dict = Depends(get_current_user)):
    """
    Inject several Wazuh alerts at once: {"alerts": [...], "visibility": "private" | "public"}, at most
    MAX_BULK_IMPORT per request; private (only the importer sees them) unless "public" is asked.
    Each alert is checked and imported on its own; the answer lists the imported alerts and, for the
    others, their position in the list and why they were skipped.
    """
    import logging
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON body")
    alerts = body.get("alerts") if isinstance(body, dict) else None
    if not isinstance(alerts, list) or not alerts:
        raise HTTPException(status_code=400, detail='Send {"alerts": [...]} with at least one alert')
    if len(alerts) > MAX_BULK_IMPORT:
        raise HTTPException(status_code=413, detail=f"At most {MAX_BULK_IMPORT} alerts per request")
    visible_as = visibility.normalize(body.get("visibility"))

    imported, skipped = [], []
    for index, item in enumerate(alerts):
        try:
            result = await _import_alert(db, item, user, visible_as)
            imported.append(result["alert"])
        except HTTPException as e:
            skipped.append({"index": index, "reason": str(e.detail)})
        except Exception as e:  # one broken alert must not stop the others
            await db.rollback()
            logging.getLogger(__name__).warning(f"[Import] Alert {index} failed: {e}")
            skipped.append({"index": index, "reason": "Could not import this alert"})
    return {"imported": imported, "skipped": skipped}


MAX_VISIBILITY_CHANGE = 2000  # alerts per request


class VisibilityBody(BaseModel):
    visibility: str
    alert_ids: List[str] = []


async def _set_visibility(db: AsyncSession, alert, target: str, user: dict) -> bool:
    """Share an import with everyone or keep it to its importer; True when it changed. Only the
    analyst who imported it may (see is_importer). Every connected interface is told
    (alert_visibility): the others add it when it is shared, drop it when it is made private."""
    from app.core import socket as live

    if not is_importer(alert.raw_data, user):
        raise HTTPException(status_code=403, detail="Only the analyst who imported this alert can change who sees it")
    if (alert.visibility or visibility.PUBLIC) == target:
        return False
    alert.visibility = target
    alert.owner = alert.owner or user.get("preferred_username")
    await db.commit()
    if target == visibility.PUBLIC:
        await live.publish_alert(alert)
    else:
        await live.withdraw_alert(alert)
    return True


@router.post("/visibility")
async def set_alerts_visibility(body: VisibilityBody, db: AsyncSession = Depends(get_db), user: dict = Depends(get_current_user)):
    """Change who sees several of your imports at once: {"alert_ids": [...], "visibility": "public" | "private"}.
    Each alert is handled on its own; the answer lists the changed ones and why others were skipped."""
    from sqlalchemy import select
    from app.models.alert import AlertModel

    target = visibility.normalize(body.visibility, default="")
    if not target:
        raise HTTPException(status_code=400, detail='visibility must be "public" or "private"')
    if len(body.alert_ids) > MAX_VISIBILITY_CHANGE:
        raise HTTPException(status_code=413, detail=f"At most {MAX_VISIBILITY_CHANGE} alerts per request")
    rows = (await db.execute(select(AlertModel).where(AlertModel.wazuh_id.in_(body.alert_ids)))).scalars().all()
    found = {a.wazuh_id: a for a in rows if visibility.can_see(a.wazuh_id, user.get("preferred_username"))}
    changed, skipped = [], []
    for alert_id in dict.fromkeys(body.alert_ids):
        alert = found.get(alert_id)
        if alert is None:
            skipped.append({"alert_id": alert_id, "reason": "Alert not found"})
            continue
        try:
            if await _set_visibility(db, alert, target, user):
                changed.append(alert_id)
        except HTTPException as e:
            skipped.append({"alert_id": alert_id, "reason": str(e.detail)})
    return {"visibility": target, "changed": changed, "skipped": skipped}


@router.patch("/{alert_id:path}/visibility")
async def set_alert_visibility(alert_id: str, body: VisibilityBody, db: AsyncSession = Depends(get_db), user: dict = Depends(get_current_user)):
    """Share one of your imports with everyone ({"visibility": "public"}) or keep it to yourself ("private")."""
    from sqlalchemy import select
    from app.models.alert import AlertModel

    target = visibility.normalize(body.visibility, default="")
    if not target:
        raise HTTPException(status_code=400, detail='visibility must be "public" or "private"')
    alert = (await db.execute(select(AlertModel).where(AlertModel.wazuh_id == alert_id))).scalar_one_or_none()
    if alert is None or not visibility.can_see(alert_id, user.get("preferred_username")):
        raise HTTPException(status_code=404, detail="Alert not found")
    changed = await _set_visibility(db, alert, target, user)
    return {"alert_id": alert_id, "visibility": target, "changed": changed}


@router.delete("/{alert_id:path}")
async def delete_alert(alert_id: str, db: AsyncSession = Depends(get_db), user: dict = Depends(get_current_user)):
    """Delete an alert added by hand, for everyone, if the signed-in analyst added it (see can_delete).
    An AI analysis running on it is stopped first; every connected interface drops it (alert_deleted)."""
    from sqlalchemy import select
    from app.models.alert import AlertModel
    from app.core import socket as live

    result = await db.execute(select(AlertModel).where(AlertModel.wazuh_id == alert_id))
    alert = result.scalar_one_or_none()
    if alert is None or not visibility.can_see(alert_id, user.get("preferred_username")):
        raise HTTPException(status_code=404, detail="Alert not found")
    allowed, reason = can_delete(alert.raw_data, user)
    if not allowed:
        raise HTTPException(status_code=403, detail=reason)

    task = live.active_scans.pop(alert_id, None)
    live.scan_runs.pop(alert_id, None)
    if task:
        task.cancel()
    await db.delete(alert)
    await db.commit()
    # A private alert's deletion goes to its owner only, like everything else about it
    await live.sio.emit("alert_deleted", {"alert_id": alert_id, "by": display_name(user)})
    visibility.forget(alert_id)
    return {"status": "deleted", "alert_id": alert_id}
