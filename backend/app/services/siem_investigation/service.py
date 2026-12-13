"""
Entry point for Agent 2's SIEM investigation: whether it runs (LLM Settings), which SIEM it searches
(the first connector that can, starting with the alert's own SIEM), and its budget.
"""
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from app.core.config import settings

MODE_EVERY_SCAN = "every_scan"
MODE_ON_DEMAND = "on_demand"
MODE_OFF = "off"
MODES = (MODE_EVERY_SCAN, MODE_ON_DEMAND, MODE_OFF)

DEFAULTS = {
    "siem_investigation_mode": MODE_EVERY_SCAN,
    "siem_investigation_lookback_days": 30,
    "siem_investigation_max_searches": 16,
    "siem_investigation_time_budget": 90,
}
LIMITS = {
    "siem_investigation_lookback_days": (1, 90),
    "siem_investigation_max_searches": (3, 30),
    "siem_investigation_time_budget": (30, 150),
}


def options() -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, default in DEFAULTS.items():
        value = getattr(settings, key, None)
        if key in LIMITS:
            try:
                value = int(value)
            except (TypeError, ValueError):
                value = default
            lo, hi = LIMITS[key]
            value = max(lo, min(hi, value))
        elif value not in MODES:
            value = default
        out[key] = value
    return out


def agent2_timeout() -> int:
    """Agent 2's overall time limit in the scan: room for the SIEM budget, the CTI lookups and margin."""
    return max(120, int(options()["siem_investigation_time_budget"]) + 45)


def searchable(source_system: Optional[str] = None) -> Optional[Tuple[Any, Dict[str, Any]]]:
    """(connector, config) of a SIEM Nightshift can search: the alert's own first."""
    from app.connectors import registry
    from app.services.integrations import config_for
    preferred = "wazuh" if source_system in (None, "", "manual", "test") else source_system
    ordered = [registry.SIEM.get(preferred)] + [c for cid, c in registry.SIEM.items() if cid != preferred]
    for connector in ordered:
        if connector is None:
            continue
        config = config_for(connector)
        try:
            if connector.can_search(config):
                return connector, config
        except Exception:
            continue
    return None


def _llms() -> List[Tuple[Any, str]]:
    """(client, model name) for each model to try, in order (see planner.model_chain)."""
    from app.services.siem_investigation import planner
    if settings.ai_architecture != "LOCAL" and not settings.nebius_api_key:
        return []
    out = []
    for model in planner.model_chain():
        try:
            out.append(planner.make_llm(model))
        except Exception:
            continue
    return out


async def investigate(alert_id: str, raw: Dict[str, Any], observables: Optional[Dict[str, List[str]]] = None,
                      source_system: Optional[str] = None, emit: Optional[Callable[[str], Awaitable[None]]] = None,
                      force: bool = False) -> Dict[str, Any]:
    """The investigation report (see investigator.py), or {"status", "message"} when it does not run."""
    opts = options()
    mode = opts["siem_investigation_mode"]
    if mode == MODE_OFF and not force:
        return {"status": "disabled", "message": "The SIEM investigation is turned off in LLM Settings."}
    if mode == MODE_ON_DEMAND and not force:
        return {"status": "on_demand", "message": "The SIEM investigation runs when an analyst asks for it on the alert."}
    found = searchable(source_system)
    if found is None:
        return {"status": "unavailable",
                "message": "No SIEM search connection: add the Wazuh indexer under Integrations to let Agent 2 "
                           "search what happened around alerts."}
    connector, config = found

    from app.services.siem_investigation.investigator import SiemInvestigation

    async def search(query):
        return await connector.search(query, config)

    investigation = SiemInvestigation(
        search=search, siem_name=connector.name, emit=emit, llms=_llms(),
        lookback_days=opts["siem_investigation_lookback_days"],
        max_searches=opts["siem_investigation_max_searches"],
        time_budget=opts["siem_investigation_time_budget"],
    )
    return await investigation.run(raw, observables, alert_id)
