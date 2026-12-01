"""
Who is connected and which alert each analyst has open (Shared Sessions).

Kept in memory, one entry per Socket.IO connection: it describes the present moment only, so
nothing is saved and a restart starts empty (every client reports itself again on reconnect).
An analyst with several tabs open is listed once.

Each analyst also picks a status (and an optional message). It belongs to the analyst, not to a
tab, and outlives their connections; after a server restart, their browser restores it.
"""
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

# Longest alert id accepted from a client (ids are Wazuh ids or generated ones, well under this)
MAX_ALERT_ID = 200
# The statuses an analyst can choose ("away" is never chosen: the UI shows it when an available
# analyst is idle), and the longest status message
STATUSES = ("available", "incident", "break", "off_shift")
MAX_MESSAGE = 120

_sessions: Dict[str, Dict[str, Any]] = {}
_statuses: Dict[str, Dict[str, Any]] = {}   # username -> {"status", "message", "at"}


def _clean_status(data: Dict[str, Any], current: Dict[str, Any]) -> Dict[str, Any]:
    """The status and message in a client's report, falling back to the current ones."""
    status = data.get("status", current["status"])
    if status not in STATUSES:
        status = current["status"]
    message = data.get("message", current["message"])
    message = " ".join(message.split())[:MAX_MESSAGE] if isinstance(message, str) else current["message"]
    return {"status": status, "message": message}


def display_name(claims: Dict[str, Any]) -> str:
    """The name shown to colleagues, as the UI shows it: full name, first name, then username."""
    for key in ("name", "given_name", "preferred_username"):
        value = claims.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return "Unknown"


def join(sid: str, username: Optional[str], name: str) -> None:
    _sessions[sid] = {
        "username": username or name,
        "name": name,
        "viewing": None,
        "idle": False,
        "since": datetime.now(timezone.utc).isoformat(),
    }


def leave(sid: str) -> bool:
    return _sessions.pop(sid, None) is not None


def update(sid: str, data: Any) -> bool:
    """Apply a client's report. True when something changed.

    viewing: alert id or null; idle: bool; status / message: the analyst's choice;
    saved: {status, message} kept by the browser, used only when the server has none (after a restart).
    """
    session = _sessions.get(sid)
    if session is None or not isinstance(data, dict):
        return False
    changed = False
    username = session["username"]
    current = _statuses.get(username) or {"status": "available", "message": ""}
    if "status" in data or "message" in data:
        chosen = _clean_status(data, current)
        if chosen["status"] != current["status"] or chosen["message"] != current["message"]:
            _statuses[username] = {**chosen, "at": datetime.now(timezone.utc).isoformat()}
            changed = True
    elif isinstance(data.get("saved"), dict) and username not in _statuses:
        _statuses[username] = {**_clean_status(data["saved"], current), "at": datetime.now(timezone.utc).isoformat()}
        changed = True
    if "viewing" in data:
        viewing = data.get("viewing")
        viewing = viewing if isinstance(viewing, str) and 0 < len(viewing) <= MAX_ALERT_ID else None
        if session["viewing"] != viewing:
            session["viewing"] = viewing
            changed = True
    if "idle" in data:
        idle = bool(data.get("idle"))
        if session["idle"] != idle:
            session["idle"] = idle
            changed = True
    return changed


def snapshot() -> List[Dict[str, Any]]:
    """Everyone connected, one entry per analyst: the alerts open in any of their tabs, and
    idle only when every tab is idle."""
    users: Dict[str, Dict[str, Any]] = {}
    for session in _sessions.values():
        user = users.get(session["username"])
        if user is None:
            chosen = _statuses.get(session["username"]) or {}
            user = users[session["username"]] = {
                "username": session["username"],
                "name": session["name"],
                "viewing": [],
                "idle": True,
                "since": session["since"],
                "status": chosen.get("status", "available"),
                "message": chosen.get("message", ""),
            }
        if session["viewing"] and session["viewing"] not in user["viewing"]:
            user["viewing"].append(session["viewing"])
        user["idle"] = user["idle"] and session["idle"]
        user["since"] = min(user["since"], session["since"])
    return sorted(users.values(), key=lambda u: u["name"].lower())


def reset() -> None:
    """Forget every connection and status (tests)."""
    _sessions.clear()
    _statuses.clear()
