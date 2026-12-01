import asyncio

import pytest

from app.core import presence
from app.core import socket as socket_module


@pytest.fixture(autouse=True)
def empty_presence():
    presence.reset()
    yield
    presence.reset()


def test_display_name_prefers_full_name():
    assert presence.display_name({"name": "Sara Ali", "given_name": "Sara", "preferred_username": "sara"}) == "Sara Ali"
    assert presence.display_name({"given_name": "Sara", "preferred_username": "sara"}) == "Sara"
    assert presence.display_name({"name": "  ", "preferred_username": "sara"}) == "sara"
    assert presence.display_name({}) == "Unknown"


def test_one_entry_per_analyst_across_tabs():
    presence.join("tab-1", "sara", "Sara Ali")
    presence.join("tab-2", "sara", "Sara Ali")
    presence.join("tab-3", "imad", "Imad")
    assert presence.update("tab-1", {"viewing": "alert-1"})
    assert presence.update("tab-2", {"viewing": "alert-2"})
    users = {u["username"]: u for u in presence.snapshot()}
    assert set(users) == {"sara", "imad"}
    assert users["sara"]["viewing"] == ["alert-1", "alert-2"]
    assert users["imad"]["viewing"] == []


def test_idle_only_when_every_tab_is_idle():
    presence.join("tab-1", "sara", "Sara")
    presence.join("tab-2", "sara", "Sara")
    presence.update("tab-1", {"idle": True})
    assert presence.snapshot()[0]["idle"] is False
    presence.update("tab-2", {"idle": True})
    assert presence.snapshot()[0]["idle"] is True


def test_update_reports_changes_only_and_rejects_bad_ids():
    presence.join("tab-1", "sara", "Sara")
    assert presence.update("tab-1", {"viewing": "alert-1"}) is True
    assert presence.update("tab-1", {"viewing": "alert-1"}) is False
    assert presence.update("tab-1", {"viewing": "x" * 500}) is True  # too long: treated as nothing open
    assert presence.snapshot()[0]["viewing"] == []
    assert presence.update("tab-1", {"viewing": 42}) is False
    assert presence.update("unknown-tab", {"viewing": "alert-1"}) is False
    assert presence.update("tab-1", "not a dict") is False


def test_leaving_removes_the_connection():
    presence.join("tab-1", "sara", "Sara")
    assert presence.leave("tab-1") is True
    assert presence.leave("tab-1") is False
    assert presence.snapshot() == []


def test_status_defaults_to_available():
    presence.join("tab-1", "sara", "Sara")
    user = presence.snapshot()[0]
    assert user["status"] == "available" and user["message"] == ""


def test_status_belongs_to_the_analyst_and_outlives_connections():
    presence.join("tab-1", "sara", "Sara")
    presence.join("tab-2", "sara", "Sara")
    assert presence.update("tab-1", {"status": "incident", "message": "  Phishing   campaign "})
    user = presence.snapshot()[0]
    assert user["status"] == "incident" and user["message"] == "Phishing campaign"
    presence.leave("tab-1")
    presence.leave("tab-2")
    presence.join("tab-3", "sara", "Sara")
    assert presence.snapshot()[0]["status"] == "incident"


def test_status_input_is_checked():
    presence.join("tab-1", "sara", "Sara")
    assert presence.update("tab-1", {"status": "on_fire"}) is False  # unknown: ignored
    assert presence.update("tab-1", {"message": "x" * 500}) is True
    assert len(presence.snapshot()[0]["message"]) == presence.MAX_MESSAGE
    assert presence.update("tab-1", {"message": ""}) is True  # cleared
    assert presence.snapshot()[0]["message"] == ""


def test_saved_status_only_restores_after_a_restart():
    presence.join("tab-1", "sara", "Sara")
    # The server has none (it restarted): the browser's saved status is used
    assert presence.update("tab-1", {"saved": {"status": "break", "message": "Lunch"}})
    assert presence.snapshot()[0]["status"] == "break"
    # The server has one: an older saved copy from another tab does not overwrite it
    presence.update("tab-1", {"status": "incident"})
    presence.join("tab-2", "sara", "Sara")
    assert presence.update("tab-2", {"saved": {"status": "available"}}) is False
    assert presence.snapshot()[0]["status"] == "incident"


# --- Starting a scan someone else is running -------------------------------------------------

@pytest.fixture
def scan_env(monkeypatch):
    """No real pipeline: records the scans that would start."""
    started = []

    async def fake_trigger(alert_id, alert_data, started_by=None):
        started.append((alert_id, started_by))
        socket_module.scan_runs[alert_id] = socket_module._scan_run(started_by)

    sessions = {"sid-sara": {"username": "sara", "name": "Sara"}, "sid-imad": {"username": "imad", "name": "Imad"}}

    async def fake_get_session(sid):
        return sessions[sid]

    monkeypatch.setattr(socket_module, "trigger_ai_scan", fake_trigger)
    monkeypatch.setattr(socket_module.sio, "get_session", fake_get_session)
    monkeypatch.setattr(socket_module, "active_scans", {})
    monkeypatch.setattr(socket_module, "scan_runs", {})
    return started


def _running(alert_id, by):
    socket_module.active_scans[alert_id] = object()
    socket_module.scan_runs[alert_id] = socket_module._scan_run({"username": by, "name": by.title()} if by else None)


def test_scan_starts_when_nothing_is_running(scan_env):
    reply = asyncio.run(socket_module.handle_initiate_scan("sid-imad", {"alert_id": "a1"}))
    assert reply["status"] == "started"
    assert reply["run"]["by"] == "imad" and reply["run"]["auto"] is False
    assert scan_env == [("a1", {"username": "imad", "name": "Imad"})]


def test_colleagues_running_scan_is_not_restarted_without_confirmation(scan_env):
    _running("a1", "sara")
    reply = asyncio.run(socket_module.handle_initiate_scan("sid-imad", {"alert_id": "a1"}))
    assert reply["status"] == "busy"
    assert reply["run"]["name"] == "Sara"
    assert scan_env == []
    reply = asyncio.run(socket_module.handle_initiate_scan("sid-imad", {"alert_id": "a1", "force": True}))
    assert reply["status"] == "started"
    assert len(scan_env) == 1


def test_automatic_scan_also_needs_confirmation(scan_env):
    _running("a1", None)
    reply = asyncio.run(socket_module.handle_initiate_scan("sid-imad", {"alert_id": "a1"}))
    assert reply["status"] == "busy" and reply["run"]["auto"] is True


def test_restarting_your_own_scan_needs_no_confirmation(scan_env):
    _running("a1", "imad")
    reply = asyncio.run(socket_module.handle_initiate_scan("sid-imad", {"alert_id": "a1"}))
    assert reply["status"] == "started"
