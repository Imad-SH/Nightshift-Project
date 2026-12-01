"""Private imports: only their importer sees them, on the live channel too, and only the importer can
change that. SIEM alerts are always public."""
import asyncio

import pytest
import socketio
from sqlalchemy.dialects import postgresql

from app.api.endpoints.alerts import is_importer
from app.core import socket as socket_module
from app.core import visibility

HASSAN = {"preferred_username": "hassan.belghiti", "name": "Hassan Belghiti"}
SARA = {"preferred_username": "sara.test", "name": "Sara Test"}


@pytest.fixture(autouse=True)
def no_private_alerts(monkeypatch):
    monkeypatch.setattr(visibility, "_private", {})


def test_imports_are_private_unless_public_is_asked():
    assert visibility.normalize(None) == "private"
    assert visibility.normalize("") == "private"
    assert visibility.normalize("PUBLIC ") == "public"
    assert visibility.normalize("everyone") == "private"
    assert visibility.normalize("nonsense", default="") == ""


def test_only_the_owner_can_see_a_private_alert():
    visibility.remember("a1", "private", "hassan.belghiti")
    assert visibility.can_see("a1", "hassan.belghiti")
    assert not visibility.can_see("a1", "sara.test")
    assert not visibility.can_see("a1", None)
    # Public and unknown alerts are visible to everyone
    assert visibility.can_see("siem-1", "sara.test")
    visibility.remember("a1", "public", "hassan.belghiti")
    assert visibility.can_see("a1", "sara.test")
    visibility.remember("a2", "private", "hassan.belghiti")
    visibility.forget("a2")
    assert visibility.private_owner("a2") is None


def _sql(condition) -> str:
    return str(condition.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}))


def test_queries_return_public_alerts_and_the_viewers_own():
    assert _sql(visibility.visible_to("sara.test")) == "alerts_v2.visibility != 'private' OR alerts_v2.owner = 'sara.test'"
    # Without a viewer, nobody's private alerts
    assert _sql(visibility.visible_to(None)) == "alerts_v2.visibility != 'private'"


@pytest.fixture
def emitted(monkeypatch):
    """What the Socket.IO server was asked to send, with its room."""
    sent = []

    async def fake_emit(self, event, data=None, to=None, room=None, **kwargs):
        sent.append((event, room))

    monkeypatch.setattr(socketio.AsyncServer, "emit", fake_emit)
    return sent


def test_live_events_about_a_private_alert_reach_its_owner_only(emitted):
    visibility.remember("a1", "private", "hassan.belghiti")
    sio = socket_module.sio
    asyncio.run(sio.emit("agent_update", {"alert_id": "a1", "log": "..."}))
    asyncio.run(sio.emit("new_alert", {"id": "a1", "title": "x"}))
    asyncio.run(sio.emit("case_status", {"alert_id": "a1", "case_status": "closed"}))
    assert emitted == [("agent_update", "user:hassan.belghiti"), ("new_alert", "user:hassan.belghiti"),
                       ("case_status", "user:hassan.belghiti")]


def test_other_events_are_unchanged(emitted):
    visibility.remember("a1", "private", "hassan.belghiti")
    sio = socket_module.sio
    asyncio.run(sio.emit("agent_update", {"alert_id": "siem-1"}))   # public alert: everyone
    asyncio.run(sio.emit("presence", {"users": []}))                # not about an alert
    asyncio.run(sio.emit("agent_update", {"alert_id": "a1"}, room="sid-1"))  # already addressed
    # Everyone must hear that an alert stopped being shared, to drop it
    asyncio.run(sio.emit("alert_visibility", {"alert_id": "a1", "visibility": "private"}))
    assert emitted == [("agent_update", None), ("presence", None), ("agent_update", "sid-1"),
                       ("alert_visibility", None)]


def test_withdrawing_an_alert_sends_no_content(emitted, monkeypatch):
    payloads = []

    async def capture(self, event, data=None, to=None, room=None, **kwargs):
        payloads.append((event, data, room))

    monkeypatch.setattr(socketio.AsyncServer, "emit", capture)

    class Alert:
        wazuh_id, owner = "a1", "hassan.belghiti"

    asyncio.run(socket_module.withdraw_alert(Alert()))
    assert payloads == [("alert_visibility", {"alert_id": "a1", "visibility": "private", "owner": "hassan.belghiti"}, None)]
    assert visibility.private_owner("a1") == "hassan.belghiti"


def test_only_the_importer_changes_who_sees_an_import():
    raw = {"_injected_by": "Hassan Belghiti", "_injected_by_user": "hassan.belghiti"}
    assert is_importer(raw, HASSAN)
    assert not is_importer(raw, SARA)
    # SIEM alerts were not imported by anyone
    assert not is_importer({"rule": {"id": "5712"}}, HASSAN)
    assert not is_importer(None, HASSAN)
    # Imported before accounts were recorded: the exact name stamped then
    assert is_importer({"_injected_by": "Hassan Belghiti"}, HASSAN)
    assert not is_importer({"_injected_by": "Hassan Belghiti"}, SARA)


@pytest.fixture
def sessions(monkeypatch):
    by_sid = {"sid-sara": {"username": "sara.test", "name": "Sara Test"}}

    async def fake_get_session(sid):
        return by_sid[sid]

    monkeypatch.setattr(socket_module.sio, "get_session", fake_get_session)


def test_nobody_else_can_scan_a_private_alert(sessions, monkeypatch):
    started = []

    async def fake_trigger(alert_id, alert_data, started_by=None):
        started.append(alert_id)

    monkeypatch.setattr(socket_module, "trigger_ai_scan", fake_trigger)
    visibility.remember("a1", "private", "hassan.belghiti")
    reply = asyncio.run(socket_module.handle_initiate_scan("sid-sara", {"alert_id": "a1"}))
    assert reply == {"status": "not_found"} and started == []
