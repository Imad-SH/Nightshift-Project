"""Escalation records who sent the alert to the SOAR (an analyst, or "System" for the automatic
escalation) and opens its case status. The SOAR and the database are stand-ins here."""
import asyncio
from types import SimpleNamespace

import pytest
import socketio

from app.connectors.base import EscalationRequest, EscalationResult, SoarConnector
from app.services import integrations


class FakeSoar(SoarConnector):
    id = "thehive"
    name = "TheHive"
    fields = []

    async def escalate(self, request, config):
        return EscalationResult("~42", "https://thehive.local/alerts/~42/details", "Alert created in TheHive")


class FakeDb:
    def __init__(self, alert):
        self.alert, self.commits = alert, 0

    async def execute(self, query):
        return SimpleNamespace(scalar_one_or_none=lambda: self.alert)

    async def commit(self):
        self.commits += 1


def _alert(**fields):
    base = dict(wazuh_id="a1", case_system=None, case_id=None, case_url=None, thehive_id=None, flowintel_id=None,
                escalated_by=None, escalated_by_user=None, escalated_at=None, case_status=None, case_checked_at=None)
    return SimpleNamespace(**{**base, **fields})


@pytest.fixture
def sent(monkeypatch):
    events = []

    async def fake_emit(self, event, data=None, to=None, room=None, **kwargs):
        events.append((event, data))

    monkeypatch.setattr(socketio.AsyncServer, "emit", fake_emit)
    return events


def _escalate(alert, by):
    request = EscalationRequest(alert_id="a1", title="t", source="host", score=10, node_results={}, is_ai_analyzed=False)
    db = FakeDb(alert)
    asyncio.run(integrations.escalate(db, request, FakeSoar(), by=by))
    return db


def test_an_analyst_escalation_records_the_analyst(sent):
    alert = _alert()
    db = _escalate(alert, {"username": "sara.test", "name": "Sara Test"})
    assert (alert.escalated_by, alert.escalated_by_user) == ("Sara Test", "sara.test")
    assert alert.escalated_at is not None and alert.case_status == "open" and db.commits == 1
    event, data = sent[-1]
    assert event == "agent_update" and data["escalated_by"] == "Sara Test" and data["case_status"] == "open"
    assert data["case_id"] == "~42"


def test_the_automatic_escalation_is_the_system(sent):
    alert = _alert()
    _escalate(alert, None)
    assert (alert.escalated_by, alert.escalated_by_user) == ("System", None)


def test_escalating_again_reopens_the_case(sent):
    # A forced re-escalation creates a new case: open, checked afresh
    alert = _alert(case_status="closed", case_checked_at="earlier")
    _escalate(alert, {"username": "imad", "name": "Imad"})
    assert alert.case_status == "open" and alert.case_checked_at is None
