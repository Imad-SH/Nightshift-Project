"""Whether an escalation's case is still open, as TheHive 5 and Flowintel report it. The answers
below are the ones those APIs give (TheHive 5.3 alert/case "stage", Flowintel case "completed")."""
import asyncio

import httpx
import pytest

from app.connectors import registry
from app.services import case_status

THEHIVE = registry.SOAR["thehive"]
FLOWINTEL = registry.SOAR["flowintel"]
TH_CONFIG = {"thehive_url": "https://thehive.local", "thehive_api_key": "key", "thehive_verify_tls": False}
FI_CONFIG = {"flowintel_url": "https://flowintel.local", "flowintel_api_key": "key", "flowintel_verify_tls": False}
NOT_FOUND = {"type": "NotFoundError", "message": "Alert not found"}


@pytest.fixture
def soar(monkeypatch):
    """Answer the connectors' requests from a {path: (status, json)} table; requested paths are recorded."""
    routes, asked = {}, []
    real_client = httpx.AsyncClient

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.path)
        if request.url.path not in routes:
            raise httpx.ConnectError("unreachable", request=request)
        status, body = routes[request.url.path]
        return httpx.Response(status, json=body) if body is not None else httpx.Response(status)

    def client(*args, **kwargs):
        kwargs.pop("verify", None)
        return real_client(*args, transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    return routes, asked


def _status(connector, case_id, config):
    return asyncio.run(connector.case_status(case_id, config))


@pytest.mark.parametrize("stage", ["New", "InProgress"])
def test_thehive_alert_being_worked_on_is_open(soar, stage):
    routes, _ = soar
    routes["/api/v1/alert/~1"] = (200, {"_id": "~1", "stage": stage, "status": stage, "caseId": None})
    assert _status(THEHIVE, "~1", TH_CONFIG) == "open"


def test_thehive_closed_alert_is_closed(soar):
    routes, _ = soar
    # Statuses are custom labels in TheHive 5; the stage is what counts
    routes["/api/v1/alert/~1"] = (200, {"_id": "~1", "stage": "Closed", "status": "FalsePositive"})
    assert _status(THEHIVE, "~1", TH_CONFIG) == "closed"


@pytest.mark.parametrize("case_stage, expected", [("New", "open"), ("InProgress", "open"), ("Closed", "closed")])
def test_thehive_imported_alert_follows_its_case(soar, case_stage, expected):
    routes, asked = soar
    routes["/api/v1/alert/~1"] = (200, {"_id": "~1", "stage": "Imported", "status": "Imported", "caseId": "~9"})
    routes["/api/v1/case/~9"] = (200, {"_id": "~9", "stage": case_stage, "status": "TruePositive"})
    assert _status(THEHIVE, "~1", TH_CONFIG) == expected
    assert asked == ["/api/v1/alert/~1", "/api/v1/case/~9"]


def test_thehive_deleted_alert_or_case_is_closed(soar):
    routes, _ = soar
    routes["/api/v1/alert/~1"] = (404, NOT_FOUND)
    assert _status(THEHIVE, "~1", TH_CONFIG) == "closed"
    routes["/api/v1/alert/~2"] = (200, {"_id": "~2", "stage": "Imported", "caseId": "~9"})
    routes["/api/v1/case/~9"] = (404, {"type": "NotFoundError", "message": "Case not found"})
    assert _status(THEHIVE, "~2", TH_CONFIG) == "closed"


def test_thehive_unclear_answers_keep_the_last_status(soar):
    routes, _ = soar
    routes["/api/v1/alert/~1"] = (404, None)          # a wrong URL, not TheHive saying "not found"
    routes["/api/v1/alert/~2"] = (500, {"message": "boom"})
    assert _status(THEHIVE, "~1", TH_CONFIG) is None
    assert _status(THEHIVE, "~2", TH_CONFIG) is None
    assert _status(THEHIVE, "~3", TH_CONFIG) is None   # unreachable
    assert _status(THEHIVE, "~1", {}) is None          # not configured


def test_flowintel_completed_case_is_closed(soar):
    routes, asked = soar
    routes["/api/case/7"] = (200, {"id": 7, "title": "x", "completed": False, "status_id": 1})
    routes["/api/case/8"] = (200, {"id": 8, "title": "y", "completed": True, "status_id": 3})
    routes["/api/case/9"] = (404, {"message": "Case not found"})
    assert _status(FLOWINTEL, "7", FI_CONFIG) == "open"
    assert _status(FLOWINTEL, "8", FI_CONFIG) == "closed"
    assert _status(FLOWINTEL, "9", FI_CONFIG) == "closed"
    assert asked == ["/api/case/7", "/api/case/8", "/api/case/9"]


def test_flowintel_unclear_answers_keep_the_last_status(soar):
    routes, _ = soar
    routes["/api/case/7"] = (404, None)
    routes["/api/case/8"] = (403, {"message": "Permission denied"})
    assert _status(FLOWINTEL, "7", FI_CONFIG) is None
    assert _status(FLOWINTEL, "8", FI_CONFIG) is None
    assert _status(FLOWINTEL, "10", FI_CONFIG) is None


def test_only_thehive_and_flowintel_are_followed():
    assert sorted(case_status.tracked_systems()) == ["flowintel", "thehive"]
