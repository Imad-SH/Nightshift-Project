"""Deleting alerts: only alerts added by hand, only by the analyst who added them. The importer is
recorded from the signed-in account, never from the request body."""
from app.api.endpoints.alerts import can_delete, stamp_importer

HASSAN = {"preferred_username": "hassan.belghiti", "name": "Hassan Belghiti"}
SARA = {"preferred_username": "sara.test", "name": "Sara Test"}


def test_import_records_the_signed_in_account():
    alert = {"rule": {"id": "1"}, "_injected_by": "Someone Else", "_injected_by_user": "someone.else"}
    stamp_importer(alert, HASSAN)
    assert alert["_injected_by_user"] == "hassan.belghiti"
    assert alert["_injected_by"] == "Hassan Belghiti"


def test_the_importer_can_delete():
    raw = {"_injected_by": "Hassan Belghiti", "_injected_by_user": "hassan.belghiti"}
    assert can_delete(raw, HASSAN) == (True, "")


def test_a_colleague_cannot_delete():
    raw = {"_injected_by": "Hassan Belghiti", "_injected_by_user": "hassan.belghiti"}
    allowed, reason = can_delete(raw, SARA)
    assert not allowed and "who added" in reason


def test_same_name_other_account_cannot_delete():
    # The recorded account decides, not the display name
    raw = {"_injected_by": "Hassan Belghiti", "_injected_by_user": "hassan.belghiti"}
    impostor = {"preferred_username": "hb2", "name": "Hassan Belghiti"}
    assert can_delete(raw, impostor)[0] is False


def test_siem_alerts_cannot_be_deleted():
    allowed, reason = can_delete({"rule": {"id": "5712"}}, HASSAN)
    assert not allowed and "by hand" in reason
    assert can_delete(None, HASSAN)[0] is False


def test_older_imports_go_by_the_exact_name():
    # Imported before accounts were recorded: only the name stamped then
    raw = {"_injected_by": "Hassan Belghiti"}
    assert can_delete(raw, HASSAN)[0] is True
    assert can_delete(raw, SARA)[0] is False
    assert can_delete({"_injected_by": "hassan belghiti"}, HASSAN)[0] is False
