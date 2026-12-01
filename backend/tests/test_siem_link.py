"""The Open in Wazuh link: that exact alert in the Wazuh dashboard's Discover, filtered on its Wazuh id
around the time in the id; only for alerts Wazuh has, once the dashboard address is set."""
from datetime import datetime, timezone
from types import SimpleNamespace
from urllib.parse import unquote

from app.connectors import registry
from app.services import integrations

WAZUH = registry.SIEM["wazuh"]
CONFIG = {"wazuh_dashboard_url": "https://wazuh.example.local/"}
WHEN = datetime(2026, 11, 2, 10, 30, tzinfo=timezone.utc)

# An Azure AD alert as the Wazuh dashboard gives it (search hit envelope included)
DOC = {"_index": "wazuh-alerts-4.x-2026.11.03", "_id": "avjroaEBTP1YVKP9UmQW",
       "_source": {"id": "1793717913.72437971", "timestamp": "2026-11-03T14:58:33.584+0000",
                   "rule": {"id": "900213", "level": 7}, "agent": {"id": "000", "name": "ip-10-20-28-211"}}}

ID_FILTER = ("(meta:(alias:!n,disabled:!f,index:'wazuh-alerts-*',key:id,negate:!f,params:(query:'1793717913.72437971'),"
             "type:phrase),query:(match_phrase:(id:'1793717913.72437971')),'$state':(store:globalState))")
# 1793717913 is the Unix time in the id: 2026-11-03 14:58:33 UTC, an hour either side
GLOBAL = (f"_g=(filters:!({ID_FILTER}),refreshInterval:(pause:!t,value:0),"
          "time:(from:'2026-11-03T13:58:33.000Z',to:'2026-11-03T15:58:33.000Z'))")


def test_link_filters_on_the_alerts_id():
    # Wazuh 4.8 or later (the default): the new Discover, with the filter and the time in _g, the
    # state it reads from a link (checked on a 4.8.2 dashboard)
    link = WAZUH.alert_link(DOC, WHEN, CONFIG)
    assert link.startswith("https://wazuh.example.local/app/data-explorer/discover#?_a=")
    state = unquote(link)
    assert "_a=(discover:(columns:!(_source),isDirty:!f,sort:!()),metadata:(indexPattern:'wazuh-alerts-*',view:discover))" in state
    assert GLOBAL in state
    # Only the id: no other filter, and no search (that dashboard ignores one given in a link)
    assert state.count("(meta:") == 1 and "_q=" not in state and "kuery" not in state


def test_classic_discover_for_wazuh_4_7_and_earlier():
    link = WAZUH.alert_link(DOC, WHEN, {**CONFIG, "wazuh_dashboard_version": "4.7-"})
    assert link.startswith("https://wazuh.example.local/app/discover#/?_g=")
    state = unquote(link)
    assert GLOBAL in state and state.endswith("&_a=(index:'wazuh-alerts-*')")


def test_link_is_encoded_like_the_dashboards_own():
    link = WAZUH.alert_link(DOC, WHEN, CONFIG)
    # No raw spaces, double quotes or extra hashes in the state
    assert '"' not in link and " " not in link and link.count("#") == 1


def test_no_link_when_it_cannot_find_the_alert():
    assert WAZUH.alert_link(DOC, WHEN, {}) is None                                                   # no dashboard address
    assert WAZUH.alert_link({"_source": {**DOC["_source"], "id": "manual-4f2a9c1e0b77"}}, WHEN, CONFIG) is None  # Wazuh never had it
    assert WAZUH.alert_link({}, WHEN, CONFIG) is None


def test_the_id_comes_from_the_alert_as_imported():
    # Nightshift stores an imported alert's id as Wazuh wrote it: the link uses that same id
    normalized = WAZUH.normalize(DOC, {})
    assert WAZUH.alert_id(normalized.native_id) == "1793717913.72437971"
    assert "1793717913.72437971" in unquote(WAZUH.alert_link(normalized.raw, WHEN, CONFIG))


def test_which_alerts_get_the_link(set_setting):
    set_setting("wazuh_dashboard_url", "https://wazuh.example.local")
    alert = lambda system: SimpleNamespace(source_system=system, raw_data=DOC["_source"], timestamp=WHEN)
    assert integrations.siem_link(alert("wazuh"))
    assert integrations.siem_link(alert("manual"))   # imported from Wazuh by hand
    assert integrations.siem_link(alert(None))       # older alerts, all from Wazuh
    assert integrations.siem_link(alert("test")) is None      # "Send test alert": Wazuh never had it
    assert integrations.siem_link(alert("webhook")) is None   # no link for that SIEM
