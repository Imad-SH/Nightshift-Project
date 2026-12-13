"""Wazuh: alerts pushed by the Wazuh manager's integrator; health checked through the Wazuh API."""
import random
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import quote

import httpx

from app.connectors.base import ConnectorField, NormalizedAlert, SiemConnector, TestResult
from app.core import severity
from app.schemas.alert import WazuhAgent, WazuhAlert, WazuhRule

KIT_DIR = Path(__file__).resolve().parent / "wazuh_kit"

# A Wazuh alert id ("<epoch seconds>.<offset>"): alerts imported with a made-up id are not in Wazuh
WAZUH_ALERT_ID = re.compile(r"^\d{9,}\.\d+$")
# The index pattern the Wazuh dashboard creates for alerts (its id is its title)
ALERTS_INDEX_PATTERN = "wazuh-alerts-*"
# Discover always searches a time range (by default the last 15 minutes): the link opens this much
# either side of the time in the alert's id (the id filter picks the alert; the range only has to hold it)
LINK_WINDOW = timedelta(hours=1)


def _rison(value: str) -> str:
    """A string in rison, the notation of OpenSearch Dashboards URLs."""
    return "'" + value.replace("!", "!!").replace("'", "!'") + "'"


def _url_state(value: str) -> str:
    """Rison state in a URL, encoded the way OpenSearch Dashboards writes its own links."""
    return quote(value, safe="()':,!*$-._~")


# Wazuh dashboard generations: from 4.8 (OpenSearch Dashboards 2.10) Discover is the new one, under
# /app/data-explorer/discover; up to 4.7 it is the classic /app/discover
DASHBOARD_NEW = "4.8+"
DASHBOARD_CLASSIC = "4.7-"


def _unwrap(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Integration scripts and exports wrap the alert in different envelopes."""
    for key in ("payload", "alert", "_source"):
        inner = payload.get(key)
        if isinstance(inner, dict):
            return inner
    return payload


def is_wazuh_alert(payload: Any) -> bool:
    """True when the JSON is a Wazuh alert, as Wazuh writes it (alerts.json) or exported from OpenSearch:
    a rule with an id, a numeric level and a description. Manual imports use it to refuse other files;
    the intake from the Wazuh manager stays lenient and recovers partial alerts."""
    if not isinstance(payload, dict):
        return False
    rule = _unwrap(payload).get("rule")
    if not isinstance(rule, dict):
        return False
    level = rule.get("level")
    if isinstance(level, bool):
        return False
    try:
        int(level)
    except (TypeError, ValueError):
        return False
    return bool(str(rule.get("id") or "").strip()) and bool(str(rule.get("description") or "").strip())


def _parse(alert: Dict[str, Any]) -> WazuhAlert:
    try:
        return WazuhAlert(**alert)
    except Exception:
        # Partial recovery: keep what can be read
        parsed = WazuhAlert()
        parsed.id = str(alert.get("id", "000000"))
        parsed.timestamp = alert.get("timestamp")
        if isinstance(alert.get("rule"), dict):
            parsed.rule = WazuhRule(**alert["rule"])
        if isinstance(alert.get("agent"), dict):
            parsed.agent = WazuhAgent(**alert["agent"])
        parsed.data = alert.get("data")
        return parsed


class WazuhConnector(SiemConnector):
    id = "wazuh"
    name = "Wazuh"
    description = ("Open-source SIEM/XDR. The Wazuh manager pushes alerts to Nightshift; its API is used for health checks, "
                   "and its indexer, when set, for Agent 2's read-only searches around each alert.")
    logo = "/assets/Wazuh Logo.png"
    fields = [
        ConnectorField("wazuh_url", "Wazuh API URL", "url", placeholder="https://wazuh-manager.example.local:55000",
                       help="The Wazuh server API (port 55000). Used to check the connection; alerts arrive by push."),
        ConnectorField("wazuh_user", "API user", placeholder="wazuh-wui"),
        ConnectorField("wazuh_password", "API password", "password", bound_to="wazuh_url"),
        ConnectorField("wazuh_verify_tls", "Verify TLS certificate", "toggle", default=False,
                       help="Wazuh ships a self-signed API certificate. Turn on once it has a trusted one."),
        ConnectorField("wazuh_dashboard_url", "Wazuh dashboard URL", "url", placeholder="https://wazuh.example.local",
                       help="The Wazuh web interface analysts sign in to (not the API). Adds an Open in Wazuh button to each alert."),
        ConnectorField("wazuh_dashboard_version", "Wazuh dashboard version", "select", default=DASHBOARD_NEW,
                       options=((DASHBOARD_NEW, "4.8 or later"), (DASHBOARD_CLASSIC, "4.7 or earlier")),
                       help="Its Discover page changed in 4.8: the Open in Wazuh button needs to know which one to open."),
        # Searching stored alerts (Agent 2's SIEM investigation, Ask Nightshift): optional, read-only
        ConnectorField("wazuh_indexer_url", "Wazuh indexer URL", "url", placeholder="https://wazuh-indexer.example.local:9200",
                       help="The Wazuh indexer (port 9200). With it, Agent 2 and Ask Nightshift search what else "
                            "happened around an alert. Leave empty to skip SIEM searches."),
        ConnectorField("wazuh_indexer_user", "Indexer user", placeholder="nightshift-reader",
                       help="A read-only account: Nightshift only searches. The setup guide shows how to create one."),
        ConnectorField("wazuh_indexer_password", "Indexer password", "password", bound_to="wazuh_indexer_url"),
        ConnectorField("wazuh_indexer_verify_tls", "Verify the indexer's TLS certificate", "toggle", default=False,
                       help="The Wazuh indexer ships a self-signed certificate. Turn on once it has a trusted one."),
        ConnectorField("wazuh_indexer_index", "Indices to search", default="wazuh-alerts-*", placeholder="wazuh-alerts-*",
                       help="Add wazuh-archives-* (comma-separated) if the manager keeps every event, not only alerts."),
    ]

    def can_search(self, config: Dict[str, Any]) -> bool:
        return all(str(config.get(k) or "").strip() for k in ("wazuh_indexer_url", "wazuh_indexer_user", "wazuh_indexer_password"))

    async def search(self, query, config: Dict[str, Any]):
        from app.connectors.siem.wazuh_search import IndexerClient
        return await IndexerClient(config).search(query)

    def alert_id(self, native_id: str) -> str:
        # Wazuh ids are unique per manager and were stored unprefixed before connectors existed
        return native_id

    def alert_link(self, raw: Dict[str, Any], timestamp: Optional[datetime], config: Dict[str, Any]) -> Optional[str]:
        """That exact alert in the Wazuh dashboard's Discover: the alerts index, filtered on the alert's
        Wazuh id (unique per manager; a keyword field), around the time Wazuh raised it, which is the
        first part of the id ("<Unix time>.<offset>"). Nightshift keeps the id of an alert as Wazuh wrote
        it, so this is the same document the dashboard holds.

        The filter and the time travel in the global state (_g), the part Discover reads when it opens
        from a link. Checked on a Wazuh 4.8.2 dashboard: its new Discover ignores a search (_q) given in
        the link, and the classic /app/discover link is redirected to it without any state."""
        base = str(config.get("wazuh_dashboard_url") or "").strip().rstrip("/")
        alert_id = str(_unwrap(raw or {}).get("id") or "")
        if not base or not WAZUH_ALERT_ID.match(alert_id):
            return None
        when = datetime.fromtimestamp(int(alert_id.split(".")[0]), tz=timezone.utc)
        iso = lambda t: t.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        index, value = _rison(ALERTS_INDEX_PATTERN), _rison(alert_id)
        id_filter = (f"(meta:(alias:!n,disabled:!f,index:{index},key:id,negate:!f,params:(query:{value}),type:phrase),"
                     f"query:(match_phrase:(id:{value})),'$state':(store:globalState))")
        global_state = (f"(filters:!({id_filter}),refreshInterval:(pause:!t,value:0),"
                        f"time:(from:{_rison(iso(when - LINK_WINDOW))},to:{_rison(iso(when + LINK_WINDOW))}))")
        if config.get("wazuh_dashboard_version") == DASHBOARD_CLASSIC:
            return f"{base}/app/discover#/?_g={_url_state(global_state)}&_a={_url_state(f'(index:{index})')}"
        app_state = f"(discover:(columns:!(_source),isDirty:!f,sort:!()),metadata:(indexPattern:{index},view:discover))"
        return f"{base}/app/data-explorer/discover#?_a={_url_state(app_state)}&_g={_url_state(global_state)}"

    def normalize(self, payload: Dict[str, Any], config: Dict[str, Any]) -> NormalizedAlert:
        alert = _unwrap(payload)
        parsed = _parse(alert)

        score = parsed.rule.level if parsed.rule and parsed.rule.level else 1
        if parsed.agent:
            source = parsed.agent.name or "unknown-agent"
            if parsed.agent.ip:
                source += f" ({parsed.agent.ip})"
        else:
            source = (parsed.manager or {}).get("name", "Unknown")

        ts = datetime.now(timezone.utc)
        if parsed.timestamp:
            try:
                ts = datetime.fromisoformat(parsed.timestamp.replace("Z", "+00:00"))
            except ValueError:
                pass
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)

        # Bursts of the same event (same host, rule, user and source IP) within seconds are noise
        data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
        win = (data.get("win") or {}).get("eventdata") or {}
        fingerprint = "|".join(str(x) for x in (
            (alert.get("agent") or {}).get("name", "unknown"),
            (alert.get("rule") or {}).get("id", "unknown"),
            win.get("targetUserName", "unknown"),
            win.get("ipAddress", data.get("srcip", "unknown")),
        ))

        return NormalizedAlert(
            native_id=parsed.id or "000000",
            timestamp=ts,
            title=(parsed.rule.description if parsed.rule and parsed.rule.description else "Raw Alert Received"),
            source=source,
            score=severity.clamp(score),
            raw=parsed.model_dump(),
            fingerprint=fingerprint,
        )

    async def test(self, config: Dict[str, Any]) -> TestResult:
        api = await self._test_api(config)
        if not self.can_search(config):
            return api
        # The indexer too: both must work for a green check; each part says what it found
        from app.connectors.siem.search import SearchError
        from app.connectors.siem.wazuh_search import check
        try:
            ok, message, details = await check(config)
        except SearchError as e:
            ok, message, details = False, f"Indexer: {e}", {}
        api_part = api.message if api.message else ""
        if not (config.get("wazuh_url") and config.get("wazuh_user") and config.get("wazuh_password")):
            return TestResult(ok, f"Indexer: {message}", {"indexer": details})
        return TestResult(api.ok and ok, f"{api_part} Indexer: {message}".strip(), {"indexer": details})

    async def health_check(self, config: Dict[str, Any]) -> TestResult:
        """What the background monitor checks every few seconds: the API only (the indexer is checked by
        the Test button and reported by each search)."""
        return await self._test_api(config)

    async def _test_api(self, config: Dict[str, Any]) -> TestResult:
        url = (config.get("wazuh_url") or "").strip().rstrip("/")
        user = (config.get("wazuh_user") or "").strip()
        password = (config.get("wazuh_password") or "").strip()
        if not (url and user and password):
            return TestResult(False, "Enter the API URL, user and password to check the connection.")
        try:
            async with httpx.AsyncClient(verify=bool(config.get("wazuh_verify_tls")), timeout=20.0) as client:
                resp = await client.get(f"{url}/security/user/authenticate", auth=(user, password))
        except httpx.ConnectError as e:
            return TestResult(False, f"Cannot reach the Wazuh API: {e}")
        except Exception as e:
            return TestResult(False, f"Connection error: {e}")
        if resp.status_code == 200:
            return TestResult(True, "Wazuh API connection successful.")
        if resp.status_code in (401, 403):
            return TestResult(False, "Wazuh rejected the API credentials.")
        return TestResult(False, f"Wazuh API answered HTTP {resp.status_code}.")

    def sample_event(self) -> Dict[str, Any]:
        now = datetime.now(timezone.utc)
        return {
            "id": f"{int(time.time())}.{random.randint(100000, 999999)}",
            "timestamp": now.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000",
            "rule": {
                "id": "5712", "level": 10, "firedtimes": 12,
                "description": "sshd: brute force trying to get access to the system. Non existent user. (Nightshift test alert)",
                "groups": ["syslog", "sshd", "authentication_failures"],
                "mitre": {"id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute Force"]},
            },
            "agent": {"id": "000", "name": "nightshift-test-host", "ip": "10.0.0.15"},
            "manager": {"name": "wazuh.manager"},
            "decoder": {"name": "sshd", "parent": "sshd"},
            "data": {"srcip": "185.220.101.45", "srcport": "51022", "srcuser": "admin"},
            "location": "/var/log/auth.log",
            "full_log": f"{now:%b %d %H:%M:%S} nightshift-test-host sshd[2211]: Failed password for invalid user admin from 185.220.101.45 port 51022 ssh2",
        }

    def setup_guide(self, ingest_url: str, token: str) -> Dict[str, Any]:
        launcher = (KIT_DIR / "custom-nightshift").read_text(encoding="utf-8")
        script = (KIT_DIR / "custom-nightshift.py").read_text(encoding="utf-8")
        return {
            "steps": [
                "On the Wazuh manager, save the two files below in /var/ossec/integrations/.",
                "Set their owner and permissions (command below).",
                "Add the <integration> block to /var/ossec/etc/ossec.conf, inside <ossec_config>.",
                "Restart the manager: systemctl restart wazuh-manager (or restart the manager container).",
                "If Nightshift uses a self-signed or private-CA certificate, copy that CA certificate to "
                "/var/ossec/integrations/custom-nightshift.ca.",
                "New alerts at or above <level> appear in Nightshift within seconds. Failures are logged in "
                "/var/ossec/logs/integrations.log.",
                "Optional, for Agent 2's SIEM investigation and Ask Nightshift: create a read-only account on the "
                "Wazuh indexer (the last snippet, run with the indexer's admin account), then enter the indexer URL, "
                "that user and its password above. Nightshift only searches the alert indices.",
            ],
            "snippets": [
                {"title": "ossec.conf", "language": "xml", "content": (
                    "<integration>\n"
                    "  <name>custom-nightshift</name>\n"
                    f"  <hook_url>{ingest_url}</hook_url>\n"
                    f"  <api_key>{token}</api_key>\n"
                    "  <level>3</level>\n"
                    "  <alert_format>json</alert_format>\n"
                    "</integration>"
                )},
                {"title": "Permissions", "language": "bash", "content": (
                    "cd /var/ossec/integrations\n"
                    "chown root:wazuh custom-nightshift custom-nightshift.py\n"
                    "chmod 750 custom-nightshift custom-nightshift.py"
                )},
                {"title": "/var/ossec/integrations/custom-nightshift", "language": "bash", "content": launcher},
                {"title": "/var/ossec/integrations/custom-nightshift.py", "language": "python", "content": script},
                {"title": "Read-only indexer account (optional)", "language": "bash", "content": (
                    "# On a host that reaches the indexer (port 9200), with the indexer's admin account\n"
                    "INDEXER=https://<wazuh-indexer>:9200\n"
                    "ADMIN='admin:<admin password>'\n"
                    "curl -k -u \"$ADMIN\" -X PUT \"$INDEXER/_plugins/_security/api/roles/nightshift_reader\" \\\n"
                    "  -H 'Content-Type: application/json' \\\n"
                    "  -d '{\"cluster_permissions\":[\"cluster_composite_ops_ro\"],"
                    "\"index_permissions\":[{\"index_patterns\":[\"wazuh-alerts-*\",\"wazuh-archives-*\"],\"allowed_actions\":[\"read\"]}]}'\n"
                    "curl -k -u \"$ADMIN\" -X PUT \"$INDEXER/_plugins/_security/api/internalusers/nightshift-reader\" \\\n"
                    "  -H 'Content-Type: application/json' -d '{\"password\":\"<a strong password>\"}'\n"
                    "curl -k -u \"$ADMIN\" -X PUT \"$INDEXER/_plugins/_security/api/rolesmapping/nightshift_reader\" \\\n"
                    "  -H 'Content-Type: application/json' -d '{\"users\":[\"nightshift-reader\"]}'"
                )},
            ],
        }
