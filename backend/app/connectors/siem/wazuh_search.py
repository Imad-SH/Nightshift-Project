"""
Searches in the Wazuh indexer (OpenSearch), read-only.

Turns an EventQuery into an OpenSearch query over the Wazuh alert indices, runs it with the account
set under Integrations, and reduces the hits to Events. Also builds the same search as a Discover link,
so an analyst can open exactly what Nightshift looked at in the Wazuh dashboard.

Field names follow the Wazuh alert format and its index template, where text fields are keywords
(exact values). An entity is searched in every field that can hold it: a user can be data.srcuser on
Linux, data.win.eventdata.targetUserName on Windows, data.office365.UserId in Microsoft 365...
"""
import json
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import httpx

from app.connectors.siem.search import (
    DOMAIN, FILE, HASH, HOST, IP, PROCESS, SORT_LEVEL_DESC, SORT_TIME_DESC, URL, USER,
    Entity, Event, EventQuery, SearchError, SearchResult, merge_counts,
)

DEFAULT_INDEX = "wazuh-alerts-*"
TIMEOUT_SECONDS = 15.0

# Where each kind of entity can be, in Wazuh alerts from the usual sources
# (Linux/syslog decoders, Windows event channel and Sysmon, audit, Microsoft 365, Azure, AWS, GCP...)
FIELDS: Dict[str, List[str]] = {
    HOST: ["agent.name", "data.win.system.computer", "predecoder.hostname", "data.hostname", "data.system_name",
           "data.azure.properties.hostname"],
    USER: ["data.srcuser", "data.dstuser", "data.user", "data.username", "data.win.eventdata.targetUserName",
           "data.win.eventdata.subjectUserName", "data.win.eventdata.user", "data.win.eventdata.samAccountName",
           "data.audit.acct", "data.audit.auid", "data.office365.UserId", "data.azure.caller", "data.caller", "data.Caller",
           "data.UserPrincipalName", "data.userPrincipalName", "data.ms-graph.userPrincipalName",
           "data.aws.userIdentity.userName",
           "data.gcp.protoPayload.authenticationInfo.principalEmail", "syscheck.uname_after"],
    IP: ["data.srcip", "data.dstip", "data.src_ip", "data.dest_ip", "data.win.eventdata.ipAddress",
         "data.win.eventdata.sourceIp", "data.win.eventdata.destinationIp", "data.win.eventdata.sourceAddress",
         "data.win.eventdata.destAddress", "data.office365.ClientIP", "data.azure.callerIpAddress",
         "data.callerIpAddress", "data.CallerIpAddress", "data.IPAddress", "data.ipAddress", "data.aws.sourceIPAddress",
         "data.client_ip", "data.remote_ip", "agent.ip"],
    HASH: ["syscheck.md5_after", "syscheck.sha1_after", "syscheck.sha256_after", "data.virustotal.source.md5",
           "data.virustotal.source.sha1", "data.md5", "data.sha1", "data.sha256", "data.hash"],
    PROCESS: ["data.win.eventdata.image", "data.win.eventdata.processName", "data.win.eventdata.newProcessName",
              "data.win.eventdata.parentImage", "data.win.eventdata.sourceImage", "data.audit.exe", "data.program_name",
              "predecoder.program_name"],
    DOMAIN: ["data.win.eventdata.queryName", "data.domain", "data.dns.question.name", "data.query", "data.hostname"],
    URL: ["data.url", "data.http.url", "data.office365.ObjectId"],
    FILE: ["syscheck.path", "data.win.eventdata.targetFilename", "data.audit.file.name", "data.file"],
}

# Fields holding several values in one string ("SHA256=..., MD5=..."), matched as part of the text
CONTAINS_FIELDS: Dict[str, List[str]] = {
    HASH: ["data.win.eventdata.hashes"],
    DOMAIN: ["data.url", "data.win.eventdata.destinationHostname"],
    PROCESS: ["data.win.eventdata.commandLine"],
}

# Kinds compared without case (Windows and directory names are case-insensitive)
CASELESS = {HOST, USER, PROCESS, DOMAIN, URL, FILE, HASH}

FACET_FIELDS: Dict[str, List[str]] = {
    "rule": ["rule.description"],
    "host": ["agent.name"],
    "user": FIELDS[USER],
    "src_ip": ["data.srcip", "data.src_ip", "data.win.eventdata.ipAddress", "data.win.eventdata.sourceIp",
               "data.office365.ClientIP", "data.azure.callerIpAddress", "data.callerIpAddress", "data.CallerIpAddress",
               "data.IPAddress", "data.aws.sourceIPAddress"],
    "dst_ip": ["data.dstip", "data.dest_ip", "data.win.eventdata.destinationIp"],
    "process": ["data.win.eventdata.image", "data.win.eventdata.processName", "data.win.eventdata.newProcessName",
                "data.audit.exe"],
    "technique": ["rule.mitre.technique"],
    "level": ["rule.level"],
}

# Accounts that are the machine itself or the system, not a person; and object ids (GUIDs, SIDs), not names
NOISE_USERS = re.compile(r"^(-|system|local service|network service|anonymous logon|n/a|null|none|\$|.*\$|"
                         r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?|S-1-\d+(-\d+)+)$", re.I)


def _get(doc: Dict[str, Any], path: str) -> Any:
    cur: Any = doc
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _first(doc: Dict[str, Any], paths: List[str]) -> str:
    for p in paths:
        v = _get(doc, p)
        if v not in (None, "", [], {}):
            return str(v[0] if isinstance(v, list) else v)
    return ""


def user_variants(value: str) -> List[str]:
    """The forms one account takes across logs: raza@corp.com, CORP\\raza, raza."""
    v = value.strip()
    out = [v]
    if "\\" in v:
        out.append(v.split("\\")[-1])
    if "@" in v:
        out.append(v.split("@")[0])
    return [x for i, x in enumerate(out) if x and x not in out[:i]]


def _escape_wildcard(value: str) -> str:
    return re.sub(r"([*?\\])", r"\\\1", value)


def entity_clause(entity: Entity) -> Dict[str, Any]:
    """One entity, in any of the fields that can hold it."""
    kind, value = entity.kind, entity.value
    caseless = kind in CASELESS
    values = user_variants(value) if kind == USER else [value]
    if kind == HASH:
        values = [value.lower()]
    should: List[Dict[str, Any]] = []
    for field in FIELDS.get(kind, []):
        for v in values:
            term: Dict[str, Any] = {"value": v}
            if caseless:
                term["case_insensitive"] = True
            should.append({"term": {field: term}})
    # A bare program name (powershell.exe) also matches the full path it ran from
    if kind == PROCESS and "\\" not in value and "/" not in value:
        for field in FIELDS[PROCESS][:6] + ["data.audit.exe"]:
            should.append({"wildcard": {field: {"value": f"*\\{_escape_wildcard(value)}", "case_insensitive": True}}})
            should.append({"wildcard": {field: {"value": f"*/{_escape_wildcard(value)}", "case_insensitive": True}}})
    known = set(FIELDS.get(kind, []))
    for field in entity.fields:
        if field not in known:
            for v in values:
                should.append({"term": {field: {"value": v, "case_insensitive": True}}})
    for field in list(dict.fromkeys(CONTAINS_FIELDS.get(kind, []) + entity.contains)):
        should.append({"wildcard": {field: {"value": f"*{_escape_wildcard(value)}*", "case_insensitive": True}}})
    # Last resort, for any source: the original log line (full_log is full text). Only for values that
    # cannot match by chance (an address, a hash, an email, a path), not a short name like "admin"
    if _distinctive(kind, value):
        should.append({"match_phrase": {"full_log": value}})
    return {"bool": {"should": should, "minimum_should_match": 1}}


def _distinctive(kind: str, value: str) -> bool:
    if kind in (IP, HASH, URL, DOMAIN, FILE):
        return len(value) >= 6
    if kind == USER:
        return "@" in value or "\\" in value
    if kind == PROCESS:
        return "\\" in value or "/" in value
    return False


def _iso(t: datetime) -> str:
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def build_filter(query: EventQuery) -> Dict[str, Any]:
    """The conditions of a search, as one OpenSearch bool query (used for the search and the link)."""
    must: List[Dict[str, Any]] = [{"range": {"timestamp": {"gte": _iso(query.start), "lte": _iso(query.end)}}}]
    must += [entity_clause(e) for e in query.entities if e.value]
    if query.any_entities:
        must.append({"bool": {"should": [entity_clause(e) for e in query.any_entities if e.value], "minimum_should_match": 1}})
    if query.rule_ids:
        must.append({"terms": {"rule.id": [str(r) for r in query.rule_ids]}})
    if query.groups:
        must.append({"terms": {"rule.groups": list(query.groups)}})
    if query.min_level is not None or query.max_level is not None:
        level: Dict[str, int] = {}
        if query.min_level is not None:
            level["gte"] = int(query.min_level)
        if query.max_level is not None:
            level["lte"] = int(query.max_level)
        must.append({"range": {"rule.level": level}})
    if query.text:
        must.append({"match_phrase": {"full_log": query.text}})
    out: Dict[str, Any] = {"bool": {"filter": must}}
    must_not: List[Dict[str, Any]] = []
    if query.exclude_ids:
        must_not.append({"terms": {"id": list(query.exclude_ids)}})
    if query.exclude_groups:
        must_not.append({"terms": {"rule.groups": list(query.exclude_groups)}})
    if must_not:
        out["bool"]["must_not"] = must_not
    return out


def build_body(query: EventQuery) -> Dict[str, Any]:
    sort = {
        SORT_TIME_DESC: [{"timestamp": {"order": "desc"}}],
        SORT_LEVEL_DESC: [{"rule.level": {"order": "desc"}}, {"timestamp": {"order": "asc"}}],
    }.get(query.sort, [{"timestamp": {"order": "asc"}}])
    aggs: Dict[str, Any] = {
        "first_seen": {"min": {"field": "timestamp"}},
        "last_seen": {"max": {"field": "timestamp"}},
    }
    for name in query.facets:
        for i, field in enumerate(FACET_FIELDS[name]):
            aggs[f"{name}__{i}"] = {"terms": {"field": field, "size": query.facet_size + 5}}
    if query.count_hosts:
        aggs["host_count"] = {"cardinality": {"field": "agent.name"}}
    return {
        "size": query.size,
        "track_total_hits": True,
        "sort": sort,
        "query": build_filter(query),
        "aggs": aggs,
    }


def _summary(src: Dict[str, Any]) -> str:
    text = str(src.get("full_log") or "").strip()
    if not text:
        text = str(_get(src, "data.win.system.message") or "").strip().strip('"')
    if not text:
        text = str(_get(src, "rule.description") or "")
    first_line = text.splitlines()[0] if text else ""
    return first_line[:240] + ("…" if len(first_line) > 240 else "")


def to_event(src: Dict[str, Any]) -> Event:
    rule = src.get("rule") if isinstance(src.get("rule"), dict) else {}
    users = []
    for p in FIELDS[USER]:
        v = _get(src, p)
        if isinstance(v, str) and v.strip() and not NOISE_USERS.match(v.strip()) and v not in users:
            users.append(v.strip())
    level = rule.get("level")
    try:
        level = int(level)
    except (TypeError, ValueError):
        level = 0
    mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
    return Event(
        id=str(src.get("id") or ""),
        timestamp=src.get("timestamp") or src.get("@timestamp"),
        rule_id=str(rule.get("id") or ""),
        rule=str(rule.get("description") or ""),
        level=level,
        groups=[str(g) for g in (rule.get("groups") or [])][:8],
        techniques=[str(t) for t in (mitre.get("id") or [])][:5],
        host=_first(src, ["agent.name"]),
        users=users[:3],
        src_ip=_first(src, FACET_FIELDS["src_ip"]),
        dst_ip=_first(src, FACET_FIELDS["dst_ip"]),
        process=_first(src, FIELDS[PROCESS][:6]),
        command=_first(src, ["data.win.eventdata.commandLine", "data.audit.command"])[:300],
        file=_first(src, FIELDS[FILE]),
        summary=_summary(src),
    )


def parse_response(query: EventQuery, body: Dict[str, Any], took_ms: int) -> SearchResult:
    hits = body.get("hits") or {}
    total = hits.get("total") or {}
    total_value = int(total.get("value", 0)) if isinstance(total, dict) else int(total or 0)
    exact = (total.get("relation", "eq") == "eq") if isinstance(total, dict) else True
    aggs = body.get("aggregations") or {}

    facets: Dict[str, List[Dict[str, Any]]] = {}
    for name in query.facets:
        groups: List[List[Tuple[str, int]]] = []
        for i, _ in enumerate(FACET_FIELDS[name]):
            buckets = (aggs.get(f"{name}__{i}") or {}).get("buckets") or []
            groups.append([(b.get("key_as_string", b.get("key")), b.get("doc_count", 0)) for b in buckets])
        merged = merge_counts(*groups, size=query.facet_size + 5)
        if name == "user":
            merged = [m for m in merged if not NOISE_USERS.match(str(m["value"]))]
        facets[name] = merged[:query.facet_size]

    def date_of(agg: str) -> Optional[str]:
        a = aggs.get(agg) or {}
        return a.get("value_as_string") if a.get("value") is not None else None

    return SearchResult(
        query=query.describe(),
        total=total_value,
        total_is_exact=exact,
        events=[to_event(h.get("_source") or {}) for h in (hits.get("hits") or [])],
        facets=facets,
        host_count=int((aggs.get("host_count") or {}).get("value", 0)) if query.count_hosts else None,
        first_seen=date_of("first_seen"),
        last_seen=date_of("last_seen"),
        took_ms=took_ms,
    )


# ---- Discover link ---------------------------------------------------------------------------

_RISON_ID = re.compile(r"^[^-0-9 '!:(),*@$\"][^ '!:(),*@$\"]*$")


def rison(value: Any) -> str:
    """A value in rison, the notation OpenSearch Dashboards keeps its state in."""
    if value is None:
        return "!n"
    if value is True:
        return "!t"
    if value is False:
        return "!f"
    if isinstance(value, (int, float)):
        return json.dumps(value)
    if isinstance(value, dict):
        return "(" + ",".join(f"{rison(str(k))}:{rison(v)}" for k, v in value.items()) + ")"
    if isinstance(value, (list, tuple)):
        return "!(" + ",".join(rison(v) for v in value) + ")"
    text = str(value)
    if text and _RISON_ID.match(text):
        return text
    return "'" + text.replace("!", "!!").replace("'", "!'") + "'"


def discover_link(base_url: str, classic: bool, query: EventQuery, index: str = DEFAULT_INDEX) -> Optional[str]:
    """The search in the Wazuh dashboard's Discover: its conditions as one filter, over its time range."""
    from app.connectors.siem.wazuh import _url_state  # same encoding as the alert links
    base = str(base_url or "").strip().rstrip("/")
    if not base:
        return None
    flt = build_filter(query)
    conditions = {"bool": dict(flt["bool"])}
    # The time range goes in the time picker, not in the filter
    conditions["bool"]["filter"] = [c for c in flt["bool"]["filter"] if "timestamp" not in c.get("range", {})]
    label = query.describe().split(";")[0]
    custom = {
        "meta": {"alias": label[:120], "disabled": False, "index": index, "key": "query", "negate": False,
                 "type": "custom", "value": json.dumps(conditions)},
        "query": conditions,
        "$state": {"store": "globalState"},
    }
    global_state = {
        "filters": [custom],
        "refreshInterval": {"pause": True, "value": 0},
        "time": {"from": _iso(query.start), "to": _iso(query.end)},
    }
    if classic:
        return f"{base}/app/discover#/?_g={_url_state(rison(global_state))}&_a={_url_state(rison({'index': index}))}"
    app_state = {"discover": {"columns": ["_source"], "isDirty": False, "sort": []},
                 "metadata": {"indexPattern": index, "view": "discover"}}
    return f"{base}/app/data-explorer/discover#?_a={_url_state(rison(app_state))}&_g={_url_state(rison(global_state))}"


# ---- running searches --------------------------------------------------------------------------

class IndexerClient:
    """Searches with the read-only account set under Integrations."""

    def __init__(self, config: Dict[str, Any]):
        self.url = str(config.get("wazuh_indexer_url") or "").strip().rstrip("/")
        self.user = str(config.get("wazuh_indexer_user") or "").strip()
        self.password = str(config.get("wazuh_indexer_password") or "")
        self.verify = bool(config.get("wazuh_indexer_verify_tls"))
        # "wazuh-alerts-*, wazuh-archives-*" -> one comma list without spaces (it goes in the URL path)
        parts = [p.strip() for p in str(config.get("wazuh_indexer_index") or DEFAULT_INDEX).split(",") if p.strip()]
        self.index = ",".join(parts) or DEFAULT_INDEX
        # Discover opens one index pattern: the first
        self.link_index = parts[0] if parts else DEFAULT_INDEX
        self.dashboard = str(config.get("wazuh_dashboard_url") or "").strip()
        self.classic = config.get("wazuh_dashboard_version") == "4.7-"

    @property
    def configured(self) -> bool:
        return bool(self.url and self.user and self.password)

    def _client(self, timeout: float = TIMEOUT_SECONDS) -> httpx.AsyncClient:
        return httpx.AsyncClient(verify=self.verify, timeout=timeout, auth=(self.user, self.password))

    async def _post(self, path: str, body: Dict[str, Any], timeout: float = TIMEOUT_SECONDS) -> Dict[str, Any]:
        if not self.configured:
            raise SearchError("The Wazuh indexer is not set up under Integrations.")
        try:
            async with self._client(timeout) as client:
                resp = await client.post(f"{self.url}/{path}", json=body)
        except httpx.TimeoutException:
            raise SearchError("The Wazuh indexer did not answer in time.")
        except httpx.ConnectError as e:
            raise SearchError(f"Cannot reach the Wazuh indexer: {e}")
        except httpx.HTTPError as e:
            raise SearchError(f"Wazuh indexer connection error: {e}")
        if resp.status_code in (401, 403):
            raise SearchError("The Wazuh indexer refused the account set under Integrations.")
        if resp.status_code == 404:
            raise SearchError(f"No index matches {self.index} on the Wazuh indexer.")
        if resp.status_code >= 400:
            reason = ""
            try:
                err = resp.json().get("error") or {}
                reason = (err.get("root_cause") or [{}])[0].get("reason") or err.get("reason") or ""
            except Exception:
                pass
            raise SearchError(f"The Wazuh indexer answered HTTP {resp.status_code}{': ' + reason[:200] if reason else ''}.")
        try:
            return resp.json()
        except ValueError:
            raise SearchError("The Wazuh indexer sent an answer Nightshift cannot read.")

    async def search(self, query: EventQuery) -> SearchResult:
        started = time.monotonic()
        body = await self._post(f"{self.index}/_search?ignore_unavailable=true&allow_no_indices=true", build_body(query))
        result = parse_response(query, body, int((time.monotonic() - started) * 1000))
        result.link = discover_link(self.dashboard, self.classic, query, self.link_index)
        return result

    async def whoami(self) -> Dict[str, Any]:
        """The account's name and roles, to check it is read-only."""
        if not self.configured:
            raise SearchError("Enter the indexer URL, user and password.")
        try:
            async with self._client() as client:
                resp = await client.get(f"{self.url}/_plugins/_security/authinfo")
        except httpx.HTTPError as e:
            raise SearchError(f"Cannot reach the Wazuh indexer: {e}")
        if resp.status_code in (401, 403):
            raise SearchError("The Wazuh indexer rejected this user and password.")
        if resp.status_code >= 400:
            raise SearchError(f"The Wazuh indexer answered HTTP {resp.status_code}.")
        return resp.json()


# Roles that can change or delete data: Nightshift only needs to read. (own_index, which OpenSearch maps to
# every account, only allows an index named after the user itself, so it is not a concern.)
WRITE_ROLES = {"all_access", "admin", "kibana_server", "logstash", "manage_snapshots", "security_manager",
               "alerting_full_access"}


async def check(config: Dict[str, Any]) -> Tuple[bool, str, Dict[str, Any]]:
    """Whether the indexer account works and can read alerts; warns when it can do more than read."""
    client = IndexerClient(config)
    info = await client.whoami()
    roles = set(info.get("roles") or []) | set(info.get("backend_roles") or [])
    from datetime import timedelta
    now = datetime.now(timezone.utc)
    probe = await client.search(EventQuery(start=now - timedelta(days=30), end=now, size=0, count_hosts=True))
    details = {"user": info.get("user_name"), "roles": sorted(roles), "alerts_30_days": probe.total,
               "hosts_30_days": probe.host_count}
    writable = sorted(roles & WRITE_ROLES)
    hosts = probe.host_count or 0
    found = (f"{probe.total:,} alert{'' if probe.total == 1 else 's'} from {hosts} host{'' if hosts == 1 else 's'} "
             "in the last 30 days")
    if writable:
        return True, (f"Connected, but this account can change data ({', '.join(writable)}). "
                      f"Nightshift only reads: use a read-only account. {found}."), {**details, "write_access": True}
    return True, f"Connected with a read-only account: {found}.", details
