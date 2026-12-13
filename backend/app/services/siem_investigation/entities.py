"""
The entities in an alert: who (accounts), where (hosts, addresses), what (programs, files, hashes,
domains). Read from the alert's own fields, including JSON that a decoder kept as text, then completed
with what Agent 1 extracted. Each entity remembers where the alert holds it, so searches also look in
that field for sources Nightshift does not know.
"""
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Tuple

from app.connectors.siem.search import DOMAIN, FILE, HASH, HOST, IP, PROCESS, URL, USER, Entity

# Limits per kind: the first ones are the most telling (see _rank)
LIMITS = {USER: 3, IP: 4, HASH: 3, PROCESS: 2, DOMAIN: 2, URL: 2, FILE: 2, HOST: 1}

EMAIL = re.compile(r"^[A-Za-z0-9._%+'\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}$")
HEX_HASH = re.compile(r"^(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$")
HASHES_LIST = re.compile(r"(?:MD5|SHA1|SHA256|IMPHASH)=([A-Fa-f0-9]{32,64})", re.I)
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$", re.I)
NOISE_USER = re.compile(r"^(-|system|local ?service|network ?service|anonymous logon|n/a|null|none|unknown|"
                        r"dwm-\d+|umfd-\d+|font driver host.*|window manager.*|.*\$)$", re.I)
# Object and tenant ids (Azure, AWS...): identifiers, not account names an analyst recognises or the SIEM indexes
GUID = re.compile(r"^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$", re.I)
SID = re.compile(r"^S-1-\d+(-\d+)+$", re.I)


def _not_a_name(value: str) -> bool:
    return bool(NOISE_USER.match(value) or GUID.match(value) or SID.match(value))

# Field names (the last part of the path) that hold each kind, most telling first
USER_KEYS = ["targetusername", "caller", "userprincipalname", "srcuser", "dstuser", "user", "username", "userid",
             "upn", "accountname", "subjectusername", "samaccountname", "acct", "principalemail", "recipients",
             "uname_after"]
SENDER_KEYS = {"p1sender", "p2sender", "sender", "from", "senderaddress", "mailfrom"}
IP_KEYS = ["srcip", "ipaddress", "clientipaddress", "calleripaddress", "clientip", "sourceipaddress", "senderip",
           "src_ip", "sourceip", "remote_ip", "client_ip", "dstip", "dest_ip", "destinationip", "sourceaddress",
           "destaddress", "ip"]
PROCESS_KEYS = ["image", "newprocessname", "processname", "parentimage", "sourceimage", "exe", "program_name"]
FILE_KEYS = ["path", "targetfilename", "filename", "file"]
DOMAIN_KEYS = ["queryname", "domain", "destinationhostname", "fqdn"]
SKIP_KEYS = {"id", "timestamp", "@timestamp", "firedtimes", "level", "providerguid", "logonguid", "correlationid",
             "sessionid", "originalrequestid", "tenantid", "resourcetenantid", "objectid", "networkmessageid",
             "eventdataid", "servicerequestid", "eventrecordid", "processid", "threadid", "keywords",
             # token claims and schema markers: identity-provider plumbing, not what happened
             "aud", "iss", "appid", "azp", "tid", "idp", "@odata.type", "@odata.context", "schema", "$schema"}

# The identity and management services every cloud event mentions: never a lead
INFRA_DOMAINS = ("windows.net", "microsoftonline.com", "microsoft.com", "azure.com", "office.com", "office365.com",
                 "live.com", "msauth.net", "msftauth.net", "googleapis.com", "google.com", "gstatic.com")


def _infra(value: str) -> bool:
    host = re.sub(r"^https?://", "", value.lower()).split("/")[0].split(":")[0]
    return any(host == d or host.endswith("." + d) for d in INFRA_DOMAINS)


@dataclass
class AlertFacts:
    alert_id: str
    time: datetime
    rule_id: str = ""
    rule: str = ""
    level: int = 0
    groups: List[str] = field(default_factory=list)
    techniques: List[str] = field(default_factory=list)
    host: Optional[Entity] = None
    # The host only collects these logs (cloud and API sources read by the Wazuh manager): its timeline
    # is everyone's activity, not this machine's
    host_is_collector: bool = False
    users: List[Entity] = field(default_factory=list)
    ips: List[Entity] = field(default_factory=list)
    hashes: List[Entity] = field(default_factory=list)
    processes: List[Entity] = field(default_factory=list)
    domains: List[Entity] = field(default_factory=list)
    urls: List[Entity] = field(default_factory=list)
    files: List[Entity] = field(default_factory=list)

    def all(self) -> List[Entity]:
        out = [self.host] if self.host and not self.host_is_collector else []
        return out + self.users + self.ips + self.hashes + self.processes + self.domains + self.urls + self.files

    def to_dict(self) -> Dict[str, Any]:
        def ent(e: Entity) -> Dict[str, Any]:
            return {"kind": e.kind, "value": e.value, "internal": e.internal, "origin": e.origin}
        return {
            "alert_id": self.alert_id, "time": self.time.isoformat(), "rule_id": self.rule_id, "rule": self.rule,
            "level": self.level, "host": ent(self.host) if self.host else None, "host_is_collector": self.host_is_collector,
            "entities": [ent(e) for e in self.all()],
        }


def unwrap(raw: Dict[str, Any]) -> Dict[str, Any]:
    """The Wazuh alert itself: some stored alerts carry it one level down."""
    if isinstance(raw, dict) and "rule" not in raw and isinstance(raw.get("raw_data"), dict):
        return raw["raw_data"]
    return raw if isinstance(raw, dict) else {}


def parse_time(alert: Dict[str, Any], fallback: Optional[datetime] = None) -> datetime:
    for key in ("timestamp", "@timestamp"):
        v = alert.get(key)
        if isinstance(v, datetime):
            return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
        if isinstance(v, str) and v:
            s = v.strip().replace("Z", "+00:00")
            s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)  # +0000 -> +00:00
            try:
                t = datetime.fromisoformat(s)
                return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return fallback or datetime.now(timezone.utc)


def _leaves(obj: Any, path: str = "", in_json: str = "") -> Iterator[Tuple[str, str, str]]:
    """(path, value, json_field): every text value; json_field is the field when the value sits in JSON
    that a decoder kept as text (then only `contains` searches can reach it)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _leaves(v, f"{path}.{k}" if path else str(k), in_json)
    elif isinstance(obj, list):
        for v in obj[:50]:
            yield from _leaves(v, path, in_json)
    elif isinstance(obj, str):
        s = obj.strip()
        if s[:1] in "{[" and len(s) < 200_000:
            try:
                inner = json.loads(s)
            except ValueError:
                inner = None
            if isinstance(inner, (dict, list)):
                yield from _leaves(inner, path, in_json or path)
                return
        yield path, s, in_json
    elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
        yield path, str(obj), in_json


def _is_public_or_private_ip(value: str) -> Optional[bool]:
    """None when not a usable address; otherwise whether it is internal."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_reserved:
        return None
    return not ip.is_global


class _Collector:
    def __init__(self):
        self.found: Dict[Tuple[str, str], Entity] = {}
        self.rank: Dict[Tuple[str, str], int] = {}

    def add(self, kind: str, value: str, path: str = "", json_field: str = "", rank: int = 50,
            internal: bool = False, origin: str = "") -> None:
        value = value.strip()
        if not value or len(value) > 512:
            return
        if kind == HASH:
            value = value.lower()
        key = (kind, value.lower())
        ent = self.found.get(key)
        if ent is None:
            ent = Entity(kind=kind, value=value, internal=internal, origin=origin or path)
            self.found[key] = ent
            self.rank[key] = rank
        else:
            self.rank[key] = min(self.rank[key], rank)
        if json_field:
            if json_field not in ent.contains:
                ent.contains.append(json_field)
        elif path and path not in ent.fields:
            ent.fields.append(path)

    def take(self, kind: str) -> List[Entity]:
        items = [(self.rank[k], i, e) for i, (k, e) in enumerate(self.found.items()) if k[0] == kind]
        return [e for _, _, e in sorted(items, key=lambda t: (t[0], t[1]))][:LIMITS.get(kind, 2)]


def _key_rank(key: str, keys: List[str]) -> Optional[int]:
    k = key.lower()
    return keys.index(k) if k in keys else None


def extract(raw: Dict[str, Any], observables: Optional[Dict[str, List[str]]] = None,
            alert_id: str = "", fallback_time: Optional[datetime] = None) -> AlertFacts:
    alert = unwrap(raw)
    rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
    agent = alert.get("agent") if isinstance(alert.get("agent"), dict) else {}
    mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
    try:
        level = int(rule.get("level") or 0)
    except (TypeError, ValueError):
        level = 0
    facts = AlertFacts(
        alert_id=str(alert.get("id") or alert_id or ""),
        time=parse_time(alert, fallback_time),
        rule_id=str(rule.get("id") or ""),
        rule=str(rule.get("description") or alert.get("title") or ""),
        level=level,
        groups=[str(g) for g in (rule.get("groups") or [])],
        techniques=[str(t) for t in (mitre.get("id") or [])],
    )

    host_name = str(agent.get("name") or "").strip()
    if host_name:
        facts.host = Entity(kind=HOST, value=host_name, fields=["agent.name"], origin="agent.name")
        location = str(alert.get("location") or "")
        decoder = str((alert.get("decoder") or {}).get("name") or "") if isinstance(alert.get("decoder"), dict) else ""
        # Agent 000 is the manager: for cloud and API sources it only collects the logs
        facts.host_is_collector = str(agent.get("id") or "") == "000" and (
            decoder in ("json", "json-msgraph", "") or not location or "wodle" in location or location.startswith(("azure", "office365", "aws", "gcp", "github", "ms-graph"))
        ) and "ossec" not in decoder

    c = _Collector()
    agent_ip = str(agent.get("ip") or "")
    # Values the alert holds as identifiers (an *Id field, a GUID...): Agent 1 sometimes lists them as hashes
    # or accounts, which they are not
    id_values: set = set()
    # Nightshift's own fields (earlier AI results stored with the alert) are not part of the event
    skip_top = {"rule", "manager", "decoder", "predecoder", "agent", "id", "timestamp", "location", "full_log",
                "previous_output", "previous_log", "ai_analysis_results", "graph_layout", "ai_status", "ai_run",
                "verdict", "_injected_by", "_injected_at", "title", "source", "level", "rule_level", "thehive_id"}
    for path, value, json_field in _leaves({k: v for k, v in alert.items() if k not in skip_top}):
        key = path.split(".")[-1]
        lk = key.lower()
        if lk in SKIP_KEYS or lk.endswith("id") or lk.endswith("guid") or GUID.match(value):
            id_values.add(value.lower())
            id_values.add(value.lower().replace("-", ""))
        if lk in SKIP_KEYS or not value:
            continue

        internal = _is_public_or_private_ip(value)
        if internal is not None:
            if value != agent_ip:
                r = _key_rank(lk, IP_KEYS)
                c.add(IP, value, path, json_field, rank=r if r is not None else 30, internal=internal)
            continue

        if EMAIL.match(value):
            if lk in SENDER_KEYS:
                c.add(USER, value, path, json_field, rank=40, origin=f"{path} (sender)")
            else:
                r = _key_rank(lk, USER_KEYS)
                c.add(USER, value, path, json_field, rank=r if r is not None else 25)
            continue

        r = _key_rank(lk, USER_KEYS)
        if r is not None and not _not_a_name(value) and len(value) <= 128 and " " not in value.strip("\\"):
            c.add(USER, value, path, json_field, rank=r)
            continue

        if HEX_HASH.match(value) and ("md5" in lk or "sha" in lk or "hash" in lk):
            c.add(HASH, value, path, json_field, rank=10)
            continue
        if lk == "hashes":
            for h in HASHES_LIST.findall(value):
                c.add(HASH, h, "", path, rank=5)  # inside a list string: contains-search on that field
            continue

        if value.lower().startswith(("http://", "https://")):
            if not _infra(value):
                c.add(URL, value, path, json_field, rank=20)
            continue

        r = _key_rank(lk, PROCESS_KEYS)
        if r is not None and ("\\" in value or "/" in value or value.lower().endswith((".exe", ".dll", ".ps1", ".sh", ".py", ".bat"))):
            c.add(PROCESS, value, path, json_field, rank=r)
            continue

        r = _key_rank(lk, FILE_KEYS)
        if r is not None and ("\\" in value or "/" in value):
            c.add(FILE, value, path, json_field, rank=r)
            continue

        r = _key_rank(lk, DOMAIN_KEYS)
        if r is not None and DOMAIN_RE.match(value) and not _infra(value):
            c.add(DOMAIN, value.lower(), path, json_field, rank=r)
            continue

    # What Agent 1 extracted: fills gaps (it reads free text the fields above do not cover)
    for kind_key, values in (observables or {}).items():
        for v in values or []:
            v = str(v or "").strip()
            if not v or v.lower() in id_values or GUID.match(v) or SID.match(v):
                continue
            internal = _is_public_or_private_ip(v)
            if internal is not None:
                if v != agent_ip:
                    c.add(IP, v, rank=60, internal=internal, origin="Agent 1")
            elif EMAIL.match(v):
                c.add(USER, v, rank=60, origin="Agent 1")
            elif HEX_HASH.match(v):
                c.add(HASH, v, rank=60, origin="Agent 1")
            elif v.lower().startswith(("http://", "https://")):
                if not _infra(v):
                    c.add(URL, v, rank=60, origin="Agent 1")
            elif kind_key == "identities" and not _not_a_name(v) and " " not in v and len(v) <= 64:
                c.add(USER, v, rank=65, origin="Agent 1")
            elif kind_key == "network" and DOMAIN_RE.match(v) and not _infra(v):
                c.add(DOMAIN, v.lower(), rank=60, origin="Agent 1")
            elif kind_key == "files" and ("\\" in v or "/" in v):
                kind = PROCESS if v.lower().endswith((".exe", ".dll", ".ps1", ".bat")) else FILE
                c.add(kind, v, rank=60, origin="Agent 1")

    facts.users = c.take(USER)
    facts.ips = c.take(IP)
    facts.hashes = c.take(HASH)
    facts.processes = c.take(PROCESS)
    facts.domains = c.take(DOMAIN)
    facts.urls = c.take(URL)
    facts.files = c.take(FILE)
    return facts
