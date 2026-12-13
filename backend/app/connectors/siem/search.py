"""
Read-only searches in a SIEM's stored events, independent of the SIEM.

Agent 2 and Ask Nightshift describe what they want with an EventQuery: the people, machines,
addresses and files involved (entities), a time range and a few conditions. Each SIEM connector that
can search turns it into its own query language and returns a SearchResult in the same shape, so the
investigation logic never deals with field names or query syntax.
"""
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

# What an entity is. Each SIEM maps a kind to the fields that hold it.
HOST = "host"          # a machine: agent name, computer name
USER = "user"          # an account: user name, email, UPN
IP = "ip"              # an address, public or private
HASH = "hash"          # MD5 / SHA1 / SHA256 of a file
PROCESS = "process"    # a program: full path or file name (powershell.exe)
DOMAIN = "domain"      # a DNS name
URL = "url"
FILE = "file"          # a file path
ENTITY_KINDS = (HOST, USER, IP, HASH, PROCESS, DOMAIN, URL, FILE)

# Counts the SIEM can break results down by
FACETS = ("rule", "host", "user", "src_ip", "dst_ip", "process", "technique", "level")

SORT_TIME_ASC = "time_asc"
SORT_TIME_DESC = "time_desc"
SORT_LEVEL_DESC = "level_desc"

MAX_EVENTS = 100
MAX_FACET_SIZE = 50


class SearchError(Exception):
    """The SIEM could not run the search (unreachable, refused, bad answer). The message is for people."""


@dataclass
class Entity:
    kind: str
    value: str
    # Where the alert itself holds this value, beyond the usual fields for its kind: searched too, so
    # sources with their own layout (custom decoders, JSON inside a string) are still found
    fields: List[str] = field(default_factory=list)     # the whole value of the field
    contains: List[str] = field(default_factory=list)   # part of a longer value (e.g. JSON kept as text)
    internal: bool = False                              # a private address (IP only)
    origin: str = ""                                    # where it came from, for people: "data.srcip", "Agent 1"

    def __post_init__(self):
        if self.kind not in ENTITY_KINDS:
            raise ValueError(f"Unknown entity kind: {self.kind}")
        self.value = str(self.value).strip()

    def key(self) -> Tuple[str, str]:
        return self.kind, self.value.lower()

    def label(self) -> str:
        return self.value


@dataclass
class EventQuery:
    start: datetime
    end: datetime
    # Every entity must match (each one in any of the fields that can hold it)
    entities: List[Entity] = field(default_factory=list)
    # At least one of these entities must match, in addition to `entities`
    any_entities: List[Entity] = field(default_factory=list)
    rule_ids: List[str] = field(default_factory=list)
    # Rule groups: at least one (e.g. authentication_success, authentication_failed)
    groups: List[str] = field(default_factory=list)
    # Rule groups to leave out (e.g. failed sign-ins when looking for an account's own activity)
    exclude_groups: List[str] = field(default_factory=list)
    min_level: Optional[int] = None
    max_level: Optional[int] = None
    # Free text, as a phrase in the event's log line
    text: Optional[str] = None
    exclude_ids: List[str] = field(default_factory=list)
    size: int = 20
    sort: str = SORT_TIME_ASC
    facets: List[str] = field(default_factory=list)
    facet_size: int = 10
    # Count the distinct hosts in the results (how widespread something is)
    count_hosts: bool = False

    def __post_init__(self):
        self.size = max(0, min(MAX_EVENTS, int(self.size)))
        self.facet_size = max(1, min(MAX_FACET_SIZE, int(self.facet_size)))
        self.facets = [f for f in self.facets if f in FACETS]
        if self.end < self.start:
            self.start, self.end = self.end, self.start

    def describe(self) -> str:
        """The search in plain words, as shown to analysts next to its results."""
        parts = [f"{e.kind} is {e.value}" for e in self.entities]
        if self.any_entities:
            parts.append("(" + " or ".join(f"{e.kind} is {e.value}" for e in self.any_entities) + ")")
        if self.rule_ids:
            parts.append("rule " + " or ".join(self.rule_ids))
        if self.groups:
            parts.append("rule group " + " or ".join(self.groups))
        if self.exclude_groups:
            parts.append("not " + " or ".join(self.exclude_groups))
        if self.min_level is not None:
            parts.append(f"level {self.min_level} or higher")
        if self.max_level is not None:
            parts.append(f"level {self.max_level} or lower")
        if self.text:
            parts.append(f'text "{self.text}"')
        if self.exclude_ids:
            parts.append("not the alert itself" if len(self.exclude_ids) == 1 else f"not {len(self.exclude_ids)} known alerts")
        what = ", ".join(parts) if parts else "all events"
        return f"{what}; from {_fmt(self.start)} to {_fmt(self.end)} UTC"


@dataclass
class Event:
    """One stored event, reduced to what an investigation reads."""
    id: str
    timestamp: Optional[str]
    rule_id: str = ""
    rule: str = ""
    level: int = 0
    groups: List[str] = field(default_factory=list)
    techniques: List[str] = field(default_factory=list)
    host: str = ""
    users: List[str] = field(default_factory=list)
    src_ip: str = ""
    dst_ip: str = ""
    process: str = ""
    command: str = ""
    file: str = ""
    summary: str = ""


@dataclass
class SearchResult:
    query: str                                   # EventQuery.describe()
    total: int
    total_is_exact: bool = True
    events: List[Event] = field(default_factory=list)
    facets: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)   # name -> [{"value", "count"}]
    host_count: Optional[int] = None
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    took_ms: int = 0
    link: Optional[str] = None                   # the same search in the SIEM's own interface

    def facet_values(self, name: str) -> List[str]:
        return [str(f["value"]) for f in self.facets.get(name, [])]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _fmt(t: datetime) -> str:
    return t.strftime("%Y-%m-%d %H:%M")


def merge_counts(*groups: List[Tuple[str, int]], size: int = 10) -> List[Dict[str, Any]]:
    """Several term counts for the same thing held in different fields, added up per value."""
    totals: Dict[str, int] = {}
    for group in groups:
        for value, count in group:
            if value in (None, ""):
                continue
            key = str(value)
            totals[key] = totals.get(key, 0) + int(count)
    ranked = sorted(totals.items(), key=lambda kv: (-kv[1], kv[0]))
    return [{"value": v, "count": c} for v, c in ranked[:size]]
