"""
The standard checks Agent 2 runs: each one a fixed, read-only search built from the alert and one of its
entities, and a reading of the answer: a plain sentence for people, signals for the Judge (facts that make
the alert more or less worrying, computed here, not by an LLM) and new entities worth a follow-up (pivots:
an address found in the user's activity, a host the address reached...).

The core of them runs on every alert, beside the questions the AI writes for it (questions.py); in later
rounds the AI can pick more of them by number. Their signals do not depend on any model.
"""
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from app.connectors.siem.search import (
    DOMAIN, FILE, HASH, HOST, IP, PROCESS, SORT_LEVEL_DESC, SORT_TIME_DESC, URL, USER,
    Entity, Event, EventQuery, SearchResult,
)
from app.services.siem_investigation.entities import AlertFacts

FAIL_GROUPS = ["authentication_failed", "authentication_failures", "win_authentication_failed", "invalid_login",
               "login_denied"]
SUCCESS_GROUPS = ["authentication_success"]
ATTACK_GROUPS = set(FAIL_GROUPS) | {"attack", "brute_force", "recon", "web_scan", "sql_injection", "exploit_attempt",
                                    "ids", "invalid_access"}

RAISES, LOWERS = "raises", "lowers"
STRONG, MODERATE, WEAK = "strong", "moderate", "weak"

AROUND = timedelta(minutes=30)
DAY = timedelta(hours=24)


@dataclass
class Signal:
    id: str
    direction: str          # RAISES or LOWERS the concern
    strength: str           # STRONG / MODERATE / WEAK
    text: str
    search: str = ""        # the search it comes from

    def to_dict(self) -> Dict[str, Any]:
        return {"id": self.id, "direction": self.direction, "strength": self.strength, "text": self.text,
                "search": self.search}


@dataclass
class Finding:
    answer: str
    signals: List[Signal] = field(default_factory=list)
    pivots: List[Entity] = field(default_factory=list)


@dataclass
class Context:
    lookback_days: int = 30
    fleet_size: Optional[int] = None      # hosts reporting in the look-back period


@dataclass
class Question:
    id: str
    kinds: Tuple[str, ...]                # entity kinds it takes; () for questions about the alert itself
    ask: Callable[[AlertFacts, Optional[Entity], Context], str]
    build: Callable[[AlertFacts, Optional[Entity], Context], EventQuery]
    read: Callable[[AlertFacts, Optional[Entity], SearchResult, Context], Finding]
    timeline: bool = False                # its events belong on the investigation timeline
    hidden: bool = False                  # background search, not shown as a question


# ---- helpers ---------------------------------------------------------------------------------

def _days(ctx: Context) -> timedelta:
    return timedelta(days=ctx.lookback_days)


def _excl(f: AlertFacts) -> List[str]:
    return [f.alert_id] if f.alert_id else []


def _n(count: int, one: str, many: Optional[str] = None) -> str:
    return f"{count:,} {one if count == 1 else (many or one + 's')}"


def _date(iso: Optional[str]) -> str:
    if not iso:
        return ""
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).strftime("%b %d")
    except ValueError:
        return iso[:10]


def _top(result: SearchResult, facet: str, k: int = 3, exclude: Tuple[str, ...] = ()) -> List[Dict[str, Any]]:
    skip = {e.lower() for e in exclude}
    return [v for v in result.facets.get(facet, []) if str(v["value"]).lower() not in skip][:k]


def _list(values: List[Dict[str, Any]], counts: bool = True) -> str:
    parts = [f"{v['value']} ({v['count']:,})" if counts else str(v["value"]) for v in values]
    if len(parts) <= 1:
        return "".join(parts)
    return ", ".join(parts[:-1]) + " and " + parts[-1]


def _parse(iso: Optional[str]) -> Optional[datetime]:
    if not iso:
        return None
    try:
        t = datetime.fromisoformat(re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", iso.replace("Z", "+00:00")))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _older_than(iso: Optional[str], when: datetime, delta: timedelta) -> bool:
    t = _parse(iso)
    return bool(t and t <= when - delta)


def _ago(delta: timedelta) -> str:
    minutes = int(delta.total_seconds() // 60)
    if minutes < 60:
        return _n(max(1, minutes), "minute")
    return _n(minutes // 60, "hour")


def _pivots(result: SearchResult, facet: str, kind: str, known: List[str], k: int = 2) -> List[Entity]:
    out = []
    for v in _top(result, facet, k + len(known), exclude=tuple(known)):
        value = str(v["value"])
        if kind == HOST:
            out.append(Entity(kind=HOST, value=value, fields=["agent.name"], origin="found in results"))
        else:
            out.append(Entity(kind=kind, value=value, origin="found in results"))
        if len(out) >= k:
            break
    return out


def _main_ip(f: AlertFacts) -> Optional[Entity]:
    external = [e for e in f.ips if not e.internal]
    return (external or f.ips or [None])[0]


def _is_attack(f: AlertFacts) -> bool:
    return bool(ATTACK_GROUPS & {g.lower() for g in f.groups})


def _is_success(f: AlertFacts) -> bool:
    return bool(set(SUCCESS_GROUPS) & {g.lower() for g in f.groups})


def _serious(events: List[Event], level: int) -> List[Event]:
    return [e for e in events if e.level >= level]


# ---- the questions -----------------------------------------------------------------------------

def _fleet_build(f, e, ctx):
    return EventQuery(start=f.time - _days(ctx), end=f.time, size=0, count_hosts=True)


def _fleet_read(f, e, r, ctx):
    ctx.fleet_size = r.host_count
    return Finding(f"{_n(r.host_count or 0, 'host')} sent alerts in the last {ctx.lookback_days} days.")


def _rule_ask(f, e, ctx):
    return f"How often has this rule fired in the last {ctx.lookback_days} days, and on how many hosts?"


def _rule_build(f, e, ctx):
    return EventQuery(start=f.time - _days(ctx), end=f.time, rule_ids=[f.rule_id], exclude_ids=_excl(f),
                      size=0, count_hosts=True, facets=["host", "user"], facet_size=5)


def _rule_read(f, e, r, ctx):
    if r.total == 0:
        return Finding(f"Never in the last {ctx.lookback_days} days: this is the first time this rule fired.",
                       [Signal("rule_first_time", RAISES, MODERATE,
                               f"First time this rule fired in {ctx.lookback_days} days.")])
    hosts = r.host_count or len(r.facets.get("host", []))
    top = _top(r, "host", 3)
    users = _top(r, "user", 3)
    answer = f"{_n(r.total, 'time')} on {_n(hosts, 'host')} since {_date(r.first_seen)}"
    if top and not f.host_is_collector:
        answer += f", most on {_list(top)}"
    if users:
        answer += f"; accounts: {_list(users)}"
    answer += "."
    signals = []
    if r.total >= 50 and hosts >= 3:
        signals.append(Signal("rule_noisy", LOWERS, WEAK,
                              f"The rule fired {r.total:,} times on {hosts} hosts in {ctx.lookback_days} days: it is common, "
                              "so this alert alone is weak evidence."))
    elif (f.host and not f.host_is_collector and hosts == 1 and top
          and str(top[0]["value"]).lower() == f.host.value.lower() and r.total >= 20):
        # On a log collector the routine would be other accounts' (see the accounts above), not this one's
        signals.append(Signal("rule_routine_on_host", LOWERS, WEAK,
                              f"The rule fires regularly on {f.host.value} ({r.total:,} times in {ctx.lookback_days} days)."))
    return Finding(answer, signals)


def _host_around_ask(f, e, ctx):
    return f"What else happened on {e.value} in the 30 minutes before and after the alert?"


def _host_around_build(f, e, ctx):
    return EventQuery(start=f.time - AROUND, end=f.time + AROUND, entities=[e], exclude_ids=_excl(f), size=30,
                      facets=["rule", "user", "src_ip", "process", "technique"], facet_size=6)


def _host_around_read(f, e, r, ctx):
    if r.total == 0:
        return Finding(f"Nothing else on {e.value} in that hour.")
    top = _top(r, "rule", 3)
    serious = _serious(r.events, max(10, f.level + 1))
    answer = f"{_n(r.total, 'other event')}" + (f", mostly {_list(top)}" if top else "") + "."
    signals = []
    if serious:
        worst = max(serious, key=lambda x: x.level)
        answer += f" {_n(len(serious), 'more serious alert')} among them, the highest: \"{worst.rule}\" (level {worst.level})."
        signals.append(Signal("host_serious_nearby", RAISES, MODERATE,
                              f"More serious alerts on {e.value} within 30 minutes: \"{worst.rule}\" (level {worst.level})."))
    techniques = {t["value"] for t in r.facets.get("technique", [])} - set(f.techniques)
    if len(techniques) >= 3:
        signals.append(Signal("host_many_techniques", RAISES, MODERATE,
                              f"{len(techniques)} other ATT&CK techniques on {e.value} within 30 minutes."))
    known_users = [u.value for u in f.users]
    known_ips = [i.value for i in f.ips]
    pivots = _pivots(r, "user", USER, known_users) + _pivots(r, "src_ip", IP, known_ips)
    return Finding(answer, signals, pivots)


def _host_after_ask(f, e, ctx):
    return f"Did {e.value} raise more serious alerts in the 24 hours after?"


def _host_after_level(f):
    return max(7, f.level + 1)


def _host_after_build(f, e, ctx):
    return EventQuery(start=f.time, end=f.time + DAY, entities=[e], exclude_ids=_excl(f),
                      min_level=_host_after_level(f), size=10, sort=SORT_LEVEL_DESC, facets=["rule"], facet_size=5)


def _host_after_read(f, e, r, ctx):
    level = _host_after_level(f)
    if r.total == 0:
        return Finding(f"No: nothing at level {level} or higher on {e.value} in the next 24 hours.")
    worst = r.events[0] if r.events else None
    strength = STRONG if worst and worst.level >= 12 else MODERATE
    text = f"{_n(r.total, 'alert')} at level {level} or higher on {e.value} in the next 24 hours"
    if worst:
        text += f", the highest: \"{worst.rule}\" (level {worst.level})"
    return Finding(f"Yes: {text}.", [Signal("host_escalated_after", RAISES, strength, text + ".")])


def _user_rule_ask(f, e, ctx):
    return f"Has {e.value} triggered this same rule before? (last {ctx.lookback_days} days)"


def _user_rule_build(f, e, ctx):
    return EventQuery(start=f.time - _days(ctx), end=f.time, entities=[e], rule_ids=[f.rule_id], exclude_ids=_excl(f),
                      size=5, sort=SORT_TIME_DESC, facets=["src_ip", "host"], facet_size=5)


def _user_rule_read(f, e, r, ctx):
    if r.total == 0:
        # "First time" only for the account in the alert; another account found along the way simply never did it
        if e.key() not in {u.key() for u in f.users}:
            return Finding(f"No: {e.value} has not triggered this rule in the last {ctx.lookback_days} days.")
        return Finding(f"No: this alert is the first time in {ctx.lookback_days} days.",
                       [Signal("user_rule_first_time", RAISES, MODERATE,
                               f"First time {e.value} triggered this rule in {ctx.lookback_days} days.")])
    ips = _top(r, "src_ip", 3)
    answer = f"Yes, {_n(r.total, 'time')} since {_date(r.first_seen)} (last on {_date(r.last_seen)})"
    if ips:
        answer += f", from {_list(ips)}"
    answer += "."
    signals = []
    if r.total >= 5 and _older_than(r.first_seen, f.time, timedelta(days=7)):
        same_ip = (_main_ip(f) and any(str(v["value"]).lower() == _main_ip(f).value.lower() for v in r.facets.get("src_ip", [])))
        signals.append(Signal("user_rule_routine", LOWERS, MODERATE if same_ip else WEAK,
                              f"{e.value} does this regularly ({r.total:,} times since {_date(r.first_seen)})"
                              + (", from this same address." if same_ip else ".")))
    return Finding(answer, signals)


def _user_sources_ask(f, e, ctx):
    return f"Where does {e.value} usually connect from? (last {ctx.lookback_days} days)"


def _user_sources_build(f, e, ctx):
    # The account's own activity: failed sign-ins are often someone else trying it, and the last day may be
    # the incident itself, so neither belongs in what is usual
    return EventQuery(start=f.time - _days(ctx), end=f.time - DAY, entities=[e], exclude_ids=_excl(f),
                      exclude_groups=FAIL_GROUPS, size=0, facets=["src_ip", "host"], facet_size=8)


def _user_sources_read(f, e, r, ctx):
    ip = _main_ip(f)
    if r.total == 0:
        return Finding(f"No activity for {e.value} in the {ctx.lookback_days} days before (the last 24 hours and failed sign-ins aside).",
                       [Signal("user_no_history", RAISES, WEAK,
                               f"{e.value} has no earlier activity in the {ctx.lookback_days} days before this alert.")])
    ips, hosts = r.facets.get("src_ip", []), r.facets.get("host", [])
    answer = f"{_n(r.total, 'event')}"
    if ips:
        answer += f" from {_n(len(ips), 'address', 'addresses')}: {_list(ips[:4])}"
    if hosts:
        answer += f"; on {_list(hosts[:3], counts=False)}"
    answer += "."
    signals: List[Signal] = []
    if ip and ips:
        usual = {str(v["value"]).lower() for v in ips}
        if ip.value.lower() in usual:
            signals.append(Signal("user_usual_ip", LOWERS, WEAK, f"{ip.value} is one of {e.value}'s usual addresses."))
        elif r.total >= 3 and not ip.internal:
            signals.append(Signal("user_new_ip", RAISES, MODERATE,
                                  f"{ip.value} is new for {e.value}: not among the addresses used in the last {ctx.lookback_days} days."))
    # No leads from here: the usual addresses are the expected ones
    return Finding(answer, signals)


def _user_around_ask(f, e, ctx):
    return f"What did {e.value} do in the 30 minutes before and after the alert?"


def _user_around_build(f, e, ctx):
    return EventQuery(start=f.time - AROUND, end=f.time + AROUND, entities=[e], exclude_ids=_excl(f), size=30,
                      facets=["rule", "host", "src_ip"], facet_size=6)


def _user_around_read(f, e, r, ctx):
    if r.total == 0:
        return Finding(f"Nothing else from {e.value} in that hour.")
    top = _top(r, "rule", 3)
    hosts = r.facets.get("host", [])
    answer = f"{_n(r.total, 'other event')}" + (f", mostly {_list(top)}" if top else "")
    if len(hosts) > 1:
        answer += f", on {_n(len(hosts), 'host')}"
    answer += "."
    signals = []
    serious = _serious(r.events, max(10, f.level + 1))
    if serious:
        worst = max(serious, key=lambda x: x.level)
        signals.append(Signal("user_serious_nearby", RAISES, MODERATE,
                              f"More serious alerts for {e.value} within 30 minutes: \"{worst.rule}\" (level {worst.level})."))
    known_hosts = [f.host.value] if f.host else []
    pivots = _pivots(r, "host", HOST, known_hosts, k=1) + _pivots(r, "src_ip", IP, [i.value for i in f.ips], k=1)
    return Finding(answer, signals, pivots)


def _user_fail_ask(f, e, ctx):
    return f"Did {e.value} fail to sign in during the 24 hours before?"


def _user_fail_build(f, e, ctx):
    return EventQuery(start=f.time - DAY, end=f.time + timedelta(minutes=5), entities=[e], groups=FAIL_GROUPS,
                      exclude_ids=_excl(f), size=5, sort=SORT_TIME_DESC, facets=["src_ip"], facet_size=5)


def _user_fail_read(f, e, r, ctx):
    if r.total == 0:
        return Finding("No failed sign-ins in the 24 hours before.")
    ips = _top(r, "src_ip", 3)
    answer = f"Yes: {_n(r.total, 'failed sign-in')}" + (f" from {_list(ips)}" if ips else "") + "."
    signals = []
    if _is_success(f) and r.total >= 5:
        signals.append(Signal("success_after_failures", RAISES, STRONG,
                              f"This successful sign-in for {e.value} came after {r.total:,} failed attempts in 24 hours."))
    elif r.total >= 5:
        signals.append(Signal("user_failures", RAISES, MODERATE, f"{r.total:,} failed sign-ins for {e.value} in the 24 hours before."))
    return Finding(answer, signals, _pivots(r, "src_ip", IP, [i.value for i in f.ips], k=1))


def _ip_history_ask(f, e, ctx):
    return f"Has {e.value} been seen before? (last {ctx.lookback_days} days)"


def _ip_history_build(f, e, ctx):
    return EventQuery(start=f.time - _days(ctx), end=f.time - timedelta(minutes=1), entities=[e], exclude_ids=_excl(f),
                      size=5, sort=SORT_LEVEL_DESC, facets=["host", "user", "rule"], facet_size=5, count_hosts=True)


def _ip_history_read(f, e, r, ctx):
    where = "internal" if e.internal else "external"
    if r.total == 0:
        return Finding(f"No: first time in {ctx.lookback_days} days.",
                       [Signal("ip_first_seen", RAISES, MODERATE if not e.internal else WEAK,
                               f"The {where} address {e.value} was never seen in the {ctx.lookback_days} days before.")])
    users, rules = _top(r, "user", 3), _top(r, "rule", 2)
    answer = f"Yes: {_n(r.total, 'event')} since {_date(r.first_seen)} on {_n(r.host_count or 0, 'host')}"
    if users:
        answer += f", accounts {_list(users, counts=False)}"
    if rules:
        answer += f"; mostly {_list(rules)}"
    answer += "."
    signals = []
    worst = r.events[0] if r.events else None
    first = _parse(r.first_seen)
    if worst and worst.level >= 10:
        signals.append(Signal("ip_past_serious", RAISES, MODERATE,
                              f"{e.value} was already in a serious alert: \"{worst.rule}\" (level {worst.level}, {_date(worst.timestamp)})."))
    elif first and not e.internal and f.time - first <= DAY:
        ago = _ago(f.time - first)
        signals.append(Signal("ip_new_recent", RAISES, MODERATE,
                              f"{e.value} first appeared {ago} before this alert, with nothing earlier in {ctx.lookback_days} days"
                              + (f" ({_list(rules)})." if rules else ".")))
    elif r.total >= 20 and _older_than(r.first_seen, f.time, timedelta(days=7)):
        signals.append(Signal("ip_familiar", LOWERS, WEAK,
                              f"{e.value} is familiar: {r.total:,} events since {_date(r.first_seen)}, none serious."))
    pivots = _pivots(r, "user", USER, [u.value for u in f.users], k=1)
    return Finding(answer, signals, pivots)


def _ip_spread_ask(f, e, ctx):
    return f"Which hosts and accounts did {e.value} reach in the 24 hours around the alert?"


def _ip_spread_build(f, e, ctx):
    return EventQuery(start=f.time - DAY, end=f.time + DAY, entities=[e], exclude_ids=_excl(f), size=20,
                      facets=["host", "user", "rule"], facet_size=10, count_hosts=True)


def _ip_spread_read(f, e, r, ctx):
    if r.total == 0:
        return Finding(f"Only this alert: {e.value} appears nowhere else in those 48 hours.")
    hosts, users = r.facets.get("host", []), r.facets.get("user", [])
    answer = f"{_n(r.total, 'event')} on {_n(r.host_count or len(hosts), 'host')}"
    if hosts:
        answer += f" ({_list(hosts[:4], counts=False)})"
    if users:
        answer += f", involving {_n(len(users), 'account')} ({_list(users[:4], counts=False)})"
    answer += "."
    signals = []
    host_count = r.host_count or len(hosts)
    if host_count >= 3:
        signals.append(Signal("ip_many_hosts", RAISES, MODERATE,
                              f"{e.value} reached {host_count} hosts in 48 hours (scanning or lateral movement)."))
    if len(users) >= 5:
        signals.append(Signal("ip_many_accounts", RAISES, STRONG if _is_attack(f) else MODERATE,
                              f"{e.value} was used with {len(users)} different accounts in 48 hours (possible password spraying)."))
    known_hosts = [f.host.value] if f.host else []
    pivots = _pivots(r, "host", HOST, known_hosts, k=2) + _pivots(r, "user", USER, [u.value for u in f.users], k=1)
    return Finding(answer, signals, pivots)


def _ip_success_ask(f, e, ctx):
    return f"Did anyone sign in successfully from {e.value}? (24 hours around the alert)"


def _ip_success_build(f, e, ctx):
    return EventQuery(start=f.time - DAY, end=f.time + DAY, entities=[e], groups=SUCCESS_GROUPS, exclude_ids=_excl(f),
                      size=5, sort=SORT_TIME_DESC, facets=["user", "host"], facet_size=5)


def _ip_success_read(f, e, r, ctx):
    if r.total == 0:
        return Finding(f"No successful sign-in from {e.value}.")
    users = _top(r, "user", 3)
    answer = f"Yes: {_n(r.total, 'successful sign-in')}" + (f" as {_list(users, counts=False)}" if users else "") + "."
    signals = []
    if _is_attack(f):
        signals.append(Signal("attacker_signed_in", RAISES, STRONG,
                              f"The address behind this attack signed in successfully: {answer[5:]}"))
    return Finding(answer, signals, _pivots(r, "user", USER, [u.value for u in f.users], k=2))


def _spread_ask(what: str):
    def ask(f, e, ctx):
        return f"Where else has {what(e)} been seen? (last {ctx.lookback_days} days)"
    return ask


def _spread_build(f, e, ctx):
    return EventQuery(start=f.time - _days(ctx), end=f.time + timedelta(hours=1), entities=[e], size=3,
                      sort=SORT_TIME_DESC, facets=["host", "user"], facet_size=10, count_hosts=True)


def _spread_read(f, e, r, ctx):
    hosts = r.host_count or len(r.facets.get("host", []))
    fleet = ctx.fleet_size or 0
    if r.total == 0:
        return Finding("Nowhere else in the SIEM.")
    answer = f"{_n(r.total, 'event')} on {_n(hosts, 'host')}" + (f" out of {fleet:,} reporting" if fleet else "")
    top = _top(r, "host", 4)
    if top:
        answer += f": {_list(top, counts=False)}"
    answer += "."
    signals = []
    if hosts <= 1 and fleet >= 5:
        signals.append(Signal(f"{e.kind}_rare", RAISES, WEAK,
                              f"{e.value} was seen on a single host out of {fleet:,}: it is rare in this environment."))
    elif fleet >= 5 and hosts >= max(5, int(fleet * 0.3)):
        signals.append(Signal(f"{e.kind}_common", LOWERS, WEAK,
                              f"{e.value} is common here: seen on {hosts} of {fleet:,} hosts."))
    known_hosts = [f.host.value] if f.host else []
    return Finding(answer, signals, _pivots(r, "host", HOST, known_hosts, k=1))


def _domain_ask(f, e, ctx):
    return f"Which hosts and accounts contacted {e.value}? (7 days)"


def _domain_build(f, e, ctx):
    return EventQuery(start=f.time - timedelta(days=7), end=f.time + DAY, entities=[e], exclude_ids=_excl(f), size=10,
                      facets=["host", "user"], facet_size=10, count_hosts=True)


def _domain_read(f, e, r, ctx):
    if r.total == 0:
        return Finding(f"Nothing else mentions {e.value}.")
    hosts, users = r.facets.get("host", []), r.facets.get("user", [])
    answer = f"{_n(r.total, 'event')} on {_n(r.host_count or len(hosts), 'host')}"
    if users:
        answer += f", accounts {_list(users[:4], counts=False)}"
    answer += "."
    known_hosts = [f.host.value] if f.host else []
    return Finding(answer, [], _pivots(r, "host", HOST, known_hosts, k=2) + _pivots(r, "user", USER, [u.value for u in f.users], k=1))


def _file_ask(f, e, ctx):
    return f"What else touched {e.value}? (7 days)"


def _file_build(f, e, ctx):
    return EventQuery(start=f.time - timedelta(days=7), end=f.time + DAY, entities=[e], exclude_ids=_excl(f), size=10,
                      facets=["host", "user", "process"], facet_size=5)


def _file_read(f, e, r, ctx):
    if r.total == 0:
        return Finding(f"Nothing else touched {e.value}.")
    procs = _top(r, "process", 3)
    answer = f"{_n(r.total, 'event')}" + (f", by {_list(procs, counts=False)}" if procs else "") + "."
    return Finding(answer, [], _pivots(r, "process", PROCESS, [p.value for p in f.processes], k=1))


QUESTIONS: Dict[str, Question] = {q.id: q for q in [
    Question("fleet", (), lambda f, e, c: "How many hosts report to the SIEM?", _fleet_build, _fleet_read, hidden=True),
    Question("rule_baseline", (), _rule_ask, _rule_build, _rule_read),
    Question("host_around", (HOST,), _host_around_ask, _host_around_build, _host_around_read, timeline=True),
    Question("host_after", (HOST,), _host_after_ask, _host_after_build, _host_after_read, timeline=True),
    Question("user_same_rule", (USER,), _user_rule_ask, _user_rule_build, _user_rule_read),
    Question("user_sources", (USER,), _user_sources_ask, _user_sources_build, _user_sources_read),
    Question("user_around", (USER,), _user_around_ask, _user_around_build, _user_around_read, timeline=True),
    Question("user_failures", (USER,), _user_fail_ask, _user_fail_build, _user_fail_read, timeline=True),
    Question("ip_history", (IP,), _ip_history_ask, _ip_history_build, _ip_history_read),
    Question("ip_spread", (IP,), _ip_spread_ask, _ip_spread_build, _ip_spread_read, timeline=True),
    Question("ip_success", (IP,), _ip_success_ask, _ip_success_build, _ip_success_read, timeline=True),
    Question("hash_spread", (HASH,), _spread_ask(lambda e: "this file"), _spread_build, _spread_read),
    Question("process_spread", (PROCESS,), _spread_ask(lambda e: e.value), _spread_build, _spread_read),
    Question("domain_contacts", (DOMAIN, URL), _domain_ask, _domain_build, _domain_read),
    Question("file_activity", (FILE,), _file_ask, _file_build, _file_read),
]}


def applies(q: Question, f: AlertFacts, e: Optional[Entity]) -> bool:
    """Whether a question makes sense for this alert and entity."""
    if q.kinds and (e is None or e.kind not in q.kinds):
        return False
    if not q.kinds and e is not None:
        return False
    if q.id == "rule_baseline" and not f.rule_id:
        return False
    if q.id in ("host_around", "host_after") and e is not None and f.host and e.value.lower() == f.host.value.lower() \
            and f.host_is_collector:
        return False
    if q.id == "user_same_rule" and not f.rule_id:
        return False
    if q.id == "ip_success" and e is not None and not (_is_attack(f) or not e.internal):
        return False
    return True
