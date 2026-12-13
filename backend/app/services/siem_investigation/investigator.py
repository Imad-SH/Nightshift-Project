"""
Runs Agent 2's SIEM investigation for one alert.

Round 1 asks the questions every alert deserves (how common the rule is, what happened on the host,
whether the account and the address have history). Then, while the search and time budgets allow, the
planner LLM picks follow-ups from the catalog, about the alert's entities or ones the results revealed.
If the LLM fails, a fixed order of follow-ups is used, so the investigation never depends on it.

The report keeps every search with its question, plain answer, counts, a sample of events and a link to
the same search in the SIEM, plus the signals for the Judge, a timeline and the scope (hosts, accounts,
addresses involved).
"""
import asyncio
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from app.connectors.siem.search import HOST, IP, USER, Entity, EventQuery, SearchError, SearchResult
from app.services.siem_investigation import planner
from app.services.siem_investigation import questions as ai_questions
from app.services.siem_investigation.catalog import QUESTIONS, Context, Finding, Question, Signal, applies
from app.services.siem_investigation.entities import AlertFacts, extract
from app.services.siem_investigation.questions import AiQuestion

SearchFn = Callable[[EventQuery], Awaitable[SearchResult]]
EmitFn = Callable[[str], Awaitable[None]]

SEARCH_TIMEOUT = 15.0
EVENTS_KEPT = 8
TIMELINE_MAX = 40
MAX_FOLLOW_UPS_PER_ROUND = 4
MAX_ROUNDS = 3   # the first round and up to two rounds of follow-ups
# Seconds kept for the summary when a model is available: a slow model costs a round of follow-ups, not the story
SUMMARY_RESERVE = 25.0

# Follow-ups in order of usefulness, used when the planner LLM is unavailable
FALLBACK_ORDER = ["host_after", "user_failures", "ip_success", "ip_spread", "user_around", "ip_history",
                  "user_sources", "user_same_rule", "domain_contacts", "host_around", "hash_spread",
                  "process_spread", "file_activity"]


@dataclass
class Ask:
    question: Question
    entity: Optional[Entity]
    round: int
    reason: str = ""

    def key(self) -> Tuple[str, Optional[Tuple[str, str]]]:
        return self.question.id, self.entity.key() if self.entity else None


@dataclass
class Budget:
    max_searches: int
    deadline: float
    used: int = 0

    @property
    def searches_left(self) -> int:
        return max(0, self.max_searches - self.used)

    @property
    def seconds_left(self) -> float:
        return self.deadline - time.monotonic()


@dataclass
class Report:
    facts: AlertFacts
    done: List[Dict[str, Any]] = field(default_factory=list)
    results: List[SearchResult] = field(default_factory=list)   # what was found, for grounding the AI's questions
    signals: List[Dict[str, Any]] = field(default_factory=list)
    events: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    pivots: List[Entity] = field(default_factory=list)
    planner_notes: List[str] = field(default_factory=list)


def first_round(f: AlertFacts) -> List[Ask]:
    asks = [Ask(QUESTIONS["fleet"], None, 1)]
    if f.rule_id:
        asks.append(Ask(QUESTIONS["rule_baseline"], None, 1))
    if f.host and not f.host_is_collector:
        asks.append(Ask(QUESTIONS["host_around"], f.host, 1))
    if f.users:
        asks += [Ask(QUESTIONS["user_same_rule"], f.users[0], 1), Ask(QUESTIONS["user_sources"], f.users[0], 1)]
    ips = sorted(f.ips, key=lambda e: e.internal)   # an external address first
    if ips:
        asks.append(Ask(QUESTIONS["ip_history"], ips[0], 1))
    if f.hashes:
        asks.append(Ask(QUESTIONS["hash_spread"], f.hashes[0], 1))
    elif f.processes:
        asks.append(Ask(QUESTIONS["process_spread"], f.processes[0], 1))
    return [a for a in asks if applies(a.question, f, a.entity)]


def candidates(report: Report, round_no: int) -> List[Ask]:
    """Every catalog question not asked yet, about the alert's entities and those results revealed."""
    f = report.facts
    asked = {(d["qid"], (d["entity"]["kind"], d["entity"]["value"].lower()) if d.get("entity") else None) for d in report.done}
    entities: List[Entity] = []
    seen = set()
    for e in f.all() + report.pivots:
        if e.key() not in seen:
            seen.add(e.key())
            entities.append(e)
    out: List[Ask] = []
    for qid in FALLBACK_ORDER:
        q = QUESTIONS[qid]
        for e in entities:
            if applies(q, f, e):
                a = Ask(q, e, round_no)
                if a.key() not in asked:
                    out.append(a)
    return out


def iso_utc(value: Any) -> Optional[str]:
    """One time format everywhere in the report (the SIEM writes +0000, Python +00:00)."""
    if isinstance(value, datetime):
        t = value
    else:
        text = str(value or "").strip()
        if not text:
            return None
        text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text.replace("Z", "+00:00"))
        try:
            t = datetime.fromisoformat(text)
        except ValueError:
            return str(value)
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    t = t.astimezone(timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def _compact_event(e, search_id: str, is_alert: bool = False) -> Dict[str, Any]:
    return {"id": e.id, "time": iso_utc(e.timestamp), "rule": e.rule[:200], "rule_id": e.rule_id, "level": e.level,
            "host": e.host, "users": e.users, "src_ip": e.src_ip, "dst_ip": e.dst_ip, "process": e.process,
            "command": e.command[:200], "summary": e.summary[:200], "techniques": e.techniques,
            "search": search_id, "is_alert": is_alert}


class SiemInvestigation:
    def __init__(self, search: SearchFn, siem_name: str, emit: Optional[EmitFn] = None, llm=None, model: str = "",
                 lookback_days: int = 30, max_searches: int = 16, time_budget: float = 60.0,
                 llms: Optional[List[Tuple[Any, str]]] = None):
        self.search_fn = search
        self.siem_name = siem_name
        self.emit = emit
        # Models to try in order; the next one takes over when a model is refused
        self._llms = list(llms or ([(llm, model)] if llm is not None else []))
        self.llm, self.model = self._llms.pop(0) if self._llms else (None, "")
        self.models_tried: List[str] = [self.model] if self.model else []
        self.ctx = Context(lookback_days=max(1, min(90, int(lookback_days))))
        self.max_searches = max(3, min(30, int(max_searches)))
        self.time_budget = max(15.0, min(180.0, float(time_budget)))

    async def _log(self, text: str) -> None:
        if self.emit:
            try:
                await self.emit(text)
            except Exception:
                pass

    async def _run_one(self, ask, report: Report, budget: Budget) -> Tuple[Any, Optional[SearchResult], Optional[str], EventQuery]:
        # A standard check (Ask) builds its search from the catalog; a question the AI wrote carries its checked search
        query = ask.query if isinstance(ask, AiQuestion) else ask.question.build(report.facts, ask.entity, self.ctx)
        timeout = max(3.0, min(SEARCH_TIMEOUT, budget.seconds_left))
        try:
            result = await asyncio.wait_for(self.search_fn(query), timeout=timeout)
            return ask, result, None, query
        except asyncio.TimeoutError:
            return ask, None, "The SIEM did not answer in time.", query
        except SearchError as e:
            return ask, None, str(e), query
        except Exception as e:
            return ask, None, f"Search failed: {type(e).__name__}: {str(e)[:200]}", query

    async def _run_round(self, asks: List[Any], report: Report, budget: Budget) -> int:
        asks = asks[:budget.searches_left]
        if not asks or budget.seconds_left <= 2:
            return 0
        budget.used += len(asks)
        outcomes = await asyncio.gather(*(self._run_one(a, report, budget) for a in asks))
        # The fleet size first: other readings compare against it
        outcomes.sort(key=lambda o: 0 if isinstance(o[0], Ask) and o[0].question.id == "fleet" else 1)
        for ask, result, error, query in outcomes:
            if isinstance(ask, AiQuestion):
                self._record_ai(ask, result, error, query, report)
            else:
                self._record(ask, result, error, query, report)
        return len(asks)

    def _record_ai(self, q: AiQuestion, result: Optional[SearchResult], error: Optional[str], query: EventQuery, report: Report) -> None:
        """A question the AI wrote: its answer is summarised in code (counts, what stands out); no signals."""
        f = report.facts
        sid = f"S{len([d for d in report.done if not d.get('hidden')]) + 1}"
        first = (query.entities or query.any_entities or [None])[0]
        entry: Dict[str, Any] = {
            "id": sid, "qid": "ai", "origin": "ai", "question": q.question, "round": q.round, "reason": q.why,
            "entity": {"kind": first.kind, "value": first.value} if first else None,
            "query": query.describe(), "hidden": False,
        }
        if result is None:
            entry.update({"answer": f"The search failed: {error}", "error": error, "total": None})
            report.done.append(entry)
            return
        entry.update({
            "answer": ai_questions.read(result), "error": None, "total": result.total, "exact": result.total_is_exact,
            "host_count": result.host_count, "first_seen": result.first_seen, "last_seen": result.last_seen,
            "facets": {k: v[:6] for k, v in result.facets.items()},
            "events": [_compact_event(e, sid) for e in result.events[:EVENTS_KEPT]],
            "link": result.link, "took_ms": result.took_ms, "signals": [],
        })
        report.done.append(entry)
        report.results.append(result)
        if q.timeline:
            for e in result.events:
                if e.id and e.id not in report.events:
                    report.events[e.id] = _compact_event(e, sid)
        # New accounts, addresses and hosts it found become leads for the follow-ups
        known = {x.key() for x in f.all() + report.pivots}
        for facet, kind in (("user", USER), ("src_ip", IP), ("host", HOST)):
            for v in result.facets.get(facet, [])[:2]:
                ent = Entity(kind=kind, value=str(v["value"]), fields=["agent.name"] if kind == HOST else [], origin="found in results")
                if ent.key() not in known and ent.value:
                    report.pivots.append(ent)
                    known.add(ent.key())

    async def _ai_plan(self, report: Report, budget: Budget, round_no: int, options: Optional[List[str]], k: int):
        """The AI's questions for this round (and, after round 1, the standard checks it picks). None without a model."""
        while self.llm is not None and budget.seconds_left > SUMMARY_RESERVE + 10:
            current = self.llm
            grounding = ai_questions.grounding_for(self.raw, self.observables, report.results)
            try:
                plan = await asyncio.wait_for(
                    ai_questions.ask(self.llm, report.facts, self.raw, self.siem_name, self.ctx.lookback_days,
                                     [d for d in report.done if not d.get("hidden")], grounding, k, options),
                    timeout=max(8.0, min(45.0, budget.seconds_left - SUMMARY_RESERVE)))
            except asyncio.TimeoutError:
                plan = ai_questions.Plan(error="The model did not answer in time.")
            if plan.error is None:
                for q in plan.questions:
                    q.round = round_no
                if plan.refused:
                    report.planner_notes.append(
                        f"Round {round_no}: {plan.refused} of the AI's questions were left out (a value not found in the "
                        "alert or the results, or a search already done).")
                return plan
            self._model_failed(plan.error, report)
            if self.llm is current:
                return None
        return None

    def _record(self, ask: Ask, result: Optional[SearchResult], error: Optional[str], query: EventQuery, report: Report) -> None:
        f = report.facts
        sid = f"S{len([d for d in report.done if not d.get('hidden')]) + 1}" if not ask.question.hidden else f"H{len(report.done) + 1}"
        question = ask.question.ask(f, ask.entity, self.ctx)
        entry: Dict[str, Any] = {
            "id": sid, "qid": ask.question.id, "origin": "standard", "question": question, "round": ask.round,
            "reason": ask.reason,
            "entity": {"kind": ask.entity.kind, "value": ask.entity.value} if ask.entity else None,
            "query": query.describe(), "hidden": ask.question.hidden,
        }
        if result is None:
            entry.update({"answer": f"The search failed: {error}", "error": error, "total": None})
            report.done.append(entry)
            return
        finding: Finding = ask.question.read(f, ask.entity, result, self.ctx)
        for s in finding.signals:
            s.search = sid
        entry.update({
            "answer": finding.answer, "error": None, "total": result.total, "exact": result.total_is_exact,
            "host_count": result.host_count, "first_seen": result.first_seen, "last_seen": result.last_seen,
            "facets": {k: v[:6] for k, v in result.facets.items()},
            "events": [_compact_event(e, sid) for e in result.events[:EVENTS_KEPT]],
            "link": result.link, "took_ms": result.took_ms, "signals": [s.id for s in finding.signals],
        })
        report.done.append(entry)
        report.results.append(result)
        for s in finding.signals:
            if not any(x["id"] == s.id and x["text"] == s.text for x in report.signals):
                report.signals.append(s.to_dict())
        if ask.question.timeline:
            for e in result.events:
                if e.id and e.id not in report.events:
                    report.events[e.id] = _compact_event(e, sid)
        known = {x.key() for x in f.all() + report.pivots}
        for p in finding.pivots:
            if p.key() not in known and p.value:
                report.pivots.append(p)
                known.add(p.key())

    async def _log_round(self, report: Report, start: int) -> None:
        for d in report.done[start:]:
            if not d.get("hidden"):
                await self._log(f"[SIEM] {d['question']} → {d['answer']}")

    async def _follow_ups(self, report: Report, budget: Budget, round_no: int) -> List[Any]:
        """The next round: questions the AI writes from what was found, and standard checks it picks."""
        options = candidates(report, round_no)[:30]
        k = min(MAX_FOLLOW_UPS_PER_ROUND, budget.searches_left)
        if k <= 0:
            return []
        texts = [a.question.ask(report.facts, a.entity, self.ctx) for a in options]
        plan = await self._ai_plan(report, budget, round_no, texts, k)
        if plan is not None:
            chosen: List[Any] = []
            for n, why in plan.picks:
                a = options[n]
                a.reason = why
                chosen.append(a)
            chosen += plan.questions
            if not chosen:
                report.planner_notes.append(f"Round {round_no}: the AI saw nothing more worth searching.")
            return chosen
        if not options:
            return []
        # Without the model: the most useful follow-ups by the fixed order, one per question, the
        # alert's own entities before leads found in results
        own = {e.key() for e in report.facts.all()}
        options.sort(key=lambda a: 0 if (a.entity is None or a.entity.key() in own) else 1)
        chosen, used = [], set()
        for a in options:
            if a.question.id not in used:
                a.reason = "Chosen by the fixed order: the model was unavailable."
                chosen.append(a)
                used.add(a.question.id)
            if len(chosen) >= k:
                break
        return chosen

    def _model_failed(self, error: str, report: Report) -> None:
        """Note a model failure once, in plain words. A model that refuses (no access, unknown model) is not
        asked again: the next model in line takes over, or the fixed order when none is left."""
        message, permanent = planner.explain(error, self.model)
        if permanent:
            planner.mark_refused(self.model)
        if permanent and self._llms:
            self.llm, self.model = self._llms.pop(0)
            self.models_tried.append(self.model)
            report.planner_notes.append(f"{message} Switched to {self.model}.")
            return
        if not any(message in n for n in report.planner_notes):
            report.planner_notes.append(f"{message} Follow-ups used the fixed order and the summary lists the answers.")
        if permanent:
            self.llm = None

    async def run(self, raw: Dict[str, Any], observables: Optional[Dict[str, List[str]]] = None,
                  alert_id: str = "", fallback_time: Optional[datetime] = None) -> Dict[str, Any]:
        started = time.monotonic()
        budget = Budget(max_searches=self.max_searches, deadline=started + self.time_budget)
        facts = extract(raw, observables, alert_id, fallback_time)
        report = Report(facts=facts)
        self.raw, self.observables = raw, observables
        await self._log(f"[SIEM] Investigating in {self.siem_name}: {len(facts.all())} entities to search around the alert")

        # Round 1: the AI writes the questions for this alert while the standard checks run (they give the Judge
        # facts computed in code, and keep the investigation going without a model)
        core = first_round(facts)
        ai_k = min(ai_questions.MAX_PER_ROUND, max(0, self.max_searches - len(core)))
        ai_task = asyncio.create_task(self._ai_plan(report, budget, 1, None, ai_k)) if self.llm is not None and ai_k else None
        await self._run_round(core, report, budget)
        await self._log_round(report, 0)
        visible = [d for d in report.done if not d.get("hidden")]
        if visible and all(d.get("error") for d in visible):
            if ai_task:
                ai_task.cancel()
            return self._finish(report, started, status="error",
                                message=f"{self.siem_name} searches failed: {visible[0]['error']}")
        if ai_task:
            plan = await ai_task
            if plan and plan.questions:
                start = len(report.done)
                for q in plan.questions:
                    await self._log(f"[SIEM] The AI asks: {q.question}" + (f" ({q.why})" if q.why else ""))
                await self._run_round(plan.questions, report, budget)
                await self._log_round(report, start)

        for round_no in range(2, MAX_ROUNDS + 1):
            needed = (SUMMARY_RESERVE + 10) if self.llm is not None else 8
            if budget.searches_left <= 0 or budget.seconds_left < needed:
                break
            asks = await self._follow_ups(report, budget, round_no)
            if not asks:
                break
            start = len(report.done)
            for a in asks:
                label = a.question if isinstance(a, AiQuestion) else a.question.ask(facts, a.entity, self.ctx)
                why = a.why if isinstance(a, AiQuestion) else a.reason
                await self._log(f"[SIEM] Following up: {label}" + (f" ({why})" if why else ""))
            await self._run_round(asks, report, budget)
            await self._log_round(report, start)

        story = None
        while self.llm is not None and budget.seconds_left > 6:
            current = self.llm
            try:
                story, error = await asyncio.wait_for(
                    planner.summarize(self.llm, facts.to_dict(), report.done, report.signals),
                    timeout=max(5.0, min(45.0, budget.seconds_left)))
            except asyncio.TimeoutError:
                story, error = None, "The model did not answer in time."
            if not error:
                break
            self._model_failed(error, report)
            if self.llm is current:
                break
        return self._finish(report, started, story=story)

    def _finish(self, report: Report, started: float, status: str = "complete", message: str = "",
                story: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        f = report.facts
        visible = [d for d in report.done if not d.get("hidden")]
        failed = [d for d in visible if d.get("error")]
        if status == "complete" and failed:
            status = "partial"
            message = f"{len(failed)} of {len(visible)} searches failed."
        if story is None:
            story = {"summary": self._plain_summary(report, visible), "written_by": "fallback",
                     "key_findings": [s["text"] for s in report.signals if s["direction"] == "raises"][:5]
                     or [s["text"] for s in report.signals[:5]],
                     "open_questions": []}
        alert_event = {"id": f.alert_id, "time": iso_utc(f.time), "rule": f.rule[:200], "rule_id": f.rule_id,
                       "level": f.level, "host": f.host.value if f.host else "", "users": [u.value for u in f.users[:2]],
                       "src_ip": (f.ips[0].value if f.ips else ""), "dst_ip": "", "process": "", "command": "",
                       "summary": "This alert", "techniques": f.techniques, "search": "", "is_alert": True}
        events = [e for e in report.events.values() if e["id"] != f.alert_id]
        if len(events) > TIMELINE_MAX - 1:
            # Keep the most serious, then the closest in time
            events = sorted(events, key=lambda e: -e["level"])[:TIMELINE_MAX - 1]
        timeline = sorted(events + [alert_event], key=lambda e: e["time"] or "")
        return {
            "status": status,
            "message": message,
            "siem": self.siem_name,
            "summary": story.get("summary", ""),
            "key_findings": story.get("key_findings", []),
            "open_questions": story.get("open_questions", []),
            "summary_by": "fallback" if story.get("written_by") == "fallback" else "model",
            "signals": report.signals,
            "searches": [d for d in report.done if not d.get("hidden")],
            "timeline": timeline,
            "scope": self._scope(report),
            "entities": f.to_dict()["entities"],
            "collector_host": f.host.value if f.host and f.host_is_collector else None,
            "fleet_size": self.ctx.fleet_size,
            "lookback_days": self.ctx.lookback_days,
            "notes": report.planner_notes,
            "stats": {"searches": len(visible), "failed": len(failed), "rounds": max([d["round"] for d in visible] or [0]),
                      "duration_ms": int((time.monotonic() - started) * 1000),
                      "model": self.model if self.llm is not None else "", "models_tried": self.models_tried},
        }

    def _plain_summary(self, report: Report, visible: List[Dict[str, Any]]) -> str:
        """Without the model: what the signals say, strongest first (no story, only facts)."""
        order = {"strong": 0, "moderate": 1, "weak": 2}
        raises = sorted([s for s in report.signals if s["direction"] == "raises"], key=lambda s: order.get(s["strength"], 3))
        lowers = sorted([s for s in report.signals if s["direction"] == "lowers"], key=lambda s: order.get(s["strength"], 3))
        parts = [f"{len(visible)} searches in {self.siem_name}."]
        if raises:
            parts.append("Raising concern: " + " ".join(s["text"] for s in raises[:3]))
        if lowers:
            parts.append("Lowering concern: " + " ".join(s["text"] for s in lowers[:2]))
        if not raises and not lowers:
            parts.append("Nothing in the searches made the alert more or less worrying.")
        return " ".join(parts)

    def _scope(self, report: Report) -> Dict[str, List[str]]:
        """Hosts, accounts and addresses the searches tied to this alert."""
        f = report.facts
        hosts = [f.host.value] if f.host and not f.host_is_collector else []
        users = [u.value for u in f.users]
        ips = [i.value for i in f.ips]
        for d in report.done:
            facets = d.get("facets") or {}
            if d["qid"] in ("ip_spread", "user_around", "ip_success", "domain_contacts", "hash_spread", "process_spread"):
                hosts += [str(v["value"]) for v in facets.get("host", [])[:5]]
            if d["qid"] in ("host_around", "ip_spread", "ip_success", "domain_contacts", "ip_history"):
                users += [str(v["value"]) for v in facets.get("user", [])[:5]]
            if d["qid"] in ("host_around", "user_around", "user_failures"):
                ips += [str(v["value"]) for v in facets.get("src_ip", [])[:5]]
        dedupe = lambda xs: list(dict.fromkeys(x for x in xs if x))[:12]
        return {"hosts": dedupe(hosts), "users": dedupe(users), "ips": dedupe(ips)}
