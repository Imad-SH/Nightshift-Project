"""
AI suggestions for rules the export left without ATT&CK techniques.

An administrator chooses the model in LLM Settings, next to the agents (one per environment, cloud or
local, like them); with none chosen, Agent-03's model does it. Extra instructions written there are added
to the prompt. The model reads each rule's name, description and logic and proposes up to
three mappings, with a confidence and a one-sentence reason, or, when it proposes none, one sentence
saying why (kept on the rule as "ai_no_match"). Every proposal is checked against the ATT&CK
version in use (unknown IDs are dropped, a technique always sits under one of its own tactics) and stored
as "pending": it counts only once an analyst accepts it.
"""
import json
import logging
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .attack import AttackIndex, new_mapping, resolve

logger = logging.getLogger(__name__)

BATCH = 6
MAX_PER_RULE = 3
DEFAULT_CLOUD_URL = "https://api.tokenfactory.nebius.com/v1/"


def agent3_choice() -> Dict[str, str]:
    """Agent-03's model as LLM Settings configure it."""
    from app.core.config import settings
    if settings.ai_architecture == "LOCAL":
        return {"architecture": "LOCAL", "model": settings.local_agent3_model or "llama3"}
    return {"architecture": "API",
            "model": settings.agent3_model or settings.ai_judge_model or settings.nebius_judge_model or "deepseek-ai/DeepSeek-V4-Pro"}


def current_choice() -> Dict[str, str]:
    """The model rules mapping uses, in the environment LLM Settings select: its own, otherwise Agent-03's."""
    from app.core.config import settings
    agent3 = agent3_choice()
    own = (settings.local_rules_mapping_model if agent3["architecture"] == "LOCAL" else settings.rules_mapping_model) or ""
    if own.strip():
        return {"source": "rules_mapping", "architecture": agent3["architecture"], "model": own.strip()}
    return {"source": "agent3", **agent3}


def describe(architecture: str, model: str) -> Dict[str, Any]:
    """Where a model runs, and whether the credentials it needs are set."""
    from app.core.config import settings
    if architecture == "LOCAL":
        base_url = settings.local_base_url
        return {"model": model, "local": True, "host": urlparse(base_url or "").hostname or "", "configured": bool(base_url)}
    base_url = settings.nebius_base_url or DEFAULT_CLOUD_URL
    return {"model": model, "local": False, "host": urlparse(base_url).hostname or "", "configured": bool(settings.nebius_api_key)}


def model_info() -> Dict[str, Any]:
    """Which model the suggestions use, and whether rule text leaves the network to reach it."""
    choice = current_choice()
    return {**describe(choice["architecture"], choice["model"]), "source": choice["source"]}


def _llm(architecture: Optional[str] = None, model: Optional[str] = None, timeout: int = 120, max_tokens: int = 4096):
    from langchain_openai import ChatOpenAI
    from app.core.config import settings
    if architecture is None or model is None:
        choice = current_choice()
        architecture, model = choice["architecture"], choice["model"]
    if architecture == "LOCAL":
        base_url, api_key = settings.local_base_url, "ollama"
    else:
        base_url = settings.nebius_base_url or DEFAULT_CLOUD_URL
        api_key = settings.nebius_api_key
    return ChatOpenAI(model_name=model, openai_api_key=api_key, openai_api_base=base_url,
                      temperature=0.1, max_tokens=max_tokens, timeout=timeout)


def explain_error(error: Exception, model: str, host: str) -> str:
    """A provider error in plain words, with what to do about it."""
    text = str(error)
    low = text.lower()
    if "model_not_found" in low or "does not exist" in low or ("404" in low and "model" in low):
        return f"The provider has no model called “{model}”. Check the name, as the provider spells it."
    if "access to model" in low or "not have access" in low:
        return f"Your provider account has no access to “{model}”. Choose another model, or enable this one with the provider."
    if "401" in low or "403" in low or "unauthorized" in low or "invalid api key" in low or "authentication" in low:
        return "The provider refused the key: check it in LLM Settings."
    if "timed out" in low or "timeout" in low:
        return "The model did not answer in time. Try again, or choose a faster model."
    if "connect" in low or "connection" in low or "name or service" in low:
        return f"{host or 'The model'} could not be reached: check the address in LLM Settings."
    return text[:300]


def build_prompt(index: AttackIndex, rules: List[Dict[str, Any]]) -> str:
    from app.core.config import settings
    extra = (settings.rules_mapping_prompt or "").strip()[:2000]
    extra_block = f"\nAdditional instructions from the administrator:\n{extra}\n" if extra else ""
    tactics = "\n".join(f"- {t['id']} {t['name']}" for t in index.tactics)
    items = []
    for rule in rules:
        hints = [index.tactic_name(m["tactic"]) for m in rule.get("mappings", [])
                 if m.get("status") == "accepted" and m.get("tactic") and not m.get("technique")]

        def described(status: str) -> List[str]:
            return [f"{m['tactic']} {m.get('sub') or m['technique']} {index.name(m.get('sub') or m['technique'])}"
                    for m in rule.get("mappings", []) if m.get("technique") and (m.get("status") in status.split("|"))]
        item = {
            "key": rule["key"],
            "name": rule.get("name", "")[:300],
            "description": (rule.get("description") or "")[:900],
            "use_case": (rule.get("use_case") or "")[:600],
            "logic": (rule.get("logic") or "")[:1500],
            "source": rule.get("format", ""),
            "tactics_already_tagged": hints,
        }
        # Asked again about a rule: what it has and what an analyst turned down, so the answer brings something new
        if described("accepted|pending"):
            item["already_mapped"] = described("accepted|pending")[:12]
        if described("rejected"):
            item["rejected_by_analyst"] = described("rejected")[:12]
        items.append(item)
    return f"""You are a detection engineer. Map each SIEM detection rule below to MITRE ATT&CK Enterprise{f' v{index.version}' if index.version else ''}.

Tactics of this ATT&CK version (use these IDs):
{tactics}

For each rule, propose the techniques the rule actually detects: the most specific sub-technique when the
rule's logic or description shows it, otherwise the technique. Propose at most {MAX_PER_RULE} mappings per
rule, the strongest first, and none when the rule gives no evidence of attacker behaviour (an empty list is
a valid answer). Use only real ATT&CK IDs. Respect tactics_already_tagged when they fit the rule.
Never propose a mapping listed in a rule's already_mapped or rejected_by_analyst: propose only other
techniques the rule really detects, or none.

confidence is 0-100: how sure you are that the rule detects this technique.
reason is one short sentence citing what in the rule shows it.

When you propose no mapping for a rule, give no_match instead: one short sentence, in plain words a
security analyst understands, saying why. For example: the rule checks a configuration setting rather
than attacker activity; the name, description and logic are too vague to tell what it detects; it only
groups or counts other rules' alerts; it reports system health or errors, not an attack; everything it
detects is already in already_mapped or rejected_by_analyst. Cite what in the rule shows it.

Answer with JSON only, no prose:
{{"rules": [{{"key": "<rule key>", "mappings": [{{"tactic": "TA0006", "technique": "T1110", "subtechnique": "T1110.001", "confidence": 85, "reason": "..."}}]}},
           {{"key": "<another rule key>", "mappings": [], "no_match": "..."}}]}}
Use null for subtechnique when there is none.
{extra_block}
Rules:
{json.dumps(items, ensure_ascii=False, indent=1)}"""


MAX_NO_MATCH = 300


def _answer_items(text: str) -> List[Dict[str, Any]]:
    """The per-rule items of the model's JSON; tolerant of <think> blocks and fences around it."""
    cleaned = re.sub(r"<think>.*?</think>", "", text or "", flags=re.DOTALL).strip()
    fenced = re.search(r"```(?:json)?\s*(\{.*\})\s*```", cleaned, flags=re.DOTALL)
    if fenced:
        cleaned = fenced.group(1)
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("The model did not answer with JSON")
    data = json.loads(cleaned[start:end + 1])
    return [item for item in data.get("rules") or [] if isinstance(item, dict) and item.get("key")]


def parse_answer(text: str) -> Dict[str, List[Dict[str, Any]]]:
    """The model's proposals, keyed by rule key."""
    return {str(item["key"]): [m for m in item.get("mappings") or [] if isinstance(m, dict)]
            for item in _answer_items(text)}


def parse_no_match(text: str) -> Dict[str, str]:
    """Why the model proposed nothing for a rule, keyed by rule key (rules it gave a reason for)."""
    out: Dict[str, str] = {}
    for item in _answer_items(text):
        reason = " ".join(str(item.get("no_match") or "").split())[:MAX_NO_MATCH]
        if reason:
            out[str(item["key"])] = reason
    return out


def to_mappings(index: AttackIndex, proposals: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Valid proposals as pending mappings, each (tactic, technique, sub) once."""
    result: List[Dict[str, Any]] = []
    seen = set()
    for p in proposals[:MAX_PER_RULE]:
        code = index.current(str(p.get("subtechnique") or p.get("technique") or ""))
        if code is None and p.get("subtechnique"):
            code = index.current(str(p.get("technique") or ""))
        if code is None:
            continue
        tactic = index.tactic_id(p.get("tactic"))
        rows = resolve(index, tactic, code)
        if not rows:
            continue
        row = rows[0]
        if row in seen:
            continue
        seen.add(row)
        try:
            confidence: Optional[int] = max(0, min(100, int(p.get("confidence"))))
        except (TypeError, ValueError):
            confidence = None
        reason = str(p.get("reason") or "").strip()[:400] or None
        result.append(new_mapping(row[0], row[1], row[2], "ai", status="pending", confidence=confidence, reason=reason))
    return result


async def suggest_with_reasons(index: AttackIndex, rules: List[Dict[str, Any]]
                               ) -> Tuple[Dict[str, List[Dict[str, Any]]], Dict[str, str]]:
    """
    Pending mappings for one batch of rules, keyed by rule key (rules with no evidence get []), and,
    for the rules the model proposed nothing for, its reason in one sentence.
    """
    llm = _llm()
    response = await llm.ainvoke(build_prompt(index, rules))
    text = getattr(response, "content", "") or ""
    answer = parse_answer(text)
    keys = {rule["key"] for rule in rules}
    return ({rule["key"]: to_mappings(index, answer.get(rule["key"], [])) for rule in rules},
            {k: v for k, v in parse_no_match(text).items() if k in keys})


async def suggest(index: AttackIndex, rules: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """Pending mappings for one batch of rules, keyed by rule key (rules with no evidence get [])."""
    return (await suggest_with_reasons(index, rules))[0]
