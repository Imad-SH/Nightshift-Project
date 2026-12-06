"""
Rules as stored in a rule set, and the coverage they add up to.

A stored rule:
    {"key", "rule_id", "name", "description", "use_case", "logic", "false_positives", "severity",
     "source", "format", "mappings": [...], "unknown_ids": [...]}
A mapping (attack.new_mapping): tactic / technique / sub, where it came from ("tag" in the export,
"ai" suggestion, "manual" edit) and its status: tags and manual edits are "accepted"; AI suggestions
are "pending" until an analyst accepts or rejects them. Only accepted mappings count and export.
"""
from typing import Any, Dict, List, Optional

from .attack import AttackIndex, mappings_from_tags
from .parsers import ParsedFile

ORIGINS = ("tag", "ai", "manual")
STATUSES = ("accepted", "pending", "rejected")


def rules_from_files(index: AttackIndex, files: List[ParsedFile], start: int = 0) -> List[Dict[str, Any]]:
    rules = []
    n = start
    for f in files:
        for parsed in f.rules:
            n += 1
            pairs = list(parsed.pairs)
            for tactic_ref, name in parsed.technique_names:
                code = index.technique_by_name(name)
                pairs.append((tactic_ref, code) if code else (tactic_ref, None))
            # ATT&CK comes only from the fields the reader took it from: never from the rule's name
            mappings, unknown, replaced = mappings_from_tags(index, pairs, list(parsed.tactic_refs), parsed.technique_ids)
            name = parsed.name or parsed.rule_id or "Untitled rule"
            # Wazuh rules have only a description, which is also their name: keep it once
            same = bool(parsed.description.strip()) and parsed.description.strip() == name.strip()
            description = "" if same else parsed.description
            extra: Dict[str, Any] = {}
            if same:
                extra["description_is_name"] = True
            rules.append({
                **extra,
                "key": f"r{n}",
                "rule_id": parsed.rule_id, "name": name,
                "description": description, "use_case": parsed.use_case, "logic": parsed.logic,
                "false_positives": parsed.false_positives, "severity": parsed.severity,
                "source": f.name, "format": f.format, "mappings": mappings, "unknown_ids": unknown,
                # Retired ATT&CK IDs in the export, moved to the ID that replaced them
                "replaced_ids": replaced,
            })
    return rules


def accepted(rule: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [m for m in rule.get("mappings", []) if m.get("status") == "accepted"]


def export_rows(rule: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Accepted mappings as rows to export: a tactic-only row drops out once a technique covers its tactic."""
    rows = accepted(rule)
    with_technique = {m.get("tactic") for m in rows if m.get("technique")}
    return [m for m in rows if m.get("technique") or m.get("tactic") not in with_technique]


def has_technique(rule: Dict[str, Any]) -> bool:
    return any(m.get("technique") for m in accepted(rule))


def has_pending(rule: Dict[str, Any]) -> bool:
    return any(m.get("status") == "pending" for m in rule.get("mappings", []))


def needs_mapping(rule: Dict[str, Any]) -> bool:
    """A rule the AI may map: no accepted technique yet, and no suggestion waiting for review."""
    return not has_technique(rule) and not has_pending(rule)


SCOPES = ("unmapped", "all")


def suggestion_keys(rules: List[Dict[str, Any]], scope: str = "unmapped", again: bool = False,
                    wanted: Optional[List[str]] = None) -> List[str]:
    """
    The rules an AI run asks about:
    - wanted: those rules, whatever their state (an analyst asked for them one by one);
    - "all": every rule without suggestions already waiting for review, mapped ones included;
    - "unmapped": rules without an accepted technique, skipping those the AI already saw unless again.
    """
    if wanted:
        chosen = set(wanted)
        return [r["key"] for r in rules if r.get("key") in chosen]
    if scope == "all":
        return [r["key"] for r in rules if not has_pending(r)]
    return [r["key"] for r in rules if needs_mapping(r) and (again or not r.get("ai_done"))]


def _triple(m: Dict[str, Any]) -> tuple:
    return (m.get("tactic"), m.get("technique"), m.get("sub"))


def new_suggestions(rule: Dict[str, Any], proposed: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    The AI's proposals for a rule minus what the rule already has: mapped, waiting, or rejected (an
    analyst said no to it once; asking again must not bring it back).
    """
    known = {_triple(m) for m in rule.get("mappings", [])}
    return [m for m in proposed if _triple(m) not in known]


def take_answer(rule: Dict[str, Any], proposed: List[Dict[str, Any]], reason: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Add the AI's new suggestions to a rule and return them. When nothing is new, the AI's reason why is
    kept on the rule ("ai_no_match"); it stands for this answer only, so a later answer replaces or clears it.
    """
    fresh = new_suggestions(rule, proposed)
    rule["mappings"] = rule.get("mappings", []) + fresh
    if fresh or not reason:
        rule.pop("ai_no_match", None)
    else:
        rule["ai_no_match"] = reason
    return fresh


def rule_state(rule: Dict[str, Any]) -> str:
    if has_pending(rule):
        return "review"
    if has_technique(rule):
        return "mapped"
    if accepted(rule):
        return "tactics"
    return "unmapped"


def summarize(index: AttackIndex, rules: List[Dict[str, Any]]) -> Dict[str, Any]:
    states = {"mapped": 0, "review": 0, "tactics": 0, "unmapped": 0}
    techniques, subs, pending = set(), set(), 0
    per_tactic: Dict[str, set] = {t["id"]: set() for t in index.tactics}
    origins = {"tag": 0, "ai": 0, "manual": 0}
    for rule in rules:
        states[rule_state(rule)] += 1
        for m in rule.get("mappings", []):
            if m.get("status") == "pending":
                pending += 1
            if m.get("status") != "accepted" or not m.get("technique"):
                continue
            origins[m.get("origin", "tag")] = origins.get(m.get("origin", "tag"), 0) + 1
            techniques.add(m["technique"])
            if m.get("sub"):
                subs.add(m["sub"])
            if m.get("tactic") in per_tactic:
                per_tactic[m["tactic"]].add(m["technique"])
    return {
        "rules": len(rules), "mapped": states["mapped"], "review": states["review"],
        "tactic_only": states["tactics"], "unmapped": states["unmapped"], "pending_mappings": pending,
        "techniques": len(techniques), "subtechniques": len(subs), "origins": origins,
        "unknown_ids": sorted({u for r in rules for u in r.get("unknown_ids", [])}),
        "coverage": [{"id": t["id"], "name": t["name"], "covered": len(per_tactic[t["id"]]), "total": len(t["techniques"])}
                     for t in index.tactics],
        "attack_version": index.version,
    }
