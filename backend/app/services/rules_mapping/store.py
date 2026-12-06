"""
Rule sets in the database: who sees them, every change to their mappings, and the background job
that asks the AI for suggestions.

Private to the importer (the owner) unless shared: with chosen people and/or with everyone on the
platform, each either able to view (open, export) or to edit (import files, review, map, ask the AI).
Only the owner deletes a set or changes who has access. Changes lock the row (SELECT ... FOR UPDATE)
so the AI job and an analyst's review never overwrite each other.
"""
import asyncio
import copy
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from app.core.database import AsyncSessionLocal
from app.models.rule_set import RuleSetModel, RuleSetShareModel
from app.services import mitre_service

from . import ai
from .attack import AttackIndex, new_mapping, resolve
from .mapping import SCOPES, needs_mapping, rules_from_files, suggestion_keys, summarize, take_answer
from .parsers import FIELD_SOURCES, ParsedFile

logger = logging.getLogger(__name__)

PRIVATE, SHARED = "private", "shared"
VIEW, EDIT, OWNER = "view", "edit", "owner"
ROLES = (VIEW, EDIT)
MAX_RULES = 20000
MAX_PEOPLE = 200

_index_cache: Dict[str, Any] = {"of": None, "index": None}
# Rule set id -> its running AI job
_jobs: Dict[str, asyncio.Task] = {}


class NotFound(Exception):
    pass


class Forbidden(Exception):
    pass


class Conflict(Exception):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


async def attack() -> Tuple[AttackIndex, List[Dict[str, Any]]]:
    """The ATT&CK index and matrix in use (rebuilt when MITRE data changes)."""
    matrix = await mitre_service.get_mitre_matrix()
    if _index_cache["of"] is not matrix:
        _index_cache["index"] = AttackIndex(matrix, mitre_service.status().get("version"), mitre_service.revoked_ids())
        _index_cache["of"] = matrix
    return _index_cache["index"], matrix


def visible_to(username: str):
    """The sets a user may open: their own, those shared with everyone, and those shared with them."""
    shared_with_them = select(RuleSetShareModel.set_id).where(RuleSetShareModel.username == username)
    return or_(RuleSetModel.owner == username, RuleSetModel.visibility == SHARED, RuleSetModel.id.in_(shared_with_them))


def effective_role(owner: str, visibility: str, share_role: Optional[str], people: Dict[str, str], username: str) -> Optional[str]:
    """
    What a user may do with a rule set: "owner", "edit", "view", or None when they cannot open it.
    Being shared with personally and with everyone add up: the stronger of the two counts.
    """
    if username == owner:
        return OWNER
    roles = set()
    if username in people:
        roles.add(people[username] if people[username] in ROLES else VIEW)
    if visibility == SHARED:
        roles.add(share_role if share_role in ROLES else VIEW)
    return EDIT if EDIT in roles else VIEW if roles else None


def role_of(row: RuleSetModel, username: str) -> Optional[str]:
    return effective_role(row.owner, row.visibility, row.share_role,
                          {s.username: s.role for s in row.shares or []}, username)


def access_view(row: RuleSetModel) -> Dict[str, Any]:
    """Who has access, for the share dialog: everyone (and what they may do), then each person."""
    return {
        "everyone": (row.share_role if row.share_role in ROLES else VIEW) if row.visibility == SHARED else None,
        "people": [{"username": s.username, "name": s.name or s.username, "role": s.role if s.role in ROLES else VIEW}
                   for s in row.shares or []],
    }


def _job_view(set_id: str, job: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not job:
        return None
    job = dict(job)
    if job.get("status") == "running" and set_id not in _jobs:
        job["status"] = "interrupted"   # the server restarted while it ran
    return job


def serialize(row: RuleSetModel, username: str, with_rules: bool = False) -> Dict[str, Any]:
    role = role_of(row, username)
    data = {
        "id": row.id, "name": row.name, "owner": row.owner, "owner_name": row.owner_name or row.owner,
        "visibility": row.visibility, "mine": row.owner == username,
        # What this user may do ("owner", "edit" or "view"), and who has access
        "role": role, "can_edit": role in (OWNER, EDIT), "access": access_view(row),
        # Sets imported before files recorded their fields get the format's defaults
        "sources": [{**s, "fields": s.get("fields") or FIELD_SOURCES.get(s.get("format", ""), {})} for s in row.sources or []],
        "summary": row.summary or {}, "ai_job": _job_view(row.id, row.ai_job),
        "attack_version": row.attack_version,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }
    if with_rules:
        data["rules"] = row.rules or []
    return data


async def list_sets(db: AsyncSession, username: str) -> List[Dict[str, Any]]:
    rows = (await db.execute(select(RuleSetModel).where(visible_to(username))
                             .order_by(RuleSetModel.updated_at.desc()))).scalars().all()
    return [serialize(r, username) for r in rows]


async def get_set(db: AsyncSession, set_id: str, username: str, lock: bool = False, owner_only: bool = False,
                  need: str = VIEW) -> RuleSetModel:
    """The rule set, if this user may do what is needed with it: "view", "edit" or "owner"."""
    query = select(RuleSetModel).where(RuleSetModel.id == set_id)
    if lock:
        query = query.with_for_update()
    row = (await db.execute(query)).scalar_one_or_none()
    role = role_of(row, username) if row is not None else None
    if role is None:
        raise NotFound()
    if (owner_only or need == OWNER) and role != OWNER:
        raise Forbidden(f"Only {row.owner_name or row.owner}, who owns this rule set, can do this")
    if need == EDIT and role not in (OWNER, EDIT):
        raise Forbidden(f"You can view this rule set but not change it. Ask {row.owner_name or row.owner} for edit access.")
    return row


def _sources(files: Iterable[ParsedFile]) -> List[Dict[str, Any]]:
    return [{"file": f.name, "format": f.format, "rules": len(f.rules), "warnings": f.warnings,
             "fields": f.fields or FIELD_SOURCES.get(f.format, {})} for f in files]


async def _commit(db: AsyncSession, row: RuleSetModel) -> None:
    """Commit, then reload the columns the database sets (updated_at), which async code cannot load lazily."""
    await db.commit()
    await db.refresh(row)


async def _save_rules(row: RuleSetModel, rules: List[Dict[str, Any]]) -> None:
    index, _ = await attack()
    row.rules = rules
    row.summary = summarize(index, rules)
    row.attack_version = index.version
    flag_modified(row, "rules")
    flag_modified(row, "summary")


async def create(db: AsyncSession, user: Dict[str, Any], name: str, files: List[ParsedFile]) -> Dict[str, Any]:
    index, _ = await attack()
    rules = rules_from_files(index, files)
    if not rules:
        raise ValueError("No rules were found in the uploaded files")
    if len(rules) > MAX_RULES:
        raise ValueError(f"More than {MAX_RULES} rules: split the export into smaller files")
    username = user.get("preferred_username")
    row = RuleSetModel(id=str(uuid.uuid4()), name=name[:200], owner=username, owner_name=user.get("name") or username,
                       visibility=PRIVATE, share_role=VIEW, shares=[], sources=_sources(files))
    await _save_rules(row, rules)
    db.add(row)
    await db.commit()
    await db.refresh(row)
    return serialize(row, username, with_rules=True)


async def add_files(db: AsyncSession, set_id: str, username: str, files: List[ParsedFile]) -> Dict[str, Any]:
    row = await get_set(db, set_id, username, lock=True, need=EDIT)
    index, _ = await attack()
    existing = copy.deepcopy(row.rules or [])
    last = max([int(r["key"][1:]) for r in existing if str(r.get("key", "")).startswith("r")] or [0])
    added = rules_from_files(index, files, start=last)
    if not added:
        raise ValueError("No rules were found in the uploaded files")
    if len(existing) + len(added) > MAX_RULES:
        raise ValueError(f"A rule set holds at most {MAX_RULES} rules")
    row.sources = (row.sources or []) + _sources(files)
    flag_modified(row, "sources")
    await _save_rules(row, existing + added)
    await _commit(db, row)
    return serialize(row, username, with_rules=True)


async def update_meta(db: AsyncSession, set_id: str, username: str, name: Optional[str], visibility: Optional[str]) -> Dict[str, Any]:
    """Rename (anyone who may edit), or share with everyone / make private (the owner only)."""
    row = await get_set(db, set_id, username, lock=True, need=OWNER if visibility is not None else EDIT)
    if name is not None and name.strip():
        row.name = name.strip()[:200]
    if visibility in (PRIVATE, SHARED):
        row.visibility = visibility
    await _commit(db, row)
    return serialize(row, username)


async def set_access(db: AsyncSession, set_id: str, username: str, everyone: Optional[str],
                     people: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Who has access, as the owner sets it: everyone on the platform (None, "view" or "edit"), and each
    person with their role. People left out lose their access; the owner always keeps theirs.
    """
    row = await get_set(db, set_id, username, lock=True, need=OWNER)
    if everyone not in (None, *ROLES):
        raise ValueError("Everyone's access must be view or edit")
    wanted: Dict[str, Tuple[str, str]] = {}
    for person in people:
        account = str(person.get("username") or "").strip()
        if not account or account == row.owner:
            continue
        role = person.get("role") or VIEW
        if role not in ROLES:
            raise ValueError("Each person's access must be view or edit")
        wanted[account] = (role, str(person.get("name") or account).strip()[:200])
    if len(wanted) > MAX_PEOPLE:
        raise ValueError(f"A rule set can be shared with at most {MAX_PEOPLE} people; share it with everyone instead")
    # Changed in place, so a person who stays keeps their record (and when it was shared)
    for share in list(row.shares):
        if share.username not in wanted:
            row.shares.remove(share)
        else:
            share.role = wanted[share.username][0]
    known = {s.username for s in row.shares}
    for account, (role, display) in wanted.items():
        if account not in known:
            row.shares.append(RuleSetShareModel(set_id=row.id, username=account, name=display, role=role, shared_by=username))
    row.visibility = SHARED if everyone else PRIVATE
    if everyone:
        row.share_role = everyone
    await _commit(db, row)
    return serialize(row, username)


async def delete(db: AsyncSession, set_id: str, username: str) -> None:
    row = await get_set(db, set_id, username, lock=True, owner_only=True)
    task = _jobs.pop(set_id, None)
    if task:
        task.cancel()
    await db.delete(row)
    await db.commit()


# ---- review and manual edits -------------------------------------------------------------------------

def _find(rules: List[Dict[str, Any]], key: str) -> Dict[str, Any]:
    for rule in rules:
        if rule.get("key") == key:
            return rule
    raise NotFound()


async def review(db: AsyncSession, set_id: str, username: str, decisions: List[Dict[str, str]],
                 bulk: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Accept or reject AI suggestions, one by one or all pending ones above a confidence."""
    row = await get_set(db, set_id, username, lock=True, need=EDIT)
    rules = copy.deepcopy(row.rules or [])
    wanted = {(d.get("rule"), d.get("mapping")): d.get("action") for d in decisions}
    min_conf = (bulk or {}).get("min_confidence")
    bulk_action = (bulk or {}).get("action")
    bulk_rules = set((bulk or {}).get("rules") or [])
    changed = 0
    for rule in rules:
        for m in rule.get("mappings", []):
            if m.get("status") != "pending":
                continue
            action = wanted.get((rule.get("key"), m.get("id")))
            if action is None and bulk_action in ("accept", "reject") and (not bulk_rules or rule.get("key") in bulk_rules):
                if min_conf is None or (m.get("confidence") or 0) >= int(min_conf):
                    action = bulk_action
            if action in ("accept", "reject"):
                m["status"] = "accepted" if action == "accept" else "rejected"
                m["reviewed_by"] = username
                m["reviewed_at"] = _now()
                changed += 1
    await _save_rules(row, rules)
    await _commit(db, row)
    result = serialize(row, username, with_rules=True)
    result["changed"] = changed
    return result


async def add_mapping(db: AsyncSession, set_id: str, username: str, key: str, tactic: Optional[str],
                      code: Optional[str], replaces: Optional[str] = None) -> Dict[str, Any]:
    """A mapping the analyst chose; it may replace a suggestion (marked rejected)."""
    row = await get_set(db, set_id, username, lock=True, need=EDIT)
    index, _ = await attack()
    rules = copy.deepcopy(row.rules or [])
    rule = _find(rules, key)
    tactic_id = index.tactic_id(tactic) if tactic else None
    rows = resolve(index, tactic_id, code.upper() if code else None)
    if not rows:
        raise ValueError("Unknown tactic or technique for this ATT&CK version")
    t, tech, sub = rows[0]
    existing = {(m.get("tactic"), m.get("technique"), m.get("sub")): m for m in rule["mappings"]}
    if (t, tech, sub) in existing and existing[(t, tech, sub)].get("status") != "rejected":
        existing[(t, tech, sub)]["status"] = "accepted"
    else:
        mapping = new_mapping(t, tech, sub, "manual")
        mapping["reviewed_by"] = username
        rule["mappings"].append(mapping)
    if replaces:
        for m in rule["mappings"]:
            if m.get("id") == replaces and m.get("origin") != "manual":
                m["status"] = "rejected"
    rule["mappings"].sort(key=index.sort_key)
    await _save_rules(row, rules)
    await _commit(db, row)
    return serialize(row, username, with_rules=True)


async def remove_mapping(db: AsyncSession, set_id: str, username: str, key: str, mapping_id: str) -> Dict[str, Any]:
    """A manual mapping is deleted; a tag or suggestion is kept as rejected, so the record shows it."""
    row = await get_set(db, set_id, username, lock=True, need=EDIT)
    rules = copy.deepcopy(row.rules or [])
    rule = _find(rules, key)
    kept = []
    for m in rule["mappings"]:
        if m.get("id") != mapping_id:
            kept.append(m)
        elif m.get("origin") != "manual":
            m["status"] = "rejected"
            kept.append(m)
    rule["mappings"] = kept
    await _save_rules(row, rules)
    await _commit(db, row)
    return serialize(row, username, with_rules=True)


# ---- AI suggestions ------------------------------------------------------------------------------------

async def start_suggestions(db: AsyncSession, set_id: str, username: str, retry: bool = False,
                            scope: str = "unmapped", rules: Optional[List[str]] = None) -> Dict[str, Any]:
    """
    Ask the AI about the set's rules in the background: those not mapped yet (by default), all of them,
    or the ones an analyst picked. Suggestions wait for review; the AI never brings back one already there.
    """
    row = await get_set(db, set_id, username, lock=True, need=EDIT)
    if set_id in _jobs:
        raise Conflict("AI suggestions are already running for this rule set")
    if scope not in SCOPES:
        raise ValueError("Unknown scope for AI suggestions")
    info = ai.model_info()
    if not info["configured"]:
        raise ValueError("No AI model is configured: set one up in LLM settings first")
    keys = suggestion_keys(row.rules or [], scope, again=retry, wanted=rules)
    if not keys:
        raise ValueError("Rule not found in this set" if rules
                         else "Every rule already has AI suggestions waiting for review" if scope == "all"
                         else "Every rule already has techniques or AI suggestions")
    only_unmapped = not rules and scope == "unmapped"
    row.ai_job = {"status": "running", "total": len(keys), "done": 0, "failed": 0, "suggested": 0, "repeated": 0,
                  "model": info["model"], "local": info["local"], "started_at": _now(), "updated_at": _now(),
                  "started_by": username, "scope": "rules" if rules else scope,
                  # The rules an analyst picked, so each one's detail can show it is being worked on
                  **({"rule_keys": keys[:50]} if rules else {})}
    flag_modified(row, "ai_job")
    await _commit(db, row)
    _jobs[set_id] = asyncio.create_task(_run(set_id, keys, only_unmapped))
    return serialize(row, username)


async def cancel_suggestions(db: AsyncSession, set_id: str, username: str) -> Dict[str, Any]:
    row = await get_set(db, set_id, username, lock=True, need=EDIT)
    task = _jobs.pop(set_id, None)
    if task:
        task.cancel()
    if row.ai_job and row.ai_job.get("status") == "running":
        row.ai_job = {**row.ai_job, "status": "cancelled", "updated_at": _now()}
        flag_modified(row, "ai_job")
    await _commit(db, row)
    return serialize(row, username)


MAX_NO_MATCH_KEYS = 1000


async def _apply(set_id: str, results: Dict[str, List[Dict[str, Any]]], processed: int, failed: int,
                 only_unmapped: bool = True, reasons: Optional[Dict[str, str]] = None) -> None:
    """
    Store one batch's answer: new suggestions on their rules, and for each rule that got nothing new,
    the AI's reason ("ai_no_match"); the run records which rules those were ("no_match_keys").
    """
    reasons = reasons or {}
    async with AsyncSessionLocal() as db:
        row = (await db.execute(select(RuleSetModel).where(RuleSetModel.id == set_id).with_for_update())).scalar_one_or_none()
        if row is None:
            return
        rules = copy.deepcopy(row.rules or [])
        suggested = repeated = 0
        no_match: List[str] = []
        for rule in rules:
            if rule.get("key") not in results:
                continue
            rule["ai_done"] = True
            # A rule mapped by hand while the AI worked on it is left alone, unless it was asked about on purpose
            if not only_unmapped or needs_mapping(rule):
                fresh = take_answer(rule, results[rule["key"]], reasons.get(rule["key"]))
                suggested += len(fresh)
                repeated += len(results[rule["key"]]) - len(fresh)
                if not fresh:
                    no_match.append(rule["key"])
        job = dict(row.ai_job or {})
        job.update(done=job.get("done", 0) + processed, failed=job.get("failed", 0) + failed,
                   suggested=job.get("suggested", 0) + suggested, repeated=job.get("repeated", 0) + repeated,
                   no_match_keys=(list(job.get("no_match_keys") or []) + no_match)[:MAX_NO_MATCH_KEYS],
                   updated_at=_now())
        row.ai_job = job
        flag_modified(row, "ai_job")
        await _save_rules(row, rules)
        await db.commit()


async def _finish(set_id: str, status: str, error: Optional[str] = None) -> None:
    async with AsyncSessionLocal() as db:
        row = (await db.execute(select(RuleSetModel).where(RuleSetModel.id == set_id).with_for_update())).scalar_one_or_none()
        if row is None or not row.ai_job or row.ai_job.get("status") != "running":
            return
        row.ai_job = {**row.ai_job, "status": status, "updated_at": _now(), **({"error": error} if error else {})}
        flag_modified(row, "ai_job")
        await db.commit()


async def _run(set_id: str, keys: List[str], only_unmapped: bool = True) -> None:
    index, _ = await attack()
    sem = asyncio.Semaphore(3)
    errors: List[str] = []

    async def batch(batch_keys: List[str]) -> None:
        async with sem:
            async with AsyncSessionLocal() as db:
                row = (await db.execute(select(RuleSetModel).where(RuleSetModel.id == set_id))).scalar_one_or_none()
                if row is None:
                    return
                rules = [r for r in row.rules or [] if r.get("key") in batch_keys and (needs_mapping(r) or not only_unmapped)]
            if not rules:
                await _apply(set_id, {}, len(batch_keys), 0)
                return
            for attempt in (1, 2):
                try:
                    results, reasons = await ai.suggest_with_reasons(index, rules)
                    await _apply(set_id, results, len(batch_keys), 0, only_unmapped, reasons)
                    return
                except asyncio.CancelledError:
                    raise
                except Exception as e:  # a bad answer or a timeout: retry once, then count the batch as failed
                    logger.warning(f"[Rules mapping] AI batch failed (attempt {attempt}): {e}")
                    if attempt == 2:
                        info = ai.model_info()
                        errors.append(ai.explain_error(e, info["model"], info["host"]))
                        await _apply(set_id, {}, len(batch_keys), len(batch_keys))

    try:
        await asyncio.gather(*(batch(keys[i:i + ai.BATCH]) for i in range(0, len(keys), ai.BATCH)))
        failed_all = errors and len(errors) * ai.BATCH >= len(keys)
        await _finish(set_id, "failed" if failed_all else "done", errors[-1] if errors else None)
    except asyncio.CancelledError:
        pass
    except Exception as e:
        logger.error(f"[Rules mapping] AI suggestions stopped: {e}")
        await _finish(set_id, "failed", str(e)[:300])
    finally:
        _jobs.pop(set_id, None)
