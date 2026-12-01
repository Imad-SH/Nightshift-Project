"""
Rules mapping (Statistics > Rules mapping): import SIEM rule exports, map them to MITRE ATT&CK,
review AI suggestions for untagged rules, export the mapping as an Excel workbook.
"""
import logging
import re
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import get_current_user
from app.services.rules_mapping import ai, store
from app.services.rules_mapping.excel import build_workbook
from app.services.rules_mapping.parsers import ParseError, ParsedFile, parse_upload

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/rule-sets", tags=["rules-mapping"])

MAX_UPLOAD_BYTES = 50 * 1024 * 1024


def _user(user: Dict[str, Any]) -> str:
    username = user.get("preferred_username")
    if not username:
        raise HTTPException(status_code=401, detail="Not signed in")
    return username


def _errors(e: Exception):
    if isinstance(e, store.NotFound):
        return HTTPException(status_code=404, detail="Rule set not found")
    if isinstance(e, store.Forbidden):
        return HTTPException(status_code=403, detail="Only the analyst who imported this rule set can change it")
    if isinstance(e, store.Conflict):
        return HTTPException(status_code=409, detail=str(e))
    if isinstance(e, (ValueError, ParseError)):
        return HTTPException(status_code=400, detail=str(e))
    return None


async def _read_files(files: List[UploadFile]) -> List[ParsedFile]:
    parsed: List[ParsedFile] = []
    total = 0
    for upload in files:
        data = await upload.read(MAX_UPLOAD_BYTES + 1)
        total += len(data)
        if total > MAX_UPLOAD_BYTES:
            raise ValueError("The upload is larger than 50 MB")
        name = (upload.filename or "rules").split("/")[-1].split("\\")[-1]
        try:
            parsed += parse_upload(name, data)
        except ParseError as e:
            raise ParseError(f"{name}: {e}")
    return parsed


@router.get("/ai-model")
async def ai_model(user: Dict[str, Any] = Depends(get_current_user)):
    """The model AI suggestions use, so the page can say where rule text goes."""
    info = ai.model_info()
    return {"model": info["model"], "local": info["local"], "host": info["host"], "configured": info["configured"]}


@router.get("")
async def list_rule_sets(db: AsyncSession = Depends(get_db), user: Dict[str, Any] = Depends(get_current_user)):
    return await store.list_sets(db, _user(user))


@router.post("")
async def import_rule_set(files: List[UploadFile] = File(...), name: Optional[str] = Form(None),
                          db: AsyncSession = Depends(get_db), user: Dict[str, Any] = Depends(get_current_user)):
    username = _user(user)
    try:
        parsed = await _read_files(files)
        if not name or not name.strip():
            first = (files[0].filename or "Rules").rsplit(".", 1)[0] if len(files) == 1 else ""
            name = first or f"Rules imported {datetime.now().strftime('%d %b %Y')}"
        result = await store.create(db, user, name.strip(), parsed)
    except Exception as e:
        err = _errors(e)
        if err:
            raise err
        logger.exception("[Rules mapping] Import failed")
        raise HTTPException(status_code=500, detail="The import failed")
    logger.info(f"[Rules mapping] {username} imported {result['summary'].get('rules')} rules ({result['id']})")
    return result


@router.get("/{set_id}")
async def get_rule_set(set_id: str, db: AsyncSession = Depends(get_db), user: Dict[str, Any] = Depends(get_current_user)):
    username = _user(user)
    try:
        return store.serialize(await store.get_set(db, set_id, username), username, with_rules=True)
    except Exception as e:
        raise _errors(e) or e


@router.post("/{set_id}/files")
async def add_files(set_id: str, files: List[UploadFile] = File(...), db: AsyncSession = Depends(get_db),
                    user: Dict[str, Any] = Depends(get_current_user)):
    try:
        return await store.add_files(db, set_id, _user(user), await _read_files(files))
    except Exception as e:
        raise _errors(e) or e


class MetaUpdate(BaseModel):
    name: Optional[str] = None
    visibility: Optional[str] = Field(None, pattern="^(private|shared)$")


@router.patch("/{set_id}")
async def update_rule_set(set_id: str, body: MetaUpdate, db: AsyncSession = Depends(get_db),
                          user: Dict[str, Any] = Depends(get_current_user)):
    try:
        return await store.update_meta(db, set_id, _user(user), body.name, body.visibility)
    except Exception as e:
        raise _errors(e) or e


@router.delete("/{set_id}")
async def delete_rule_set(set_id: str, db: AsyncSession = Depends(get_db), user: Dict[str, Any] = Depends(get_current_user)):
    try:
        await store.delete(db, set_id, _user(user))
    except Exception as e:
        raise _errors(e) or e
    return {"deleted": set_id}


class Decision(BaseModel):
    rule: str
    mapping: str
    action: str = Field(pattern="^(accept|reject)$")


class Bulk(BaseModel):
    action: str = Field(pattern="^(accept|reject)$")
    min_confidence: Optional[int] = Field(None, ge=0, le=100)
    rules: Optional[List[str]] = None


class Review(BaseModel):
    decisions: List[Decision] = []
    bulk: Optional[Bulk] = None


@router.post("/{set_id}/review")
async def review(set_id: str, body: Review, db: AsyncSession = Depends(get_db), user: Dict[str, Any] = Depends(get_current_user)):
    try:
        return await store.review(db, set_id, _user(user), [d.model_dump() for d in body.decisions],
                                  body.bulk.model_dump() if body.bulk else None)
    except Exception as e:
        raise _errors(e) or e


class NewMapping(BaseModel):
    tactic: Optional[str] = None
    technique: Optional[str] = None
    replaces: Optional[str] = None


@router.post("/{set_id}/rules/{key}/mappings")
async def add_mapping(set_id: str, key: str, body: NewMapping, db: AsyncSession = Depends(get_db),
                      user: Dict[str, Any] = Depends(get_current_user)):
    try:
        return await store.add_mapping(db, set_id, _user(user), key, body.tactic, body.technique, body.replaces)
    except Exception as e:
        raise _errors(e) or e


@router.delete("/{set_id}/rules/{key}/mappings/{mapping_id}")
async def remove_mapping(set_id: str, key: str, mapping_id: str, db: AsyncSession = Depends(get_db),
                         user: Dict[str, Any] = Depends(get_current_user)):
    try:
        return await store.remove_mapping(db, set_id, _user(user), key, mapping_id)
    except Exception as e:
        raise _errors(e) or e


class SuggestRequest(BaseModel):
    """Which rules to ask the AI about: those not mapped yet, all of them, or the ones listed."""
    scope: str = Field("unmapped", pattern="^(unmapped|all)$")
    rules: Optional[List[str]] = Field(None, max_length=store.MAX_RULES)


@router.post("/{set_id}/suggestions")
async def start_suggestions(set_id: str, retry: bool = False, body: Optional[SuggestRequest] = None,
                            db: AsyncSession = Depends(get_db), user: Dict[str, Any] = Depends(get_current_user)):
    body = body or SuggestRequest()
    try:
        return await store.start_suggestions(db, set_id, _user(user), retry=retry, scope=body.scope, rules=body.rules)
    except Exception as e:
        raise _errors(e) or e


@router.delete("/{set_id}/suggestions")
async def cancel_suggestions(set_id: str, db: AsyncSession = Depends(get_db), user: Dict[str, Any] = Depends(get_current_user)):
    try:
        return await store.cancel_suggestions(db, set_id, _user(user))
    except Exception as e:
        raise _errors(e) or e


@router.get("/{set_id}/export")
async def export_rule_set(set_id: str, db: AsyncSession = Depends(get_db), user: Dict[str, Any] = Depends(get_current_user)):
    username = _user(user)
    try:
        row = await store.get_set(db, set_id, username)
    except Exception as e:
        raise _errors(e) or e
    index, matrix = await store.attack()
    content = build_workbook(row.name, index, matrix, row.rules or [])
    filename = re.sub(r'[\\/:*?"<>|]+', " ", row.name).strip() or "Rules"
    filename = f"{filename} - ATT&CK mapping.xlsx"
    return Response(
        content=content,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename=\"mapping.xlsx\"; filename*=UTF-8''{quote(filename)}"},
    )
