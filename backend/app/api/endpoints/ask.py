"""
Ask Nightshift: questions in plain words, answered from read-only searches in the SIEM and in Nightshift's
alerts. Open to every signed-in user; each question is kept as a record (see app/models/ask.py).
Conversations are private: every route below works only on the signed-in account's own conversations.
"""
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import get_current_user
from app.services.ask import service

router = APIRouter(prefix="/ask", tags=["ask"])


def _me(user: Dict[str, Any]) -> str:
    return user.get("preferred_username") or user.get("sub") or ""


def _http(e: service.AskError) -> HTTPException:
    return HTTPException(status_code=404 if isinstance(e, service.NotFound) else 400, detail=str(e))


class Question(BaseModel):
    question: str = Field(..., max_length=1000)
    alert_id: Optional[str] = Field(None, max_length=200)          # the alert open in the panel, if any
    conversation_id: Optional[str] = Field(None, max_length=36)    # a follow-up in this conversation


class Rename(BaseModel):
    title: str = Field(..., max_length=200)


@router.post("")
async def ask(body: Question, user: Dict[str, Any] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    try:
        return await service.ask(db, body.question, user, body.alert_id, body.conversation_id)
    except service.AskError as e:
        raise _http(e)


@router.get("/conversations")
async def conversations(user: Dict[str, Any] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    return {"conversations": await service.conversations(db, _me(user))}


@router.get("/conversations/{conversation_id}")
async def conversation(conversation_id: str, user: Dict[str, Any] = Depends(get_current_user),
                       db: AsyncSession = Depends(get_db)):
    try:
        return await service.conversation(db, _me(user), conversation_id)
    except service.AskError as e:
        raise _http(e)


@router.patch("/conversations/{conversation_id}")
async def rename(conversation_id: str, body: Rename, user: Dict[str, Any] = Depends(get_current_user),
                 db: AsyncSession = Depends(get_db)):
    try:
        return await service.rename(db, _me(user), conversation_id, body.title)
    except service.AskError as e:
        raise _http(e)


@router.delete("/conversations/{conversation_id}")
async def delete_conversation(conversation_id: str, user: Dict[str, Any] = Depends(get_current_user),
                              db: AsyncSession = Depends(get_db)):
    try:
        await service.hide(db, _me(user), conversation_id)
    except service.AskError as e:
        raise _http(e)
    return {"deleted": conversation_id}


@router.get("/history")
async def history(user: Dict[str, Any] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    return {"questions": await service.history(db, _me(user))}


@router.delete("/history")
async def clear_history(user: Dict[str, Any] = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    hidden = await service.clear_history(db, _me(user))
    return {"cleared": hidden}
