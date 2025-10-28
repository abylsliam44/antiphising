from __future__ import annotations

import os
from fastapi import APIRouter, HTTPException
from typing import List
from app.schemas import ChatMessage, ChatResponse
from app.services.rag import RAGHelper

router = APIRouter(tags=["chat"])

rag_helper = RAGHelper()


@router.post("/chat", response_model=ChatResponse)
async def chat(message: ChatMessage) -> ChatResponse:
    if not message.message.strip():
        raise HTTPException(status_code=400, detail="Message is empty")

    reply, sources = rag_helper.answer(message.message)
    return ChatResponse(reply=reply, sources=sources)
