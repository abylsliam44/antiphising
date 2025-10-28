from __future__ import annotations

from typing import List, Literal, Optional
from pydantic import BaseModel, Field


Label = Literal["safe", "suspicious", "phishing"]


class ScanRequest(BaseModel):
    """Request model for scanning input.

    Accepts either a URL or free-form text to analyze.
    """

    url: Optional[str] = Field(default=None, description="URL to scan")
    text: Optional[str] = Field(default=None, description="Text content to analyze")


class ScanResponse(BaseModel):
    score: int = Field(ge=0, le=100)
    label: Label
    reasons: List[str]
    detailed_analysis: Optional[dict] = Field(default=None, description="Detailed AI analysis results")
    ai_confidence: Optional[str] = Field(default=None, description="AI analysis confidence level")


class ChatMessage(BaseModel):
    message: str


class ChatResponse(BaseModel):
    reply: str
    sources: List[str] = []
