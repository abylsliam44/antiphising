"""
API routes for scan history
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Depends, Request
from typing import List, Optional
from sqlalchemy.orm import Session
from sqlalchemy import desc
from app.utils.session import get_session_id_from_request
from db.session import SessionLocal
from db.models import ScanResult
from pydantic import BaseModel
from datetime import datetime

router = APIRouter(tags=["history"])


def get_db() -> Session:
    """Get database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class ScanHistoryItem(BaseModel):
    id: int
    input_type: str
    input_content: str
    score: int
    label: str
    reasons: List[str]
    detailed_analysis: Optional[dict] = None
    ai_confidence: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True


class ScanHistoryResponse(BaseModel):
    scans: List[ScanHistoryItem]
    total: int
    page: int
    page_size: int


@router.get("/history", response_model=ScanHistoryResponse)
async def get_scan_history(
    request: Request,
    page: int = 1,
    page_size: int = 20,
    db: Session = Depends(get_db)
) -> ScanHistoryResponse:
    """
    Get scan history for the current session
    """
    # Get session ID from request
    session_id = get_session_id_from_request(request)
    
    if not session_id:
        return ScanHistoryResponse(
            scans=[],
            total=0,
            page=page,
            page_size=page_size
        )
    
    # Calculate offset
    offset = (page - 1) * page_size
    
    # Get total count
    total = db.query(ScanResult).filter(
        ScanResult.session_id == session_id
    ).count()
    
    # Get scans for current page
    scans = db.query(ScanResult).filter(
        ScanResult.session_id == session_id
    ).order_by(desc(ScanResult.created_at)).offset(offset).limit(page_size).all()
    
    # Convert to response format
    scan_items = []
    for scan in scans:
        scan_items.append(ScanHistoryItem(
            id=scan.id,
            input_type=scan.input_type,
            input_content=scan.input_content,
            score=scan.score,
            label=scan.label,
            reasons=scan.reasons if isinstance(scan.reasons, list) else [],
            detailed_analysis=scan.detailed_analysis,
            ai_confidence=scan.ai_confidence,
            created_at=scan.created_at
        ))
    
    return ScanHistoryResponse(
        scans=scan_items,
        total=total,
        page=page,
        page_size=page_size
    )


@router.get("/history/stats", response_model=dict)
async def get_scan_stats(
    request: Request,
    db: Session = Depends(get_db)
) -> dict:
    """
    Get scan statistics for the current session
    """
    # Get session ID from request
    session_id = get_session_id_from_request(request)
    
    if not session_id:
        return {
            "total_scans": 0,
            "safe_scans": 0,
            "suspicious_scans": 0,
            "phishing_scans": 0,
            "url_scans": 0,
            "text_scans": 0
        }
    
    # Get all scans for this session
    scans = db.query(ScanResult).filter(
        ScanResult.session_id == session_id
    ).all()
    
    # Calculate statistics
    total_scans = len(scans)
    safe_scans = len([s for s in scans if s.label == "safe"])
    suspicious_scans = len([s for s in scans if s.label == "suspicious"])
    phishing_scans = len([s for s in scans if s.label == "phishing"])
    url_scans = len([s for s in scans if s.input_type == "url"])
    text_scans = len([s for s in scans if s.input_type == "text"])
    
    return {
        "total_scans": total_scans,
        "safe_scans": safe_scans,
        "suspicious_scans": suspicious_scans,
        "phishing_scans": phishing_scans,
        "url_scans": url_scans,
        "text_scans": text_scans
    }

