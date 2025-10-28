from __future__ import annotations

from fastapi import APIRouter, HTTPException, Depends, Request, Response
from typing import List, Optional
from sqlalchemy.orm import Session
from app.schemas import ScanRequest, ScanResponse, Label
from app.services.network import assert_url_safe
from app.services.safebrowsing import safebrowsing_client
from app.services.ai_analyzer import ai_analyzer
from app.services.domain_analyzer import domain_analyzer
from app.utils.session import get_or_create_session_id
from db.session import SessionLocal
from db.models import ScanResult
import logging

logger = logging.getLogger(__name__)

router = APIRouter(tags=["scan"])


def get_db() -> Session:
    """Get database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@router.post("/scan", response_model=ScanResponse)
async def scan(
    request: ScanRequest,
    http_request: Request,
    http_response: Response,
    db: Session = Depends(get_db)
) -> ScanResponse:
    if not request.url and not request.text:
        raise HTTPException(status_code=400, detail="Provide either url or text")

    reasons: List[str] = []
    score: int = 5
    label: Label = "safe"
    input_type: str = "text"
    input_content: str = ""
    matched: bool = False

    if request.url:
        input_type = "url"
        input_content = request.url
        try:
            assert_url_safe(request.url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        
        # Perform domain analysis
        domain_info = {}
        try:
            domain_info = await domain_analyzer.analyze_domain(request.url)
            if "error" not in domain_info:
                # Adjust score based on domain age
                if domain_info.get("is_very_new_domain", False):
                    score += 30
                    reasons.append(f"Very new domain ({domain_info.get('age_days', 0)} days old)")
                elif domain_info.get("is_new_domain", False):
                    score += 15
                    reasons.append(f"New domain ({domain_info.get('age_days', 0)} days old)")
        except Exception as e:
            logger.warning(f"Domain analysis failed: {e}")
        
        # Perform AI analysis
        try:
            ai_result = await ai_analyzer.analyze_url(request.url)
            score = ai_result.get("risk_score", 50)
            label = ai_result.get("risk_level", "suspicious")
            ai_reasons = ai_result.get("findings", [])
            detailed_analysis = ai_result.get("analysis", "")
            
            # Combine AI analysis with Safe Browsing
            matched, sb_reasons = safebrowsing_client.check_urls([request.url])
            reasons.extend(sb_reasons)
            
            # If Safe Browsing flags it, override AI score
            if matched:
                score = 90
                label = "phishing"
                reasons = ["Flagged by Safe Browsing"] + ai_reasons
            else:
                reasons.extend(ai_reasons)
                if detailed_analysis:
                    reasons.append(f"AI Analysis: {detailed_analysis[:200]}...")
                    
        except Exception as e:
            # Fallback to basic analysis if AI fails
            matched, sb_reasons = safebrowsing_client.check_urls([request.url])
            reasons.extend(sb_reasons)
            if matched:
                score = 80
                label = "phishing"
                reasons = reasons or ["Flagged by Safe Browsing"]
            else:
                score = 20
                label = "safe"
                reasons = ["Basic analysis completed (AI unavailable)"]
    elif request.text:
        input_type = "text"
        input_content = request.text
        # Basic text analysis - could be enhanced with ML
        suspicious_keywords = ["urgent", "verify", "click here", "free money", "congratulations"]
        text_lower = request.text.lower()
        found_keywords = [kw for kw in suspicious_keywords if kw in text_lower]
        if found_keywords:
            score = 60
            label = "suspicious"
            reasons = [f"Suspicious keywords found: {', '.join(found_keywords)}"]

    # If URL was checked but not flagged: mark as safe with reason
    if input_type == "url" and reasons and not matched:
        score = 10
        label = "safe"
    # If text analysis found no suspicious keywords, keep default safe score
    elif input_type == "text" and not reasons:
        reasons = ["No suspicious content detected"]

    # Prepare detailed analysis for response
    detailed_analysis = None
    ai_confidence = None
    
    if request.url and 'ai_result' in locals():
        detailed_analysis = ai_result.get("detailed_analysis", {})
        # Add domain information to detailed analysis
        if domain_info and "error" not in domain_info:
            detailed_analysis["domain_analysis"] = domain_info
        ai_confidence = "High - GPT-4o-mini analysis"

    # Get or create session ID for tracking
    session_id = get_or_create_session_id(http_request, http_response)

    # Save scan result to database
    scan_result = ScanResult(
        user_id=None,  # No authentication yet
        session_id=session_id,  # Track by session
        input_type=input_type,
        input_content=input_content,
        score=score,
        label=label,
        reasons=reasons,
        detailed_analysis=detailed_analysis,
        ai_confidence=ai_confidence
    )
    db.add(scan_result)
    db.commit()
    db.refresh(scan_result)

    return ScanResponse(
        score=score, 
        label=label, 
        reasons=reasons,
        detailed_analysis=detailed_analysis,
        ai_confidence=ai_confidence
    )
