"""
Session utilities for tracking user scans without registration
"""
import uuid
from typing import Optional
from fastapi import Request, Response
import logging

logger = logging.getLogger(__name__)

SESSION_COOKIE_NAME = "antiphish_session"
SESSION_DURATION_DAYS = 30

def get_or_create_session_id(request: Request, response: Response) -> str:
    """
    Get existing session ID from cookies or create a new one
    
    Args:
        request: FastAPI request object
        response: FastAPI response object
        
    Returns:
        Session ID string
    """
    # Try to get existing session from cookies
    session_id = request.cookies.get(SESSION_COOKIE_NAME)
    
    if not session_id:
        # Create new session ID
        session_id = str(uuid.uuid4())
        logger.info(f"Created new session: {session_id}")
        
        # Set cookie
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=session_id,
            max_age=SESSION_DURATION_DAYS * 24 * 60 * 60,  # 30 days in seconds
            httponly=True,
            secure=False,  # Set to True in production with HTTPS
            samesite="lax"
        )
    else:
        logger.info(f"Using existing session: {session_id}")
    
    return session_id

def get_session_id_from_request(request: Request) -> Optional[str]:
    """
    Get session ID from request cookies without creating a new one
    
    Args:
        request: FastAPI request object
        
    Returns:
        Session ID string or None if not found
    """
    return request.cookies.get(SESSION_COOKIE_NAME)

