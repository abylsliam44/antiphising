from __future__ import annotations

from fastapi import APIRouter
from sqlalchemy import text
from sqlalchemy.orm import Session
from db.session import engine, SessionLocal
from db.models import User, ScanResult

router = APIRouter(tags=["health"])


@router.get("/health")
async def health() -> dict[str, str]:
    """Basic healthcheck endpoint."""
    return {"status": "ok"}


@router.get("/db-health")
async def db_health() -> dict[str, str]:
    """Check DB connectivity by executing a lightweight query."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return {"db": "ok"}
    except Exception:
        return {"db": "fail"}


@router.get("/db-test")
async def db_test() -> dict:
    """Test database operations: create, read, update, delete."""
    try:
        db = SessionLocal()
        
        # Test 1: Count existing records
        user_count = db.query(User).count()
        scan_count = db.query(ScanResult).count()
        
        # Test 2: Create a test user
        test_user = User(
            username=f"test_user_{user_count + 1}",
            password_hash="test_hash"
        )
        db.add(test_user)
        db.commit()
        db.refresh(test_user)
        
        # Test 3: Create a test scan result
        test_scan = ScanResult(
            user_id=test_user.id,
            input_type="url",
            input_content="https://test.com",
            score=50,
            label="suspicious",
            reasons=["Test scan"]
        )
        db.add(test_scan)
        db.commit()
        db.refresh(test_scan)
        
        # Test 4: Read the created records
        created_user = db.query(User).filter(User.id == test_user.id).first()
        created_scan = db.query(ScanResult).filter(ScanResult.id == test_scan.id).first()
        
        # Test 5: Clean up test data
        db.delete(test_scan)
        db.delete(test_user)
        db.commit()
        
        db.close()
        
        return {
            "status": "success",
            "initial_user_count": user_count,
            "initial_scan_count": scan_count,
            "test_user_created": created_user is not None,
            "test_scan_created": created_scan is not None,
            "test_user_id": test_user.id,
            "test_scan_id": test_scan.id,
            "cleanup_successful": True
        }
        
    except Exception as e:
        return {
            "status": "error",
            "error": str(e)
        }
