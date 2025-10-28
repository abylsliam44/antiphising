from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.services.auth import create_access_token, verify_password, hash_password

router = APIRouter(tags=["auth"], prefix="/api/auth")


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


# WARNING: demo in-memory user store for bootstrapping only
USERS = {"demo": hash_password("demo123")}


@router.post("/login", response_model=TokenResponse)
async def login(req: LoginRequest) -> TokenResponse:
    stored = USERS.get(req.username)
    if not stored or not verify_password(req.password, stored):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token(subject=req.username)
    return TokenResponse(access_token=token)
