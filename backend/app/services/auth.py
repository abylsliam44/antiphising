from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict
import hashlib
import hmac
import os
import base64

import jwt

from app.config import settings


def hash_password(password: str, salt: str | None = None) -> str:
    if salt is None:
        salt = base64.urlsafe_b64encode(os.urandom(16)).decode("utf-8")
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000)
    return f"{salt}${base64.urlsafe_b64encode(digest).decode('utf-8')}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, hash_b64 = stored.split("$", 1)
    except ValueError:
        return False
    new = hash_password(password, salt)
    return hmac.compare_digest(new, stored)


def create_access_token(subject: str, expires_minutes: int | None = None, extra: Dict[str, Any] | None = None) -> str:
    now = datetime.now(tz=timezone.utc)
    exp_minutes = expires_minutes or settings.jwt_expires_minutes
    payload: Dict[str, Any] = {"sub": subject, "iat": int(now.timestamp()), "exp": int((now + timedelta(minutes=exp_minutes)).timestamp())}
    if extra:
        payload.update(extra)
    token = jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    return token


def decode_token(token: str) -> Dict[str, Any]:
    return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
