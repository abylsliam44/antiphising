from __future__ import annotations

import time
from typing import Callable

import redis
from fastapi import HTTPException, Request

from app.config import settings


def get_redis_client() -> redis.Redis:
    return redis.from_url(settings.redis_url, decode_responses=True)


def rate_limiter(limit: int, window_seconds: int) -> Callable:
    client = get_redis_client()

    def dependency(request: Request) -> None:
        ip = request.client.host if request.client else "unknown"
        key = f"rl:{ip}:{request.url.path}:{int(time.time() // window_seconds)}"
        current = client.incr(key)
        if current == 1:
            client.expire(key, window_seconds)
        if current > limit:
            raise HTTPException(status_code=429, detail="Rate limit exceeded")

    return dependency
