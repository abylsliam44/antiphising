from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.api.routes_health import router as health_router
from app.api.routes_scan import router as scan_router
from app.api.routes_chat import router as chat_router
from app.api.routes_auth import router as auth_router
from app.api.routes_history import router as history_router


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        openapi_tags=[
            {"name": "health", "description": "Health and readiness"},
            {"name": "scan", "description": "Phishing detection"},
            {"name": "chat", "description": "Security assistant chatbot"},
            {"name": "auth", "description": "Authentication"},
            {"name": "history", "description": "Scan history and statistics"},
        ],
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=[
            "Accept",
            "Accept-Language",
            "Content-Language",
            "Content-Type",
            "Authorization",
            "X-Requested-With",
            "Origin",
            "Cache-Control",
            "Pragma",
        ],
        expose_headers=["X-Total-Count", "X-Request-ID"],
        max_age=3600,  # Cache preflight for 1 hour
    )

    app.include_router(health_router)
    app.include_router(scan_router, prefix="/api")
    app.include_router(chat_router, prefix="/api")
    app.include_router(auth_router)
    app.include_router(history_router, prefix="/api")

    return app


app = create_app()
