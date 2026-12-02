"""
PhishGuard — FastAPI application entry-point.

Run with:
    uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
"""

from __future__ import annotations

import logging
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.api.routes import router as analysis_router
from app.config import get_settings


def create_app() -> FastAPI:
    settings = get_settings()

    # ── Logging ───────────────────────────────────────────────
    logging.basicConfig(
        level=settings.log_level,
        format="%(asctime)s │ %(levelname)-8s │ %(name)s │ %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    application = FastAPI(
        title="PhishGuard",
        version="0.1.0",
        description=(
            "Automated phishing & spam URL detection engine.  "
            "Combines threat-intelligence API lookups with sandboxed "
            "dynamic analysis and heuristic scoring."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
    )

    # ── CORS — lock this down in production ───────────────────
    application.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],  # TODO: restrict to your front-end origin
        allow_methods=["POST", "GET"],
        allow_headers=["*"],
    )

    # ── Routers ───────────────────────────────────────────────
    application.include_router(analysis_router)

    # ── Serve mobile PWA frontend at "/" if present ───────────
    mobile_dir = Path(__file__).resolve().parent.parent / "app-mobile"
    if mobile_dir.is_dir():
        application.mount(
            "/",
            StaticFiles(directory=str(mobile_dir), html=True),
            name="mobile-app",
        )

    return application


app = create_app()
