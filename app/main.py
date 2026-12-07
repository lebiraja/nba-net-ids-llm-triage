"""FastAPI application factory, security headers, healthcheck, and ingest lifespan."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.staticfiles import StaticFiles

from app import db, pipeline, routes
from app.config import Settings
from app.models import HealthResponse

logger = logging.getLogger(__name__)

_STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct and configure the FastAPI application."""
    cfg = Settings.from_env() if settings is None else settings

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        task: asyncio.Task[None] | None = None
        if cfg.poll_s > 0:
            conn = db.connect(str(cfg.db_path))

            async def _poll_loop() -> None:
                stub_logged = False
                try:
                    while True:
                        try:
                            await asyncio.to_thread(pipeline.ingest_once, conn, cfg)
                        except NotImplementedError:
                            if not stub_logged:
                                logger.info(
                                    "pipeline.ingest_once is not implemented yet; skipping ingest"
                                )
                                stub_logged = True
                        except Exception:
                            logger.exception("ingest_once failed")
                        await asyncio.sleep(cfg.poll_s)
                except asyncio.CancelledError:
                    raise
                finally:
                    conn.close()

            task = asyncio.create_task(_poll_loop())
        try:
            yield
        finally:
            if task is not None:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass

    application = FastAPI(title="IDS Alert Triage", lifespan=lifespan)
    application.state.settings = cfg

    application.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=["localhost", "127.0.0.1", "testserver"],
    )

    @application.middleware("http")
    async def _security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("Content-Security-Policy", "default-src 'self'")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    @application.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        mode = "replay" if cfg.mode == "replay" else "live"
        key = cfg.brain_api_key.strip()
        llm_configured = bool(key) and key != "replace-me"
        return HealthResponse(status="ok", mode=mode, llm_configured=llm_configured)

    application.include_router(routes.router)
    _STATIC_DIR.mkdir(parents=True, exist_ok=True)
    application.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")
    return application


app = create_app()
