"""Dashboard and API routes (expanded by T3)."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import FileResponse

router = APIRouter()

_INDEX_HTML = Path(__file__).resolve().parent / "static" / "index.html"


@router.get("/", include_in_schema=False)
def index() -> FileResponse:
    """Serve the built UI entrypoint."""
    return FileResponse(_INDEX_HTML)
