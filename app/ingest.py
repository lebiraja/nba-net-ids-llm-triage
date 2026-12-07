"""Suricata EVE JSON ingestion (implemented by T1)."""

from __future__ import annotations

from pathlib import Path

from app.models import Alert


def parse_line(line: str) -> Alert | None:
    """Parse one EVE JSON line into an Alert, or return None if ignored/invalid."""
    raise NotImplementedError


def read_new(path: Path, offset: int) -> tuple[list[Alert], int, int]:
    """Read new complete lines from `path` starting at `offset` bytes."""
    raise NotImplementedError
