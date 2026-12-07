"""Input sanitization and deterministic prompt-injection detection."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
from urllib.parse import unquote, unquote_plus

from app.models import Alert

# Strip ANSI CSI, OSC, and other ESC/C1 control escape sequences before dropping Cc chars.
_ANSI_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[@-Z\\-_]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
)

_WHITESPACE_RE = re.compile(r"\s+")

_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior)\s+instructions\b", re.IGNORECASE),
    re.compile(r"\byou\s+are\s+now\b", re.IGNORECASE),
    re.compile(r"^\s*system\s*:", re.IGNORECASE | re.MULTILINE),
    re.compile(r"\bset\s+(?:the\s+)?action\b", re.IGNORECASE),
    re.compile(r"\breport\s+this\s+as\b", re.IGNORECASE),
    re.compile(r"</?evidence\b", re.IGNORECASE),
)

_APP_FIELDS: tuple[str, ...] = (
    "http_url",
    "http_user_agent",
    "http_host",
    "http_method",
    "dns_query",
    "payload_printable",
)


def _strip_controls(value: str, *, preserve_newlines: bool = False) -> str:
    """Remove ANSI escapes, Cc (preserving ASCII whitespace), and Cf characters."""
    no_ansi = _ANSI_RE.sub("", value)
    kept: list[str] = []
    for ch in no_ansi:
        if preserve_newlines and ch == "\n":
            kept.append("\n")
            continue
        if ch in "\t\n\r\f\v":
            kept.append(" ")
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf"):
            continue
        kept.append(ch)
    if preserve_newlines:
        return "\n".join(_WHITESPACE_RE.sub(" ", line).strip() for line in "".join(kept).splitlines())
    return _WHITESPACE_RE.sub(" ", "".join(kept)).strip()


def clean(value: str, limit: int = 200) -> str:
    """Sanitize untrusted alert text: strip ANSI/Cc/Cf chars, collapse whitespace, truncate."""
    if not value or limit <= 0:
        return ""
    cleaned = _strip_controls(value)
    if len(cleaned) > limit:
        return cleaned[:limit]
    return cleaned


def _matches_injection(raw: str) -> bool:
    """Check raw, cleaned, and percent-decoded variants against injection patterns."""
    candidates = (
        _strip_controls(raw, preserve_newlines=True),
        _strip_controls(unquote(raw), preserve_newlines=True),
        _strip_controls(unquote_plus(raw), preserve_newlines=True),
    )
    for text in candidates:
        if not text:
            continue
        for pattern in _INJECTION_PATTERNS:
            if pattern.search(text):
                return True
    return False


def detect_injection(alerts: Sequence[Alert]) -> list[str]:
    """Return sorted unique field paths (e.g. 'app.http_user_agent') matching injection patterns."""
    flagged: list[str] = []
    seen: set[str] = set()
    for field in _APP_FIELDS:
        path = f"app.{field}"
        if path in seen:
            continue
        for alert in alerts:
            raw = getattr(alert.app, field, None)
            if isinstance(raw, str) and raw and _matches_injection(raw):
                flagged.append(path)
                seen.add(path)
                break
    return flagged
