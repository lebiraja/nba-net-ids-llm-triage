"""File-backed explanation cache keyed by prompt version and sanitized evidence."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from app.explain.evidence import SAMPLE_FIELDS
from app.explain.prompt import PROMPT_VERSION


def cache_key(evidence: dict[str, Any]) -> str:
    """Compute stable SHA-256 key from prompt version, identities, and sorted unique samples."""
    raw_samples = evidence.get("samples")
    samples_dict = raw_samples if isinstance(raw_samples, dict) else {}
    normalized_samples = {
        field: sorted(
            {
                str(item)
                for item in (samples_dict.get(field) or [])
                if isinstance(item, str) and item
            }
        )
        for field in SAMPLE_FIELDS
    }
    payload = [
        PROMPT_VERSION,
        evidence.get("signature_id"),
        evidence.get("src_ip"),
        evidence.get("dest_ip"),
        normalized_samples,
    ]
    serialized = json.dumps(payload, sort_keys=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _read_cache_doc(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"version": 1, "entries": {}}
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"version": 1, "entries": {}}
    if (
        not isinstance(doc, dict)
        or doc.get("version") != 1
        or not isinstance(doc.get("entries"), dict)
    ):
        return {"version": 1, "entries": {}}
    return {"version": 1, "entries": dict(doc["entries"])}


def load(path: Path, key: str) -> dict[str, Any] | None:
    """Load one cache entry by key; missing or corrupt cache files return None."""
    doc = _read_cache_doc(path)
    entry = doc["entries"].get(key)
    return entry if isinstance(entry, dict) else None


def store(path: Path, key: str, entry: dict[str, Any]) -> None:
    """Atomically store a cache entry under key in the cache JSON file."""
    doc = _read_cache_doc(path)
    doc["entries"][key] = entry
    path.parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_name = tempfile.mkstemp(prefix=".cache_", suffix=".tmp", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(doc, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
