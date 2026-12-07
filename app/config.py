"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_assets(raw: str | None, default: frozenset[str]) -> frozenset[str]:
    if raw is None:
        return default
    return frozenset(item.strip() for item in raw.split(",") if item.strip())


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings for the triage service."""

    brain_provider: str = "openai_compat"
    brain_base_url: str = "https://generativelanguage.googleapis.com/v1beta/openai/"
    brain_api_key: str = ""
    brain_model: str = "gemini-3.5-flash-lite"
    brain_fallback_model: str = "gemini-flash-lite-latest"
    llm_timeout_s: float = 15.0
    llm_force_cache: bool = False
    cache_record: bool = False
    cache_path: Path = Path("/srv/cache/demo_cache.json")
    eval_dir: Path = Path("/srv/eval")
    eve_path: Path = Path("/var/log/suricata/eve.json")
    db_path: Path = Path("/data/triage.db")
    mode: str = "live"
    group_window_s: int = 120
    poll_s: float = 2.0
    critical_assets: frozenset[str] = frozenset({"172.31.77.10"})

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        """Build Settings from the provided mapping or process environment."""
        src = os.environ if env is None else env
        defaults = cls()

        def get_str(key: str, default: str) -> str:
            val = src.get(key)
            return default if val is None or val.strip() == "" else val.strip()

        def get_int(key: str, default: int) -> int:
            val = src.get(key)
            return default if val is None or val.strip() == "" else int(val.strip())

        def get_float(key: str, default: float) -> float:
            val = src.get(key)
            return default if val is None or val.strip() == "" else float(val.strip())

        return cls(
            brain_provider=get_str("BRAIN_PROVIDER", defaults.brain_provider),
            brain_base_url=get_str("BRAIN_BASE_URL", defaults.brain_base_url),
            brain_api_key=src.get("BRAIN_API_KEY", defaults.brain_api_key).strip(),
            brain_model=get_str("BRAIN_MODEL", defaults.brain_model),
            brain_fallback_model=get_str(
                "BRAIN_FALLBACK_MODEL", defaults.brain_fallback_model
            ),
            llm_timeout_s=get_float("LLM_TIMEOUT_S", defaults.llm_timeout_s),
            llm_force_cache=_parse_bool(
                src.get("LLM_FORCE_CACHE"), defaults.llm_force_cache
            ),
            cache_record=_parse_bool(src.get("CACHE_RECORD"), defaults.cache_record),
            cache_path=Path(get_str("CACHE_PATH", str(defaults.cache_path))),
            eval_dir=Path(get_str("EVAL_DIR", str(defaults.eval_dir))),
            eve_path=Path(get_str("EVE_PATH", str(defaults.eve_path))),
            db_path=Path(get_str("DB_PATH", str(defaults.db_path))),
            mode=get_str("MODE", defaults.mode),
            group_window_s=get_int("GROUP_WINDOW_S", defaults.group_window_s),
            poll_s=get_float("POLL_S", defaults.poll_s),
            critical_assets=_parse_assets(
                src.get("CRITICAL_ASSETS"), defaults.critical_assets
            ),
        )
