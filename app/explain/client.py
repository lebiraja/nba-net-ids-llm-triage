"""Minimal OpenAI-compatible HTTP client for LLM completions."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from app.config import Settings

logger = logging.getLogger(__name__)


class LLMError(Exception):
    """Raised when an LLM request fails; message never contains keys or bodies."""

    def __init__(self, short_reason: str) -> None:
        self.reason = short_reason
        super().__init__(short_reason)


def complete(
    messages: list[dict[str, str]],
    model: str,
    settings: Settings,
    transport: httpx.BaseTransport | None = None,
) -> str:
    """Call the OpenAI-compatible chat/completions endpoint and return message content."""
    base_url = settings.brain_base_url.rstrip("/") + "/"
    url = f"{base_url}chat/completions"
    headers = {
        "Authorization": f"Bearer {settings.brain_api_key}",
        "Content-Type": "application/json",
    }
    payload: dict[str, Any] = {
        "model": model,
        "temperature": 0.2,
        "response_format": {"type": "json_object"},
        "messages": messages,
    }

    client_kwargs: dict[str, Any] = {"timeout": settings.llm_timeout_s}
    if transport is not None:
        client_kwargs["transport"] = transport

    try:
        with httpx.Client(**client_kwargs) as client:
            response = client.post(url, headers=headers, json=payload)
    except httpx.TimeoutException as exc:
        logger.warning("LLM request timed out for model=%s", model)
        raise LLMError("timeout") from exc
    except httpx.HTTPError as exc:
        reason = f"http_error:{type(exc).__name__}"
        logger.warning("LLM request failed for model=%s reason=%s", model, reason)
        raise LLMError(reason) from exc

    if response.status_code != 200:
        reason = f"http_{response.status_code}"
        logger.warning("LLM request returned non-200 for model=%s status=%s", model, reason)
        raise LLMError(reason)

    try:
        data = response.json()
    except ValueError as exc:
        logger.warning("LLM response had invalid JSON for model=%s", model)
        raise LLMError("invalid_response_json") from exc

    if not isinstance(data, dict):
        raise LLMError("invalid_response_shape")
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        raise LLMError("missing_choices")
    first = choices[0]
    if not isinstance(first, dict):
        raise LLMError("invalid_choice_shape")
    message = first.get("message")
    if not isinstance(message, dict):
        raise LLMError("missing_message")
    content = message.get("content")
    if not isinstance(content, str) or not content.strip():
        raise LLMError("missing_content")

    return content
