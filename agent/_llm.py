"""Shared Gemini API client and 429 rate-limit retry helper."""

from __future__ import annotations

import os
import random
import time
from pathlib import Path
from typing import Any, Callable, TypeVar

from dotenv import load_dotenv
from google import genai

PROJECT_ROOT = Path(__file__).resolve().parent.parent
T = TypeVar("T")


class MissingApiKeyError(RuntimeError):
    """Raised when GEMINI_API_KEY is missing or still set to a placeholder."""


def load_gemini_config() -> tuple[str, str]:
    """Load GEMINI_API_KEY and GEMINI_MODEL from .env / environment."""
    load_dotenv(PROJECT_ROOT / ".env", override=False)
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
    if not api_key or api_key == "your_gemini_api_key_here":
        raise MissingApiKeyError(
            "GEMINI_API_KEY is not configured. Copy .env.example to .env and set a valid key."
        )
    return api_key, model


def get_gemini_client() -> tuple[genai.Client, str]:
    """Create an initialized google-genai Client and resolve the configured model."""
    api_key, model = load_gemini_config()
    return genai.Client(api_key=api_key), model


def _is_rate_limit_error(exc: Exception) -> bool:
    """Detect HTTP 429 / RESOURCE_EXHAUSTED errors across SDK exception shapes."""
    msg = str(exc).lower()
    if "429" in msg or "resource_exhausted" in msg or "quota" in msg or "rate limit" in msg:
        return True
    status_code = getattr(exc, "status_code", None) or getattr(exc, "code", None)
    return status_code == 429


def call_with_retry(
    fn: Callable[[], T],
    *,
    max_retries: int = 4,
    base_delay: float = 1.5,
    max_delay: float = 20.0,
) -> T:
    """Execute a Gemini API call with exponential backoff on 429 rate limits."""
    attempt = 0
    while True:
        try:
            return fn()
        except Exception as exc:
            if not _is_rate_limit_error(exc) or attempt >= max_retries:
                raise
            delay = min(max_delay, base_delay * (2**attempt)) + random.uniform(0.1, 0.6)
            attempt += 1
            time.sleep(delay)


def extract_json_text(response: Any) -> str:
    """Extract raw text payload from a google-genai response."""
    text = getattr(response, "text", None)
    if text:
        return str(text).strip()
    candidates = getattr(response, "candidates", None) or []
    for cand in candidates:
        content = getattr(cand, "content", None)
        parts = getattr(content, "parts", None) or []
        for part in parts:
            part_text = getattr(part, "text", None)
            if part_text:
                return str(part_text).strip()
    return "{}"

import time
import os

FALLBACK_MODELS = [
    os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite"),
    "gemini-3.1-flash-lite",
    "gemini-3.6-flash",
]

def call_with_fallback(client, contents, config=None, retries_per_model=2):
    last_err = None
    for model_name in FALLBACK_MODELS:
        for attempt in range(retries_per_model):
            try:
                return client.models.generate_content(
                    model=model_name,
                    contents=contents,
                    config=config,
                )
            except Exception as e:
                last_err = e
                err_str = str(e)
                if "503" in err_str or "UNAVAILABLE" in err_str or "RemoteProtocolError" in err_str:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise
    raise last_err
