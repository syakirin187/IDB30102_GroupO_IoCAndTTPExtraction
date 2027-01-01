"""Strict Zero-Cost OpenRouter Client for CTI-Verify v4.2.

Ironclad guardrails (NON-NEGOTIABLE):
- Hardcoded allowlist of verified $0/M NVIDIA free endpoints ONLY:
    ALLOWED_FREE_MODELS = (
        "nvidia/nemotron-3.5-lightning:free",
        "nvidia/nemotron-3.5-super-vl:free",
        "nvidia/nemotron-3-ultra-550b-a55b:free",
    )
- Raises `ValueError` BEFORE any HTTP call for `openrouter/free`, paid models,
  `:online` suffixes, missing `:free` suffixes, or paid add-ons (`plugins`,
  `web_search_options`, `tools`).
- Never prints, logs, or writes `OPENROUTER_API_KEY` to disk or cache files.
- Spaces live API calls by >= 3.2s (<20 req/min) and immediately caches
  sanitized responses under `05_Data_or_Sample_Input/llm_cache/`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LLM_CACHE_DIR = REPO_ROOT / "05_Data_or_Sample_Input" / "llm_cache"
OPENROUTER_ENDPOINT = "https://openrouter.ai/api/v1/chat/completions"

ALLOWED_FREE_MODELS: Tuple[str, ...] = (
    "nvidia/nemotron-3.5-lightning:free",
    "nvidia/nemotron-3.5-super-vl:free",
    "nvidia/nemotron-3-ultra-550b-a55b:free",
)
PRIMARY_FREE_MODEL: str = ALLOWED_FREE_MODELS[0]
MIN_CALL_INTERVAL_SECONDS: float = 3.2

_LAST_LIVE_CALL_TS: float = 0.0
_FORBIDDEN_PAYLOAD_KEYS = ("plugins", "web_search_options", "tools", "tool_choice")


def validate_free_model(model: str) -> str:
    """Strictly verify `model` is inside `ALLOWED_FREE_MODELS` before any HTTP call."""
    if not isinstance(model, str) or not model.strip():
        raise ValueError("Model ID must be a non-empty string inside ALLOWED_FREE_MODELS.")
    m = model.strip()
    if m == "openrouter/free" or "openrouter/free" in m:
        raise ValueError("Forbidden model 'openrouter/free' (random router). Use ALLOWED_FREE_MODELS only.")
    if ":online" in m.lower():
        raise ValueError(f"Forbidden ':online' suffix in model '{m}'. Paid web add-ons are blocked.")
    if not m.endswith(":free"):
        raise ValueError(f"Forbidden non-free model '{m}'. Missing ':free' suffix.")
    if m not in ALLOWED_FREE_MODELS:
        raise ValueError(
            f"Model '{m}' is NOT in ALLOWED_FREE_MODELS {ALLOWED_FREE_MODELS}. Request blocked."
        )
    return m


def validate_request_payload(payload: Dict[str, Any]) -> None:
    """Pre-flight validation rejecting non-allowlisted models or paid add-ons."""
    validate_free_model(str(payload.get("model", "")))
    for key in _FORBIDDEN_PAYLOAD_KEYS:
        if key in payload and payload[key]:
            raise ValueError(f"Forbidden OpenRouter payload key '{key}'. Paid add-ons/plugins are blocked.")


def load_openrouter_api_key(override_key: Optional[str] = None) -> Optional[str]:
    """Load `OPENROUTER_API_KEY` from in-memory override, env var, or local `.env`."""
    if override_key and override_key.strip():
        return override_key.strip()
    env_val = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if env_val:
        return env_val
    env_path = REPO_ROOT / ".env"
    if env_path.exists():
        for line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            if k.strip() == "OPENROUTER_API_KEY":
                cleaned = v.strip().strip('"').strip("'")
                if cleaned:
                    return cleaned
    return None


def make_cache_path(
    namespace: str,
    doc_id: str,
    prompt_text: str,
    model: str = PRIMARY_FREE_MODEL,
    cache_dir: Optional[Path] = None,
) -> Path:
    base = Path(cache_dir) if cache_dir else DEFAULT_LLM_CACHE_DIR
    digest = hashlib.sha256(f"{model}\n{prompt_text}".encode("utf-8")).hexdigest()[:12]
    safe_ns = re.sub(r"[^A-Za-z0-9_.-]+", "_", namespace)
    safe_doc = re.sub(r"[^A-Za-z0-9_.-]+", "_", doc_id)[:48]
    return base / f"{safe_ns}__{safe_doc}__{digest}.json"


def read_llm_cache(cache_path: Path) -> Optional[Dict[str, Any]]:
    if not cache_path.exists():
        return None
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        # Verify cached entry came from an allowed free model (sanitized)
        if data.get("requested_model") in ALLOWED_FREE_MODELS:
            return data
    except Exception:
        return None
    return None


def extract_json_from_llm_text(text: str) -> Optional[Dict[str, Any]]:
    """Strip `<think>` reasoning blocks and markdown fences, then parse JSON object."""
    if not text:
        return None
    cleaned = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL | re.IGNORECASE).strip()
    cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE).strip()
    cleaned = re.sub(r"\s*```$", "", cleaned).strip()

    try:
        obj = json.loads(cleaned)
        return obj if isinstance(obj, dict) else None
    except Exception:
        pass

    # Fallback: locate outermost JSON object
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        snippet = cleaned[start : end + 1]
        try:
            obj = json.loads(snippet)
            return obj if isinstance(obj, dict) else None
        except Exception:
            # Handle trailing commas lightly
            repaired = re.sub(r",\s*([}\]])", r"\1", snippet)
            try:
                obj = json.loads(repaired)
                return obj if isinstance(obj, dict) else None
            except Exception:
                return None
    return None


def _pace_rate_limit(min_interval: float = MIN_CALL_INTERVAL_SECONDS) -> None:
    global _LAST_LIVE_CALL_TS
    now = time.monotonic()
    wait = min_interval - (now - _LAST_LIVE_CALL_TS)
    if _LAST_LIVE_CALL_TS > 0.0 and wait > 0.0:
        time.sleep(wait)
    _LAST_LIVE_CALL_TS = time.monotonic()


def call_openrouter_free(
    messages: List[Dict[str, str]],
    cache_path: Path,
    model: str = PRIMARY_FREE_MODEL,
    api_key: Optional[str] = None,
    temperature: float = 0.0,
    max_tokens: int = 3072,
    timeout: int = 90,
    allow_live: bool = True,
    disable_reasoning: bool = True,
) -> Dict[str, Any]:
    """Call OpenRouter strictly on `ALLOWED_FREE_MODELS`, with caching & fallback.

    Returns a sanitized dict:
      {status, from_cache, requested_model, returned_model, content, latency_seconds, usage}
    Raises `ValueError` immediately if `model` violates `ALLOWED_FREE_MODELS`.
    """
    primary = validate_free_model(model)

    # 1. Always prefer offline cache first
    cached = read_llm_cache(cache_path)
    if cached is not None:
        return {**cached, "status": "completed_cached", "from_cache": True}

    if not allow_live:
        return {
            "status": "skipped",
            "reason": "Cache miss and live API calls disabled.",
            "from_cache": False,
            "requested_model": primary,
            "returned_model": None,
            "content": "",
            "latency_seconds": 0.0,
            "usage": {},
        }

    key = load_openrouter_api_key(override_key=api_key)
    if not key:
        return {
            "status": "skipped",
            "reason": "No OPENROUTER_API_KEY configured (env or local .env). Mode C offline CPU default requires no key.",
            "from_cache": False,
            "requested_model": primary,
            "returned_model": None,
            "content": "",
            "latency_seconds": 0.0,
            "usage": {},
        }

    # Build strict fallback chain inside ALLOWED_FREE_MODELS only
    fallback_chain = [primary] + [m for m in ALLOWED_FREE_MODELS if m != primary]
    errors: List[str] = []

    for candidate_model in fallback_chain:
        payload: Dict[str, Any] = {
            "model": validate_free_model(candidate_model),
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if disable_reasoning and candidate_model == "nvidia/nemotron-3.5-lightning:free":
            payload["reasoning"] = {"effort": "none"}
        validate_request_payload(payload)
        _pace_rate_limit()

        t0 = time.perf_counter()
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            OPENROUTER_ENDPOINT,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {key}",
                "Content-Type": "application/json",
                "HTTP-Referer": "https://github.com/cti-verify-idb30102",
                "X-Title": "CTI-Verify v4.2 Academic PoC",
                "User-Agent": "CTI-Verify/4.2",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw_resp = json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            latency = round(time.perf_counter() - t0, 4)
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")[:200]
            except Exception:
                pass
            errors.append(f"{candidate_model}: HTTP {exc.code} ({err_body})")
            if exc.code in (429, 500, 502, 503, 504):
                time.sleep(2.0)
                continue
            return {
                "status": "error",
                "reason": f"OpenRouter non-retryable HTTP {exc.code} on {candidate_model}.",
                "from_cache": False,
                "requested_model": candidate_model,
                "returned_model": None,
                "content": "",
                "latency_seconds": latency,
                "usage": {},
            }
        except Exception as exc:
            latency = round(time.perf_counter() - t0, 4)
            errors.append(f"{candidate_model}: {type(exc).__name__}: {exc}")
            continue

        latency = round(time.perf_counter() - t0, 4)
        returned_model = str(raw_resp.get("model", candidate_model)).strip()
        # Verify returned model is a free NVIDIA endpoint
        if not returned_model.lower().startswith("nvidia/"):
            raise ValueError(
                f"Security assertion failed: OpenRouter returned unexpected non-NVIDIA model '{returned_model}'."
            )

        usage = raw_resp.get("usage") or {}
        cost_val = float(usage.get("cost", 0.0) or 0.0)
        if cost_val > 0.0:
            raise ValueError(f"Zero-cost guardrail violated: OpenRouter reported cost={cost_val} on {returned_model}.")

        choices = raw_resp.get("choices") or []
        msg = (choices[0].get("message") or {}) if choices else {}
        content = str(msg.get("content") or "")
        # Never store credentials, request headers, or raw auth tokens
        sanitized: Dict[str, Any] = {
            "requested_model": candidate_model,
            "returned_model": returned_model,
            "content": content,
            "latency_seconds": latency,
            "usage": usage,
            "cached_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        try:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            cache_path.write_text(json.dumps(sanitized, indent=2), encoding="utf-8")
        except Exception:
            pass
        return {**sanitized, "status": "completed_live", "from_cache": False}

    return {
        "status": "error",
        "reason": "All ALLOWED_FREE_MODELS failed or rate-limited: " + " | ".join(errors),
        "from_cache": False,
        "requested_model": primary,
        "returned_model": None,
        "content": "",
        "latency_seconds": 0.0,
        "usage": {},
    }


__all__ = [
    "ALLOWED_FREE_MODELS",
    "PRIMARY_FREE_MODEL",
    "DEFAULT_LLM_CACHE_DIR",
    "MIN_CALL_INTERVAL_SECONDS",
    "validate_free_model",
    "validate_request_payload",
    "load_openrouter_api_key",
    "make_cache_path",
    "read_llm_cache",
    "extract_json_from_llm_text",
    "call_openrouter_free",
]
