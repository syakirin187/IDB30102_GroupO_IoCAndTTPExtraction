"""Platform Router — Drop-in plugins, opt-in SOAR webhook, local LLM probe & KB freshness."""

from __future__ import annotations

import json
import urllib.request
from typing import Any, Dict
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

import triage_overlay

router = APIRouter(prefix="/api/v1", tags=["platform"])


class PluginToggleRequest(BaseModel):
    enabled: bool


class SoarPushRequest(BaseModel):
    webhook_url: str
    payload: Dict[str, Any]


@router.get("/plugins")
def api_list_plugins() -> Dict[str, Any]:
    mgr = triage_overlay.get_plugin_manager()
    items = mgr.list_plugins()
    return {"total": len(items), "plugins": items}


@router.post("/plugins/{plugin_id}/toggle")
def api_toggle_plugin(plugin_id: str, req: PluginToggleRequest) -> Dict[str, Any]:
    mgr = triage_overlay.get_plugin_manager()
    try:
        updated = mgr.toggle_plugin(plugin_id, req.enabled)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    triage_overlay.invalidate_payload_cache()
    return updated


@router.post("/plugins/soar_webhook/push")
def api_push_soar_webhook(req: SoarPushRequest) -> Dict[str, Any]:
    """Explicit opt-in webhook push — fires ONLY when the user clicks Send."""
    url = (req.webhook_url or "").strip()
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise HTTPException(status_code=400, detail="webhook_url must start with http:// or https://")
    body = json.dumps(req.payload).encode("utf-8")
    hreq = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(hreq, timeout=8.0) as resp:
            return {"ok": 200 <= resp.status < 300, "status_code": resp.status, "url": url}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Webhook delivery failed: {exc}")


@router.get("/providers/local-models")
def api_probe_local_providers() -> Dict[str, Any]:
    from providers import probe_local_providers

    return probe_local_providers(timeout=0.5)


@router.get("/kb/status")
def api_kb_status() -> Dict[str, Any]:
    from providers import get_kb_freshness_status

    return get_kb_freshness_status(
        mapper=triage_overlay.CACHE["mappers"].get("tfidf"),
        benign_filter=triage_overlay.CACHE["filter"],
    )
