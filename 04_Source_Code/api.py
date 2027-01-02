"""CTI-Verify v4.5 FastAPI REST Microservice & Bespoke Dark SOC Web Console.

Serves:
- GET  /                              — Bespoke Dark Obsidian SOC Web Console (100% offline)
- GET  /static/*                      — Vendored local assets (`vis-network.min.js`, CSS, JS)
- GET  /docs                          — FastAPI OpenAPI / Swagger UI (untouched)
- GET  /api/v1/health                 — Engine status, KB counts, verifiers, compiler gates
- GET  /api/v1/advisories             — Lists 17 dev, 6 unseen CISA holdout & 3 non-CISA reports
- GET  /api/v1/advisories/{doc_id}    — Structured analysis payload (cached per verifier/blind)
- GET  /api/v1/advisories/{doc_id}/case-pack — Downloadable `.zip` Incident Case Pack
- GET  /api/v1/benchmarks             — Dev, Holdout, Stress Test, Correlation & FP Taxonomy JSON
- POST /api/v1/analyze                — JSON payload (`text` or `url`) -> full verified JSON response
- POST /api/v1/analyze/case-pack      — JSON payload (`text` or `url`) -> `.zip` Case Pack
- POST /api/v1/analyze/file           — Multipart PDF/TXT/HTML upload -> JSON or `.zip` Case Pack
"""

from __future__ import annotations

import csv
import importlib.util
import json
import logging
import os
import re
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

from fastapi import FastAPI, File, Form, HTTPException, Query, Response, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

_THIS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _THIS_DIR.parent
_WEB_DIR = _THIS_DIR / "web"
_DATA_DIR = _REPO_ROOT / "05_Data_or_Sample_Input"
_RESULTS_DIR = _REPO_ROOT / "06_Results_or_Expected_Output"

if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from openrouter_client import ALLOWED_FREE_MODELS, load_openrouter_api_key

api_app = FastAPI(
    title="CTI-Verify v4.6 API",
    version="4.6.0",
    description=(
        "Offline CPU-only Explainable Hybrid CTI Platform — Living Workspace, Analyst Triage, "
        "Org Allowlist, Drop-In Plugins (Sentinel KQL, Chronicle YARA-L, SOAR), Local/Custom LLM Providers, "
        "STIX 2.1, YARA-X & pySigma (IDB30102 Group O)."
    ),
)

if _WEB_DIR.exists():
    api_app.mount("/static", StaticFiles(directory=str(_WEB_DIR)), name="static")

_ALLOWED_VERIFIERS = {"tfidf", "minilm", "attack_bert", "rerank", "hybrid_llm", "custom_llm"}
_ALLOWED_UPLOAD_EXTS = {".pdf", ".txt", ".md", ".html", ".htm"}
_CACHE: Dict[str, Any] = {"filter": None, "mappers": {}, "advisory_payloads": {}, "plugin_manager": None}
_ENV_LOCK = threading.Lock()
_ENGINE_LOCK = threading.Lock()
_WARMUP_STARTED = False


def _get_plugin_manager() -> Any:
    with _ENGINE_LOCK:
        if _CACHE["plugin_manager"] is None:
            from plugins import PluginManager
            _CACHE["plugin_manager"] = PluginManager()
        return _CACHE["plugin_manager"]


def _invalidate_payload_cache() -> None:
    _CACHE["advisory_payloads"].clear()


def _get_engines(verifier: str) -> tuple[Any, Any]:
    with _ENGINE_LOCK:
        if _CACHE["filter"] is None:
            from misp_filter import BenignIoCFilter
            _CACHE["filter"] = BenignIoCFilter()
        if verifier not in _CACHE["mappers"]:
            from attack_mapper import AttackMapper
            _CACHE["mappers"][verifier] = AttackMapper(verifier=verifier)
        return _CACHE["filter"], _CACHE["mappers"][verifier]


def _ensure_background_warmup() -> None:
    global _WARMUP_STARTED
    with _ENGINE_LOCK:
        if _WARMUP_STARTED:
            return
        _WARMUP_STARTED = True

    def _warm() -> None:
        try:
            _get_engines("tfidf")
        except Exception as exc:
            logger.debug("Background warmup skipped: %s", exc)

    threading.Thread(target=_warm, name="cti-verify-warmup", daemon=True).start()


def _read_json_if_exists(path: Path) -> Optional[Any]:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None


def _list_advisory_catalog() -> List[Dict[str, Any]]:
    """Discover all 17 dev, 6 unseen CISA holdout, and 3 non-CISA cross-agency advisories."""
    groups = [
        ("dev", "Dev Corpus (CISA)", _DATA_DIR / "advisories"),
        ("holdout_cisa", "Unseen Holdout (CISA)", _DATA_DIR / "holdout_advisories"),
        ("holdout_non_cisa", "Non-CISA Cross-Agency", _DATA_DIR / "holdout_non_cisa"),
    ]
    items: List[Dict[str, Any]] = []
    seen_ids = set()

    for group_key, group_label, gdir in groups:
        if not gdir.exists():
            continue
        manifest_meta: Dict[str, Dict[str, Any]] = {}
        manifest_path = gdir / "manifest.json"
        if manifest_path.exists():
            try:
                raw_m = json.loads(manifest_path.read_text(encoding="utf-8"))
                if isinstance(raw_m, list):
                    for entry in raw_m:
                        if isinstance(entry, dict) and entry.get("id"):
                            manifest_meta[str(entry["id"])] = entry
                elif isinstance(raw_m, dict):
                    for entry in raw_m.get("advisories", []) if isinstance(raw_m.get("advisories"), list) else []:
                        if isinstance(entry, dict) and entry.get("id"):
                            manifest_meta[str(entry["id"])] = entry
            except Exception as exc:
                logger.debug("Failed parsing manifest %s: %s", manifest_path, exc)

        for path in sorted(gdir.iterdir()):
            if not path.is_file() or path.suffix.lower() not in {".txt", ".md", ".html", ".htm", ".pdf"}:
                continue
            doc_id = path.stem
            if doc_id in seen_ids:
                continue
            seen_ids.add(doc_id)
            meta = manifest_meta.get(doc_id, {})
            agency = str(meta.get("agency") or ("CISA" if group_key != "holdout_non_cisa" else "External"))
            stix_bundle_path = _RESULTS_DIR / "stix_bundles" / f"{doc_id}_stix21.json"
            case_pack_path = _RESULTS_DIR / "case_packs" / f"{doc_id}_case_pack.zip"
            items.append(
                {
                    "doc_id": doc_id,
                    "group": group_key,
                    "group_label": group_label,
                    "agency": agency,
                    "filename": path.name,
                    "path": str(path),
                    "size_bytes": path.stat().st_size,
                    "has_saved_bundle": stix_bundle_path.exists(),
                    "has_saved_case_pack": case_pack_path.exists(),
                }
            )
    return items


def _resolve_advisory_path(doc_id: str) -> Tuple[Path, Dict[str, Any]]:
    for item in _list_advisory_catalog():
        if item["doc_id"] == doc_id:
            return Path(item["path"]), item
    raise HTTPException(status_code=404, detail=f"Advisory '{doc_id}' not found.")


class AnalyzeRequest(BaseModel):
    text: Optional[str] = None
    url: Optional[str] = None
    doc_id: str = "api_advisory"
    verifier: str = "tfidf"
    blind_mode: bool = False
    ttp_threshold: Optional[float] = None
    cosine_floor: Optional[float] = None
    soft_flag_shared_infra: bool = True
    enable_lolrmm: bool = True
    openrouter_api_key: Optional[str] = None
    custom_provider: Optional[Dict[str, Any]] = None


class SaveCaseRequest(BaseModel):
    doc_id: str
    title: Optional[str] = None
    source_type: str = "paste"
    tags: List[str] = []
    notes: str = ""
    raw_text: str = ""
    result: Dict[str, Any] = {}
    case_id: Optional[str] = None


class TriageOverrideRequest(BaseModel):
    doc_id: str
    entity_type: str
    entity_key: str
    status: str
    note: str = ""


class AllowlistEntryRequest(BaseModel):
    value: str
    kind: str = "domain"
    reason: str = ""


class AllowlistImportRequest(BaseModel):
    entries: List[Dict[str, Any]] = []


class PluginToggleRequest(BaseModel):
    enabled: bool


class SoarPushRequest(BaseModel):
    webhook_url: str
    payload: Dict[str, Any]


def _run_with_optional_key(
    doc: Any,
    verifier: str,
    blind_mode: bool,
    ttp_threshold: Optional[float],
    cosine_floor: Optional[float],
    soft_flag_shared_infra: bool,
    enable_lolrmm: bool,
    openrouter_api_key: Optional[str] = None,
    custom_provider: Optional[Dict[str, Any]] = None,
) -> tuple[Dict[str, Any], str]:
    """Execute pipeline without writing any API key to disk or logs."""
    from cli import run_pipeline_on_doc

    if verifier == "custom_llm":
        from providers import run_custom_provider_ttp_verification
        cfg = custom_provider or {}
        base_url = str(cfg.get("base_url") or "").strip()
        model = str(cfg.get("model") or "").strip()
        api_key = cfg.get("api_key")
        flt, base_mapper = _get_engines("attack_bert" if "attack_bert" in _CACHE["mappers"] else "tfidf")
        res = run_pipeline_on_doc(
            doc=doc,
            output_dir=None,
            benign_filter=flt,
            mapper=base_mapper,
            ttp_threshold=ttp_threshold,
            min_cosine=cosine_floor,
            soft_flag_shared_infra=soft_flag_shared_infra,
            enable_lolrmm_recovery=enable_lolrmm,
            blind_mode=blind_mode,
        )
        acc_ttps, flg_ttps, _pmeta = run_custom_provider_ttp_verification(
            doc=doc,
            mapper=base_mapper,
            base_url=base_url,
            model=model,
            api_key=str(api_key) if api_key else None,
        )
        res["verified_ttps"] = acc_ttps
        res["flagged_ttps"] = flg_ttps
        res["custom_provider_meta"] = _pmeta
        res["audit"]["verifier"] = f"custom_llm ({model})"
        return res, getattr(base_mapper, "last_regime", "anchor_complement")

    flt, mapper = _get_engines(verifier)
    if verifier == "hybrid_llm" and openrouter_api_key and openrouter_api_key.strip():
        with _ENV_LOCK:
            prev = os.environ.get("OPENROUTER_API_KEY")
            os.environ["OPENROUTER_API_KEY"] = openrouter_api_key.strip()
            try:
                res = run_pipeline_on_doc(
                    doc=doc,
                    output_dir=None,
                    benign_filter=flt,
                    mapper=mapper,
                    ttp_threshold=ttp_threshold,
                    min_cosine=cosine_floor,
                    soft_flag_shared_infra=soft_flag_shared_infra,
                    enable_lolrmm_recovery=enable_lolrmm,
                    blind_mode=blind_mode,
                )
                regime = getattr(mapper, "last_regime", "anchor_complement")
            finally:
                if prev is None:
                    os.environ.pop("OPENROUTER_API_KEY", None)
                else:
                    os.environ["OPENROUTER_API_KEY"] = prev
        return res, regime

    res = run_pipeline_on_doc(
        doc=doc,
        output_dir=None,
        benign_filter=flt,
        mapper=mapper,
        ttp_threshold=ttp_threshold,
        min_cosine=cosine_floor,
        soft_flag_shared_infra=soft_flag_shared_infra,
        enable_lolrmm_recovery=enable_lolrmm,
        blind_mode=blind_mode,
    )
    return res, getattr(mapper, "last_regime", "anchor_complement")


def _apply_platform_postprocessing(
    doc_id: str,
    raw_text: str,
    source_path: str,
    verified_iocs: List[Dict[str, Any]],
    excluded_iocs: List[Dict[str, Any]],
    ttp_dicts: List[Dict[str, Any]],
    flagged_dicts: List[Dict[str, Any]],
    verifier: str,
    force_regenerate: bool = False,
) -> Dict[str, Any]:
    """Apply Org Allowlist, analyst triage overrides & enabled exporter plugins outside the frozen engine."""
    import workspace

    allowlist = workspace.list_allowlist()
    overrides = workspace.get_triage_overrides(doc_id)
    ov_map: Dict[Tuple[str, str], Dict[str, Any]] = {
        (o["entity_type"], o["entity_key"]): o for o in overrides
    }

    suppressed_count = 0
    approved_count = 0
    allowlist_suppressed_count = 0
    changed = False

    active_iocs: List[Dict[str, Any]] = []
    out_excluded: List[Dict[str, Any]] = [dict(x) for x in excluded_iocs]
    for raw_ioc in verified_iocs:
        ioc = dict(raw_ioc)
        key = f"{ioc.get('ioc_type', '')}::{ioc.get('value', '')}"
        ov = ov_map.get(("ioc", key)) or ov_map.get(("ioc", str(ioc.get("value", ""))))
        if ov and ov.get("note"):
            ioc["analyst_note"] = ov["note"]
        if ov and ov.get("status") == "approved":
            ioc["triage_status"] = "approved"
            approved_count += 1
            active_iocs.append(ioc)
            continue
        if ov and ov.get("status") == "suppressed":
            suppressed_count += 1
            changed = True
            ex = dict(ioc)
            ex["suppressed_by"] = "analyst_triage"
            ex["warninglist_name"] = "Analyst Override (Suppressed)"
            ex["reason"] = ov.get("note") or "Suppressed by analyst triage."
            out_excluded.append(ex)
            continue
        hit = workspace.match_org_allowlist(ioc, allowlist)
        if hit is not None:
            allowlist_suppressed_count += 1
            suppressed_count += 1
            changed = True
            ex = dict(ioc)
            ex["suppressed_by"] = "org_allowlist"
            ex["warninglist_name"] = f"Org Allowlist ({hit['kind']})"
            ex["reason"] = hit.get("reason") or f"Matched organization allowlist entry: {hit['value']}"
            out_excluded.append(ex)
            continue
        ioc["triage_status"] = ov["status"] if ov else "default"
        active_iocs.append(ioc)

    active_ttps: List[Dict[str, Any]] = []
    active_ttp_ids = set()
    for raw_t in ttp_dicts:
        t = dict(raw_t)
        aid = str(t.get("attack_id") or "")
        ov = ov_map.get(("ttp", aid))
        if ov and ov.get("note"):
            t["analyst_note"] = ov["note"]
        if ov and ov.get("status") == "suppressed":
            t["triage_status"] = "suppressed"
            suppressed_count += 1
            changed = True
            continue
        if ov and ov.get("status") == "approved":
            t["triage_status"] = "approved"
            approved_count += 1
        else:
            t["triage_status"] = "default"
        active_ttps.append(t)
        active_ttp_ids.add(aid)

    out_flagged: List[Dict[str, Any]] = []
    for raw_f in flagged_dicts:
        f = dict(raw_f)
        aid = str(f.get("attack_id") or "")
        ov = ov_map.get(("ttp", aid)) or ov_map.get(("review", aid))
        if ov and ov.get("note"):
            f["analyst_note"] = ov["note"]
        if ov and ov.get("status") == "approved" and aid not in active_ttp_ids:
            f["triage_status"] = "approved"
            f["match_method"] = f.get("match_method") or "analyst_approved"
            active_ttps.append(f)
            active_ttp_ids.add(aid)
            approved_count += 1
            changed = True
            continue
        if ov and ov.get("status") == "suppressed":
            f["triage_status"] = "suppressed"
            suppressed_count += 1
            out_flagged.append(f)
            continue
        f["triage_status"] = "default"
        out_flagged.append(f)

    triage_summary = {
        "suppressed_count": suppressed_count,
        "approved_count": approved_count,
        "allowlist_suppressed_count": allowlist_suppressed_count,
        "override_count": len(overrides),
        "active": bool(suppressed_count > 0 or approved_count > 0 or allowlist_suppressed_count > 0),
    }

    mgr = _get_plugin_manager()
    plugin_exports = mgr.run_exporters(
        {
            "doc_id": doc_id,
            "source_path": source_path,
            "raw_text": raw_text,
            "verifier": verifier,
            "verified_iocs": active_iocs,
            "excluded_iocs": out_excluded,
            "verified_ttps": active_ttps,
            "flagged_ttps": out_flagged,
            "triage_summary": triage_summary,
        }
    )

    extra_exports: Dict[str, Any] = {}
    if changed or force_regenerate:
        from exporters import (
            export_attack_navigator_layer,
            export_misp_event,
            export_sigma_rule,
            export_yara_rule,
        )
        from stix_builder import build_stix_bundle

        stix_res = build_stix_bundle(
            doc_id=doc_id,
            source_path=source_path,
            verified_iocs=active_iocs,
            verified_ttps=active_ttps,
            output_path=None,
        )
        sigma_yaml, siem_info = export_sigma_rule(doc_id, active_iocs, active_ttps, return_compile_info=True)
        yara_text, yara_info = export_yara_rule(doc_id, active_iocs, active_ttps, return_compile_info=True)
        misp_event = export_misp_event(doc_id, active_iocs, active_ttps, excluded_iocs=out_excluded)
        nav_layer = export_attack_navigator_layer(doc_id, active_ttps, out_flagged)
        extra_exports = {
            "stix_bundle": stix_res.bundle_dict,
            "stix_schema_errors": stix_res.schema_error_count,
            "sigma_yaml": sigma_yaml,
            "siem_queries": siem_info,
            "sigma_compiled": bool(siem_info["sigma_compiled"]),
            "sigma_errors": siem_info["errors"],
            "yara_text": yara_text,
            "yara_compile_info": yara_info,
            "yara_x_compiled": bool(yara_info["yara_x_compiled"]),
            "yara_x_errors": yara_info["errors"],
            "misp_event": misp_event,
            "navigator_layer": nav_layer,
        }

    return {
        "changed": changed,
        "verified_iocs": active_iocs,
        "excluded_iocs": out_excluded,
        "verified_ttps": active_ttps,
        "flagged_ttps": out_flagged,
        "triage_summary": triage_summary,
        "overrides": overrides,
        "plugin_exports": plugin_exports,
        "extra_exports": extra_exports,
    }


def _format_api_response(
    res: Dict[str, Any],
    regime_selected: str = "anchor_complement",
    original_char_count: Optional[int] = None,
) -> Dict[str, Any]:
    audit = res["audit"]
    doc = res["doc"]
    raw_verified_iocs = res["verified_iocs"]
    raw_excluded_iocs = res["excluded_iocs"]
    raw_ttp_dicts = [t.to_dict() if hasattr(t, "to_dict") else dict(t) for t in res["verified_ttps"]]
    raw_flagged_dicts = [t.to_dict() if hasattr(t, "to_dict") else dict(t) for t in res["flagged_ttps"]]
    orig_chars = original_char_count if original_char_count is not None else len(doc.raw_text)
    redacted_chars = max(0, orig_chars - len(doc.raw_text))

    pp = _apply_platform_postprocessing(
        doc_id=audit["doc_id"],
        raw_text=doc.raw_text,
        source_path=doc.source_path,
        verified_iocs=raw_verified_iocs,
        excluded_iocs=raw_excluded_iocs,
        ttp_dicts=raw_ttp_dicts,
        flagged_dicts=raw_flagged_dicts,
        verifier=audit["verifier"],
        force_regenerate=str(audit.get("verifier") or "").startswith("custom_llm"),
    )
    verified_iocs = pp["verified_iocs"]
    excluded_iocs = pp["excluded_iocs"]
    ttp_dicts = pp["verified_ttps"]
    flagged_dicts = pp["flagged_ttps"]
    ext = pp["extra_exports"]

    from explainer import build_highlighted_html
    from exporters import build_stix_graph, graph_to_vis_json

    highlighted_html = build_highlighted_html(
        doc.raw_text,
        verified_iocs=verified_iocs,
        excluded_iocs=excluded_iocs,
        verified_ttps=ttp_dicts,
    )
    graph = build_stix_graph(audit["doc_id"], verified_iocs, ttp_dicts)
    graph_data = graph_to_vis_json(graph, max_ioc_nodes=120)
    raw_grounding = audit.get("evidence_grounding_rate_pct", 100.0)
    safe_grounding = float(raw_grounding) if isinstance(raw_grounding, (int, float)) and raw_grounding == raw_grounding else 100.0

    lolrmm_recovered = [i for i in verified_iocs if i.get("verdict") == "retained_flagged_dual_use_rmm"]
    b1_diff = {
        "b1_raw_ioc_count": audit["counts"]["raw_iocs"],
        "cti_verify_kept_count": len(verified_iocs),
        "suppressed_fp_count": len(excluded_iocs),
        "lolrmm_recovered_count": len(lolrmm_recovered),
        "suppressed_items": excluded_iocs,
        "lolrmm_items": lolrmm_recovered,
    }
    kpis = dict(audit["counts"])
    kpis["verified_iocs"] = len(verified_iocs)
    kpis["excluded_benign_iocs"] = len(excluded_iocs)
    kpis["verified_ttps"] = len(ttp_dicts)
    kpis["flagged_ttps"] = len(flagged_dicts)
    if "stix_schema_errors" in ext:
        kpis["stix_schema_errors"] = ext["stix_schema_errors"]

    resp = {
        "doc_id": audit["doc_id"],
        "source_path": doc.source_path,
        "char_count": len(doc.raw_text),
        "original_char_count": orig_chars,
        "redacted_char_count": redacted_chars,
        "verifier": audit["verifier"],
        "blind_mode": audit.get("blind_mode", False),
        "regime_selected": regime_selected,
        "kpis": kpis,
        "evidence_grounding_rate_pct": safe_grounding,
        "runtime_seconds": audit["runtime_seconds"],
        "yara_x_compiled": ext.get("yara_x_compiled", audit.get("yara_x_compiled", False)),
        "yara_x_errors": ext.get("yara_x_errors", audit.get("yara_x_errors", [])),
        "sigma_compiled": ext.get("sigma_compiled", audit.get("sigma_compiled", False)),
        "sigma_errors": ext.get("sigma_errors", audit.get("sigma_errors", [])),
        "raw_text": doc.raw_text,
        "highlighted_html": highlighted_html,
        "b1_diff": b1_diff,
        "verified_iocs": verified_iocs,
        "excluded_iocs": excluded_iocs,
        "verified_ttps": ttp_dicts,
        "flagged_ttps": flagged_dicts,
        "triage_summary": pp["triage_summary"],
        "triage_overrides": pp["overrides"],
        "plugin_exports": pp["plugin_exports"],
        "graph_data": graph_data,
        "stix_bundle": ext.get("stix_bundle", res["stix_result"].bundle_dict),
        "sigma_yaml": ext.get("sigma_yaml", res["sigma_yaml"]),
        "siem_queries": ext.get("siem_queries", res["siem_compile_info"]),
        "yara_text": ext.get("yara_text", res["yara_text"]),
        "yara_compile_info": ext.get("yara_compile_info", res["yara_compile_info"]),
        "misp_event": ext.get("misp_event", res["misp_event"]),
        "navigator_layer": ext.get("navigator_layer", res["navigator_layer"]),
        "audit_csv": res["audit_csv_text"],
    }
    if "custom_provider_meta" in res:
        resp["custom_provider_meta"] = res["custom_provider_meta"]
    return resp


def _build_case_pack_with_overrides(res: Dict[str, Any]) -> bytes:
    """Build Case Pack `.zip` incorporating Org Allowlist, triage overrides, and enabled plugin outputs."""
    from exporters import build_stix_graph, export_case_pack_zip, export_pyvis_graph
    from explainer import render_html_report

    payload = _format_api_response(res)
    extra_files = {
        f"plugins/{p['base_filename']}": p["content"]
        for p in payload.get("plugin_exports", [])
        if p.get("content") and not p.get("error")
    }
    graph = build_stix_graph(payload["doc_id"], payload["verified_iocs"], payload["verified_ttps"])
    graph_html = export_pyvis_graph(
        graph,
        output_path=None,
        title=f"{payload['doc_id']} — Threat Graph",
        subtitle=f"{len(payload['verified_iocs'])} IoCs · {len(payload['verified_ttps'])} TTPs · Offline Dark SOC",
    )
    html_report, _gr, _ge = render_html_report(
        doc=res["doc"],
        verified_iocs=payload["verified_iocs"],
        excluded_iocs=payload["excluded_iocs"],
        verified_ttps=payload["verified_ttps"],
        flagged_ttps=payload["flagged_ttps"],
        schema_error_count=payload["kpis"].get("stix_schema_errors", 0),
        runtime_seconds=payload["runtime_seconds"],
        verifier_mode=payload["verifier"],
        output_path=None,
    )
    return export_case_pack_zip(
        doc_id=payload["doc_id"],
        stix_bundle_dict=payload["stix_bundle"],
        navigator_layer=payload["navigator_layer"],
        sigma_yaml=payload["sigma_yaml"],
        siem_compile_info=payload["siem_queries"],
        yara_text=payload["yara_text"],
        misp_event=payload["misp_event"],
        html_report=html_report,
        graph_html=graph_html,
        audit_csv_text=res["audit_csv_text"],
        extra_files=extra_files,
    )


@api_app.get("/", include_in_schema=False)
def serve_web_console() -> Response:
    index_path = _WEB_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Web console assets not found.")
    return FileResponse(str(index_path), media_type="text/html; charset=utf-8")


@api_app.get("/api/v1/health")
def health_check() -> Dict[str, Any]:
    _ensure_background_warmup()
    flt = _CACHE["filter"]
    mapper = _CACHE["mappers"].get("tfidf")
    engines_ready = bool(flt is not None and mapper is not None)
    yarax_ok = importlib.util.find_spec("yara_x") is not None
    pysigma_ok = (
        importlib.util.find_spec("sigma.backends.splunk") is not None
        and importlib.util.find_spec("sigma.backends.elasticsearch") is not None
    )

    return {
        "status": "ok",
        "version": "4.6.0",
        "engines_ready": engines_ready,
        "mode": "Mode C (Offline CPU Default)",
        "attack_techniques_loaded": len(mapper.techniques) if mapper is not None else 0,
        "attack_procedures_loaded": mapper.procedure_count if mapper is not None else 0,
        "lolrmm_domains_loaded": len(flt.lolrmm_domains) if flt is not None else 0,
        "misp_warninglists_loaded": len(flt._fast.warninglists) if flt is not None else 0,
        "available_verifiers": ["tfidf", "minilm", "attack_bert", "rerank", "hybrid_llm", "custom_llm"],
        "openrouter_key_configured": bool(load_openrouter_api_key()),
        "allowed_free_models": list(ALLOWED_FREE_MODELS),
        "paid_models_blocked": True,
        "yara_x_available": yarax_ok,
        "pysigma_available": pysigma_ok,
    }


@api_app.get("/api/v1/advisories")
def list_advisories() -> Dict[str, Any]:
    items = _list_advisory_catalog()
    counts: Dict[str, int] = {"dev": 0, "holdout_cisa": 0, "holdout_non_cisa": 0}
    for it in items:
        counts[it["group"]] = counts.get(it["group"], 0) + 1
    return {"total": len(items), "counts": counts, "advisories": items}


@api_app.get("/api/v1/advisories/{doc_id}")
def get_advisory_analysis(
    doc_id: str,
    verifier: str = Query("tfidf"),
    blind_mode: bool = Query(False),
    ttp_threshold: Optional[float] = Query(None),
    cosine_floor: Optional[float] = Query(None),
    soft_flag_shared_infra: bool = Query(True),
    enable_lolrmm: bool = Query(True),
) -> Dict[str, Any]:
    if verifier not in _ALLOWED_VERIFIERS:
        raise HTTPException(status_code=400, detail=f"verifier must be one of: {sorted(_ALLOWED_VERIFIERS)}")

    cache_key = (doc_id, verifier, blind_mode, ttp_threshold, cosine_floor, soft_flag_shared_infra, enable_lolrmm)
    if verifier != "hybrid_llm" and cache_key in _CACHE["advisory_payloads"]:
        return _CACHE["advisory_payloads"][cache_key]

    from ingest import load_advisory, load_advisory_blind

    path, meta = _resolve_advisory_path(doc_id)
    doc = load_advisory(path, doc_id=doc_id)
    orig_chars = len(doc.raw_text)
    if blind_mode:
        doc = load_advisory_blind(doc)

    res, regime = _run_with_optional_key(
        doc=doc,
        verifier=verifier,
        blind_mode=blind_mode,
        ttp_threshold=ttp_threshold,
        cosine_floor=cosine_floor,
        soft_flag_shared_infra=soft_flag_shared_infra,
        enable_lolrmm=enable_lolrmm,
    )
    payload = _format_api_response(res, regime_selected=regime, original_char_count=orig_chars)
    payload["catalog_meta"] = meta
    if verifier != "hybrid_llm":
        _CACHE["advisory_payloads"][cache_key] = payload
    return payload


@api_app.get("/api/v1/advisories/{doc_id}/case-pack")
def download_advisory_case_pack(
    doc_id: str,
    verifier: str = Query("tfidf"),
    blind_mode: bool = Query(False),
) -> Response:
    if verifier not in _ALLOWED_VERIFIERS:
        raise HTTPException(status_code=400, detail=f"verifier must be one of: {sorted(_ALLOWED_VERIFIERS)}")
    path, _meta = _resolve_advisory_path(doc_id)

    from ingest import load_advisory, load_advisory_blind

    doc = load_advisory(path, doc_id=doc_id)
    if blind_mode:
        doc = load_advisory_blind(doc)
    res, _regime = _run_with_optional_key(
        doc=doc,
        verifier=verifier,
        blind_mode=blind_mode,
        ttp_threshold=None,
        cosine_floor=None,
        soft_flag_shared_infra=True,
        enable_lolrmm=True,
    )
    return Response(
        content=_build_case_pack_with_overrides(res),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{doc_id}_case_pack.zip"'},
    )


@api_app.get("/api/v1/benchmarks")
def get_benchmarks() -> Dict[str, Any]:
    fp_sample: List[Dict[str, str]] = []
    fp_csv = _RESULTS_DIR / "fp_taxonomy_audit_sample.csv"
    if fp_csv.exists():
        try:
            with fp_csv.open("r", encoding="utf-8", errors="replace") as fh:
                fp_sample = list(csv.DictReader(fh))
        except Exception:
            fp_sample = []

    from stress_test import DECOY_POOL, MALFORMED_STIX_DECOYS

    return {
        "evaluation": _read_json_if_exists(_RESULTS_DIR / "evaluation_summary.json"),
        "holdout": _read_json_if_exists(_RESULTS_DIR / "holdout_evaluation.json"),
        "stress_test": _read_json_if_exists(_RESULTS_DIR / "stress_test_summary.json"),
        "stress_test_decoys": {
            "ioc_decoys": [
                {"ioc_type": t, "value": v, "sentence": s}
                for t, v, s in DECOY_POOL[:12]
            ],
            "malformed_stix": MALFORMED_STIX_DECOYS,
        },
        "correlation": _read_json_if_exists(_RESULTS_DIR / "campaign_correlation" / "correlation_summary.json"),
        "correlation_meta": {"verifier_source": "attack_bert", "graph_top_ttp_cap": 25},
        "fp_taxonomy_sample": fp_sample,
    }


@api_app.post("/api/v1/analyze")
def analyze_payload(req: AnalyzeRequest) -> Dict[str, Any]:
    if not req.url and (req.text is None or not req.text.strip()):
        raise HTTPException(
            status_code=400,
            detail="Advisory text cannot be empty. Paste threat intelligence prose or provide a URL to analyze.",
        )
    if req.verifier not in _ALLOWED_VERIFIERS:
        raise HTTPException(status_code=400, detail=f"verifier must be one of: {sorted(_ALLOWED_VERIFIERS)}")

    try:
        from ingest import load_advisory, load_advisory_blind, load_raw_text

        doc = load_advisory(req.url, doc_id=req.doc_id) if req.url else load_raw_text(req.text or "", doc_id=req.doc_id)
        orig_chars = len(doc.raw_text)
        if req.blind_mode:
            doc = load_advisory_blind(doc)

        res, regime = _run_with_optional_key(
            doc=doc,
            verifier=req.verifier,
            blind_mode=req.blind_mode,
            ttp_threshold=req.ttp_threshold,
            cosine_floor=req.cosine_floor,
            soft_flag_shared_infra=req.soft_flag_shared_infra,
            enable_lolrmm=req.enable_lolrmm,
            openrouter_api_key=req.openrouter_api_key,
            custom_provider=req.custom_provider,
        )
    except HTTPException:
        raise
    except Exception as exc:
        msg = str(exc).strip() or "Pipeline execution failed."
        if req.verifier == "hybrid_llm" and ("key" in msg.lower() or "401" in msg or "openrouter" in msg.lower() or "credential" in msg.lower()):
            msg = f"External LLM verification unavailable: {msg} Configure a valid session key in Execution & Policy or switch to a Local CPU engine."
        raise HTTPException(status_code=400, detail=msg)
    return _format_api_response(res, regime_selected=regime, original_char_count=orig_chars)


@api_app.post("/api/v1/analyze/case-pack")
def analyze_payload_case_pack(req: AnalyzeRequest) -> Response:
    if not req.url and (req.text is None or not req.text.strip()):
        raise HTTPException(
            status_code=400,
            detail="Advisory text cannot be empty. Paste threat intelligence prose or provide a URL to export.",
        )
    if req.verifier not in _ALLOWED_VERIFIERS:
        raise HTTPException(status_code=400, detail=f"verifier must be one of: {sorted(_ALLOWED_VERIFIERS)}")

    safe_id = re.sub(r"[^A-Za-z0-9_.-]", "_", req.doc_id or "custom_advisory").strip("._") or "custom_advisory"
    try:
        from ingest import load_advisory, load_advisory_blind, load_raw_text

        doc = load_advisory(req.url, doc_id=safe_id) if req.url else load_raw_text(req.text or "", doc_id=safe_id)
        if req.blind_mode:
            doc = load_advisory_blind(doc)

        res, _regime = _run_with_optional_key(
            doc=doc,
            verifier=req.verifier,
            blind_mode=req.blind_mode,
            ttp_threshold=req.ttp_threshold,
            cosine_floor=req.cosine_floor,
            soft_flag_shared_infra=req.soft_flag_shared_infra,
            enable_lolrmm=req.enable_lolrmm,
            openrouter_api_key=req.openrouter_api_key,
            custom_provider=req.custom_provider,
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Case pack generation failed: {exc}")
    return Response(
        content=_build_case_pack_with_overrides(res),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{safe_id}_case_pack.zip"'},
    )


@api_app.post("/api/v1/analyze/file")
async def analyze_file(
    file: UploadFile = File(...),
    verifier: str = Form("tfidf"),
    blind_mode: bool = Form(False),
    ttp_threshold: Optional[float] = Form(None),
    cosine_floor: Optional[float] = Form(None),
    soft_flag_shared_infra: bool = Form(True),
    enable_lolrmm: bool = Form(True),
    openrouter_api_key: Optional[str] = Form(None),
    return_case_pack: bool = Form(False),
) -> Any:
    if verifier not in _ALLOWED_VERIFIERS:
        raise HTTPException(status_code=400, detail=f"verifier must be one of: {sorted(_ALLOWED_VERIFIERS)}")
    filename = file.filename or "upload.txt"
    ext = Path(filename).suffix.lower()
    if ext not in _ALLOWED_UPLOAD_EXTS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file format '{ext or 'unknown'}'. Upload a .pdf, .txt, .md, or .html threat report.",
        )
    raw = await file.read()
    stem = re.sub(r"[^A-Za-z0-9_.-]", "_", Path(filename).stem).strip("._") or "upload"
    try:
        from ingest import load_advisory_blind, load_pdf_bytes, load_raw_text

        if ext == ".pdf":
            doc = load_pdf_bytes(raw, doc_id=stem, source_path=filename)
        else:
            doc = load_raw_text(raw.decode("utf-8", errors="replace"), doc_id=stem, source_path=filename)
        if not doc.raw_text.strip():
            raise HTTPException(status_code=400, detail="Uploaded file contains no readable text.")
        orig_chars = len(doc.raw_text)
        if blind_mode:
            doc = load_advisory_blind(doc)

        res, regime = _run_with_optional_key(
            doc=doc,
            verifier=verifier,
            blind_mode=blind_mode,
            ttp_threshold=ttp_threshold,
            cosine_floor=cosine_floor,
            soft_flag_shared_infra=soft_flag_shared_infra,
            enable_lolrmm=enable_lolrmm,
            openrouter_api_key=openrouter_api_key,
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Could not analyze uploaded file: {exc}")
    if return_case_pack:
        return Response(
            content=_build_case_pack_with_overrides(res),
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{stem}_case_pack.zip"'},
        )
    return _format_api_response(res, regime_selected=regime, original_char_count=orig_chars)


# ---------------------------------------------------------------------------
# CTI-Verify v4.6 Platform Endpoints (Workspace, Triage, Allowlist, Plugins, Providers, KB)
# ---------------------------------------------------------------------------

@api_app.get("/api/v1/workspace/cases")
def api_list_workspace_cases() -> Dict[str, Any]:
    import workspace
    items = workspace.list_cases()
    return {"total": len(items), "cases": items}


@api_app.post("/api/v1/workspace/cases")
def api_save_workspace_case(req: SaveCaseRequest) -> Dict[str, Any]:
    import workspace
    saved = workspace.save_case(
        doc_id=req.doc_id,
        raw_text=req.raw_text,
        result_payload=req.result,
        title=req.title,
        source_type=req.source_type,
        tags=req.tags,
        notes=req.notes,
        case_id=req.case_id,
    )
    return saved


@api_app.get("/api/v1/workspace/cases/{case_id}")
def api_get_workspace_case(case_id: str) -> Dict[str, Any]:
    import workspace
    case = workspace.get_case(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail=f"Workspace case '{case_id}' not found.")
    res = case.get("result")
    if isinstance(res, dict) and res.get("doc_id"):
        doc_id = str(res["doc_id"])
        raw_text = str(res.get("raw_text") or case.get("raw_text") or "")
        source_path = str(res.get("source_path") or f"workspace://{case_id}")
        pp = _apply_platform_postprocessing(
            doc_id=doc_id,
            raw_text=raw_text,
            source_path=source_path,
            verified_iocs=list(res.get("verified_iocs") or []),
            excluded_iocs=list(res.get("excluded_iocs") or []),
            ttp_dicts=list(res.get("verified_ttps") or []),
            flagged_dicts=list(res.get("flagged_ttps") or []),
            verifier=str(res.get("verifier") or "tfidf"),
        )
        from explainer import build_highlighted_html
        from exporters import build_stix_graph, graph_to_vis_json

        ext = pp["extra_exports"]
        res["verified_iocs"] = pp["verified_iocs"]
        res["excluded_iocs"] = pp["excluded_iocs"]
        res["verified_ttps"] = pp["verified_ttps"]
        res["flagged_ttps"] = pp["flagged_ttps"]
        res["triage_summary"] = pp["triage_summary"]
        res["triage_overrides"] = pp["overrides"]
        res["plugin_exports"] = pp["plugin_exports"]
        res["highlighted_html"] = build_highlighted_html(
            raw_text,
            verified_iocs=pp["verified_iocs"],
            excluded_iocs=pp["excluded_iocs"],
            verified_ttps=pp["verified_ttps"],
        )
        res["graph_data"] = graph_to_vis_json(
            build_stix_graph(doc_id, pp["verified_iocs"], pp["verified_ttps"]),
            max_ioc_nodes=120,
        )
        kpis = dict(res.get("kpis") or {})
        kpis["verified_iocs"] = len(pp["verified_iocs"])
        kpis["excluded_benign_iocs"] = len(pp["excluded_iocs"])
        kpis["verified_ttps"] = len(pp["verified_ttps"])
        kpis["flagged_ttps"] = len(pp["flagged_ttps"])
        if "stix_schema_errors" in ext:
            kpis["stix_schema_errors"] = ext["stix_schema_errors"]
        res["kpis"] = kpis
        if ext:
            res["stix_bundle"] = ext["stix_bundle"]
            res["sigma_yaml"] = ext["sigma_yaml"]
            res["siem_queries"] = ext["siem_queries"]
            res["sigma_compiled"] = ext["sigma_compiled"]
            res["sigma_errors"] = ext["sigma_errors"]
            res["yara_text"] = ext["yara_text"]
            res["yara_compile_info"] = ext["yara_compile_info"]
            res["yara_x_compiled"] = ext["yara_x_compiled"]
            res["yara_x_errors"] = ext["yara_x_errors"]
            res["misp_event"] = ext["misp_event"]
            res["navigator_layer"] = ext["navigator_layer"]
        case["result"] = res
    return case


@api_app.delete("/api/v1/workspace/cases/{case_id}")
def api_delete_workspace_case(case_id: str) -> Dict[str, Any]:
    import workspace
    ok = workspace.delete_case(case_id)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Workspace case '{case_id}' not found.")
    return {"deleted": True, "case_id": case_id}


@api_app.get("/api/v1/correlation")
def api_get_correlation(scope: str = Query("corpus")) -> Dict[str, Any]:
    clean_scope = (scope or "corpus").strip().lower()
    if clean_scope == "live":
        import workspace
        from correlator import correlate_live_workspace
        ws_cases = workspace.list_cases_full()
        data = correlate_live_workspace(
            stix_dir=_RESULTS_DIR / "stix_bundles",
            workspace_cases=ws_cases,
            min_shared_ttp_freq=2,
        )
        return data
    base = _read_json_if_exists(_RESULTS_DIR / "campaign_correlation" / "correlation_summary.json")
    if base is None:
        raise HTTPException(status_code=404, detail="correlation_summary.json not found.")
    base["scope"] = "corpus"
    base["workspace_case_count"] = 0
    return base


@api_app.get("/api/v1/workspace/triage/{doc_id}")
def api_get_triage_overrides(doc_id: str) -> Dict[str, Any]:
    import workspace
    items = workspace.get_triage_overrides(doc_id)
    return {"doc_id": doc_id, "overrides": items}


@api_app.post("/api/v1/workspace/triage")
def api_set_triage_override(req: TriageOverrideRequest) -> Dict[str, Any]:
    import workspace
    try:
        item = workspace.set_triage_override(
            doc_id=req.doc_id,
            entity_type=req.entity_type,
            entity_key=req.entity_key,
            status=req.status,
            note=req.note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    _invalidate_payload_cache()
    return item


@api_app.get("/api/v1/workspace/allowlist")
def api_list_allowlist() -> Dict[str, Any]:
    import workspace
    items = workspace.list_allowlist()
    return {"total": len(items), "entries": items}


@api_app.post("/api/v1/workspace/allowlist")
def api_add_allowlist(req: AllowlistEntryRequest) -> Dict[str, Any]:
    import workspace
    try:
        item = workspace.add_allowlist_entry(value=req.value, kind=req.kind, reason=req.reason)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    _invalidate_payload_cache()
    return item


@api_app.post("/api/v1/workspace/allowlist/import")
def api_import_allowlist(req: AllowlistImportRequest) -> Dict[str, Any]:
    import workspace
    res = workspace.import_allowlist(req.entries)
    _invalidate_payload_cache()
    return res


@api_app.delete("/api/v1/workspace/allowlist/{entry_id}")
def api_delete_allowlist(entry_id: int) -> Dict[str, Any]:
    import workspace
    ok = workspace.delete_allowlist_entry(entry_id)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Allowlist entry {entry_id} not found.")
    _invalidate_payload_cache()
    return {"deleted": True, "id": entry_id}


@api_app.get("/api/v1/plugins")
def api_list_plugins() -> Dict[str, Any]:
    mgr = _get_plugin_manager()
    items = mgr.list_plugins()
    return {"total": len(items), "plugins": items}


@api_app.post("/api/v1/plugins/{plugin_id}/toggle")
def api_toggle_plugin(plugin_id: str, req: PluginToggleRequest) -> Dict[str, Any]:
    mgr = _get_plugin_manager()
    try:
        updated = mgr.toggle_plugin(plugin_id, req.enabled)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    _invalidate_payload_cache()
    return updated


@api_app.post("/api/v1/plugins/soar_webhook/push")
def api_push_soar_webhook(req: SoarPushRequest) -> Dict[str, Any]:
    """Explicit opt-in webhook push — fires ONLY when the user clicks Send."""
    import urllib.request
    from urllib.parse import urlparse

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


@api_app.get("/api/v1/providers/local-models")
def api_probe_local_providers() -> Dict[str, Any]:
    from providers import probe_local_providers
    return probe_local_providers(timeout=0.5)


@api_app.get("/api/v1/kb/status")
def api_kb_status() -> Dict[str, Any]:
    from providers import get_kb_freshness_status
    return get_kb_freshness_status(
        mapper=_CACHE["mappers"].get("tfidf"),
        benign_filter=_CACHE["filter"],
    )
