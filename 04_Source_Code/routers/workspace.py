"""Workspace Router — SQLite cases, analyst triage overrides & organization allowlist."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

import triage_overlay

router = APIRouter(prefix="/api/v1/workspace", tags=["workspace"])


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


@router.get("/cases")
def api_list_workspace_cases() -> Dict[str, Any]:
    import workspace

    items = workspace.list_cases()
    return {"total": len(items), "cases": items}


@router.post("/cases")
def api_save_workspace_case(req: SaveCaseRequest) -> Dict[str, Any]:
    import workspace

    return workspace.save_case(
        doc_id=req.doc_id,
        raw_text=req.raw_text,
        result_payload=req.result,
        title=req.title,
        source_type=req.source_type,
        tags=req.tags,
        notes=req.notes,
        case_id=req.case_id,
    )


@router.get("/cases/{case_id}")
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
        pp = triage_overlay.apply_platform_postprocessing(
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


@router.delete("/cases/{case_id}")
def api_delete_workspace_case(case_id: str) -> Dict[str, Any]:
    import workspace

    ok = workspace.delete_case(case_id)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Workspace case '{case_id}' not found.")
    return {"deleted": True, "case_id": case_id}


@router.get("/triage/{doc_id}")
def api_get_triage_overrides(doc_id: str) -> Dict[str, Any]:
    import workspace

    items = workspace.get_triage_overrides(doc_id)
    return {"doc_id": doc_id, "overrides": items}


@router.post("/triage")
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
    triage_overlay.invalidate_payload_cache()
    return item


@router.get("/allowlist")
def api_list_allowlist() -> Dict[str, Any]:
    import workspace

    items = workspace.list_allowlist()
    return {"total": len(items), "entries": items}


@router.post("/allowlist")
def api_add_allowlist(req: AllowlistEntryRequest) -> Dict[str, Any]:
    import workspace

    try:
        item = workspace.add_allowlist_entry(value=req.value, kind=req.kind, reason=req.reason)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    triage_overlay.invalidate_payload_cache()
    return item


@router.post("/allowlist/import")
def api_import_allowlist(req: AllowlistImportRequest) -> Dict[str, Any]:
    import workspace

    res = workspace.import_allowlist(req.entries)
    triage_overlay.invalidate_payload_cache()
    return res


@router.delete("/allowlist/{entry_id}")
def api_delete_allowlist(entry_id: int) -> Dict[str, Any]:
    import workspace

    ok = workspace.delete_allowlist_entry(entry_id)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Allowlist entry {entry_id} not found.")
    triage_overlay.invalidate_payload_cache()
    return {"deleted": True, "id": entry_id}
