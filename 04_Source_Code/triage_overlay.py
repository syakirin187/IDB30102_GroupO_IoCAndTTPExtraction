"""Shared runtime caches, engine accessors, triage/allowlist/plugin overlay & export assembly.

Extracted from `api.py` in CTI-Verify v4.7 while strictly keeping all 8 frozen core
engine files untouched. Both `api.py` and `routers/*` import this module cleanly under
direct script/uvicorn execution (`api`) and packaged execution (`cti_verify.api`).
"""

from __future__ import annotations

import logging
import os
import threading
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

CACHE: Dict[str, Any] = {
    "filter": None,
    "mappers": {},
    "advisory_payloads": {},
    "plugin_manager": None,
}
ENV_LOCK = threading.Lock()
ENGINE_LOCK = threading.Lock()


def get_plugin_manager() -> Any:
    with ENGINE_LOCK:
        if CACHE["plugin_manager"] is None:
            from plugins import PluginManager

            CACHE["plugin_manager"] = PluginManager()
        return CACHE["plugin_manager"]


def invalidate_payload_cache() -> None:
    CACHE["advisory_payloads"].clear()


def get_engines(verifier: str) -> Tuple[Any, Any]:
    with ENGINE_LOCK:
        if CACHE["filter"] is None:
            from misp_filter import BenignIoCFilter

            CACHE["filter"] = BenignIoCFilter()
        if verifier not in CACHE["mappers"]:
            from attack_mapper import AttackMapper

            CACHE["mappers"][verifier] = AttackMapper(verifier=verifier)
        return CACHE["filter"], CACHE["mappers"][verifier]


def run_with_optional_key(
    doc: Any,
    verifier: str,
    blind_mode: bool,
    ttp_threshold: Optional[float],
    cosine_floor: Optional[float],
    soft_flag_shared_infra: bool,
    enable_lolrmm: bool,
    openrouter_api_key: Optional[str] = None,
    custom_provider: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Any], str]:
    """Execute pipeline without writing any API key to disk or logs."""
    from cli import run_pipeline_on_doc

    if verifier == "custom_llm":
        from providers import run_custom_provider_ttp_verification

        cfg = custom_provider or {}
        base_url = str(cfg.get("base_url") or "").strip()
        model = str(cfg.get("model") or "").strip()
        api_key = cfg.get("api_key")
        flt, base_mapper = get_engines("attack_bert" if "attack_bert" in CACHE["mappers"] else "tfidf")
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
        acc_ttps, flg_ttps, pmeta = run_custom_provider_ttp_verification(
            doc=doc,
            mapper=base_mapper,
            base_url=base_url,
            model=model,
            api_key=str(api_key) if api_key else None,
        )
        res["verified_ttps"] = acc_ttps
        res["flagged_ttps"] = flg_ttps
        res["custom_provider_meta"] = pmeta
        res["audit"]["verifier"] = f"custom_llm ({model})"
        return res, getattr(base_mapper, "last_regime", "anchor_complement")

    flt, mapper = get_engines(verifier)
    if verifier == "hybrid_llm" and openrouter_api_key and openrouter_api_key.strip():
        with ENV_LOCK:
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


def apply_platform_postprocessing(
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
    ov_map: Dict[Tuple[str, str], Dict[str, Any]] = {(o["entity_type"], o["entity_key"]): o for o in overrides}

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

    mgr = get_plugin_manager()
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


def format_api_response(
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

    pp = apply_platform_postprocessing(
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
    safe_grounding = (
        float(raw_grounding)
        if isinstance(raw_grounding, (int, float)) and raw_grounding == raw_grounding
        else 100.0
    )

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


def build_case_pack_with_overrides(res: Dict[str, Any]) -> bytes:
    """Build Case Pack `.zip` incorporating Org Allowlist, triage overrides, and enabled plugin outputs."""
    from explainer import render_html_report
    from exporters import build_stix_graph, export_case_pack_zip, export_pyvis_graph

    payload = format_api_response(res)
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
