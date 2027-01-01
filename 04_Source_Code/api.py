"""CTI-Verify v4.4 FastAPI REST Microservice & Bespoke Dark SOC Web Console.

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
- POST /api/v1/analyze/file           — Multipart PDF/TXT/HTML upload -> JSON or `.zip` Case Pack
"""

from __future__ import annotations

import csv
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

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

from attack_mapper import AttackMapper
from cli import run_pipeline_on_doc
from explainer import build_highlighted_html
from exporters import build_stix_graph, graph_to_vis_json
from ingest import load_advisory, load_advisory_blind, load_pdf_bytes, load_raw_text
from misp_filter import BenignIoCFilter

api_app = FastAPI(
    title="CTI-Verify v4.4 API",
    version="4.4.0",
    description=(
        "Offline CPU-only Explainable Hybrid CTI Extraction, Section-Aware Domain Mapping "
        "(ATTACK-BERT + SecureBERT 2.0), Optional Mode D Nemotron Verifier, STIX 2.1, YARA-X & pySigma API "
        "(IDB30102 Group O)."
    ),
)

if _WEB_DIR.exists():
    api_app.mount("/static", StaticFiles(directory=str(_WEB_DIR)), name="static")

_ALLOWED_VERIFIERS = {"tfidf", "minilm", "attack_bert", "rerank", "hybrid_llm"}
_CACHE: Dict[str, Any] = {"filter": None, "mappers": {}, "advisory_payloads": {}}
_ENV_LOCK = threading.Lock()


def _get_engines(verifier: str) -> tuple[BenignIoCFilter, AttackMapper]:
    if _CACHE["filter"] is None:
        _CACHE["filter"] = BenignIoCFilter()
    if verifier not in _CACHE["mappers"]:
        _CACHE["mappers"][verifier] = AttackMapper(verifier=verifier)
    return _CACHE["filter"], _CACHE["mappers"][verifier]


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
            except Exception:
                pass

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


def _run_with_optional_key(
    doc: Any,
    verifier: str,
    blind_mode: bool,
    ttp_threshold: Optional[float],
    cosine_floor: Optional[float],
    soft_flag_shared_infra: bool,
    enable_lolrmm: bool,
    openrouter_api_key: Optional[str] = None,
) -> tuple[Dict[str, Any], str]:
    """Execute pipeline without writing any API key to disk or logs."""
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


def _format_api_response(res: Dict[str, Any], regime_selected: str = "anchor_complement") -> Dict[str, Any]:
    audit = res["audit"]
    doc = res["doc"]
    verified_iocs = res["verified_iocs"]
    excluded_iocs = res["excluded_iocs"]
    verified_ttps = res["verified_ttps"]
    flagged_ttps = res["flagged_ttps"]
    ttp_dicts = [t.to_dict() for t in verified_ttps]
    flagged_dicts = [t.to_dict() for t in flagged_ttps]

    highlighted_html = build_highlighted_html(
        doc.raw_text,
        verified_iocs=verified_iocs,
        excluded_iocs=excluded_iocs,
        verified_ttps=ttp_dicts,
    )
    graph = build_stix_graph(audit["doc_id"], verified_iocs, ttp_dicts)
    graph_data = graph_to_vis_json(graph)

    lolrmm_recovered = [i for i in verified_iocs if i.get("verdict") == "retained_flagged_dual_use_rmm"]
    b1_diff = {
        "b1_raw_ioc_count": audit["counts"]["raw_iocs"],
        "cti_verify_kept_count": len(verified_iocs),
        "suppressed_fp_count": len(excluded_iocs),
        "lolrmm_recovered_count": len(lolrmm_recovered),
        "suppressed_items": excluded_iocs,
        "lolrmm_items": lolrmm_recovered,
    }

    return {
        "doc_id": audit["doc_id"],
        "source_path": doc.source_path,
        "char_count": len(doc.raw_text),
        "verifier": audit["verifier"],
        "blind_mode": audit.get("blind_mode", False),
        "regime_selected": regime_selected,
        "kpis": audit["counts"],
        "evidence_grounding_rate_pct": audit["evidence_grounding_rate_pct"],
        "runtime_seconds": audit["runtime_seconds"],
        "yara_x_compiled": audit.get("yara_x_compiled", False),
        "yara_x_errors": audit.get("yara_x_errors", []),
        "sigma_compiled": audit.get("sigma_compiled", False),
        "sigma_errors": audit.get("sigma_errors", []),
        "raw_text": doc.raw_text,
        "highlighted_html": highlighted_html,
        "b1_diff": b1_diff,
        "verified_iocs": verified_iocs,
        "excluded_iocs": excluded_iocs,
        "verified_ttps": ttp_dicts,
        "flagged_ttps": flagged_dicts,
        "graph_data": graph_data,
        "stix_bundle": res["stix_result"].bundle_dict,
        "sigma_yaml": res["sigma_yaml"],
        "siem_queries": res["siem_compile_info"],
        "yara_text": res["yara_text"],
        "yara_compile_info": res["yara_compile_info"],
        "misp_event": res["misp_event"],
        "navigator_layer": res["navigator_layer"],
        "audit_csv": res["audit_csv_text"],
    }


@api_app.get("/", include_in_schema=False)
def serve_web_console() -> Response:
    index_path = _WEB_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Web console assets not found.")
    return FileResponse(str(index_path), media_type="text/html; charset=utf-8")


@api_app.get("/api/v1/health")
def health_check() -> Dict[str, Any]:
    flt, mapper = _get_engines("tfidf")
    try:
        import yara_x  # noqa: F401
        yarax_ok = True
    except Exception:
        yarax_ok = False
    try:
        from sigma.backends.elasticsearch import LuceneBackend  # noqa: F401
        from sigma.backends.splunk import SplunkBackend  # noqa: F401
        pysigma_ok = True
    except Exception:
        pysigma_ok = False

    return {
        "status": "ok",
        "version": "4.4.0",
        "mode": "Mode C (Offline CPU Default)",
        "attack_techniques_loaded": len(mapper.techniques),
        "attack_procedures_loaded": mapper.procedure_count,
        "lolrmm_domains_loaded": len(flt.lolrmm_domains),
        "misp_warninglists_loaded": len(flt._fast.warninglists),
        "available_verifiers": ["tfidf", "minilm", "attack_bert", "rerank", "hybrid_llm"],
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

    path, meta = _resolve_advisory_path(doc_id)
    doc = load_advisory(path, doc_id=doc_id)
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
    payload = _format_api_response(res, regime_selected=regime)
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

    # Serve pre-built pack when non-blind default saved pack exists and matches
    saved_zip = _RESULTS_DIR / "case_packs" / f"{doc_id}_case_pack.zip"
    if not blind_mode and verifier in {"attack_bert", "default"} and saved_zip.exists():
        return Response(
            content=saved_zip.read_bytes(),
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{doc_id}_case_pack.zip"'},
        )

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
        content=res["case_pack_zip"],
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

    return {
        "evaluation": _read_json_if_exists(_RESULTS_DIR / "evaluation_summary.json"),
        "holdout": _read_json_if_exists(_RESULTS_DIR / "holdout_evaluation.json"),
        "stress_test": _read_json_if_exists(_RESULTS_DIR / "stress_test_summary.json"),
        "correlation": _read_json_if_exists(_RESULTS_DIR / "campaign_correlation" / "correlation_summary.json"),
        "fp_taxonomy_sample": fp_sample,
    }


@api_app.post("/api/v1/analyze")
def analyze_payload(req: AnalyzeRequest) -> Dict[str, Any]:
    if not req.text and not req.url:
        raise HTTPException(status_code=400, detail="Provide either 'text' or 'url'.")
    if req.verifier not in _ALLOWED_VERIFIERS:
        raise HTTPException(status_code=400, detail=f"verifier must be one of: {sorted(_ALLOWED_VERIFIERS)}")

    doc = load_advisory(req.url, doc_id=req.doc_id) if req.url else load_raw_text(req.text or "", doc_id=req.doc_id)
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
    )
    return _format_api_response(res, regime_selected=regime)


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
    raw = await file.read()
    filename = file.filename or "upload.txt"
    stem = Path(filename).stem
    if filename.lower().endswith(".pdf"):
        doc = load_pdf_bytes(raw, doc_id=stem, source_path=filename)
    else:
        doc = load_raw_text(raw.decode("utf-8", errors="replace"), doc_id=stem, source_path=filename)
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
    if return_case_pack:
        return Response(
            content=res["case_pack_zip"],
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{stem}_case_pack.zip"'},
        )
    return _format_api_response(res, regime_selected=regime)
