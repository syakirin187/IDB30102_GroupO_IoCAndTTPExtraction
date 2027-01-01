"""CTI-Verify v4.0 FastAPI REST Microservice (`cti-verify serve`).

Exposes:
- GET  /api/v1/health        — Engine status, KB counts, verifiers, compiler gates
- POST /api/v1/analyze       — JSON payload (`text` or `url`) -> full verified JSON response
- POST /api/v1/analyze/file  — Multipart PDF/TXT/HTML upload -> JSON or `.zip` Case Pack
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import FastAPI, File, Form, HTTPException, Response, UploadFile
from pydantic import BaseModel

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from attack_mapper import AttackMapper
from cli import run_pipeline_on_doc
from ingest import load_advisory, load_advisory_blind, load_pdf_bytes, load_raw_text
from misp_filter import BenignIoCFilter

api_app = FastAPI(
    title="CTI-Verify v4.3 API",
    version="4.3.0",
    description=(
        "Offline CPU-only Explainable Hybrid CTI Extraction, Section-Aware Domain Mapping "
        "(ATTACK-BERT + SecureBERT 2.0), Optional Mode D Nemotron Verifier, STIX 2.1, YARA-X & pySigma API (IDB30102 Group O)."
    ),
)

_CACHE: Dict[str, Any] = {"filter": None, "mappers": {}}


def _get_engines(verifier: str) -> tuple[BenignIoCFilter, AttackMapper]:
    if _CACHE["filter"] is None:
        _CACHE["filter"] = BenignIoCFilter()
    if verifier not in _CACHE["mappers"]:
        _CACHE["mappers"][verifier] = AttackMapper(verifier=verifier)
    return _CACHE["filter"], _CACHE["mappers"][verifier]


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
        "version": "4.3.0",
        "mode": "Mode C (Offline CPU Default)",
        "attack_techniques_loaded": len(mapper.techniques),
        "attack_procedures_loaded": mapper.procedure_count,
        "lolrmm_domains_loaded": len(flt.lolrmm_domains),
        "misp_warninglists_loaded": len(flt._fast.warninglists),
        "available_verifiers": ["tfidf", "minilm", "attack_bert", "rerank", "hybrid_llm"],
        "yara_x_available": yarax_ok,
        "pysigma_available": pysigma_ok,
    }


def _format_api_response(res: Dict[str, Any]) -> Dict[str, Any]:
    audit = res["audit"]
    return {
        "doc_id": audit["doc_id"],
        "verifier": audit["verifier"],
        "blind_mode": audit.get("blind_mode", False),
        "kpis": audit["counts"],
        "evidence_grounding_rate_pct": audit["evidence_grounding_rate_pct"],
        "runtime_seconds": audit["runtime_seconds"],
        "yara_x_compiled": audit.get("yara_x_compiled", False),
        "sigma_compiled": audit.get("sigma_compiled", False),
        "verified_iocs": res["verified_iocs"],
        "excluded_iocs": res["excluded_iocs"],
        "verified_ttps": [t.to_dict() for t in res["verified_ttps"]],
        "stix_bundle": res["stix_result"].bundle_dict,
        "siem_queries": res["siem_compile_info"],
        "navigator_layer": res["navigator_layer"],
    }


@api_app.post("/api/v1/analyze")
def analyze_payload(req: AnalyzeRequest) -> Dict[str, Any]:
    if not req.text and not req.url:
        raise HTTPException(status_code=400, detail="Provide either 'text' or 'url'.")
    if req.verifier not in {"tfidf", "minilm", "attack_bert", "rerank", "hybrid_llm"}:
        raise HTTPException(status_code=400, detail="verifier must be one of: tfidf, minilm, attack_bert, rerank, hybrid_llm.")

    flt, mapper = _get_engines(req.verifier)
    doc = load_advisory(req.url, doc_id=req.doc_id) if req.url else load_raw_text(req.text or "", doc_id=req.doc_id)
    if req.blind_mode:
        doc = load_advisory_blind(doc)

    res = run_pipeline_on_doc(
        doc=doc,
        output_dir=None,
        benign_filter=flt,
        mapper=mapper,
        ttp_threshold=req.ttp_threshold,
        min_cosine=req.cosine_floor,
        soft_flag_shared_infra=req.soft_flag_shared_infra,
        enable_lolrmm_recovery=req.enable_lolrmm,
        blind_mode=req.blind_mode,
    )
    return _format_api_response(res)


@api_app.post("/api/v1/analyze/file")
async def analyze_file(
    file: UploadFile = File(...),
    verifier: str = Form("tfidf"),
    blind_mode: bool = Form(False),
    return_case_pack: bool = Form(False),
) -> Any:
    if verifier not in {"tfidf", "minilm", "attack_bert", "rerank", "hybrid_llm"}:
        raise HTTPException(status_code=400, detail="verifier must be one of: tfidf, minilm, attack_bert, rerank, hybrid_llm.")
    raw = await file.read()
    filename = file.filename or "upload.txt"
    stem = Path(filename).stem
    if filename.lower().endswith(".pdf"):
        doc = load_pdf_bytes(raw, doc_id=stem, source_path=filename)
    else:
        doc = load_raw_text(raw.decode("utf-8", errors="replace"), doc_id=stem, source_path=filename)
    if blind_mode:
        doc = load_advisory_blind(doc)

    flt, mapper = _get_engines(verifier)
    res = run_pipeline_on_doc(
        doc=doc,
        output_dir=None,
        benign_filter=flt,
        mapper=mapper,
        blind_mode=blind_mode,
    )
    if return_case_pack:
        return Response(
            content=res["case_pack_zip"],
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{stem}_case_pack.zip"'},
        )
    return _format_api_response(res)
