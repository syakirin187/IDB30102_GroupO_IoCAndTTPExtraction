"""Baseline Extractors for RO3 Comparative Evaluation (v4.2).

- B1 (`run_regex_baseline`): Raw `ioc-finder` extraction with NO MISP
  warninglist filter, NO filename-extension guard, naive keyword/ID ATT&CK
  matching, and unvalidated STIX-like serialization.
- B2 (`run_llm_baseline`): Real standalone zero-shot LLM baseline wired to
  OpenRouter's strict `$0/M` NVIDIA free-tier allowlist (with realistic
  16,000-char truncation, STIX 2.1 schema validation, hallucination counting,
  and offline sanitized caching in `05_Data_or_Sample_Input/llm_cache/`).
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import ioc_finder
from stix2validator import ValidationOptions, validate_instance

from attack_mapper import AttackTechnique
from ingest import AdvisoryDocument
from openrouter_client import (
    DEFAULT_LLM_CACHE_DIR,
    PRIMARY_FREE_MODEL,
    call_openrouter_free,
    extract_json_from_llm_text,
    make_cache_path,
)

_EXPLICIT_TID_RE = re.compile(r"\b(T1\d{3}(?:\.\d{3})?)\b", flags=re.IGNORECASE)
_B2_MAX_CHARS = 16000


def _normalize_b1(value: str, ioc_type: str) -> str:
    v = value.strip()
    if ioc_type in {"domain", "md5", "sha1", "sha256"}:
        return v.lower()
    if ioc_type == "cve":
        return v.upper()
    if ioc_type == "url":
        return v.rstrip(".,;)>]\"'")
    return v


def run_regex_baseline(
    doc: AdvisoryDocument,
    kb_techniques: List[AttackTechnique],
) -> Dict[str, Any]:
    """Baseline B1: Raw `ioc-finder` + naive keyword/ID matching, NO MISP/STIX gate."""
    t0 = time.perf_counter()
    raw = ioc_finder.find_iocs(
        doc.raw_text,
        parse_domain_from_url=False,
        parse_from_url_path=False,
        parse_domain_from_email_address=False,
        parse_address_from_cidr=False,
        parse_urls_without_scheme=False,
        included_ioc_types=["ipv4s", "domains", "urls", "md5s", "sha1s", "sha256s", "cves"],
    )

    key_map = [
        ("ipv4s", "ipv4"),
        ("domains", "domain"),
        ("urls", "url"),
        ("md5s", "md5"),
        ("sha1s", "sha1"),
        ("sha256s", "sha256"),
        ("cves", "cve"),
    ]
    iocs: List[Dict[str, str]] = []
    seen_iocs: Set[Tuple[str, str]] = set()
    for finder_key, ioc_type in key_map:
        for val in raw.get(finder_key, []):
            norm = _normalize_b1(val, ioc_type)
            if not norm or (ioc_type, norm) in seen_iocs:
                continue
            seen_iocs.add((ioc_type, norm))
            iocs.append({"ioc_type": ioc_type, "value": norm})

    low_text = doc.raw_text.lower()
    matched_ttps: Set[str] = {m.group(1).upper() for m in _EXPLICIT_TID_RE.finditer(doc.raw_text)}
    kb_ids = {t.attack_id for t in kb_techniques}
    matched_ttps = {tid for tid in matched_ttps if tid in kb_ids}

    for tech in kb_techniques:
        name_low = tech.name.lower()
        if len(name_low) >= 8 and name_low in low_text:
            matched_ttps.add(tech.attack_id)

    naive_objects: List[Dict[str, Any]] = []
    for idx, ioc in enumerate(iocs):
        naive_objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--raw-{idx}",
                "name": ioc["value"],
                "pattern": f"[{ioc['ioc_type']}:value = '{ioc['value']}']",
            }
        )
    naive_bundle = {"type": "bundle", "id": "bundle--raw-b1", "objects": naive_objects}
    options = ValidationOptions(version="2.1", strict=False)
    val_res = validate_instance(naive_bundle, options=options)
    schema_errors = len(getattr(val_res, "errors", None) or [])
    total_objs = max(1, len(naive_objects))
    schema_error_rate = round(min(100.0, (schema_errors / total_objs) * 100.0), 2) if schema_errors > 0 else 0.0

    elapsed = time.perf_counter() - t0
    return {
        "name": "B1_Regex_Only",
        "iocs": iocs,
        "ttps": sorted(matched_ttps),
        "schema_error_count": schema_errors,
        "schema_error_rate_pct": schema_error_rate,
        "evidence_grounding_rate_pct": 0.0,
        "runtime_seconds": round(elapsed, 4),
    }


def _validate_b2_stix(parsed: Optional[Dict[str, Any]]) -> Tuple[int, float]:
    """Validate LLM-generated `stix_bundle` via official `stix2-validator`."""
    if not parsed:
        return 1, 100.0
    bundle = parsed.get("stix_bundle")
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        return 1, 100.0
    objs = bundle.get("objects")
    if not isinstance(objs, list) or len(objs) == 0:
        return 1, 100.0
    try:
        val_res = validate_instance(bundle, options=ValidationOptions(version="2.1", strict=False))
        err_count = len(getattr(val_res, "errors", None) or [])
        if err_count == 0:
            return 0, 0.0
        rate = round(min(100.0, (err_count / max(1, len(objs))) * 100.0), 2)
        return err_count, rate
    except Exception:
        return len(objs), 100.0


def _clean_b2_iocs(raw_iocs: Any) -> List[Dict[str, str]]:
    if not isinstance(raw_iocs, list):
        return []
    valid_types = {"ipv4", "domain", "url", "md5", "sha1", "sha256", "cve"}
    out: List[Dict[str, str]] = []
    seen: Set[Tuple[str, str]] = set()
    for item in raw_iocs:
        if not isinstance(item, dict):
            continue
        it = str(item.get("ioc_type") or item.get("type") or "").strip().lower()
        val = str(item.get("value") or "").strip()
        if it not in valid_types or not val:
            continue
        # Light refanging normalization only
        val = val.replace("[.]", ".").replace("hxxps://", "https://").replace("hxxp://", "http://")
        norm = _normalize_b1(val, it)
        if (it, norm) not in seen:
            seen.add((it, norm))
            out.append({"ioc_type": it, "value": norm})
    return out


def _clean_b2_ttps(raw_ttps: Any, kb_ids: Optional[Set[str]] = None) -> Tuple[List[str], int]:
    if not isinstance(raw_ttps, list):
        return [], 0
    seen: Set[str] = set()
    valid_list: List[str] = []
    hallucinated = 0
    for item in raw_ttps:
        raw_str = item.get("attack_id") or item.get("id") or "" if isinstance(item, dict) else str(item)
        m = re.search(r"\b(T\d{4}(?:\.\d{3})?)\b", raw_str.strip().upper())
        if not m:
            continue
        tid = m.group(1)
        if tid in seen:
            continue
        seen.add(tid)
        if kb_ids is not None and tid not in kb_ids:
            hallucinated += 1
        valid_list.append(tid)
    return sorted(valid_list), hallucinated


def _build_b2_prompt(doc: AdvisoryDocument, max_chars: int = _B2_MAX_CHARS) -> str:
    if max_chars <= _B2_MAX_CHARS:
        body = doc.raw_text[:max_chars]
        return (
            "You are a standalone CTI analyst extracting structured threat intelligence in one pass.\n"
            "From the advisory text below (truncated to 16,000 chars), extract:\n"
            "1. Malicious IoCs (exclude benign vendor portals/RFC1918/private IPs/DNS resolvers).\n"
            "   Allowed ioc_type values: ipv4, domain, url, md5, sha1, sha256, cve.\n"
            "2. MITRE ATT&CK Enterprise technique IDs (e.g., T1566.001, T1059.001, T1486).\n"
            "3. A valid STIX 2.1 JSON bundle ('stix_bundle') containing indicator/attack-pattern objects.\n\n"
            "Return STRICT JSON ONLY (no markdown prose) with exact top-level keys:\n"
            '{"iocs": [{"ioc_type": "ipv4", "value": "..."}], "ttps": ["T1486"], '
            '"stix_bundle": {"type": "bundle", "id": "bundle--...", "objects": [...]}}\n\n'
            f"ADVISORY ({doc.doc_id}):\n{body}"
        )

    body = doc.raw_text[:max_chars]
    return (
        "You are a standalone CTI analyst extracting structured threat intelligence in one pass.\n"
        f"From the FULL advisory text below (up to {max_chars:,} chars, no 16k truncation), extract:\n"
        "1. ALL malicious IoCs (exclude benign vendor portals/RFC1918/private IPs/DNS resolvers).\n"
        "   Allowed ioc_type values: ipv4, domain, url, md5, sha1, sha256, cve.\n"
        "2. ALL MITRE ATT&CK Enterprise technique IDs (e.g., T1566.001, T1059.001, T1486).\n"
        "3. A valid STIX 2.1 JSON bundle ('stix_bundle') containing indicator/attack-pattern objects.\n\n"
        "Return STRICT JSON ONLY (no markdown prose) with exact top-level keys:\n"
        '{"iocs": [{"ioc_type": "ipv4", "value": "..."}], "ttps": ["T1486"], '
        '"stix_bundle": {"type": "bundle", "id": "bundle--...", "objects": [...]}}\n\n'
        f"ADVISORY ({doc.doc_id}):\n{body}"
    )


def run_llm_baseline(
    doc: AdvisoryDocument,
    provider: Optional[str] = None,
    mock_response: Optional[Dict[str, Any]] = None,
    adapter_fn: Optional[Callable[[str], str]] = None,
    model: str = PRIMARY_FREE_MODEL,
    api_key: Optional[str] = None,
    cache_tag: str = "b2_std",
    cache_dir: Optional[Path] = None,
    kb_ids: Optional[Set[str]] = None,
    allow_live: bool = True,
    max_chars: int = _B2_MAX_CHARS,
    max_tokens: int = 3072,
) -> Dict[str, Any]:
    """Baseline B2: Real zero-shot standalone Nemotron extractor via strict free OpenRouter."""
    baseline_name = "B2_ZeroShot_Nemotron_FullContext" if max_chars > _B2_MAX_CHARS else "B2_ZeroShot_Nemotron_16k"
    t0 = time.perf_counter()
    if mock_response is not None:
        return {
            "name": baseline_name,
            "status": "completed_mock",
            "iocs": mock_response.get("iocs", []),
            "ttps": mock_response.get("ttps", []),
            "hallucinated_ttp_count": mock_response.get("hallucinated_ttp_count", 0),
            "schema_error_count": mock_response.get("schema_error_count", 0),
            "schema_error_rate_pct": mock_response.get("schema_error_rate_pct", 0.0),
            "evidence_grounding_rate_pct": mock_response.get("evidence_grounding_rate_pct", 0.0),
            "returned_model": mock_response.get("returned_model", "mock"),
            "runtime_seconds": round(time.perf_counter() - t0, 4),
        }

    prompt = _build_b2_prompt(doc, max_chars=max_chars)

    if adapter_fn is not None:
        raw_out = adapter_fn(prompt)
        parsed = extract_json_from_llm_text(raw_out) or {}
        iocs = _clean_b2_iocs(parsed.get("iocs"))
        ttps, hall = _clean_b2_ttps(parsed.get("ttps"), kb_ids=kb_ids)
        s_errs, s_rate = _validate_b2_stix(parsed)
        return {
            "name": baseline_name,
            "status": "completed_adapter",
            "chars_sent": min(len(doc.raw_text), max_chars),
            "iocs": iocs,
            "ttps": ttps,
            "hallucinated_ttp_count": hall,
            "schema_error_count": s_errs,
            "schema_error_rate_pct": s_rate,
            "evidence_grounding_rate_pct": 0.0,
            "returned_model": "adapter",
            "runtime_seconds": round(time.perf_counter() - t0, 4),
        }

    cp = make_cache_path(cache_tag, doc.doc_id, prompt, model=model, cache_dir=cache_dir or DEFAULT_LLM_CACHE_DIR)
    resp = call_openrouter_free(
        messages=[
            {"role": "system", "content": "You are a cybersecurity CTI extractor. Respond with strict JSON only."},
            {"role": "user", "content": prompt},
        ],
        cache_path=cp,
        model=model,
        api_key=api_key,
        temperature=0.0,
        max_tokens=max_tokens,
        timeout=120 if max_chars > _B2_MAX_CHARS else 90,
        allow_live=allow_live,
    )

    if resp["status"] in {"skipped", "error"}:
        return {
            "name": baseline_name,
            "status": resp["status"],
            "reason": resp.get("reason", ""),
            "iocs": [],
            "ttps": [],
            "hallucinated_ttp_count": 0,
            "schema_error_count": None,
            "schema_error_rate_pct": None,
            "evidence_grounding_rate_pct": None,
            "returned_model": None,
            "runtime_seconds": 0.0,
        }

    parsed = extract_json_from_llm_text(resp.get("content", ""))
    iocs = _clean_b2_iocs(parsed.get("iocs") if parsed else [])
    ttps, hall = _clean_b2_ttps(parsed.get("ttps") if parsed else [], kb_ids=kb_ids)
    s_errs, s_rate = _validate_b2_stix(parsed)

    return {
        "name": baseline_name,
        "status": resp["status"],
        "from_cache": bool(resp.get("from_cache", False)),
        "chars_sent": min(len(doc.raw_text), max_chars),
        "requested_model": resp.get("requested_model"),
        "returned_model": resp.get("returned_model"),
        "json_parsed": bool(parsed is not None),
        "iocs": iocs,
        "ttps": ttps,
        "hallucinated_ttp_count": hall,
        "schema_error_count": s_errs,
        "schema_error_rate_pct": s_rate,
        "evidence_grounding_rate_pct": 0.0,
        "runtime_seconds": round(float(resp.get("latency_seconds", 0.0)), 4),
    }
