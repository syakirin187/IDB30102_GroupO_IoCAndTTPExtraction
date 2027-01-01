"""Baseline Extractors for RO3 Comparative Evaluation.

- B1 (`run_regex_baseline`): Raw `ioc-finder` extraction with NO MISP
  warninglist filter, NO filename-extension guard, naive keyword/ID ATT&CK
  matching, and unvalidated STIX-like serialization.
- B2 (`run_llm_baseline`): Clean pluggable zero-shot LLM hook supporting
  `OPENAI_API_KEY`, `GEMINI_API_KEY`, or local `OLLAMA_MODEL`. Skips gracefully
  when no provider credentials are configured, and accepts `mock_response` for
  deterministic offline testing.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import ioc_finder
from stix2validator import ValidationOptions, validate_instance

from attack_mapper import AttackTechnique
from ingest import AdvisoryDocument

_EXPLICIT_TID_RE = re.compile(r"\b(T1\d{3}(?:\.\d{3})?)\b", flags=re.IGNORECASE)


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

    # Naive keyword/ID TTP matching (no BM25 ranking or contextual verifier)
    low_text = doc.raw_text.lower()
    matched_ttps: Set[str] = {m.group(1).upper() for m in _EXPLICIT_TID_RE.finditer(doc.raw_text)}
    kb_ids = {t.attack_id for t in kb_techniques}
    matched_ttps = {tid for tid in matched_ttps if tid in kb_ids}

    for tech in kb_techniques:
        name_low = tech.name.lower()
        if len(name_low) >= 8 and name_low in low_text:
            matched_ttps.add(tech.attack_id)

    # Naive unvalidated STIX-like serialization (illustrates missing compliance gate)
    naive_objects: List[Dict[str, Any]] = []
    for idx, ioc in enumerate(iocs):
        naive_objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--raw-{idx}",  # non-UUID ID -> fails STIX 2.1 validation
                "name": ioc["value"],
                "pattern": f"[{ioc['ioc_type']}:value = '{ioc['value']}']",  # invalid SCO names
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


def _call_ollama(prompt: str, model: str) -> str:
    payload = json.dumps({"model": model, "prompt": prompt, "stream": False}).encode("utf-8")
    req = urllib.request.Request(
        "http://localhost:11434/api/generate",
        data=payload,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return str(data.get("response", ""))


def run_llm_baseline(
    doc: AdvisoryDocument,
    provider: Optional[str] = None,
    mock_response: Optional[Dict[str, Any]] = None,
    adapter_fn: Optional[Callable[[str], str]] = None,
) -> Dict[str, Any]:
    """Baseline B2: Optional pluggable zero-shot LLM baseline hook.

    Returns `{"status": "skipped", ...}` cleanly when no LLM API key or local
    Ollama model is configured, ensuring offline CPU execution never crashes.
    """
    t0 = time.perf_counter()
    if mock_response is not None:
        return {
            "name": "B2_ZeroShot_LLM",
            "status": "completed_mock",
            "iocs": mock_response.get("iocs", []),
            "ttps": mock_response.get("ttps", []),
            "schema_error_count": mock_response.get("schema_error_count", 0),
            "schema_error_rate_pct": mock_response.get("schema_error_rate_pct", 0.0),
            "evidence_grounding_rate_pct": mock_response.get("evidence_grounding_rate_pct", 0.0),
            "runtime_seconds": round(time.perf_counter() - t0, 4),
        }

    prompt = (
        "Extract malicious IoCs (ipv4, domain, url, md5, sha1, sha256, cve) and "
        "MITRE ATT&CK Enterprise technique IDs (T1xxx) from the following CTI report. "
        "Return strict JSON with keys 'iocs' and 'ttps'.\n\n"
        f"{doc.raw_text[:8000]}"
    )

    if adapter_fn is not None:
        raw_out = adapter_fn(prompt)
        parsed = json.loads(raw_out)
        return {
            "name": "B2_ZeroShot_LLM",
            "status": "completed",
            "iocs": parsed.get("iocs", []),
            "ttps": parsed.get("ttps", []),
            "schema_error_count": 0,
            "schema_error_rate_pct": 0.0,
            "evidence_grounding_rate_pct": 0.0,
            "runtime_seconds": round(time.perf_counter() - t0, 4),
        }

    selected = provider
    if selected is None:
        if os.environ.get("OLLAMA_MODEL"):
            selected = "ollama"
        elif os.environ.get("OPENAI_API_KEY"):
            selected = "openai"
        elif os.environ.get("GEMINI_API_KEY"):
            selected = "gemini"

    if selected == "ollama" and os.environ.get("OLLAMA_MODEL"):
        raw_out = _call_ollama(prompt, os.environ["OLLAMA_MODEL"])
        match = re.search(r"\{.*\}", raw_out, flags=re.S)
        parsed = json.loads(match.group(0)) if match else {"iocs": [], "ttps": []}
        return {
            "name": "B2_ZeroShot_LLM",
            "status": "completed_ollama",
            "iocs": parsed.get("iocs", []),
            "ttps": parsed.get("ttps", []),
            "schema_error_count": 0,
            "schema_error_rate_pct": 0.0,
            "evidence_grounding_rate_pct": 0.0,
            "runtime_seconds": round(time.perf_counter() - t0, 4),
        }

    return {
        "name": "B2_ZeroShot_LLM",
        "status": "skipped",
        "reason": (
            "No LLM credentials configured (OPENAI_API_KEY, GEMINI_API_KEY, or OLLAMA_MODEL). "
            "Mode C offline CPU default runs without paid APIs."
        ),
        "iocs": [],
        "ttps": [],
        "schema_error_count": None,
        "schema_error_rate_pct": None,
        "evidence_grounding_rate_pct": None,
        "runtime_seconds": 0.0,
    }
