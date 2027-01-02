"""Stage 4: OASIS STIX 2.1 Bundle Builder & `stix2-validator` Compliance Gate.

Reuses `stix2` for object/bundle serialization and `stix2validator` as a
mandatory schema compliance gate. Any object producing a schema validation error
is quarantined so the exported bundle achieves **0 schema errors**.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import stix2
from stix2validator import ValidationOptions, validate_instance

from attack_mapper import MappedTTP

_NAMESPACE = uuid.UUID("6f4e1a32-7c94-4a51-9b30-2d1c8e5f90ab")


@dataclass
class StixBuildResult:
    """Validated STIX 2.1 bundle together with validation diagnostics."""

    bundle_dict: Dict[str, Any]
    schema_error_count: int
    schema_errors: List[Dict[str, Any]]
    schema_warnings: List[str]
    quarantined_objects: List[Dict[str, Any]]
    initial_error_count: int

    def to_summary_dict(self) -> Dict[str, Any]:
        return {
            "bundle_id": self.bundle_dict.get("id"),
            "object_count": len(self.bundle_dict.get("objects", [])),
            "initial_error_count": self.initial_error_count,
            "schema_error_count": self.schema_error_count,
            "schema_warning_count": len(self.schema_warnings),
            "quarantined_count": len(self.quarantined_objects),
            "schema_errors": self.schema_errors,
            "quarantined_objects": self.quarantined_objects,
        }


def _det_id(stix_type: str, seed: str) -> str:
    return f"{stix_type}--{uuid.uuid5(_NAMESPACE, f'{stix_type}:{seed}')}"


def _escape_stix_str(val: str) -> str:
    return val.replace("\\", "\\\\").replace("'", "\\'")


def _build_stix_pattern(ioc_type: str, value: str) -> Optional[str]:
    escaped = _escape_stix_str(value)
    if ioc_type == "ipv4":
        return f"[ipv4-addr:value = '{escaped}']"
    if ioc_type == "domain":
        return f"[domain-name:value = '{escaped}']"
    if ioc_type == "url":
        return f"[url:value = '{escaped}']"
    if ioc_type == "md5":
        return f"[file:hashes.MD5 = '{escaped.lower()}']"
    if ioc_type == "sha1":
        return f"[file:hashes.'SHA-1' = '{escaped.lower()}']"
    if ioc_type == "sha256":
        return f"[file:hashes.'SHA-256' = '{escaped.lower()}']"
    return None


def _run_validator(obj_dict: Dict[str, Any]) -> Tuple[bool, List[str], List[str]]:
    """Run OASIS stix2-validator on a STIX 2.1 object or bundle dict."""
    options = ValidationOptions(version="2.1", strict=False)
    results = validate_instance(obj_dict, options=options)
    errors = [str(e) for e in (getattr(results, "errors", None) or [])]
    warnings = [str(w) for w in (getattr(results, "warnings", None) or [])]
    return bool(results.is_valid), errors, warnings


def validate_and_quarantine_bundle(
    objects: List[Dict[str, Any]],
    bundle_id: Optional[str] = None,
) -> StixBuildResult:
    """Validate a STIX 2.1 bundle; quarantine invalid objects and re-validate to 0 errors."""
    now_bundle_id = bundle_id or _det_id("bundle", json.dumps([o.get("id") for o in objects], sort_keys=True))
    bundle_dict: Dict[str, Any] = {
        "type": "bundle",
        "id": now_bundle_id,
        "objects": list(objects),
    }

    is_valid, initial_errors, initial_warnings = _run_validator(bundle_dict)
    initial_error_count = len(initial_errors)
    if is_valid and initial_error_count == 0:
        return StixBuildResult(
            bundle_dict=bundle_dict,
            schema_error_count=0,
            schema_errors=[],
            schema_warnings=initial_warnings,
            quarantined_objects=[],
            initial_error_count=0,
        )

    # Validate individual objects and quarantine any offending object
    kept: List[Dict[str, Any]] = []
    quarantined: List[Dict[str, Any]] = []
    quarantined_ids = set()

    for obj in objects:
        ok, obj_errors, _ = _run_validator(obj)
        if ok and not obj_errors:
            kept.append(obj)
        else:
            oid = str(obj.get("id", "unknown"))
            quarantined_ids.add(oid)
            quarantined.append(
                {
                    "object_id": oid,
                    "object_type": obj.get("type", "unknown"),
                    "errors": obj_errors,
                    "object_snapshot": obj,
                }
            )

    # Remove dangling references from relationship & report objects
    cleaned: List[Dict[str, Any]] = []
    for obj in kept:
        if obj.get("type") == "relationship":
            if obj.get("source_ref") in quarantined_ids or obj.get("target_ref") in quarantined_ids:
                quarantined.append(
                    {
                        "object_id": obj.get("id"),
                        "object_type": "relationship",
                        "errors": ["Removed dangling reference to quarantined STIX object."],
                    }
                )
                continue
        if obj.get("type") == "report":
            refs = [r for r in obj.get("object_refs", []) if r not in quarantined_ids]
            if not refs:
                continue
            obj = dict(obj)
            obj["object_refs"] = refs
        cleaned.append(obj)

    final_bundle = {
        "type": "bundle",
        "id": now_bundle_id,
        "objects": cleaned,
    }
    _ok, final_errors, final_warnings = _run_validator(final_bundle)
    return StixBuildResult(
        bundle_dict=final_bundle,
        schema_error_count=len(final_errors),
        schema_errors=[{"message": e} for e in final_errors],
        schema_warnings=final_warnings,
        quarantined_objects=quarantined,
        initial_error_count=initial_error_count,
    )


def build_stix_bundle(
    doc_id: str,
    source_path: str,
    verified_iocs: List[Dict[str, Any]],
    verified_ttps: List[MappedTTP | Dict[str, Any]],
    extra_objects: Optional[List[Dict[str, Any]]] = None,
    output_path: Optional[str | Path] = None,
) -> StixBuildResult:
    """Serialize verified IoCs and TTPs into a validated OASIS STIX 2.1 bundle."""
    now = datetime.now(timezone.utc)
    stix_objects: List[Dict[str, Any]] = []
    object_refs: List[str] = []

    identity = stix2.Identity(
        id=_det_id("identity", "IDB30102_GroupO_ExplainableHybridCTI"),
        created=now,
        modified=now,
        name="IDB30102 Group O — Explainable Hybrid CTI Framework",
        identity_class="system",
        description="Offline CPU-only reuse-first hybrid CTI extraction and verification pipeline.",
    )
    stix_objects.append(json.loads(identity.serialize()))
    object_refs.append(identity.id)

    indicator_ids: List[str] = []
    ttp_ids: List[str] = []

    # IoCs -> Indicators or Vulnerabilities (for CVEs)
    for ioc in verified_iocs:
        ioc_type = ioc["ioc_type"]
        value = ioc["value"]
        evidence = {
            "source_doc": doc_id,
            "start_char": int(ioc["start_char"]),
            "end_char": int(ioc["end_char"]),
            "sentence_idx": int(ioc["sentence_idx"]),
            "raw_match": ioc["raw_match"],
            "confidence": float(ioc.get("confidence", 1.0)),
            "verdict": ioc.get("verdict", "retained"),
        }
        snippet = str(ioc.get("source_sentence", ""))[:260]

        if ioc_type == "cve":
            vuln = stix2.Vulnerability(
                id=_det_id("vulnerability", f"{doc_id}:{value}"),
                created=now,
                modified=now,
                created_by_ref=identity.id,
                name=value,
                description=f"CVE extracted from {doc_id} [{evidence['start_char']}:{evidence['end_char']}]: {snippet}",
                external_references=[
                    {
                        "source_name": "cve",
                        "external_id": value,
                        "url": f"https://nvd.nist.gov/vuln/detail/{value}",
                    }
                ],
                custom_properties={"x_evidence_span": evidence},
                allow_custom=True,
            )
            stix_objects.append(json.loads(vuln.serialize()))
            object_refs.append(vuln.id)
            continue

        pattern = _build_stix_pattern(ioc_type, value)
        if not pattern:
            continue
        ind = stix2.Indicator(
            id=_det_id("indicator", f"{doc_id}:{ioc_type}:{value}"),
            created=now,
            modified=now,
            created_by_ref=identity.id,
            name=f"{ioc_type.upper()}: {value}",
            description=f"Verified {ioc_type} indicator from {doc_id} [{evidence['start_char']}:{evidence['end_char']}]: {snippet}",
            indicator_types=["malicious-activity"],
            pattern=pattern,
            pattern_type="stix",
            valid_from=now,
            confidence=int(round(float(ioc.get("confidence", 1.0)) * 100)),
            custom_properties={"x_evidence_span": evidence},
            allow_custom=True,
        )
        stix_objects.append(json.loads(ind.serialize()))
        object_refs.append(ind.id)
        indicator_ids.append(ind.id)

    # ATT&CK TTPs -> AttackPattern objects
    for raw_ttp in verified_ttps:
        t = raw_ttp.to_dict() if hasattr(raw_ttp, "to_dict") else raw_ttp
        aid = t["attack_id"]
        if "." in aid:
            url = f"https://attack.mitre.org/techniques/{aid.replace('.', '/')}/"
        else:
            url = f"https://attack.mitre.org/techniques/{aid}/"
        evidence = {
            "source_doc": doc_id,
            "start_char": int(t["start_char"]),
            "end_char": int(t["end_char"]),
            "sentence_idx": int(t["sentence_idx"]),
            "confidence": float(t["confidence"]),
            "match_method": t.get("match_method", "hybrid"),
            "justification": t.get("justification", ""),
        }
        snippet = str(t.get("source_sentence", ""))[:260]
        ap = stix2.AttackPattern(
            id=_det_id("attack-pattern", f"{doc_id}:{aid}"),
            created=now,
            modified=now,
            created_by_ref=identity.id,
            name=f"{t['name']} [{aid}]",
            description=f"{t.get('justification', '')} | Evidence [{evidence['start_char']}:{evidence['end_char']}]: {snippet}",
            external_references=[
                {
                    "source_name": "mitre-attack",
                    "external_id": aid,
                    "url": url,
                }
            ],
            confidence=int(round(float(t["confidence"]) * 100)),
            custom_properties={"x_evidence_span": evidence},
            allow_custom=True,
        )
        stix_objects.append(json.loads(ap.serialize()))
        object_refs.append(ap.id)
        ttp_ids.append(ap.id)

    # Create STIX 2.1 `indicates` relationships only where valid (Indicator -> AttackPattern)
    if ttp_ids and indicator_ids:
        primary_ap = ttp_ids[0]
        for ind_id in indicator_ids:
            rel = stix2.Relationship(
                id=_det_id("relationship", f"{ind_id}:indicates:{primary_ap}"),
                created=now,
                modified=now,
                created_by_ref=identity.id,
                relationship_type="indicates",
                source_ref=ind_id,
                target_ref=primary_ap,
            )
            stix_objects.append(json.loads(rel.serialize()))
            object_refs.append(rel.id)

    # Top-level Report summarizing all verified objects
    report = stix2.Report(
        id=_det_id("report", f"{doc_id}"),
        created=now,
        modified=now,
        created_by_ref=identity.id,
        name=f"Explainable Hybrid CTI Report: {doc_id}",
        description=f"Preliminary Proof-of-Concept STIX 2.1 bundle generated from {source_path}.",
        report_types=["threat-report"],
        published=now,
        object_refs=object_refs,
    )
    stix_objects.append(json.loads(report.serialize()))

    if extra_objects:
        stix_objects.extend(extra_objects)

    result = validate_and_quarantine_bundle(
        stix_objects,
        bundle_id=_det_id("bundle", f"{doc_id}"),
    )

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result.bundle_dict, indent=2), encoding="utf-8")

    return result
