"""End-to-end CLI entrypoint for IDB30102_GroupO_ExplainableHybridCTI (Mode C)."""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from attack_mapper import AttackMapper
from baselines import run_llm_baseline
from explainer import render_html_report
from ingest import load_advisory
from ioc_extractor import extract_iocs
from misp_filter import BenignIoCFilter
from stix_builder import build_stix_bundle


def process_advisory(
    advisory_path: Path,
    output_dir: Path,
    benign_filter: BenignIoCFilter,
    mapper: AttackMapper,
    ttp_threshold: float = 0.35,
    top_k: int = 5,
    llm_baseline: bool = False,
) -> Dict[str, Any]:
    """Execute Stages 1A -> 1B -> 2A/2B -> 3 -> 4 for one advisory file."""
    t0 = time.perf_counter()
    doc = load_advisory(advisory_path)

    # Stage 1A: Deterministic IoC Extraction
    raw_iocs = extract_iocs(doc)

    # Stage 1B: CIRCL MISP Warninglist Benign Filtering
    verified_iocs, excluded_iocs = benign_filter.filter_iocs(raw_iocs)

    # Stage 2A & 2B: ATT&CK BM25 Retrieval + Contextual Verification
    verified_ttps, flagged_ttps = mapper.map_document(
        doc,
        top_k=top_k,
        threshold=ttp_threshold,
    )

    # Stage 4: STIX 2.1 Bundle Serialization & Mandatory stix2-validator Gate
    stix_out = output_dir / "stix_bundles" / f"{doc.doc_id}_stix21.json"
    stix_result = build_stix_bundle(
        doc_id=doc.doc_id,
        source_path=str(advisory_path),
        verified_iocs=verified_iocs,
        verified_ttps=verified_ttps,
        output_path=stix_out,
    )

    runtime_seconds = round(time.perf_counter() - t0, 4)

    # Stage 3: Evidence-Span Attribution & Jinja2 Explainable HTML Report
    html_out = output_dir / "html_reports" / f"{doc.doc_id}_report.html"
    _rendered, grounding_rate, grounding_errors = render_html_report(
        doc=doc,
        verified_iocs=verified_iocs,
        excluded_iocs=excluded_iocs,
        verified_ttps=verified_ttps,
        flagged_ttps=flagged_ttps,
        schema_error_count=stix_result.schema_error_count,
        runtime_seconds=runtime_seconds,
        verifier_mode=mapper.verifier,
        output_path=html_out,
    )

    # Optional pluggable LLM baseline hook
    llm_info: Optional[Dict[str, Any]] = None
    if llm_baseline:
        llm_info = run_llm_baseline(doc)

    # Quarantine & Audit Log (JSON + CSV)
    audit_dir = output_dir / "audit_logs"
    audit_dir.mkdir(parents=True, exist_ok=True)
    audit_payload: Dict[str, Any] = {
        "status": "preliminary_proof_of_concept",
        "doc_id": doc.doc_id,
        "source_path": str(advisory_path),
        "kb_path": str(mapper.kb_path),
        "verifier": mapper.verifier,
        "runtime_seconds": runtime_seconds,
        "evidence_grounding_rate_pct": grounding_rate,
        "grounding_errors": grounding_errors,
        "counts": {
            "raw_iocs": len(raw_iocs),
            "verified_iocs": len(verified_iocs),
            "excluded_benign_iocs": len(excluded_iocs),
            "verified_ttps": len(verified_ttps),
            "flagged_ttps": len(flagged_ttps),
            "stix_objects": len(stix_result.bundle_dict.get("objects", [])),
            "stix_schema_errors": stix_result.schema_error_count,
            "stix_quarantined_objects": len(stix_result.quarantined_objects),
        },
        "excluded_iocs": excluded_iocs,
        "flagged_ttps": [t.to_dict() for t in flagged_ttps],
        "stix_validation": stix_result.to_summary_dict(),
        "outputs": {
            "stix_bundle": str(stix_out),
            "html_report": str(html_out),
        },
        **({"llm_baseline": llm_info} if llm_info else {}),
    }

    audit_json = audit_dir / f"{doc.doc_id}_audit.json"
    audit_json.write_text(json.dumps(audit_payload, indent=2), encoding="utf-8")

    audit_csv = audit_dir / f"{doc.doc_id}_audit.csv"
    with audit_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["category", "type", "value", "rule_or_gate", "score_or_conf", "reason"])
        for item in excluded_iocs:
            writer.writerow(
                [
                    "excluded_benign_ioc",
                    item["ioc_type"],
                    item["value"],
                    item.get("warninglist_name", ""),
                    item.get("confidence", 1.0),
                    item.get("reason", ""),
                ]
            )
        for ttp in flagged_ttps:
            writer.writerow(
                [
                    "flagged_ttp_review",
                    ttp.attack_id,
                    ttp.name,
                    "ttp_confidence_gate",
                    ttp.confidence,
                    ttp.justification,
                ]
            )
        for qobj in stix_result.quarantined_objects:
            writer.writerow(
                [
                    "quarantined_stix",
                    qobj.get("object_type", ""),
                    qobj.get("object_id", ""),
                    "stix2_validator_gate",
                    0.0,
                    "; ".join(qobj.get("errors", [])),
                ]
            )

    return audit_payload


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Explainable Hybrid CTI Extraction & Verification Framework (Mode C Offline CPU)"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--input", help="Path to a single advisory (.txt/.md/.html).")
    group.add_argument("--input-dir", help="Directory containing advisory files (*.txt/*.md/*.html).")
    parser.add_argument("--output-dir", required=True, help="Output directory for STIX bundles, HTML reports, audit logs.")
    parser.add_argument("--kb-path", default=None, help="Optional path to enterprise-attack.json.")
    parser.add_argument("--verifier", choices=["tfidf", "minilm", "llm"], default="tfidf")
    parser.add_argument("--ttp-threshold", type=float, default=0.35)
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--llm-baseline", action="store_true", help="Invoke optional pluggable zero-shot LLM hook.")
    args = parser.parse_args()

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.input:
        files = [Path(args.input)]
    else:
        in_dir = Path(args.input_dir)
        files = sorted(
            p for p in in_dir.iterdir() if p.is_file() and p.suffix.lower() in {".txt", ".md", ".html"}
        )
    if not files:
        print("[ERROR] No input advisory files found.")
        return 1

    print(f"[INIT] Loading CIRCL MISP Warninglists & MITRE ATT&CK KB (verifier={args.verifier})...")
    benign_filter = BenignIoCFilter()
    eff_verifier = "tfidf" if args.verifier == "llm" else args.verifier
    mapper = AttackMapper(kb_path=args.kb_path, verifier=eff_verifier)
    print(f"[INIT] Loaded {len(mapper.techniques)} ATT&CK techniques from {mapper.kb_path.name}")

    summaries: List[Dict[str, Any]] = []
    any_error = False
    for fpath in files:
        res = process_advisory(
            advisory_path=fpath,
            output_dir=out_dir,
            benign_filter=benign_filter,
            mapper=mapper,
            ttp_threshold=args.ttp_threshold,
            top_k=args.top_k,
            llm_baseline=(args.llm_baseline or args.verifier == "llm"),
        )
        c = res["counts"]
        print(
            f"[OK] {res['doc_id']} | IoCs: {c['verified_iocs']} kept / {c['excluded_benign_iocs']} benign filtered | "
            f"TTPs: {c['verified_ttps']} verified / {c['flagged_ttps']} review | "
            f"STIX errs: {c['stix_schema_errors']} | Grounding: {res['evidence_grounding_rate_pct']:.1f}% | "
            f"Runtime: {res['runtime_seconds']:.2f}s"
        )
        if c["stix_schema_errors"] != 0 or res["evidence_grounding_rate_pct"] < 100.0:
            any_error = True
        summaries.append(res)

    return 1 if any_error else 0


if __name__ == "__main__":
    sys.exit(main())
