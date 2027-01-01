"""RO3 Comparative Evaluation Harness (Proposed Hybrid vs. B1 Regex-Only & optional B2 LLM).

Reuses `scikit-learn` (`precision_recall_fscore_support`) and parses official
paired CISA STIX 2.0/2.1 JSON ground truth files (handling compound `OR`/`AND`
indicator patterns, uppercase hashes, vulnerabilities, and ATT&CK IDs embedded
in either `external_references` or `attack-pattern.name`).
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import ioc_fanger
from sklearn.metrics import precision_recall_fscore_support

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from attack_mapper import AttackMapper
from baselines import run_llm_baseline, run_regex_baseline
from explainer import verify_grounding
from exporters import export_benchmark_chart
from ingest import load_advisory
from ioc_extractor import extract_iocs
from misp_filter import BenignIoCFilter
from stix_builder import build_stix_bundle

_PATTERN_CLAUSE_RE = re.compile(
    r"([a-z0-9\-_.:']+)\s*=\s*'([^']+)'",
    flags=re.IGNORECASE,
)
_ENT_TID_RE = re.compile(r"\b(T1\d{3}(?:\.\d{3})?)\b", flags=re.IGNORECASE)
_ICS_TID_RE = re.compile(r"\b(T08\d{2}(?:\.\d{3})?)\b", flags=re.IGNORECASE)
_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", flags=re.IGNORECASE)


def _normalize_ioc_pair(ioc_type: str, value: str) -> Tuple[str, str]:
    v = value.strip()
    if ioc_type in {"domain", "md5", "sha1", "sha256"}:
        v = v.lower()
    elif ioc_type == "cve":
        v = v.upper()
    elif ioc_type == "url":
        v = v.rstrip(".,;)>]\"'")
    return (ioc_type, v)


def _map_stix_lhs_to_ioc_type(lhs: str) -> Optional[str]:
    low = lhs.lower().replace("'", "")
    if "ipv4-addr:value" in low:
        return "ipv4"
    if "domain-name:value" in low:
        return "domain"
    if "url:value" in low:
        return "url"
    if "file:hashes.md5" in low:
        return "md5"
    if "file:hashes.sha-1" in low or "file:hashes.sha1" in low:
        return "sha1"
    if "file:hashes.sha-256" in low or "file:hashes.sha256" in low:
        return "sha256"
    return None


def load_cisa_ground_truth(stix_path: str | Path) -> Dict[str, Any]:
    """Parse a paired CISA STIX 2.0/2.1 JSON file into ground-truth IoCs and TTPs."""
    data = json.loads(Path(stix_path).read_text(encoding="utf-8", errors="replace"))
    objects = data.get("objects", [])

    gt_iocs: Set[Tuple[str, str]] = set()
    gt_ent_ttps: Set[str] = set()
    gt_ics_ttps: Set[str] = set()

    for obj in objects:
        otype = str(obj.get("type", "")).lower()

        if otype == "indicator":
            pattern = str(obj.get("pattern", ""))
            for lhs, rhs in _PATTERN_CLAUSE_RE.findall(pattern):
                ioc_type = _map_stix_lhs_to_ioc_type(lhs)
                if ioc_type is not None:
                    gt_iocs.add(_normalize_ioc_pair(ioc_type, rhs))

        elif otype == "vulnerability":
            found = False
            for ref in obj.get("external_references", []) or []:
                ext_id = str(ref.get("external_id", ""))
                m = _CVE_RE.search(ext_id)
                if m:
                    gt_iocs.add(("cve", m.group(1).upper()))
                    found = True
            if not found:
                for field in ("name", "description"):
                    m = _CVE_RE.search(str(obj.get(field, "")))
                    if m:
                        gt_iocs.add(("cve", m.group(1).upper()))
                        break

        elif otype == "attack-pattern":
            # Extract from external_references AND name/description (CISA embeds `[T1486] (ENT)` in name)
            texts = [str(obj.get("name", "")), str(obj.get("description", ""))]
            for ref in obj.get("external_references", []) or []:
                if ref.get("external_id"):
                    texts.append(str(ref["external_id"]))
            joined = " ".join(texts)
            for m in _ENT_TID_RE.finditer(joined):
                gt_ent_ttps.add(m.group(1).upper())
            for m in _ICS_TID_RE.finditer(joined):
                gt_ics_ttps.add(m.group(1).upper())

    return {
        "iocs": gt_iocs,
        "enterprise_ttps": gt_ent_ttps,
        "ics_ttps": gt_ics_ttps,
        "object_count": len(objects),
    }


def compute_set_metrics(predicted: Set[Any], truth: Set[Any]) -> Dict[str, Any]:
    """Compute Precision, Recall, and F1 using `scikit-learn`."""
    universe = sorted(predicted | truth, key=lambda x: str(x))
    if not universe:
        return {
            "tp": 0,
            "fp": 0,
            "fn": 0,
            "precision": 1.0,
            "recall": 1.0,
            "f1": 1.0,
        }
    y_true = [1 if item in truth else 0 for item in universe]
    y_pred = [1 if item in predicted else 0 for item in universe]
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true, y_pred, average="binary", zero_division=0
    )
    tp = len(predicted & truth)
    fp = len(predicted - truth)
    fn = len(truth - predicted)
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(float(precision), 4),
        "recall": round(float(recall), 4),
        "f1": round(float(f1), 4),
    }


def find_advisory_pairs(input_dir: Path) -> List[Tuple[Path, Path]]:
    """Pair each narrative `.txt` advisory with its official `*_stix.json` / `*_gt.json`."""
    pairs: List[Tuple[Path, Path]] = []
    for txt in sorted(input_dir.glob("*.txt")):
        # Match AA26-293A_safepay.txt -> AA26-293A_stix.json
        prefix = txt.stem.split("_")[0]
        candidates = [
            input_dir / f"{prefix}_stix.json",
            input_dir / f"{txt.stem}_stix.json",
            input_dir / f"{txt.stem}_gt.json",
        ]
        stix_file = next((c for c in candidates if c.exists()), None)
        if stix_file is not None:
            pairs.append((txt, stix_file))
    return pairs


def evaluate_corpus(
    input_dir: str | Path,
    output_dir: str | Path,
    kb_path: Optional[str | Path] = None,
    verifier: str = "tfidf",
    ttp_threshold: float = 0.35,
    min_cosine: float = 0.25,
    top_k: int = 5,
    soft_flag_shared_infra: bool = True,
    run_llm: bool = False,
) -> Dict[str, Any]:
    """Run B1, Proposed Hybrid (and optional B2) across all paired advisories."""
    in_path = Path(input_dir)
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    pairs = find_advisory_pairs(in_path)
    if not pairs:
        raise FileNotFoundError(f"No paired advisory (.txt + _stix.json/_gt.json) found in {in_path}")

    benign_filter = BenignIoCFilter()
    mapper = AttackMapper(kb_path=kb_path, verifier=verifier)

    per_advisory: List[Dict[str, Any]] = []

    # Aggregate micro & macro trackers
    agg: Dict[str, Dict[str, Any]] = {
        "B1_Regex_Only": {
            "ioc_tp": 0, "ioc_fp": 0, "ioc_fn": 0,
            "ttp_tp": 0, "ttp_fp": 0, "ttp_fn": 0,
            "schema_errors": 0, "schema_rates": [],
            "grounding_rates": [], "runtimes": [],
            "ioc_f1s": [], "ttp_f1s": [],
        },
        "Proposed_Hybrid": {
            "ioc_tp": 0, "ioc_fp": 0, "ioc_fn": 0,
            "ttp_tp": 0, "ttp_fp": 0, "ttp_fn": 0,
            "schema_errors": 0, "schema_rates": [],
            "grounding_rates": [], "runtimes": [],
            "ioc_f1s": [], "ttp_f1s": [],
        },
    }

    b2_status = "not_requested"
    for txt_path, stix_path in pairs:
        doc = load_advisory(txt_path)
        gt = load_cisa_ground_truth(stix_path)

        # Narrative-achievable GT IoCs (refang text so defanged IPs/URLs/domains count accurately)
        refanged_text_low = (
            ioc_fanger.fang(doc.raw_text)
            .lower()
            .replace("[.]", ".")
            .replace("(.)", ".")
            .replace("{.}", ".")
        )
        gt_iocs_in_text = {
            pair for pair in gt["iocs"]
            if pair[1].lower() in refanged_text_low
        }

        # --- Baseline B1 ---
        b1 = run_regex_baseline(doc, mapper.techniques)
        b1_iocs = {_normalize_ioc_pair(i["ioc_type"], i["value"]) for i in b1["iocs"]}
        b1_ttps = set(b1["ttps"])
        b1_ioc_m = compute_set_metrics(b1_iocs, gt["iocs"])
        b1_ttp_m = compute_set_metrics(b1_ttps, gt["enterprise_ttps"])

        # --- Proposed Hybrid ---
        t0 = time.perf_counter()
        raw_iocs = extract_iocs(doc)
        verified_iocs, excluded_iocs = benign_filter.filter_iocs(
            raw_iocs, soft_flag_shared_infra=soft_flag_shared_infra
        )
        verified_ttps, flagged_ttps = mapper.map_document(
            doc, top_k=top_k, threshold=ttp_threshold, min_cosine=min_cosine
        )
        stix_res = build_stix_bundle(
            doc_id=doc.doc_id,
            source_path=str(txt_path),
            verified_iocs=verified_iocs,
            verified_ttps=verified_ttps,
        )
        grounding_rate, _ = verify_grounding(doc.raw_text, verified_iocs, verified_ttps)
        hyb_runtime = time.perf_counter() - t0

        hyb_iocs = {_normalize_ioc_pair(i["ioc_type"], i["value"]) for i in verified_iocs}
        hyb_ttps = {t.attack_id for t in verified_ttps}
        hyb_ioc_m = compute_set_metrics(hyb_iocs, gt["iocs"])
        hyb_ttp_m = compute_set_metrics(hyb_ttps, gt["enterprise_ttps"])
        hyb_schema_rate = 0.0 if stix_res.schema_error_count == 0 else round(
            (stix_res.schema_error_count / max(1, len(stix_res.bundle_dict.get("objects", [])))) * 100.0, 2
        )

        # --- Optional Baseline B2 ---
        b2_entry: Optional[Dict[str, Any]] = None
        if run_llm:
            b2 = run_llm_baseline(doc)
            b2_status = b2.get("status", "skipped")
            b2_entry = {"status": b2_status, "reason": b2.get("reason")}

        # Accumulate
        for label, ioc_m, ttp_m, s_errs, s_rate, g_rate, rt in [
            ("B1_Regex_Only", b1_ioc_m, b1_ttp_m, b1["schema_error_count"], b1["schema_error_rate_pct"], b1["evidence_grounding_rate_pct"], b1["runtime_seconds"]),
            ("Proposed_Hybrid", hyb_ioc_m, hyb_ttp_m, stix_res.schema_error_count, hyb_schema_rate, grounding_rate, round(hyb_runtime, 4)),
        ]:
            a = agg[label]
            a["ioc_tp"] += ioc_m["tp"]
            a["ioc_fp"] += ioc_m["fp"]
            a["ioc_fn"] += ioc_m["fn"]
            a["ttp_tp"] += ttp_m["tp"]
            a["ttp_fp"] += ttp_m["fp"]
            a["ttp_fn"] += ttp_m["fn"]
            a["schema_errors"] += s_errs
            a["schema_rates"].append(s_rate)
            a["grounding_rates"].append(g_rate)
            a["runtimes"].append(rt)
            a["ioc_f1s"].append(ioc_m["f1"])
            a["ttp_f1s"].append(ttp_m["f1"])

        fp_reduction = (
            round(((b1_ioc_m["fp"] - hyb_ioc_m["fp"]) / b1_ioc_m["fp"]) * 100.0, 2)
            if b1_ioc_m["fp"] > 0
            else 0.0
        )

        per_advisory.append(
            {
                "advisory": doc.doc_id,
                "stix_ground_truth": stix_path.name,
                "gt_ioc_count": len(gt["iocs"]),
                "gt_ioc_in_text_count": len(gt_iocs_in_text),
                "gt_enterprise_ttp_count": len(gt["enterprise_ttps"]),
                "gt_ics_ttp_count": len(gt["ics_ttps"]),
                "benign_iocs_filtered": len(excluded_iocs),
                "flagged_ttps_for_review": len(flagged_ttps),
                "unsupported_ioc_fp_reduction_pct": fp_reduction,
                "B1_Regex_Only": {
                    "ioc": b1_ioc_m,
                    "ttp_enterprise": b1_ttp_m,
                    "schema_error_count": b1["schema_error_count"],
                    "schema_error_rate_pct": b1["schema_error_rate_pct"],
                    "evidence_grounding_rate_pct": b1["evidence_grounding_rate_pct"],
                    "runtime_seconds": b1["runtime_seconds"],
                },
                "Proposed_Hybrid": {
                    "ioc": hyb_ioc_m,
                    "ttp_enterprise": hyb_ttp_m,
                    "schema_error_count": stix_res.schema_error_count,
                    "schema_error_rate_pct": hyb_schema_rate,
                    "evidence_grounding_rate_pct": grounding_rate,
                    "runtime_seconds": round(hyb_runtime, 4),
                },
                **({"B2_ZeroShot_LLM": b2_entry} if b2_entry else {}),
            }
        )

    def _finalize(label: str) -> Dict[str, Any]:
        a = agg[label]
        ioc_p = a["ioc_tp"] / max(1, a["ioc_tp"] + a["ioc_fp"])
        ioc_r = a["ioc_tp"] / max(1, a["ioc_tp"] + a["ioc_fn"])
        ioc_f1 = (2 * ioc_p * ioc_r / (ioc_p + ioc_r)) if (ioc_p + ioc_r) > 0 else 0.0
        ttp_p = a["ttp_tp"] / max(1, a["ttp_tp"] + a["ttp_fp"])
        ttp_r = a["ttp_tp"] / max(1, a["ttp_tp"] + a["ttp_fn"])
        ttp_f1 = (2 * ttp_p * ttp_r / (ttp_p + ttp_r)) if (ttp_p + ttp_r) > 0 else 0.0
        return {
            "ioc_tp": a["ioc_tp"],
            "ioc_fp": a["ioc_fp"],
            "ioc_fn": a["ioc_fn"],
            "ioc_precision": round(ioc_p, 4),
            "ioc_recall": round(ioc_r, 4),
            "ioc_f1": round(ioc_f1, 4),
            "ioc_macro_f1": round(sum(a["ioc_f1s"]) / len(a["ioc_f1s"]), 4),
            "ttp_tp": a["ttp_tp"],
            "ttp_fp": a["ttp_fp"],
            "ttp_fn": a["ttp_fn"],
            "ttp_precision": round(ttp_p, 4),
            "ttp_recall": round(ttp_r, 4),
            "ttp_f1": round(ttp_f1, 4),
            "ttp_macro_f1": round(sum(a["ttp_f1s"]) / len(a["ttp_f1s"]), 4),
            "total_schema_errors": a["schema_errors"],
            "avg_schema_error_rate_pct": round(sum(a["schema_rates"]) / len(a["schema_rates"]), 2),
            "avg_evidence_grounding_rate_pct": round(sum(a["grounding_rates"]) / len(a["grounding_rates"]), 2),
            "avg_runtime_seconds": round(sum(a["runtimes"]) / len(a["runtimes"]), 4),
        }

    b1_sum = _finalize("B1_Regex_Only")
    hyb_sum = _finalize("Proposed_Hybrid")
    overall_fp_red = (
        round(((b1_sum["ioc_fp"] - hyb_sum["ioc_fp"]) / b1_sum["ioc_fp"]) * 100.0, 2)
        if b1_sum["ioc_fp"] > 0
        else 0.0
    )
    abs_prec_gain_pct = round((hyb_sum["ioc_precision"] - b1_sum["ioc_precision"]) * 100.0, 2)

    summary: Dict[str, Any] = {
        "status": "preliminary_proof_of_concept",
        "label": "Preliminary Proof-of-Concept / Expected Outputs (RO3)",
        "kb_path": str(mapper.kb_path),
        "kb_technique_count": len(mapper.techniques),
        "verifier": mapper.verifier,
        "ttp_threshold": ttp_threshold,
        "min_cosine": min_cosine,
        "soft_flag_shared_infra": soft_flag_shared_infra,
        "advisory_count": len(pairs),
        "b2_llm_status": b2_status,
        "aggregate": {
            "B1_Regex_Only": b1_sum,
            "Proposed_Hybrid": hyb_sum,
            "comparison": {
                "ioc_precision_gain_abs_pct": abs_prec_gain_pct,
                "unsupported_ioc_fp_reduction_pct": overall_fp_red,
                "stix21_schema_error_reduction_pct": round(
                    b1_sum["avg_schema_error_rate_pct"] - hyb_sum["avg_schema_error_rate_pct"], 2
                ),
            },
        },
        "per_advisory": per_advisory,
    }

    json_path = out_path / "evaluation_summary.json"
    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    # Write flat CSV table
    csv_path = out_path / "evaluation_summary.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "System",
                "IoC_TP",
                "IoC_FP",
                "IoC_FN",
                "IoC_Precision",
                "IoC_Recall",
                "IoC_F1",
                "IoC_Macro_F1",
                "TTP_Precision",
                "TTP_Recall",
                "TTP_Macro_F1",
                "STIX21_Schema_Errors",
                "STIX21_Error_Rate_Pct",
                "Evidence_Grounding_Pct",
                "Avg_Runtime_Sec",
            ]
        )
        for label, s in [("B1_Regex_Only", b1_sum), ("Proposed_Hybrid", hyb_sum)]:
            writer.writerow(
                [
                    label,
                    s["ioc_tp"],
                    s["ioc_fp"],
                    s["ioc_fn"],
                    s["ioc_precision"],
                    s["ioc_recall"],
                    s["ioc_f1"],
                    s["ioc_macro_f1"],
                    s["ttp_precision"],
                    s["ttp_recall"],
                    s["ttp_macro_f1"],
                    s["total_schema_errors"],
                    s["avg_schema_error_rate_pct"],
                    s["avg_evidence_grounding_rate_pct"],
                    s["avg_runtime_seconds"],
                ]
            )

    # Export publication-ready benchmark comparison PNG
    chart_path = out_path / "benchmark_comparison.png"
    export_benchmark_chart(summary, chart_path)
    summary["benchmark_chart"] = str(chart_path)
    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate Proposed Hybrid CTI Framework vs. Baselines.")
    parser.add_argument("--input-dir", required=True, help="Directory with paired .txt + _stix.json files.")
    parser.add_argument("--output-dir", required=True, help="Directory to write evaluation_summary.json/csv.")
    parser.add_argument("--kb-path", default=None, help="Optional path to enterprise-attack.json.")
    parser.add_argument("--verifier", choices=["tfidf", "minilm"], default="tfidf")
    parser.add_argument("--ttp-threshold", type=float, default=0.35)
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--llm-baseline", action="store_true", help="Attempt optional B2 zero-shot LLM baseline.")
    args = parser.parse_args()

    summary = evaluate_corpus(
        input_dir=args.input_dir,
        output_dir=args.output_dir,
        kb_path=args.kb_path,
        verifier=args.verifier,
        ttp_threshold=args.ttp_threshold,
        top_k=args.top_k,
        run_llm=args.llm_baseline,
    )
    b1 = summary["aggregate"]["B1_Regex_Only"]
    hyb = summary["aggregate"]["Proposed_Hybrid"]
    cmp_m = summary["aggregate"]["comparison"]
    print(f"=== RO3 Evaluation Summary ({summary['advisory_count']} advisories, status={summary['status']}) ===")
    print(
        f"B1 Regex-Only   | IoC P={b1['ioc_precision']:.4f} R={b1['ioc_recall']:.4f} F1={b1['ioc_f1']:.4f} FP={b1['ioc_fp']} | "
        f"TTP Macro-F1={b1['ttp_macro_f1']:.4f} | STIX Err={b1['avg_schema_error_rate_pct']}% | "
        f"Ground={b1['avg_evidence_grounding_rate_pct']}% | {b1['avg_runtime_seconds']:.2f}s"
    )
    print(
        f"Proposed Hybrid | IoC P={hyb['ioc_precision']:.4f} R={hyb['ioc_recall']:.4f} F1={hyb['ioc_f1']:.4f} FP={hyb['ioc_fp']} | "
        f"TTP Macro-F1={hyb['ttp_macro_f1']:.4f} | STIX Err={hyb['avg_schema_error_rate_pct']}% | "
        f"Ground={hyb['avg_evidence_grounding_rate_pct']}% | {hyb['avg_runtime_seconds']:.2f}s"
    )
    print(
        f"Delta           | Precision gain: {cmp_m['ioc_precision_gain_abs_pct']:+.2f} pp | "
        f"Unsupported-IoC FP reduction: {cmp_m['unsupported_ioc_fp_reduction_pct']:.2f}%"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
