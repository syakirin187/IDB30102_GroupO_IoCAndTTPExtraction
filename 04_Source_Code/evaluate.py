"""RO3 Dual Benchmark: Standard CISA + Blind-Prose (Zero ATT&CK IDs / Tables).

Evaluates:
- Standard Benchmark:
  1. `B1_Regex_Only`
  2. `Mode_C_Fast_TFIDF` (also mirrored as `Proposed_Hybrid`)
  3. `Mode_C_Semantic_MiniLM` (with `--ablation`)
- Blind-Prose Benchmark (with `--blind`, ALL ATT&CK IDs & summary tables redacted):
  1. `B1_Blind_Regex`
  2. `Mode_C_Fast_TFIDF_Blind`
  3. `Mode_C_Semantic_MiniLM_Blind`
  4. `Mode_C_Rerank_Blind` (BM25 + MiniLM bi-encoder + Cross-Encoder reranker)

Computes paired Wilcoxon signed-rank tests + 1,000-resample bootstrap 95% CIs,
threshold-sweep PR curves, and exports `evaluation_summary.json`,
`evaluation_summary.csv`, `benchmark_comparison.png`,
`ablation_and_pr_curve.png`, and `blind_vs_standard_ablation.png`.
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
import numpy as np
from scipy.stats import wilcoxon
from sklearn.metrics import precision_recall_fscore_support

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from attack_mapper import AttackMapper, default_min_cosine_for, default_threshold_for
from baselines import run_llm_baseline, run_regex_baseline
from explainer import verify_grounding
from exporters import (
    export_ablation_and_pr_chart,
    export_benchmark_chart,
    export_blind_vs_standard_chart,
)
from ingest import load_advisory, load_advisory_blind
from ioc_extractor import extract_iocs
from misp_filter import BenignIoCFilter
from stix_builder import build_stix_bundle

_PATTERN_CLAUSE_RE = re.compile(r"([a-z0-9\-_.:']+)\s*=\s*'([^']+)'", flags=re.IGNORECASE)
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
    if "ipv4-addr:value" in low: return "ipv4"
    if "domain-name:value" in low: return "domain"
    if "url:value" in low: return "url"
    if "file:hashes.md5" in low: return "md5"
    if "file:hashes.sha-1" in low or "file:hashes.sha1" in low: return "sha1"
    if "file:hashes.sha-256" in low or "file:hashes.sha256" in low: return "sha256"
    return None


def load_cisa_ground_truth(stix_path: str | Path) -> Dict[str, Any]:
    data = json.loads(Path(stix_path).read_text(encoding="utf-8", errors="replace"))
    objects = data.get("objects", [])
    gt_iocs: Set[Tuple[str, str]] = set()
    gt_ent_ttps: Set[str] = set()
    gt_ics_ttps: Set[str] = set()

    for obj in objects:
        otype = str(obj.get("type", "")).lower()
        if otype == "indicator":
            for lhs, rhs in _PATTERN_CLAUSE_RE.findall(str(obj.get("pattern", ""))):
                ioc_type = _map_stix_lhs_to_ioc_type(lhs)
                if ioc_type is not None:
                    gt_iocs.add(_normalize_ioc_pair(ioc_type, rhs))
        elif otype == "vulnerability":
            found = False
            for ref in obj.get("external_references", []) or []:
                m = _CVE_RE.search(str(ref.get("external_id", "")))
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
    universe = sorted(predicted | truth, key=lambda x: str(x))
    if not universe:
        return {"tp": 0, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}
    y_true = [1 if item in truth else 0 for item in universe]
    y_pred = [1 if item in predicted else 0 for item in universe]
    p, r, f1, _ = precision_recall_fscore_support(y_true, y_pred, average="binary", zero_division=0)
    return {
        "tp": len(predicted & truth),
        "fp": len(predicted - truth),
        "fn": len(truth - predicted),
        "precision": round(float(p), 4),
        "recall": round(float(r), 4),
        "f1": round(float(f1), 4),
    }


def find_advisory_pairs(input_dir: Path) -> List[Tuple[Path, Path]]:
    pairs: List[Tuple[Path, Path]] = []
    for txt in sorted(input_dir.glob("*.txt")):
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


def _paired_stats(a_vals: List[float], b_vals: List[float], n_boot: int = 1000, seed: int = 42) -> Dict[str, Any]:
    diffs = np.asarray(a_vals, dtype=float) - np.asarray(b_vals, dtype=float)
    mean_diff = float(np.mean(diffs))
    if len(diffs) < 2 or np.allclose(diffs, 0.0):
        return {"n": len(diffs), "mean_diff": round(mean_diff, 4), "ci95_low": round(mean_diff, 4), "ci95_high": round(mean_diff, 4), "wilcoxon_stat": 0.0, "p_value": 1.0, "significant_p05": False}
    try:
        res = wilcoxon(diffs, zero_method="wilcox")
        w_stat, p_val = float(res.statistic), float(res.pvalue)
    except Exception:
        w_stat, p_val = 0.0, 1.0
    rng = np.random.default_rng(seed)
    boots = [float(np.mean(rng.choice(diffs, size=len(diffs), replace=True))) for _ in range(n_boot)]
    return {
        "n": len(diffs),
        "mean_diff": round(mean_diff, 4),
        "ci95_low": round(float(np.percentile(boots, 2.5)), 4),
        "ci95_high": round(float(np.percentile(boots, 97.5)), 4),
        "wilcoxon_stat": round(w_stat, 4),
        "p_value": round(p_val, 6),
        "significant_p05": bool(p_val < 0.05),
    }


def _new_tracker() -> Dict[str, Any]:
    return {
        "ioc_tp": 0, "ioc_fp": 0, "ioc_fn": 0,
        "ttp_tp": 0, "ttp_fp": 0, "ttp_fn": 0,
        "schema_errors": 0, "schema_rates": [],
        "grounding_rates": [], "runtimes": [],
        "ioc_precs": [], "ioc_f1s": [], "ttp_f1s": [],
    }


def _accumulate(a: Dict[str, Any], ioc_m: Dict[str, Any], ttp_m: Dict[str, Any], s_errs: int, s_rate: float, g_rate: float, rt: float) -> None:
    a["ioc_tp"] += ioc_m["tp"]; a["ioc_fp"] += ioc_m["fp"]; a["ioc_fn"] += ioc_m["fn"]
    a["ttp_tp"] += ttp_m["tp"]; a["ttp_fp"] += ttp_m["fp"]; a["ttp_fn"] += ttp_m["fn"]
    a["schema_errors"] += s_errs; a["schema_rates"].append(s_rate)
    a["grounding_rates"].append(g_rate); a["runtimes"].append(rt)
    a["ioc_precs"].append(ioc_m["precision"]); a["ioc_f1s"].append(ioc_m["f1"]); a["ttp_f1s"].append(ttp_m["f1"])


def _finalize(a: Dict[str, Any]) -> Dict[str, Any]:
    ioc_p = a["ioc_tp"] / max(1, a["ioc_tp"] + a["ioc_fp"])
    ioc_r = a["ioc_tp"] / max(1, a["ioc_tp"] + a["ioc_fn"])
    ioc_f1 = (2 * ioc_p * ioc_r / (ioc_p + ioc_r)) if (ioc_p + ioc_r) > 0 else 0.0
    ttp_p = a["ttp_tp"] / max(1, a["ttp_tp"] + a["ttp_fp"])
    ttp_r = a["ttp_tp"] / max(1, a["ttp_tp"] + a["ttp_fn"])
    ttp_f1 = (2 * ttp_p * ttp_r / (ttp_p + ttp_r)) if (ttp_p + ttp_r) > 0 else 0.0
    n = max(1, len(a["ioc_f1s"]))
    return {
        "ioc_tp": a["ioc_tp"], "ioc_fp": a["ioc_fp"], "ioc_fn": a["ioc_fn"],
        "ioc_precision": round(ioc_p, 4), "ioc_recall": round(ioc_r, 4), "ioc_f1": round(ioc_f1, 4),
        "ioc_macro_f1": round(sum(a["ioc_f1s"]) / n, 4),
        "ttp_tp": a["ttp_tp"], "ttp_fp": a["ttp_fp"], "ttp_fn": a["ttp_fn"],
        "ttp_precision": round(ttp_p, 4), "ttp_recall": round(ttp_r, 4), "ttp_f1": round(ttp_f1, 4),
        "ttp_macro_f1": round(sum(a["ttp_f1s"]) / n, 4),
        "total_schema_errors": a["schema_errors"],
        "avg_schema_error_rate_pct": round(sum(a["schema_rates"]) / n, 2),
        "avg_evidence_grounding_rate_pct": round(sum(a["grounding_rates"]) / n, 2),
        "avg_runtime_seconds": round(sum(a["runtimes"]) / n, 4),
    }


def _compute_pr_curve(
    mapper: AttackMapper,
    cached_candidates: List[Tuple[Dict[str, Any], List[Any], Set[str]]],
    thresholds: List[float],
) -> List[Dict[str, float]]:
    pts: List[Dict[str, float]] = []
    for thr in thresholds:
        tp_sum = fp_sum = fn_sum = 0
        for exp_map, imp_cands, gt_ttps in cached_candidates:
            if not gt_ttps:
                continue
            ver, _ = mapper.apply_thresholds(exp_map, imp_cands, threshold=thr, min_cosine=max(0.10, thr - 0.10))
            pred = {t.attack_id for t in ver}
            tp_sum += len(pred & gt_ttps)
            fp_sum += len(pred - gt_ttps)
            fn_sum += len(gt_ttps - pred)
        p = tp_sum / max(1, tp_sum + fp_sum)
        r = tp_sum / max(1, tp_sum + fn_sum)
        f1 = (2 * p * r / (p + r)) if (p + r) > 0 else 0.0
        pts.append({"threshold": round(thr, 2), "precision": round(p, 4), "recall": round(r, 4), "f1": round(f1, 4)})
    return pts


def evaluate_corpus(
    input_dir: str | Path,
    output_dir: str | Path,
    kb_path: Optional[str | Path] = None,
    verifier: str = "tfidf",
    ttp_threshold: float = 0.35,
    min_cosine: Optional[float] = None,
    top_k: int = 5,
    soft_flag_shared_infra: bool = True,
    enable_lolrmm_recovery: bool = True,
    ablation: bool = False,
    blind: bool = False,
    run_llm: bool = False,
) -> Dict[str, Any]:
    in_path = Path(input_dir)
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    pairs = find_advisory_pairs(in_path)
    if not pairs:
        raise FileNotFoundError(f"No paired advisory (.txt + _stix.json/_gt.json) found in {in_path}")

    benign_filter = BenignIoCFilter()
    tfidf_mapper = AttackMapper(kb_path=kb_path, verifier="tfidf")
    minilm_mapper: Optional[AttackMapper] = AttackMapper(kb_path=kb_path, verifier="minilm") if (ablation or blind or verifier == "minilm") else None
    rerank_mapper: Optional[AttackMapper] = AttackMapper(kb_path=kb_path, verifier="rerank") if (blind or verifier == "rerank") else None

    eff_tf_cos = 0.25 if min_cosine is None else min_cosine
    eff_ml_cos = default_min_cosine_for("minilm") if min_cosine is None else min_cosine

    agg_b1 = _new_tracker()
    agg_tf = _new_tracker()
    agg_ml = _new_tracker() if minilm_mapper is not None else None

    # Blind-prose trackers (zero ATT&CK IDs / summary tables)
    agg_bl_b1 = _new_tracker() if blind else None
    agg_bl_tf = _new_tracker() if blind else None
    agg_bl_ml = _new_tracker() if blind else None
    agg_bl_rr = _new_tracker() if blind else None

    tf_pr_cache: List[Tuple[Dict[str, Any], List[Any], Set[str]]] = []
    ml_pr_cache: List[Tuple[Dict[str, Any], List[Any], Set[str]]] = []
    per_advisory: List[Dict[str, Any]] = []
    b2_status = "not_requested"
    empty_ioc_m = {"tp": 0, "fp": 0, "fn": 0, "precision": 0.0, "recall": 0.0, "f1": 0.0}

    for txt_path, stix_path in pairs:
        doc = load_advisory(txt_path)
        gt = load_cisa_ground_truth(stix_path)

        refanged_low = ioc_fanger.fang(doc.raw_text).lower().replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
        gt_iocs_in_text = {pair for pair in gt["iocs"] if pair[1].lower() in refanged_low}

        # --- Standard B1 ---
        b1 = run_regex_baseline(doc, tfidf_mapper.techniques)
        b1_iocs = {_normalize_ioc_pair(i["ioc_type"], i["value"]) for i in b1["iocs"]}
        b1_ioc_m = compute_set_metrics(b1_iocs, gt["iocs"])
        b1_ttp_m = compute_set_metrics(set(b1["ttps"]), gt["enterprise_ttps"])
        _accumulate(agg_b1, b1_ioc_m, b1_ttp_m, b1["schema_error_count"], b1["schema_error_rate_pct"], 0.0, b1["runtime_seconds"])

        # --- Standard Mode C-Fast (TF-IDF) ---
        t0 = time.perf_counter()
        raw_iocs = extract_iocs(doc)
        verified_iocs, excluded_iocs = benign_filter.filter_iocs(
            raw_iocs,
            soft_flag_shared_infra=soft_flag_shared_infra,
            enable_lolrmm_recovery=enable_lolrmm_recovery,
        )
        tf_exp, tf_imp = tfidf_mapper.score_document_candidates(doc, top_k=top_k)
        tf_ver, tf_flg = tfidf_mapper.apply_thresholds(tf_exp, tf_imp, threshold=ttp_threshold, min_cosine=eff_tf_cos)
        tf_stix = build_stix_bundle(doc.doc_id, str(txt_path), verified_iocs, tf_ver)
        tf_ground, _ = verify_grounding(doc.raw_text, verified_iocs, tf_ver)
        tf_rt = round(time.perf_counter() - t0, 4)

        hyb_iocs = {_normalize_ioc_pair(i["ioc_type"], i["value"]) for i in verified_iocs}
        tf_ioc_m = compute_set_metrics(hyb_iocs, gt["iocs"])
        tf_ttp_m = compute_set_metrics({t.attack_id for t in tf_ver}, gt["enterprise_ttps"])
        tf_schema_rate = 0.0 if tf_stix.schema_error_count == 0 else 100.0
        _accumulate(agg_tf, tf_ioc_m, tf_ttp_m, tf_stix.schema_error_count, tf_schema_rate, tf_ground, tf_rt)
        tf_pr_cache.append((tf_exp, tf_imp, gt["enterprise_ttps"]))

        lolrmm_rec = sum(1 for i in verified_iocs if i.get("verdict") == "retained_flagged_dual_use_rmm")
        row: Dict[str, Any] = {
            "advisory": doc.doc_id,
            "stix_ground_truth": stix_path.name,
            "gt_ioc_count": len(gt["iocs"]),
            "gt_ioc_in_text_count": len(gt_iocs_in_text),
            "gt_enterprise_ttp_count": len(gt["enterprise_ttps"]),
            "gt_ics_ttp_count": len(gt["ics_ttps"]),
            "benign_iocs_filtered": len(excluded_iocs),
            "lolrmm_dual_use_recovered": lolrmm_rec,
            "flagged_ttps_for_review": len(tf_flg),
            "unsupported_ioc_fp_reduction_pct": round(((b1_ioc_m["fp"] - tf_ioc_m["fp"]) / b1_ioc_m["fp"]) * 100.0, 2) if b1_ioc_m["fp"] > 0 else 0.0,
            "B1_Regex_Only": {"ioc": b1_ioc_m, "ttp_enterprise": b1_ttp_m, "schema_error_count": b1["schema_error_count"], "schema_error_rate_pct": b1["schema_error_rate_pct"], "evidence_grounding_rate_pct": 0.0, "runtime_seconds": b1["runtime_seconds"]},
            "Mode_C_Fast_TFIDF": {"ioc": tf_ioc_m, "ttp_enterprise": tf_ttp_m, "schema_error_count": tf_stix.schema_error_count, "schema_error_rate_pct": tf_schema_rate, "evidence_grounding_rate_pct": tf_ground, "runtime_seconds": tf_rt},
        }
        row["Proposed_Hybrid"] = row["Mode_C_Fast_TFIDF"]

        # --- Standard Mode C-Semantic (MiniLM) ---
        if minilm_mapper is not None and agg_ml is not None:
            tm0 = time.perf_counter()
            ml_exp, ml_imp = minilm_mapper.score_document_candidates(doc, top_k=top_k)
            ml_ver, _ = minilm_mapper.apply_thresholds(ml_exp, ml_imp, threshold=max(ttp_threshold, 0.65), min_cosine=eff_ml_cos)
            ml_ground, _ = verify_grounding(doc.raw_text, verified_iocs, ml_ver)
            ml_rt = round(time.perf_counter() - tm0, 4)
            ml_ttp_m = compute_set_metrics({t.attack_id for t in ml_ver}, gt["enterprise_ttps"])
            _accumulate(agg_ml, tf_ioc_m, ml_ttp_m, 0, 0.0, ml_ground, ml_rt)
            ml_pr_cache.append((ml_exp, ml_imp, gt["enterprise_ttps"]))
            row["Mode_C_Semantic_MiniLM"] = {"ioc": tf_ioc_m, "ttp_enterprise": ml_ttp_m, "schema_error_count": 0, "schema_error_rate_pct": 0.0, "evidence_grounding_rate_pct": ml_ground, "runtime_seconds": ml_rt}

        # --- Blind-Prose Benchmark (ZERO ATT&CK IDs / Summary Tables) ---
        if blind and agg_bl_b1 is not None and agg_bl_tf is not None and agg_bl_ml is not None and agg_bl_rr is not None:
            bdoc = load_advisory_blind(doc)

            bl_b1 = run_regex_baseline(bdoc, tfidf_mapper.techniques)
            bl_b1_m = compute_set_metrics(set(bl_b1["ttps"]), gt["enterprise_ttps"])
            _accumulate(agg_bl_b1, empty_ioc_m, bl_b1_m, bl_b1["schema_error_count"], bl_b1["schema_error_rate_pct"], 0.0, bl_b1["runtime_seconds"])

            bt0 = time.perf_counter()
            bl_tf_ver, _ = tfidf_mapper.map_document(bdoc, top_k=top_k, threshold=0.32, min_cosine=0.22)
            bl_tf_rt = round(time.perf_counter() - bt0, 4)
            bl_tf_g, _ = verify_grounding(bdoc.raw_text, [], bl_tf_ver)
            bl_tf_m = compute_set_metrics({t.attack_id for t in bl_tf_ver}, gt["enterprise_ttps"])
            _accumulate(agg_bl_tf, empty_ioc_m, bl_tf_m, 0, 0.0, bl_tf_g, bl_tf_rt)

            bm0 = time.perf_counter()
            assert minilm_mapper is not None
            bl_ml_ver, _ = minilm_mapper.map_document(bdoc, top_k=top_k, threshold=0.55, min_cosine=0.50)
            bl_ml_rt = round(time.perf_counter() - bm0, 4)
            bl_ml_g, _ = verify_grounding(bdoc.raw_text, [], bl_ml_ver)
            bl_ml_m = compute_set_metrics({t.attack_id for t in bl_ml_ver}, gt["enterprise_ttps"])
            _accumulate(agg_bl_ml, empty_ioc_m, bl_ml_m, 0, 0.0, bl_ml_g, bl_ml_rt)

            br0 = time.perf_counter()
            assert rerank_mapper is not None
            bl_rr_ver, _ = rerank_mapper.map_document(
                bdoc,
                top_k=top_k,
                threshold=default_threshold_for("rerank"),
                min_cosine=default_min_cosine_for("rerank"),
            )
            bl_rr_rt = round(time.perf_counter() - br0, 4)
            bl_rr_g, _ = verify_grounding(bdoc.raw_text, [], bl_rr_ver)
            bl_rr_m = compute_set_metrics({t.attack_id for t in bl_rr_ver}, gt["enterprise_ttps"])
            _accumulate(agg_bl_rr, empty_ioc_m, bl_rr_m, 0, 0.0, bl_rr_g, bl_rr_rt)

            row["blind_prose"] = {
                "B1_Blind_Regex": bl_b1_m,
                "Mode_C_Fast_TFIDF_Blind": bl_tf_m,
                "Mode_C_Semantic_MiniLM_Blind": bl_ml_m,
                "Mode_C_Rerank_Blind": bl_rr_m,
            }

        if run_llm:
            b2 = run_llm_baseline(doc)
            b2_status = b2.get("status", "skipped")
            row["B2_ZeroShot_LLM"] = {"status": b2_status, "reason": b2.get("reason")}

        per_advisory.append(row)

    b1_sum = _finalize(agg_b1)
    tf_sum = _finalize(agg_tf)
    ml_sum = _finalize(agg_ml) if agg_ml is not None else None

    stats_tests: Dict[str, Any] = {
        "tfidf_vs_b1_ioc_precision": _paired_stats(agg_tf["ioc_precs"], agg_b1["ioc_precs"]),
        "tfidf_vs_b1_ioc_f1": _paired_stats(agg_tf["ioc_f1s"], agg_b1["ioc_f1s"]),
        "tfidf_vs_b1_ttp_macro_f1": _paired_stats(agg_tf["ttp_f1s"], agg_b1["ttp_f1s"]),
    }
    if agg_ml is not None:
        stats_tests["minilm_vs_b1_ttp_macro_f1"] = _paired_stats(agg_ml["ttp_f1s"], agg_b1["ttp_f1s"])
        stats_tests["minilm_vs_tfidf_ttp_macro_f1"] = _paired_stats(agg_ml["ttp_f1s"], agg_tf["ttp_f1s"])

    pr_curves: Dict[str, Any] = {
        "tfidf": _compute_pr_curve(tfidf_mapper, tf_pr_cache, [0.20, 0.25, 0.30, 0.35, 0.40, 0.45, 0.55, 0.65]),
    }
    if minilm_mapper is not None:
        pr_curves["minilm"] = _compute_pr_curve(minilm_mapper, ml_pr_cache, [0.30, 0.40, 0.50, 0.55, 0.60, 0.65, 0.70, 0.75])

    fp_red = round(((b1_sum["ioc_fp"] - tf_sum["ioc_fp"]) / b1_sum["ioc_fp"]) * 100.0, 2) if b1_sum["ioc_fp"] > 0 else 0.0
    prec_gain = round((tf_sum["ioc_precision"] - b1_sum["ioc_precision"]) * 100.0, 2)

    aggregate_dict: Dict[str, Any] = {
        "B1_Regex_Only": b1_sum,
        "Mode_C_Fast_TFIDF": tf_sum,
        "Proposed_Hybrid": tf_sum,
        "comparison": {
            "ioc_precision_gain_abs_pct": prec_gain,
            "unsupported_ioc_fp_reduction_pct": fp_red,
            "stix21_schema_error_reduction_pct": round(b1_sum["avg_schema_error_rate_pct"] - tf_sum["avg_schema_error_rate_pct"], 2),
        },
    }
    if ml_sum is not None:
        aggregate_dict["Mode_C_Semantic_MiniLM"] = ml_sum

    blind_section: Optional[Dict[str, Any]] = None
    if blind and agg_bl_b1 and agg_bl_tf and agg_bl_ml and agg_bl_rr:
        blind_section = {
            "aggregate": {
                "B1_Blind_Regex": _finalize(agg_bl_b1),
                "Mode_C_Fast_TFIDF_Blind": _finalize(agg_bl_tf),
                "Mode_C_Semantic_MiniLM_Blind": _finalize(agg_bl_ml),
                "Mode_C_Rerank_Blind": _finalize(agg_bl_rr),
            },
            "statistical_tests": {
                "blind_tfidf_vs_b1_ttp_macro_f1": _paired_stats(agg_bl_tf["ttp_f1s"], agg_bl_b1["ttp_f1s"]),
                "blind_minilm_vs_b1_ttp_macro_f1": _paired_stats(agg_bl_ml["ttp_f1s"], agg_bl_b1["ttp_f1s"]),
                "blind_rerank_vs_b1_ttp_macro_f1": _paired_stats(agg_bl_rr["ttp_f1s"], agg_bl_b1["ttp_f1s"]),
            },
        }

    summary: Dict[str, Any] = {
        "status": "preliminary_proof_of_concept",
        "label": "Preliminary Proof-of-Concept / Expected Outputs (RO3)",
        "kb_path": str(tfidf_mapper.kb_path),
        "kb_technique_count": len(tfidf_mapper.techniques),
        "lolrmm_path": str(benign_filter.lolrmm_path),
        "lolrmm_domain_count": len(benign_filter.lolrmm_domains),
        "ablation_enabled": bool(minilm_mapper is not None),
        "blind_enabled": bool(blind_section is not None),
        "minilm_effective_verifier": minilm_mapper.verifier if minilm_mapper else None,
        "rerank_effective_verifier": rerank_mapper.verifier if rerank_mapper else None,
        "advisory_count": len(pairs),
        "total_lolrmm_recovered": sum(r["lolrmm_dual_use_recovered"] for r in per_advisory),
        "b2_llm_status": b2_status,
        "aggregate": aggregate_dict,
        "statistical_tests": stats_tests,
        "pr_curves": pr_curves,
        **({"blind_benchmark": blind_section} if blind_section else {}),
        "per_advisory": per_advisory,
    }

    csv_path = out_path / "evaluation_summary.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["System", "IoC_TP", "IoC_FP", "IoC_FN", "IoC_Precision", "IoC_Recall", "IoC_F1", "TTP_Precision", "TTP_Recall", "TTP_Macro_F1", "STIX_Err_Pct", "Grounding_Pct", "Avg_Runtime_Sec"])
        for lbl, s in [(k, aggregate_dict[k]) for k in ("B1_Regex_Only", "Mode_C_Fast_TFIDF", "Mode_C_Semantic_MiniLM") if k in aggregate_dict]:
            w.writerow([lbl, s["ioc_tp"], s["ioc_fp"], s["ioc_fn"], s["ioc_precision"], s["ioc_recall"], s["ioc_f1"], s["ttp_precision"], s["ttp_recall"], s["ttp_macro_f1"], s["avg_schema_error_rate_pct"], s["avg_evidence_grounding_rate_pct"], s["avg_runtime_seconds"]])
        if blind_section:
            for lbl, s in blind_section["aggregate"].items():
                w.writerow([lbl, s["ioc_tp"], s["ioc_fp"], s["ioc_fn"], s["ioc_precision"], s["ioc_recall"], s["ioc_f1"], s["ttp_precision"], s["ttp_recall"], s["ttp_macro_f1"], s["avg_schema_error_rate_pct"], s["avg_evidence_grounding_rate_pct"], s["avg_runtime_seconds"]])

    summary["benchmark_chart"] = str(export_benchmark_chart(summary, out_path / "benchmark_comparison.png"))
    summary["ablation_chart"] = str(export_ablation_and_pr_chart(summary, out_path / "ablation_and_pr_curve.png"))
    if blind_section:
        summary["blind_chart"] = str(export_blind_vs_standard_chart(summary, out_path / "blind_vs_standard_ablation.png"))

    (out_path / "evaluation_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary
