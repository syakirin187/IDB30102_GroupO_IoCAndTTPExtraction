"""RO3 Dual Benchmark: Standard CISA + Blind-Prose (Zero ATT&CK IDs / Tables) — v4.1.

Evaluates full domain-model progression across paired CISA advisories:
- Standard Benchmark:
  1. `B1_Regex_Only`
  2. `Mode_C_Fast_TFIDF` (also mirrored as `Proposed_Hybrid`)
  3. `Mode_C_Semantic_MiniLM` (`all-MiniLM-L6-v2`)
  4. `Mode_C_ATTACK_BERT` (`basel/ATTACK-BERT` + STIX `uses` procedure graph + tool priors)
- Blind-Prose Benchmark (with `--blind`, ALL ATT&CK IDs & summary tables redacted):
  1. `B1_Blind_Regex`
  2. `Mode_C_Fast_TFIDF_Blind`
  3. `Mode_C_Semantic_MiniLM_Blind`
  4. `Mode_C_ATTACK_BERT_Blind`
  5. `Mode_C_SecureBERT2_Rerank_Blind` (`ATTACK-BERT` + `cisco-ai/SecureBERT2.0-cross_encoder`)

Reports both Strict Technique/Sub-Technique Macro-F1 and Hierarchical Parent-Technique
Macro-F1 (`T1059.001 -> T1059`), paired Wilcoxon signed-rank tests + bootstrap 95% CIs,
explicit IoC FP Taxonomy Audit, threshold-sweep PR curves, and auto-generates the
self-contained dark-SOC `executive_scorecard.html`.
"""

from __future__ import annotations

import csv
import json
import re
import sys
import time
from collections import Counter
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
    export_executive_scorecard,
    export_sigma_rule,
    export_yara_rule,
)
from ingest import load_advisory, load_advisory_blind
from ioc_extractor import extract_iocs
from misp_filter import BenignIoCFilter
from stix_builder import build_stix_bundle

_PATTERN_CLAUSE_RE = re.compile(r"([a-z0-9\-_.:']+)\s*=\s*'([^']+)'", flags=re.IGNORECASE)
_ENT_TID_RE = re.compile(r"\b(T1\d{3}(?:\.\d{3})?)\b", flags=re.IGNORECASE)
_ICS_TID_RE = re.compile(r"\b(T08\d{2}(?:\.\d{3})?)\b", flags=re.IGNORECASE)
_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", flags=re.IGNORECASE)


def collapse_to_parent(tid: str) -> str:
    """Collapse ATT&CK sub-technique ID to its parent technique (e.g., T1059.001 -> T1059)."""
    return tid.strip().upper().split(".", 1)[0]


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


def compute_ttp_metrics(predicted: Set[str], truth: Set[str]) -> Dict[str, Any]:
    """Compute both Strict (technique/sub-technique) and Parent-Technique metrics."""
    strict = compute_set_metrics(predicted, truth)
    parent = compute_set_metrics(
        {collapse_to_parent(t) for t in predicted},
        {collapse_to_parent(t) for t in truth},
    )
    return {
        **strict,
        "parent_tp": parent["tp"],
        "parent_fp": parent["fp"],
        "parent_fn": parent["fn"],
        "parent_precision": parent["precision"],
        "parent_recall": parent["recall"],
        "parent_f1": parent["f1"],
    }


def audit_ioc_fp_taxonomy(
    fp_records: List[Tuple[str, str, str]],
    total_ioc_tp: int,
) -> Dict[str, Any]:
    """Classify strict-STIX IoC FPs into unlisted narrative CVEs, hashes, and residual noise."""
    cves: List[Dict[str, str]] = []
    hashes: List[Dict[str, str]] = []
    residual: List[Dict[str, str]] = []
    residual_by_type: Counter[str] = Counter()

    for doc_id, ioc_type, value in fp_records:
        item = {"advisory": doc_id, "ioc_type": ioc_type, "value": value}
        if ioc_type == "cve":
            cves.append(item)
        elif ioc_type in {"md5", "sha1", "sha256"}:
            hashes.append(item)
        else:
            residual.append(item)
            residual_by_type[ioc_type] += 1

    total_fps = len(fp_records)
    strict_p = total_ioc_tp / max(1, total_ioc_tp + total_fps)
    eff_strict_tp = total_ioc_tp / max(1, total_ioc_tp + len(residual))
    adj_tp = total_ioc_tp + len(cves) + len(hashes)
    eff_incl_narr = adj_tp / max(1, adj_tp + len(residual))

    return {
        "ioc_tp": total_ioc_tp,
        "total_strict_fps": total_fps,
        "unlisted_narrative_cves_count": len(cves),
        "unlisted_narrative_hashes_count": len(hashes),
        "true_residual_noise_fps_count": len(residual),
        "true_residual_noise_by_type": dict(residual_by_type),
        "strict_stix_precision": round(strict_p, 4),
        "effective_noise_only_precision_strict_tp": round(eff_strict_tp, 4),
        "effective_noise_only_precision_incl_narrative": round(eff_incl_narr, 4),
        "sample_unlisted_cves": cves[:10],
        "sample_unlisted_hashes": hashes[:10],
        "sample_residual_noise": residual[:15],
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
        "pttp_tp": 0, "pttp_fp": 0, "pttp_fn": 0,
        "schema_errors": 0, "schema_rates": [],
        "grounding_rates": [], "runtimes": [],
        "ioc_precs": [], "ioc_f1s": [], "ttp_f1s": [], "pttp_f1s": [],
    }


def _accumulate(a: Dict[str, Any], ioc_m: Dict[str, Any], ttp_m: Dict[str, Any], s_errs: int, s_rate: float, g_rate: float, rt: float) -> None:
    a["ioc_tp"] += ioc_m["tp"]; a["ioc_fp"] += ioc_m["fp"]; a["ioc_fn"] += ioc_m["fn"]
    a["ttp_tp"] += ttp_m["tp"]; a["ttp_fp"] += ttp_m["fp"]; a["ttp_fn"] += ttp_m["fn"]
    a["pttp_tp"] += ttp_m.get("parent_tp", ttp_m["tp"])
    a["pttp_fp"] += ttp_m.get("parent_fp", ttp_m["fp"])
    a["pttp_fn"] += ttp_m.get("parent_fn", ttp_m["fn"])
    a["schema_errors"] += s_errs; a["schema_rates"].append(s_rate)
    a["grounding_rates"].append(g_rate); a["runtimes"].append(rt)
    a["ioc_precs"].append(ioc_m["precision"]); a["ioc_f1s"].append(ioc_m["f1"])
    a["ttp_f1s"].append(ttp_m["f1"]); a["pttp_f1s"].append(ttp_m.get("parent_f1", ttp_m["f1"]))


def _finalize(a: Dict[str, Any]) -> Dict[str, Any]:
    ioc_p = a["ioc_tp"] / max(1, a["ioc_tp"] + a["ioc_fp"])
    ioc_r = a["ioc_tp"] / max(1, a["ioc_tp"] + a["ioc_fn"])
    ioc_f1 = (2 * ioc_p * ioc_r / (ioc_p + ioc_r)) if (ioc_p + ioc_r) > 0 else 0.0
    ttp_p = a["ttp_tp"] / max(1, a["ttp_tp"] + a["ttp_fp"])
    ttp_r = a["ttp_tp"] / max(1, a["ttp_tp"] + a["ttp_fn"])
    ttp_f1 = (2 * ttp_p * ttp_r / (ttp_p + ttp_r)) if (ttp_p + ttp_r) > 0 else 0.0
    pttp_p = a["pttp_tp"] / max(1, a["pttp_tp"] + a["pttp_fp"])
    pttp_r = a["pttp_tp"] / max(1, a["pttp_tp"] + a["pttp_fn"])
    pttp_f1 = (2 * pttp_p * pttp_r / (pttp_p + pttp_r)) if (pttp_p + pttp_r) > 0 else 0.0
    n = max(1, len(a["ioc_f1s"]))
    return {
        "ioc_tp": a["ioc_tp"], "ioc_fp": a["ioc_fp"], "ioc_fn": a["ioc_fn"],
        "ioc_precision": round(ioc_p, 4), "ioc_recall": round(ioc_r, 4), "ioc_f1": round(ioc_f1, 4),
        "ioc_macro_f1": round(sum(a["ioc_f1s"]) / n, 4),
        "ttp_tp": a["ttp_tp"], "ttp_fp": a["ttp_fp"], "ttp_fn": a["ttp_fn"],
        "ttp_precision": round(ttp_p, 4), "ttp_recall": round(ttp_r, 4), "ttp_f1": round(ttp_f1, 4),
        "ttp_macro_f1": round(sum(a["ttp_f1s"]) / n, 4),
        "parent_ttp_precision": round(pttp_p, 4), "parent_ttp_recall": round(pttp_r, 4),
        "parent_ttp_f1": round(pttp_f1, 4), "parent_ttp_macro_f1": round(sum(a["pttp_f1s"]) / n, 4),
        "total_schema_errors": a["schema_errors"],
        "avg_schema_error_rate_pct": round(sum(a["schema_rates"]) / n, 2),
        "avg_evidence_grounding_rate_pct": round(sum(a["grounding_rates"]) / n, 2),
        "avg_runtime_seconds": round(sum(a["runtimes"]) / n, 4),
    }


def _compute_pr_curve(
    mapper: AttackMapper,
    cached_candidates: List[Tuple[Dict[str, Any], List[Any], Set[str]]],
    thresholds: List[float],
    cos_offset: float = 0.04,
) -> List[Dict[str, float]]:
    pts: List[Dict[str, float]] = []
    for thr in thresholds:
        tp_sum = fp_sum = fn_sum = 0
        for exp_map, imp_cands, gt_ttps in cached_candidates:
            if not gt_ttps:
                continue
            ver, _ = mapper.apply_thresholds(
                exp_map, imp_cands, threshold=thr, min_cosine=max(0.10, thr - cos_offset)
            )
            pred = {t.attack_id for t in ver}
            tp_sum += len(pred & gt_ttps)
            fp_sum += len(pred - gt_ttps)
            fn_sum += len(gt_ttps - pred)
        p = tp_sum / max(1, tp_sum + fp_sum)
        r = tp_sum / max(1, tp_sum + fn_sum)
        f1 = (2 * p * r / (p + r)) if (p + r) > 0 else 0.0
        pts.append({"threshold": round(thr, 2), "precision": round(p, 4), "recall": round(r, 4), "f1": round(f1, 4)})
    return pts


def export_fp_taxonomy_audit_sample(
    fp_records_with_sent: List[Dict[str, str]],
    output_path: str | Path,
    per_category: int = 10,
    seed: int = 42,
) -> Path:
    """Export a deterministic stratified sample (up to 30 rows) of strict-FP IoCs."""
    import random

    rng = random.Random(seed)
    by_cat: Dict[str, List[Dict[str, str]]] = {
        "unlisted_narrative_cve": [],
        "unlisted_narrative_hash": [],
        "true_residual_noise_fp": [],
    }
    for rec in fp_records_with_sent:
        it = rec["ioc_type"]
        if it == "cve":
            cat = "unlisted_narrative_cve"
        elif it in {"md5", "sha1", "sha256"}:
            cat = "unlisted_narrative_hash"
        else:
            cat = "true_residual_noise_fp"
        by_cat[cat].append({**rec, "category": cat})

    sampled: List[Dict[str, str]] = []
    for cat in ("unlisted_narrative_cve", "unlisted_narrative_hash", "true_residual_noise_fp"):
        items = sorted(by_cat[cat], key=lambda r: (r["doc_id"], r["ioc_type"], r["value"]))
        if len(items) > per_category:
            items = sorted(rng.sample(items, per_category), key=lambda r: (r["doc_id"], r["ioc_type"], r["value"]))
        sampled.extend(items)

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["doc_id", "value", "ioc_type", "category", "source_sentence"])
        for r in sampled:
            w.writerow([r["doc_id"], r["value"], r["ioc_type"], r["category"], r.get("source_sentence", "")[:400]])
    return out


def evaluate_corpus(
    input_dir: str | Path,
    output_dir: str | Path,
    kb_path: Optional[str | Path] = None,
    verifier: str = "tfidf",
    ttp_threshold: Optional[float] = None,
    min_cosine: Optional[float] = None,
    top_k: int = 3,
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
    run_domain = bool(ablation or blind)
    minilm_mapper: Optional[AttackMapper] = AttackMapper(kb_path=kb_path, verifier="minilm") if (run_domain or verifier == "minilm") else None
    ab_mapper: Optional[AttackMapper] = AttackMapper(kb_path=kb_path, verifier="attack_bert") if (run_domain or verifier == "attack_bert") else None
    rerank_mapper: Optional[AttackMapper] = AttackMapper(kb_path=kb_path, verifier="rerank") if (blind or verifier == "rerank") else None
    mode_d_mapper: Optional[AttackMapper] = None
    if run_llm or verifier == "hybrid_llm":
        mode_d_mapper = AttackMapper(kb_path=kb_path, verifier="hybrid_llm")
        # Share initialized ATTACK-BERT bi-encoder weights to save RAM and load time
        if ab_mapper is not None and ab_mapper._ab_model is not None:
            mode_d_mapper._ab_model = ab_mapper._ab_model
            mode_d_mapper._ab_desc_embeddings = ab_mapper._ab_desc_embeddings
            mode_d_mapper._ab_proc_embeddings = ab_mapper._ab_proc_embeddings
            mode_d_mapper._ab_proc_slices = ab_mapper._ab_proc_slices

    kb_ids_set = {t.attack_id for t in tfidf_mapper.techniques}

    agg_b1 = _new_tracker()
    agg_b2 = _new_tracker() if run_llm else None
    agg_b2_full = _new_tracker() if run_llm else None
    agg_tf = _new_tracker()
    agg_ml = _new_tracker() if minilm_mapper is not None else None
    agg_ab = _new_tracker() if ab_mapper is not None else None
    agg_md = _new_tracker() if mode_d_mapper is not None else None

    agg_bl_b1 = _new_tracker() if blind else None
    agg_bl_b2 = _new_tracker() if (blind and run_llm) else None
    agg_bl_b2_full = _new_tracker() if (blind and run_llm) else None
    agg_bl_tf = _new_tracker() if blind else None
    agg_bl_ml = _new_tracker() if blind else None
    agg_bl_ab = _new_tracker() if blind else None
    agg_bl_rr = _new_tracker() if blind else None
    agg_bl_md = _new_tracker() if (blind and mode_d_mapper is not None) else None

    b2_std_completed = 0
    b2_blind_completed = 0
    b2_full_std_completed = 0
    b2_full_blind_completed = 0
    mode_d_std_completed = 0
    mode_d_blind_completed = 0
    b2_hallucinated_total = 0
    b2_full_hallucinated_total = 0
    mode_d_rejected_total = 0

    tf_pr_cache: List[Tuple[Dict[str, Any], List[Any], Set[str]]] = []
    ml_pr_cache: List[Tuple[Dict[str, Any], List[Any], Set[str]]] = []
    ab_pr_cache: List[Tuple[Dict[str, Any], List[Any], Set[str]]] = []

    bl_tf_pr_cache: List[Tuple[Dict[str, Any], List[Any], Set[str]]] = []
    bl_ml_pr_cache: List[Tuple[Dict[str, Any], List[Any], Set[str]]] = []
    bl_ab_pr_cache: List[Tuple[Dict[str, Any], List[Any], Set[str]]] = []

    fp_records: List[Tuple[str, str, str]] = []
    fp_records_with_sent: List[Dict[str, str]] = []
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
        b1_ttp_m = compute_ttp_metrics(set(b1["ttps"]), gt["enterprise_ttps"])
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
        # Production-honest automatic regime (threshold=None, min_cosine=None unless explicitly overridden)
        tf_ver, tf_flg = tfidf_mapper.apply_thresholds(tf_exp, tf_imp, threshold=ttp_threshold, min_cosine=min_cosine)
        tf_stix = build_stix_bundle(doc.doc_id, str(txt_path), verified_iocs, tf_ver)
        tf_ground, _ = verify_grounding(doc.raw_text, verified_iocs, tf_ver)
        tf_rt = round(time.perf_counter() - t0, 4)

        hyb_sent_map: Dict[Tuple[str, str], str] = {}
        hyb_iocs: Set[Tuple[str, str]] = set()
        for item in verified_iocs:
            pair = _normalize_ioc_pair(item["ioc_type"], item["value"])
            hyb_iocs.add(pair)
            if pair not in hyb_sent_map:
                hyb_sent_map[pair] = str(item.get("source_sentence", ""))
        for ioc_type, val in sorted(hyb_iocs - gt["iocs"]):
            fp_records.append((doc.doc_id, ioc_type, val))
            fp_records_with_sent.append(
                {"doc_id": doc.doc_id, "ioc_type": ioc_type, "value": val, "source_sentence": hyb_sent_map.get((ioc_type, val), "")}
            )

        tf_ioc_m = compute_set_metrics(hyb_iocs, gt["iocs"])
        tf_ttp_m = compute_ttp_metrics({t.attack_id for t in tf_ver}, gt["enterprise_ttps"])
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

        # --- Standard Mode C-Semantic (MiniLM — automatic anchor regime, ZERO peeking) ---
        if minilm_mapper is not None and agg_ml is not None:
            tm0 = time.perf_counter()
            ml_exp, ml_imp = minilm_mapper.score_document_candidates(doc, top_k=top_k)
            ml_ver, _ = minilm_mapper.apply_thresholds(ml_exp, ml_imp)
            ml_ground, _ = verify_grounding(doc.raw_text, verified_iocs, ml_ver)
            ml_rt = round(time.perf_counter() - tm0, 4)
            ml_ttp_m = compute_ttp_metrics({t.attack_id for t in ml_ver}, gt["enterprise_ttps"])
            _accumulate(agg_ml, tf_ioc_m, ml_ttp_m, 0, 0.0, ml_ground, ml_rt)
            ml_pr_cache.append((ml_exp, ml_imp, gt["enterprise_ttps"]))
            row["Mode_C_Semantic_MiniLM"] = {"ioc": tf_ioc_m, "ttp_enterprise": ml_ttp_m, "regime": minilm_mapper.last_regime, "schema_error_count": 0, "schema_error_rate_pct": 0.0, "evidence_grounding_rate_pct": ml_ground, "runtime_seconds": ml_rt}

        # --- Standard Mode C-Domain (ATTACK-BERT — automatic anchor regime, ZERO peeking) ---
        if ab_mapper is not None and agg_ab is not None:
            ta0 = time.perf_counter()
            ab_exp, ab_imp = ab_mapper.score_document_candidates(doc, top_k=top_k)
            ab_ver, _ = ab_mapper.apply_thresholds(ab_exp, ab_imp)
            ab_ground, _ = verify_grounding(doc.raw_text, verified_iocs, ab_ver)
            ab_rt = round(time.perf_counter() - ta0, 4)
            ab_ttp_m = compute_ttp_metrics({t.attack_id for t in ab_ver}, gt["enterprise_ttps"])
            _accumulate(agg_ab, tf_ioc_m, ab_ttp_m, 0, 0.0, ab_ground, ab_rt)
            ab_pr_cache.append((ab_exp, ab_imp, gt["enterprise_ttps"]))
            row["Mode_C_ATTACK_BERT"] = {"ioc": tf_ioc_m, "ttp_enterprise": ab_ttp_m, "regime": ab_mapper.last_regime, "schema_error_count": 0, "schema_error_rate_pct": 0.0, "evidence_grounding_rate_pct": ab_ground, "runtime_seconds": ab_rt}

        # --- Blind-Prose Benchmark (ZERO peeking: identical apply_thresholds()/map_document() calls!) ---
        if blind and agg_bl_b1 and agg_bl_tf and agg_bl_ml and agg_bl_ab and agg_bl_rr:
            bdoc = load_advisory_blind(doc)

            bl_b1 = run_regex_baseline(bdoc, tfidf_mapper.techniques)
            bl_b1_m = compute_ttp_metrics(set(bl_b1["ttps"]), gt["enterprise_ttps"])
            _accumulate(agg_bl_b1, empty_ioc_m, bl_b1_m, bl_b1["schema_error_count"], bl_b1["schema_error_rate_pct"], 0.0, bl_b1["runtime_seconds"])

            bt0 = time.perf_counter()
            bl_tf_exp, bl_tf_imp = tfidf_mapper.score_document_candidates(bdoc, top_k=top_k)
            bl_tf_ver, _ = tfidf_mapper.apply_thresholds(bl_tf_exp, bl_tf_imp)
            bl_tf_rt = round(time.perf_counter() - bt0, 4)
            bl_tf_g, _ = verify_grounding(bdoc.raw_text, [], bl_tf_ver)
            bl_tf_m = compute_ttp_metrics({t.attack_id for t in bl_tf_ver}, gt["enterprise_ttps"])
            _accumulate(agg_bl_tf, empty_ioc_m, bl_tf_m, 0, 0.0, bl_tf_g, bl_tf_rt)
            bl_tf_pr_cache.append((bl_tf_exp, bl_tf_imp, gt["enterprise_ttps"]))

            bm0 = time.perf_counter()
            assert minilm_mapper is not None
            bl_ml_exp, bl_ml_imp = minilm_mapper.score_document_candidates(bdoc, top_k=top_k)
            bl_ml_ver, _ = minilm_mapper.apply_thresholds(bl_ml_exp, bl_ml_imp)
            bl_ml_rt = round(time.perf_counter() - bm0, 4)
            bl_ml_g, _ = verify_grounding(bdoc.raw_text, [], bl_ml_ver)
            bl_ml_m = compute_ttp_metrics({t.attack_id for t in bl_ml_ver}, gt["enterprise_ttps"])
            _accumulate(agg_bl_ml, empty_ioc_m, bl_ml_m, 0, 0.0, bl_ml_g, bl_ml_rt)
            bl_ml_pr_cache.append((bl_ml_exp, bl_ml_imp, gt["enterprise_ttps"]))

            ba0 = time.perf_counter()
            assert ab_mapper is not None
            bl_ab_exp, bl_ab_imp = ab_mapper.score_document_candidates(bdoc, top_k=top_k)
            bl_ab_ver, _ = ab_mapper.apply_thresholds(bl_ab_exp, bl_ab_imp)
            bl_ab_rt = round(time.perf_counter() - ba0, 4)
            bl_ab_g, _ = verify_grounding(bdoc.raw_text, [], bl_ab_ver)
            bl_ab_m = compute_ttp_metrics({t.attack_id for t in bl_ab_ver}, gt["enterprise_ttps"])
            _accumulate(agg_bl_ab, empty_ioc_m, bl_ab_m, 0, 0.0, bl_ab_g, bl_ab_rt)
            bl_ab_pr_cache.append((bl_ab_exp, bl_ab_imp, gt["enterprise_ttps"]))

            br0 = time.perf_counter()
            assert rerank_mapper is not None
            bl_rr_ver, _ = rerank_mapper.map_document(bdoc, top_k=top_k)
            bl_rr_rt = round(time.perf_counter() - br0, 4)
            bl_rr_g, _ = verify_grounding(bdoc.raw_text, [], bl_rr_ver)
            bl_rr_m = compute_ttp_metrics({t.attack_id for t in bl_rr_ver}, gt["enterprise_ttps"])
            _accumulate(agg_bl_rr, empty_ioc_m, bl_rr_m, 0, 0.0, bl_rr_g, bl_rr_rt)

            row["blind_prose"] = {
                "B1_Blind_Regex": bl_b1_m,
                "Mode_C_Fast_TFIDF_Blind": bl_tf_m,
                "Mode_C_Semantic_MiniLM_Blind": bl_ml_m,
                "Mode_C_ATTACK_BERT_Blind": bl_ab_m,
                "Mode_C_SecureBERT2_Rerank_Blind": bl_rr_m,
            }

        if run_llm:
            b2 = run_llm_baseline(doc, cache_tag="b2_std", kb_ids=kb_ids_set)
            b2_status = b2.get("status", "skipped")
            row["B2_ZeroShot_LLM"] = {
                "status": b2_status,
                "reason": b2.get("reason"),
                "returned_model": b2.get("returned_model"),
                "hallucinated_ttp_count": b2.get("hallucinated_ttp_count", 0),
                "schema_error_count": b2.get("schema_error_count"),
                "schema_error_rate_pct": b2.get("schema_error_rate_pct"),
            }
            if b2_status.startswith("completed") and agg_b2 is not None:
                b2_std_completed += 1
                b2_hallucinated_total += int(b2.get("hallucinated_ttp_count", 0) or 0)
                b2_iocs = {_normalize_ioc_pair(i["ioc_type"], i["value"]) for i in b2.get("iocs", [])}
                b2_ioc_m = compute_set_metrics(b2_iocs, gt["iocs"])
                b2_ttp_m = compute_ttp_metrics(set(b2.get("ttps", [])), gt["enterprise_ttps"])
                _accumulate(
                    agg_b2, b2_ioc_m, b2_ttp_m,
                    int(b2.get("schema_error_count", 0) or 0),
                    float(b2.get("schema_error_rate_pct", 0.0) or 0.0),
                    0.0,
                    float(b2.get("runtime_seconds", 0.0) or 0.0),
                )
                row["B2_ZeroShot_Nemotron_16k"] = {
                    "ioc": b2_ioc_m, "ttp_enterprise": b2_ttp_m,
                    "schema_error_count": b2.get("schema_error_count", 0),
                    "schema_error_rate_pct": b2.get("schema_error_rate_pct", 0.0),
                    "evidence_grounding_rate_pct": 0.0,
                    "runtime_seconds": b2.get("runtime_seconds", 0.0),
                }
                row["B2_ZeroShot_Nemotron"] = row["B2_ZeroShot_Nemotron_16k"]

            # Fair Full-Context B2 (up to 120,000 chars, zero 16k truncation)
            b2f = run_llm_baseline(doc, cache_tag="b2_full_std", kb_ids=kb_ids_set, max_chars=120000, max_tokens=4096)
            if str(b2f.get("status", "")).startswith("completed") and agg_b2_full is not None:
                b2_full_std_completed += 1
                b2_full_hallucinated_total += int(b2f.get("hallucinated_ttp_count", 0) or 0)
                b2f_iocs = {_normalize_ioc_pair(i["ioc_type"], i["value"]) for i in b2f.get("iocs", [])}
                b2f_ioc_m = compute_set_metrics(b2f_iocs, gt["iocs"])
                b2f_ttp_m = compute_ttp_metrics(set(b2f.get("ttps", [])), gt["enterprise_ttps"])
                _accumulate(
                    agg_b2_full, b2f_ioc_m, b2f_ttp_m,
                    int(b2f.get("schema_error_count", 0) or 0),
                    float(b2f.get("schema_error_rate_pct", 0.0) or 0.0),
                    0.0,
                    float(b2f.get("runtime_seconds", 0.0) or 0.0),
                )
                row["B2_ZeroShot_Nemotron_FullContext"] = {
                    "ioc": b2f_ioc_m, "ttp_enterprise": b2f_ttp_m,
                    "chars_sent": b2f.get("chars_sent", 0),
                    "hallucinated_ttp_count": b2f.get("hallucinated_ttp_count", 0),
                    "schema_error_count": b2f.get("schema_error_count", 0),
                    "schema_error_rate_pct": b2f.get("schema_error_rate_pct", 0.0),
                    "evidence_grounding_rate_pct": 0.0,
                    "runtime_seconds": b2f.get("runtime_seconds", 0.0),
                }

        # --- Standard Mode D (Constrained Hybrid + Nemotron Verifier) ---
        if mode_d_mapper is not None and agg_md is not None:
            td0 = time.perf_counter()
            md_ver, _ = mode_d_mapper.map_document(doc, top_k=top_k)
            md_rt = round(time.perf_counter() - td0, 4)
            md_meta = mode_d_mapper.last_llm_meta or {}
            if str(md_meta.get("status", "")).startswith("completed"):
                mode_d_std_completed += 1
                mode_d_rejected_total += int(md_meta.get("hallucinations_rejected", 0) or 0)
                md_stix = build_stix_bundle(doc.doc_id, str(txt_path), verified_iocs, md_ver)
                md_ground, _ = verify_grounding(doc.raw_text, verified_iocs, md_ver)
                md_ttp_m = compute_ttp_metrics({t.attack_id for t in md_ver}, gt["enterprise_ttps"])
                _accumulate(agg_md, tf_ioc_m, md_ttp_m, md_stix.schema_error_count, 0.0 if md_stix.schema_error_count == 0 else 100.0, md_ground, float(md_meta.get("latency_seconds", md_rt) or md_rt))
                row["Mode_D_Hybrid_Nemotron"] = {
                    "ioc": tf_ioc_m, "ttp_enterprise": md_ttp_m,
                    "schema_error_count": md_stix.schema_error_count,
                    "schema_error_rate_pct": 0.0 if md_stix.schema_error_count == 0 else 100.0,
                    "evidence_grounding_rate_pct": md_ground,
                    "returned_model": md_meta.get("returned_model"),
                    "hallucinations_rejected": md_meta.get("hallucinations_rejected", 0),
                    "runtime_seconds": md_meta.get("latency_seconds", md_rt),
                }

        # --- Blind-Prose B2 & Mode D ---
        if blind and "blind_prose" in row:
            bdoc = load_advisory_blind(doc)
            if run_llm and agg_bl_b2 is not None:
                bl_b2 = run_llm_baseline(bdoc, cache_tag="b2_blind", kb_ids=kb_ids_set)
                if str(bl_b2.get("status", "")).startswith("completed"):
                    b2_blind_completed += 1
                    b2_hallucinated_total += int(bl_b2.get("hallucinated_ttp_count", 0) or 0)
                    bl_b2_m = compute_ttp_metrics(set(bl_b2.get("ttps", [])), gt["enterprise_ttps"])
                    _accumulate(
                        agg_bl_b2, empty_ioc_m, bl_b2_m,
                        int(bl_b2.get("schema_error_count", 0) or 0),
                        float(bl_b2.get("schema_error_rate_pct", 0.0) or 0.0),
                        0.0,
                        float(bl_b2.get("runtime_seconds", 0.0) or 0.0),
                    )
                    row["blind_prose"]["B2_Blind_ZeroShot_Nemotron_16k"] = bl_b2_m
                    row["blind_prose"]["B2_Blind_ZeroShot_Nemotron"] = bl_b2_m

                bl_b2f = run_llm_baseline(bdoc, cache_tag="b2_full_blind", kb_ids=kb_ids_set, max_chars=120000, max_tokens=4096)
                if str(bl_b2f.get("status", "")).startswith("completed") and agg_bl_b2_full is not None:
                    b2_full_blind_completed += 1
                    b2_full_hallucinated_total += int(bl_b2f.get("hallucinated_ttp_count", 0) or 0)
                    bl_b2f_m = compute_ttp_metrics(set(bl_b2f.get("ttps", [])), gt["enterprise_ttps"])
                    _accumulate(
                        agg_bl_b2_full, empty_ioc_m, bl_b2f_m,
                        int(bl_b2f.get("schema_error_count", 0) or 0),
                        float(bl_b2f.get("schema_error_rate_pct", 0.0) or 0.0),
                        0.0,
                        float(bl_b2f.get("runtime_seconds", 0.0) or 0.0),
                    )
                    row["blind_prose"]["B2_Blind_ZeroShot_Nemotron_FullContext"] = bl_b2f_m

            if mode_d_mapper is not None and agg_bl_md is not None:
                tbd0 = time.perf_counter()
                bl_md_ver, _ = mode_d_mapper.map_document(bdoc, top_k=top_k)
                bl_md_rt = round(time.perf_counter() - tbd0, 4)
                bl_md_meta = mode_d_mapper.last_llm_meta or {}
                if str(bl_md_meta.get("status", "")).startswith("completed"):
                    mode_d_blind_completed += 1
                    mode_d_rejected_total += int(bl_md_meta.get("hallucinations_rejected", 0) or 0)
                    bl_md_g, _ = verify_grounding(bdoc.raw_text, [], bl_md_ver)
                    bl_md_m = compute_ttp_metrics({t.attack_id for t in bl_md_ver}, gt["enterprise_ttps"])
                    _accumulate(agg_bl_md, empty_ioc_m, bl_md_m, 0, 0.0, bl_md_g, float(bl_md_meta.get("latency_seconds", bl_md_rt) or bl_md_rt))
                    row["blind_prose"]["Mode_D_Hybrid_Nemotron_Blind"] = bl_md_m

        per_advisory.append(row)

    b1_sum = _finalize(agg_b1)
    tf_sum = _finalize(agg_tf)
    ml_sum = _finalize(agg_ml) if agg_ml is not None else None
    ab_sum = _finalize(agg_ab) if agg_ab is not None else None

    ioc_fp_taxonomy = audit_ioc_fp_taxonomy(fp_records, tf_sum["ioc_tp"])

    stats_tests: Dict[str, Any] = {
        "tfidf_vs_b1_ioc_precision": _paired_stats(agg_tf["ioc_precs"], agg_b1["ioc_precs"]),
        "tfidf_vs_b1_ioc_f1": _paired_stats(agg_tf["ioc_f1s"], agg_b1["ioc_f1s"]),
        "tfidf_vs_b1_ttp_macro_f1": _paired_stats(agg_tf["ttp_f1s"], agg_b1["ttp_f1s"]),
    }
    if agg_ml is not None:
        stats_tests["minilm_vs_b1_ttp_macro_f1"] = _paired_stats(agg_ml["ttp_f1s"], agg_b1["ttp_f1s"])
        stats_tests["minilm_vs_tfidf_ttp_macro_f1"] = _paired_stats(agg_ml["ttp_f1s"], agg_tf["ttp_f1s"])
    if agg_ab is not None:
        stats_tests["attack_bert_vs_b1_ttp_macro_f1"] = _paired_stats(agg_ab["ttp_f1s"], agg_b1["ttp_f1s"])
        stats_tests["attack_bert_vs_b1_parent_ttp_macro_f1"] = _paired_stats(agg_ab["pttp_f1s"], agg_b1["pttp_f1s"])
        if agg_ml is not None:
            stats_tests["attack_bert_vs_minilm_ttp_macro_f1"] = _paired_stats(agg_ab["ttp_f1s"], agg_ml["ttp_f1s"])

    pr_curves: Dict[str, Any] = {
        "tfidf": _compute_pr_curve(tfidf_mapper, tf_pr_cache, [0.20, 0.25, 0.30, 0.35, 0.40, 0.45, 0.55, 0.65]),
    }
    if minilm_mapper is not None:
        pr_curves["minilm"] = _compute_pr_curve(minilm_mapper, ml_pr_cache, [0.30, 0.40, 0.50, 0.55, 0.60, 0.65, 0.70, 0.75])
    if ab_mapper is not None:
        pr_curves["attack_bert"] = _compute_pr_curve(ab_mapper, ab_pr_cache, [0.38, 0.44, 0.48, 0.52, 0.56, 0.60, 0.64, 0.70])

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
    if ab_sum is not None:
        aggregate_dict["Mode_C_ATTACK_BERT"] = ab_sum
    if agg_b2 is not None and b2_std_completed > 0:
        b2_16k_sum = _finalize(agg_b2)
        aggregate_dict["B2_ZeroShot_Nemotron_16k"] = b2_16k_sum
        aggregate_dict["B2_ZeroShot_Nemotron"] = b2_16k_sum
        stats_tests["mode_c_vs_b2_ioc_f1"] = _paired_stats(agg_tf["ioc_f1s"], agg_b2["ioc_f1s"])
        stats_tests["mode_c_vs_b2_stix_error_rate"] = _paired_stats(agg_tf["schema_rates"], agg_b2["schema_rates"])
    if agg_b2_full is not None and b2_full_std_completed > 0:
        aggregate_dict["B2_ZeroShot_Nemotron_FullContext"] = _finalize(agg_b2_full)
        stats_tests["mode_c_vs_b2_full_ioc_f1"] = _paired_stats(agg_tf["ioc_f1s"], agg_b2_full["ioc_f1s"])
        stats_tests["mode_c_vs_b2_full_stix_error_rate"] = _paired_stats(agg_tf["schema_rates"], agg_b2_full["schema_rates"])
    if agg_md is not None and mode_d_std_completed > 0:
        aggregate_dict["Mode_D_Hybrid_Nemotron"] = _finalize(agg_md)
        if agg_b2 is not None and b2_std_completed == mode_d_std_completed:
            stats_tests["mode_d_vs_b2_ioc_f1"] = _paired_stats(agg_md["ioc_f1s"], agg_b2["ioc_f1s"])
            stats_tests["mode_d_vs_b2_stix_error_rate"] = _paired_stats(agg_md["schema_rates"], agg_b2["schema_rates"])
            stats_tests["mode_d_vs_b2_std_ttp_macro_f1"] = _paired_stats(agg_md["ttp_f1s"], agg_b2["ttp_f1s"])
        if agg_b2_full is not None and b2_full_std_completed == mode_d_std_completed:
            stats_tests["mode_d_vs_b2_full_ioc_f1"] = _paired_stats(agg_md["ioc_f1s"], agg_b2_full["ioc_f1s"])
            stats_tests["mode_d_vs_b2_full_stix_error_rate"] = _paired_stats(agg_md["schema_rates"], agg_b2_full["schema_rates"])
            stats_tests["mode_d_vs_b2_full_std_ttp_macro_f1"] = _paired_stats(agg_md["ttp_f1s"], agg_b2_full["ttp_f1s"])

    blind_section: Optional[Dict[str, Any]] = None
    blind_pr_curves: Optional[Dict[str, Any]] = None
    if blind and agg_bl_b1 and agg_bl_tf and agg_bl_ml and agg_bl_ab and agg_bl_rr:
        bl_agg: Dict[str, Any] = {
            "B1_Blind_Regex": _finalize(agg_bl_b1),
            "Mode_C_Fast_TFIDF_Blind": _finalize(agg_bl_tf),
            "Mode_C_Semantic_MiniLM_Blind": _finalize(agg_bl_ml),
            "Mode_C_ATTACK_BERT_Blind": _finalize(agg_bl_ab),
            "Mode_C_SecureBERT2_Rerank_Blind": _finalize(agg_bl_rr),
        }
        bl_stats: Dict[str, Any] = {
            "blind_tfidf_vs_b1_ttp_macro_f1": _paired_stats(agg_bl_tf["ttp_f1s"], agg_bl_b1["ttp_f1s"]),
            "blind_minilm_vs_b1_ttp_macro_f1": _paired_stats(agg_bl_ml["ttp_f1s"], agg_bl_b1["ttp_f1s"]),
            "blind_attack_bert_vs_b1_ttp_macro_f1": _paired_stats(agg_bl_ab["ttp_f1s"], agg_bl_b1["ttp_f1s"]),
            "blind_attack_bert_vs_minilm_ttp_macro_f1": _paired_stats(agg_bl_ab["ttp_f1s"], agg_bl_ml["ttp_f1s"]),
            "blind_attack_bert_vs_b1_parent_ttp_macro_f1": _paired_stats(agg_bl_ab["pttp_f1s"], agg_bl_b1["pttp_f1s"]),
            "blind_attack_bert_vs_minilm_parent_ttp_macro_f1": _paired_stats(agg_bl_ab["pttp_f1s"], agg_bl_ml["pttp_f1s"]),
            "blind_rerank_vs_b1_ttp_macro_f1": _paired_stats(agg_bl_rr["ttp_f1s"], agg_bl_b1["ttp_f1s"]),
            "blind_rerank_vs_b1_parent_ttp_macro_f1": _paired_stats(agg_bl_rr["pttp_f1s"], agg_bl_b1["pttp_f1s"]),
            "blind_rerank_vs_minilm_ttp_macro_f1": _paired_stats(agg_bl_rr["ttp_f1s"], agg_bl_ml["ttp_f1s"]),
            "blind_rerank_vs_minilm_parent_ttp_macro_f1": _paired_stats(agg_bl_rr["pttp_f1s"], agg_bl_ml["pttp_f1s"]),
        }
        if agg_bl_b2 is not None and b2_blind_completed > 0:
            bl_b2_sum = _finalize(agg_bl_b2)
            bl_agg["B2_Blind_ZeroShot_Nemotron_16k"] = bl_b2_sum
            bl_agg["B2_Blind_ZeroShot_Nemotron"] = bl_b2_sum
        if agg_bl_b2_full is not None and b2_full_blind_completed > 0:
            bl_agg["B2_Blind_ZeroShot_Nemotron_FullContext"] = _finalize(agg_bl_b2_full)
            bl_stats["blind_attack_bert_vs_b2_full_ttp_macro_f1"] = _paired_stats(agg_bl_ab["ttp_f1s"], agg_bl_b2_full["ttp_f1s"])
            bl_stats["blind_attack_bert_vs_b2_full_parent_ttp_macro_f1"] = _paired_stats(agg_bl_ab["pttp_f1s"], agg_bl_b2_full["pttp_f1s"])
            bl_stats["blind_rerank_vs_b2_full_ttp_macro_f1"] = _paired_stats(agg_bl_rr["ttp_f1s"], agg_bl_b2_full["ttp_f1s"])
            bl_stats["blind_rerank_vs_b2_full_parent_ttp_macro_f1"] = _paired_stats(agg_bl_rr["pttp_f1s"], agg_bl_b2_full["pttp_f1s"])
        if agg_bl_md is not None and mode_d_blind_completed > 0:
            bl_agg["Mode_D_Hybrid_Nemotron_Blind"] = _finalize(agg_bl_md)
            bl_stats["blind_mode_d_vs_b1_ttp_macro_f1"] = _paired_stats(agg_bl_md["ttp_f1s"], agg_bl_b1["ttp_f1s"])
            bl_stats["blind_mode_d_vs_b1_parent_ttp_macro_f1"] = _paired_stats(agg_bl_md["pttp_f1s"], agg_bl_b1["pttp_f1s"])
            bl_stats["blind_mode_d_vs_minilm_ttp_macro_f1"] = _paired_stats(agg_bl_md["ttp_f1s"], agg_bl_ml["ttp_f1s"])
            if agg_bl_b2 is not None and b2_blind_completed == mode_d_blind_completed:
                bl_stats["blind_mode_d_vs_b2_ttp_macro_f1"] = _paired_stats(agg_bl_md["ttp_f1s"], agg_bl_b2["ttp_f1s"])
                bl_stats["blind_mode_d_vs_b2_parent_ttp_macro_f1"] = _paired_stats(agg_bl_md["pttp_f1s"], agg_bl_b2["pttp_f1s"])
            if agg_bl_b2_full is not None and b2_full_blind_completed == mode_d_blind_completed:
                bl_stats["blind_mode_d_vs_b2_full_ttp_macro_f1"] = _paired_stats(agg_bl_md["ttp_f1s"], agg_bl_b2_full["ttp_f1s"])
                bl_stats["blind_mode_d_vs_b2_full_parent_ttp_macro_f1"] = _paired_stats(agg_bl_md["pttp_f1s"], agg_bl_b2_full["pttp_f1s"])

        blind_section = {"aggregate": bl_agg, "statistical_tests": bl_stats}
        blind_pr_curves = {
            "tfidf": _compute_pr_curve(tfidf_mapper, bl_tf_pr_cache, [0.20, 0.25, 0.30, 0.35, 0.40, 0.45, 0.55], cos_offset=0.06),
            "minilm": _compute_pr_curve(minilm_mapper, bl_ml_pr_cache, [0.35, 0.42, 0.48, 0.50, 0.55, 0.60, 0.65], cos_offset=0.02) if minilm_mapper else [],
            "attack_bert": _compute_pr_curve(ab_mapper, bl_ab_pr_cache, [0.50, 0.55, 0.60, 0.62, 0.65, 0.68, 0.70, 0.74, 0.78], cos_offset=0.00) if ab_mapper else [],
        }

    fp_sample_path = export_fp_taxonomy_audit_sample(
        fp_records_with_sent, out_path / "fp_taxonomy_audit_sample.csv", per_category=10, seed=42
    )

    summary: Dict[str, Any] = {
        "status": "preliminary_proof_of_concept",
        "version": "4.3.0",
        "label": "Preliminary Proof-of-Concept / Expected Outputs (RO3)",
        "auto_regime_selector": True,
        "fp_taxonomy_audit_sample": str(fp_sample_path),
        "kb_path": str(tfidf_mapper.kb_path),
        "kb_technique_count": len(tfidf_mapper.techniques),
        "procedure_count": tfidf_mapper.procedure_count,
        "tool_prior_count": len(tfidf_mapper.tool_to_tids),
        "lolrmm_path": str(benign_filter.lolrmm_path),
        "lolrmm_domain_count": len(benign_filter.lolrmm_domains),
        "ablation_enabled": bool(run_domain),
        "blind_enabled": bool(blind_section is not None),
        "minilm_effective_verifier": minilm_mapper.verifier if minilm_mapper else None,
        "attack_bert_effective_verifier": ab_mapper.verifier if ab_mapper else None,
        "rerank_effective_verifier": rerank_mapper.verifier if rerank_mapper else None,
        "mode_d_effective_verifier": mode_d_mapper.verifier if mode_d_mapper else None,
        "advisory_count": len(pairs),
        "total_lolrmm_recovered": sum(r["lolrmm_dual_use_recovered"] for r in per_advisory),
        "b2_llm_status": f"16k ({b2_std_completed}/{len(pairs)} std, {b2_blind_completed}/{len(pairs)} blind) | Full120k ({b2_full_std_completed}/{len(pairs)} std, {b2_full_blind_completed}/{len(pairs)} blind)" if (b2_std_completed or b2_full_std_completed) else b2_status,
        "mode_d_llm_status": f"completed ({mode_d_std_completed}/{len(pairs)} std, {mode_d_blind_completed}/{len(pairs)} blind)" if mode_d_std_completed > 0 else "not_requested_or_skipped",
        "b2_hallucinated_ttps_total": b2_hallucinated_total,
        "b2_full_hallucinated_ttps_total": b2_full_hallucinated_total,
        "mode_d_hallucinations_rejected_total": mode_d_rejected_total,
        "aggregate": aggregate_dict,
        "ioc_fp_taxonomy": ioc_fp_taxonomy,
        "statistical_tests": stats_tests,
        "pr_curves": pr_curves,
        **({"blind_pr_curves": blind_pr_curves} if blind_pr_curves else {}),
        **({"blind_benchmark": blind_section} if blind_section else {}),
        "per_advisory": per_advisory,
    }

    csv_path = out_path / "evaluation_summary.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow([
            "System", "IoC_TP", "IoC_FP", "IoC_FN", "IoC_Precision", "IoC_Recall", "IoC_F1",
            "TTP_Precision", "TTP_Recall", "TTP_Strict_Macro_F1", "TTP_Parent_Macro_F1",
            "STIX_Err_Pct", "Grounding_Pct", "Avg_Runtime_Sec",
        ])
        for lbl, s in [(k, aggregate_dict[k]) for k in ("B1_Regex_Only", "B2_ZeroShot_Nemotron_16k", "B2_ZeroShot_Nemotron_FullContext", "Mode_C_Fast_TFIDF", "Mode_C_Semantic_MiniLM", "Mode_C_ATTACK_BERT", "Mode_D_Hybrid_Nemotron") if k in aggregate_dict]:
            w.writerow([
                lbl, s["ioc_tp"], s["ioc_fp"], s["ioc_fn"], s["ioc_precision"], s["ioc_recall"], s["ioc_f1"],
                s["ttp_precision"], s["ttp_recall"], s["ttp_macro_f1"], s["parent_ttp_macro_f1"],
                s["avg_schema_error_rate_pct"], s["avg_evidence_grounding_rate_pct"], s["avg_runtime_seconds"],
            ])
        if blind_section:
            for lbl, s in blind_section["aggregate"].items():
                w.writerow([
                    lbl, s["ioc_tp"], s["ioc_fp"], s["ioc_fn"], s["ioc_precision"], s["ioc_recall"], s["ioc_f1"],
                    s["ttp_precision"], s["ttp_recall"], s["ttp_macro_f1"], s["parent_ttp_macro_f1"],
                    s["avg_schema_error_rate_pct"], s["avg_evidence_grounding_rate_pct"], s["avg_runtime_seconds"],
                ])

    summary["benchmark_chart"] = str(export_benchmark_chart(summary, out_path / "benchmark_comparison.png"))
    summary["ablation_chart"] = str(export_ablation_and_pr_chart(summary, out_path / "ablation_and_pr_curve.png"))
    if blind_section:
        summary["blind_chart"] = str(export_blind_vs_standard_chart(summary, out_path / "blind_vs_standard_ablation.png"))
    summary["executive_scorecard"] = str(export_executive_scorecard(summary, out_path / "executive_scorecard.html", audit_dir=out_path / "audit_logs"))

    (out_path / "evaluation_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def evaluate_holdout(
    holdout_cisa_dir: str | Path,
    holdout_non_cisa_dir: Optional[str | Path],
    output_dir: str | Path,
    kb_path: Optional[str | Path] = None,
    run_llm: bool = True,
    top_k: int = 3,
) -> Dict[str, Any]:
    """Zero-touch out-of-sample evaluation on unseen CISA pairs + non-CISA cross-agency reports."""
    hc_dir = Path(holdout_cisa_dir)
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    pairs = find_advisory_pairs(hc_dir)
    if not pairs:
        raise FileNotFoundError(f"No unseen paired holdout advisories found in {hc_dir}")

    flt = BenignIoCFilter()
    tf_m = AttackMapper(kb_path=kb_path, verifier="tfidf")
    ml_m = AttackMapper(kb_path=kb_path, verifier="minilm")
    ab_m = AttackMapper(kb_path=kb_path, verifier="attack_bert")
    rr_m = AttackMapper(kb_path=kb_path, verifier="rerank")
    kb_ids = {t.attack_id for t in tf_m.techniques}
    empty_ioc_m = {"tp": 0, "fp": 0, "fn": 0, "precision": 0.0, "recall": 0.0, "f1": 0.0}

    std_t = {k: _new_tracker() for k in ("B1_Regex_Only", "Mode_C_Fast_TFIDF", "Mode_C_Semantic_MiniLM", "Mode_C_ATTACK_BERT")}
    bl_t = {k: _new_tracker() for k in ("B1_Blind_Regex", "Mode_C_Fast_TFIDF_Blind", "Mode_C_Semantic_MiniLM_Blind", "Mode_C_ATTACK_BERT_Blind", "Mode_C_SecureBERT2_Rerank_Blind")}
    if run_llm:
        std_t["B2_ZeroShot_Nemotron_FullContext"] = _new_tracker()
        bl_t["B2_Blind_ZeroShot_Nemotron_FullContext"] = _new_tracker()

    b2_full_std_ok = b2_full_bl_ok = b2_full_hall = 0
    yara_ok_n = sigma_ok_n = stix_ok_n = 0
    per_cisa: List[Dict[str, Any]] = []

    for txt_path, stix_path in pairs:
        doc = load_advisory(txt_path)
        gt = load_cisa_ground_truth(stix_path)

        b1 = run_regex_baseline(doc, tf_m.techniques)
        b1_iocs = {_normalize_ioc_pair(i["ioc_type"], i["value"]) for i in b1["iocs"]}
        _accumulate(std_t["B1_Regex_Only"], compute_set_metrics(b1_iocs, gt["iocs"]), compute_ttp_metrics(set(b1["ttps"]), gt["enterprise_ttps"]), b1["schema_error_count"], b1["schema_error_rate_pct"], 0.0, b1["runtime_seconds"])

        raw_iocs = extract_iocs(doc)
        ver_iocs, exc_iocs = flt.filter_iocs(raw_iocs, soft_flag_shared_infra=True, enable_lolrmm_recovery=True)
        hyb_iocs = {_normalize_ioc_pair(i["ioc_type"], i["value"]) for i in ver_iocs}
        ioc_m = compute_set_metrics(hyb_iocs, gt["iocs"])

        # All 3 frozen Mode C engines with ZERO peeking (threshold=None, min_cosine=None)
        for key, mapper in [("Mode_C_Fast_TFIDF", tf_m), ("Mode_C_Semantic_MiniLM", ml_m), ("Mode_C_ATTACK_BERT", ab_m)]:
            t0 = time.perf_counter()
            vt, _ = mapper.map_document(doc, top_k=top_k)
            rt = round(time.perf_counter() - t0, 4)
            stix_res = build_stix_bundle(doc.doc_id, str(txt_path), ver_iocs, vt)
            gr, _ = verify_grounding(doc.raw_text, ver_iocs, vt)
            _accumulate(std_t[key], ioc_m, compute_ttp_metrics({x.attack_id for x in vt}, gt["enterprise_ttps"]), stix_res.schema_error_count, 0.0 if stix_res.schema_error_count == 0 else 100.0, gr, rt)
            if key == "Mode_C_ATTACK_BERT":
                _, y_info = export_yara_rule(doc.doc_id, ver_iocs, vt, return_compile_info=True)
                _, s_info = export_sigma_rule(doc.doc_id, ver_iocs, vt, return_compile_info=True)
                if stix_res.schema_error_count == 0: stix_ok_n += 1
                if y_info["yara_x_compiled"]: yara_ok_n += 1
                if s_info["sigma_compiled"]: sigma_ok_n += 1

        if run_llm:
            b2f = run_llm_baseline(doc, cache_tag="holdout_b2_full_std", kb_ids=kb_ids, max_chars=120000, max_tokens=4096)
            if str(b2f.get("status", "")).startswith("completed"):
                b2_full_std_ok += 1
                b2_full_hall += int(b2f.get("hallucinated_ttp_count", 0) or 0)
                b2f_iocs = {_normalize_ioc_pair(i["ioc_type"], i["value"]) for i in b2f.get("iocs", [])}
                _accumulate(std_t["B2_ZeroShot_Nemotron_FullContext"], compute_set_metrics(b2f_iocs, gt["iocs"]), compute_ttp_metrics(set(b2f.get("ttps", [])), gt["enterprise_ttps"]), int(b2f.get("schema_error_count", 0) or 0), float(b2f.get("schema_error_rate_pct", 0.0) or 0.0), 0.0, float(b2f.get("runtime_seconds", 0.0) or 0.0))

        # Blind-Prose holdout (automatic prose_inference regime triggered by 0 anchors!)
        bdoc = load_advisory_blind(doc)
        bl_b1 = run_regex_baseline(bdoc, tf_m.techniques)
        _accumulate(bl_t["B1_Blind_Regex"], empty_ioc_m, compute_ttp_metrics(set(bl_b1["ttps"]), gt["enterprise_ttps"]), bl_b1["schema_error_count"], bl_b1["schema_error_rate_pct"], 0.0, bl_b1["runtime_seconds"])

        for key, mapper in [
            ("Mode_C_Fast_TFIDF_Blind", tf_m),
            ("Mode_C_Semantic_MiniLM_Blind", ml_m),
            ("Mode_C_ATTACK_BERT_Blind", ab_m),
            ("Mode_C_SecureBERT2_Rerank_Blind", rr_m),
        ]:
            t0 = time.perf_counter()
            vt, _ = mapper.map_document(bdoc, top_k=top_k)
            rt = round(time.perf_counter() - t0, 4)
            gr, _ = verify_grounding(bdoc.raw_text, [], vt)
            _accumulate(bl_t[key], empty_ioc_m, compute_ttp_metrics({x.attack_id for x in vt}, gt["enterprise_ttps"]), 0, 0.0, gr, rt)

        if run_llm:
            bl_b2f = run_llm_baseline(bdoc, cache_tag="holdout_b2_full_blind", kb_ids=kb_ids, max_chars=120000, max_tokens=4096)
            if str(bl_b2f.get("status", "")).startswith("completed"):
                b2_full_bl_ok += 1
                b2_full_hall += int(bl_b2f.get("hallucinated_ttp_count", 0) or 0)
                _accumulate(bl_t["B2_Blind_ZeroShot_Nemotron_FullContext"], empty_ioc_m, compute_ttp_metrics(set(bl_b2f.get("ttps", [])), gt["enterprise_ttps"]), int(bl_b2f.get("schema_error_count", 0) or 0), float(bl_b2f.get("schema_error_rate_pct", 0.0) or 0.0), 0.0, float(bl_b2f.get("runtime_seconds", 0.0) or 0.0))

        per_cisa.append({"advisory": doc.doc_id, "gt_iocs": len(gt["iocs"]), "verified_iocs": len(ver_iocs), "filtered_benign": len(exc_iocs), "gt_ttps": len(gt["enterprise_ttps"])})

    # Non-CISA cross-agency holdout verification
    non_cisa_results: List[Dict[str, Any]] = []
    if holdout_non_cisa_dir and Path(holdout_non_cisa_dir).exists():
        nc_dir = Path(holdout_non_cisa_dir)
        agency_map: Dict[str, str] = {}
        mp = nc_dir / "manifest.json"
        if mp.exists():
            for row in json.loads(mp.read_text(encoding="utf-8")):
                agency_map[row.get("id", "")] = row.get("agency", "External")
        for fpath in sorted(nc_dir.glob("*.txt")):
            doc = load_advisory(fpath)
            ver_iocs, exc_iocs = flt.filter_iocs(extract_iocs(doc), soft_flag_shared_infra=True, enable_lolrmm_recovery=True)
            vt, _ = ab_m.map_document(doc, top_k=top_k)
            stix_res = build_stix_bundle(doc.doc_id, str(fpath), ver_iocs, vt)
            _, y_info = export_yara_rule(doc.doc_id, ver_iocs, vt, return_compile_info=True)
            _, s_info = export_sigma_rule(doc.doc_id, ver_iocs, vt, return_compile_info=True)
            gr, _ = verify_grounding(doc.raw_text, ver_iocs, vt)
            tn = sum(1 for s in doc.sentences if s.section_role == "threat_narrative")
            db = sum(1 for s in doc.sentences if s.section_role == "defensive_boilerplate")
            non_cisa_results.append({
                "doc_id": doc.doc_id,
                "agency": agency_map.get(doc.doc_id, "External"),
                "sentences_total": len(doc.sentences),
                "threat_narrative_sents": tn,
                "defensive_boilerplate_sents": db,
                "regime_selected": ab_m.last_regime,
                "verified_iocs": len(ver_iocs),
                "filtered_benign": len(exc_iocs),
                "verified_ttps": len(vt),
                "stix_errors": stix_res.schema_error_count,
                "yara_x_compiled": bool(y_info["yara_x_compiled"]),
                "sigma_compiled": bool(s_info["sigma_compiled"]),
                "grounding_pct": gr,
                "all_gates_ok": bool(stix_res.schema_error_count == 0 and y_info["yara_x_compiled"] and s_info["sigma_compiled"] and gr == 100.0),
            })

    std_out = {k: _finalize(v) for k, v in std_t.items() if k != "B2_ZeroShot_Nemotron_FullContext" or b2_full_std_ok > 0}
    bl_out = {k: _finalize(v) for k, v in bl_t.items() if k != "B2_Blind_ZeroShot_Nemotron_FullContext" or b2_full_bl_ok > 0}

    holdout_summary: Dict[str, Any] = {
        "version": "4.3.0",
        "frozen_engine": True,
        "cisa_holdout_count": len(pairs),
        "non_cisa_holdout_count": len(non_cisa_results),
        "compiler_gates_cisa_holdout": {
            "stix_ok": stix_ok_n, "yara_x_ok": yara_ok_n, "sigma_ok": sigma_ok_n, "total": len(pairs),
        },
        "b2_full_hallucinated_ttps_total": b2_full_hall,
        "cisa_holdout": {"standard": std_out, "blind": bl_out, "per_advisory": per_cisa},
        "non_cisa_holdout": non_cisa_results,
    }
    (out_path / "holdout_evaluation.json").write_text(json.dumps(holdout_summary, indent=2), encoding="utf-8")

    # Refresh executive scorecard if dev evaluation_summary.json exists
    ev_json = out_path / "evaluation_summary.json"
    if ev_json.exists():
        ev_data = json.loads(ev_json.read_text(encoding="utf-8"))
        export_executive_scorecard(ev_data, out_path / "executive_scorecard.html", audit_dir=out_path / "audit_logs", holdout_summary=holdout_summary)
    return holdout_summary
