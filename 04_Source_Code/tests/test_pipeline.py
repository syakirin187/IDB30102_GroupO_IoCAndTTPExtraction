"""Offline pytest suite verifying Increments I1–I4, 0 STIX errors, and 100% grounding."""

from __future__ import annotations

import json
import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = SRC_DIR.parent
FIXTURES_DIR = REPO_ROOT / "05_Data_or_Sample_Input" / "fixtures"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from attack_mapper import AttackMapper
from baselines import run_llm_baseline, run_regex_baseline
from evaluate import evaluate_corpus, load_cisa_ground_truth
from explainer import render_html_report, verify_grounding
from ingest import load_advisory
from ioc_extractor import extract_iocs
from misp_filter import BenignIoCFilter
from stix_builder import build_stix_bundle, validate_and_quarantine_bundle

MINI_ADVISORY = FIXTURES_DIR / "sample_advisory_mini.txt"
MINI_GT = FIXTURES_DIR / "sample_advisory_mini_gt.json"
MINI_ATTACK_KB = FIXTURES_DIR / "sample_attack_mini.json"


def test_i1_ingest_and_exact_offsets() -> None:
    doc = load_advisory(MINI_ADVISORY)
    assert len(doc.sentences) >= 5
    for span in doc.sentences:
        assert 0 <= span.start_char < span.end_char <= len(doc.raw_text)
        assert doc.raw_text[span.start_char : span.end_char] == span.text


def test_i1_ioc_extraction_and_misp_filtering() -> None:
    doc = load_advisory(MINI_ADVISORY)
    raw_iocs = extract_iocs(doc)
    raw_values = {i.value for i in raw_iocs}

    # Defanged & fanged true IoCs must be extracted and grounded
    assert "45.142.212.100" in raw_values
    assert "88.119.167.239" in raw_values
    assert "update-node.evil-domain.org" in raw_values
    assert "https://malicious-c2.org/stage2.bin" in raw_values
    assert "CVE-2024-3400" in raw_values
    for ioc in raw_iocs:
        assert 0 <= ioc.start_char < ioc.end_char <= len(doc.raw_text)

    # Stage 1B benign filtering
    flt = BenignIoCFilter()
    verified, excluded = flt.filter_iocs(raw_iocs)
    ver_vals = {i["value"] for i in verified}
    exc_vals = {i["value"] for i in excluded}

    assert "45.142.212.100" in ver_vals
    assert "88.119.167.239" in ver_vals
    assert "update-node.evil-domain.org" in ver_vals
    assert "CVE-2024-3400" in ver_vals

    # Benign IPs/DNS/reference domains must be filtered with explicit reasons
    for benign in ("192.168.1.10", "10.0.0.5", "8.8.8.8", "1.1.1.1", "cisa.gov", "mitre.org"):
        assert benign in exc_vals, f"Expected {benign} to be filtered as benign"
    for item in excluded:
        assert item["warninglist_name"]
        assert item["reason"]


def test_i2_attack_mapper_offline_kb() -> None:
    doc = load_advisory(MINI_ADVISORY)
    mapper = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf")
    assert len(mapper.techniques) == 30

    verified_ttps, flagged_ttps = mapper.map_document(doc, top_k=5, threshold=0.35)
    ver_ids = {t.attack_id for t in verified_ttps}

    # Explicit IDs present in fixture should be verified
    for tid in ("T1566.001", "T1078", "T1059.001", "T1569.002", "T1486"):
        assert tid in ver_ids, f"Expected {tid} in verified TTPs, got {ver_ids}"

    for t in verified_ttps + flagged_ttps:
        assert 0 <= t.start_char < t.end_char <= len(doc.raw_text)
        assert t.justification


def test_i3_explainer_grounding_and_html(tmp_path: Path) -> None:
    doc = load_advisory(MINI_ADVISORY)
    raw_iocs = extract_iocs(doc)
    verified_iocs, excluded_iocs = BenignIoCFilter().filter_iocs(raw_iocs)
    mapper = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf")
    verified_ttps, flagged_ttps = mapper.map_document(doc)

    rate, errs = verify_grounding(doc.raw_text, verified_iocs, verified_ttps)
    assert rate == 100.0
    assert errs == []

    html_out = tmp_path / "mini_report.html"
    rendered, out_rate, out_errs = render_html_report(
        doc=doc,
        verified_iocs=verified_iocs,
        excluded_iocs=excluded_iocs,
        verified_ttps=verified_ttps,
        flagged_ttps=flagged_ttps,
        schema_error_count=0,
        runtime_seconds=0.42,
        output_path=html_out,
    )
    assert out_rate == 100.0
    assert out_errs == []
    assert html_out.exists()
    assert "hl-ioc" in rendered
    assert "hl-benign" in rendered
    assert "hl-ttp" in rendered
    assert "PRELIMINARY PROOF-OF-CONCEPT" in rendered


def test_i4_stix_bundle_zero_errors_and_quarantine(tmp_path: Path) -> None:
    doc = load_advisory(MINI_ADVISORY)
    raw_iocs = extract_iocs(doc)
    verified_iocs, _ = BenignIoCFilter().filter_iocs(raw_iocs)
    mapper = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf")
    verified_ttps, _ = mapper.map_document(doc)

    bundle_path = tmp_path / "mini_stix21.json"
    res = build_stix_bundle(
        doc_id=doc.doc_id,
        source_path=str(MINI_ADVISORY),
        verified_iocs=verified_iocs,
        verified_ttps=verified_ttps,
        output_path=bundle_path,
    )
    assert res.schema_error_count == 0, f"STIX errors: {res.schema_errors}"
    assert bundle_path.exists()
    loaded = json.loads(bundle_path.read_text(encoding="utf-8"))
    assert loaded["type"] == "bundle"
    assert len(loaded["objects"]) >= 5

    # Quarantine gate test: inject a deliberately malformed object
    bad_obj = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": "indicator--not-a-valid-uuid",
        "pattern": "INVALID_PATTERN",
    }
    q_res = validate_and_quarantine_bundle(loaded["objects"] + [bad_obj])
    assert q_res.initial_error_count > 0
    assert len(q_res.quarantined_objects) >= 1
    assert q_res.schema_error_count == 0


def test_i4_evaluation_harness_and_baselines(tmp_path: Path) -> None:
    gt = load_cisa_ground_truth(MINI_GT)
    assert ("ipv4", "45.142.212.100") in gt["iocs"]
    assert ("cve", "CVE-2024-3400") in gt["iocs"]
    assert "T1490" in gt["enterprise_ttps"]

    summary = evaluate_corpus(
        input_dir=FIXTURES_DIR,
        output_dir=tmp_path,
        kb_path=MINI_ATTACK_KB,
        verifier="tfidf",
        ttp_threshold=0.35,
    )
    assert summary["status"] == "preliminary_proof_of_concept"
    b1 = summary["aggregate"]["B1_Regex_Only"]
    hyb = summary["aggregate"]["Proposed_Hybrid"]

    assert hyb["ioc_precision"] > b1["ioc_precision"]
    assert hyb["ioc_fp"] < b1["ioc_fp"]
    assert hyb["total_schema_errors"] == 0
    assert hyb["avg_evidence_grounding_rate_pct"] == 100.0
    assert (tmp_path / "evaluation_summary.json").exists()
    assert (tmp_path / "evaluation_summary.csv").exists()

    # B2 graceful skip (offline default) + deterministic mock test
    doc = load_advisory(MINI_ADVISORY)
    b2_skip = run_llm_baseline(doc)
    assert b2_skip["status"] in {"skipped", "completed_ollama"}
    b2_mock = run_llm_baseline(
        doc,
        mock_response={"iocs": [{"ioc_type": "ipv4", "value": "45.142.212.100"}], "ttps": ["T1486"]},
    )
    assert b2_mock["status"] == "completed_mock"
    assert b2_mock["ttps"] == ["T1486"]

    # Confirm B1 runs cleanly and emits non-zero unvalidated schema errors
    mapper = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf")
    b1_raw = run_regex_baseline(doc, mapper.techniques)
    assert b1_raw["schema_error_count"] > 0
