"""Offline pytest suite verifying I1–I4 & CTI-Verify v3.0 upgrades (17 tests)."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = SRC_DIR.parent
FIXTURES_DIR = REPO_ROOT / "05_Data_or_Sample_Input" / "fixtures"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import yaml
from typer.testing import CliRunner

from attack_mapper import AttackMapper
from baselines import run_llm_baseline, run_regex_baseline
from cli import app as cli_app
from correlator import correlate_bundles
from evaluate import evaluate_corpus, load_cisa_ground_truth
from explainer import render_html_report, verify_grounding
from exporters import (
    build_stix_graph,
    export_attack_navigator_layer,
    export_misp_event,
    export_pyvis_graph,
    export_sigma_rule,
    export_yara_rule,
)
from ingest import load_advisory, load_raw_text
from ioc_extractor import extract_iocs
from misp_filter import BenignIoCFilter
from stix_builder import build_stix_bundle, validate_and_quarantine_bundle
from stress_test import run_stress_test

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

    assert "45.142.212.100" in raw_values
    assert "88.119.167.239" in raw_values
    assert "update-node.evil-domain.org" in raw_values
    assert "https://malicious-c2.org/stage2.bin" in raw_values
    assert "CVE-2024-3400" in raw_values
    for ioc in raw_iocs:
        assert 0 <= ioc.start_char < ioc.end_char <= len(doc.raw_text)

    flt = BenignIoCFilter()
    verified, excluded = flt.filter_iocs(raw_iocs)
    ver_vals = {i["value"] for i in verified}
    exc_vals = {i["value"] for i in excluded}

    assert "45.142.212.100" in ver_vals
    assert "88.119.167.239" in ver_vals
    assert "update-node.evil-domain.org" in ver_vals
    assert "CVE-2024-3400" in ver_vals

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
    assert "toggleHighlight" in rendered
    assert "updateReviewVisibility" in rendered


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
    loaded = json.loads(bundle_path.read_text(encoding="utf-8"))
    assert loaded["type"] == "bundle"
    assert len(loaded["objects"]) >= 5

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
    assert (tmp_path / "benchmark_comparison.png").exists()
    assert (tmp_path / "ablation_and_pr_curve.png").exists()

    doc = load_advisory(MINI_ADVISORY)
    b2_skip = run_llm_baseline(doc)
    assert b2_skip["status"] in {"skipped", "completed_ollama"}
    b2_mock = run_llm_baseline(
        doc,
        mock_response={"iocs": [{"ioc_type": "ipv4", "value": "45.142.212.100"}], "ttps": ["T1486"]},
    )
    assert b2_mock["status"] == "completed_mock"

    mapper = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf")
    b1_raw = run_regex_baseline(doc, mapper.techniques)
    assert b1_raw["schema_error_count"] > 0


def test_u1_attack_mapper_cosine_floor_rationale() -> None:
    doc = load_advisory(MINI_ADVISORY)
    mapper = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf")
    _verified, flagged = mapper.map_document(doc, top_k=5, threshold=0.20, review_floor=0.15, min_cosine=0.95)
    cos_floor_hits = [t for t in flagged if "Below cosine floor (cos=" in t.justification]
    assert len(cos_floor_hits) >= 1
    assert "combined=" in cos_floor_hits[0].justification
    assert "BM25=" in cos_floor_hits[0].justification


def test_u2_pdf_and_raw_text_ingestion(tmp_path: Path) -> None:
    raw_doc = load_raw_text("Threat actors abused PowerShell (T1059.001) to connect to 45.142.212[.]100.", doc_id="raw_note")
    assert any(i.value == "45.142.212.100" for i in extract_iocs(raw_doc))

    pdf_path = tmp_path / "mini_report.pdf"
    fig = plt.figure(figsize=(8.5, 11))
    fig.text(
        0.1,
        0.8,
        "CTI PDF Fixture\nActors leveraged T1486 ransomware and contacted 45.142.212.100.\n"
        "Reference portal: cisa.gov and internal host 192.168.1.10.",
        fontsize=11,
    )
    fig.savefig(pdf_path, format="pdf")
    plt.close(fig)

    pdf_doc = load_advisory(pdf_path)
    assert len(pdf_doc.raw_text.strip()) > 20
    assert any(i.value == "45.142.212.100" for i in extract_iocs(pdf_doc))


def test_u3_navigator_layer_and_pyvis_graph(tmp_path: Path) -> None:
    doc = load_advisory(MINI_ADVISORY)
    verified_iocs, _ = BenignIoCFilter().filter_iocs(extract_iocs(doc))
    verified_ttps, flagged_ttps = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf").map_document(doc)

    nav_path = tmp_path / "mini_navigator.json"
    layer = export_attack_navigator_layer(doc.doc_id, verified_ttps, flagged_ttps, output_path=nav_path)
    assert nav_path.exists()
    assert layer["versions"]["navigator"] == "4.5"
    assert layer["domain"] == "enterprise-attack"
    assert len(layer["techniques"]) >= 5

    graph = build_stix_graph(doc.doc_id, verified_iocs, verified_ttps)
    graph_path = tmp_path / "mini_graph.html"
    graph_html = export_pyvis_graph(graph, output_path=graph_path)
    assert graph_path.exists()
    assert "network" in graph_html.lower()


def test_u4_cli_typer_invocation(tmp_path: Path) -> None:
    runner = CliRunner()
    res = runner.invoke(
        cli_app,
        ["analyze", str(MINI_ADVISORY), "--output-dir", str(tmp_path), "--kb-path", str(MINI_ATTACK_KB)],
    )
    assert res.exit_code == 0, f"CLI failed:\n{res.stdout}"
    assert (tmp_path / "stix_bundles" / "sample_advisory_mini_stix21.json").exists()
    assert (tmp_path / "navigator_layers" / "sample_advisory_mini_navigator.json").exists()
    assert (tmp_path / "sigma_rules" / "sample_advisory_mini_sigma.yml").exists()
    assert (tmp_path / "yara_rules" / "sample_advisory_mini.yar").exists()
    assert (tmp_path / "misp_events" / "sample_advisory_mini_misp.json").exists()
    assert (tmp_path / "threat_graphs" / "sample_advisory_mini_graph.html").exists()


# --- CTI-Verify v3.0 Tests ---

def test_v3_lolrmm_dual_use_recovery_vs_benign_blog() -> None:
    text = (
        "level.exe | Trojanized level.io malicious payload deployed for ransomware persistence.\n"
        "Routine vendor documentation is hosted at https://www.microsoft.com/en-us/security and google.com.\n"
        "Research blog citation: https://blogs.microsoft.com/on-the-issues/2025/05/21/security-blog/.\n"
    )
    doc = load_raw_text(text, doc_id="lolrmm_test")
    flt = BenignIoCFilter(lolrmm_path=FIXTURES_DIR / "lolrmm_fallback.json")
    ver, exc = flt.filter_iocs(extract_iocs(doc), enable_lolrmm_recovery=True)
    ver_map = {i["value"]: i for i in ver}
    exc_vals = {i["value"] for i in exc}

    # level.io MUST be recovered as dual-use RMM with confidence 0.80
    assert "level.io" in ver_map, f"Expected level.io recovered, got ver={list(ver_map)} exc={exc_vals}"
    assert ver_map["level.io"]["verdict"] == "retained_flagged_dual_use_rmm"
    assert ver_map["level.io"]["confidence"] == 0.80
    assert "LOLRMM" in ver_map["level.io"]["warninglist_name"]

    # Benign vendor docs & blogs MUST remain excluded
    assert "google.com" in exc_vals
    assert any("microsoft.com" in v for v in exc_vals)


def test_v3_minilm_verifier_or_clean_fallback() -> None:
    doc = load_advisory(MINI_ADVISORY)
    mapper = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="minilm")
    assert mapper.verifier in {"minilm", "tfidf"}
    verified, _flagged = mapper.map_document(doc, top_k=5, threshold=0.35)
    assert any(t.attack_id == "T1486" for t in verified)
    for t in verified:
        assert 0 <= t.start_char < t.end_char <= len(doc.raw_text)


def test_v3_sigma_yaml_exporter(tmp_path: Path) -> None:
    doc = load_advisory(MINI_ADVISORY)
    ver_iocs, _ = BenignIoCFilter().filter_iocs(extract_iocs(doc))
    ver_ttps, _ = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf").map_document(doc)
    out = tmp_path / "mini_sigma.yml"
    yml_text = export_sigma_rule(doc.doc_id, ver_iocs, ver_ttps, output_path=out)
    assert out.exists()
    parsed = yaml.safe_load(yml_text)
    assert parsed["title"]
    assert parsed["id"]
    assert "detection" in parsed and "condition" in parsed["detection"]
    assert any(t.startswith("attack.t") for t in parsed["tags"])


def test_v3_yara_rule_exporter(tmp_path: Path) -> None:
    doc = load_advisory(MINI_ADVISORY)
    ver_iocs, _ = BenignIoCFilter().filter_iocs(extract_iocs(doc))
    ver_ttps, _ = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf").map_document(doc)
    out = tmp_path / "mini.yar"
    yar = export_yara_rule(doc.doc_id, ver_iocs, ver_ttps, output_path=out)
    assert out.exists()
    assert re.search(r"^rule CTI_Verify_[A-Za-z0-9_]+\s*$", yar, flags=re.M)
    assert "meta:" in yar
    assert "strings:" in yar
    assert "condition:" in yar
    assert "any of them" in yar


def test_v3_misp_event_json_exporter(tmp_path: Path) -> None:
    doc = load_advisory(MINI_ADVISORY)
    ver_iocs, exc_iocs = BenignIoCFilter().filter_iocs(extract_iocs(doc))
    ver_ttps, _ = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf").map_document(doc)
    out = tmp_path / "mini_misp.json"
    ev = export_misp_event(doc.doc_id, ver_iocs, ver_ttps, excluded_iocs=exc_iocs, output_path=out)
    assert out.exists()
    assert "Event" in ev
    assert ev["Event"]["Attribute"]
    assert any("to_ids" in a and "span=[" in a["comment"] for a in ev["Event"]["Attribute"])
    assert any("mitre-attack-pattern" in t["name"] for t in ev["Event"]["Tag"])


def test_v3_cross_campaign_correlator(tmp_path: Path) -> None:
    stix_dir = tmp_path / "stix_bundles"
    stix_dir.mkdir()
    doc_a = load_raw_text("Actors exploited CVE-2024-3400 and T1486 via 45.142.212.100.", doc_id="ADV_A")
    doc_b = load_raw_text("Operators abused CVE-2024-3400 and T1486 from 45.142.212.100.", doc_id="ADV_B")
    flt = BenignIoCFilter()
    mapper = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf")
    for d in (doc_a, doc_b):
        vi, _ = flt.filter_iocs(extract_iocs(d))
        vt, _ = mapper.map_document(d)
        build_stix_bundle(d.doc_id, d.source_path, vi, vt, output_path=stix_dir / f"{d.doc_id}_stix21.json")

    corr_out = tmp_path / "corr"
    summary = correlate_bundles(stix_dir, corr_out, min_shared_ttp_freq=2)
    assert summary["advisory_count"] == 2
    assert summary["shared_cve_count"] >= 1
    assert summary["shared_ttp_count"] >= 1
    assert summary["shared_ioc_count"] >= 1
    assert (corr_out / "correlation_summary.json").exists()
    assert (corr_out / "campaign_correlation_graph.html").exists()
    assert (corr_out / "campaign_heatmap_navigator.json").exists()


def test_v3_stress_test_and_cli_subcommands(tmp_path: Path) -> None:
    stix_dir = tmp_path / "stix_bundles"
    stix_dir.mkdir()
    doc = load_advisory(MINI_ADVISORY)
    vi, _ = BenignIoCFilter().filter_iocs(extract_iocs(doc))
    vt, _ = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf").map_document(doc)
    build_stix_bundle(doc.doc_id, str(MINI_ADVISORY), vi, vt, output_path=stix_dir / f"{doc.doc_id}_stix21.json")

    res = run_stress_test(
        input_dir=FIXTURES_DIR,
        output_dir=tmp_path,
        sample_count=1,
        noise_per_advisory=10,
        kb_path=MINI_ATTACK_KB,
    )
    assert res["aggregate"]["CTI_Verify"]["avg_fp_injection_rate_pct"] < res["aggregate"]["B1_Regex_Only"]["avg_fp_injection_rate_pct"]
    assert res["aggregate"]["CTI_Verify"]["avg_schema_rejection_rate_pct"] == 100.0
    assert res["aggregate"]["CTI_Verify"]["avg_final_stix_error_rate_pct"] == 0.0
    assert (tmp_path / "stress_test_chart.png").exists()

    runner = CliRunner()
    r_corr = runner.invoke(cli_app, ["correlate", "--stix-dir", str(stix_dir), "--output-dir", str(tmp_path / "c2")])
    assert r_corr.exit_code == 0, r_corr.stdout
    r_st = runner.invoke(cli_app, ["stress-test", "--input-dir", str(FIXTURES_DIR), "--output-dir", str(tmp_path / "s2"), "--sample-count", "1", "--noise-count", "6", "--kb-path", str(MINI_ATTACK_KB)])
    assert r_st.exit_code == 0, r_st.stdout
