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
from fastapi.testclient import TestClient

from api import api_app
from attack_mapper import AttackMapper, load_attack_procedure_graph, resolve_operating_point, verify_hybrid_llm_selections
from baselines import run_llm_baseline, run_regex_baseline
from cli import app as cli_app
from correlator import correlate_bundles
from evaluate import (
    audit_ioc_fp_taxonomy,
    collapse_to_parent,
    compute_ttp_metrics,
    evaluate_corpus,
    evaluate_holdout,
    export_fp_taxonomy_audit_sample,
    load_cisa_ground_truth,
)
from explainer import render_html_report, verify_grounding
from exporters import (
    build_stix_graph,
    export_attack_navigator_layer,
    export_misp_event,
    export_pyvis_graph,
    export_sigma_rule,
    export_yara_rule,
)
from ingest import load_advisory, load_advisory_blind, load_raw_text, redact_attack_markers
from openrouter_client import (
    ALLOWED_FREE_MODELS,
    validate_free_model,
    validate_request_payload,
)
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
    b2_skip = run_llm_baseline(doc, allow_live=False)
    assert b2_skip["status"] in {"skipped", "completed_cached", "completed_ollama"}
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


# --- CTI-Verify v4.0 Tests ---

def test_v4_tfidf_speed_regression() -> None:
    import time
    safepay = REPO_ROOT / "05_Data_or_Sample_Input" / "advisories" / "AA26-293A_safepay.txt"
    if not safepay.exists():
        safepay = MINI_ADVISORY
    flt = BenignIoCFilter()
    mapper = AttackMapper(verifier="tfidf")
    doc = load_advisory(safepay)
    t0 = time.perf_counter()
    raw = extract_iocs(doc)
    ver, _ = flt.filter_iocs(raw)
    vt, _ = mapper.map_document(doc)
    elapsed = time.perf_counter() - t0
    assert elapsed < 2.0, f"TF-IDF + MISP pipeline regressed to {elapsed:.2f}s (target <2.0s)"
    assert len(ver) >= 1 and len(vt) >= 1


def test_v4_blind_redaction_and_prose_ttp_extraction() -> None:
    doc = load_advisory(MINI_ADVISORY)
    blind_doc = load_advisory_blind(doc)
    # Zero inline ATT&CK IDs remain
    assert not re.search(r"\bT1\d{3}(?:\.\d{3})?\b", blind_doc.raw_text)
    assert not re.search(r"\bTA\d{4}\b", blind_doc.raw_text)

    # Redaction also strips summary table sections
    sample_tbl = "Summary\nRansomware encrypted files.\nMITRE ATT&CK Tactics and Techniques\nTactic | Technique | ID\nImpact | Data Encrypted | T1486\nIndicators of Compromise\n45.142.212.100\n"
    red = redact_attack_markers(sample_tbl)
    assert "T1486" not in red
    assert "45.142.212.100" in red

    mapper = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf")
    ver, _ = mapper.map_document(blind_doc, top_k=5, threshold=0.30, min_cosine=0.20)
    assert len(ver) >= 1
    for t in ver:
        assert t.match_method != "explicit_id"
        assert 0 <= t.start_char < t.end_char <= len(blind_doc.raw_text)


def test_v4_cross_encoder_reranker() -> None:
    doc = load_advisory_blind(load_advisory(MINI_ADVISORY))
    mapper = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="rerank")
    assert mapper.verifier in {"rerank", "minilm", "tfidf"}
    ver, _ = mapper.map_document(doc, top_k=5, threshold=0.35, min_cosine=0.30)
    for t in ver:
        assert 0 <= t.start_char < t.end_char <= len(doc.raw_text)


def test_v4_yarax_and_pysigma_compiler_gates(tmp_path: Path) -> None:
    doc = load_advisory(MINI_ADVISORY)
    vi, _ = BenignIoCFilter().filter_iocs(extract_iocs(doc))
    vt, _ = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf").map_document(doc)

    yar_text, y_info = export_yara_rule(doc.doc_id, vi, vt, output_path=tmp_path / "t.yar", return_compile_info=True)
    assert y_info["yara_x_compiled"] is True, f"YARA-X errors: {y_info['errors']}"
    assert "rule CTI_Verify_" in yar_text

    _yml, s_info = export_sigma_rule(
        doc.doc_id, vi, vt,
        output_path=tmp_path / "t.yml",
        siem_output_dir=tmp_path / "siem",
        return_compile_info=True,
    )
    assert s_info["sigma_compiled"] is True, f"pySigma errors: {s_info['errors']}"
    assert s_info["splunk_spl"]
    assert s_info["elastic_lucene"]
    assert (tmp_path / "siem" / f"{doc.doc_id}.spl").exists()
    assert (tmp_path / "siem" / f"{doc.doc_id}.lucene").exists()


def test_v4_case_pack_zip_export(tmp_path: Path) -> None:
    import io, zipfile
    runner = CliRunner()
    res = runner.invoke(cli_app, ["analyze", str(MINI_ADVISORY), "--output-dir", str(tmp_path), "--kb-path", str(MINI_ATTACK_KB)])
    assert res.exit_code == 0, res.stdout
    zpath = tmp_path / "case_packs" / "sample_advisory_mini_case_pack.zip"
    assert zpath.exists()
    with zipfile.ZipFile(io.BytesIO(zpath.read_bytes())) as zf:
        names = set(zf.namelist())
    for expected in (
        "sample_advisory_mini_stix21.json",
        "sample_advisory_mini_navigator.json",
        "sample_advisory_mini_sigma.yml",
        "sample_advisory_mini.yar",
        "sample_advisory_mini_misp.json",
        "sample_advisory_mini_report.html",
        "sample_advisory_mini_graph.html",
        "sample_advisory_mini_audit.csv",
        "siem_queries/sample_advisory_mini.spl",
        "siem_queries/sample_advisory_mini.lucene",
    ):
        assert expected in names, f"Missing {expected} in case pack zip"


def test_v4_fastapi_health_and_analyze() -> None:
    client = TestClient(api_app)
    h = client.get("/api/v1/health")
    assert h.status_code == 200
    hj = h.json()
    assert hj["version"] == "4.6.0"
    assert "attack_bert" in hj["available_verifiers"]
    assert "hybrid_llm" in hj["available_verifiers"]
    assert hj["yara_x_available"] is True
    assert hj["pysigma_available"] is True

    r = client.post(
        "/api/v1/analyze",
        json={
            "text": "Threat actors deployed ransomware (T1486) via 45.142.212[.]100 and checked cisa.gov.",
            "doc_id": "api_smoke",
            "verifier": "tfidf",
            "blind_mode": False,
        },
    )
    assert r.status_code == 200, r.text
    rj = r.json()
    assert rj["kpis"]["stix_schema_errors"] == 0
    assert rj["evidence_grounding_rate_pct"] == 100.0
    assert rj["yara_x_compiled"] is True
    assert rj["sigma_compiled"] is True

    rf = client.post(
        "/api/v1/analyze/file",
        files={"file": ("sample.txt", b"Actors abused T1486 via 45.142.212.100.", "text/plain")},
        data={"verifier": "tfidf", "return_case_pack": "true"},
    )
    assert rf.status_code == 200
    assert rf.headers["content-type"] == "application/zip"


def test_v4_doctor_and_stress_test_tp_preservation(tmp_path: Path) -> None:
    runner = CliRunner()
    d = runner.invoke(cli_app, ["doctor"])
    assert d.exit_code == 0, d.stdout

    st = run_stress_test(
        input_dir=REPO_ROOT / "05_Data_or_Sample_Input" / "advisories",
        output_dir=tmp_path,
        sample_count=3,
        noise_per_advisory=10,
    )
    assert st["aggregate"]["CTI_Verify"]["avg_fp_injection_rate_pct"] == 0.0
    assert st["aggregate"]["CTI_Verify"]["avg_tp_preservation_pct"] == 100.0
    assert st["aggregate"]["CTI_Verify"]["avg_schema_rejection_rate_pct"] == 100.0
    assert st["aggregate"]["CTI_Verify"]["avg_final_stix_error_rate_pct"] == 0.0


# --- CTI-Verify v4.1 Tests ---

def test_v41_section_role_classifier() -> None:
    text = (
        "Summary\n"
        "Threat actors abused PowerShell to encrypt network shares.\n"
        "Mitigations\n"
        "Organizations should enforce MFA and patch VPN appliances.\n"
        "References\n"
        "See vendor bulletin at https://www.microsoft.com/en-us/security.\n"
        "Technical Details\n"
        "The operator deleted volume shadow copies using vssadmin.\n"
    )
    doc = load_raw_text(text, doc_id="sec_role_test")
    by_substr = {s.text: s.section_role for s in doc.sentences}
    assert any(role == "threat_narrative" and "PowerShell" in txt for txt, role in by_substr.items())
    assert any(role == "defensive_boilerplate" and "enforce MFA" in txt for txt, role in by_substr.items())
    assert any(role == "defensive_boilerplate" and "microsoft.com" in txt for txt, role in by_substr.items())
    assert any(role == "threat_narrative" and "shadow copies" in txt for txt, role in by_substr.items())

    # Headerless raw pasted prose MUST stay `threat_narrative`
    raw_doc = load_raw_text("Threat actors dumped LSASS memory via Mimikatz.", doc_id="headerless")
    assert all(s.section_role == "threat_narrative" for s in raw_doc.sentences)

    # IoC scanning remains full-document (benign footnote URL still seen & filtered by Stage 1B)
    raw_iocs = extract_iocs(doc)
    assert any("microsoft.com" in i.value for i in raw_iocs)
    _ver, exc = BenignIoCFilter().filter_iocs(raw_iocs)
    assert any("microsoft.com" in i["value"] for i in exc)


def test_v41_procedure_graph_and_tool_priors(tmp_path: Path) -> None:
    synth = {
        "type": "bundle",
        "id": "bundle--11111111-1111-4111-8111-111111111111",
        "objects": [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--aaaa",
                "name": "OS Credential Dumping",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1003"}],
            },
            {
                "type": "tool",
                "id": "tool--bbbb",
                "name": "Mimikatz",
                "x_mitre_aliases": ["Mimikatz"],
            },
            {
                "type": "tool",
                "id": "tool--cccc",
                "name": "Net",
                "x_mitre_aliases": ["Net", "ping"],
            },
            {
                "type": "relationship",
                "id": "relationship--dddd",
                "relationship_type": "uses",
                "source_ref": "tool--bbbb",
                "target_ref": "attack-pattern--aaaa",
                "description": "Mimikatz dumps plaintext passwords and Kerberos tickets from LSASS memory (Citation: Vendor).",
            },
            {
                "type": "relationship",
                "id": "relationship--eeee",
                "relationship_type": "uses",
                "source_ref": "tool--cccc",
                "target_ref": "attack-pattern--aaaa",
                "description": "Generic tool relationship referencing short ambiguous name.",
            },
        ],
    }
    p = tmp_path / "synth_attack.json"
    p.write_text(json.dumps(synth), encoding="utf-8")
    procs, tool_priors = load_attack_procedure_graph(p, {"T1003"})
    assert "T1003" in procs
    assert any("LSASS memory" in s and "(Citation:" not in s for s in procs["T1003"])
    assert "mimikatz" in tool_priors and "T1003" in tool_priors["mimikatz"]
    # Generic stopwords / short names MUST be excluded
    assert "net" not in tool_priors
    assert "ping" not in tool_priors


def test_v41_attack_bert_cached_verifier() -> None:
    doc = load_advisory_blind(load_advisory(MINI_ADVISORY))
    mapper = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="attack_bert")
    assert mapper.verifier in {"attack_bert", "minilm", "tfidf"}
    ver, _flg = mapper.map_document(doc, top_k=5, threshold=0.45, min_cosine=0.40)
    for t in ver:
        assert t.match_method != "explicit_id"
        assert 0 <= t.start_char < t.end_char <= len(doc.raw_text)


def test_v41_hierarchical_parent_ttp_metrics() -> None:
    assert collapse_to_parent("T1059.001") == "T1059"
    assert collapse_to_parent("T1486") == "T1486"
    m = compute_ttp_metrics({"T1059.001", "T1486"}, {"T1059.003", "T1486"})
    assert m["tp"] == 1 and m["f1"] == 0.5  # Strict sub-technique mismatch
    assert m["parent_tp"] == 2 and m["parent_f1"] == 1.0  # Parent-technique match!


def test_v41_ioc_fp_taxonomy_audit() -> None:
    fps = [
        ("ADV_1", "cve", "CVE-2024-1111"),
        ("ADV_1", "cve", "CVE-2024-2222"),
        ("ADV_1", "sha256", "a" * 64),
        ("ADV_2", "domain", "noisy-blog.example"),
    ]
    tax = audit_ioc_fp_taxonomy(fps, total_ioc_tp=96)
    assert tax["total_strict_fps"] == 4
    assert tax["unlisted_narrative_cves_count"] == 2
    assert tax["unlisted_narrative_hashes_count"] == 1
    assert tax["true_residual_noise_fps_count"] == 1
    assert tax["strict_stix_precision"] == 0.96
    assert tax["effective_noise_only_precision_strict_tp"] == round(96 / 97, 4)
    assert tax["effective_noise_only_precision_incl_narrative"] == round(99 / 100, 4)


def test_v41_executive_scorecard_generation(tmp_path: Path) -> None:
    summary = evaluate_corpus(
        input_dir=FIXTURES_DIR,
        output_dir=tmp_path,
        kb_path=MINI_ATTACK_KB,
        verifier="tfidf",
        ttp_threshold=0.35,
    )
    sc_path = tmp_path / "executive_scorecard.html"
    assert sc_path.exists()
    assert summary["executive_scorecard"] == str(sc_path)
    html = sc_path.read_text(encoding="utf-8")
    assert "CTI-Verify" in html
    assert "Executive SOC Scorecard" in html
    assert "IoC False-Positive Taxonomy Audit" in html
    assert "https://cdn." not in html.lower()  # 100% self-contained offline


# --- CTI-Verify v4.2 Tests ---

def test_v42_openrouter_free_model_allowlist_guard() -> None:
    import pytest

    # All 3 allowlisted NVIDIA $0/M endpoints MUST pass
    for allowed in ALLOWED_FREE_MODELS:
        assert validate_free_model(allowed) == allowed
        validate_request_payload({"model": allowed, "messages": []})

    # Paid models, random router, missing :free, and :online MUST raise ValueError BEFORE any network call
    for forbidden in (
        "openai/gpt-4o",
        "anthropic/claude-3.5-sonnet",
        "openrouter/free",
        "nvidia/nemotron-3.5-lightning",
        "nvidia/nemotron-3.5-lightning:free:online",
        "meta-llama/llama-3-8b-instruct:free",
        "",
    ):
        with pytest.raises(ValueError):
            validate_free_model(forbidden)

    # Paid add-ons / plugins / web search MUST raise ValueError
    for bad_key in ("plugins", "web_search_options", "tools"):
        with pytest.raises(ValueError):
            validate_request_payload({"model": ALLOWED_FREE_MODELS[0], bad_key: [{"id": "web"}]})


def test_v42_blind_precision_margin_and_aggregation() -> None:
    doc = load_advisory_blind(load_advisory(MINI_ADVISORY))
    mapper = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="attack_bert")
    _exp, imp = mapper.score_document_candidates(doc, top_k=3)
    # Aggregation guarantees at most 1 candidate per unique attack_id in attack_bert mode
    if mapper.verifier == "attack_bert":
        tids = [c.attack_id for c in imp]
        assert len(tids) == len(set(tids))
    for c in imp:
        assert 0 <= c.start_char < c.end_char <= len(doc.raw_text)


def test_v42_b2_and_mode_d_offline_anti_hallucination() -> None:
    doc = load_advisory(MINI_ADVISORY)
    mapper = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf")
    kb_ids = set(mapper.by_id.keys())

    # Test B2 offline adapter parsing + STIX error detection + hallucination counting
    def _fake_b2(_prompt: str) -> str:
        return json.dumps({
            "iocs": [{"ioc_type": "ipv4", "value": "45.142.212[.]100"}],
            "ttps": ["T1486", "T9999"],  # T9999 is hallucinated
            "stix_bundle": {"type": "bundle", "id": "bundle--bad-id", "objects": [{"type": "indicator", "pattern": "BAD"}]},
        })

    b2 = run_llm_baseline(doc, adapter_fn=_fake_b2, kb_ids=kb_ids)
    assert b2["status"] == "completed_adapter"
    assert b2["hallucinated_ttp_count"] == 1
    assert b2["schema_error_count"] > 0
    assert b2["evidence_grounding_rate_pct"] == 0.0

    # Test Mode D Hard Anti-Hallucination Guard: reject fake T9999, off-shortlist T1059.001, out-of-bounds sentence_idx
    sent_by_idx = {s.sent_idx: s for s in doc.sentences}
    valid_sent_idx = doc.sentences[0].sent_idx
    from attack_mapper import MappedTTP
    shortlist = {
        "T1486": MappedTTP(
            attack_id="T1486", name="Data Encrypted for Impact", tactic="Impact",
            confidence=0.80, bm25_score=0.5, semantic_score=0.80, verdict="pending",
            match_method="mode_d_shortlist_attack_bert",
            start_char=doc.sentences[0].start_char, end_char=doc.sentences[0].end_char,
            sentence_idx=valid_sent_idx, source_sentence=doc.sentences[0].text, justification="",
        )
    }
    parsed_md = {
        "verified_ttps": [
            {"attack_id": "T1486", "sentence_idx": valid_sent_idx, "reason": "Confirmed encryption."},
            {"attack_id": "T9999", "sentence_idx": valid_sent_idx, "reason": "Hallucinated ID."},
            {"attack_id": "T1059.001", "sentence_idx": valid_sent_idx, "reason": "Not in shortlist."},
            {"attack_id": "T1486", "sentence_idx": 999999, "reason": "Out-of-bounds index."},
        ]
    }
    accepted, rejected = verify_hybrid_llm_selections(parsed_md, shortlist, sent_by_idx, mapper.by_id)
    assert [t.attack_id for t in accepted] == ["T1486"]
    assert rejected == 3
    rate, errs = verify_grounding(doc.raw_text, [], accepted)
    assert rate == 100.0 and errs == []


def _get_free_port() -> int:
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_v42_live_uvicorn_http_smoke() -> None:
    import subprocess, time, httpx

    port = _get_free_port()
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "cti_verify.api:api_app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        base = f"http://127.0.0.1:{port}"
        healthy = False
        with httpx.Client(timeout=20.0) as client:
            for _ in range(40):
                try:
                    r = client.get(f"{base}/api/v1/health")
                    if r.status_code == 200:
                        assert r.json()["version"] == "4.6.0"
                        healthy = True
                        break
                except Exception:
                    time.sleep(0.4)
            assert healthy, "Live uvicorn server failed to respond on /api/v1/health"
            assert client.get(f"{base}/docs").status_code == 200
            ra = client.post(
                f"{base}/api/v1/analyze",
                json={"text": "Actors ran T1486 ransomware via 45.142.212.100 and checked cisa.gov.", "verifier": "tfidf"},
            )
            assert ra.status_code == 200
            rj = ra.json()
            assert rj["kpis"]["stix_schema_errors"] == 0
            assert rj["evidence_grounding_rate_pct"] == 100.0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except Exception:
            proc.kill()


def test_v42_live_streamlit_headless_boot_smoke() -> None:
    import subprocess, time, httpx

    port = _get_free_port()
    proc = subprocess.Popen(
        [
            sys.executable, "-m", "streamlit", "run",
            str(SRC_DIR / "app.py"),
            "--server.headless", "true",
            "--server.address", "127.0.0.1",
            "--server.port", str(port),
            "--browser.gatherUsageStats", "false",
        ],
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        url = f"http://127.0.0.1:{port}"
        ok = False
        with httpx.Client(timeout=20.0) as client:
            for _ in range(50):
                try:
                    r = client.get(url)
                    if r.status_code == 200 and "streamlit" in r.text.lower():
                        ok = True
                        break
                except Exception:
                    time.sleep(0.5)
        assert ok, f"Headless Streamlit failed to return HTTP 200 on {url}"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except Exception:
            proc.kill()


# --- CTI-Verify v4.3 Tests (Zero-Peeking, Full-Context B2, Holdout, FP Audit Sample) ---

def test_v43_automatic_anchor_regime_no_peeking() -> None:
    # Verify resolve_operating_point uses anchor_count ONLY
    assert resolve_operating_point("attack_bert", 3) == (0.82, 0.82, "anchor_complement")
    assert resolve_operating_point("attack_bert", 0) == (0.72, 0.68, "prose_inference")
    assert resolve_operating_point("minilm", 2) == (0.65, 0.65, "anchor_complement")
    assert resolve_operating_point("minilm", 0) == (0.50, 0.48, "prose_inference")
    assert resolve_operating_point("tfidf", 1) == (0.35, 0.25, "anchor_complement")
    assert resolve_operating_point("tfidf", 0) == (0.32, 0.22, "prose_inference")

    mapper = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf")
    # Same text under two completely different source_paths (NO #blind vs #blind) -> identical output & regime
    txt_no_anchor = "Threat actors deployed ransomware to encrypt network files and deleted volume shadow copies."
    d1 = load_raw_text(txt_no_anchor, doc_id="a", source_path="prod/vendor_blog.txt")
    d2 = load_raw_text(txt_no_anchor, doc_id="a", source_path="eval/advisory.txt#blind")
    v1, _ = mapper.map_document(d1)
    r1 = mapper.last_regime
    v2, _ = mapper.map_document(d2)
    r2 = mapper.last_regime
    assert r1 == "prose_inference" and r2 == "prose_inference"
    assert [t.attack_id for t in v1] == [t.attack_id for t in v2]

    d_anchor = load_raw_text("Threat actors executed ransomware (T1486) on servers.", doc_id="b", source_path="prod/adv.txt")
    mapper.map_document(d_anchor)
    assert mapper.last_regime == "anchor_complement"


def test_v43_b2_full_context_offline() -> None:
    # Create a >20k-char document with a marker placed PAST the 16k truncation cutoff
    filler = "Normal network monitoring observed routine traffic across workstations. " * 300  # >21k chars
    full_text = filler + "\nMalicious host contacted 45.142.212.100 and deployed T1486 ransomware."
    assert len(full_text) > 19000
    doc = load_raw_text(full_text, doc_id="long_doc")
    seen_prompt = {}

    def _adapter(prompt: str) -> str:
        seen_prompt["text"] = prompt
        return json.dumps({
            "iocs": [{"ioc_type": "ipv4", "value": "45.142.212.100"}],
            "ttps": ["T1486"],
            "stix_bundle": {"type": "bundle", "id": "bundle--bad", "objects": [{"type": "indicator", "pattern": "BAD"}]},
        })

    res = run_llm_baseline(doc, adapter_fn=_adapter, max_chars=120000, max_tokens=4096)
    assert res["name"] == "B2_ZeroShot_Nemotron_FullContext"
    assert "45.142.212.100" in seen_prompt["text"]  # Proves ZERO 16k truncation!
    assert res["chars_sent"] == len(full_text)
    assert res["schema_error_count"] > 0


def test_v43_holdout_evaluation_runner(tmp_path: Path) -> None:
    nc_dir = tmp_path / "non_cisa"
    nc_dir.mkdir()
    (nc_dir / "UK_NCSC_TEST.txt").write_text(
        "Overview\nState-sponsored actors exploited CVE-2024-3400 and contacted 45.142.212.100.\n"
        "Mitigations\nApply vendor patches and review logs at https://www.microsoft.com/en-us/security.\n",
        encoding="utf-8",
    )
    (nc_dir / "manifest.json").write_text(
        json.dumps([{"id": "UK_NCSC_TEST", "agency": "UK NCSC", "txt": "UK_NCSC_TEST.txt"}]),
        encoding="utf-8",
    )
    hs = evaluate_holdout(
        holdout_cisa_dir=FIXTURES_DIR,
        holdout_non_cisa_dir=nc_dir,
        output_dir=tmp_path / "out",
        kb_path=MINI_ATTACK_KB,
        run_llm=False,
    )
    assert (tmp_path / "out" / "holdout_evaluation.json").exists()
    assert hs["frozen_engine"] is True
    assert hs["cisa_holdout_count"] >= 1
    assert hs["compiler_gates_cisa_holdout"]["stix_ok"] == hs["cisa_holdout_count"]
    assert hs["compiler_gates_cisa_holdout"]["yara_x_ok"] == hs["cisa_holdout_count"]
    assert hs["compiler_gates_cisa_holdout"]["sigma_ok"] == hs["cisa_holdout_count"]
    assert len(hs["non_cisa_holdout"]) == 1
    assert hs["non_cisa_holdout"][0]["all_gates_ok"] is True
    assert hs["non_cisa_holdout"][0]["grounding_pct"] == 100.0


def test_v43_fp_taxonomy_audit_sample_csv(tmp_path: Path) -> None:
    import csv
    recs = []
    for i in range(15):
        recs.append({"doc_id": f"D{i}", "ioc_type": "cve", "value": f"CVE-2024-{1000+i}", "source_sentence": f"Ref CVE-2024-{1000+i}."})
        recs.append({"doc_id": f"D{i}", "ioc_type": "sha256", "value": f"{i:064x}", "source_sentence": f"Hash {i}."})
        recs.append({"doc_id": f"D{i}", "ioc_type": "domain", "value": f"noise-{i}.example", "source_sentence": f"Visited noise-{i}.example."})
    out_csv = export_fp_taxonomy_audit_sample(recs, tmp_path / "fp_sample.csv", per_category=10, seed=42)
    assert out_csv.exists()
    with out_csv.open("r", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert list(rows[0].keys()) == ["doc_id", "value", "ioc_type", "category", "source_sentence"]
    assert len(rows) == 30
    assert sum(1 for r in rows if r["category"] == "unlisted_narrative_cve") == 10
    assert sum(1 for r in rows if r["category"] == "unlisted_narrative_hash") == 10
    assert sum(1 for r in rows if r["category"] == "true_residual_noise_fp") == 10


# --- CTI-Verify v4.4 Tests (Dark SOC Web Console, Read-Only APIs, Full-Bleed Offline HTML) ---

def test_v44_web_console_root_and_offline_vendor_assets() -> None:
    from fastapi.testclient import TestClient
    from api import api_app

    client = TestClient(api_app)
    r = client.get("/")
    assert r.status_code == 200
    assert "CTI-Verify" in r.text
    assert "/static/vendor/vis-network.min.js" in r.text
    assert "/static/styles.css" in r.text
    assert "/static/app.js" in r.text
    assert "https://cdn." not in r.text.lower()
    assert "unpkg.com" not in r.text.lower()
    assert "cdnjs." not in r.text.lower()

    # Every static asset served locally with 200 OK
    assert client.get("/static/styles.css").status_code == 200
    assert client.get("/static/app.js").status_code == 200
    vj = client.get("/static/vendor/vis-network.min.js")
    assert vj.status_code == 200 and len(vj.content) > 100_000
    # Swagger docs untouched
    assert client.get("/docs").status_code == 200


def test_v44_api_advisories_and_case_pack() -> None:
    import io, zipfile
    from fastapi.testclient import TestClient
    from api import api_app

    client = TestClient(api_app)
    r = client.get("/api/v1/advisories")
    assert r.status_code == 200
    body = r.json()
    assert body["counts"]["dev"] == 17
    assert body["counts"]["holdout_cisa"] == 6
    assert body["counts"]["holdout_non_cisa"] == 3
    assert body["total"] == 26

    # Fetch structured analysis payload
    ra = client.get("/api/v1/advisories/AA24-109A_akira?verifier=tfidf")
    assert ra.status_code == 200
    aj = ra.json()
    assert aj["doc_id"] == "AA24-109A_akira"
    assert aj["evidence_grounding_rate_pct"] == 100.0
    assert aj["kpis"]["stix_schema_errors"] == 0
    assert aj["yara_x_compiled"] is True
    assert aj["sigma_compiled"] is True
    assert aj["regime_selected"] in {"anchor_complement", "prose_inference"}
    assert "graph_data" in aj and len(aj["graph_data"]["nodes"]) > 0
    assert "highlighted_html" in aj and "raw_text" in aj
    assert "b1_diff" in aj and "sigma_yaml" in aj and "yara_text" in aj

    # Stream downloadable .zip Case Pack
    rz = client.get("/api/v1/advisories/AA24-109A_akira/case-pack?verifier=tfidf")
    assert rz.status_code == 200
    assert "application/zip" in rz.headers.get("content-type", "")
    with zipfile.ZipFile(io.BytesIO(rz.content)) as zf:
        names = zf.namelist()
        assert any(n.endswith("_stix21.json") for n in names)
        assert any(n.endswith("_graph.html") for n in names)
        assert any(n.endswith(".spl") for n in names)


def test_v44_api_benchmarks_endpoint() -> None:
    from fastapi.testclient import TestClient
    from api import api_app

    client = TestClient(api_app)
    r = client.get("/api/v1/benchmarks")
    assert r.status_code == 200
    bj = r.json()
    assert bj["evaluation"] is not None
    assert bj["holdout"] is not None
    assert bj["stress_test"] is not None
    assert bj["correlation"] is not None
    assert "graph_data" in bj["correlation"] and len(bj["correlation"]["graph_data"]["nodes"]) > 0
    assert len(bj["fp_taxonomy_sample"]) == 30


def test_v44_standalone_graph_fullbleed_dark_no_pyvis_buttons(tmp_path: Path) -> None:
    doc = load_advisory(MINI_ADVISORY)
    flt = BenignIoCFilter()
    mapper = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf")
    verified_iocs, _ = flt.filter_iocs(extract_iocs(doc))
    verified_ttps, _ = mapper.map_document(doc, threshold=0.35)
    graph = build_stix_graph(doc.doc_id, verified_iocs, verified_ttps)
    out = tmp_path / "dark_graph.html"
    html = export_pyvis_graph(graph, output_path=out, title="Test Dark Graph")
    assert out.exists()
    assert "100vw" in html and "100vh" in html
    assert "#070D19" in html
    assert "overflow: hidden" in html
    assert "navigationButtons: false" in html
    import re as _re
    # Strip inlined vis-network.min.js payload before checking rendered HTML DOM/CSS
    html_no_js = _re.sub(r"<script>.*?</script>", "", html, flags=_re.DOTALL)
    assert "vis-navigation" not in html_no_js  # Zero pale-green default PyVis button wrappers!
    assert "mynetwork" not in html_no_js  # Zero default PyVis card wrapper!
    assert "cdn.jsdelivr.net" not in html.lower()
    assert "unpkg.com" not in html.lower()
    assert "insp-body" in html_no_js  # Slide-out right inspector drawer present


def test_v44_standalone_report_dark_obsidian_theme(tmp_path: Path) -> None:
    doc = load_advisory(MINI_ADVISORY)
    flt = BenignIoCFilter()
    mapper = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf")
    verified_iocs, excluded_iocs = flt.filter_iocs(extract_iocs(doc))
    verified_ttps, flagged_ttps = mapper.map_document(doc, threshold=0.35)
    out = tmp_path / "dark_report.html"
    html, rate, errs = render_html_report(
        doc=doc,
        verified_iocs=verified_iocs,
        excluded_iocs=excluded_iocs,
        verified_ttps=verified_ttps,
        flagged_ttps=flagged_ttps,
        schema_error_count=0,
        runtime_seconds=0.12,
        output_path=out,
    )
    assert rate == 100.0 and errs == []
    assert "#070D19" in html and "#0F172A" in html and "#14B8A6" in html
    assert "hl-ioc" in html and "hl-ttp" in html and "hl-benign" in html
    assert "toggleHighlight" in html and "updateReviewVisibility" in html
    assert "https://cdn." not in html.lower()


# --- CTI-Verify v4.5 Tests (Privacy Vault, Paste Case Pack, Stress Decoys, Stamps) ---

def test_v45_health_privacy_boolean_and_allowlist_no_secret_leak() -> None:
    from fastapi.testclient import TestClient
    from api import api_app
    from openrouter_client import ALLOWED_FREE_MODELS

    client = TestClient(api_app)
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    body = r.json()
    raw_txt = r.text
    assert body["version"] == "4.6.0"
    assert isinstance(body["openrouter_key_configured"], bool)
    assert body["allowed_free_models"] == list(ALLOWED_FREE_MODELS)
    assert body["paid_models_blocked"] is True
    assert "sk-or-" not in raw_txt.lower()


def test_v45_post_analyze_case_pack_for_paste_mode() -> None:
    import io, zipfile
    from fastapi.testclient import TestClient
    from api import api_app

    client = TestClient(api_app)
    sample_text = (
        "During an intrusion, actors exploited CVE-2024-3400, contacted 45.142.212[.]100, "
        "and cited https://www.microsoft.com/en-us/security for guidance. Technique [T1190]."
    )
    # Verify blind-mode redaction char counts on POST /api/v1/analyze
    ra = client.post(
        "/api/v1/analyze",
        json={"doc_id": "paste_test_blind", "text": sample_text, "verifier": "tfidf", "blind_mode": True},
    )
    assert ra.status_code == 200
    aj = ra.json()
    assert aj["original_char_count"] == len(sample_text)
    assert aj["redacted_char_count"] > 0
    assert aj["regime_selected"] == "prose_inference"

    # Verify streaming .zip Case Pack for Paste mode
    rz = client.post(
        "/api/v1/analyze/case-pack",
        json={"doc_id": "paste_pack_test", "text": sample_text, "verifier": "tfidf", "blind_mode": False},
    )
    assert rz.status_code == 200
    assert "application/zip" in rz.headers.get("content-type", "")
    assert "attachment" in rz.headers.get("content-disposition", "")
    with zipfile.ZipFile(io.BytesIO(rz.content)) as zf:
        names = zf.namelist()
        assert any(n.endswith("_stix21.json") for n in names)
        assert any(n.endswith(".spl") for n in names)
        assert any(n.endswith(".yar") for n in names)
        assert any(n.endswith("_graph.html") for n in names)
        assert any(n.endswith("_report.html") for n in names)


def test_v45_benchmarks_stress_decoys_and_correlation_meta() -> None:
    from fastapi.testclient import TestClient
    from api import api_app

    client = TestClient(api_app)
    r = client.get("/api/v1/benchmarks")
    assert r.status_code == 200
    bj = r.json()
    decoys = bj["stress_test_decoys"]
    assert len(decoys["ioc_decoys"]) == 12
    assert len(decoys["malformed_stix"]) == 3
    assert bj["correlation_meta"]["graph_top_ttp_cap"] == 25
    assert bj["correlation_meta"]["verifier_source"] == "attack_bert"


def test_v45_console_ui_transparency_and_v45_exporter_stamps() -> None:
    from fastapi.testclient import TestClient
    from api import api_app

    client = TestClient(api_app)
    r = client.get("/")
    assert r.status_code == 200
    html = r.text
    for marker in ("settings-modal", "engine-modal", "blind-banner", "Needs Review", "mode-d-egress", "Execution &amp; Policy", "Outbound Endpoint Policy"):
        assert marker in html, f"Missing v4.5 UI marker: {marker}"
    assert "https://cdn." not in html.lower()
    assert "unpkg.com" not in html.lower()

    # Exporter stamps updated cleanly to v4.5
    doc = load_advisory(MINI_ADVISORY)
    verified_iocs, _ = BenignIoCFilter().filter_iocs(extract_iocs(doc))
    verified_ttps, _ = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf").map_document(doc, threshold=0.35)
    sigma_txt = export_sigma_rule(doc.doc_id, verified_iocs, verified_ttps)
    yara_txt = export_yara_rule(doc.doc_id, verified_iocs, verified_ttps)
    misp_obj = export_misp_event(doc.doc_id, verified_iocs, verified_ttps)
    nav_obj = export_attack_navigator_layer(doc.doc_id, verified_ttps)
    assert "CTI-Verify v4.5" in sigma_txt
    assert "CTI-Verify v4.5" in yara_txt
    assert "CTI-Verify v4.5" in misp_obj["Event"]["info"]
    assert "CTI-Verify v4.5" in nav_obj["name"]


# --- CTI-Verify v4.5 Final Hardening Tests (XSS, Upload Validation, 0/795-IoC, Live Physics) ---

def test_v45_xss_payload_sanitized_and_inert_c2_links(tmp_path: Path) -> None:
    from fastapi.testclient import TestClient
    from api import api_app

    xss_text = (
        '<script>window.__xss=1</script>'
        '<img src=x onerror="window.__xss=2"> '
        'Beacon reached http://evil-c2.example/drop.exe from 45.142.212.100.'
    )
    client = TestClient(api_app)
    r = client.post("/api/v1/analyze", json={"doc_id": "xss_check", "text": xss_text, "verifier": "tfidf"})
    assert r.status_code == 200
    body = r.json()
    hl = body["highlighted_html"]
    assert "<script" not in hl.lower()
    assert "<img" not in hl.lower()
    assert "&lt;script&gt;" in hl.lower()
    assert "&lt;img src=x onerror=&quot;" in hl.lower()
    assert '<a href="http://evil-c2' not in hl.lower()

    doc = load_raw_text(xss_text, doc_id="xss_check")
    vi, ei = BenignIoCFilter().filter_iocs(extract_iocs(doc))
    vt, ft = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf").map_document(doc, threshold=0.35)
    html, rate, errs = render_html_report(
        doc=doc,
        verified_iocs=vi,
        excluded_iocs=ei,
        verified_ttps=vt,
        flagged_ttps=ft,
        schema_error_count=0,
        runtime_seconds=0.05,
        output_path=tmp_path / "xss_report.html",
    )
    assert rate == 100.0 and errs == []
    assert "<script>window.__xss" not in html.lower()
    assert '<img src=x onerror=' not in html.lower()
    assert '<a href="http://evil-c2' not in html.lower()


def test_v45_invalid_upload_extension_returns_400() -> None:
    import io
    from fastapi.testclient import TestClient
    from api import api_app

    client = TestClient(api_app)
    r_png = client.post(
        "/api/v1/analyze/file",
        files={"file": ("fake.png", io.BytesIO(b"\x89PNG\r\n\x1a\n"), "image/png")},
        data={"verifier": "tfidf"},
    )
    assert r_png.status_code == 400
    assert "unsupported file format" in r_png.json()["detail"].lower()

    r_empty = client.post(
        "/api/v1/analyze",
        json={"doc_id": "empty_doc", "text": "   \n\t  ", "verifier": "tfidf"},
    )
    assert r_empty.status_code == 400
    assert "empty" in r_empty.json()["detail"].lower()


def test_v45_zero_ioc_and_dense_ioc_graph_cap_stability() -> None:
    from fastapi.testclient import TestClient
    import networkx as nx
    from api import api_app
    from exporters import graph_to_vis_json

    client = TestClient(api_app)
    r0 = client.post("/api/v1/analyze", json={"doc_id": "zero_ioc", "text": "No threats observed.", "verifier": "tfidf"})
    assert r0.status_code == 200
    j0 = r0.json()
    assert j0["kpis"]["verified_iocs"] == 0
    assert j0["evidence_grounding_rate_pct"] == 100.0
    assert j0["yara_x_compiled"] is True
    assert j0["sigma_compiled"] is True

    # Synthetic 150-IoC graph capped smoothly to 120 for 60fps rendering
    g = nx.DiGraph()
    g.add_node("report::dense", label="dense", node_type="report", shape="box", meta={"title": "dense"})
    for idx in range(150):
        val = f"{idx:064x}"
        nid = f"ioc::sha256::{val}"
        g.add_node(nid, label=val[:12], node_type="ioc", shape="dot", meta={"title": val, "value": val})
        g.add_edge("report::dense", nid, title="references")
    vis = graph_to_vis_json(g, max_ioc_nodes=120)
    assert vis["display_cap"]["capped"] is True
    assert vis["display_cap"]["shown_iocs"] == 120
    assert vis["display_cap"]["total_iocs"] == 150
    assert len(vis["nodes"]) == 121  # 1 report + 120 IoCs


def test_v45_standalone_graph_live_physics_default_and_reduced_motion(tmp_path: Path) -> None:
    doc = load_advisory(MINI_ADVISORY)
    vi, _ = BenignIoCFilter().filter_iocs(extract_iocs(doc))
    vt, _ = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf").map_document(doc, threshold=0.35)
    graph = build_stix_graph(doc.doc_id, vi, vt)
    html = export_pyvis_graph(graph, output_path=tmp_path / "live_graph.html", title="Live Physics Test")
    assert '"barnesHut"' in html
    assert "prefers-reduced-motion: reduce" in html
    assert "physicsEnabled = !prefersReduced" in html
    assert "window.__ctiGraph" in html
    assert 'aria-pressed="true"' in html


def test_v45_desktop_app_launcher_and_port_fallback(tmp_path: Path) -> None:
    import socket
    from unittest.mock import patch
    from typer.testing import CliRunner
    import cli as cli_mod

    # 1. Port fallback when preferred port is occupied
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        busy_port = int(s.getsockname()[1])
        fallback_port = cli_mod._find_available_port("127.0.0.1", busy_port)
        assert fallback_port != busy_port
        assert fallback_port > 0

    # 2. CLI help exposes `cti-verify app` options cleanly
    runner = CliRunner()
    res = runner.invoke(cli_mod.app, ["app", "--help"])
    assert res.exit_code == 0
    for flag in ("--host", "--port", "--width", "--height"):
        assert flag in res.output

    # 3. Optional pywebview import check
    import webview  # type: ignore[import-untyped]
    assert hasattr(webview, "create_window")

    # 4. Frameless --app browser fallback passes --app= without opening a real window
    fake_exe = tmp_path / "msedge.exe"
    fake_exe.write_bytes(b"")
    with patch("shutil.which", return_value=str(fake_exe)), patch("subprocess.Popen") as mock_popen:
        ok = cli_mod._launch_frameless_browser_fallback("http://127.0.0.1:8000/", width=1440, height=900)
        assert ok is True
        mock_popen.assert_called_once()
        cmd = mock_popen.call_args[0][0]
        assert "--app=http://127.0.0.1:8000/" in cmd
        assert "--window-size=1440,900" in cmd

    # 5. Anti-orbit / anti-clump physics parameters baked into standalone graph exports
    doc = load_advisory(MINI_ADVISORY)
    vi, _ = BenignIoCFilter().filter_iocs(extract_iocs(doc))
    vt, _ = AttackMapper(kb_path=MINI_ATTACK_KB, verifier="tfidf").map_document(doc, threshold=0.35)
    html = export_pyvis_graph(build_stix_graph(doc.doc_id, vi, vt), output_path=tmp_path / "anticlump.html", title="Anti-Orbit Test")
    assert "avoidOverlap: 0.60" in html
    assert "damping: 0.50" in html
    assert "minVelocity: 1.4" in html
    assert "maxVelocity: 20" in html

    # 6. Background-thread uvicorn + proxy-bypass _wait_for_server_health responds <5s
    import threading, time, uvicorn
    from api import api_app as fastapi_app

    free_port = cli_mod._find_available_port("127.0.0.1", 0)
    url = f"http://127.0.0.1:{free_port}/"
    cfg = uvicorn.Config(fastapi_app, host="127.0.0.1", port=free_port, log_level="warning")
    srv = uvicorn.Server(cfg)
    srv.install_signal_handlers = lambda: None  # type: ignore[method-assign]
    errs: list[BaseException] = []
    t0 = time.perf_counter()
    th = threading.Thread(target=lambda: srv.run(), daemon=True)
    th.start()
    try:
        assert cli_mod._wait_for_server_health(url, timeout=5.0, thread_errors=errs) is True
        elapsed = time.perf_counter() - t0
        assert elapsed < 5.0, f"Startup too slow: {elapsed:.2f}s"
    finally:
        srv.should_exit = True
        th.join(timeout=5.0)

    # 7. Windowless pythonw.exe stdio redirection & uvicorn log_config=None compatibility
    orig_out, orig_err, orig_console = sys.stdout, sys.stderr, cli_mod.console
    try:
        sys.stdout = None  # type: ignore[assignment]
        sys.stderr = None  # type: ignore[assignment]
        log_path = cli_mod._ensure_stdio_for_windowless()
        assert sys.stdout is not None and sys.stderr is not None
        assert log_path is None or log_path.name == "cti_verify_desktop.log"
        cli_mod.console.print("windowless stdio ok")
        wc = uvicorn.Config(fastapi_app, host="127.0.0.1", port=0, log_level="warning", log_config=None)
        assert wc.log_config is None
    finally:
        sys.stdout = orig_out
        sys.stderr = orig_err
        cli_mod.console = orig_console


def test_v45_three_themes_living_graph_and_aabb_hooks() -> None:
    from fastapi.testclient import TestClient
    from api import api_app

    client = TestClient(api_app)
    html = client.get("/").text
    assert "theme-switcher" in html
    assert "cti_verify_theme" in html
    assert "graph-telemetry-overlay" in html
    for choice in ("obsidian", "paper", "noir"):
        assert f'data-theme-choice="{choice}"' in html

    css = client.get("/static/styles.css").text
    assert 'html[data-theme="paper"]' in css
    assert "#F6F7F9" in css and "#FFFFFF" in css and "#090D16" in css
    assert 'html[data-theme="noir"]' in css
    assert "#000000" in css and "#0A0A0A" in css and "#FAFAFA" in css
    assert ".graph-telemetry-overlay" in css
    assert "grid-template-columns: auto minmax(0, 1fr) auto" in css

    js = client.get("/static/app.js").text
    for hook in (
        "themePalette",
        "formatCorrelationLabel",
        "hoverNode",
        "applyHoverSpotlight",
        "retheme",
        "forceAtlas2Based",
        "gravitationalConstant: -95",
        "centralGravity: 0.012",
        "springLength: 145",
        "springConstant: 0.06",
        "damping: 0.42",
        "avoidOverlap: 0.85",
        "network.setOptions({ physics: { enabled: !paused } })",
        "data-stress-toggle",
        "canvasToDOM",
        "startOverlayLoop",
    ):
        assert hook in js, f"Missing v4.5 hook: {hook}"
    for removed in (
        "finalizeHandoff",
        "handedOffToAmbient",
        "startAmbientLoop",
        "setNodePosDirect",
        "resolveOverlapsAABB",
        "draggingNodeIds",
    ):
        assert removed not in js, f"Removed fake-ambient symbol still present: {removed}"


# --- CTI-Verify v4.6 Platform Tests (Workspace, Triage, Allowlist, Plugins, Providers, KB) ---

def test_v46_workspace_crud_and_live_correlation(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "ws_test.db"
    monkeypatch.setenv("CTI_VERIFY_WORKSPACE_DB", str(db_file))
    client = TestClient(api_app)

    synth_text = (
        "Live threat note: actors exploited CVE-2023-3519 and deployed PowerShell [T1059.001] "
        "via public-facing application [T1190], contacting 45.142.212.100."
    )
    ra = client.post("/api/v1/analyze", json={"doc_id": "v46_live_case", "text": synth_text, "verifier": "tfidf"})
    assert ra.status_code == 200
    payload = ra.json()

    rs = client.post(
        "/api/v1/workspace/cases",
        json={
            "doc_id": payload["doc_id"],
            "title": "Synthetic Live Case",
            "source_type": "paste",
            "tags": ["qa", "live"],
            "raw_text": synth_text,
            "result": payload,
        },
    )
    assert rs.status_code == 200
    saved = rs.json()
    cid = saved["case_id"]
    assert saved["tags"] == ["qa", "live"]

    rl = client.get("/api/v1/workspace/cases")
    assert rl.status_code == 200
    assert any(c["case_id"] == cid for c in rl.json()["cases"])

    rg = client.get(f"/api/v1/workspace/cases/{cid}")
    assert rg.status_code == 200
    assert rg.json()["doc_id"] == "v46_live_case"

    # Verify triage overrides apply dynamically when re-reading a saved Workspace case
    rt_ws = client.post(
        "/api/v1/workspace/triage",
        json={"doc_id": "v46_live_case", "entity_type": "ioc", "entity_key": "ipv4::45.142.212.100", "status": "suppressed", "note": "QA WS override"},
    )
    assert rt_ws.status_code == 200
    rg2 = client.get(f"/api/v1/workspace/cases/{cid}")
    assert rg2.status_code == 200
    ws_res = rg2.json()["result"]
    assert "45.142.212.100" not in {i["value"] for i in ws_res["verified_iocs"]}
    assert "45.142.212.100" not in ws_res["sigma_yaml"]
    assert ws_res["triage_summary"]["active"] is True

    rc_corpus = client.get("/api/v1/correlation?scope=corpus")
    assert rc_corpus.status_code == 200
    assert rc_corpus.json()["scope"] == "corpus"

    rc_live = client.get("/api/v1/correlation?scope=live")
    assert rc_live.status_code == 200
    live = rc_live.json()
    assert live["scope"] == "live"
    assert live["workspace_case_count"] == 1
    assert any(n["id"] == "adv::v46_live_case" for n in live["graph_data"]["nodes"])
    cve_entry = next((c for c in live["shared_cves"] if c["cve"] == "CVE-2023-3519"), None)
    assert cve_entry is not None and "v46_live_case" in cve_entry["advisories"]

    rd = client.delete(f"/api/v1/workspace/cases/{cid}")
    assert rd.status_code == 200 and rd.json()["deleted"] is True
    assert client.get(f"/api/v1/workspace/cases/{cid}").status_code == 404


def test_v46_triage_overrides_and_org_allowlist_downstream_exclusion(tmp_path: Path, monkeypatch) -> None:
    import io, zipfile
    db_file = tmp_path / "triage_test.db"
    monkeypatch.setenv("CTI_VERIFY_WORKSPACE_DB", str(db_file))
    client = TestClient(api_app)

    text = (
        "Adversary contacted 45.142.212.100, 198.51.100.42, and beacon.corp-internal.org. "
        "Exploited [T1190] for initial access."
    )
    # 1. Baseline analyze contains all indicators
    r0 = client.post("/api/v1/analyze", json={"doc_id": "tri_doc", "text": text, "verifier": "tfidf"})
    assert r0.status_code == 200
    iocs0 = {i["value"] for i in r0.json()["verified_iocs"]}
    assert "45.142.212.100" in iocs0

    # 2. Suppress 45.142.212.100 via analyst triage override + add note
    rt = client.post(
        "/api/v1/workspace/triage",
        json={
            "doc_id": "tri_doc",
            "entity_type": "ioc",
            "entity_key": "ipv4::45.142.212.100",
            "status": "suppressed",
            "note": "Verified benign scanner",
        },
    )
    assert rt.status_code == 200
    assert client.get("/api/v1/workspace/triage/tri_doc").json()["overrides"][0]["note"] == "Verified benign scanner"

    # 3. Add corp-internal.org to Org Allowlist
    ra = client.post(
        "/api/v1/workspace/allowlist",
        json={"value": "corp-internal.org", "kind": "domain", "reason": "Company internal domain"},
    )
    assert ra.status_code == 200
    allow_id = ra.json()["id"]

    # 4. Re-analyze -> both must be suppressed from active IoCs, View 3 rules, and Case Pack .zip
    r1 = client.post("/api/v1/analyze", json={"doc_id": "tri_doc", "text": text, "verifier": "tfidf"})
    assert r1.status_code == 200
    j1 = r1.json()
    active_vals = {i["value"] for i in j1["verified_iocs"]}
    assert "45.142.212.100" not in active_vals
    assert "beacon.corp-internal.org" not in active_vals
    assert "45.142.212.100" not in j1["sigma_yaml"]
    assert "corp-internal.org" not in j1["sigma_yaml"]
    assert "45.142.212.100" not in j1["yara_text"]
    assert j1["triage_summary"]["active"] is True
    assert j1["triage_summary"]["suppressed_count"] >= 1
    assert any(x.get("suppressed_by") == "org_allowlist" for x in j1["excluded_iocs"])

    rz = client.post("/api/v1/analyze/case-pack", json={"doc_id": "tri_doc", "text": text, "verifier": "tfidf"})
    assert rz.status_code == 200
    with zipfile.ZipFile(io.BytesIO(rz.content)) as zf:
        names = zf.namelist()
        sigma_content = zf.read("tri_doc_sigma.yml").decode("utf-8")
        assert "45.142.212.100" not in sigma_content
        assert any(n.startswith("plugins/") and n.endswith(".kql") for n in names)
        assert any(n.startswith("plugins/") and n.endswith(".yaral") for n in names)

    # 5. Cleanup allowlist entry
    assert client.delete(f"/api/v1/workspace/allowlist/{allow_id}").status_code == 200


def test_v46_triage_promote_needs_review_to_active_ttps(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "promote_test.db"
    monkeypatch.setenv("CTI_VERIFY_WORKSPACE_DB", str(db_file))
    client = TestClient(api_app)

    r0 = client.get("/api/v1/advisories/AA24-109A_akira?verifier=tfidf")
    assert r0.status_code == 200
    flagged = r0.json()["flagged_ttps"]
    assert len(flagged) >= 1
    cand_id = flagged[0]["attack_id"]

    rt = client.post(
        "/api/v1/workspace/triage",
        json={"doc_id": "AA24-109A_akira", "entity_type": "ttp", "entity_key": cand_id, "status": "approved", "note": "Confirmed by SOC"},
    )
    assert rt.status_code == 200

    r1 = client.get("/api/v1/advisories/AA24-109A_akira?verifier=tfidf")
    assert r1.status_code == 200
    active_ids = {t["attack_id"] for t in r1.json()["verified_ttps"]}
    assert cand_id in active_ids
    assert r1.json()["triage_summary"]["approved_count"] >= 1


def test_v46_plugins_discovery_exports_toggle_and_fault_isolation(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "plugins_test.db"
    monkeypatch.setenv("CTI_VERIFY_WORKSPACE_DB", str(db_file))
    from plugins import PluginManager

    client = TestClient(api_app)
    rp = client.get("/api/v1/plugins")
    assert rp.status_code == 200
    pids = {p["plugin_id"] for p in rp.json()["plugins"]}
    assert {"sentinel_kql", "chronicle_yaral", "soar_webhook"}.issubset(pids)

    # Verify exporter outputs in analyze payload
    ra = client.post(
        "/api/v1/analyze",
        json={"doc_id": "plug_doc", "text": "Host hit 45.142.212.100 and evil-c2.example [T1059.001].", "verifier": "tfidf"},
    )
    assert ra.status_code == 200
    px_map = {p["plugin_id"]: p for p in ra.json()["plugin_exports"]}
    assert "DeviceNetworkEvents" in px_map["sentinel_kql"]["content"]
    assert "45.142.212.100" in px_map["sentinel_kql"]["content"]
    assert "events:" in px_map["chronicle_yaral"]["content"]
    assert "cti-verify.soar.alert.v1" in px_map["soar_webhook"]["content"]

    # Toggle sentinel_kql off -> disappears from plugin_exports
    rt = client.post("/api/v1/plugins/sentinel_kql/toggle", json={"enabled": False})
    assert rt.status_code == 200 and rt.json()["enabled"] is False
    ra2 = client.post(
        "/api/v1/analyze",
        json={"doc_id": "plug_doc", "text": "Host hit 45.142.212.100 [T1059.001].", "verifier": "tfidf"},
    )
    assert "sentinel_kql" not in {p["plugin_id"] for p in ra2.json()["plugin_exports"]}
    client.post("/api/v1/plugins/sentinel_kql/toggle", json={"enabled": True})

    # Fault isolation: broken dropped-in plugin never crashes manager
    bad_dir = tmp_path / "bad_plugins"
    bad_dir.mkdir()
    (bad_dir / "broken_import.py").write_text("raise RuntimeError('boom import')\n", encoding="utf-8")
    (bad_dir / "broken_run.py").write_text(
        "from plugins import CTIPlugin\n"
        "class BadRun(CTIPlugin):\n"
        "    plugin_id = 'bad_run'\n"
        "    name = 'Bad Run'\n"
        "    kind = 'exporter'\n"
        "    def run(self, context):\n"
        "        raise ValueError('boom runtime')\n",
        encoding="utf-8",
    )
    mgr = PluginManager(plugins_dir=bad_dir)
    listed = {p["plugin_id"]: p for p in mgr.list_plugins()}
    assert listed["broken_import"]["error"] is not None
    outs = mgr.run_exporters({"doc_id": "x", "verified_iocs": [], "verified_ttps": []})
    assert len(outs) == 1 and outs[0]["error"] is not None and "boom runtime" in outs[0]["error"]


def test_v46_providers_validation_local_probe_kb_and_cli() -> None:
    import pytest
    from providers import probe_local_providers, validate_provider_config

    url, model = validate_provider_config("http://127.0.0.1:11434/v1", "llama3.2")
    assert url == "http://127.0.0.1:11434/v1/chat/completions"
    assert model == "llama3.2"

    url2, _ = validate_provider_config("http://localhost:1234", "qwen2.5")
    assert url2 == "http://localhost:1234/v1/chat/completions"

    with pytest.raises(ValueError):
        validate_provider_config("ftp://invalid", "m")
    with pytest.raises(ValueError):
        validate_provider_config("http://127.0.0.1:11434/v1", "")

    probed = probe_local_providers(timeout=0.2)
    assert "ollama" in probed and "lmstudio" in probed
    assert isinstance(probed["ollama"]["available"], bool)

    client = TestClient(api_app)
    r_lm = client.get("/api/v1/providers/local-models")
    assert r_lm.status_code == 200
    r_kb = client.get("/api/v1/kb/status")
    assert r_kb.status_code == 200
    kb_ids = {i["id"] for i in r_kb.json()["items"]}
    assert {"mitre_attack", "misp_warninglists", "lolrmm_catalog"}.issubset(kb_ids)

    runner = CliRunner()
    rp = runner.invoke(cli_app, ["plugins", "list"])
    assert rp.exit_code == 0 and "sentinel_kql" in rp.output
    rk = runner.invoke(cli_app, ["kb", "status"])
    assert rk.exit_code == 0 and "MITRE ATT&CK" in rk.output


def test_v46_ui_markers_and_three_theme_preservation() -> None:
    client = TestClient(api_app)
    html = client.get("/").text
    for marker in (
        "btn-save-workspace",
        "cc-scope-corpus",
        "cc-scope-live",
        "triage-note-bar",
        "override-banner-evidence",
        "override-banner-rules",
        'data-mtab="plugins"',
        'data-mtab="allowlist"',
        'data-mtab="kb"',
        "btn-detect-local-llms",
        "soar-push-bar",
    ):
        assert marker in html, f"Missing v4.6 UI marker: {marker}"
    assert "https://cdn." not in html.lower()
    assert "unpkg.com" not in html.lower()


def test_v46_org_allowlist_cidr_hash_and_import(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "allow_extra.db"
    monkeypatch.setenv("CTI_VERIFY_WORKSPACE_DB", str(db_file))
    import workspace

    client = TestClient(api_app)
    r_bad = client.post("/api/v1/workspace/allowlist", json={"value": "not-a-cidr", "kind": "cidr"})
    assert r_bad.status_code == 400

    ri = client.post(
        "/api/v1/workspace/allowlist/import",
        json={
            "entries": [
                {"value": "203.0.113.0/24", "kind": "cidr", "reason": "Lab egress"},
                {"value": "ABCDEF" * 10 + "ABCD", "kind": "hash", "reason": "Internal binary"},
                {"value": "bad-cidr", "kind": "cidr", "reason": "Invalid"},
            ]
        },
    )
    assert ri.status_code == 200
    assert ri.json()["imported"] == 2
    assert len(ri.json()["errors"]) == 1

    entries = workspace.list_allowlist()
    assert workspace.match_org_allowlist({"ioc_type": "ipv4", "value": "203.0.113.55"}, entries) is not None
    assert workspace.match_org_allowlist({"ioc_type": "ipv4", "value": "198.51.100.55"}, entries) is None
    assert workspace.match_org_allowlist({"ioc_type": "sha256", "value": ("abcdef" * 10 + "abcd")}, entries) is not None


def test_v46_soar_webhook_url_validation() -> None:
    client = TestClient(api_app)
    r = client.post(
        "/api/v1/plugins/soar_webhook/push",
        json={"webhook_url": "ftp://invalid.example/hook", "payload": {"test": True}},
    )
    assert r.status_code == 400


def test_v46_correlate_live_workspace_preserves_corpus_file(tmp_path: Path, monkeypatch) -> None:
    from correlator import correlate_live_workspace

    stix_dir = REPO_ROOT / "06_Results_or_Expected_Output" / "stix_bundles"
    summary_path = REPO_ROOT / "06_Results_or_Expected_Output" / "campaign_correlation" / "correlation_summary.json"
    before_bytes = summary_path.read_bytes()

    ws_cases = [
        {
            "case_id": "ws-unit-1",
            "doc_id": "unit_ws_case",
            "title": "Unit Workspace Case",
            "tags": ["unit"],
            "result": {
                "verified_iocs": [{"ioc_type": "cve", "value": "CVE-2023-3519"}],
                "verified_ttps": [{"attack_id": "T1059.001", "name": "PowerShell"}],
            },
        }
    ]
    live = correlate_live_workspace(stix_dir=stix_dir, workspace_cases=ws_cases)
    assert live["scope"] == "live"
    assert live["workspace_case_count"] == 1
    assert live["advisory_count"] == live["corpus_count"] + 1
    assert any(n["id"] == "adv::unit_ws_case" for n in live["graph_data"]["nodes"])
    assert summary_path.read_bytes() == before_bytes  # Never mutates benchmark artifact!


def test_v46_qa_plugin_single_underscore_hot_reload_and_zip_isolation(tmp_path: Path, monkeypatch) -> None:
    import io
    import zipfile
    import api as api_mod
    from plugins import PluginManager

    db_file = tmp_path / "qa_plugins.db"
    monkeypatch.setenv("CTI_VERIFY_WORKSPACE_DB", str(db_file))
    pdir = tmp_path / "plugins"
    pdir.mkdir()
    (pdir / "__init__.py").write_text("# dunder must be skipped\n", encoding="utf-8")
    (pdir / "_qa_good.py").write_text(
        """from plugins import CTIPlugin

class QAGoodPlugin(CTIPlugin):
    plugin_id = "qa_good_csv"
    name = "QA Good CSV"
    version = "0.1.0"
    kind = "exporter"
    filename = "qa_iocs.csv"
    syntax = "text"

    def run(self, context):
        vals = [str(i.get("value", "")) for i in (context.get("verified_iocs") or [])]
        return {"content": "\\n".join(vals) + "\\n", "filename": self.filename, "syntax": "text", "badge": "OK"}
""",
        encoding="utf-8",
    )
    (pdir / "_qa_broken_rt.py").write_text(
        """from plugins import CTIPlugin

class QABrokenRT(CTIPlugin):
    plugin_id = "qa_broken_rt"
    name = "QA Broken RT"
    version = "0.1.0"
    kind = "exporter"
    filename = "qa_broken.txt"
    syntax = "text"

    def run(self, context):
        raise RuntimeError("simulated runtime crash")
""",
        encoding="utf-8",
    )
    (pdir / "_qa_broken_syn.py").write_text("def broken(:\n    return 1/0\n", encoding="utf-8")

    mgr = PluginManager(plugins_dir=pdir)
    listed = {p["plugin_id"]: p for p in mgr.list_plugins()}
    assert "__init__" not in listed
    assert "qa_good_csv" in listed and listed["qa_good_csv"]["error"] is None
    assert "qa_broken_rt" in listed
    assert "_qa_broken_syn" in listed and listed["_qa_broken_syn"]["error"] is not None

    # Hot-reload on add & delete without restart
    hot_file = pdir / "_qa_hot.py"
    hot_file.write_text(
        """from plugins import CTIPlugin

class QAHot(CTIPlugin):
    plugin_id = "qa_hot"
    name = "QA Hot"
    kind = "exporter"
    filename = "qa_hot.txt"

    def run(self, context):
        return {"content": "hot", "filename": self.filename, "syntax": "text", "badge": "OK"}
""",
        encoding="utf-8",
    )
    assert "qa_hot" in {p["plugin_id"] for p in mgr.list_plugins()}
    hot_file.unlink()
    assert "qa_hot" not in {p["plugin_id"] for p in mgr.list_plugins()}

    # Copy built-in sentinel + chronicle into isolated dir so we verify all healthy outputs + exclusion of broken
    repo_plugins = REPO_ROOT / "plugins"
    for fn in ("sentinel_kql_exporter.py", "chronicle_yaral_exporter.py"):
        (pdir / fn).write_text((repo_plugins / fn).read_text(encoding="utf-8"), encoding="utf-8")

    prev_mgr = api_mod._CACHE["plugin_manager"]
    api_mod._CACHE["plugin_manager"] = mgr
    try:
        client = TestClient(api_app)
        resp = client.post(
            "/api/v1/analyze/case-pack",
            json={
                "doc_id": "qa_plugin_zip",
                "text": "Exploited CVE-2023-3519 [T1190] contacting evil-c2-stage.net.",
                "verifier": "tfidf",
            },
        )
        assert resp.status_code == 200
        names = zipfile.ZipFile(io.BytesIO(resp.content)).namelist()
        assert "plugins/qa_iocs.csv" in names
        assert "plugins/sentinel_hunting.kql" in names
        assert "plugins/chronicle_rule.yaral" in names
        assert "plugins/qa_broken.txt" not in names
    finally:
        api_mod._CACHE["plugin_manager"] = prev_mgr


def test_v46_qa_custom_llm_downstream_regeneration_and_zero_secret_persistence(tmp_path: Path, monkeypatch) -> None:
    import http.server
    import threading

    db_file = tmp_path / "qa_custom_llm.db"
    monkeypatch.setenv("CTI_VERIFY_WORKSPACE_DB", str(db_file))
    canary_key = "sk-canary-test-0000"
    auth_seen = []

    class MockHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            if length > 0:
                self.rfile.read(length)
            auth_seen.append(self.headers.get("Authorization", ""))
            content = json.dumps(
                {
                    "verified_ttps": [
                        {"attack_id": "T1190", "sentence_idx": 0, "reason": "Exploited public app"},
                        {"attack_id": "T9999", "sentence_idx": 0, "reason": "Hallucinated fake ID"},
                    ]
                }
            )
            payload = json.dumps(
                {
                    "id": "chatcmpl-test",
                    "object": "chat.completion",
                    "model": "mock-local",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, fmt, *args):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), MockHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        client = TestClient(api_app)
        resp = client.post(
            "/api/v1/analyze",
            json={
                "doc_id": "qa_custom_llm_reg",
                "text": "Threat actors exploited CVE-2023-3519 [T1190] against exposed servers from 45.142.212.77.",
                "verifier": "custom_llm",
                "custom_provider": {
                    "base_url": f"http://127.0.0.1:{port}/v1",
                    "model": "mock-local",
                    "api_key": canary_key,
                },
            },
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert auth_seen == [f"Bearer {canary_key}"]
        ttps = [item["attack_id"] for item in data["verified_ttps"]]
        assert "T1190" in ttps
        assert "T9999" not in ttps
        assert "T9999" not in json.dumps(data["stix_bundle"])
        assert "T9999" not in data["sigma_yaml"]
        assert "t1190" in data["sigma_yaml"].lower()
        assert data["custom_provider_meta"]["hallucinations_rejected"] >= 1
        if db_file.exists():
            assert canary_key.encode("utf-8") not in db_file.read_bytes()
    finally:
        srv.shutdown()
        srv.server_close()


def test_v46_qa_kb_status_cold_nonzero_counts_sizes_timestamps() -> None:
    from providers import get_kb_freshness_status

    cold = get_kb_freshness_status(mapper=None, benign_filter=None)
    cold_by_id = {it["id"]: it for it in cold["items"]}
    for kid in ("mitre_attack", "misp_warninglists", "lolrmm_catalog"):
        assert cold_by_id[kid]["exists"] is True
        assert cold_by_id[kid]["count"] > 0
        assert cold_by_id[kid]["size_bytes"] > 0
        assert cold_by_id[kid]["last_modified"] is not None

    client = TestClient(api_app)
    r = client.get("/api/v1/kb/status")
    assert r.status_code == 200
    api_by_id = {it["id"]: it for it in r.json()["items"]}
    for kid in ("mitre_attack", "misp_warninglists", "lolrmm_catalog"):
        assert api_by_id[kid]["count"] > 0
        assert api_by_id[kid]["size_bytes"] > 0
        assert api_by_id[kid]["last_modified"] is not None


def test_v46_qa_case_pack_zip_excludes_suppressed_and_allowlisted_includes_promoted(tmp_path: Path, monkeypatch) -> None:
    import io
    import zipfile

    db_file = tmp_path / "qa_zip_triage.db"
    monkeypatch.setenv("CTI_VERIFY_WORKSPACE_DB", str(db_file))
    client = TestClient(api_app)
    doc_id = "qa_zip_reg"
    text = (
        "The adversary exploited CVE-2023-3519 [T1190] and deployed malicious PowerShell scripts "
        "to establish persistence via scheduled tasks and exfiltrate archives over remote services. "
        "Observed network indicators included 45.142.212.77, 88.119.167.239, and evil-c2-stage.net. "
        "Lateral movement used RDP and SMB admin shares while stealing credentials from memory."
    )
    ana = client.post("/api/v1/analyze", json={"doc_id": doc_id, "text": text, "verifier": "tfidf"})
    assert ana.status_code == 200
    ana_data = ana.json()
    assert len(ana_data["flagged_ttps"]) >= 1
    promo_ttp = ana_data["flagged_ttps"][0]["attack_id"]

    # Suppress 45.142.212.77, allowlist 88.119.167.0/24, promote flagged_ttps[0]
    assert client.post(
        "/api/v1/workspace/triage",
        json={"doc_id": doc_id, "entity_type": "ioc", "entity_key": "ipv4::45.142.212.77", "status": "suppressed", "note": "FP scanner"},
    ).status_code == 200
    assert client.post(
        "/api/v1/workspace/allowlist",
        json={"value": "88.119.167.0/24", "kind": "cidr", "reason": "Test allowlist CIDR"},
    ).status_code == 200
    assert client.post(
        "/api/v1/workspace/triage",
        json={"doc_id": doc_id, "entity_type": "ttp", "entity_key": promo_ttp, "status": "approved", "note": "Promoted"},
    ).status_code == 200

    zresp = client.post("/api/v1/analyze/case-pack", json={"doc_id": doc_id, "text": text, "verifier": "tfidf"})
    assert zresp.status_code == 200
    zf = zipfile.ZipFile(io.BytesIO(zresp.content))
    names = zf.namelist()

    def _get(pred):
        for n in names:
            if pred(n):
                return n, zf.read(n).decode("utf-8", errors="replace")
        raise AssertionError(f"Missing ZIP entry in {names}")

    checks = [
        _get(lambda n: n.endswith(".spl")),
        _get(lambda n: n.endswith(".lucene")),
        _get(lambda n: n.endswith("_sigma.yml")),
        _get(lambda n: n.endswith(".yar")),
        _get(lambda n: n.endswith("_stix21.json")),
        _get(lambda n: n.endswith("sentinel_hunting.kql")),
        _get(lambda n: n.endswith("chronicle_rule.yaral")),
    ]
    for fname, content in checks:
        if fname.endswith("_stix21.json"):
            objs = json.loads(content).get("objects") or []
            patterns = [str(o.get("pattern") or "") for o in objs if o.get("type") == "indicator"]
            sco_vals = [str(o.get("value") or "") for o in objs if o.get("type") in ("ipv4-addr", "ipv6-addr", "domain-name")]
            for bad_ip in ("45.142.212.77", "88.119.167.239"):
                assert all(bad_ip not in p for p in patterns)
                assert all(bad_ip not in v for v in sco_vals)
            assert any("evil-c2-stage.net" in p for p in patterns)
            assert promo_ttp.upper() in content.upper()
        else:
            for bad_ip in ("45.142.212.77", "88.119.167.239"):
                assert bad_ip not in content, f"{bad_ip} leaked into {fname}"
            expected = "evil\\-c2\\-stage.net" if fname.endswith(".lucene") else "evil-c2-stage.net"
            assert expected in content, f"{expected} missing in {fname}"
            if fname.endswith(("_sigma.yml", ".yar", "sentinel_hunting.kql", "chronicle_rule.yaral")):
                assert promo_ttp.lower() in content.lower(), f"{promo_ttp} missing in {fname}"
