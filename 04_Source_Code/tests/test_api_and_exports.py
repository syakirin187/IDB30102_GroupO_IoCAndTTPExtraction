"""STIX/Sigma/YARA-X/pySigma compiler gates, exporters, CLI, FastAPI & standalone HTML report tests."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from typer.testing import CliRunner

SRC_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = SRC_DIR.parent
_DATA_FIXTURES_DIR = REPO_ROOT / "05_Data_or_Sample_Input" / "fixtures"
FIXTURES_DIR = _DATA_FIXTURES_DIR if _DATA_FIXTURES_DIR.exists() else Path(__file__).resolve().parent / "fixtures"
MINI_ADVISORY = FIXTURES_DIR / "sample_advisory_mini.txt"
MINI_GT = FIXTURES_DIR / "sample_advisory_mini_gt.json"
MINI_ATTACK_KB = FIXTURES_DIR / "sample_attack_mini.json"
_HAS_ADVISORY_CORPUS = (REPO_ROOT / "05_Data_or_Sample_Input" / "advisories" / "AA24-109A_akira.txt").exists()
_HAS_EVAL_OUTPUTS = (REPO_ROOT / "06_Results_or_Expected_Output" / "evaluation_summary.json").exists()

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from api import api_app
from attack_mapper import AttackMapper
from cli import app as cli_app
from correlator import correlate_bundles
from evaluate import evaluate_corpus
from explainer import render_html_report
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


def _get_free_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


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
    import io
    import zipfile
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


@pytest.mark.skipif(not _HAS_ADVISORY_CORPUS, reason="Member 4 advisory corpus (05_Data_or_Sample_Input/advisories) not yet populated")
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


def test_v42_live_uvicorn_http_smoke() -> None:
    import subprocess
    import time
    import httpx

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
    import subprocess
    import time
    import httpx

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


@pytest.mark.skipif(not _HAS_ADVISORY_CORPUS, reason="Member 4 advisory corpus (05_Data_or_Sample_Input/advisories) not yet populated")
def test_v44_api_advisories_and_case_pack() -> None:
    import io
    import zipfile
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


@pytest.mark.skipif(not _HAS_EVAL_OUTPUTS, reason="Member 4 benchmark outputs (06_Results_or_Expected_Output) not yet populated")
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
    import io
    import zipfile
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

