"""CTI-Verify v4.6 platform tests: SQLite Workspace, Live Correlation, Triage, Allowlist, Plugins, Providers & KB."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

SRC_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = SRC_DIR.parent
_HAS_ADVISORY_CORPUS = (REPO_ROOT / "05_Data_or_Sample_Input" / "advisories" / "AA24-109A_akira.txt").exists()
_HAS_CORRELATION_OUTPUTS = (
    REPO_ROOT / "06_Results_or_Expected_Output" / "campaign_correlation" / "correlation_summary.json"
).exists()

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from api import api_app
from cli import app as cli_app


@pytest.mark.skipif(not _HAS_CORRELATION_OUTPUTS, reason="Member 4 correlation outputs (06_Results_or_Expected_Output) not yet populated")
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
    import io
    import zipfile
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


@pytest.mark.skipif(not _HAS_ADVISORY_CORPUS, reason="Member 4 advisory corpus (05_Data_or_Sample_Input/advisories) not yet populated")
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


@pytest.mark.skipif(not _HAS_CORRELATION_OUTPUTS, reason="Member 4 correlation outputs (06_Results_or_Expected_Output) not yet populated")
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

