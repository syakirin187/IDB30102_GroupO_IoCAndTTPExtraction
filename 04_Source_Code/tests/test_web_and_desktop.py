"""Zero-build ES module frontend, MIME headers, 3-theme UI, router parity & desktop launcher tests."""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

SRC_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = SRC_DIR.parent

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from api import api_app
from attack_mapper import AttackMapper
from exporters import (
    build_stix_graph,
    export_attack_navigator_layer,
    export_misp_event,
    export_pyvis_graph,
    export_sigma_rule,
    export_yara_rule,
)
from ingest import load_advisory
from ioc_extractor import extract_iocs
from misp_filter import BenignIoCFilter

_DATA_FIXTURES_DIR = REPO_ROOT / "05_Data_or_Sample_Input" / "fixtures"
FIXTURES_DIR = _DATA_FIXTURES_DIR if _DATA_FIXTURES_DIR.exists() else Path(__file__).resolve().parent / "fixtures"
MINI_ADVISORY = FIXTURES_DIR / "sample_advisory_mini.txt"
MINI_ATTACK_KB = FIXTURES_DIR / "sample_attack_mini.json"

ES_MODULES = [
    "state.js",
    "api.js",
    "themes.js",
    "graph.js",
    "views.js",
    "platform_modal.js",
    "main.js",
]


def _combined_es_modules(client: TestClient) -> str:
    return "\n".join(client.get(f"/static/js/{name}").text for name in ES_MODULES)


def test_v44_web_console_root_and_offline_vendor_assets() -> None:
    from fastapi.testclient import TestClient
    from api import api_app

    client = TestClient(api_app)
    r = client.get("/")
    assert r.status_code == 200
    assert "CTI-Verify" in r.text
    assert "/static/vendor/vis-network.min.js" in r.text
    assert "/static/styles.css" in r.text
    assert "/static/js/main.js" in r.text
    assert 'type="module"' in r.text
    assert "https://cdn." not in r.text.lower()
    assert "unpkg.com" not in r.text.lower()
    assert "cdnjs." not in r.text.lower()

    # Every static asset served locally with 200 OK
    assert client.get("/static/styles.css").status_code == 200
    for mod in ES_MODULES:
        assert client.get(f"/static/js/{mod}").status_code == 200
    vj = client.get("/static/vendor/vis-network.min.js")
    assert vj.status_code == 200 and len(vj.content) > 100_000
    # Swagger docs untouched
    assert client.get("/docs").status_code == 200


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
    import threading
    import time
    import uvicorn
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

    js = _combined_es_modules(client)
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



def test_v47_es_module_tree_and_mime_headers() -> None:
    client = TestClient(api_app)
    html = client.get("/").text
    assert '<script type="module" src="/static/js/main.js"></script>' in html
    assert "/static/app.js" not in html
    assert client.get("/static/app.js").status_code == 404

    for mod in ES_MODULES:
        resp = client.get(f"/static/js/{mod}")
        assert resp.status_code == 200, f"Missing ES module: {mod}"
        ctype = resp.headers.get("content-type", "").lower()
        assert "javascript" in ctype, f"Bad MIME type for {mod}: {ctype}"

    css_resp = client.get("/static/styles.css")
    assert css_resp.status_code == 200
    assert "text/css" in css_resp.headers.get("content-type", "").lower()


def test_v47_modular_routers_and_app_entrypoint_parity() -> None:
    import api
    import triage_overlay

    assert api.app is api.api_app
    assert triage_overlay.CACHE is api._CACHE

    paths = set(api.api_app.openapi()["paths"].keys())
    for required in (
        "/api/v1/health",
        "/api/v1/advisories",
        "/api/v1/analyze",
        "/api/v1/correlation",
        "/api/v1/benchmarks",
        "/api/v1/workspace/cases",
        "/api/v1/workspace/triage",
        "/api/v1/workspace/allowlist",
        "/api/v1/plugins",
        "/api/v1/plugins/{plugin_id}/toggle",
        "/api/v1/plugins/soar_webhook/push",
        "/api/v1/providers/local-models",
        "/api/v1/kb/status",
    ):
        assert required in paths, f"Missing route after router split: {required}"
