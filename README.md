# CTI-Verify v4.0 (`IDB30102_GroupO_ExplainableHybridCTI`)

**An Explainable Hybrid Framework for Automated IoC and MITRE ATT&CK TTP Extraction and Verification from Open-Source Cyber Threat Intelligence Reports**

- **Institution:** Universiti Kuala Lumpur — Malaysian Institute of Information Technology (UniKL MIIT)
- **Course:** IDB30102 Research Methodology (October 2026) — Group O (Cyber Threat Intelligence)
- **Execution Mode:** **Mode C (Offline CPU Default)** — 100% local on CPU; zero paid API keys and zero GPU required.
- **Standards & Compilers:** OASIS STIX 2.1, MITRE ATT&CK Enterprise (Navigator v4.5), `yara-x`, `pySigma` (Splunk SPL + Elasticsearch Lucene), MISP Event JSON, LOLRMM, FastAPI, Docker.

## Quick Start (`cti-verify` v4.0)
```powershell
# 1. Verify environment, 30+ packages, KBs & compiler gates
.venv\Scripts\cti-verify.exe doctor

# 2. Fetch ATT&CK KB, LOLRMM catalog & 17 paired CISA advisories
.venv\Scripts\cti-verify.exe fetch

# 3. Run full batch (STIX 2.1, Navigator, Sigma -> Splunk/Elastic, YARA-X, MISP, Graph, HTML, Case Pack ZIP)
.venv\Scripts\cti-verify.exe batch

# 4. Run Dual Benchmark: Standard + Blind-Prose (Zero ATT&CK IDs/Tables) + 3-way ablation + Reranker
.venv\Scripts\cti-verify.exe eval --ablation --blind

# 5. Cross-campaign correlation & adversarial noise stress test
.venv\Scripts\cti-verify.exe correlate
.venv\Scripts\cti-verify.exe stress-test

# 6. Launch Dark SOC 6-Tab Workbench OR FastAPI REST Microservice
.venv\Scripts\cti-verify.exe ui
.venv\Scripts\cti-verify.exe serve --host 127.0.0.1 --port 8000

# 7. Docker deployment (API :8000 + UI :8501)
docker compose up --build

# 8. Run 24-test offline suite
.venv\Scripts\pytest.exe -v 04_Source_Code/tests/test_pipeline.py
```

See [TECH_REALITY.md](TECH_REALITY.md) and [07_References/open_source_attributions.md](07_References/open_source_attributions.md).
