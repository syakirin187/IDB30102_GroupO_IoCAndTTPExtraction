# 04_Source_Code — CTI-Verify v4.0 Reuse-First Pipeline, API & Workbench

| Module | Role | Key Reused Libraries |
| :--- | :--- | :--- |
| `ingest.py` | Multi-format loader (`.txt`, `.md`, `.html`, `.pdf`, URL, raw) + Blind-Mode ATT&CK redactor | `pypdf`, `requests`, `beautifulsoup4` |
| `ioc_extractor.py` | Stage 1A: Deterministic IoC parsing, RFC hostname & namespace guards | `ioc-finder`, `tldextract` |
| `misp_filter.py` | Stage 1B: O(1) + compiled IPv4 CIDR warninglists + LOLRMM/DDNS/CDN recovery | `pymispwarninglists`, `LOLRMM` |
| `attack_mapper.py` | Stage 2A/2B: Vectorized TF-IDF, cached MiniLM bi-encoder & Cross-Encoder reranker | `mitreattack-python`, `rank-bm25`, `scikit-learn`, `sentence-transformers` |
| `explainer.py` + `templates/report.html.j2` | Stage 3: Evidence-span grounding & filterable HTML report | `Jinja2` |
| `stix_builder.py` | Stage 4: STIX 2.1 serialization & mandatory schema gate | `stix2`, `stix2-validator` |
| `exporters.py` | Navigator v4.5, YARA-X compiler gate, pySigma (Splunk + Elastic), MISP, PyVis, Case Pack `.zip` | `yara-x`, `pysigma`, `PyYAML`, `networkx`, `pyvis`, `matplotlib` |
| `correlator.py` | Cross-advisory CVE/TTP/IoC correlation & frequency heatmap | `networkx`, `pyvis` |
| `stress_test.py` | Adversarial decoy-injection & malformed-STIX robustness test | `matplotlib` |
| `evaluate.py` | Dual Benchmark (Standard + Blind-Prose) + Wilcoxon & bootstrap 95% CI | `scipy`, `scikit-learn`, `ioc-fanger` |
| `api.py` | FastAPI REST microservice (`/api/v1/health`, `/analyze`, `/analyze/file`) | `fastapi`, `uvicorn` |
| `cli.py` | `cti-verify` CLI (`analyze`, `batch`, `eval`, `correlate`, `stress-test`, `serve`, `doctor`, `fetch`, `ui`) | `typer`, `rich` |
| `app.py` | Dark SOC 6-tab Streamlit Analyst Workbench (`cti-verify ui`) | `streamlit`, `plotly`, `pyvis` |
| `tests/test_pipeline.py` | 24 offline unit, compiler-gate, speed, API & integration tests | `pytest`, `httpx` |
