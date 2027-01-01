# 04_Source_Code — CTI-Verify v3.0 Reuse-First Pipeline & Workbench

Implements Increments **I1–I4** plus **CTI-Verify v3.0** (LOLRMM dual-use recovery, MiniLM semantic ablation, Sigma/YARA/MISP exporters, cross-campaign correlation, stress testing, and 6-tab Streamlit workbench).

| Module | Pipeline Stage / Role | Key Reused Libraries |
| :--- | :--- | :--- |
| `ingest.py` | Multi-format ingestion (`.txt`, `.md`, `.html`, `.pdf`, live URL, raw text) | `pypdf`, `requests`, `beautifulsoup4` |
| `ioc_extractor.py` | Stage 1A: Deterministic IoC parsing & domain validation | `ioc-finder`, `tldextract` |
| `misp_filter.py` | Stage 1B: Benign filtering + LOLRMM dual-use RMM recall recovery | `pymispwarninglists`, `LOLRMM` |
| `attack_mapper.py` | Stage 2A/2B: ATT&CK retrieval + TF-IDF (`Mode C-Fast`) & MiniLM (`Mode C-Semantic`) | `mitreattack-python`, `rank-bm25`, `scikit-learn`, `sentence-transformers` |
| `explainer.py` + `templates/report.html.j2` | Stage 3: Evidence-span grounding & filterable HTML report | `Jinja2` |
| `stix_builder.py` | Stage 4: STIX 2.1 serialization & mandatory schema gate | `stix2`, `stix2-validator` |
| `exporters.py` | Navigator v4.5, Sigma YAML, YARA, MISP Event JSON, PyVis graphs & PNG charts | `PyYAML`, `networkx`, `pyvis`, `matplotlib` |
| `correlator.py` | Cross-advisory CVE/TTP/IoC correlation & frequency heatmap | `networkx`, `pyvis` |
| `stress_test.py` | Adversarial decoy-injection & malformed-STIX robustness test | `matplotlib` |
| `evaluate.py` | RO3 3-way ablation + Wilcoxon & bootstrap 95% CI + PR curves | `scipy`, `scikit-learn`, `ioc-fanger` |
| `cli.py` | Installable `cti-verify` CLI (`analyze`, `batch`, `eval`, `correlate`, `stress-test`, `fetch`, `ui`) | `typer`, `rich` |
| `app.py` | 6-tab interactive local SOC Analyst Workbench (`cti-verify ui`) | `streamlit`, `plotly`, `pyvis` |
| `tests/test_pipeline.py` | 17 offline unit & integration tests | `pytest` |
