# 04_Source_Code — CTI-Verify Reuse-First Hybrid Pipeline & Workbench

Implements Increments **I1–I4** plus the **CTI-Verify v2.0** CLI and Streamlit SOC Analyst Workbench (**Mode C — Offline CPU Default**).

| Module | Pipeline Stage / Role | Key Reused Libraries |
| :--- | :--- | :--- |
| `ingest.py` | Multi-format ingestion (`.txt`, `.md`, `.html`, `.pdf`, live URL, raw text) & offset indexing | `pypdf`, `requests`, `beautifulsoup4` |
| `ioc_extractor.py` | Stage 1A: Deterministic IoC parsing & domain validation | `ioc-finder`, `tldextract` |
| `misp_filter.py` | Stage 1B: Benign-IoC verification & soft shared-infra flagging toggle | `pymispwarninglists`, `tldextract` |
| `attack_mapper.py` | Stage 2A & 2B: ATT&CK Enterprise retrieval & cosine-gated verification | `mitreattack-python`, `rank-bm25`, `scikit-learn` |
| `explainer.py` + `templates/report.html.j2` | Stage 3: Evidence-span grounding & filterable HTML report | `Jinja2` |
| `stix_builder.py` | Stage 4: STIX 2.1 serialization & mandatory schema gate | `stix2`, `stix2-validator` |
| `exporters.py` | ATT&CK Navigator v4.5 Layer JSON, offline threat graph & benchmark PNG | `networkx`, `pyvis`, `matplotlib` |
| `baselines.py` | B1 (Raw Regex-Only) & B2 (Optional Pluggable Zero-Shot LLM hook) | `ioc-finder`, `stix2-validator` |
| `evaluate.py` | RO3 evaluation harness vs. paired CISA STIX ground truth | `scikit-learn`, `ioc-fanger`, `matplotlib` |
| `cli.py` | Installable `cti-verify` CLI (`analyze`, `batch`, `eval`, `fetch`, `ui`) | `typer`, `rich` |
| `app.py` | Interactive local SOC Analyst Workbench (`cti-verify ui`) | `streamlit`, `plotly`, `pyvis` |
| `tests/test_pipeline.py` | Offline unit & integration tests (I1–I4 + PDF, Navigator, PyVis, CLI) | `pytest` |
