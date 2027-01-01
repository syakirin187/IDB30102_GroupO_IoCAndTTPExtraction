# 04_Source_Code — Reuse-First 4-Stage Hybrid CTI Pipeline

Implements Increments **I1–I4** of `IDB30102_GroupO_ExplainableHybridCTI` in **Mode C (Offline CPU Default)**.

| Module | Pipeline Stage / Role | Key Reused Libraries |
| :--- | :--- | :--- |
| `ingest.py` | Advisory loader, sentence splitter & defang-aware char-offset indexer | `beautifulsoup4` |
| `ioc_extractor.py` | Stage 1A: Deterministic IoC parsing & domain validation | `ioc-finder`, `tldextract` |
| `misp_filter.py` | Stage 1B: Benign-IoC verification & quarantine audit reasons | `pymispwarninglists`, `tldextract` |
| `attack_mapper.py` | Stage 2A & 2B: ATT&CK Enterprise retrieval & contextual verification | `mitreattack-python`, `rank-bm25`, `scikit-learn` |
| `explainer.py` + `templates/report.html.j2` | Stage 3: Evidence-span grounding assertion & HTML report | `Jinja2` |
| `stix_builder.py` | Stage 4: STIX 2.1 serialization & compliance gate | `stix2`, `stix2-validator` |
| `baselines.py` | B1 (Raw Regex-Only) & B2 (Optional Pluggable Zero-Shot LLM hook) | `ioc-finder`, `stix2-validator` |
| `evaluate.py` | RO3 evaluation harness vs. paired CISA STIX ground truth | `scikit-learn` |
| `cli.py` | End-to-end CLI entrypoint | Python stdlib `argparse` |
| `tests/test_pipeline.py` | Offline unit & integration tests verifying I1–I4 | `pytest` |
