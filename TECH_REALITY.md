# TECH_REALITY.md — CTI-Verify v4.0 Executed Repository Snapshot

> **Generated:** 2027-01-01 11:46:19 UTC  
> **Project:** `IDB30102_GroupO_ExplainableHybridCTI` / `CTI-Verify v4.0` (Mode C — Offline CPU Default)  
> **Status Label:** Preliminary Proof-of-Concept / Expected Outputs

## 1. Environment & Installed Package Versions
- **Python:** `3.12.10` (`C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\python.exe`)
- **CLI Entrypoint:** `C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\cti-verify.exe`
- **OS:** Windows-11-10.0.26300-SP0
- **`cti-verify doctor`:** **38 / 38 OK** (31 packages, 3 KBs, `yara-x`, `pySigma` Splunk+Elastic, `stix2-validator`)

```text
beautifulsoup4==4.15.0
fastapi==0.170.9
httpx==0.29.0
ioc_finder==9.4.1
Jinja2==3.1.6
matplotlib==3.11.2
mitreattack-python==6.5.0
networkx==3.7
plotly==7.3.0
pymispwarninglists==1.7.0
pypdf==7.4.2
pySigma-backend-elasticsearch==2.3.0
pysigma-backend-splunk==3.3.0
pySigma==2.6.0
pytest==9.2.0
python-multipart==0.0.37
pyvis==0.3.2
PyYAML==6.0.5
rank-bm25==0.2.2
requests==2.34.2
rich==15.0.0
scikit-learn==1.10.0
scipy==1.18.1
sentence-transformers==6.3.0
stix2-validator==3.3.2
stix2==3.0.2
streamlit==1.69.0
tldextract==5.4.0
torch==2.16.0+cpu
typer==0.35.0
uvicorn==0.58.0
yara-x==1.25.0
```

## 2. Corpus, Compiler Gates & Generated Artifacts
- **Paired CISA Advisories:** `17` (6 anchors + 11 extended)
- **STIX 2.1 Bundles (`stix_bundles/`):** `17` (**0 schema errors, 100.0% evidence grounding**)
- **YARA-X Rules (`yara_rules/`):** `17` (**17/17 compiled with 0 errors**)
- **pySigma Rules (`sigma_rules/`) + SIEM Queries (`siem_queries/`):** `17` Sigma YAML, `51` Splunk/Elastic files (**17/17 compiled with 0 errors**)
- **Case Pack ZIPs (`case_packs/`):** `17`
- **Navigator v4.5 (`navigator_layers/`):** `17` | **MISP Events (`misp_events/`):** `17` | **PyVis Graphs (`threat_graphs/`):** `17` | **HTML Reports (`html_reports/`):** `17`

## 3. Standard CISA Benchmark (17 Advisories — `evaluation_summary.json`)
- **IoC Precision Gain:** `+7.50 pp` (`p=0.000655`)
- **Unsupported-IoC FP Reduction:** `48.26%` | **LOLRMM Recovered:** `3`

| System | IoC TP | IoC FP | IoC FN | IoC Precision | IoC Recall | IoC F1 | TTP Precision | TTP Recall | TTP Macro-F1 | STIX Err % | Grounding % | Avg Time (s) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **B1_Regex_Only** | 1485 | 317 | 352 | 0.8241 | 0.8084 | 0.8162 | 0.4870 | 0.9197 | 0.5606 | 100.00% | 0.00% | 0.1539 |
| **Mode_C_Fast_TFIDF** | 1461 | 164 | 376 | 0.8991 | 0.7953 | 0.8440 | 0.6949 | 0.9145 | 0.7410 | 0.00% | 100.00% | 0.8763 |
| **Mode_C_Semantic_MiniLM** | 1461 | 164 | 376 | 0.8991 | 0.7953 | 0.8440 | 0.8386 | 0.9016 | 0.8321 | 0.00% | 100.00% | 0.9430 |

## 4. Blind-Prose Benchmark (ZERO ATT&CK IDs / Summary Tables — 17 Advisories)
| System | TTP Precision | TTP Recall | TTP Macro-F1 | Grounding % | Avg Time (s) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **B1_Blind_Regex** | 0.2238 | 0.1658 | 0.1739 | 0.00% | 0.1234 |
| **Mode_C_Fast_TFIDF_Blind** | 0.3040 | 0.0984 | 0.1014 | 100.00% | 0.1528 |
| **Mode_C_Semantic_MiniLM_Blind** | 0.2768 | 0.1606 | 0.1875 | 100.00% | 0.8066 |
| **Mode_C_Rerank_Blind** | 0.2020 | 0.1554 | 0.1367 | 100.00% | 1.3119 |

## 5. Cross-Campaign Correlation & Adversarial Stress Test
- **Correlation:** `17` advisories | `8` shared CVEs | `116` shared TTPs | `0` shared IoCs
- **Stress Test (6 IoC-bearing advisories × 12 decoys):**
  - B1 Regex-Only: FP Injection `100.0%` | TP Preservation `100.0%` | STIX Rejection `0.0%` | Final STIX Err `100.0%`
  - CTI-Verify v4.0: FP Injection `0.0%` | TP Preservation `100.0%` | STIX Rejection `100.0%` | Final STIX Err `0.0%`

## 6. Verification & Packaging
- `pytest -v 04_Source_Code/tests/test_pipeline.py`: **24 passed in 57.91s (0 failed, 0 warnings)**
- `cti-verify batch`: **17/17 advisories in 29s total (~0.97s avg) — 0 STIX errors, 17/17 YARA-X OK, 17/17 pySigma OK, 100.0% grounding**
- FastAPI REST Microservice: `04_Source_Code/api.py` (`cti-verify serve` on `:8000` with `/docs`)
- Docker Packaging: `Dockerfile`, `docker-compose.yml`, `.streamlit/config.toml` (Dark SOC theme)
- Charts: `benchmark_comparison.png`, `ablation_and_pr_curve.png`, `blind_vs_standard_ablation.png`, `stress_test_chart.png`
