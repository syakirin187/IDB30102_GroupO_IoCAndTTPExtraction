# TECH_REALITY.md — CTI-Verify v3.0 Executed Repository Snapshot

> **Generated:** 2027-01-01 11:17:00 UTC  
> **Project:** `IDB30102_GroupO_ExplainableHybridCTI` / `CTI-Verify v3.0` (Mode C — Offline CPU Default)  
> **Status Label:** Preliminary Proof-of-Concept / Expected Outputs

## 1. Environment & Installed Package Versions
- **Python:** `3.12.10` (`C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\python.exe`)
- **CLI Entrypoint:** `C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\cti-verify.exe`
- **OS:** Windows-11-10.0.26300-SP0

```text
beautifulsoup4==4.15.0
ioc_finder==9.4.1
Jinja2==3.1.6
matplotlib==3.11.2
mitreattack-python==6.5.0
networkx==3.7
plotly==7.3.0
pymispwarninglists==1.7.0
pypdf==7.4.2
pytest==9.2.0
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
```

## 2. Corpus & Generated Artifact Counts
- **Paired CISA Advisories:** `17` (6 anchors + 11 extended)
- **MITRE ATT&CK Enterprise Techniques:** `706` (`enterprise-attack.json` + `.npz` MiniLM cache)
- **LOLRMM Catalog Domains:** `860` (`rmm_tools.json` + committed offline fallback)
- **STIX 2.1 Bundles (`stix_bundles/`):** `17` (**0 schema errors, 100.0% evidence grounding**)
- **ATT&CK Navigator v4.5 Layers (`navigator_layers/`):** `17`
- **Sigma YAML Rules (`sigma_rules/`):** `17`
- **YARA Rules (`yara_rules/`):** `17`
- **MISP Event JSONs (`misp_events/`):** `17`
- **Interactive PyVis Graphs (`threat_graphs/`):** `17`
- **Explainable HTML Reports (`html_reports/`):** `17`
- **Audit Logs (`audit_logs/`):** `34`

## 3. 3-Way Semantic Ablation (`evaluation_summary.json`)
- **Verifier Calibration:** `Mode C-Fast (TF-IDF): t=0.35, cos>=0.25` | `Mode C-Semantic (MiniLM): t=0.65, cos>=0.65`
- **Effective MiniLM Verifier:** `minilm` | **LOLRMM Recovered IoCs:** `6`

| System | IoC TP | IoC FP | IoC FN | IoC Precision | IoC Recall | IoC F1 | TTP Precision | TTP Recall | TTP Macro-F1 | STIX Err % | Grounding % | Avg Time (s) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **B1_Regex_Only** | 1485 | 317 | 352 | 0.8241 | 0.8084 | 0.8162 | 0.4870 | 0.9197 | 0.5606 | 100.00% | 0.00% | 0.1289 |
| **Mode_C_Fast_TFIDF** | 1452 | 170 | 385 | 0.8952 | 0.7904 | 0.8395 | 0.7026 | 0.9119 | 0.7451 | 0.00% | 100.00% | 13.2923 |
| **Mode_C_Semantic_MiniLM** | 1452 | 170 | 385 | 0.8952 | 0.7904 | 0.8395 | 0.8426 | 0.9016 | 0.8337 | 0.00% | 100.00% | 2.7406 |

### Paired Wilcoxon Signed-Rank & Bootstrap 95% CI
| Comparison | n | Mean Diff | 95% CI Low | 95% CI High | Wilcoxon p | Sig (p<0.05) |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `tfidf_vs_b1_ioc_precision` | 17 | +0.0959 | +0.0629 | +0.1294 | 0.000655 | True |
| `tfidf_vs_b1_ioc_f1` | 17 | +0.0503 | +0.0291 | +0.0751 | 0.000803 | True |
| `tfidf_vs_b1_ttp_macro_f1` | 17 | +0.1845 | +0.1258 | +0.2497 | 0.000031 | True |
| `minilm_vs_b1_ttp_macro_f1` | 17 | +0.2731 | +0.2076 | +0.3434 | 0.000015 | True |
| `minilm_vs_tfidf_ttp_macro_f1` | 17 | +0.0886 | +0.0431 | +0.1423 | 0.002865 | True |

## 4. Cross-Campaign Correlation (`campaign_correlation/`)
- **Advisories Linked:** `17` | **Shared CVEs:** `8` | **Shared TTPs:** `115` | **Shared IoCs:** `1`
- **Graph:** `C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\06_Results_or_Expected_Output\campaign_correlation\campaign_correlation_graph.html` | **Heatmap:** `C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\06_Results_or_Expected_Output\campaign_correlation\campaign_heatmap_navigator.json`

## 5. Adversarial Noise Stress Test (`stress_test_summary.json`)
- **Tested:** `6` advisories × `12` decoys + `3` malformed STIX objects
- **B1 Regex-Only:** FP Injection `100.0%` | TP Preservation `83.3%` | STIX Rejection `0.0%` | Final STIX Err `100.0%`
- **CTI-Verify v3.0:** FP Injection `0.0%` | TP Preservation `83.3%` | STIX Rejection `100.0%` | Final STIX Err `0.0%`

## 6. Generated Charts & Verification
- `06_Results_or_Expected_Output/benchmark_comparison.png`
- `06_Results_or_Expected_Output/ablation_and_pr_curve.png`
- `06_Results_or_Expected_Output/stress_test_chart.png`
- `pytest -v 04_Source_Code/tests/test_pipeline.py`: **17 passed in 117.31s (0 failed, 0 warnings)**
- `cti-verify batch`: **17/17 advisories — 0 STIX 2.1 schema errors, 100.0% evidence grounding, 6 LOLRMM recoveries**
