# TECH_REALITY.md — CTI-Verify v4.1 Executed Repository Snapshot

> **Generated:** 2027-01-01 12:22:25 UTC  
> **Project:** `IDB30102_GroupO_ExplainableHybridCTI` / `CTI-Verify v4.1` (Mode C — Offline CPU Default)  
> **Status Label:** Preliminary Proof-of-Concept / Expected Outputs

## 1. Environment & Installed Package Versions
- **Python:** `3.12.10` (`C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\python.exe`)
- **CLI Entrypoint:** `C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\cti-verify.exe`
- **OS:** Windows-11-10.0.26300-SP0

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
transformers==5.27.1
typer==0.35.0
yara-x==1.25.0
```

## 2. Repository Directory Tree Summary
```text
04_Source_Code/
├── templates/ (1 items)
│   └── report.html.j2 (16,763 bytes)
├── tests/ (2 items)
│   └── test_pipeline.py (29,012 bytes)
├── __init__.py (499 bytes)
├── api.py (6,203 bytes)
├── app.py (19,895 bytes)
├── attack_mapper.py (39,929 bytes)
├── baselines.py (7,935 bytes)
├── cli.py (31,693 bytes)
├── correlator.py (11,032 bytes)
├── evaluate.py (34,523 bytes)
├── explainer.py (7,733 bytes)
├── exporters.py (49,944 bytes)
├── ingest.py (19,759 bytes)
├── ioc_extractor.py (7,646 bytes)
├── misp_filter.py (21,049 bytes)
├── README.md (1,967 bytes)
├── stix_builder.py (12,466 bytes)
└── stress_test.py (11,773 bytes)
05_Data_or_Sample_Input/
├── advisories/ (35 items)
├── fixtures/ (4 items)
├── kb/ (6 items)
├── fetch_data.py (16,936 bytes)
└── README.md (3,297 bytes)
06_Results_or_Expected_Output/
├── audit_logs/ (34 items)
├── campaign_correlation/ (3 items)
├── case_packs/ (17 items)
├── html_reports/ (17 items)
├── misp_events/ (17 items)
├── navigator_layers/ (17 items)
├── siem_queries/ (51 items)
├── sigma_rules/ (17 items)
├── stix_bundles/ (17 items)
├── threat_graphs/ (17 items)
├── yara_rules/ (17 items)
├── ablation_and_pr_curve.png (138,865 bytes)
├── benchmark_comparison.png (111,805 bytes)
├── blind_vs_standard_ablation.png (103,340 bytes)
├── evaluation_summary.csv (1,000 bytes)
├── evaluation_summary.json (127,848 bytes)
├── executive_scorecard.html (19,304 bytes)
├── README.md (1,510 bytes)
├── stress_test_chart.png (66,085 bytes)
└── stress_test_summary.json (4,899 bytes)
scripts/
└── dump_tech_reality.py (11,725 bytes)
```

## 3. Executed Verification Commands
### 3.1 Environment Doctor (`cti-verify doctor`)
```text
$ C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\cti-verify.exe doctor
(exit=0)
CTI-Verify v4.1 Environment Doctor                     
┌─────────────────────────────────────────┬────────┬───────────────────────┐
│ Component                               │ Status │ Details               │
├─────────────────────────────────────────┼────────┼───────────────────────┤
│ Python                                  │ OK     │ 3.12.10               │
│ pkg:ioc-finder                          │ OK     │ 9.4.1                 │
│ pkg:tldextract                          │ OK     │ 5.4.0                 │
│ pkg:pymispwarninglists                  │ OK     │ 1.7.0                 │
│ pkg:mitreattack-python                  │ OK     │ 6.5.0                 │
│ pkg:rank-bm25                           │ OK     │ 0.2.2                 │
│ pkg:scikit-learn                        │ OK     │ 1.10.0                │
│ pkg:scipy                               │ OK     │ 1.18.1                │
│ pkg:PyYAML                              │ OK     │ 6.0.5                 │
│ pkg:stix2                               │ OK     │ 3.0.2                 │
│ pkg:stix2-validator                     │ OK     │ 3.3.2                 │
│ pkg:Jinja2                              │ OK     │ 3.1.6                 │
│ pkg:requests                            │ OK     │ 2.34.2                │
│ pkg:beautifulsoup4                      │ OK     │ 4.15.0                │
│ pkg:yara-x                              │ OK     │ 1.25.0                │
│ pkg:pysigma                             │ OK     │ 2.6.0                 │
│ pkg:pysigma-backend-splunk              │ OK     │ 3.3.0                 │
│ pkg:pysigma-backend-elasticsearch       │ OK     │ 2.3.0                 │
│ pkg:typer                               │ OK     │ 0.35.0                │
│ pkg:rich                                │ OK     │ 15.0.0                │
│ pkg:pypdf                               │ OK     │ 7.4.2                 │
│ pkg:streamlit                           │ OK     │ 1.69.0                │
│ pkg:networkx                            │ OK     │ 3.7                   │
│ pkg:pyvis                               │ OK     │ 0.3.2                 │
│ pkg:plotly                              │ OK     │ 7.3.0                 │
│ pkg:matplotlib                          │ OK     │ 3.11.2                │
│ pkg:fastapi                             │ OK     │ 0.170.9               │
│ pkg:uvicorn                             │ OK     │ 0.58.0                │
│ pkg:python-multipart                    │ OK     │ 0.0.37                │
│ pkg:httpx                               │ OK     │ 0.29.0                │
│ pkg:sentence-transformers               │ OK     │ 6.3.0                 │
│ pkg:torch                               │ OK     │ 2.16.0+cpu            │
│ KB:enterprise-attack.json               │ OK     │ 55,674,127 bytes      │
│ KB:attack_bert_cache.npz                │ OK     │ 12,035,796 bytes      │
│ KB:rmm_tools.json                       │ OK     │ 2,291,282 bytes       │
│ Fallback:lolrmm_fallback.json           │ OK     │ 5,692 bytes           │
│ HF:basel/ATTACK-BERT                    │ OK     │ cached locally        │
│ HF:cisco-ai/SecureBERT2.0-cross_encoder │ OK     │ cached locally        │
│ Gate:yara-x compile                     │ OK     │ compiled test rule    │
│ Gate:pySigma Splunk+Elastic             │ OK     │ compiled SPL + Lucene │
│ Gate:stix2-validator                    │ OK     │ 0 errors              │
└─────────────────────────────────────────┴────────┴───────────────────────┘
```

### 3.2 Offline Test Suite (`pytest`)
```text
$ C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\python.exe -m pytest -v 04_Source_Code/tests/test_pipeline.py
(exit=0)
============================= test session starts =============================
platform win32 -- Python 3.12.10, pytest-9.2.0, pluggy-1.7.0 -- C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\python.exe
cachedir: .pytest_cache
rootdir: C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3
configfile: pytest.ini
plugins: anyio-4.17.0, huggingface_hub-2.9.0, platformdirs-4.16.0
collecting ... collected 30 items

04_Source_Code/tests/test_pipeline.py::test_i1_ingest_and_exact_offsets PASSED [  3%]
04_Source_Code/tests/test_pipeline.py::test_i1_ioc_extraction_and_misp_filtering PASSED [  6%]
04_Source_Code/tests/test_pipeline.py::test_i2_attack_mapper_offline_kb PASSED [ 10%]
04_Source_Code/tests/test_pipeline.py::test_i3_explainer_grounding_and_html PASSED [ 13%]
04_Source_Code/tests/test_pipeline.py::test_i4_stix_bundle_zero_errors_and_quarantine PASSED [ 16%]
04_Source_Code/tests/test_pipeline.py::test_i4_evaluation_harness_and_baselines PASSED [ 20%]
04_Source_Code/tests/test_pipeline.py::test_u1_attack_mapper_cosine_floor_rationale PASSED [ 23%]
04_Source_Code/tests/test_pipeline.py::test_u2_pdf_and_raw_text_ingestion PASSED [ 26%]
04_Source_Code/tests/test_pipeline.py::test_u3_navigator_layer_and_pyvis_graph PASSED [ 30%]
04_Source_Code/tests/test_pipeline.py::test_u4_cli_typer_invocation PASSED [ 33%]
04_Source_Code/tests/test_pipeline.py::test_v3_lolrmm_dual_use_recovery_vs_benign_blog PASSED [ 36%]
04_Source_Code/tests/test_pipeline.py::test_v3_minilm_verifier_or_clean_fallback PASSED [ 40%]
04_Source_Code/tests/test_pipeline.py::test_v3_sigma_yaml_exporter PASSED [ 43%]
04_Source_Code/tests/test_pipeline.py::test_v3_yara_rule_exporter PASSED [ 46%]
04_Source_Code/tests/test_pipeline.py::test_v3_misp_event_json_exporter PASSED [ 50%]
04_Source_Code/tests/test_pipeline.py::test_v3_cross_campaign_correlator PASSED [ 53%]
04_Source_Code/tests/test_pipeline.py::test_v3_stress_test_and_cli_subcommands PASSED [ 56%]
04_Source_Code/tests/test_pipeline.py::test_v4_tfidf_speed_regression PASSED [ 60%]
04_Source_Code/tests/test_pipeline.py::test_v4_blind_redaction_and_prose_ttp_extraction PASSED [ 63%]
04_Source_Code/tests/test_pipeline.py::test_v4_cross_encoder_reranker PASSED [ 66%]
04_Source_Code/tests/test_pipeline.py::test_v4_yarax_and_pysigma_compiler_gates PASSED [ 70%]
04_Source_Code/tests/test_pipeline.py::test_v4_case_pack_zip_export PASSED [ 73%]
04_Source_Code/tests/test_pipeline.py::test_v4_fastapi_health_and_analyze PASSED [ 76%]
04_Source_Code/tests/test_pipeline.py::test_v4_doctor_and_stress_test_tp_preservation PASSED [ 80%]
04_Source_Code/tests/test_pipeline.py::test_v41_section_role_classifier PASSED [ 83%]
04_Source_Code/tests/test_pipeline.py::test_v41_procedure_graph_and_tool_priors PASSED [ 86%]
04_Source_Code/tests/test_pipeline.py::test_v41_attack_bert_cached_verifier PASSED [ 90%]
04_Source_Code/tests/test_pipeline.py::test_v41_hierarchical_parent_ttp_metrics PASSED [ 93%]
04_Source_Code/tests/test_pipeline.py::test_v41_ioc_fp_taxonomy_audit PASSED [ 96%]
04_Source_Code/tests/test_pipeline.py::test_v41_executive_scorecard_generation PASSED [100%]

======================== 30 passed in 73.61s (0:01:13) ========================
```

### 3.3 Batch Pipeline (`cti-verify batch --verifier attack_bert`)
```text
$ C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\cti-verify.exe batch --verifier attack_bert
(exit=0)
Ready: 706 ATT&CK techniques, 4090 procedures, 975 tool priors, 114650 IPv4 
CIDRs, 860 LOLRMM domains (verifier=attack_bert).
            CTI-Verify v4.1 Pipeline Summary (Mode C — Offline CPU)            
┌──────────┬──────┬───────┬──────┬──────┬────────┬─────────┬─────────┬────────┐
│ Advisory │ IoCs │ Filt. │ TTPs │ STIX │ YARA-X │ pySigma │ Ground. │   Time │
├──────────┼──────┼───────┼──────┼──────┼────────┼─────────┼─────────┼────────┤
│ AA23-28… │   24 │     2 │   10 │    0 │     OK │      OK │  100.0% │  3.49s │
│ AA23-32… │   33 │     9 │    9 │    0 │     OK │      OK │  100.0% │  9.56s │
│ AA23-33… │    0 │     1 │    6 │    0 │     OK │      OK │  100.0% │  3.01s │
│ AA23-35… │   36 │     5 │    6 │    0 │     OK │      OK │  100.0% │  1.83s │
│ AA24-06… │   21 │     1 │   46 │    0 │     OK │      OK │  100.0% │  3.58s │
│ AA24-10… │   61 │    18 │   67 │    0 │     OK │      OK │  100.0% │ 11.47s │
│ AA24-13… │   11 │     2 │   12 │    0 │     OK │      OK │  100.0% │  3.26s │
│ AA24-20… │  197 │    25 │   27 │    0 │     OK │      OK │  100.0% │ 11.49s │
│ AA24-24… │   29 │     4 │   18 │    0 │     OK │      OK │  100.0% │  3.54s │
│ AA24-24… │  226 │    11 │   40 │    0 │     OK │      OK │  100.0% │ 11.91s │
│ AA25-07… │   34 │     8 │   42 │    0 │     OK │      OK │  100.0% │  7.19s │
│ AA25-20… │   38 │    10 │   28 │    0 │     OK │      OK │  100.0% │  5.03s │
│ AA26-09… │   21 │     0 │    3 │    0 │     OK │      OK │  100.0% │  2.80s │
│ AA26-20… │   47 │    12 │   36 │    0 │     OK │      OK │  100.0% │  5.05s │
│ AA26-22… │   28 │     5 │   42 │    0 │     OK │      OK │  100.0% │  4.73s │
│ AA26-28… │  795 │    21 │   18 │    0 │     OK │      OK │  100.0% │ 11.80s │
│ AA26-29… │   24 │     1 │   33 │    0 │     OK │      OK │  100.0% │  4.17s │
└──────────┴──────┴───────┴──────┴──────┴────────┴─────────┴─────────┴────────┘

Warning: You are sending unauthenticated requests to the HF Hub. Please set a HF_TOKEN to enable higher rate limits and faster downloads.

Loading weights:   0%|          | 0/199 [00:00<?, ?it/s]
Loading weights: 100%|██████████| 199/199 [00:00<00:00, 39844.69it/s]
```

### 3.4 Cross-Campaign Correlation (`cti-verify correlate`)
```text
$ C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\cti-verify.exe correlate
(exit=0)
┌─────────────────────────────────────────────────────────────────────┐
│ Cross-Campaign Correlation                                          │
│ Advisories: 17 | Shared CVEs: 8 | Shared TTPs: 103 | Shared IoCs: 0 │
└─────────────────────────────────────────────────────────────────────┘
```

### 3.5 Adversarial Noise Stress Test (`cti-verify stress-test`)
```text
$ C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\cti-verify.exe stress-test
(exit=0)
Adversarial Stress Test (6 advisories × 12 decoys)               
┌───────────────┬──────────────┬───────────────┬──────────────┬───────────────┐
│               │              │            TP │         STIX │    Final STIX │
│ System        │ FP Injection │  Preservation │    Rejection │           Err │
├───────────────┼──────────────┼───────────────┼──────────────┼───────────────┤
│ B1 Regex-Only │       100.0% │        100.0% │         0.0% │        100.0% │
│ CTI-Verify    │         0.0% │        100.0% │       100.0% │          0.0% │
│ v4.1          │              │               │              │               │
└───────────────┴──────────────┴───────────────┴──────────────┴───────────────┘
```

### 3.6 Dual Benchmark & Executive Scorecard (`cti-verify eval --ablation --blind`)
```text
$ C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\cti-verify.exe eval --ablation --blind
(exit=0)
Standard CISA Benchmark (17 advisories)                    
┌────────┬────────┬────────┬────────┬───────┬────────┬───────┬────────┬───────┐
│        │        │        │        │ Stri… │ Parent │  STIX │        │   Avg │
│ System │  IoC P │ IoC F1 │ IoC FP │    F1 │     F1 │ Err % │ Groun… │  Time │
├────────┼────────┼────────┼────────┼───────┼────────┼───────┼────────┼───────┤
│ B1_Re… │ 0.8241 │ 0.8162 │    317 │ 0.56… │ 0.6331 │ 100.… │   0.0% │ 0.18s │
│ Mode_… │ 0.8991 │ 0.8440 │    164 │ 0.80… │ 0.8328 │  0.0% │ 100.0% │ 0.95s │
│ Mode_… │ 0.8991 │ 0.8440 │    164 │ 0.84… │ 0.8656 │  0.0% │ 100.0% │ 0.89s │
│ Mode_… │ 0.8991 │ 0.8440 │    164 │ 0.79… │ 0.8419 │  0.0% │ 100.0% │ 5.31s │
└────────┴────────┴────────┴────────┴───────┴────────┴───────┴────────┴───────┘
           Blind-Prose Benchmark (ZERO ATT&CK IDs / Summary Tables)            
┌──────────────┬────────┬────────┬───────────┬───────────┬─────────┬──────────┐
│ System       │  TTP P │  TTP R │ Strict F1 │ Parent F1 │ Ground. │ Avg Time │
├──────────────┼────────┼────────┼───────────┼───────────┼─────────┼──────────┤
│ B1_Blind_Re… │ 0.2238 │ 0.1658 │    0.1739 │    0.2520 │    0.0% │    0.15s │
│ Mode_C_Fast… │ 0.4062 │ 0.1010 │    0.1081 │    0.1467 │  100.0% │    0.18s │
│ Mode_C_Sema… │ 0.2567 │ 0.2487 │    0.1889 │    0.2713 │  100.0% │    0.74s │
│ Mode_C_ATTA… │ 0.1880 │ 0.4378 │    0.2089 │    0.3201 │  100.0% │    4.42s │
│ Mode_C_Secu… │ 0.1942 │ 0.4534 │    0.2162 │    0.3248 │  100.0% │    6.57s │
└──────────────┴────────┴────────┴───────────┴───────────┴─────────┴──────────┘
┌─────────────────────────────────────────────────────────────────────────────┐
│ IoC Precision (Strict): 89.91% (+7.50 pp, p=0.0007)  |  FP Reduction:       │
│ 48.26%                                                                      │
│ FP Taxonomy: 66 unlisted CVEs, 42 unlisted hashes, 56 residual noise FPs  | │
│ Eff. Noise-Only P: 96.31%                                                   │
│ Scorecard:                                                                  │
│ C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\06_Result │
│ s_or_Expected_Output\executive_scorecard.html                               │
└─────────────────────────────────────────────────────────────────────────────┘


Loading weights:   0%|          | 0/103 [00:00<?, ?it/s]
Loading weights: 100%|██████████| 103/103 [00:00<00:00, 3315.81it/s]
Warning: You are sending unauthenticated requests to the HF Hub. Please set a HF_TOKEN to enable higher rate limits and faster downloads.

Loading weights:   0%|          | 0/199 [00:00<?, ?it/s]
Loading weights: 100%|██████████| 199/199 [00:00<00:00, 28426.76it/s]

Loading weights:   0%|          | 0/199 [00:00<?, ?it/s]
Loading weights: 100%|██████████| 199/199 [00:00<00:00, 14208.54it/s]

Loading weights:   0%|          | 0/138 [00:00<?, ?it/s]
Loading weights:  16%|█▌        | 22/138 [00:00<00:00, 207.45it/s]
Loading weights:  31%|███       | 43/138 [00:00<00:00, 138.10it/s]
Loading weights: 100%|██████████| 138/138 [00:00<00:00, 462.23it/s]
```

## 4. Standard & Blind-Prose Domain-Model Progression (`evaluation_summary.json`)
- **Paired CISA Advisories:** `17` | **ATT&CK Techniques:** `706` | **STIX Procedures Indexed:** `4090` | **Tool Priors:** `975` | **LOLRMM Recovered:** `3`
- **Effective Verifiers:** MiniLM=`minilm` | ATTACK-BERT=`attack_bert` | Rerank=`rerank`

### 4.1 Standard CISA Benchmark (With Explicit IDs)
| System | IoC TP | IoC FP | IoC Precision | IoC F1 | TTP P | TTP R | Strict Macro-F1 | Parent Macro-F1 | STIX Err % | Grounding % | Avg Time (s) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **B1_Regex_Only** | 1485 | 317 | 0.8241 | 0.8162 | 0.4870 | 0.9197 | 0.5606 | 0.6331 | 100.00% | 0.00% | 0.1769 |
| **Mode_C_Fast_TFIDF** | 1461 | 164 | 0.8991 | 0.8440 | 0.7848 | 0.9067 | 0.8023 | 0.8328 | 0.00% | 100.00% | 0.9477 |
| **Mode_C_Semantic_MiniLM** | 1461 | 164 | 0.8991 | 0.8440 | 0.8635 | 0.9016 | 0.8489 | 0.8656 | 0.00% | 100.00% | 0.8883 |
| **Mode_C_ATTACK_BERT** | 1461 | 164 | 0.8991 | 0.8440 | 0.7833 | 0.8990 | 0.7955 | 0.8419 | 0.00% | 100.00% | 5.3058 |

### 4.2 Blind-Prose Benchmark (ZERO ATT&CK IDs / Summary Tables)
| System | TTP P | TTP R | Strict Macro-F1 | Parent Macro-F1 | Grounding % | Avg Time (s) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **B1_Blind_Regex** | 0.2238 | 0.1658 | 0.1739 | 0.2520 | 0.00% | 0.1474 |
| **Mode_C_Fast_TFIDF_Blind** | 0.4062 | 0.1010 | 0.1081 | 0.1467 | 100.00% | 0.1763 |
| **Mode_C_Semantic_MiniLM_Blind** | 0.2567 | 0.2487 | 0.1889 | 0.2713 | 100.00% | 0.7433 |
| **Mode_C_ATTACK_BERT_Blind** | 0.1880 | 0.4378 | 0.2089 | 0.3201 | 100.00% | 4.4178 |
| **Mode_C_SecureBERT2_Rerank_Blind** | 0.1942 | 0.4534 | 0.2162 | 0.3248 | 100.00% | 6.5714 |

### 4.3 IoC False-Positive Taxonomy Audit
- **Strict STIX TP:** `1461` | **Total Strict FPs:** `164`
- **Unlisted Narrative CVEs:** `66` | **Unlisted Narrative Hashes:** `42` | **True Residual Noise FPs:** `56` (`{'ipv4': 19, 'url': 8, 'domain': 29}`)
- **Strict STIX Precision:** `0.8991` | **Effective Noise-Only Precision (strict TP):** `0.9631` | **Effective Noise-Only Precision (incl. narrative CVEs/hashes):** `0.9655`

### 4.4 Paired Wilcoxon Signed-Rank & Bootstrap 95% CI
| Comparison | n | Mean Diff | 95% CI Low | 95% CI High | Wilcoxon p | Sig (p<0.05) |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `tfidf_vs_b1_ioc_precision` | 17 | +0.1032 | +0.0667 | +0.1415 | 0.000655 | True |
| `tfidf_vs_b1_ioc_f1` | 17 | +0.0555 | +0.0332 | +0.0806 | 0.000803 | True |
| `tfidf_vs_b1_ttp_macro_f1` | 17 | +0.2417 | +0.1793 | +0.3164 | 0.000015 | True |
| `minilm_vs_b1_ttp_macro_f1` | 17 | +0.2883 | +0.2201 | +0.3647 | 0.000015 | True |
| `minilm_vs_tfidf_ttp_macro_f1` | 17 | +0.0466 | +0.0065 | +0.0940 | 0.059739 | False |
| `attack_bert_vs_b1_ttp_macro_f1` | 17 | +0.2349 | +0.1744 | +0.3050 | 0.000015 | True |
| `attack_bert_vs_b1_parent_ttp_macro_f1` | 17 | +0.2088 | +0.1484 | +0.2786 | 0.000015 | True |
| `attack_bert_vs_minilm_ttp_macro_f1` | 17 | -0.0533 | -0.1008 | -0.0218 | 0.004649 | True |
| `blind_tfidf_vs_b1_ttp_macro_f1` | 17 | -0.0658 | -0.1168 | -0.0127 | 0.038575 | True |
| `blind_minilm_vs_b1_ttp_macro_f1` | 17 | +0.0151 | -0.0443 | +0.0753 | 0.605035 | False |
| `blind_attack_bert_vs_b1_ttp_macro_f1` | 17 | +0.0350 | -0.0156 | +0.0854 | 0.206894 | False |
| `blind_attack_bert_vs_minilm_ttp_macro_f1` | 17 | +0.0200 | -0.0177 | +0.0529 | 0.280531 | False |
| `blind_attack_bert_vs_b1_parent_ttp_macro_f1` | 17 | +0.0682 | +0.0034 | +0.1343 | 0.071411 | False |
| `blind_attack_bert_vs_minilm_parent_ttp_macro_f1` | 17 | +0.0488 | +0.0058 | +0.0927 | 0.053474 | False |
| `blind_rerank_vs_b1_ttp_macro_f1` | 17 | +0.0424 | -0.0076 | +0.0902 | 0.108941 | False |
| `blind_rerank_vs_b1_parent_ttp_macro_f1` | 17 | +0.0728 | +0.0065 | +0.1356 | 0.049422 | True |
| `blind_rerank_vs_minilm_ttp_macro_f1` | 17 | +0.0273 | -0.0162 | +0.0642 | 0.278707 | False |
| `blind_rerank_vs_minilm_parent_ttp_macro_f1` | 17 | +0.0534 | +0.0001 | +0.1044 | 0.111769 | False |

## 5. Cross-Campaign Correlation Summary
- **Advisories Linked:** `17` | **Shared CVEs:** `8` | **Shared TTPs:** `103` | **Shared IoCs:** `0`
- **Graph:** `C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\06_Results_or_Expected_Output\campaign_correlation\campaign_correlation_graph.html` | **Heatmap:** `C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\06_Results_or_Expected_Output\campaign_correlation\campaign_heatmap_navigator.json`

## 6. Adversarial Noise Robustness Stress Test
- **Tested:** `6` advisories × `12` decoys + `3` malformed STIX objects
- **B1 Regex-Only:** FP Injection `100.0%` | TP Preservation `100.0%` | STIX Rejection `0.0%` | Final STIX Err `100.0%`
- **CTI-Verify v4.1:** FP Injection `0.0%` | TP Preservation `100.0%` | STIX Rejection `100.0%` | Final STIX Err `0.0%`
