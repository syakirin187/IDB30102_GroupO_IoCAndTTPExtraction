# TECH_REALITY.md — CTI-Verify v4.3 Scientific Integrity & Holdout Audit Snapshot

> **Generated:** 2027-01-01 15:36:14 UTC  
> **Project:** `IDB30102_GroupO_ExplainableHybridCTI` / `CTI-Verify v4.3` (Frozen Engine, Zero-Peeking Auto-Regime, Full-Context B2, Unseen Holdouts)  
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
│   └── test_pipeline.py (41,773 bytes)
├── __init__.py (499 bytes)
├── api.py (6,281 bytes)
├── app.py (20,994 bytes)
├── attack_mapper.py (54,152 bytes)
├── baselines.py (13,281 bytes)
├── cli.py (35,076 bytes)
├── correlator.py (11,032 bytes)
├── evaluate.py (60,448 bytes)
├── explainer.py (7,733 bytes)
├── exporters.py (54,789 bytes)
├── ingest.py (19,759 bytes)
├── ioc_extractor.py (7,646 bytes)
├── misp_filter.py (21,049 bytes)
├── openrouter_client.py (12,638 bytes)
├── README.md (1,967 bytes)
├── stix_builder.py (12,466 bytes)
└── stress_test.py (11,773 bytes)
05_Data_or_Sample_Input/
├── advisories/ (35 items)
├── fixtures/ (4 items)
├── holdout_advisories/ (13 items)
├── holdout_non_cisa/ (4 items)
├── kb/ (6 items)
├── llm_cache/ (115 items)
├── fetch_data.py (25,388 bytes)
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
├── ablation_and_pr_curve.png (134,840 bytes)
├── benchmark_comparison.png (111,723 bytes)
├── blind_vs_standard_ablation.png (117,159 bytes)
├── evaluation_summary.csv (1,698 bytes)
├── evaluation_summary.json (224,759 bytes)
├── executive_scorecard.html (28,069 bytes)
├── fp_taxonomy_audit_sample.csv (5,002 bytes)
├── holdout_evaluation.json (11,092 bytes)
├── README.md (1,510 bytes)
├── stress_test_chart.png (66,085 bytes)
└── stress_test_summary.json (4,899 bytes)
```

## 3. Executed Verification Commands
### 3.1 Environment Doctor (`cti-verify doctor`)
```text
$ C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\cti-verify.exe doctor
(exit=0)
CTI-Verify v4.3 Environment Doctor                       
┌─────────────────────────────────────┬────────┬──────────────────────────────┐
│ Component                           │ Status │ Details                      │
├─────────────────────────────────────┼────────┼──────────────────────────────┤
│ Python                              │ OK     │ 3.12.10                      │
│ pkg:ioc-finder                      │ OK     │ 9.4.1                        │
│ pkg:tldextract                      │ OK     │ 5.4.0                        │
│ pkg:pymispwarninglists              │ OK     │ 1.7.0                        │
│ pkg:mitreattack-python              │ OK     │ 6.5.0                        │
│ pkg:rank-bm25                       │ OK     │ 0.2.2                        │
│ pkg:scikit-learn                    │ OK     │ 1.10.0                       │
│ pkg:scipy                           │ OK     │ 1.18.1                       │
│ pkg:PyYAML                          │ OK     │ 6.0.5                        │
│ pkg:stix2                           │ OK     │ 3.0.2                        │
│ pkg:stix2-validator                 │ OK     │ 3.3.2                        │
│ pkg:Jinja2                          │ OK     │ 3.1.6                        │
│ pkg:requests                        │ OK     │ 2.34.2                       │
│ pkg:beautifulsoup4                  │ OK     │ 4.15.0                       │
│ pkg:yara-x                          │ OK     │ 1.25.0                       │
│ pkg:pysigma                         │ OK     │ 2.6.0                        │
│ pkg:pysigma-backend-splunk          │ OK     │ 3.3.0                        │
│ pkg:pysigma-backend-elasticsearch   │ OK     │ 2.3.0                        │
│ pkg:typer                           │ OK     │ 0.35.0                       │
│ pkg:rich                            │ OK     │ 15.0.0                       │
│ pkg:pypdf                           │ OK     │ 7.4.2                        │
│ pkg:streamlit                       │ OK     │ 1.69.0                       │
│ pkg:networkx                        │ OK     │ 3.7                          │
│ pkg:pyvis                           │ OK     │ 0.3.2                        │
│ pkg:plotly                          │ OK     │ 7.3.0                        │
│ pkg:matplotlib                      │ OK     │ 3.11.2                       │
│ pkg:fastapi                         │ OK     │ 0.170.9                      │
│ pkg:uvicorn                         │ OK     │ 0.58.0                       │
│ pkg:python-multipart                │ OK     │ 0.0.37                       │
│ pkg:httpx                           │ OK     │ 0.29.0                       │
│ pkg:sentence-transformers           │ OK     │ 6.3.0                        │
│ pkg:torch                           │ OK     │ 2.16.0+cpu                   │
│ KB:enterprise-attack.json           │ OK     │ 55,674,127 bytes             │
│ KB:attack_bert_cache.npz            │ OK     │ 12,035,796 bytes             │
│ KB:rmm_tools.json                   │ OK     │ 2,291,282 bytes              │
│ Fallback:lolrmm_fallback.json       │ OK     │ 5,692 bytes                  │
│ Cache:llm_cache (OpenRouter $0)     │ OK     │ 115 sanitized responses      │
│ Guard:OpenRouter Allowlist          │ OK     │ 3 NVIDIA :free models locked │
│ Env:OPENROUTER_API_KEY              │ SET    │ masked (never logged)        │
│ HF:basel/ATTACK-BERT                │ OK     │ cached locally               │
│ HF:cisco-ai/SecureBERT2.0-cross_en… │ OK     │ cached locally               │
│ Gate:yara-x compile                 │ OK     │ compiled test rule           │
│ Gate:pySigma Splunk+Elastic         │ OK     │ compiled SPL + Lucene        │
│ Gate:stix2-validator                │ OK     │ 0 errors                     │
└─────────────────────────────────────┴────────┴──────────────────────────────┘
```

### 3.2 Full Test Suite (`pytest`, 39 tests incl. zero-peeking, B2 full-context, holdout, FP CSV, live HTTP & Streamlit smokes)
```text
$ C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\python.exe -m pytest -v 04_Source_Code/tests/test_pipeline.py
(exit=0)
============================= test session starts =============================
platform win32 -- Python 3.12.10, pytest-9.2.0, pluggy-1.7.0 -- C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\python.exe
cachedir: .pytest_cache
rootdir: C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3
configfile: pytest.ini
plugins: anyio-4.17.0, huggingface_hub-2.9.0, platformdirs-4.16.0
collecting ... collected 39 items

04_Source_Code/tests/test_pipeline.py::test_i1_ingest_and_exact_offsets PASSED [  2%]
04_Source_Code/tests/test_pipeline.py::test_i1_ioc_extraction_and_misp_filtering PASSED [  5%]
04_Source_Code/tests/test_pipeline.py::test_i2_attack_mapper_offline_kb PASSED [  7%]
04_Source_Code/tests/test_pipeline.py::test_i3_explainer_grounding_and_html PASSED [ 10%]
04_Source_Code/tests/test_pipeline.py::test_i4_stix_bundle_zero_errors_and_quarantine PASSED [ 12%]
04_Source_Code/tests/test_pipeline.py::test_i4_evaluation_harness_and_baselines PASSED [ 15%]
04_Source_Code/tests/test_pipeline.py::test_u1_attack_mapper_cosine_floor_rationale PASSED [ 17%]
04_Source_Code/tests/test_pipeline.py::test_u2_pdf_and_raw_text_ingestion PASSED [ 20%]
04_Source_Code/tests/test_pipeline.py::test_u3_navigator_layer_and_pyvis_graph PASSED [ 23%]
04_Source_Code/tests/test_pipeline.py::test_u4_cli_typer_invocation PASSED [ 25%]
04_Source_Code/tests/test_pipeline.py::test_v3_lolrmm_dual_use_recovery_vs_benign_blog PASSED [ 28%]
04_Source_Code/tests/test_pipeline.py::test_v3_minilm_verifier_or_clean_fallback PASSED [ 30%]
04_Source_Code/tests/test_pipeline.py::test_v3_sigma_yaml_exporter PASSED [ 33%]
04_Source_Code/tests/test_pipeline.py::test_v3_yara_rule_exporter PASSED [ 35%]
04_Source_Code/tests/test_pipeline.py::test_v3_misp_event_json_exporter PASSED [ 38%]
04_Source_Code/tests/test_pipeline.py::test_v3_cross_campaign_correlator PASSED [ 41%]
04_Source_Code/tests/test_pipeline.py::test_v3_stress_test_and_cli_subcommands PASSED [ 43%]
04_Source_Code/tests/test_pipeline.py::test_v4_tfidf_speed_regression PASSED [ 46%]
04_Source_Code/tests/test_pipeline.py::test_v4_blind_redaction_and_prose_ttp_extraction PASSED [ 48%]
04_Source_Code/tests/test_pipeline.py::test_v4_cross_encoder_reranker PASSED [ 51%]
04_Source_Code/tests/test_pipeline.py::test_v4_yarax_and_pysigma_compiler_gates PASSED [ 53%]
04_Source_Code/tests/test_pipeline.py::test_v4_case_pack_zip_export PASSED [ 56%]
04_Source_Code/tests/test_pipeline.py::test_v4_fastapi_health_and_analyze PASSED [ 58%]
04_Source_Code/tests/test_pipeline.py::test_v4_doctor_and_stress_test_tp_preservation PASSED [ 61%]
04_Source_Code/tests/test_pipeline.py::test_v41_section_role_classifier PASSED [ 64%]
04_Source_Code/tests/test_pipeline.py::test_v41_procedure_graph_and_tool_priors PASSED [ 66%]
04_Source_Code/tests/test_pipeline.py::test_v41_attack_bert_cached_verifier PASSED [ 69%]
04_Source_Code/tests/test_pipeline.py::test_v41_hierarchical_parent_ttp_metrics PASSED [ 71%]
04_Source_Code/tests/test_pipeline.py::test_v41_ioc_fp_taxonomy_audit PASSED [ 74%]
04_Source_Code/tests/test_pipeline.py::test_v41_executive_scorecard_generation PASSED [ 76%]
04_Source_Code/tests/test_pipeline.py::test_v42_openrouter_free_model_allowlist_guard PASSED [ 79%]
04_Source_Code/tests/test_pipeline.py::test_v42_blind_precision_margin_and_aggregation PASSED [ 82%]
04_Source_Code/tests/test_pipeline.py::test_v42_b2_and_mode_d_offline_anti_hallucination PASSED [ 84%]
04_Source_Code/tests/test_pipeline.py::test_v42_live_uvicorn_http_smoke PASSED [ 87%]
04_Source_Code/tests/test_pipeline.py::test_v42_live_streamlit_headless_boot_smoke PASSED [ 89%]
04_Source_Code/tests/test_pipeline.py::test_v43_automatic_anchor_regime_no_peeking PASSED [ 92%]
04_Source_Code/tests/test_pipeline.py::test_v43_b2_full_context_offline PASSED [ 94%]
04_Source_Code/tests/test_pipeline.py::test_v43_holdout_evaluation_runner PASSED [ 97%]
04_Source_Code/tests/test_pipeline.py::test_v43_fp_taxonomy_audit_sample_csv PASSED [100%]

======================= 39 passed in 136.61s (0:02:16) ========================
```

### 3.3 Development Dual Benchmark (`cti-verify eval --ablation --blind --llm-baseline`)
```text
$ C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\cti-verify.exe eval --ablation --blind --llm-baseline
(exit=0)
Standard CISA Benchmark (17 advisories)                    
┌────────┬────────┬────────┬────────┬───────┬────────┬───────┬────────┬───────┐
│        │        │        │        │ Stri… │ Parent │  STIX │        │   Avg │
│ System │  IoC P │ IoC F1 │ IoC FP │    F1 │     F1 │ Err % │ Groun… │  Time │
├────────┼────────┼────────┼────────┼───────┼────────┼───────┼────────┼───────┤
│ B1_Re… │ 0.8241 │ 0.8162 │    317 │ 0.56… │ 0.6331 │ 100.… │   0.0% │ 0.13s │
│ B2_Ze… │ 0.4920 │ 0.0909 │     95 │ 0.69… │ 0.7347 │ 100.… │   0.0% │ 20.1… │
│ B2_Ze… │ 0.8763 │ 0.1611 │     23 │ 0.51… │ 0.5247 │ 100.… │   0.0% │ 45.7… │
│ Mode_… │ 0.8991 │ 0.8440 │    164 │ 0.80… │ 0.8328 │  0.0% │ 100.0% │ 0.85s │
│ Mode_… │ 0.8991 │ 0.8440 │    164 │ 0.84… │ 0.8656 │  0.0% │ 100.0% │ 0.83s │
│ Mode_… │ 0.8991 │ 0.8440 │    164 │ 0.76… │ 0.8134 │  0.0% │ 100.0% │ 5.04s │
│ Mode_… │ 0.8991 │ 0.8440 │    164 │ 0.80… │ 0.8333 │  0.0% │ 100.0% │ 14.7… │
└────────┴────────┴────────┴────────┴───────┴────────┴───────┴────────┴───────┘
           Blind-Prose Benchmark (ZERO ATT&CK IDs / Summary Tables)            
┌──────────────┬────────┬────────┬───────────┬───────────┬─────────┬──────────┐
│ System       │  TTP P │  TTP R │ Strict F1 │ Parent F1 │ Ground. │ Avg Time │
├──────────────┼────────┼────────┼───────────┼───────────┼─────────┼──────────┤
│ B1_Blind_Re… │ 0.2238 │ 0.1658 │    0.1739 │    0.2520 │    0.0% │    0.13s │
│ B2_Blind_Ze… │ 0.1341 │ 0.0570 │    0.0646 │    0.1044 │    0.0% │   28.64s │
│ B2_Blind_Ze… │ 0.1071 │ 0.0311 │    0.0267 │    0.0326 │    0.0% │   54.60s │
│ Mode_C_Fast… │ 0.4062 │ 0.1010 │    0.1081 │    0.1467 │  100.0% │    0.15s │
│ Mode_C_Sema… │ 0.2567 │ 0.2487 │    0.1889 │    0.2713 │  100.0% │    0.69s │
│ Mode_C_ATTA… │ 0.2900 │ 0.2772 │    0.2134 │    0.3198 │  100.0% │    4.18s │
│ Mode_C_Secu… │ 0.2332 │ 0.3238 │    0.2072 │    0.3259 │  100.0% │    5.66s │
│ Mode_D_Hybr… │ 0.2420 │ 0.0984 │    0.1082 │    0.2009 │  100.0% │   12.75s │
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
Loading weights: 100%|██████████| 103/103 [00:00<00:00, 3682.35it/s]
Warning: You are sending unauthenticated requests to the HF Hub. Please set a HF_TOKEN to enable higher rate limits and faster downloads.

Loading weights:   0%|          | 0/199 [00:00<?, ?it/s]
Loading weights: 100%|██████████| 199/199 [00:00<00:00, 32712.78it/s]

Loading weights:   0%|          | 0/199 [00:00<?, ?it/s]
Loading weights: 100%|██████████| 199/199 [00:00<00:00, 33592.24it/s]

Loading weights:   0%|          | 0/138 [00:00<?, ?it/s]
Loading weights:  14%|█▍        | 19/138 [00:00<00:00, 169.42it/s]
Loading weights:  26%|██▌       | 36/138 [00:00<00:00, 153.80it/s]
Loading weights: 100%|██████████| 138/138 [00:00<00:00, 510.02it/s]

Loading weights:   0%|          | 0/199 [00:00<?, ?it/s]
Loading weights: 100%|██████████| 199/199 [00:00<00:00, 33141.41it/s]
```

### 3.4 Zero-Touch Unseen Holdout Evaluation (`cti-verify eval --holdout`)
```text
$ C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\cti-verify.exe eval --holdout
(exit=0)
Unseen CISA Holdout — Standard (6 advisories, FROZEN engine)          
┌────────────┬────────┬────────┬───────────┬───────────┬────────────┬─────────┐
│ System     │  IoC P │ IoC F1 │ Strict F1 │ Parent F1 │ STIX Err % │ Ground. │
├────────────┼────────┼────────┼───────────┼───────────┼────────────┼─────────┤
│ B1_Regex_… │ 0.6341 │ 0.7064 │    0.6828 │    0.7592 │     100.0% │    0.0% │
│ Mode_C_Fa… │ 0.6693 │ 0.7181 │    0.7902 │    0.8418 │       0.0% │  100.0% │
│ Mode_C_Se… │ 0.6693 │ 0.7181 │    0.8110 │    0.8594 │       0.0% │  100.0% │
│ Mode_C_AT… │ 0.6693 │ 0.7181 │    0.7969 │    0.8553 │       0.0% │  100.0% │
│ B2_ZeroSh… │ 0.6792 │ 0.2642 │    0.2753 │    0.3037 │     100.0% │    0.0% │
└────────────┴────────┴────────┴───────────┴───────────┴────────────┴─────────┘
        Unseen CISA Holdout — Blind-Prose (AUTO prose_inference regime)        
┌─────────────────────────┬────────┬────────┬───────────┬───────────┬─────────┐
│ System                  │  TTP P │  TTP R │ Strict F1 │ Parent F1 │ Ground. │
├─────────────────────────┼────────┼────────┼───────────┼───────────┼─────────┤
│ B1_Blind_Regex          │ 0.2871 │ 0.1415 │    0.1954 │    0.3063 │    0.0% │
│ Mode_C_Fast_TFIDF_Blind │ 0.5676 │ 0.1024 │    0.1714 │    0.2110 │  100.0% │
│ Mode_C_Semantic_MiniLM… │ 0.3571 │ 0.1707 │    0.2375 │    0.2792 │  100.0% │
│ Mode_C_ATTACK_BERT_Bli… │ 0.3261 │ 0.1463 │    0.2073 │    0.3196 │  100.0% │
│ Mode_C_SecureBERT2_Rer… │ 0.2941 │ 0.1951 │    0.2276 │    0.3425 │  100.0% │
│ B2_Blind_ZeroShot_Nemo… │ 0.0000 │ 0.0000 │    0.0000 │    0.0000 │    0.0% │
└─────────────────────────┴────────┴────────┴───────────┴───────────┴─────────┘
                   Non-CISA Cross-Agency Holdout (3 reports)                   
┌───────┬───────┬───────┬──────┬───────┬──────┬──────┬───────┬────────┬───────┐
│ Repo… │ Agen… │ Regi… │ IoCs │ Filt. │ TTPs │ STIX │ YARA… │ pySig… │ Grou… │
├───────┼───────┼───────┼──────┼───────┼──────┼──────┼───────┼────────┼───────┤
│ CERT… │ CERT… │ pros… │    1 │     5 │    1 │    0 │    OK │     OK │ 100.… │
│ JPCE… │ JPCE… │ pros… │    6 │    17 │    2 │    0 │    OK │     OK │ 100.… │
│ UK_N… │ UK    │ pros… │    1 │     1 │    1 │    0 │    OK │     OK │ 100.… │
│       │ NCSC  │       │      │       │      │      │       │        │       │
└───────┴───────┴───────┴──────┴───────┴──────┴──────┴───────┴────────┴───────┘


Loading weights:   0%|          | 0/103 [00:00<?, ?it/s]
Loading weights: 100%|██████████| 103/103 [00:00<00:00, 3518.94it/s]
Warning: You are sending unauthenticated requests to the HF Hub. Please set a HF_TOKEN to enable higher rate limits and faster downloads.

Loading weights:   0%|          | 0/199 [00:00<?, ?it/s]
Loading weights: 100%|██████████| 199/199 [00:00<00:00, 35902.72it/s]

Loading weights:   0%|          | 0/199 [00:00<?, ?it/s]
Loading weights: 100%|██████████| 199/199 [00:00<00:00, 32134.69it/s]

Loading weights:   0%|          | 0/138 [00:00<?, ?it/s]
Loading weights:  12%|█▏        | 16/138 [00:00<00:01, 109.04it/s]
Loading weights:  20%|█▉        | 27/138 [00:00<00:01, 97.97it/s] 
Loading weights: 100%|██████████| 138/138 [00:00<00:00, 504.32it/s]
```

## 4. Development Set Results (17 Advisories, Zero-Peeking Auto-Regime)
- **Auto Regime Selector:** `True` | **B2 Status:** `16k (17/17 std, 17/17 blind) | Full120k (17/17 std, 17/17 blind)` | **Mode D Status:** `completed (17/17 std, 17/17 blind)`
- **B2 Hallucinated TTPs:** 16k=`13`, Full120k=`23` | **Mode D Hallucinations Rejected:** `206`
- **FP Taxonomy Sample CSV:** `C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\06_Results_or_Expected_Output\fp_taxonomy_audit_sample.csv`

### 4.1 Standard CISA Benchmark (With Explicit IDs)
| System | IoC TP | IoC FP | IoC Precision | IoC F1 | TTP P | TTP R | Strict F1 | Parent F1 | STIX Err % | Grounding % | Avg Time (s) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **B1_Regex_Only** | 1485 | 317 | 0.8241 | 0.8162 | 0.4870 | 0.9197 | 0.5606 | 0.6331 | 100.00% | 0.00% | 0.1285 |
| **B2_ZeroShot_Nemotron_16k** | 92 | 95 | 0.4920 | 0.0909 | 0.9077 | 0.6114 | 0.6959 | 0.7347 | 100.00% | 0.00% | 20.1279 |
| **B2_ZeroShot_Nemotron_FullContext** | 163 | 23 | 0.8763 | 0.1611 | 0.9459 | 0.5440 | 0.5146 | 0.5247 | 100.00% | 0.00% | 45.7870 |
| **Mode_C_Fast_TFIDF** | 1461 | 164 | 0.8991 | 0.8440 | 0.7848 | 0.9067 | 0.8023 | 0.8328 | 0.00% | 100.00% | 0.8481 |
| **Mode_C_Semantic_MiniLM** | 1461 | 164 | 0.8991 | 0.8440 | 0.8635 | 0.9016 | 0.8489 | 0.8656 | 0.00% | 100.00% | 0.8291 |
| **Mode_C_ATTACK_BERT** | 1461 | 164 | 0.8991 | 0.8440 | 0.7259 | 0.8990 | 0.7624 | 0.8134 | 0.00% | 100.00% | 5.0358 |
| **Mode_D_Hybrid_Nemotron** | 1461 | 164 | 0.8991 | 0.8440 | 0.8529 | 0.9016 | 0.8062 | 0.8333 | 0.00% | 100.00% | 14.7768 |

### 4.2 Blind-Prose Benchmark (0 Anchors -> Automatic `prose_inference` Regime)
| System | TTP P | TTP R | Strict F1 | Parent F1 | Grounding % | Avg Time (s) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **B1_Blind_Regex** | 0.2238 | 0.1658 | 0.1739 | 0.2520 | 0.00% | 0.1255 |
| **B2_Blind_ZeroShot_Nemotron_16k** | 0.1341 | 0.0570 | 0.0646 | 0.1044 | 0.00% | 28.6405 |
| **B2_Blind_ZeroShot_Nemotron_FullContext** | 0.1071 | 0.0311 | 0.0267 | 0.0326 | 0.00% | 54.5970 |
| **Mode_C_Fast_TFIDF_Blind** | 0.4062 | 0.1010 | 0.1081 | 0.1467 | 100.00% | 0.1516 |
| **Mode_C_Semantic_MiniLM_Blind** | 0.2567 | 0.2487 | 0.1889 | 0.2713 | 100.00% | 0.6864 |
| **Mode_C_ATTACK_BERT_Blind** | 0.2900 | 0.2772 | 0.2134 | 0.3198 | 100.00% | 4.1849 |
| **Mode_C_SecureBERT2_Rerank_Blind** | 0.2332 | 0.3238 | 0.2072 | 0.3259 | 100.00% | 5.6574 |
| **Mode_D_Hybrid_Nemotron_Blind** | 0.2420 | 0.0984 | 0.1082 | 0.2009 | 100.00% | 12.7498 |

### 4.3 Paired Wilcoxon Signed-Rank & Bootstrap 95% CI
| Comparison | n | Mean Diff | 95% CI Low | 95% CI High | Wilcoxon p | Sig (p<0.05) |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `tfidf_vs_b1_ioc_precision` | 17 | +0.1032 | +0.0667 | +0.1415 | 0.000655 | True |
| `tfidf_vs_b1_ioc_f1` | 17 | +0.0555 | +0.0332 | +0.0806 | 0.000803 | True |
| `tfidf_vs_b1_ttp_macro_f1` | 17 | +0.2417 | +0.1793 | +0.3164 | 0.000015 | True |
| `minilm_vs_b1_ttp_macro_f1` | 17 | +0.2883 | +0.2201 | +0.3647 | 0.000015 | True |
| `minilm_vs_tfidf_ttp_macro_f1` | 17 | +0.0466 | +0.0065 | +0.0940 | 0.059739 | False |
| `attack_bert_vs_b1_ttp_macro_f1` | 17 | +0.2019 | +0.1400 | +0.2776 | 0.000031 | True |
| `attack_bert_vs_b1_parent_ttp_macro_f1` | 17 | +0.1803 | +0.1156 | +0.2560 | 0.000015 | True |
| `attack_bert_vs_minilm_ttp_macro_f1` | 17 | -0.0864 | -0.1263 | -0.0530 | 0.000655 | True |
| `mode_c_vs_b2_ioc_f1` | 17 | +0.5337 | +0.3614 | +0.6803 | 0.000655 | True |
| `mode_c_vs_b2_stix_error_rate` | 17 | -100.0000 | -100.0000 | -100.0000 | 0.000037 | True |
| `mode_c_vs_b2_full_ioc_f1` | 17 | +0.3518 | +0.1657 | +0.5430 | 0.003143 | True |
| `mode_c_vs_b2_full_stix_error_rate` | 17 | -100.0000 | -100.0000 | -100.0000 | 0.000037 | True |
| `mode_d_vs_b2_ioc_f1` | 17 | +0.5337 | +0.3614 | +0.6803 | 0.000655 | True |
| `mode_d_vs_b2_stix_error_rate` | 17 | -100.0000 | -100.0000 | -100.0000 | 0.000037 | True |
| `mode_d_vs_b2_std_ttp_macro_f1` | 17 | +0.1103 | +0.0092 | +0.2125 | 0.055533 | False |
| `mode_d_vs_b2_full_ioc_f1` | 17 | +0.3518 | +0.1657 | +0.5430 | 0.003143 | True |
| `mode_d_vs_b2_full_stix_error_rate` | 17 | -100.0000 | -100.0000 | -100.0000 | 0.000037 | True |
| `mode_d_vs_b2_full_std_ttp_macro_f1` | 17 | +0.2916 | +0.0746 | +0.5257 | 0.097989 | False |
| `blind_tfidf_vs_b1_ttp_macro_f1` | 17 | -0.0658 | -0.1168 | -0.0127 | 0.038575 | True |
| `blind_minilm_vs_b1_ttp_macro_f1` | 17 | +0.0151 | -0.0443 | +0.0753 | 0.605035 | False |
| `blind_attack_bert_vs_b1_ttp_macro_f1` | 17 | +0.0396 | -0.0155 | +0.0916 | 0.196033 | False |
| `blind_attack_bert_vs_minilm_ttp_macro_f1` | 17 | +0.0245 | -0.0282 | +0.0743 | 0.330536 | False |
| `blind_attack_bert_vs_b1_parent_ttp_macro_f1` | 17 | +0.0678 | -0.0052 | +0.1352 | 0.078232 | False |
| `blind_attack_bert_vs_minilm_parent_ttp_macro_f1` | 17 | +0.0484 | -0.0093 | +0.1029 | 0.140146 | False |
| `blind_rerank_vs_b1_ttp_macro_f1` | 17 | +0.0334 | -0.0185 | +0.0813 | 0.255291 | False |
| `blind_rerank_vs_b1_parent_ttp_macro_f1` | 17 | +0.0740 | +0.0080 | +0.1386 | 0.049422 | True |
| `blind_rerank_vs_minilm_ttp_macro_f1` | 17 | +0.0183 | -0.0323 | +0.0634 | 0.363488 | False |
| `blind_rerank_vs_minilm_parent_ttp_macro_f1` | 17 | +0.0546 | -0.0002 | +0.1040 | 0.047990 | True |
| `blind_attack_bert_vs_b2_full_ttp_macro_f1` | 17 | +0.1867 | +0.1123 | +0.2554 | 0.002977 | True |
| `blind_attack_bert_vs_b2_full_parent_ttp_macro_f1` | 17 | +0.2871 | +0.1806 | +0.3875 | 0.001865 | True |
| `blind_rerank_vs_b2_full_ttp_macro_f1` | 17 | +0.1805 | +0.1128 | +0.2455 | 0.001519 | True |
| `blind_rerank_vs_b2_full_parent_ttp_macro_f1` | 17 | +0.2933 | +0.1937 | +0.3856 | 0.000979 | True |
| `blind_mode_d_vs_b1_ttp_macro_f1` | 17 | -0.0657 | -0.1178 | -0.0108 | 0.038575 | True |
| `blind_mode_d_vs_b1_parent_ttp_macro_f1` | 17 | -0.0511 | -0.1317 | +0.0315 | 0.351898 | False |
| `blind_mode_d_vs_minilm_ttp_macro_f1` | 17 | -0.0808 | -0.1248 | -0.0382 | 0.007630 | True |
| `blind_mode_d_vs_b2_ttp_macro_f1` | 17 | +0.0436 | -0.0301 | +0.1057 | 0.130665 | False |
| `blind_mode_d_vs_b2_parent_ttp_macro_f1` | 17 | +0.0965 | -0.0225 | +0.1946 | 0.050461 | False |
| `blind_mode_d_vs_b2_full_ttp_macro_f1` | 17 | +0.0814 | +0.0371 | +0.1294 | 0.012515 | True |
| `blind_mode_d_vs_b2_full_parent_ttp_macro_f1` | 17 | +0.1682 | +0.0899 | +0.2504 | 0.005062 | True |

## 5. Zero-Touch Unseen Holdout Generalization (`holdout_evaluation.json`)
- **Frozen Engine:** `True` | **Unseen CISA Pairs:** `6` | **Non-CISA Reports:** `3`
- **Compiler Gates (CISA Holdout):** STIX `6/6`, YARA-X `6/6`, pySigma `6/6` | **B2 Full Hallucinated TTPs:** `2`

### 5.1 Unseen Paired CISA Holdout — Standard
| System | IoC P | IoC F1 | TTP P | TTP R | Strict F1 | Parent F1 | STIX Err % | Grounding % |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **B1_Regex_Only** | 0.6341 | 0.7064 | 0.5723 | 0.8683 | 0.6828 | 0.7592 | 100.00% | 0.00% |
| **Mode_C_Fast_TFIDF** | 0.6693 | 0.7181 | 0.7938 | 0.7512 | 0.7902 | 0.8418 | 0.00% | 100.00% |
| **Mode_C_Semantic_MiniLM** | 0.6693 | 0.7181 | 0.8580 | 0.7366 | 0.8110 | 0.8594 | 0.00% | 100.00% |
| **Mode_C_ATTACK_BERT** | 0.6693 | 0.7181 | 0.8095 | 0.7463 | 0.7969 | 0.8553 | 0.00% | 100.00% |
| **B2_ZeroShot_Nemotron_FullContext** | 0.6792 | 0.2642 | 0.9535 | 0.2000 | 0.2753 | 0.3037 | 100.00% | 0.00% |

### 5.2 Unseen Paired CISA Holdout — Blind-Prose (Auto `prose_inference`)
| System | TTP P | TTP R | Strict F1 | Parent F1 | Grounding % |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **B1_Blind_Regex** | 0.2871 | 0.1415 | 0.1954 | 0.3063 | 0.00% |
| **Mode_C_Fast_TFIDF_Blind** | 0.5676 | 0.1024 | 0.1714 | 0.2110 | 100.00% |
| **Mode_C_Semantic_MiniLM_Blind** | 0.3571 | 0.1707 | 0.2375 | 0.2792 | 100.00% |
| **Mode_C_ATTACK_BERT_Blind** | 0.3261 | 0.1463 | 0.2073 | 0.3196 | 100.00% |
| **Mode_C_SecureBERT2_Rerank_Blind** | 0.2941 | 0.1951 | 0.2276 | 0.3425 | 100.00% |
| **B2_Blind_ZeroShot_Nemotron_FullContext** | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.00% |

### 5.3 Non-CISA Cross-Agency Reports
| Report | Agency | Regime | IoCs | Filtered | TTPs | STIX Err | YARA-X | pySigma | Grounding % |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | :--- | :--- | ---: |
| **CERT_EU_SA_2026_029** | CERT-EU | `prose_inference` | 1 | 5 | 1 | 0 | OK | OK | 100.0% |
| **JPCERT_AOF_ATTACKS** | JPCERT/CC | `prose_inference` | 6 | 17 | 2 | 0 | OK | OK | 100.0% |
| **UK_NCSC_ASPNET_EXPLOIT** | UK NCSC | `prose_inference` | 1 | 1 | 1 | 0 | OK | OK | 100.0% |
