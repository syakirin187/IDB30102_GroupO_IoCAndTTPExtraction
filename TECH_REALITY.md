# TECH_REALITY.md — CTI-Verify Executed Repository Snapshot

> **Generated:** 2027-01-01 10:41:18 UTC  
> **Project:** `IDB30102_GroupO_ExplainableHybridCTI` / `CTI-Verify v2.0` (Mode C — Offline CPU Default)  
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
rank-bm25==0.2.2
requests==2.34.2
rich==15.0.0
scikit-learn==1.10.0
stix2-validator==3.3.2
stix2==3.0.2
streamlit==1.69.0
tldextract==5.4.0
typer==0.35.0
```

## 2. Repository Directory Tree
```text
04_Source_Code/
├── templates/
│   └── report.html.j2 (16,330 bytes)
├── tests/
│   └── test_pipeline.py (11,792 bytes)
├── __init__.py (476 bytes)
├── app.py (17,772 bytes)
├── attack_mapper.py (16,996 bytes)
├── baselines.py (7,935 bytes)
├── cli.py (21,823 bytes)
├── evaluate.py (19,614 bytes)
├── explainer.py (7,733 bytes)
├── exporters.py (14,118 bytes)
├── ingest.py (12,782 bytes)
├── ioc_extractor.py (6,610 bytes)
├── misp_filter.py (9,026 bytes)
├── README.md (1,760 bytes)
└── stix_builder.py (12,466 bytes)
05_Data_or_Sample_Input/
├── advisories/
│   ├── AA24-109A_akira.txt (56,065 bytes)
│   ├── AA24-109A_stix.json (87,953 bytes)
│   ├── AA24-131A_blackbasta.txt (26,487 bytes)
│   ├── AA24-131A_stix.json (13,855 bytes)
│   ├── AA25-071A_medusa.txt (49,699 bytes)
│   ├── AA25-071A_stix.json (83,805 bytes)
│   ├── AA25-203A_interlock.txt (39,039 bytes)
│   ├── AA25-203A_stix.json (73,782 bytes)
│   ├── AA26-097A_plc.txt (31,611 bytes)
│   ├── AA26-097A_stix.json (33,063 bytes)
│   ├── AA26-293A_safepay.txt (37,239 bytes)
│   ├── AA26-293A_stix.json (41,501 bytes)
│   └── manifest.json (1,472 bytes)
├── fixtures/
│   ├── sample_advisory_mini.txt (1,456 bytes)
│   ├── sample_advisory_mini_gt.json (5,209 bytes)
│   └── sample_attack_mini.json (20,407 bytes)
├── kb/
│   └── enterprise-attack.json (55,674,127 bytes)
├── fetch_data.py (10,770 bytes)
└── README.md (3,271 bytes)
06_Results_or_Expected_Output/
├── audit_logs/
│   ├── AA24-109A_akira_audit.csv (45,850 bytes)
│   ├── AA24-109A_akira_audit.json (199,554 bytes)
│   ├── AA24-131A_blackbasta_audit.csv (21,644 bytes)
│   ├── AA24-131A_blackbasta_audit.json (88,954 bytes)
│   ├── AA25-071A_medusa_audit.csv (42,239 bytes)
│   ├── AA25-071A_medusa_audit.json (174,808 bytes)
│   ├── AA25-203A_interlock_audit.csv (40,791 bytes)
│   ├── AA25-203A_interlock_audit.json (176,029 bytes)
│   ├── AA26-097A_plc_audit.csv (20,130 bytes)
│   ├── AA26-097A_plc_audit.json (87,929 bytes)
│   ├── AA26-293A_safepay_audit.csv (36,603 bytes)
│   └── AA26-293A_safepay_audit.json (155,798 bytes)
├── html_reports/
│   ├── AA24-109A_akira_report.html (298,315 bytes)
│   ├── AA24-131A_blackbasta_report.html (129,448 bytes)
│   ├── AA25-071A_medusa_report.html (257,616 bytes)
│   ├── AA25-203A_interlock_report.html (232,767 bytes)
│   ├── AA26-097A_plc_report.html (123,646 bytes)
│   └── AA26-293A_safepay_report.html (205,764 bytes)
├── navigator_layers/
│   ├── AA24-109A_akira_navigator.json (33,020 bytes)
│   ├── AA24-131A_blackbasta_navigator.json (11,515 bytes)
│   ├── AA25-071A_medusa_navigator.json (30,135 bytes)
│   ├── AA25-203A_interlock_navigator.json (22,638 bytes)
│   ├── AA26-097A_plc_navigator.json (4,094 bytes)
│   └── AA26-293A_safepay_navigator.json (17,498 bytes)
├── stix_bundles/
│   ├── AA24-109A_akira_stix21.json (187,086 bytes)
│   ├── AA24-131A_blackbasta_stix21.json (40,177 bytes)
│   ├── AA25-071A_medusa_stix21.json (126,701 bytes)
│   ├── AA25-203A_interlock_stix21.json (113,988 bytes)
│   ├── AA26-097A_plc_stix21.json (42,662 bytes)
│   └── AA26-293A_safepay_stix21.json (80,475 bytes)
├── threat_graphs/
│   ├── AA24-109A_akira_graph.html (785,298 bytes)
│   ├── AA24-131A_blackbasta_graph.html (720,168 bytes)
│   ├── AA25-071A_medusa_graph.html (763,671 bytes)
│   ├── AA25-203A_interlock_graph.html (752,986 bytes)
│   ├── AA26-097A_plc_graph.html (717,203 bytes)
│   └── AA26-293A_safepay_graph.html (736,933 bytes)
├── benchmark_comparison.png (111,899 bytes)
├── evaluation_summary.csv (385 bytes)
├── evaluation_summary.json (10,638 bytes)
└── README.md (1,228 bytes)
scripts/
└── dump_tech_reality.py (9,942 bytes)
```

## 3. Executed Verification Commands & Output
### 3.1 Offline Test Suite (`pytest`)
```text
$ C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\python.exe -m pytest -v 04_Source_Code/tests/test_pipeline.py
(exit=0)
============================= test session starts =============================
platform win32 -- Python 3.12.10, pytest-9.2.0, pluggy-1.7.0 -- C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\python.exe
cachedir: .pytest_cache
rootdir: C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3
configfile: pytest.ini
plugins: anyio-4.17.0, platformdirs-4.16.0
collecting ... collected 10 items

04_Source_Code/tests/test_pipeline.py::test_i1_ingest_and_exact_offsets PASSED [ 10%]
04_Source_Code/tests/test_pipeline.py::test_i1_ioc_extraction_and_misp_filtering PASSED [ 20%]
04_Source_Code/tests/test_pipeline.py::test_i2_attack_mapper_offline_kb PASSED [ 30%]
04_Source_Code/tests/test_pipeline.py::test_i3_explainer_grounding_and_html PASSED [ 40%]
04_Source_Code/tests/test_pipeline.py::test_i4_stix_bundle_zero_errors_and_quarantine PASSED [ 50%]
04_Source_Code/tests/test_pipeline.py::test_i4_evaluation_harness_and_baselines PASSED [ 60%]
04_Source_Code/tests/test_pipeline.py::test_u1_attack_mapper_cosine_floor_rationale PASSED [ 70%]
04_Source_Code/tests/test_pipeline.py::test_u2_pdf_and_raw_text_ingestion PASSED [ 80%]
04_Source_Code/tests/test_pipeline.py::test_u3_navigator_layer_and_pyvis_graph PASSED [ 90%]
04_Source_Code/tests/test_pipeline.py::test_u4_cli_typer_invocation PASSED [100%]

============================= 10 passed in 46.56s =============================
```

### 3.2 End-to-End Batch Pipeline (`cti-verify batch`)
```text
$ C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\cti-verify.exe batch --input-dir 05_Data_or_Sample_Input/advisories --output-dir 06_Results_or_Expected_Output
(exit=0)
┌─────────────────────────────────────────────────────┐
│ CTI-Verify Batch                                    │
│ Input: 05_Data_or_Sample_Input\advisories (6 files) │
└─────────────────────────────────────────────────────┘
Ready: Loaded 706 ATT&CK techniques from enterprise-attack.json 
(verifier=tfidf).
              CTI-Verify Pipeline Summary (Mode C — Offline CPU)               
┌─────────┬─────────┬─────────┬─────────┬────────┬─────────┬─────────┬────────┐
│         │    IoCs │  Benign │    TTPs │        │    STIX │         │        │
│ Adviso… │    Kept │ Filter… │ Verifi… │ Review │    Errs │ Ground… │ Runti… │
├─────────┼─────────┼─────────┼─────────┼────────┼─────────┼─────────┼────────┤
│ AA24-1… │      60 │      19 │      63 │    242 │       0 │  100.0% │  9.05s │
│ AA24-1… │      11 │       2 │      18 │    124 │       0 │  100.0% │  1.12s │
│ AA25-0… │      33 │      10 │      57 │    236 │       0 │  100.0% │  4.66s │
│ AA25-2… │      38 │      10 │      33 │    226 │       0 │  100.0% │  5.55s │
│ AA26-0… │      21 │       0 │       5 │    117 │       0 │  100.0% │  2.94s │
│ AA26-2… │      24 │       1 │      31 │    212 │       0 │  100.0% │  2.91s │
└─────────┴─────────┴─────────┴─────────┴────────┴─────────┴─────────┴────────┘
```

### 3.3 Comparative Evaluation (`cti-verify eval`)
```text
$ C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\cti-verify.exe eval --input-dir 05_Data_or_Sample_Input/advisories --output-dir 06_Results_or_Expected_Output
(exit=0)
RO3 Benchmark Summary (6 advisories, status=preliminary_proof_of_concept)   
┌────────┬────────┬────────┬────────┬───────┬────────┬───────┬────────┬───────┐
│        │        │        │        │   IoC │    TTP │  STIX │ Groun… │   Avg │
│ System │  IoC P │  IoC R │ IoC F1 │    FP │ Macro… │ Err % │      % │  Time │
├────────┼────────┼────────┼────────┼───────┼────────┼───────┼────────┼───────┤
│ B1     │ 0.7532 │ 0.6705 │ 0.7094 │    58 │ 0.5785 │ 100.… │   0.0% │ 0.07s │
│ Regex… │        │        │        │       │        │       │        │       │
│ Propo… │ 0.9358 │ 0.6629 │ 0.7761 │    12 │ 0.7536 │  0.0% │ 100.0% │ 4.30s │
│ Hybrid │        │        │        │       │        │       │        │       │
└────────┴────────┴────────┴────────┴───────┴────────┴───────┴────────┴───────┘
┌─────────────────────────────────────────────────────────────────────────────┐
│ IoC Precision Gain: +18.26 pp  |  Unsupported-IoC FP Reduction: 79.31%  |   │
│ Chart: 06_Results_or_Expected_Output\benchmark_comparison.png               │
└─────────────────────────────────────────────────────────────────────────────┘
```

## 4. Dataset Summary (Paired Public CISA Advisories)
| Advisory | STIX Ground Truth | GT IoCs | GT IoCs in Text (Refanged) | GT Enterprise TTPs | GT ICS TTPs | Benign IoCs Filtered |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `AA24-109A_akira` | `AA24-109A_stix.json` | 115 | 59 | 52 | 0 | 19 |
| `AA24-131A_blackbasta` | `AA24-131A_stix.json` | 6 | 6 | 9 | 0 | 2 |
| `AA25-071A_medusa` | `AA25-071A_stix.json` | 45 | 35 | 51 | 1 | 10 |
| `AA25-203A_interlock` | `AA25-203A_stix.json` | 51 | 33 | 24 | 0 | 10 |
| `AA26-097A_plc` | `AA26-097A_stix.json` | 21 | 21 | 3 | 2 | 0 |
| `AA26-293A_safepay` | `AA26-293A_stix.json` | 26 | 24 | 23 | 0 | 1 |

## 5. Aggregate RO3 Metrics (`evaluation_summary.json`)
- **ATT&CK KB:** `C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\05_Data_or_Sample_Input\kb\enterprise-attack.json` (706 techniques)
- **Verifier:** `tfidf` | **TTP Threshold:** `0.35` | **Cosine Floor:** `0.25` | **B2 LLM:** `not_requested`
- **Benchmark Chart:** `06_Results_or_Expected_Output\benchmark_comparison.png`

| System | IoC TP | IoC FP | IoC FN | IoC Precision | IoC Recall | IoC F1 | IoC Macro-F1 | TTP Precision | TTP Recall | TTP Macro-F1 | STIX 2.1 Errors | STIX Err Rate (%) | Grounding (%) | Avg Runtime (s) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **B1 Regex-Only** | 177 | 58 | 87 | 0.7532 | 0.6705 | 0.7094 | 0.7624 | 0.4982 | 0.8765 | 0.5785 | 1181 | 100.00% | 0.00% | 0.0668 |
| **Proposed Hybrid** | 175 | 12 | 89 | 0.9358 | 0.6629 | 0.7761 | 0.8171 | 0.6812 | 0.8704 | 0.7536 | 0 | 0.00% | 100.00% | 4.2982 |

- **IoC Precision Gain (Absolute):** `+18.26 percentage points`
- **Unsupported-IoC FP Reduction (Relative):** `79.31%`
- **STIX 2.1 Schema Error Rate Reduction:** `100.00 percentage points`

## 6. Sample Validated STIX 2.1 Bundle (Truncated)
Source file: `AA24-109A_akira_stix21.json`
```json
{
  "type": "bundle",
  "id": "bundle--519de00c-92da-51aa-8990-ff2a9b900918",
  "total_objects": 177,
  "sample_objects_first_3": [
    {
      "type": "identity",
      "spec_version": "2.1",
      "id": "identity--ec50994e-f3ef-5f94-b7d0-d7a1114132ad",
      "created": "2027-01-01T10:42:30.631657Z",
      "modified": "2027-01-01T10:42:30.631657Z",
      "name": "IDB30102 Group O \u2014 Explainable Hybrid CTI Framework",
      "description": "Offline CPU-only reuse-first hybrid CTI extraction and verification pipeline.",
      "identity_class": "system"
    },
    {
      "type": "vulnerability",
      "spec_version": "2.1",
      "id": "vulnerability--234e016a-7b55-5d38-b45b-3440f31d0e66",
      "created_by_ref": "identity--ec50994e-f3ef-5f94-b7d0-d7a1114132ad",
      "created": "2027-01-01T10:42:30.631657Z",
      "modified": "2027-01-01T10:42:30.631657Z",
      "name": "CVE-2020-3259",
      "description": "CVE extracted from AA24-109A_akira [4907:4920]: - CVE-2020-3259 [ Common Weakness Enumeration (CWE)-200: Exposure of Sensitive Information to an Unauthorized Actor ];",
      "external_references": [
        {
          "source_name": "cve",
          "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-3259",
          "external_id": "CVE-2020-3259"
        }
      ],
      "x_evidence_span": {
        "source_doc": "AA24-109A_akira",
        "start_char": 4907,
        "end_char": 4920,
        "sentence_idx": 34,
        "raw_match": "CVE-2020-3259",
        "confidence": 1.0,
        "verdict": "retained"
      }
    },
    {
      "type": "vulnerability",
      "spec_version": "2.1",
      "id": "vulnerability--90b934ac-0fcc-5768-b1f7-23953d876e13",
      "created_by_ref": "identity--ec50994e-f3ef-5f94-b7d0-d7a1114132ad",
      "created": "2027-01-01T10:42:30.631657Z",
      "modified": "2027-01-01T10:42:30.631657Z",
      "name": "CVE-2023-20269",
      "description": "CVE extracted from AA24-109A_akira [5026:5040]: - CVE-2023-20269 [ CWE-288: Authentication Bypass Using an Alternate Path or Channel ];",
      "external_references": [
        {
          "source_name": "cve",
          "url": "https://nvd.nist.gov/vuln/detail/CVE-2023-20269",
          "external_id": "CVE-2023-20269"
        }
      ],
      "x_evidence_span": {
        "source_doc": "AA24-109A_akira",
        "start_char": 5026,
        "end_char": 5040,
        "sentence_idx": 35,
        "raw_match": "CVE-2023-20269",
        "confidence": 1.0,
        "verdict": "retained"
      }
    }
  ]
}
```

## 7. Sample Quarantined Benign IoCs (`audit_logs/`)
```json
{
  "doc_id": "AA24-109A_akira",
  "counts": {
    "raw_iocs": 79,
    "verified_iocs": 60,
    "excluded_benign_iocs": 19,
    "verified_ttps": 63,
    "flagged_ttps": 242,
    "stix_objects": 177,
    "stix_schema_errors": 0,
    "stix_quarantined_objects": 0,
    "navigator_techniques": 68,
    "graph_nodes": 137,
    "graph_edges": 231
  },
  "sample_excluded_iocs_first_5": [
    {
      "value": "stopransomware.gov",
      "raw_match": "StopRansomware.gov",
      "ioc_type": "domain",
      "start_char": 799,
      "end_char": 817,
      "sentence_idx": 8,
      "source_sentence": "Visit StopRansomware.gov to see all #StopRansomware advisories and to learn more about other ransomware threats and no-cost resources.",
      "verdict": "excluded_benign",
      "confidence": 1.0,
      "warninglist_name": "advisory_reference_filter",
      "reason": "Official cybersecurity advisory/reference domain (stopransomware.gov); not an adversarial IoC."
    },
    {
      "value": "level.io",
      "raw_match": "level.io",
      "ioc_type": "domain",
      "start_char": 25750,
      "end_char": 25758,
      "sentence_idx": 228,
      "source_sentence": "level.exe | Trojanized level.io malicious payload.",
      "verdict": "excluded_benign",
      "confidence": 1.0,
      "warninglist_name": "Top 1,000,000 most-used sites from Tranco",
      "reason": "Event contains one or more entries from the top 1,000,000 most-used sites (https://tranco-list.eu/)."
    },
    {
      "value": "https://blogs.cisco.com/security/akira-ransomware-targeting-vpns-without-multi-factor-authentication",
      "raw_match": "https://blogs.cisco.com/security/akira-ransomware-targeting-vpns-without-multi-factor-authentication",
      "ioc_type": "url",
      "start_char": 50748,
      "end_char": 50848,
      "sentence_idx": 436,
      "source_sentence": "- Omar Santos, \u201cAkira Ransomware Targeting VPNs without Multi-Factor Authentication,\u201d Cisco Blogs (blog), Cisco , last modified August 24, 2023, https://blogs.cisco.com/security/akira-ransomware-targeting-vpns-without-multi-factor-authentication ; Heresh Zaremand, \u201cAkira Ransomware and Exploitation of Cisco Anyconnect Vulnerability CVE-2020-3259,\u201d Truesec (blog), Truesec , last modified January 29, 2024, https://www.truesec.com/hub/blog/akira-ransomware-and-exploitation-of-cisco-anyconnect-vulnerability-cve-2020-3259 ; and Trend Micro Research, \u201cRansomware Spotlight: Akira,\u201d Trend Micro , October 5, 2023, https://www.trendmicro.com/vinfo/us/security/news/ransomware-spotlight/ransomware-spotlight-akira .",
      "verdict": "excluded_benign",
      "confidence": 1.0,
      "warninglist_name": "google-chrome-crux-1million",
      "reason": "Cached Chrome Top Million Websites - top 1 million"
    },
    {
      "value": "https://www.truesec.com/hub/blog/akira-ransomware-and-exploitation-of-cisco-anyconnect-vulnerability-cve-2020-3259",
      "raw_match": "https://www.truesec.com/hub/blog/akira-ransomware-and-exploitation-of-cisco-anyconnect-vulnerability-cve-2020-3259",
      "ioc_type": "url",
      "start_char": 51011,
      "end_char": 51125,
      "sentence_idx": 436,
      "source_sentence": "- Omar Santos, \u201cAkira Ransomware Targeting VPNs without Multi-Factor Authentication,\u201d Cisco Blogs (blog), Cisco , last modified August 24, 2023, https://blogs.cisco.com/security/akira-ransomware-targeting-vpns-without-multi-factor-authentication ; Heresh Zaremand, \u201cAkira Ransomware and Exploitation of Cisco Anyconnect Vulnerability CVE-2020-3259,\u201d Truesec (blog), Truesec , last modified January 29, 2024, https://www.truesec.com/hub/blog/akira-ransomware-and-exploitation-of-cisco-anyconnect-vulnerability-cve-2020-3259 ; and Trend Micro Research, \u201cRansomware Spotlight: Akira,\u201d Trend Micro , October 5, 2023, https://www.trendmicro.com/vinfo/us/security/news/ransomware-spotlight/ransomware-spotlight-akira .",
      "verdict": "excluded_benign",
      "confidence": 1.0,
      "warninglist_name": "Top 1,000,000 most-used sites from Tranco",
      "reason": "Event contains one or more entries from the top 1,000,000 most-used sites (https://tranco-list.eu/)."
    },
    {
      "value": "https://www.trendmicro.com/vinfo/us/security/news/ransomware-spotlight/ransomware-spotlight-akira",
      "raw_match": "https://www.trendmicro.com/vinfo/us/security/news/ransomware-spotlight/ransomware-spotlight-akira",
      "ioc_type": "url",
      "start_char": 51216,
      "end_char": 51313,
      "sentence_idx": 436,
      "source_sentence": "- Omar Santos, \u201cAkira Ransomware Targeting VPNs without Multi-Factor Authentication,\u201d Cisco Blogs (blog), Cisco , last modified August 24, 2023, https://blogs.cisco.com/security/akira-ransomware-targeting-vpns-without-multi-factor-authentication ; Heresh Zaremand, \u201cAkira Ransomware and Exploitation of Cisco Anyconnect Vulnerability CVE-2020-3259,\u201d Truesec (blog), Truesec , last modified January 29, 2024, https://www.truesec.com/hub/blog/akira-ransomware-and-exploitation-of-cisco-anyconnect-vulnerability-cve-2020-3259 ; and Trend Micro Research, \u201cRansomware Spotlight: Akira,\u201d Trend Micro , October 5, 2023, https://www.trendmicro.com/vinfo/us/security/news/ransomware-spotlight/ransomware-spotlight-akira .",
      "verdict": "excluded_benign",
      "confidence": 1.0,
      "warninglist_name": "google-chrome-crux-1million",
      "reason": "Cached Chrome Top Million Websites - top 1 million"
    }
  ]
}
```
