# TECH_REALITY.md — Executed Repository Snapshot

> **Generated:** 2027-01-01 10:11:57 UTC  
> **Project:** `IDB30102_GroupO_ExplainableHybridCTI` (Mode C — Offline CPU Default)  
> **Status Label:** Preliminary Proof-of-Concept / Expected Outputs

## 1. Environment & Installed Package Versions
- **Python:** `3.12.10` (`C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\python.exe`)
- **OS:** Windows-11-10.0.26300-SP0

```text
beautifulsoup4==4.15.0
ioc_finder==9.4.1
Jinja2==3.1.6
mitreattack-python==6.5.0
pymispwarninglists==1.7.0
pytest==9.2.0
rank-bm25==0.2.2
requests==2.34.2
scikit-learn==1.10.0
stix2-validator==3.3.2
stix2==3.0.2
tldextract==5.4.0
```

## 2. Repository Directory Tree
```text
04_Source_Code/
├── templates/
│   └── report.html.j2 (10,829 bytes)
├── tests/
│   └── test_pipeline.py (7,218 bytes)
├── __init__.py (248 bytes)
├── attack_mapper.py (16,530 bytes)
├── baselines.py (7,935 bytes)
├── cli.py (8,299 bytes)
├── evaluate.py (18,884 bytes)
├── explainer.py (7,733 bytes)
├── ingest.py (8,040 bytes)
├── ioc_extractor.py (6,610 bytes)
├── misp_filter.py (8,598 bytes)
├── README.md (1,337 bytes)
└── stix_builder.py (12,466 bytes)
05_Data_or_Sample_Input/
├── advisories/
│   ├── AA25-203A_interlock.txt (39,039 bytes)
│   ├── AA25-203A_stix.json (73,782 bytes)
│   ├── AA26-097A_plc.txt (31,611 bytes)
│   ├── AA26-097A_stix.json (33,063 bytes)
│   ├── AA26-293A_safepay.txt (37,239 bytes)
│   ├── AA26-293A_stix.json (41,501 bytes)
│   └── manifest.json (849 bytes)
├── fixtures/
│   ├── sample_advisory_mini.txt (1,456 bytes)
│   ├── sample_advisory_mini_gt.json (5,209 bytes)
│   └── sample_attack_mini.json (20,407 bytes)
├── kb/
│   └── enterprise-attack.json (55,674,127 bytes)
├── fetch_data.py (10,066 bytes)
└── README.md (2,710 bytes)
06_Results_or_Expected_Output/
├── audit_logs/
│   ├── AA25-203A_interlock_audit.csv (38,739 bytes)
│   ├── AA25-203A_interlock_audit.json (173,599 bytes)
│   ├── AA26-097A_plc_audit.csv (19,068 bytes)
│   ├── AA26-097A_plc_audit.json (86,503 bytes)
│   ├── AA26-293A_safepay_audit.csv (34,662 bytes)
│   └── AA26-293A_safepay_audit.json (153,483 bytes)
├── html_reports/
│   ├── AA25-203A_interlock_report.html (182,216 bytes)
│   ├── AA26-097A_plc_report.html (95,706 bytes)
│   └── AA26-293A_safepay_report.html (158,067 bytes)
├── stix_bundles/
│   ├── AA25-203A_interlock_stix21.json (113,988 bytes)
│   ├── AA26-097A_plc_stix21.json (42,662 bytes)
│   └── AA26-293A_safepay_stix21.json (80,475 bytes)
├── evaluation_summary.csv (372 bytes)
├── evaluation_summary.json (6,076 bytes)
└── README.md (954 bytes)
scripts/
└── dump_tech_reality.py (9,499 bytes)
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
plugins: platformdirs-4.16.0
collecting ... collected 6 items

04_Source_Code/tests/test_pipeline.py::test_i1_ingest_and_exact_offsets PASSED [ 16%]
04_Source_Code/tests/test_pipeline.py::test_i1_ioc_extraction_and_misp_filtering PASSED [ 33%]
04_Source_Code/tests/test_pipeline.py::test_i2_attack_mapper_offline_kb PASSED [ 50%]
04_Source_Code/tests/test_pipeline.py::test_i3_explainer_grounding_and_html PASSED [ 66%]
04_Source_Code/tests/test_pipeline.py::test_i4_stix_bundle_zero_errors_and_quarantine PASSED [ 83%]
04_Source_Code/tests/test_pipeline.py::test_i4_evaluation_harness_and_baselines PASSED [100%]

============================= 6 passed in 31.06s ==============================
```

### 3.2 End-to-End Pipeline (`cli.py`)
```text
$ C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\python.exe 04_Source_Code/cli.py --input-dir 05_Data_or_Sample_Input/advisories --output-dir 06_Results_or_Expected_Output
(exit=0)
[INIT] Loading CIRCL MISP Warninglists & MITRE ATT&CK KB (verifier=tfidf)...
[INIT] Loaded 706 ATT&CK techniques from enterprise-attack.json
[OK] AA25-203A_interlock | IoCs: 38 kept / 10 benign filtered | TTPs: 33 verified / 226 review | STIX errs: 0 | Grounding: 100.0% | Runtime: 5.47s
[OK] AA26-097A_plc | IoCs: 21 kept / 0 benign filtered | TTPs: 5 verified / 117 review | STIX errs: 0 | Grounding: 100.0% | Runtime: 2.93s
[OK] AA26-293A_safepay | IoCs: 24 kept / 1 benign filtered | TTPs: 31 verified / 212 review | STIX errs: 0 | Grounding: 100.0% | Runtime: 2.91s
```

### 3.3 Comparative Evaluation (`evaluate.py`)
```text
$ C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\.venv\Scripts\python.exe 04_Source_Code/evaluate.py --input-dir 05_Data_or_Sample_Input/advisories --output-dir 06_Results_or_Expected_Output
(exit=0)
=== RO3 Evaluation Summary (3 advisories, status=preliminary_proof_of_concept) ===
B1 Regex-Only   | IoC P=0.8041 R=0.7959 F1=0.8000 FP=19 | TTP Macro-F1=0.5697 | STIX Err=100.0% | Ground=0.0% | 0.06s
Proposed Hybrid | IoC P=0.9398 R=0.7959 F1=0.8619 FP=5 | TTP Macro-F1=0.8147 | STIX Err=0.0% | Ground=100.0% | 3.77s
Delta           | Precision gain: +13.57 pp | Unsupported-IoC FP reduction: 73.68%
```

## 4. Dataset Summary (Paired Public CISA Advisories)
| Advisory | STIX Ground Truth | GT IoCs | GT IoCs in Text | GT Enterprise TTPs | GT ICS TTPs | Benign IoCs Filtered |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `AA25-203A_interlock` | `AA25-203A_stix.json` | 51 | 33 | 24 | 0 | 10 |
| `AA26-097A_plc` | `AA26-097A_stix.json` | 21 | 0 | 3 | 2 | 0 |
| `AA26-293A_safepay` | `AA26-293A_stix.json` | 26 | 15 | 23 | 0 | 1 |

## 5. Aggregate RO3 Metrics (`evaluation_summary.json`)
- **ATT&CK KB:** `C:\Users\Lysander\Downloads\Stage1_GroupO_ExplainableHybridCTI-v3\05_Data_or_Sample_Input\kb\enterprise-attack.json` (706 techniques)
- **Verifier:** `tfidf` | **TTP Threshold:** `0.35` | **B2 LLM:** `not_requested`

| System | IoC TP | IoC FP | IoC FN | IoC Precision | IoC Recall | IoC F1 | IoC Macro-F1 | TTP Precision | TTP Recall | TTP Macro-F1 | STIX 2.1 Errors | STIX Err Rate (%) | Grounding (%) | Avg Runtime (s) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **B1 Regex-Only** | 78 | 19 | 20 | 0.8041 | 0.7959 | 0.8000 | 0.8589 | 0.4673 | 1.0000 | 0.5697 | 488 | 100.00% | 0.00% | 0.0579 |
| **Proposed Hybrid** | 78 | 5 | 20 | 0.9398 | 0.7959 | 0.8619 | 0.9005 | 0.7246 | 1.0000 | 0.8147 | 0 | 0.00% | 100.00% | 3.7655 |

- **IoC Precision Gain (Absolute):** `+13.57 percentage points`
- **Unsupported-IoC FP Reduction (Relative):** `73.68%`
- **STIX 2.1 Schema Error Rate Reduction:** `100.00 percentage points`

## 6. Sample Validated STIX 2.1 Bundle (Truncated)
Source file: `AA25-203A_interlock_stix21.json`
```json
{
  "type": "bundle",
  "id": "bundle--b87eb04f-e946-58ee-a622-d57b58b400f3",
  "total_objects": 111,
  "sample_objects_first_3": [
    {
      "type": "identity",
      "spec_version": "2.1",
      "id": "identity--ec50994e-f3ef-5f94-b7d0-d7a1114132ad",
      "created": "2027-01-01T10:12:52.058814Z",
      "modified": "2027-01-01T10:12:52.058814Z",
      "name": "IDB30102 Group O \u2014 Explainable Hybrid CTI Framework",
      "description": "Offline CPU-only reuse-first hybrid CTI extraction and verification pipeline.",
      "identity_class": "system"
    },
    {
      "type": "indicator",
      "spec_version": "2.1",
      "id": "indicator--d9a96997-3724-5825-b955-7f478a33e826",
      "created_by_ref": "identity--ec50994e-f3ef-5f94-b7d0-d7a1114132ad",
      "created": "2027-01-01T10:12:52.058814Z",
      "modified": "2027-01-01T10:12:52.058814Z",
      "name": "SHA256: fba4883bf4f73aa48a957d894051d78e0085ecc3170b1ff50e61ccec6aeee2cd",
      "description": "Verified sha256 indicator from AA25-203A_interlock [14120:14184]: 1.ps1 | fba4883bf4f73aa48a957d894051d78e0085ecc3170b1ff50e61ccec6aeee2cd",
      "indicator_types": [
        "malicious-activity"
      ],
      "pattern": "[file:hashes.'SHA-256' = 'fba4883bf4f73aa48a957d894051d78e0085ecc3170b1ff50e61ccec6aeee2cd']",
      "pattern_type": "stix",
      "pattern_version": "2.1",
      "valid_from": "2027-01-01T10:12:52.058814Z",
      "confidence": 100,
      "x_evidence_span": {
        "source_doc": "AA25-203A_interlock",
        "start_char": 14120,
        "end_char": 14184,
        "sentence_idx": 100,
        "raw_match": "fba4883bf4f73aa48a957d894051d78e0085ecc3170b1ff50e61ccec6aeee2cd",
        "confidence": 1.0,
        "verdict": "retained"
      }
    },
    {
      "type": "indicator",
      "spec_version": "2.1",
      "id": "indicator--2009a7d5-2d76-5b36-ae43-03561ddd5684",
      "created_by_ref": "identity--ec50994e-f3ef-5f94-b7d0-d7a1114132ad",
      "created": "2027-01-01T10:12:52.058814Z",
      "modified": "2027-01-01T10:12:52.058814Z",
      "name": "SHA256: 4b036cc9930bb42454172f888b8fde1087797fc0c9d31ab546748bd2496bd3e5",
      "description": "Verified sha256 indicator from AA25-203A_interlock [14213:14277]: advanced_port_scanner.exe | 4b036cc9930bb42454172f888b8fde1087797fc0c9d31ab546748bd2496bd3e5",
      "indicator_types": [
        "malicious-activity"
      ],
      "pattern": "[file:hashes.'SHA-256' = '4b036cc9930bb42454172f888b8fde1087797fc0c9d31ab546748bd2496bd3e5']",
      "pattern_type": "stix",
      "pattern_version": "2.1",
      "valid_from": "2027-01-01T10:12:52.058814Z",
      "confidence": 100,
      "x_evidence_span": {
        "source_doc": "AA25-203A_interlock",
        "start_char": 14213,
        "end_char": 14277,
        "sentence_idx": 101,
        "raw_match": "4b036cc9930bb42454172f888b8fde1087797fc0c9d31ab546748bd2496bd3e5",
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
  "doc_id": "AA25-203A_interlock",
  "counts": {
    "raw_iocs": 48,
    "verified_iocs": 38,
    "excluded_benign_iocs": 10,
    "verified_ttps": 33,
    "flagged_ttps": 226,
    "stix_objects": 111,
    "stix_schema_errors": 0,
    "stix_quarantined_objects": 0
  },
  "sample_excluded_iocs_first_5": [
    {
      "value": "stopransomware.gov",
      "raw_match": "stopransomware.gov",
      "ioc_type": "domain",
      "start_char": 1127,
      "end_char": 1145,
      "sentence_idx": 9,
      "source_sentence": "Visit stopransomware.gov to see all #StopRansomware advisories and to learn more about other ransomware threats and no-cost resources.",
      "verdict": "excluded_benign",
      "confidence": 1.0,
      "warninglist_name": "advisory_reference_filter",
      "reason": "Official cybersecurity advisory/reference domain (stopransomware.gov); not an adversarial IoC."
    },
    {
      "value": "https://blog.talosintelligence.com/emerging-interlock-ransomware/",
      "raw_match": "https://blog.talosintelligence.com/emerging-interlock-ransomware/",
      "ioc_type": "url",
      "start_char": 35030,
      "end_char": 35095,
      "sentence_idx": 276,
      "source_sentence": "1 Elio Biasiotto, et. al., \u201cUnwrapping the Emerging Interlock Ransomware Attack,\u201d Talos Intelligence (blog), Cisco Talos , last modified November 7, 2024, https://blog.talosintelligence.com/emerging-interlock-ransomware/ .",
      "verdict": "excluded_benign",
      "confidence": 1.0,
      "warninglist_name": "List of known security providers/vendors blog domain",
      "reason": "Event contains one or more entries of known security providers/vendors blog domain with an IDS flag set"
    },
    {
      "value": "https://blog.sekoia.io/interlock-ransomware-evolving-under-the-radar/",
      "raw_match": "https://blog.sekoia.io/interlock-ransomware-evolving-under-the-radar/",
      "ioc_type": "url",
      "start_char": 35246,
      "end_char": 35315,
      "sentence_idx": 277,
      "source_sentence": "2 Sekoia Threat Detection and Research team, \u201cInterlock Ransomware Evolving Under the Radar,\u201d Sekoia (blog), Sekoia , last modified April 16, 2025, https://blog.sekoia.io/interlock-ransomware-evolving-under-the-radar/ .",
      "verdict": "excluded_benign",
      "confidence": 1.0,
      "warninglist_name": "Top 1,000,000 most-used sites from Tranco",
      "reason": "Event contains one or more entries from the top 1,000,000 most-used sites (https://tranco-list.eu/)."
    },
    {
      "value": "https://www.mcafee.com/blogs/other-blogs/mcafee-labs/clickfix-deception-a-social-engineering-tactic-to-deploy-malware/",
      "raw_match": "https://www.mcafee.com/blogs/other-blogs/mcafee-labs/clickfix-deception-a-social-engineering-tactic-to-deploy-malware/",
      "ioc_type": "url",
      "start_char": 35488,
      "end_char": 35606,
      "sentence_idx": 278,
      "source_sentence": "3 Yashvi Shah and Vignesh Dhatchanamoorthy, \u201cClickFix Deception: A Social Engineering Tactic to Deploy Malware,\u201d McAfee Labs (blog), McAfee ,last modified June 11, 2024, https://www.mcafee.com/blogs/other-blogs/mcafee-labs/clickfix-deception-a-social-engineering-tactic-to-deploy-malware/ and \u201cHC3 Sector Alert: ClickFix Attacks,\u201d Health Sector Cybersecurity Coordination Center, Department of Health and Human Services, last modified October 29, 2024, https://www.hhs.gov/sites/default/files/clickfix-attacks-sector-alert-tlpclear.pdf .",
      "verdict": "excluded_benign",
      "confidence": 1.0,
      "warninglist_name": "google-chrome-crux-1million",
      "reason": "Cached Chrome Top Million Websites - top 1 million"
    },
    {
      "value": "https://www.hhs.gov/sites/default/files/clickfix-attacks-sector-alert-tlpclear.pdf",
      "raw_match": "https://www.hhs.gov/sites/default/files/clickfix-attacks-sector-alert-tlpclear.pdf",
      "ioc_type": "url",
      "start_char": 35771,
      "end_char": 35853,
      "sentence_idx": 278,
      "source_sentence": "3 Yashvi Shah and Vignesh Dhatchanamoorthy, \u201cClickFix Deception: A Social Engineering Tactic to Deploy Malware,\u201d McAfee Labs (blog), McAfee ,last modified June 11, 2024, https://www.mcafee.com/blogs/other-blogs/mcafee-labs/clickfix-deception-a-social-engineering-tactic-to-deploy-malware/ and \u201cHC3 Sector Alert: ClickFix Attacks,\u201d Health Sector Cybersecurity Coordination Center, Department of Health and Human Services, last modified October 29, 2024, https://www.hhs.gov/sites/default/files/clickfix-attacks-sector-alert-tlpclear.pdf .",
      "verdict": "excluded_benign",
      "confidence": 1.0,
      "warninglist_name": "google-chrome-crux-1million",
      "reason": "Cached Chrome Top Million Websites - top 1 million"
    }
  ]
}
```
