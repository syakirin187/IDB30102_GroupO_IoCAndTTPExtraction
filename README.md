# CTI-Verify (`IDB30102_GroupO_ExplainableHybridCTI`)

**An Explainable Hybrid Framework for Automated IoC and MITRE ATT&CK TTP Extraction and Verification from Open-Source Cyber Threat Intelligence Reports**

- **Institution:** Universiti Kuala Lumpur — Malaysian Institute of Information Technology (UniKL MIIT)
- **Course:** IDB30102 Research Methodology (October 2026) — Group O (Cyber Threat Intelligence)
- **Execution Mode:** **Mode C (Offline CPU Default)** — 100% local on standard CPU hardware; zero paid API keys and zero GPU required.
- **Standards:** OASIS STIX 2.1, MITRE ATT&CK Enterprise (Navigator v4.5), Design Science Research Methodology (Peffers et al., 2007).

> **Note:** All outputs inside `06_Results_or_Expected_Output/` generated at the proposal stage are **Preliminary Proof-of-Concept / Expected Outcomes**.

## Quick Start (`cti-verify` CLI & Workbench)
```powershell
# 1. Create virtual environment, install dependencies & editable package
py -3.12 -m venv .venv
.venv\Scripts\pip.exe install -r requirements.txt
.venv\Scripts\pip.exe install -e .

# 2. Fetch MITRE ATT&CK Enterprise KB and paired public CISA advisories
.venv\Scripts\cti-verify.exe fetch

# 3. Analyze any PDF, TXT, MD, HTML, or live advisory URL
.venv\Scripts\cti-verify.exe analyze 05_Data_or_Sample_Input/advisories/AA26-293A_safepay.txt

# 4. Run batch extraction across all advisories
.venv\Scripts\cti-verify.exe batch

# 5. Run RO3 benchmark (B1 Regex-Only vs. Proposed Hybrid + benchmark_comparison.png)
.venv\Scripts\cti-verify.exe eval

# 6. Launch interactive Streamlit SOC Analyst Workbench
.venv\Scripts\cti-verify.exe ui

# 7. Run offline test suite
.venv\Scripts\pytest.exe -v 04_Source_Code/tests/test_pipeline.py
```

See [SSOT.md](SSOT.md), [TECH_REALITY.md](TECH_REALITY.md), and [07_References/open_source_attributions.md](07_References/open_source_attributions.md) for frozen contracts, live verification results, and open-source attributions.
