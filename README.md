# CTI-Verify v3.0 (`IDB30102_GroupO_ExplainableHybridCTI`)

**An Explainable Hybrid Framework for Automated IoC and MITRE ATT&CK TTP Extraction and Verification from Open-Source Cyber Threat Intelligence Reports**

- **Institution:** Universiti Kuala Lumpur — Malaysian Institute of Information Technology (UniKL MIIT)
- **Course:** IDB30102 Research Methodology (October 2026) — Group O (Cyber Threat Intelligence)
- **Execution Mode:** **Mode C (Offline CPU Default)** — 100% local on standard CPU hardware; zero paid API keys and zero GPU required.
- **Standards:** OASIS STIX 2.1, MITRE ATT&CK Enterprise (Navigator v4.5), Sigma YAML, YARA, MISP Event JSON, LOLRMM, Peffers DSRM.

## Quick Start (`cti-verify` v3.0)
```powershell
# 1. Install dependencies (CPU-only PyTorch wheel first for lean install)
.venv\Scripts\pip.exe install torch --index-url https://download.pytorch.org/whl/cpu
.venv\Scripts\pip.exe install -r requirements.txt
.venv\Scripts\pip.exe install -e . --no-deps

# 2. Fetch ATT&CK Enterprise KB, LOLRMM catalog & 15-20 paired CISA advisories
.venv\Scripts\cti-verify.exe fetch

# 3. Run full batch extraction (STIX 2.1, Navigator v4.5, Sigma, YARA, MISP, Graph, HTML)
.venv\Scripts\cti-verify.exe batch

# 4. Run 3-way semantic ablation + Wilcoxon stats + PR curve
.venv\Scripts\cti-verify.exe eval --ablation

# 5. Run cross-campaign correlation & adversarial robustness stress test
.venv\Scripts\cti-verify.exe correlate
.venv\Scripts\cti-verify.exe stress-test

# 6. Launch 6-tab Streamlit SOC Analyst Workbench
.venv\Scripts\cti-verify.exe ui

# 7. Run 17-test offline suite
.venv\Scripts\pytest.exe -v 04_Source_Code/tests/test_pipeline.py
```

See [SSOT.md](SSOT.md), [TECH_REALITY.md](TECH_REALITY.md), and [07_References/open_source_attributions.md](07_References/open_source_attributions.md).
