# IDB30102_GroupO_ExplainableHybridCTI

**An Explainable Hybrid Framework for Automated IoC and MITRE ATT&CK TTP Extraction and Verification from Open-Source Cyber Threat Intelligence Reports**

- **Institution:** Universiti Kuala Lumpur — Malaysian Institute of Information Technology (UniKL MIIT)
- **Course:** IDB30102 Research Methodology (October 2026) — Group O (Cyber Threat Intelligence)
- **Execution Mode:** **Mode C (Offline CPU Default)** — 100% local on standard CPU hardware; zero paid API keys and zero GPU required.
- **Standards:** OASIS STIX 2.1, MITRE ATT&CK Enterprise, Design Science Research Methodology (Peffers et al., 2007).

> **Note:** All outputs inside `06_Results_or_Expected_Output/` generated at the proposal stage are **Preliminary Proof-of-Concept / Expected Outcomes**.

## Repository Structure
```text
IDB30102_GroupO_ExplainableHybridCTI/
├── 01_Research_Papers/              # Core SLR papers metadata & notes
├── 02_Literature_Review/            # SLR synthesis table, gap analysis, datasets & metrics
├── 03_Architecture_and_Flowchart/   # System architecture, flowchart & DSRM Gantt chart PNGs
├── 04_Source_Code/                  # Reuse-first 4-stage hybrid CTI pipeline & pytest suite
├── 05_Data_or_Sample_Input/         # Public CISA advisories + paired STIX JSON + offline fixtures
├── 06_Results_or_Expected_Output/   # Preliminary PoC STIX bundles, HTML reports, audit logs & metrics
├── 07_References/                   # APA 7 references & open-source attributions
├── scripts/dump_tech_reality.py     # Generates TECH_REALITY.md snapshot
├── requirements.txt
└── .gitignore
```

## Quick Start (Windows / Python 3.12)
```powershell
# 1. Create virtual environment and install dependencies
py -3.12 -m venv .venv
.venv\Scripts\pip.exe install -r requirements.txt

# 2. Fetch MITRE ATT&CK Enterprise STIX data and public CISA advisories
.venv\Scripts\python.exe 05_Data_or_Sample_Input/fetch_data.py

# 3. Run offline unit & integration tests
.venv\Scripts\pytest.exe -v 04_Source_Code/tests/test_pipeline.py

# 4. Run the explainable hybrid pipeline on CISA advisories
.venv\Scripts\python.exe 04_Source_Code/cli.py --input-dir 05_Data_or_Sample_Input/advisories --output-dir 06_Results_or_Expected_Output

# 5. Evaluate against Baseline B1 (Regex-Only) using paired CISA STIX ground truth
.venv\Scripts\python.exe 04_Source_Code/evaluate.py --input-dir 05_Data_or_Sample_Input/advisories --output-dir 06_Results_or_Expected_Output

# 6. Export TECH_REALITY.md snapshot
.venv\Scripts\python.exe scripts/dump_tech_reality.py
```

See [SSOT.md](SSOT.md), [ANTIGRAVITY_SPEC.md](ANTIGRAVITY_SPEC.md), and [07_References/open_source_attributions.md](07_References/open_source_attributions.md) for frozen contracts and upstream open-source attributions.
