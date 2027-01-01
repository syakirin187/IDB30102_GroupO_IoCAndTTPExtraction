# 06_Results_or_Expected_Output — Preliminary Proof-of-Concept / Expected Outputs

> **Important Label:** All artifacts generated in this folder at the proposal stage are **Preliminary Proof-of-Concept / Expected Outcomes** produced by executing the Mode C offline CPU pipeline on public CISA Cybersecurity Advisories (`AA26-293A`, `AA26-097A`, `AA25-203A`).

## Generated Subfolders & Files
- `stix_bundles/` — OASIS STIX 2.1 JSON bundles validated with `stix2-validator` (`0` schema errors).
- `html_reports/` — Self-contained `Jinja2` explainable analyst reports with inline highlighted evidence spans and MISP warninglist tooltips.
- `audit_logs/` — Quarantined benign IoCs, flagged low-confidence ATT&CK TTPs, and STIX schema validation logs (`.json` and `.csv`).
- `evaluation_summary.json` & `evaluation_summary.csv` — RO3 comparison table (`B1_Regex_Only` vs. `Proposed_Hybrid`) computed against official paired CISA STIX ground truth.
