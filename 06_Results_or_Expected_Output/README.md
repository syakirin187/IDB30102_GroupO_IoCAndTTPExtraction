# 06_Results_or_Expected_Output — Preliminary Proof-of-Concept / Expected Outputs

> **Important Label:** All artifacts generated in this folder at the proposal stage are **Preliminary Proof-of-Concept / Expected Outcomes** produced by executing **CTI-Verify** (Mode C offline CPU pipeline) on public CISA Cybersecurity Advisories.

## Generated Subfolders & Files
- `stix_bundles/` — OASIS STIX 2.1 JSON bundles validated with `stix2-validator` (`0` schema errors).
- `navigator_layers/` — Official MITRE ATT&CK Navigator v4.5 Layer JSON files (`*_navigator.json`), ready for drag-and-drop into https://mitre-attack.github.io/attack-navigator/.
- `threat_graphs/` — Offline interactive `pyvis` STIX 2.1 relationship graphs (`*_graph.html`).
- `html_reports/` — Self-contained `Jinja2` explainable analyst reports with filter toggles, MISP warninglist tooltips, and searchable capped review sections.
- `audit_logs/` — Quarantined benign IoCs, flagged low-confidence ATT&CK TTPs, and STIX schema validation logs (`.json` and `.csv`).
- `evaluation_summary.json`, `evaluation_summary.csv`, & `benchmark_comparison.png` — RO3 comparison metrics (`B1_Regex_Only` vs. `Proposed_Hybrid`) and 2-panel comparison figure.
