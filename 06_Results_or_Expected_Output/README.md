# 06_Results_or_Expected_Output — Preliminary Proof-of-Concept / Expected Outputs

> **Important Label:** All artifacts generated in this folder are **Preliminary Proof-of-Concept / Expected Outcomes** produced by executing **CTI-Verify v3.0** (Mode C offline CPU) on paired public CISA Cybersecurity Advisories.

## Generated Subfolders & Files
- `stix_bundles/` — OASIS STIX 2.1 JSON bundles validated with `stix2-validator` (`0` schema errors).
- `navigator_layers/` — Official MITRE ATT&CK Navigator v4.5 Layer JSON files.
- `sigma_rules/` — `PyYAML`-validated Sigma YAML detection rules.
- `yara_rules/` — Syntactically valid YARA indicator rules (`.yar`).
- `misp_events/` — Standard MISP Event JSON exports with `to_ids` flags, ATT&CK galaxy tags & offset comments.
- `threat_graphs/` — Offline interactive `pyvis` STIX 2.1 relationship graphs.
- `html_reports/` — Self-contained `Jinja2` explainable analyst reports with highlight toggles & searchable review tables.
- `audit_logs/` — Quarantined benign IoCs, LOLRMM dual-use recoveries, flagged TTPs & schema logs.
- `campaign_correlation/` — `correlation_summary.json`, `campaign_correlation_graph.html` & `campaign_heatmap_navigator.json`.
- `evaluation_summary.json`, `evaluation_summary.csv`, `benchmark_comparison.png`, & `ablation_and_pr_curve.png`.
- `stress_test_summary.json` & `stress_test_chart.png`.
