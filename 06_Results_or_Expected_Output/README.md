# 06_Results_or_Expected_Output — Preliminary Proof-of-Concept / Expected Outputs

> **Label:** All artifacts are **Preliminary Proof-of-Concept / Expected Outcomes** generated offline (Mode C CPU) by **CTI-Verify v4.0** across 17 paired public CISA Cybersecurity Advisories.

## Generated Subfolders & Files
- `stix_bundles/` — OASIS STIX 2.1 JSON bundles (`0` schema errors).
- `navigator_layers/` — Official MITRE ATT&CK Navigator v4.5 Layer JSON files.
- `sigma_rules/` — `pySigma`-validated Sigma YAML detection rules.
- `siem_queries/` — Compiled executable **Splunk SPL** (`.spl`), **Elasticsearch Lucene** (`.lucene`), & `_queries.json`.
- `yara_rules/` — `yara-x`-compiled YARA indicator rules (`.yar`, `0` compile errors).
- `misp_events/` — Standard MISP Event JSON exports.
- `threat_graphs/` — Dark SOC offline interactive `pyvis` STIX 2.1 graphs.
- `html_reports/` — Self-contained `Jinja2` explainable analyst reports.
- `case_packs/` — 1-click Incident Case Pack `.zip` archives bundling all artifacts per advisory.
- `audit_logs/` — Quarantined benign IoCs, LOLRMM/DDNS/CDN recoveries, compiler gate statuses & schema logs.
- `campaign_correlation/` — `correlation_summary.json`, `campaign_correlation_graph.html`, `campaign_heatmap_navigator.json`.
- `evaluation_summary.json`, `evaluation_summary.csv`, `benchmark_comparison.png`, `ablation_and_pr_curve.png`, `blind_vs_standard_ablation.png`.
- `stress_test_summary.json`, `stress_test_chart.png`.
