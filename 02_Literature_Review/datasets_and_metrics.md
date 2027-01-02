# Relevant Datasets, Baselines & Evaluation Metrics (`02_Literature_Review`)

## 1. Datasets Identified in Literature vs. Selected Evaluation Corpus
| Dataset / Source | Literature Usage | Limitation Noted in SLR | Role in Proposed Study |
| :--- | :--- | :--- | :--- |
| **CISA Cybersecurity Advisories + Paired Official STIX JSON** (`AA26-293A`, `AA26-097A`, `AA25-203A`) | Public government CTI standard (analogous to UK NCSC STIX corpus in Castiglione et al., 2026) | Requires automated parsing of STIX 2.0/2.1 patterns & narrative alignment | **Primary evaluation corpus** (public domain, current 2025–2026 threats, contains real legitimate-tool edge cases) |
| **MITRE ATT&CK Enterprise STIX Data** | Lee et al. (2026); L. Yang et al. (2026); Ali & Peng (2024) | Evolves across versions (version drift) | **Primary TTP knowledge base** (pinned official local JSON snapshot) |
| **CIRCL MISP Warninglists** | Noted as missing across all 45 SLR studies (Theme 4 gap) | Static snapshots require periodic refresh | **Primary benign-IoC verification filter** |
| **PRISM / AnnoCTR / CTI-ATE / DNRTI** | Froudakis et al. (2025); Lee et al. (2026); Cheng et al. (2026) | Small report counts (16–50) or older entity vocabulary | Referenced in Chapter 2 comparison; future cross-corpus extension |

## 2. Evaluation Metrics Synthesized from Literature & Handbook Table 7
| Metric | Source Precedent in SLR | Purpose in RO3 Evaluation | Target Success Criterion |
| :--- | :--- | :--- | :--- |
| **Precision, Recall, Macro-F1** | Ali & Peng (2024); Froudakis et al. (2025); Xiao et al. (2024) | Measures IoC & ATT&CK extraction quality without hiding rare-class errors | ≥10% absolute IoC Precision gain over B1; Recall ≥0.90 |
| **Unsupported-IoC False Positive Rate (FPR)** | Das et al. (2026); Froudakis et al. (2025); Shafee et al. (2026) | Quantifies benign/RFC1918/legitimate-tool noise reduction | ≥50% relative FPR reduction vs. B1 (Regex-Only) |
| **STIX 2.1 Schema Error Rate (%)** | Castiglione et al. (2026) | Verifies automated OASIS STIX 2.1 compliance via `stix2-validator` | **0.0%** schema errors on exported bundles |
| **Evidence-Grounding Rate (%)** | Castiglione et al. (2026); Moraliyage et al. (2022) | Measures % of outputs traceable to valid `[start, end]` source text offsets | **100.0%** span-grounded outputs |
| **Per-Report Runtime (seconds)** | Li et al. (2022); Zhu et al. (2025) | Verifies lightweight CPU operational feasibility (Mode C) | **<10 seconds/report** on commodity CPU |
