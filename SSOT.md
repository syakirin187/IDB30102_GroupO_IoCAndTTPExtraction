# Single Source of Truth (SSOT) — IDB30102 Assignment 2 (Group O)

> **Purpose:** Frozen architectural, methodological, and terminology contract shared across **Gemini (Stage 1 & 3)**, **Antigravity (Stage 2)**, the **Research Proposal PDF**, the **GitHub Repository**, the **Presentation Slides**, and the **Commit Demo**. Never deviate from the identifiers, title, problem statements, objectives, phases, or metrics below.

---

## 1. Administrative & Course Metadata
- **Institution:** Universiti Kuala Lumpur — Malaysian Institute of Information Technology (UniKL MIIT)
- **Course:** IDB30102 Research Methodology (BCS / BCSS)
- **Semester:** October 2026
- **Course Leader / Lecturer:** Dr. Delina Beh Mei Yin
- **Group:** Group O — **Cyber Threat Intelligence**
  - *Note on Handbook Mapping:* In the Assignment Brief, Group O = Cyber Threat Intelligence (row P in Methodology Selection Handbook Table 5). Follow the topic row, not letter row O (IAM).
- **Group Members (Order per Assignment 1):**
  - Albunni Mohamad (`52215124934`)
  - Adam Bin Borhan (`52215125265`)
  - Muhamad Aqasah Bin Amir Rudin (`5222610071`)
  - Muhammad Syakirin Bin Mohd Hanif (`52215125427`)
  - *(Final Member 1–4 role labels & Compulsory Group Contribution Table to be finalized before VLE export.)*
- **GitHub Repository Name:** `IDB30102_GroupO_ExplainableHybridCTI`

---

## 2. Frozen Research Title
**An Explainable Hybrid Framework for Automated IoC and MITRE ATT&CK TTP Extraction and Verification from Open-Source Cyber Threat Intelligence Reports**

---

## 3. Research Foundation (Chapter 1 Contract)

### TWO (2) Problem Statements
1. **PS1 — Unverified Extraction & False Positives in Automated CTI Pipelines:**
   Existing automated CTI extraction pipelines suffer from a reliability dichotomy: deterministic rule-based parsers over-extract benign infrastructure and legitimate dual-use tools mentioned in narrative threat reports as malicious Indicators of Compromise (IoCs) (Froudakis et al., 2025), whereas standalone generative Large Language Models (LLMs) exhibit low precision on exact indicators, hallucinate unsupported objects (4.2% hallucination rate in Castiglione et al., 2026), and underperform hybrid pipelines on MITRE ATT&CK mapping (58.5% F1 for standalone GPT-4o vs. 93.8% F1 for hybrid TTPMapper in Ali & Peng, 2024).
2. **PS2 — Opacity, Schema Invalidity, and Lack of Analyst-Verifiable Evidence:**
   Current ML- and LLM-driven CTI extractors operate largely as opaque black boxes that output ungrounded entity and technique labels without traceable source evidence spans or automated standard-compliance gates. Expert inter-annotator agreement on report-level CTI remains moderate (Cohen's κ = 0.62–0.67 in Das et al., 2026), and few systems link extracted IoCs and ATT&CK techniques back to verifiable sentence offsets or enforce OASIS STIX 2.1 validation, causing alert fatigue and analyst distrust in Security Operations Centre (SOC) workflows (Moraliyage et al., 2022; Froudakis et al., 2025).

### Research Aim
To design, develop, and evaluate an explainable, reuse-first hybrid CTI extraction and verification framework that converts unstructured open-source cybersecurity advisories into evidence-grounded, OASIS STIX 2.1-validated intelligence with reduced false positives and transparent analyst justifications.

### THREE (3) Measurable Research Objectives & GitHub Traceability
| Objective | Statement | Target GitHub Location |
| :--- | :--- | :--- |
| **RO1** | To analyse existing rule-based, machine-learning, and LLM-assisted CTI extraction approaches (2022–2026) and identify recurring verification, schema-compliance, and explainability gaps. | `01_Research_Papers/` and `02_Literature_Review/` |
| **RO2** | To design and develop an explainable hybrid CTI framework integrating deterministic IoC parsing (`ioc-finder`), benign-indicator filtering (`pymispwarninglists`), ATT&CK-grounded TTP mapping (`mitreattack-python`, `rank_bm25`, lightweight CPU encoder), evidence-span attribution (`Jinja2`), and automated STIX 2.1 schema validation (`stix2`, `stix2-validator`). | `03_Architecture_and_Flowchart/` and `04_Source_Code/` |
| **RO3** | To evaluate the proposed framework against raw regex-only and zero-shot LLM baselines on public open-source CTI advisories using Precision, Recall, Macro-F1, Unsupported-IoC False Positive Rate (FPR), STIX 2.1 Schema Error Rate, Evidence-Grounding Rate, and per-report runtime. | `05_Data_or_Sample_Input/` and `06_Results_or_Expected_Output/` |

### Research Scope
- **Target Users & Environment:** SOC analysts, threat intelligence engineers, and defensive researchers processing public narrative CTI advisories in an offline/local Python environment (CPU-only default; no paid API or GPU required for core execution).
- **Input Corpus & Standards:** Public English-language CISA Cybersecurity Advisories with paired official STIX 2.1 JSON bundles (e.g., `AA26-293A`, `AA26-097A`, `AA25-203A`) and UK NCSC / public vendor reports; aligned to **MITRE ATT&CK Enterprise** and **OASIS STIX 2.1**.
- **Boundaries & Limitations:** Focused on report-level textual CTI (IPs, domains, URLs, file hashes, CVEs, and Enterprise ATT&CK techniques). Excludes live dark-web crawling, real-time SIEM/EDR deployment, non-English reports, and multimodal image/screenshot extraction (noted as future work).

### Significance of Study
- **Academic:** Bridges SLR Gaps 3 (verification/trustworthiness), 6 (lightweight local alternatives to heavy LLM pipelines), and 7 (explainable, analyst-verifiable outputs) using an open, reproducible benchmark anchored to official CISA paired STIX ground truth.
- **Practical:** Reduces SOC analyst triage time and false-positive alert fatigue by automatically flagging benign/dual-use artifacts (via CIRCL MISP Warninglists) and highlighting exact source sentences behind every extracted IoC and ATT&CK technique.
- **Technical:** Demonstrates that composing proven open-source security components into a gated hybrid pipeline achieves zero STIX 2.1 schema errors and full evidence traceability on commodity CPU hardware.

---

## 4. Chapter 3 Contract (Two-Layer Methodology & Standards)

### Layer 1 — Research Methodology (Compulsory)
- **Selected:** **Design Science Research Methodology (DSRM)** (Peffers et al., 2007; Hevner et al., 2004).
- **Why DSRM (instead of CRISP-DM alone):** While Table 5 of the Handbook lists CRISP-DM as a starting point for CTI, Section 5 explicitly permits another methodology when justified by the problem statement. Because this project's primary contribution is a **novel verifiable software artefact** (an explainable hybrid extraction, verification, and STIX validation pipeline) rather than training a standalone statistical model on tabular data, DSRM is the exact scientific fit.
- **6 Project-Specific DSRM Phases (Proposed 12-Week Research Execution Schedule):**
  1. **Phase 1 — Problem Identification & Motivation (Weeks 1–2):** Synthesize the 45-paper SLR (2022–2026) to substantiate PS1 (unverified extraction / false positives) and PS2 (opacity / schema invalidity).
  2. **Phase 2 — Define Objectives of a Solution (Weeks 2–3):** Formalize RO1–RO3, OASIS STIX 2.1 & MITRE ATT&CK Enterprise compliance targets, and quantitative success thresholds (Milestone M1: Design Freeze).
  3. **Phase 3 — Design & Development (Weeks 3–8):** Architect and build the 4-stage hybrid pipeline across 4 iterative increments (I1–I4), gluing proven open-source components with full source attribution (Milestone M2: Pipeline Freeze).
  4. **Phase 4 — Demonstration (Weeks 7.5–9.5):** Execute the end-to-end framework offline on public CISA advisories (`AA26-293A`, `AA26-097A`, `AA25-203A`) to produce verified STIX 2.1 JSON bundles, quarantine logs, and Jinja2 explainable HTML reports.
  5. **Phase 5 — Comparative Evaluation (Weeks 9–11):** Benchmark the framework against Baseline 1 (raw regex-only) and Baseline 2 (zero-shot standalone LLM) using paired official CISA STIX ground truth under Wohlin experimentation guidelines (Milestone M3: Evaluation Complete).
  6. **Phase 6 — Communication & Artifact Release (Weeks 10.5–12):** Finalize technical documentation, reproducible test results, and open-source framework release (Milestone M4: Final Release).

### Layer 2 — Development Model (Build Project)
- **Selected:** **Iterative and Incremental** (4 verifiable increments mapped directly to GitHub commits and `pytest` checks):
  - **Increment 1 (I1):** Advisory ingestion, sentence/offset indexing, `ioc-finder` parsing, and `pymispwarninglists` benign filtering.
  - **Increment 2 (I2):** Local MITRE ATT&CK STIX ingestion (`mitreattack-python`), `rank_bm25` candidate retrieval, and Mode C CPU contextual verification (with optional pluggable LLM hook).
  - **Increment 3 (I3):** Evidence-span attribution engine and `Jinja2` explainable analyst HTML report renderer.
  - **Increment 4 (I4):** `stix2` bundle builder, `stix2-validator` compliance gate, quarantine logger, and `scikit-learn` baseline evaluation harness.

### Domain Standards Cited (Handbook Table 6)
- **OASIS STIX 2.1** (Structured Threat Information Expression — output schema & automated validation)
- **MITRE ATT&CK Enterprise** (adversarial TTP taxonomy & official STIX knowledge base)
- **Wohlin et al. (2012) Experimentation Guidelines in Software Engineering** (controlled baseline evaluation & threats to validity)

### Reuse-First Open-Source Stack (Mode C — Offline CPU Default)
| Component | Reused Upstream Package / Resource | License |
| :--- | :--- | :--- |
| IoC Parsing | `ioc-finder` + `tldextract` | LGPL-3.0 / BSD-3-Clause |
| Benign IoC Filtering | `pymispwarninglists` (CIRCL `MISP/misp-warninglists`) | BSD-3-Clause |
| ATT&CK Knowledge Base | `mitreattack-python` + `mitre-attack/attack-stix-data` | Apache-2.0 |
| Lexical TTP Retrieval | `rank-bm25` | Apache-2.0 |
| Contextual TTP Verification (Mode C) | `scikit-learn` TF-IDF cosine + optional `sentence-transformers` (`all-MiniLM-L6-v2` / SecBERT) + optional `--llm-baseline` hook | BSD-3-Clause / Apache-2.0 |
| STIX Serialization & Validation | `stix2` + `stix2-validator` (OASIS) | BSD-3-Clause |
| Explainable Analyst Report | `Jinja2` | BSD-3-Clause |
| Metrics & Testing | `scikit-learn`, `pytest` | BSD-3-Clause / MIT |

### Evaluation Plan & Success Thresholds
- **Baselines:**
  - **B1 (Regex-Only):** Raw `ioc-finder` extraction with no MISP warninglist filter, no contextual TTP verification, and naive JSON serialization.
  - **B2 (Zero-Shot Standalone LLM):** Unconstrained single-prompt LLM extraction without deterministic IoC parsing or `stix2-validator` gating (supported via pluggable CLI mode or documented benchmark comparison from Ali & Peng, 2024; Castiglione et al., 2026).
- **Metrics & Target Success Thresholds:**
  1. **IoC Precision, Recall & Macro-F1** (vs. CISA reference STIX indicators) — Target: **≥10% absolute Precision gain** over B1 while keeping Recall ≥0.90.
  2. **Unsupported-IoC False Positive Rate (FPR)** — Target: **≥50% relative reduction** in benign/RFC1918/legitimate-tool false positives vs. B1.
  3. **ATT&CK Technique Precision, Recall & Macro-F1** — Target: outperforms keyword-only retrieval with transparent top-k evidence attribution.
  4. **STIX 2.1 Schema Error Rate** — Target: **0.0%** errors on exported bundles (verified by `stix2-validator`).
  5. **Evidence-Grounding Rate** — Target: **100%** of retained IoCs and TTPs linked to a valid character span `[start, end]` in the source advisory.
  6. **Per-Report Processing Runtime** — Target: **<10 seconds/report** on standard CPU hardware.

### Ethical & Legal Declaration (Verbatim Handbook §8.3 Compliance)
> All testing in this research will be conducted in an isolated local offline computing environment using publicly released, open-access cybersecurity advisories (such as CISA Cybersecurity Advisories) and open-source knowledge bases (MITRE ATT&CK STIX data and CIRCL MISP Warninglists). No testing will be carried out on any live or third-party system without prior written authorisation, no active malware or unauthorized dark-web crawling will be executed, and no human respondents or personal data protected under the Personal Data Protection Act 2010 (PDPA) will be collected; all activities strictly comply with the Malaysian Computer Crimes Act 1997.

---

## 5. Strict Compliance Guardrails (From Scrutiny)
- **Proposal Word Count:** Target **4,200–4,600 words** (strictly **≤5,000 words** excluding cover, TOC, references, tables, figures, appendices).
- **Slides:** Strictly **≤15 slides** (delete template instruction slides 2 & 3; include Research Gap, Architecture, Flowchart, and both unlisted YouTube URLs on the final slide).
- **Videos:** Proposal Presentation **≤10 min** (target 8.5–9.5 min); GitHub Commit Demo **≤10 min** (target 8.0–9.0 min, no slides).
- **Expected vs. Final Results:** All numbers generated in `06_Results_or_Expected_Output/` at proposal stage must be clearly labelled as **Preliminary Proof-of-Concept / Expected Outcomes**.
