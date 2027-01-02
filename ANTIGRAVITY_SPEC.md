# ANTIGRAVITY BUILD SPECIFICATION — `IDB30102_GroupO_ExplainableHybridCTI`

> **Role:** You are building the working, CPU-only, proof-of-concept technical repository for UniKL MIIT `IDB30102` Group O.
> **Core Engineering Rule (NON-NEGOTIABLE):** **NEVER invent anything from scratch.** Before writing any parser, filter, taxonomy loader, STIX serializer, validator, or metric function, check if a standard open-source Python library already solves it — install and glue the established library instead. Credit every upstream package and license cleanly.

---

## 1. Frozen Project Identity
- **Repository Root:** `IDB30102_GroupO_ExplainableHybridCTI/`
- **Project Title:** An Explainable Hybrid Framework for Automated IoC and MITRE ATT&CK TTP Extraction and Verification from Open-Source Cyber Threat Intelligence Reports
- **Mode:** **Mode C (Offline CPU Default)** — must execute 100% locally on standard CPU hardware with **zero paid API keys and zero GPU required**, while exposing a clean pluggable `--llm-baseline` hook (e.g., optional OpenAI/Gemini/Ollama adapter) for optional zero-shot LLM comparison.

---

## 2. Exact Target Repository Structure
Preserve these exact 7 top-level folders (do NOT rename them — they are graded by rubric):
```text
IDB30102_GroupO_ExplainableHybridCTI/
├── README.md                          # (Stage 3 will finalize; keep a clean working dev README now)
├── requirements.txt                   # Pinned open-source dependencies
├── .gitignore                         # Ignore venv, __pycache__, large cached models
├── 01_Research_Papers/                # Pre-populated in Stage 1 (DO NOT delete)
├── 02_Literature_Review/              # Pre-populated in Stage 1 (DO NOT delete)
├── 03_Architecture_and_Flowchart/     # Pre-populated in Stage 1 PNGs (DO NOT delete)
├── 04_Source_Code/                    # <--- YOUR PRIMARY BUILD TARGET
│   ├── __init__.py
│   ├── cli.py                         # End-to-end CLI entrypoint
│   ├── ingest.py                      # Advisory loader, sentence splitter, char-offset indexer
│   ├── ioc_extractor.py               # Stage 1A: ioc-finder + tldextract + exact char spans
│   ├── misp_filter.py                 # Stage 1B: pymispwarninglists benign-IoC verification + audit reason
│   ├── attack_mapper.py               # Stage 2A & 2B: mitreattack-python + rank_bm25 + TF-IDF/MiniLM verifier
│   ├── explainer.py                   # Stage 3: Evidence-span attribution + Jinja2 HTML report renderer
│   ├── stix_builder.py                # Stage 4: stix2 bundle assembly + stix2-validator gate + quarantine
│   ├── baselines.py                   # B1 (Raw Regex-Only) & B2 (Optional Pluggable Zero-Shot LLM)
│   ├── evaluate.py                    # RO3 evaluation harness vs. paired CISA STIX ground truth (scikit-learn)
│   ├── templates/
│   │   └── report.html.j2             # Clean, self-contained Jinja2 explainable analyst report template
│   └── tests/
│       └── test_pipeline.py           # Pytest suite verifying I1-I4, 0 STIX errors, 100% span grounding
├── 05_Data_or_Sample_Input/           # <--- FETCH REAL CISA DATA + OFFLINE FIXTURE
│   ├── README.md                      # Dataset provenance, URLs, licensing, ethical note
│   ├── fetch_data.py                  # One-command fetcher for CISA advisories + MITRE ATT&CK STIX JSON
│   ├── advisories/                    # Real downloaded CISA narrative text + paired STIX JSON
│   │   ├── AA26-293A_safepay.txt      # Narrative from https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-293a
│   │   ├── AA26-293A_stix.json        # Paired official CISA STIX JSON
│   │   ├── AA26-097A_plc.txt          # Narrative from https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-097a
│   │   ├── AA26-097A_stix.json        # Paired official CISA STIX JSON
│   │   ├── AA25-203A_interlock.txt    # Narrative from https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-203a
│   │   └── AA25-203A_stix.json        # Paired official CISA STIX JSON
│   ├── fixtures/
│   │   └── sample_advisory_mini.txt   # Small committed offline fixture + ground truth JSON so pytest ALWAYS works offline
│   │   ├── sample_advisory_mini_gt.json
│   │   └── sample_attack_mini.json    # Small 30-technique offline ATT&CK fallback for unit tests
│   └── kb/                            # Cached enterprise-attack.json (gitignored if >25MB; fetch_data.py downloads it)
├── 06_Results_or_Expected_Output/     # <--- GENERATED PRELIMINARY / EXPECTED OUTPUTS
│   ├── README.md                      # Explicitly labels all artifacts as "Preliminary Proof-of-Concept / Expected Outputs"
│   ├── stix_bundles/                  # Validated STIX 2.1 JSON output per advisory
│   ├── html_reports/                  # Explainable Jinja2 HTML reports (great for Commit Demo!)
│   ├── audit_logs/                    # Quarantined benign IoCs + low-confidence TTPs + schema validation logs
│   └── evaluation_summary.json        # Preliminary comparison table: B1 Regex-Only vs. Proposed Hybrid (+ B2 if run)
│   └── evaluation_summary.csv
├── 07_References/                     # Pre-populated in Stage 1 (DO NOT delete)
└── scripts/
    └── dump_tech_reality.py           # Generates TECH_REALITY.md for Stage 3 handoff back to Gemini
```

---

## 3. Mandatory Open-Source Dependencies (`requirements.txt`)
Install and glue these exact libraries (verify latest compatible versions in your Python >=3.10 venv):
```text
ioc-finder
tldextract
pymispwarninglists
mitreattack-python
rank-bm25
scikit-learn
stix2
stix2-validator
Jinja2
requests
beautifulsoup4
pytest
```
*(Optional upgrade if fast on CPU: `sentence-transformers` using `all-MiniLM-L6-v2` behind a `--verifier {tfidf,minilm,llm}` flag, with `tfidf` + `rank_bm25` hybrid scoring as the instant zero-download default so execution completes in <5 seconds on any laptop.)*

---

## 4. Exact Module Contracts (Aligned 1:1 with `architecture_diagram.png` & `system_flowchart.png`)

### Module 1: `04_Source_Code/ingest.py`
- Load `.txt` / `.md` / `.html` advisory file.
- Preserve exact raw text while recording sentence spans `[(sent_idx, start_char, end_char, sentence_text), ...]`.
- Handle defanged indicators cleanly (e.g., `104.26.2[.]223`, `hxxp://`, `example[.]com`) while mapping every normalized indicator back to its **exact `[start_char, end_char]` offset** in the original advisory text.

### Module 2: `04_Source_Code/ioc_extractor.py` (Stage 1A)
- Glue `ioc_finder.find_iocs(...)` + `tldextract` (do NOT hand-write giant IP/URL/hash regexes).
- Extract: `ipv4s`, `domains`, `urls`, `md5s`, `sha1s`, `sha256s`, `cves`.
- For every candidate IoC, attach: `value` (refanged), `raw_match`, `ioc_type`, `start_char`, `end_char`, `sentence_idx`, `source_sentence`.

### Module 3: `04_Source_Code/misp_filter.py` (Stage 1B)
- Glue `pymispwarninglists.WarningLists(slow_search=False)` (or exact installed API).
- Check every extracted IP, domain, and URL host against CIRCL's MISP Warninglists (RFC1918 private IPs, Google/Cloudflare public DNS, common CDNs, Microsoft/Cisco/CISA benign domains, etc.) plus an explicit transparent allowlist for CISA/MITRE advisory self-references (`cisa.gov`, `mitre.org`, `nvd.nist.gov`) clearly tagged as `advisory_reference_filter`.
- Output two lists:
  - `verified_iocs`: retained indicators (`verdict="retained"`, `confidence=1.0`, `reason="No benign warninglist match"`).
  - `excluded_iocs`: quarantined indicators (`verdict="excluded_benign"`, `warninglist_name=<exact MISP list name>`, `reason=<exact MISP description>`).

### Module 4: `04_Source_Code/attack_mapper.py` (Stage 2A & 2B)
- Load official MITRE ATT&CK Enterprise STIX JSON (`enterprise-attack.json` downloaded via `fetch_data.py`, with a small bundled 30-technique fallback JSON in `05_Data_or_Sample_Input/fixtures/` so unit tests pass offline without internet).
- Use `mitreattack-python` (`MitreAttackData`) to extract `(attack_id, name, tactics, description)` for non-deprecated, non-revoked techniques.
- **Stage 2A (Candidate Retrieval):** Build a `rank_bm25.BM25Okapi` index over ATT&CK technique names + descriptions + procedure cues. Also detect explicit ATT&CK IDs mentioned in text (e.g., `T1566`, `T1059.001`) as high-confidence lexical anchors. Retrieve top-$k$ ($k=5$) candidate techniques per threat-relevant sentence.
- **Stage 2B (Contextual Verification — Mode C):** Score `(sentence, candidate_technique_text)` using `scikit-learn` TF-IDF cosine similarity (or `sentence-transformers` `all-MiniLM-L6-v2` if `--verifier minilm` is enabled), combine normalized BM25 + cosine score into `confidence` $\in [0, 1]$, and apply configurable `--ttp-threshold` (default e.g. `0.35`).
  - Above threshold → `verified_ttps` with `attack_id`, `name`, `tactic`, `confidence`, `start_char`, `end_char`, `source_sentence`, `justification`.
  - Below threshold (but top candidate > `0.15`) → `flagged_ttps` (`verdict="needs_analyst_review"`) logged to audit log.

### Module 5: `04_Source_Code/explainer.py` (Stage 3)
- Verify **100% Evidence-Grounding:** assert every retained IoC and TTP has valid `0 <= start_char < end_char <= len(raw_text)`.
- Render a self-contained, clean, single-file HTML report via `Jinja2` (`templates/report.html.j2`) containing:
  1. Executive summary cards (Total Retained IoCs, Benign IoCs Filtered, Verified ATT&CK TTPs, STIX 2.1 Validation Status, Evidence-Grounding %, Runtime in seconds).
  2. Interactive/color-coded **Highlighted Source Advisory** (blue highlights = verified IoCs; teal highlights = verified ATT&CK TTPs; strikethrough amber = filtered benign IoCs with hover/tooltip showing the exact MISP warninglist reason).
  3. Structured tables for Verified IoCs, Verified ATT&CK Techniques, and Quarantined/Filtered Items with exact rationale.

### Module 6: `04_Source_Code/stix_builder.py` (Stage 4)
- Glue OASIS `stix2` (`Indicator`, `AttackPattern`, `Report`, `Relationship`, `Bundle`) to serialize all verified IoCs and TTPs into a STIX 2.1 JSON bundle.
  - Use valid STIX 2.1 pattern syntax (e.g., `[ipv4-addr:value = '1.2.3.4']`, `[domain-name:value = 'evil.example']`, `[file:hashes.'SHA-256' = '...']`, `[url:value = '...']`).
  - Embed provenance metadata in `description` / custom property `x_evidence_span` (keeping strict STIX 2.1 compliance!).
- Run `stix2validator.validate_instance(bundle_dict)` (from `stix2-validator`) as a **mandatory compliance gate**:
  - Record exact `schema_error_count` and `schema_warnings`.
  - Quarantine any object causing a validation error into `audit_log.json` and re-validate so the exported bundle achieves **0 schema errors**.

### Module 7: `04_Source_Code/baselines.py` & `04_Source_Code/evaluate.py` (RO3)
- **Baseline 1 (`run_regex_baseline`):** Runs raw `ioc-finder` with NO `pymispwarninglists` filter and NO contextual TTP verifier (only naive keyword/ID matching) and outputs unvalidated JSON.
- **Baseline 2 (`run_llm_baseline`):** Clean pluggable adapter (reads optional `OPENAI_API_KEY` / `GEMINI_API_KEY` / local `OLLAMA_MODEL` env var; if absent, skips gracefully with a clear message instead of crashing, while keeping the interface testable via a mock test).
- **Ground Truth Parser (`load_cisa_ground_truth`):** Parses the paired official CISA STIX JSON files (handles both STIX 2.0/2.1 `indicator` patterns and `attack-pattern` external references) to extract ground-truth IoCs and ATT&CK IDs!
- **Metrics (via `scikit-learn` + custom counters):**
  - IoC Precision, Recall, F1
  - Unsupported-IoC False Positive Count & FPR reduction vs. B1
  - ATT&CK Technique Precision, Recall, Macro-F1 (where TTPs are present in ground truth)
  - STIX 2.1 Schema Error Rate (%)
  - Evidence-Grounding Rate (%)
  - Per-Report Runtime (seconds)
- Save results to `06_Results_or_Expected_Output/evaluation_summary.json` and `evaluation_summary.csv`, clearly tagged `"status": "preliminary_proof_of_concept"`.

---

## 5. Real Data Acquisition (`05_Data_or_Sample_Input/fetch_data.py`)
Write `fetch_data.py` to download publicly accessible, non-copyrighted government/open-source CTI data:
1. **MITRE ATT&CK Enterprise STIX JSON:**
   `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json`
2. **Real Public CISA Advisories with Paired Official STIX JSON:**
   - `AA26-293A` (#StopRansomware: SafePay Ransomware): `https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-293a` (scrape narrative text + download its linked `-STIX.json` attachment!)
   - `AA26-097A` (Iranian-Affiliated Cyber Actors Exploit PLCs): `https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-097a` (narrative + linked `.stix_.json`!)
   - `AA25-203A` (#StopRansomware: Interlock): `https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-203a` (narrative + linked STIX JSON!)
   - *(If any single URL changes HTML layout or returns 403, gracefully log the reason and fetch any 3 valid CISA advisories from `https://www.cisa.gov/news-events/cybersecurity-advisories` that contain linked STIX JSON files, OR fall back cleanly to the realistic offline fixture in `fixtures/`.)*

---

## 6. Verification & Handoff Script (`scripts/dump_tech_reality.py`)
After building and running everything, execute:
1. `pytest -v 04_Source_Code/tests/test_pipeline.py` (all tests must pass).
2. `python 04_Source_Code/cli.py --input-dir 05_Data_or_Sample_Input/advisories --output-dir 06_Results_or_Expected_Output` (or fixture if offline).
3. `python 04_Source_Code/evaluate.py --input-dir 05_Data_or_Sample_Input/advisories --output-dir 06_Results_or_Expected_Output`.
4. `python scripts/dump_tech_reality.py` → outputs `TECH_REALITY.md` at the repo root containing:
   - Exact directory tree (`04_Source_Code/`, `05_Data_or_Sample_Input/`, `06_Results_or_Expected_Output/`)
   - Exact Python version & installed package versions (`pip freeze` filtered to `requirements.txt`)
   - Exact CLI commands & terminal output
   - Exact `pytest` pass summary
   - Exact dataset summary (advisory IDs, counts of ground-truth IoCs & TTPs)
   - Exact `evaluation_summary.json` metrics table (B1 vs. Proposed Hybrid)
   - One truncated sample of a validated STIX 2.1 bundle + one sample of excluded benign IoCs from `audit_log.json`

**User will paste `TECH_REALITY.md` back to Gemini to trigger Stage 3 (Master Proposal, Slides, README, Rubrics, and Video Scripts aligned 1:1 with your actual executed code).**
