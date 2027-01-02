# CTI-Verify v4.7

> **Offline-first, explainable hybrid Cyber Threat Intelligence (CTI) extraction, verification, SIEM/YARA-X/STIX 2.1 compilation, and analyst workbench.**

![Offline-First CPU](https://img.shields.io/badge/Mode_C-Offline_CPU_Default-14B8A6?style=flat-square)
![Zero Hallucinations](https://img.shields.io/badge/Grounding-100.0%25_Char_Offsets-10B981?style=flat-square)
![STIX 2.1](https://img.shields.io/badge/STIX_2.1-0_Schema_Errors-0EA5E9?style=flat-square)
![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square)
![Themes](https://img.shields.io/badge/Themes-Obsidian_%7C_Paper_%7C_Noir-6366F1?style=flat-square)
![Plugins](https://img.shields.io/badge/Plugins-Hot--Reloading-F59E0B?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-69_Passing-22C55E?style=flat-square)

**Institution:** Universiti Kuala Lumpur — Malaysian Institute of Information Technology (UniKL MIIT)  
**Course:** IDB30102 Research Methodology (October 2026) — Group O (Cyber Threat Intelligence)  
**Repository:** `syakirin187/IDB30102_GroupO_IoCAndTTPExtraction`  
*An Explainable Hybrid Framework for Automated IoC and MITRE ATT&CK TTP Extraction and Verification from Open-Source Cyber Threat Intelligence Reports.*

---

## 48-Second Guided Walkthrough


https://github.com/user-attachments/assets/33038a3f-21aa-44a5-bb7c-16183bf97bfa


Watch the full end-to-end walkthrough and download the master showcase videos from the **[v4.7-cti-verify Release](https://github.com/adambinborhan01-boop/CTI-Verify/releases/tag/v4.7-cti-verify)**:
- **`CTI-Verify-v4.7-Guided-Walkthrough-1080p60.mp4`** — Full 48s 1080p60 master (47.5 MB)
- **`CTI-Verify-v4.7-Guided-Walkthrough-GitHub.mp4`** — Crisp 720p30 web cut (8.26 MiB, `< 10 MB` inline-ready)
- **`CTI-Verify-v4.7-Hype-Edit-1080p60.mp4`** — 36s 1080p60 showcase edit (37.1 MB)

---

## Architecture Overview

CTI-Verify enforces a strict **3-layer separation** so the peer-reviewable research engine remains byte-for-byte frozen (`0` lines diff vs `v4.3-cti-verify`) while the platform and analyst UI stay modular, extensible, and zero-build:

```mermaid
flowchart TB
  subgraph UI["Layer 3 — Zero-Build Clients (100% Offline, 3 Themes)"]
    WEB["Native ES Module SPA<br/>04_Source_Code/web/js/* (7 modules)"]
    DESK["Native Desktop Window<br/>Launch_CTI-Verify.bat / pywebview"]
    ST["Streamlit Workbench<br/>cti-verify ui"]
  end

  subgraph PLAT["Layer 2 — Modular FastAPI Platform Layer"]
    API["api.py + FastAPI Routers<br/>routers/workspace.py · routers/platform.py"]
    OV["triage_overlay.py<br/>Allowlist · Triage · Export Assembly"]
    WS["workspace.py<br/>SQLite Cases · Triage · Org Allowlist"]
    PLG["plugins.py (Hot-Reload)<br/>Sentinel KQL · Chronicle YARA-L · SOAR"]
    PRV["providers.py<br/>Ollama / LM Studio / OpenAI-Compat + KB Freshness"]
  end

  subgraph CORE["Layer 1 — Frozen Reproducible Research Engine (8 Files)"]
    ENG["ioc_extractor · misp_filter (+LOLRMM) · attack_mapper<br/>stix_builder · baselines · evaluate · stress_test · openrouter_client"]
    GATES["Compiler & Schema Gates<br/>stix2-validator · yara-x · pySigma (SPL + Lucene)"]
  end

  WEB --> API
  DESK --> API
  API --> OV
  API --> WS
  OV --> PLG
  OV --> PRV
  OV --> ENG
  ENG --> GATES
```

---

## Verified Benchmark & Stress-Test Summary

Every metric below is taken directly from saved evaluation artifacts in `06_Results_or_Expected_Output/` (`evaluation_summary.json`, `holdout_evaluation.json`, and `stress_test_summary.json`). Zero threshold tuning was performed on unseen holdouts.

### 1. Development Corpus — 17 Paired CISA Advisories (Standard & Blind-Prose)

| System | IoC Strict P | IoC F1 | Std TTP Macro-F1 | Std Parent Macro-F1 | Blind TTP Macro-F1 | Blind Parent Macro-F1 | STIX 2.1 Errors | Grounding | Avg Runtime |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B1_Regex_Only` | 82.4% | 81.6% | 56.1% | 63.3% | 17.4% | 25.2% | 9,027 | 0.0% | 0.13s |
| `B2_ZeroShot_Nemotron_16k` | 49.2% | 9.1% | 69.6% | 73.5% | 6.5% | 10.4% | 223 | 0.0% | 20.13s |
| `B2_ZeroShot_Nemotron_FullContext` (120k) | 87.6% | 16.1% | 51.5% | 52.5% | 2.7% | 3.3% | 250 | 0.0% | 45.79s |
| **`Mode_C_Fast_TFIDF`** *(Offline CPU)* | **89.9%** | **84.4%** | 80.2% | 83.3% | 10.8% | 14.7% | **0** | **100.0%** | **0.82s** |
| **`Mode_C_Semantic_MiniLM`** *(Offline CPU)* | **89.9%** | **84.4%** | **84.9%** | **86.6%** | 18.9% | 27.1% | **0** | **100.0%** | **0.81s** |
| **`Mode_C_ATTACK_BERT`** *(Offline CPU)* | **89.9%** | **84.4%** | 76.2% | 81.3% | **21.3%** | 32.0% | **0** | **100.0%** | 4.96s |
| **`Mode_C_SecureBERT2_Rerank`** *(Blind)* | — | — | — | — | 20.7% | **32.6%** | **0** | **100.0%** | 5.59s |
| **`Mode_D_Hybrid_Nemotron`** *(Opt-In)* | **89.9%** | **84.4%** | 80.6% | 83.3% | 10.8% | 20.1% | **0** | **100.0%** | 14.78s |

- **IoC False-Positive Taxonomy (164 strict FPs across 1,461 TPs):** `66` unlisted narrative CVEs + `42` unlisted narrative hashes + `56` true residual noise FPs → **Strict STIX Precision `89.91%`** / **Noise-Only Effective Precision `96.31%`** (`96.55%` incl. narrative).
- **Anti-Hallucination Guard:** Standalone `B2_16k` emitted `13` hallucinated TTP IDs and `B2_FullContext` emitted `23`; **Mode D rejected `206` unsupported candidates (`0` emitted)**.

### 2. Zero-Touch Unseen Holdout Generalization (6 CISA + 3 Non-CISA)

| Holdout Set | Key Verified Results |
| --- | --- |
| **6 Unseen Paired CISA Advisories** *(frozen engine)* | `Mode_C_Semantic_MiniLM`: IoC P **66.9%** (`vs B1 63.4%`), Std TTP Macro-F1 **81.1%** (`vs B1 68.3%`, `B2_Full 27.5%`), Parent Macro-F1 **85.9%**, Blind Parent F1 **34.3%** (`SecureBERT 2.0` vs `B2_Full 0.0%`). Compiler gates: **6/6 STIX**, **6/6 YARA-X**, **6/6 pySigma**. |
| **3 Non-CISA Cross-Agency Reports** *(CERT-EU, JPCERT/CC, UK NCSC)* | Auto-selected `prose_inference` on all 3 (`CERT_EU_SA_2026_029`, `JPCERT_AOF_ATTACKS`, `UK_NCSC_ASPNET_EXPLOIT`); **3/3 pass all compiler gates** with **0 STIX errors** and **100.0% grounding**. |

### 3. Adversarial Benign-Decoy & Malformed-STIX Stress Test

| Metric | `B1_Regex_Only` | `CTI-Verify` |
| --- | ---: | ---: |
| Avg FP Injection Rate *(lower is better)* | 100.0% | **0.0%** |
| Avg TP Preservation *(higher is better)* | 100.0% | **100.0%** |
| Avg Malformed-STIX Rejection Rate *(higher is better)* | 0.0% | **100.0%** |
| Avg Final STIX Error Rate *(lower is better)* | 100.0% | **0.0%** |

---

## Fresh Clone → Running App Quickstart

### Windows (PowerShell)

```powershell
git clone https://github.com/syakirin187/IDB30102_GroupO_IoCAndTTPExtraction.git
cd IDB30102_GroupO_IoCAndTTPExtraction

python -m venv .venv
.\.venv\Scripts\pip.exe install --index-url https://download.pytorch.org/whl/cpu torch
.\.venv\Scripts\pip.exe install -e .
.\.venv\Scripts\cti-verify.exe fetch
.\.venv\Scripts\cti-verify.exe doctor

# Launch native desktop window (auto-shutdown on close)
.\Launch_CTI-Verify.bat
# Or via CLI:
.\.venv\Scripts\cti-verify.exe app
# Or local web console (http://127.0.0.1:8000):
.\.venv\Scripts\cti-verify.exe serve --host 127.0.0.1 --port 8000
```

### macOS / Linux (bash / zsh)

```bash
git clone https://github.com/syakirin187/IDB30102_GroupO_IoCAndTTPExtraction.git
cd IDB30102_GroupO_IoCAndTTPExtraction

python3 -m venv .venv
source .venv/bin/activate
pip install --index-url https://download.pytorch.org/whl/cpu torch
pip install -e .
cti-verify fetch
cti-verify doctor

# Launch local dark SOC web console (http://127.0.0.1:8000)
cti-verify serve --host 127.0.0.1 --port 8000
# Or native desktop window:
cti-verify app
```

> **First-Run Offline KB & Model Expectations:** Large knowledge bases (`05_Data_or_Sample_Input/kb/enterprise-attack.json` ~55 MB and `rmm_tools.json`) are gitignored and downloaded once by `cti-verify fetch`. The default **TF-IDF** verifier runs immediately **100% offline (`<1s`)** with zero external model downloads. Optional semantic CPU verifiers (`minilm`, `attack_bert`, `rerank`) download once from HuggingFace on first selection and cache locally for offline reuse.

### Common CLI & Verification Commands

```powershell
# Run batch pipeline, campaign correlation, plugin & KB inspection
.\.venv\Scripts\cti-verify.exe batch
.\.venv\Scripts\cti-verify.exe correlate
.\.venv\Scripts\cti-verify.exe plugins list
.\.venv\Scripts\cti-verify.exe kb status

# Run full lint, JS module syntax & 69-test verification suite
.\.venv\Scripts\ruff.exe check 04_Source_Code plugins
.\.venv\Scripts\pytest.exe -v 04_Source_Code/tests/
```

**Local Ollama / OpenAI-Compatible AI Setup (Optional):** Open **Execution & Policy** in the top bar → **Execution & AI** tab → **Custom / Local LLM** → click **Detect Local Models** (`127.0.0.1:11434` Ollama or `127.0.0.1:1234` LM Studio), or enter any OpenAI-compatible `/v1` endpoint. Optional API keys live strictly in memory—never persisted to SQLite, `localStorage`, or Git.

---

## Drop-In Plugin Extensibility (`plugins/`)

Drop any `.py` subclass of `CTIPlugin` into `plugins/` (only `__*.py` dunder files are skipped). CTI-Verify hot-reloads it on the next request—surfacing its tab in **View 3 (Detection & SIEM)** and packing its output inside the downloadable **Case Pack `.zip`**:

```python
from plugins import CTIPlugin

class CustomCSVExporter(CTIPlugin):
    plugin_id = "custom_csv"
    name = "Custom IoC CSV"
    version = "1.0.0"
    kind = "exporter"
    tab_label = "IoC CSV"
    filename = "verified_iocs.csv"
    syntax = "text"

    def run(self, context):
        rows = ["ioc_type,value"]
        for i in context.get("verified_iocs") or []:
            rows.append(f"{i['ioc_type']},{i['value']}")
        return {"content": "\n".join(rows) + "\n", "filename": self.filename, "syntax": self.syntax, "badge": "CSV OK"}
```

Crashing plugins are fault-isolated: their error is surfaced in `/api/v1/plugins` without affecting healthy exporters or packing broken rules into `.zip` exports.

---

## Repository Map

```text
.
├── .github/workflows/ci.yml       # Frozen-engine guard, Ruff, py_compile, node --check, pytest
├── Launch_CTI-Verify.bat          # Windowless pythonw.exe native desktop launcher
├── pyproject.toml                 # Package metadata, dev/desktop extras & Ruff config
├── plugins/                       # Hot-reloading exporter plugins (KQL, YARA-L, SOAR Webhook)
├── 04_Source_Code/
│   ├── api.py                     # Slim FastAPI entrypoint (Windows MIME fix + router wiring)
│   ├── triage_overlay.py          # Shared caches, triage/allowlist overlay & Case Pack builder
│   ├── routers/
│   │   ├── workspace.py           # /api/v1/workspace/* (SQLite cases, triage, allowlist)
│   │   └── platform.py            # /api/v1/plugins/*, /providers/*, /kb/status
│   ├── workspace.py               # Pure-stdlib SQLite persistence layer
│   ├── plugins.py                 # Fault-isolated hot-reloading PluginManager
│   ├── providers.py               # Local Ollama/LM Studio/OpenAI-compat + KB freshness
│   ├── web/
│   │   ├── index.html             # Zero-build ES module console shell
│   │   ├── styles.css             # 3-theme design tokens (Obsidian / Paper / Noir)
│   │   ├── vendor/                # Locally vendored vis-network.min.js (zero CDNs)
│   │   └── js/                    # 7 modular ES files (state, api, themes, graph, views, platform_modal, main)
│   ├── tests/                     # Domain-split pytest suite (69 tests)
│   │   ├── conftest.py
│   │   ├── test_engine_and_baselines.py
│   │   ├── test_api_and_exports.py
│   │   ├── test_web_and_desktop.py
│   │   └── test_platform_v46.py
│   └── [8 frozen engine files]    # ioc_extractor, misp_filter, attack_mapper, baselines, evaluate, stix_builder, stress_test, openrouter_client
├── 01_Research_Papers/ … 07_References/  # Preserved IDB30102 academic project folders
└── TECH_REALITY.md                # Full technical audit & empirical methodology log
```

See [TECH_REALITY.md](TECH_REALITY.md) and [07_References/open_source_attributions.md](07_References/open_source_attributions.md) for full license and model attributions.
