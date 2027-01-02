# Open-Source Libraries, Datasets & Third-Party Attributions (`07_References`)

In accordance with IDB30102 academic integrity and open-source licensing requirements, all third-party libraries, knowledge bases, and public datasets reused in this framework are explicitly acknowledged below. No third-party code is presented as original student work.

## 1. Software Libraries & Frameworks
| Package | Upstream Repository / Maintainer | License | Role in Framework |
| :--- | :--- | :--- | :--- |
| `ioc-finder` | Floyd Hightower (`fhightower/ioc-finder`) | LGPL-3.0 | Stage 1A deterministic IoC parsing & defang handling |
| `tldextract` | John Kurkowski (`john-kurkowski/tldextract`) | BSD-3-Clause | Domain / public-suffix normalization for MISP filtering |
| `pymispwarninglists` | CIRCL / MISP Project (`MISP/PyMISPWarningLists`) | BSD-3-Clause | Stage 1B benign-IoC & RFC1918/CDN verification filter |
| `mitreattack-python` | MITRE Corporation (`mitre-attack/mitreattack-python`) | Apache-2.0 | Official ATT&CK STIX knowledge base querying |
| `rank-bm25` | Dorian Brown (`dorianbrown/rank_bm25`) | Apache-2.0 | Stage 2A lexical BM25 retrieval of candidate ATT&CK techniques |
| `scikit-learn` | scikit-learn Developers | BSD-3-Clause | Stage 2B TF-IDF cosine verification & RO3 Precision/Recall/F1 metrics |
| `stix2` | OASIS Open (`oasis-open/cti-python-stix2`) | BSD-3-Clause | Stage 4 STIX 2.1 object & bundle serialization |
| `stix2-validator` | OASIS Open (`oasis-open/cti-stix-validator`) | BSD-3-Clause | Stage 4 automated STIX 2.1 schema compliance gate |
| `Jinja2` | Pallets Projects | BSD-3-Clause | Stage 3 explainable analyst HTML report templating |
| `requests` | PSF / Requests Maintainers | Apache-2.0 | Fetching public CISA advisories, live URLs & ATT&CK STIX data |
| `beautifulsoup4` | Leonard Richardson (`beautifulsoup4`) | MIT | Extracting narrative prose & table text from HTML advisories |
| `typer` | Sebastián Ramírez (`fastapi/typer`) | MIT | Installable `cti-verify` CLI command routing (`analyze`, `batch`, `eval`, `fetch`, `ui`) |
| `rich` | Will McGugan (`Textualize/rich`) | MIT | Styled CLI panels, KPI summary tables, spinners & color verdicts |
| `pypdf` | pypdf Maintainers (`py-pdf/pypdf`) | BSD-3-Clause | Multi-page PDF threat report text ingestion |
| `streamlit` | Snowflake / Streamlit (`streamlit/streamlit`) | Apache-2.0 | Local interactive CTI Analyst Workbench (`cti-verify ui`) |
| `networkx` | NetworkX Developers (`networkx/networkx`) | BSD-3-Clause | Directed STIX 2.1 relationship graph modeling |
| `pyvis` | WestHealth (`WestHealth/pyvis`) | BSD-3-Clause | Offline interactive HTML threat graph visualization (`cdn_resources="in_line"`) |
| `plotly` | Plotly Technologies (`plotly/plotly.py`) | MIT | Interactive tactic coverage & RO3 benchmark charts in Streamlit |
| `matplotlib` | Matplotlib Development Team | PSF-based (BSD-compatible) | Static `benchmark_comparison.png`, `ablation_and_pr_curve.png` & `stress_test_chart.png` export |
| `sentence-transformers` | UKP Lab / Hugging Face (`UKPLab/sentence-transformers`) | Apache-2.0 | Stage 2B Mode C-Semantic (`all-MiniLM-L6-v2`), `basel/ATTACK-BERT` & `cisco-ai/SecureBERT2.0-cross_encoder` |
| `basel/ATTACK-BERT` | Abdeen et al. (Hugging Face `basel/ATTACK-BERT`) | Academic / Public HF Model (MPNet; license field unset on HF card) | Stage 2B cybersecurity-domain bi-encoder for ATT&CK description + STIX `uses` procedure matching |
| `cisco-ai/SecureBERT2.0-cross_encoder` | Cisco AI (`cisco-ai/SecureBERT2.0-cross_encoder`) | Apache-2.0 | Stage 2B-2 cybersecurity-domain ModernBERT cross-encoder reranker over ATTACK-BERT candidates |
| OpenRouter Free Tier (`nvidia/nemotron-3.5-lightning:free`, `nvidia/nemotron-3.5-super-vl:free`, `nvidia/nemotron-3-ultra-550b-a55b:free`) | NVIDIA / OpenRouter (Strict `$0/M` allowlist) | NVIDIA Open Model License / OpenRouter ToS (`$0/M` free endpoints only) | Optional head-to-head B2 standalone baseline & Mode D constrained anti-hallucination verifier (`OPENROUTER_API_KEY`, cached offline in `05_Data_or_Sample_Input/llm_cache/`) |
| `torch` (CPU wheel) | PyTorch Team (`pytorch/pytorch`) | BSD-3-Clause | Lean CPU-only inference backend for `sentence-transformers` |
| `scipy` | SciPy Developers (`scipy/scipy`) | BSD-3-Clause | Paired Wilcoxon signed-rank & statistical ablation testing |
| `PyYAML` | Kirill Simonov / YAML Maintainers (`yaml/pyyaml`) | MIT | Validation & serialization of exported Sigma YAML detection rules |
| `yara-x` | VirusTotal (`VirusTotal/yara-x`) | BSD-3-Clause | Mandatory YARA-X compiler gate validating exported `.yar` rules |
| `pysigma` | SigmaHQ (`SigmaHQ/pySigma`) | LGPL-2.1 | Sigma rule schema parsing & processing pipeline compiler |
| `pysigma-backend-splunk` | SigmaHQ (`SigmaHQ/pySigma-backend-splunk`) | LGPL-2.1 | Compiling Sigma rules into executable Splunk SPL queries |
| `pysigma-backend-elasticsearch` | SigmaHQ (`SigmaHQ/pySigma-backend-elasticsearch`) | LGPL-2.1 | Compiling Sigma rules into executable Elasticsearch Lucene queries |
| `fastapi` | Sebastián Ramírez (`fastapi/fastapi`) | MIT | REST microservice exposing `/api/v1/health`, `/analyze`, `/analyze/file` |
| `uvicorn` | Kludex / Encode (`encode/uvicorn`) | BSD-3-Clause | ASGI server powering `cti-verify serve` |
| `pywebview` | Roman Sirokov (`r0x0r/pywebview`) | BSD-3-Clause | Optional native OS desktop window wrapper for `cti-verify app` (`desktop` extra) |
| `python-multipart` | Kludex (`Kludex/python-multipart`) | Apache-2.0 | Multipart PDF/TXT/HTML uploads in FastAPI microservice |
| `httpx` | Encode (`encode/httpx`) | BSD-3-Clause | Async/sync HTTP client required by FastAPI `TestClient` |
| `pytest` | pytest-dev | MIT | Automated unit & integration test verification |

## 2. Public Datasets & Knowledge Bases
| Resource | Publisher | URL | Licence / Usage Terms |
| :--- | :--- | :--- | :--- |
| MITRE ATT&CK Enterprise STIX Data | The MITRE Corporation | https://github.com/mitre-attack/attack-stix-data | Apache-2.0 (Public open knowledge base) |
| CIRCL MISP Warninglists | CIRCL (Computer Incident Response Center Luxembourg) | https://github.com/MISP/misp-warninglists | CC0-1.0 / BSD-3-Clause |
| LOLRMM Catalog (`magicsword-io/LOLRMM`) | Magic Sword / LOLRMM Contributors | https://lolrmm.io/api/rmm_tools.json | Apache-2.0 (Dual-use RMM recall recovery catalog) |
| CISA Cybersecurity Advisory `AA26-293A` (#StopRansomware: SafePay) | U.S. Cybersecurity and Infrastructure Security Agency (CISA) | https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-293a | Public Domain (U.S. Government work) |
| CISA Cybersecurity Advisory `AA26-097A` (Iranian-Affiliated Cyber Actors / PLCs) | CISA | https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-097a | Public Domain (U.S. Government work) |
| CISA Cybersecurity Advisory `AA25-203A` (#StopRansomware: Interlock) | CISA | https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-203a | Public Domain (U.S. Government work) |
| CISA Cybersecurity Advisory `AA25-071A` (#StopRansomware: Medusa) | CISA | https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-071a | Public Domain (U.S. Government work) |
| CISA Cybersecurity Advisory `AA24-109A` (#StopRansomware: Akira) | CISA | https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a | Public Domain (U.S. Government work) |
| CISA Cybersecurity Advisory `AA24-131A` (#StopRansomware: Black Basta) | CISA | https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-131a | Public Domain (U.S. Government work) |

## 3. Architectural References Adapted
- **MITRE Center for Threat-Informed Defense — TRAM:** Referenced as the architectural baseline for sentence-level MITRE ATT&CK technique mapping (https://github.com/center-for-threat-informed-defense/tram, Apache-2.0).
- **MITRE ATT&CK Navigator (Layer v4.5 Spec):** Exported layer JSON follows the official MITRE ATT&CK Navigator v4.5 schema for direct import into https://mitre-attack.github.io/attack-navigator/ (Apache-2.0).
- **LANCE (Froudakis et al., 2025) & GenAI-STIX (Castiglione et al., 2026):** Referenced for deterministic-first IoC parsing paired with contextual verification and STIX 2.1 validation.
