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
| `pytest` | pytest-dev | MIT | Automated unit & integration test verification |

## 2. Public Datasets & Knowledge Bases
| Resource | Publisher | URL | Licence / Usage Terms |
| :--- | :--- | :--- | :--- |
| MITRE ATT&CK Enterprise STIX Data | The MITRE Corporation | https://github.com/mitre-attack/attack-stix-data | Apache-2.0 (Public open knowledge base) |
| CIRCL MISP Warninglists | CIRCL (Computer Incident Response Center Luxembourg) | https://github.com/MISP/misp-warninglists | CC0-1.0 / BSD-3-Clause |
| CISA Cybersecurity Advisory `AA26-293A` (#StopRansomware: SafePay) | U.S. Cybersecurity and Infrastructure Security Agency (CISA) | https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-293a | Public Domain (U.S. Government work) |
| CISA Cybersecurity Advisory `AA26-097A` (Iranian-Affiliated Cyber Actors / PLCs) | CISA | https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-097a | Public Domain (U.S. Government work) |
| CISA Cybersecurity Advisory `AA25-203A` (#StopRansomware: Interlock) | CISA | https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-203a | Public Domain (U.S. Government work) |

## 3. Architectural References Adapted
- **MITRE Center for Threat-Informed Defense — TRAM:** Referenced as the architectural baseline for sentence-level MITRE ATT&CK technique mapping (https://github.com/center-for-threat-informed-defense/tram, Apache-2.0).
- **LANCE (Froudakis et al., 2025) & GenAI-STIX (Castiglione et al., 2026):** Referenced for deterministic-first IoC parsing paired with contextual verification and STIX 2.1 validation.
