# 05_Data_or_Sample_Input — Dataset Provenance, Fixtures & Ethics

This folder contains public, open-access cyber threat intelligence (CTI) datasets and offline unit-test fixtures used for **RO2** development and **RO3** comparative evaluation.

## 1. Public Evaluation Corpus (`advisories/`)
Downloaded automatically via `cti-verify fetch` (or `fetch_data.py`):
| Advisory ID | Title / Topic | Role | Source URL | Paired Files | License |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `AA26-293A` | #StopRansomware: SafePay Ransomware | Anchor | https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-293a | `AA26-293A_safepay.txt`, `AA26-293A_stix.json` | Public Domain (U.S. Gov) |
| `AA26-097A` | Iranian-Affiliated Cyber Actors Exploit PLCs | Anchor | https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-097a | `AA26-097A_plc.txt`, `AA26-097A_stix.json` | Public Domain (U.S. Gov) |
| `AA25-203A` | #StopRansomware: Interlock | Anchor | https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-203a | `AA25-203A_interlock.txt`, `AA25-203A_stix.json` | Public Domain (U.S. Gov) |
| `AA25-071A` | #StopRansomware: Medusa Ransomware | Extended | https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-071a | `AA25-071A_medusa.txt`, `AA25-071A_stix.json` | Public Domain (U.S. Gov) |
| `AA24-109A` | #StopRansomware: Akira Ransomware | Extended | https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a | `AA24-109A_akira.txt`, `AA24-109A_stix.json` | Public Domain (U.S. Gov) |
| `AA24-131A` | #StopRansomware: Black Basta | Extended | https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-131a | `AA24-131A_blackbasta.txt`, `AA24-131A_stix.json` | Public Domain (U.S. Gov) |

## 2. Knowledge Base (`kb/`)
- **MITRE ATT&CK Enterprise STIX Data:** `enterprise-attack.json` downloaded from `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json` (Apache-2.0). Gitignored due to file size; regenerate with `cti-verify fetch`.

## 3. Offline Test Fixtures (`fixtures/`)
Committed directly so `pytest` runs 100% offline with zero network access:
- `sample_advisory_mini.txt` — Compact synthetic CTI advisory containing defanged/fanged malicious IoCs, ATT&CK techniques, and benign RFC1918/DNS/reference noise.
- `sample_advisory_mini_gt.json` — Paired STIX 2.1 ground-truth bundle containing only the true malicious IoCs and ATT&CK techniques.
- `sample_attack_mini.json` — Compact 30-technique MITRE ATT&CK Enterprise STIX 2.1 fallback for offline unit tests.

## 4. Ethical & Legal Declaration
> All testing in this research will be conducted in an isolated local offline computing environment using publicly released, open-access cybersecurity advisories (such as CISA Cybersecurity Advisories) and open-source knowledge bases (MITRE ATT&CK STIX data and CIRCL MISP Warninglists). No testing will be carried out on any live or third-party system without prior written authorisation, no active malware or unauthorized dark-web crawling will be executed, and no human respondents or personal data protected under the Personal Data Protection Act 2010 (PDPA) will be collected; all activities strictly comply with the Malaysian Computer Crimes Act 1997.
