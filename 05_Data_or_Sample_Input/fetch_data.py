"""One-command fetcher for public MITRE ATT&CK STIX data and CISA advisories.

Reuses `requests` and `beautifulsoup4`, with an automatic `curl.exe` / `curl`
fallback when a government CDN returns HTTP 403 to Python HTTP clients.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup, Tag

DATA_DIR = Path(__file__).resolve().parent
ADVISORIES_DIR = DATA_DIR / "advisories"
KB_DIR = DATA_DIR / "kb"

MITRE_ENTERPRISE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)

DEFAULT_ADVISORIES: List[Dict[str, str]] = [
    # 3 anchor CISA advisories
    {
        "id": "AA26-293A",
        "stem": "AA26-293A_safepay",
        "stix_name": "AA26-293A_stix.json",
        "url": "https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-293a",
    },
    {
        "id": "AA26-097A",
        "stem": "AA26-097A_plc",
        "stix_name": "AA26-097A_stix.json",
        "url": "https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-097a",
    },
    {
        "id": "AA25-203A",
        "stem": "AA25-203A_interlock",
        "stix_name": "AA25-203A_stix.json",
        "url": "https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-203a",
    },
    # Additional recent paired CISA STIX advisories
    {
        "id": "AA25-071A",
        "stem": "AA25-071A_medusa",
        "stix_name": "AA25-071A_stix.json",
        "url": "https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-071a",
    },
    {
        "id": "AA24-109A",
        "stem": "AA24-109A_akira",
        "stix_name": "AA24-109A_stix.json",
        "url": "https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a",
    },
    {
        "id": "AA24-131A",
        "stem": "AA24-131A_blackbasta",
        "stix_name": "AA24-131A_stix.json",
        "url": "https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-131a",
    },
]

BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)


def fetch_url(url: str, timeout: int = 60) -> bytes:
    """Download URL bytes via requests, falling back to curl on HTTP 403."""
    session = requests.Session()
    session.headers.update(
        {
            "User-Agent": BROWSER_UA,
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        }
    )
    try:
        resp = session.get(url, timeout=timeout)
        if resp.status_code == 200:
            return resp.content
        if resp.status_code != 403:
            resp.raise_for_status()
        print(f"  [fetch] requests returned HTTP 403 for {url}; falling back to curl...")
    except requests.RequestException as exc:
        print(f"  [fetch] requests failed ({exc}); falling back to curl...")

    curl_bin = shutil.which("curl.exe") or shutil.which("curl")
    if not curl_bin:
        raise RuntimeError(f"Unable to fetch {url}: requests blocked and curl not found.")

    proc = subprocess.run(
        [
            curl_bin,
            "-fsSL",
            "--max-time",
            str(timeout),
            "-A",
            BROWSER_UA,
            url,
        ],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"curl failed for {url} (rc={proc.returncode}): {err}")
    return proc.stdout


def extract_stix_json_url(html: str, page_url: str) -> Optional[str]:
    """Find the most recent STIX JSON link on a CISA advisory HTML page."""
    soup = BeautifulSoup(html, "html.parser")
    candidates: List[str] = []
    for anchor in soup.find_all("a", href=True):
        href = anchor["href"].strip()
        if re.search(r"stix.*\.json$", href, flags=re.IGNORECASE) or (
            "stix" in href.lower() and ".json" in href.lower()
        ):
            candidates.append(urljoin(page_url, href))
    if not candidates:
        return None
    # Deduplicate and sort lexicographically so newer YYYY-MM paths win
    unique = sorted(set(candidates))
    return unique[-1]


def extract_narrative_text(html: str) -> str:
    """Extract clean narrative text from <main id='main'>, preserving table boundaries."""
    soup = BeautifulSoup(html, "html.parser")
    main = soup.find("main", id="main") or soup.find("main") or soup.find("article") or soup.body
    if main is None:
        return soup.get_text("\n", strip=True)

    # Remove non-content elements
    for tag in main.find_all(["script", "style", "noscript", "nav", "header", "footer", "form", "svg"]):
        tag.decompose()
    for selector in [".c-breadcrumbs", ".c-sidebar", ".l-sidebar", ".usa-breadcrumb", ".c-share"]:
        for tag in main.select(selector):
            tag.decompose()

    lines: List[str] = []
    block_tags = {"h1", "h2", "h3", "h4", "h5", "h6", "p", "li", "tr", "pre", "blockquote"}

    def _clean(text: str) -> str:
        return re.sub(r"[ \t\r\f\v]+", " ", text).strip()

    for elem in main.descendants:
        if not isinstance(elem, Tag):
            continue
        name = elem.name.lower()
        if name not in block_tags:
            continue
        # Avoid duplicating nested blocks (e.g., <p> inside <li> or <td>)
        if name in {"p", "li"} and elem.find_parent("tr") is not None:
            continue
        if name == "tr":
            cells = [_clean(cell.get_text(" ", strip=True)) for cell in elem.find_all(["th", "td"])]
            cells = [c for c in cells if c]
            if cells:
                lines.append(" | ".join(cells))
            continue
        if name == "li" and elem.find(["p", "ul", "ol"]) is not None:
            # Direct text of li before nested blocks
            direct = _clean(" ".join(str(c) for c in elem.contents if not isinstance(c, Tag) or c.name.lower() not in {"ul", "ol", "p"}))
            # Prefer get_text if direct has HTML tags
            direct_text = _clean(BeautifulSoup(direct, "html.parser").get_text(" ", strip=True)) if "<" in direct else direct
            if direct_text:
                lines.append(f"- {direct_text}")
            continue
        text = _clean(elem.get_text(" ", strip=True))
        if not text:
            continue
        if name == "li":
            lines.append(f"- {text}")
        else:
            lines.append(text)

    # Collapse consecutive identical lines and normalize blank spacing
    deduped: List[str] = []
    for line in lines:
        if not deduped or deduped[-1] != line:
            deduped.append(line)
    return "\n".join(deduped) + "\n"


def fetch_mitre_kb(force: bool = False) -> Path:
    KB_DIR.mkdir(parents=True, exist_ok=True)
    out_path = KB_DIR / "enterprise-attack.json"
    if out_path.exists() and not force and out_path.stat().st_size > 1_000_000:
        print(f"[KB] Already present: {out_path} ({out_path.stat().st_size:,} bytes)")
        return out_path
    print(f"[KB] Downloading MITRE ATT&CK Enterprise STIX data from {MITRE_ENTERPRISE_URL} ...")
    raw = fetch_url(MITRE_ENTERPRISE_URL, timeout=120)
    # Validate JSON before writing
    parsed = json.loads(raw.decode("utf-8"))
    obj_count = len(parsed.get("objects", []))
    out_path.write_bytes(raw)
    print(f"[KB] Saved {out_path} ({len(raw):,} bytes, {obj_count:,} STIX objects)")
    return out_path


def fetch_advisories(force: bool = False) -> List[Dict[str, str]]:
    ADVISORIES_DIR.mkdir(parents=True, exist_ok=True)
    manifest: List[Dict[str, str]] = []
    for entry in DEFAULT_ADVISORIES:
        txt_path = ADVISORIES_DIR / f"{entry['stem']}.txt"
        stix_path = ADVISORIES_DIR / entry["stix_name"]
        if txt_path.exists() and stix_path.exists() and not force:
            print(f"[{entry['id']}] Already present: {txt_path.name}, {stix_path.name}")
            manifest.append(
                {
                    "id": entry["id"],
                    "url": entry["url"],
                    "txt": txt_path.name,
                    "stix": stix_path.name,
                }
            )
            continue

        print(f"[{entry['id']}] Fetching HTML: {entry['url']}")
        try:
            html_bytes = fetch_url(entry["url"], timeout=45)
            html = html_bytes.decode("utf-8", errors="replace")
            narrative = extract_narrative_text(html)
            stix_url = extract_stix_json_url(html, entry["url"])
            if not stix_url:
                print(f"  [WARN] No STIX JSON link found on {entry['url']}; skipping.")
                continue
            print(f"[{entry['id']}] Fetching paired STIX JSON: {stix_url}")
            stix_bytes = fetch_url(stix_url, timeout=45)
            stix_obj = json.loads(stix_bytes.decode("utf-8"))
            txt_path.write_text(narrative, encoding="utf-8")
            stix_path.write_text(json.dumps(stix_obj, indent=2), encoding="utf-8")
            print(
                f"[{entry['id']}] Saved {txt_path.name} ({len(narrative):,} chars) and "
                f"{stix_path.name} ({len(stix_obj.get('objects', []))} STIX objects)"
            )
            manifest.append(
                {
                    "id": entry["id"],
                    "url": entry["url"],
                    "stix_url": stix_url,
                    "txt": txt_path.name,
                    "stix": stix_path.name,
                }
            )
        except Exception as exc:
            print(f"  [WARN] Failed to fetch {entry['id']}: {exc}")

    manifest_path = ADVISORIES_DIR / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch MITRE ATT&CK KB and public CISA advisories.")
    parser.add_argument("--force", action="store_true", help="Re-download files even if cached.")
    parser.add_argument("--skip-kb", action="store_true", help="Skip downloading enterprise-attack.json.")
    parser.add_argument("--skip-advisories", action="store_true", help="Skip downloading CISA advisories.")
    args = parser.parse_args()

    if not args.skip_kb:
        fetch_mitre_kb(force=args.force)
    if not args.skip_advisories:
        manifest = fetch_advisories(force=args.force)
        if not manifest:
            print("[WARN] No CISA advisories downloaded. Offline fixtures in fixtures/ remain ready.")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
