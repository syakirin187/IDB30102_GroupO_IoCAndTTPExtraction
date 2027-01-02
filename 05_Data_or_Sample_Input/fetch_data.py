"""One-command fetcher for MITRE ATT&CK STIX, LOLRMM catalog, and paired CISA advisories.

Reuses `requests` and `beautifulsoup4`, with automatic `curl.exe` / `curl`
fallback when a government CDN returns HTTP 403 to Python HTTP clients.
Keeps the 6 verified anchor advisories and automatically discovers/validates
additional paired CISA STIX advisories (target: 15–20 total).
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup, Tag

DATA_DIR = Path(__file__).resolve().parent
ADVISORIES_DIR = DATA_DIR / "advisories"
HOLDOUT_CISA_DIR = DATA_DIR / "holdout_advisories"
HOLDOUT_NON_CISA_DIR = DATA_DIR / "holdout_non_cisa"
KB_DIR = DATA_DIR / "kb"
FIXTURES_DIR = DATA_DIR / "fixtures"

# Curated CISA paired-STIX holdout candidates (strictly excluded from 17 dev IDs at runtime)
HOLDOUT_CISA_CANDIDATES: List[str] = [
    "aa26-260a", "aa26-240a", "aa26-211a", "aa26-180a", "aa26-150a", "aa26-120a",
    "aa25-330a", "aa25-290a", "aa25-250a", "aa25-210a", "aa25-170a", "aa25-130a",
    "aa25-050a", "aa24-312a", "aa24-290a", "aa24-262a", "aa24-220a", "aa24-190a",
    "aa24-165a", "aa24-038a", "aa23-320a", "aa23-263a", "aa23-250a", "aa23-215a",
    "aa23-187a", "aa23-158a", "aa23-144a", "aa23-131a", "aa23-074a", "aa23-061a",
    "aa23-040a", "aa22-321a", "aa22-279a", "aa22-257a", "aa22-216a",
]

# Public non-CISA cross-agency technical threat advisories (verified live HTTP, no paywall)
NON_CISA_SOURCES: List[Dict[str, str]] = [
    {
        "id": "UK_NCSC_ASPNET_EXPLOIT",
        "agency": "UK NCSC",
        "url": "https://www.ncsc.gov.uk/news/active-exploitation-of-vulnerability-affecting-microsoft-net-framework-aspnet",
    },
    {
        "id": "JPCERT_AOF_ATTACKS",
        "agency": "JPCERT/CC",
        "url": "https://blogs.jpcert.or.jp/en/2026/12/midterm_report_aof_attacks_en.html",
    },
    {
        "id": "CERT_EU_SA_2026_029",
        "agency": "CERT-EU",
        "url": "https://cert.europa.eu/publications/security-advisories/2026-029",
    },
    {
        "id": "JPCERT_NEMESIIS",
        "agency": "JPCERT/CC",
        "url": "https://blogs.jpcert.or.jp/en/2026/12/ai_using_nemesiis.html",
    },
    {
        "id": "CERT_EU_SA_2026_028",
        "agency": "CERT-EU",
        "url": "https://cert.europa.eu/publications/security-advisories/2026-028",
    },
]

MITRE_ENTERPRISE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
LOLRMM_API_URL = "https://lolrmm.io/api/rmm_tools.json"
CISA_RSS_URL = "https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml"

# 6 verified v2.0 anchor advisories (always kept first)
ANCHOR_ADVISORIES: List[Dict[str, str]] = [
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

# Pre-screened recent paired CISA STIX advisory candidates (supplemented by live RSS discovery)
EXTRA_CANDIDATE_IDS: List[str] = [
    "aa26-281a",
    "aa26-222a",
    "aa26-204a",
    "aa24-249a",
    "aa24-241a",
    "aa24-207a",
    "aa24-060a",
    "aa23-353a",
    "aa23-335a",
    "aa23-325a",
    "aa23-284a",
    "aa23-320a",
    "aa23-250a",
    "aa23-158a",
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
            "Accept": "text/html,application/xhtml+xml,application/json,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        }
    )
    try:
        resp = session.get(url, timeout=timeout)
        if resp.status_code == 200:
            return resp.content
        if resp.status_code != 403:
            resp.raise_for_status()
    except requests.RequestException:
        pass

    curl_bin = shutil.which("curl.exe") or shutil.which("curl")
    if not curl_bin:
        raise RuntimeError(f"Unable to fetch {url}: requests blocked and curl not found.")

    proc = subprocess.run(
        [curl_bin, "-fsSL", "--max-time", str(timeout), "-A", BROWSER_UA, url],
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
        if "stix" in href.lower() and ".json" in href.lower():
            candidates.append(urljoin(page_url, href))
    if not candidates:
        return None
    return sorted(set(candidates))[-1]


def extract_slug_from_title(html: str, fallback_id: str) -> str:
    """Create a short readable slug from HTML <title> for discovered advisories."""
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    title = re.sub(r"\|.*$", "", title)
    title = re.sub(r"#?stopransomware\s*:?", "", title, flags=re.IGNORECASE)
    words = [w.lower() for w in re.findall(r"[A-Za-z0-9]+", title) if w.lower() not in {"the", "and", "of", "in", "on", "to", "for", "with", "cisa"}]
    slug = "_".join(words[:2])[:22].strip("_")
    return f"{fallback_id.upper()}_{slug}" if slug else fallback_id.upper()


def extract_narrative_text(html: str) -> str:
    """Extract clean narrative text from <main id='main'>, preserving table boundaries."""
    soup = BeautifulSoup(html, "html.parser")
    main = soup.find("main", id="main") or soup.find("main") or soup.find("article") or soup.body
    if main is None:
        return soup.get_text("\n", strip=True)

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
        if name in {"p", "li"} and elem.find_parent("tr") is not None:
            continue
        if name == "tr":
            cells = [_clean(cell.get_text(" ", strip=True)) for cell in elem.find_all(["th", "td"])]
            cells = [c for c in cells if c]
            if cells:
                lines.append(" | ".join(cells))
            continue
        if name == "li" and elem.find(["p", "ul", "ol"]) is not None:
            direct = _clean(
                " ".join(
                    str(c) for c in elem.contents if not isinstance(c, Tag) or c.name.lower() not in {"ul", "ol", "p"}
                )
            )
            direct_text = _clean(BeautifulSoup(direct, "html.parser").get_text(" ", strip=True)) if "<" in direct else direct
            if direct_text:
                lines.append(f"- {direct_text}")
            continue
        text = _clean(elem.get_text(" ", strip=True))
        if not text:
            continue
        lines.append(f"- {text}" if name == "li" else text)

    deduped: List[str] = []
    for line in lines:
        if not deduped or deduped[-1] != line:
            deduped.append(line)
    return "\n".join(deduped) + "\n"


def is_usable_stix(stix_obj: dict) -> bool:
    """Ensure STIX bundle has at least 1 indicator/vulnerability OR Enterprise ATT&CK technique."""
    objs = stix_obj.get("objects", [])
    if not isinstance(objs, list) or not objs:
        return False
    has_ind = any(o.get("type") in {"indicator", "vulnerability"} for o in objs)
    has_ttp = any(
        o.get("type") == "attack-pattern"
        and bool(re.search(r"\bT1\d{3}(?:\.\d{3})?\b", json.dumps(o)))
        for o in objs
    )
    return has_ind or has_ttp


def discover_cisa_ids_from_rss() -> List[str]:
    """Discover recent AAxx-xxxA advisory IDs from CISA's official RSS XML feed."""
    try:
        xml_bytes = fetch_url(CISA_RSS_URL, timeout=30)
        text = xml_bytes.decode("utf-8", errors="replace")
        ids = sorted(
            {
                m.group(1).lower()
                for m in re.finditer(r"/news-events/cybersecurity-advisories/(aa\d{2}-\d{3}[a-z])", text, re.I)
            },
            reverse=True,
        )
        return ids
    except Exception as exc:
        print(f"[RSS] Warning: could not read CISA RSS feed ({exc})")
        return []


def fetch_mitre_kb(force: bool = False) -> Path:
    KB_DIR.mkdir(parents=True, exist_ok=True)
    out_path = KB_DIR / "enterprise-attack.json"
    if out_path.exists() and not force and out_path.stat().st_size > 1_000_000:
        print(f"[KB] Already present: {out_path} ({out_path.stat().st_size:,} bytes)")
        return out_path
    print(f"[KB] Downloading MITRE ATT&CK Enterprise STIX data from {MITRE_ENTERPRISE_URL} ...")
    raw = fetch_url(MITRE_ENTERPRISE_URL, timeout=120)
    parsed = json.loads(raw.decode("utf-8"))
    out_path.write_bytes(raw)
    print(f"[KB] Saved {out_path} ({len(raw):,} bytes, {len(parsed.get('objects', [])):,} STIX objects)")
    return out_path


def fetch_lolrmm_catalog(force: bool = False) -> Path:
    """Download magicsword-io/LOLRMM catalog JSON (gracefully falling back to committed fixture)."""
    KB_DIR.mkdir(parents=True, exist_ok=True)
    out_path = KB_DIR / "rmm_tools.json"
    if out_path.exists() and not force and out_path.stat().st_size > 5_000:
        print(f"[LOLRMM] Already present: {out_path} ({out_path.stat().st_size:,} bytes)")
        return out_path
    try:
        print(f"[LOLRMM] Downloading catalog from {LOLRMM_API_URL} ...")
        raw = fetch_url(LOLRMM_API_URL, timeout=45)
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, list) or len(parsed) < 10:
            raise ValueError("Unexpected LOLRMM JSON structure.")
        out_path.write_bytes(raw)
        print(f"[LOLRMM] Saved {out_path} ({len(raw):,} bytes, {len(parsed)} RMM entries)")
        return out_path
    except Exception as exc:
        fallback = FIXTURES_DIR / "lolrmm_fallback.json"
        print(f"[LOLRMM] Warning: download failed ({exc}); using offline fallback {fallback}")
        return fallback


def fetch_advisories(force: bool = False, target_count: int = 17) -> List[Dict[str, str]]:
    ADVISORIES_DIR.mkdir(parents=True, exist_ok=True)
    manifest: List[Dict[str, str]] = []
    seen_ids: Set[str] = set()

    # 1. Process all 6 anchor advisories first
    for entry in ANCHOR_ADVISORIES:
        aid = entry["id"].upper()
        txt_path = ADVISORIES_DIR / f"{entry['stem']}.txt"
        stix_path = ADVISORIES_DIR / entry["stix_name"]
        if txt_path.exists() and stix_path.exists() and not force:
            print(f"[{aid}] Anchor cached: {txt_path.name}, {stix_path.name}")
            manifest.append({"id": aid, "url": entry["url"], "txt": txt_path.name, "stix": stix_path.name, "role": "anchor"})
            seen_ids.add(aid)
            continue
        try:
            html = fetch_url(entry["url"], timeout=45).decode("utf-8", errors="replace")
            stix_url = extract_stix_json_url(html, entry["url"])
            if not stix_url:
                continue
            stix_obj = json.loads(fetch_url(stix_url, timeout=45).decode("utf-8"))
            txt_path.write_text(extract_narrative_text(html), encoding="utf-8")
            stix_path.write_text(json.dumps(stix_obj, indent=2), encoding="utf-8")
            print(f"[{aid}] Saved {txt_path.name} & {stix_path.name} ({len(stix_obj.get('objects', []))} objs)")
            manifest.append({"id": aid, "url": entry["url"], "stix_url": stix_url, "txt": txt_path.name, "stix": stix_path.name, "role": "anchor"})
            seen_ids.add(aid)
        except Exception as exc:
            print(f"  [WARN] Anchor {aid} failed: {exc}")

    # 2. Reuse any already-downloaded non-anchor advisories on disk
    for existing_stix in sorted(ADVISORIES_DIR.glob("*_stix.json")):
        aid = existing_stix.stem.replace("_stix", "").upper()
        if aid in seen_ids:
            continue
        txts = sorted(ADVISORIES_DIR.glob(f"{aid}_*.txt"))
        if txts and not force:
            manifest.append(
                {
                    "id": aid,
                    "url": f"https://www.cisa.gov/news-events/cybersecurity-advisories/{aid.lower()}",
                    "txt": txts[0].name,
                    "stix": existing_stix.name,
                    "role": "extended",
                }
            )
            seen_ids.add(aid)

    # 3. Discover & download extra advisories until target_count is reached
    if len(manifest) < target_count:
        rss_ids = discover_cisa_ids_from_rss()
        candidate_pool: List[str] = []
        for cid in EXTRA_CANDIDATE_IDS + rss_ids:
            if cid.upper() not in seen_ids and cid not in candidate_pool:
                candidate_pool.append(cid)

        for cid in candidate_pool:
            if len(manifest) >= target_count:
                break
            aid = cid.upper()
            url = f"https://www.cisa.gov/news-events/cybersecurity-advisories/{cid}"
            try:
                html = fetch_url(url, timeout=30).decode("utf-8", errors="replace")
                stix_url = extract_stix_json_url(html, url)
                if not stix_url:
                    print(f"[{aid}] Skip: no paired STIX JSON link")
                    continue
                stix_obj = json.loads(fetch_url(stix_url, timeout=30).decode("utf-8"))
                if not is_usable_stix(stix_obj):
                    print(f"[{aid}] Skip: STIX bundle lacks indicators/Enterprise TTPs")
                    continue
                narrative = extract_narrative_text(html)
                if len(narrative) < 1000:
                    print(f"[{aid}] Skip: narrative too short ({len(narrative)} chars)")
                    continue
                stem = extract_slug_from_title(html, aid)
                txt_path = ADVISORIES_DIR / f"{stem}.txt"
                stix_path = ADVISORIES_DIR / f"{aid}_stix.json"
                txt_path.write_text(narrative, encoding="utf-8")
                stix_path.write_text(json.dumps(stix_obj, indent=2), encoding="utf-8")
                print(
                    f"[{aid}] Added {txt_path.name} ({len(narrative):,} chars) & "
                    f"{stix_path.name} ({len(stix_obj.get('objects', []))} objs) [{len(manifest)+1}/{target_count}]"
                )
                manifest.append(
                    {
                        "id": aid,
                        "url": url,
                        "stix_url": stix_url,
                        "txt": txt_path.name,
                        "stix": stix_path.name,
                        "role": "extended",
                    }
                )
                seen_ids.add(aid)
            except Exception as exc:
                print(f"  [WARN] Candidate {aid} skipped ({exc})")

    manifest_path = ADVISORIES_DIR / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[CORPUS] Total paired CISA advisories ready: {len(manifest)} (manifest saved)")
    return manifest


def fetch_holdout_advisories(force: bool = False, target_count: int = 6) -> List[Dict[str, str]]:
    """Fetch 5–6 unseen paired CISA STIX advisories strictly disjoint from the 17 dev set."""
    HOLDOUT_CISA_DIR.mkdir(parents=True, exist_ok=True)
    dev_manifest_path = ADVISORIES_DIR / "manifest.json"
    excluded_dev_ids: Set[str] = set()
    if dev_manifest_path.exists():
        for row in json.loads(dev_manifest_path.read_text(encoding="utf-8")):
            excluded_dev_ids.add(str(row.get("id", "")).upper())

    manifest: List[Dict[str, str]] = []
    seen_ids: Set[str] = set()

    # Reuse already-cached holdout pairs (still enforcing strict dev disjointness)
    for existing_stix in sorted(HOLDOUT_CISA_DIR.glob("*_stix.json")):
        aid = existing_stix.stem.replace("_stix", "").upper()
        if aid in excluded_dev_ids or aid in seen_ids:
            continue
        txts = sorted(HOLDOUT_CISA_DIR.glob(f"{aid}_*.txt"))
        if txts and not force:
            manifest.append(
                {
                    "id": aid,
                    "url": f"https://www.cisa.gov/news-events/cybersecurity-advisories/{aid.lower()}",
                    "txt": txts[0].name,
                    "stix": existing_stix.name,
                    "role": "holdout_cisa",
                }
            )
            seen_ids.add(aid)

    if len(manifest) < target_count:
        rss_ids = discover_cisa_ids_from_rss()
        pool: List[str] = []
        for cid in rss_ids + HOLDOUT_CISA_CANDIDATES:
            cu = cid.upper()
            if cu not in excluded_dev_ids and cu not in seen_ids and cid.lower() not in pool:
                pool.append(cid.lower())

        for cid in pool:
            if len(manifest) >= target_count:
                break
            aid = cid.upper()
            url = f"https://www.cisa.gov/news-events/cybersecurity-advisories/{cid}"
            try:
                html = fetch_url(url, timeout=30).decode("utf-8", errors="replace")
                stix_url = extract_stix_json_url(html, url)
                if not stix_url:
                    continue
                stix_obj = json.loads(fetch_url(stix_url, timeout=30).decode("utf-8"))
                # Require BOTH indicators/vulnerabilities AND Enterprise TTPs for a fair holdout
                objs = stix_obj.get("objects", [])
                has_ioc = any(o.get("type") in {"indicator", "vulnerability"} for o in objs)
                has_ttp = any(
                    o.get("type") == "attack-pattern" and bool(re.search(r"\bT1\d{3}(?:\.\d{3})?\b", json.dumps(o)))
                    for o in objs
                )
                if not (has_ioc and has_ttp):
                    print(f"[HOLDOUT {aid}] Skip: needs both IoCs and Enterprise TTPs")
                    continue
                narrative = extract_narrative_text(html)
                if len(narrative) < 2000:
                    continue
                stem = extract_slug_from_title(html, aid)
                txt_path = HOLDOUT_CISA_DIR / f"{stem}.txt"
                stix_path = HOLDOUT_CISA_DIR / f"{aid}_stix.json"
                txt_path.write_text(narrative, encoding="utf-8")
                stix_path.write_text(json.dumps(stix_obj, indent=2), encoding="utf-8")
                print(
                    f"[HOLDOUT {aid}] Added {txt_path.name} ({len(narrative):,} chars) & "
                    f"{stix_path.name} ({len(objs)} objs) [{len(manifest)+1}/{target_count}]"
                )
                manifest.append(
                    {
                        "id": aid,
                        "url": url,
                        "stix_url": stix_url,
                        "txt": txt_path.name,
                        "stix": stix_path.name,
                        "role": "holdout_cisa",
                    }
                )
                seen_ids.add(aid)
            except Exception as exc:
                print(f"  [WARN] Holdout {aid} skipped ({exc})")

    # Hard disjointness assertion
    overlap = excluded_dev_ids & {m["id"].upper() for m in manifest}
    if overlap:
        raise RuntimeError(f"Holdout leakage detected! Overlap with dev set: {overlap}")

    (HOLDOUT_CISA_DIR / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[HOLDOUT CISA] Total unseen paired advisories: {len(manifest)} (0 overlap with dev set)")
    return manifest


def fetch_non_cisa_holdout(force: bool = False, target_count: int = 3) -> List[Dict[str, str]]:
    """Fetch 2–3 public non-CISA cross-agency threat advisories (no paywall)."""
    HOLDOUT_NON_CISA_DIR.mkdir(parents=True, exist_ok=True)
    manifest: List[Dict[str, str]] = []

    for src in NON_CISA_SOURCES:
        if len(manifest) >= target_count:
            break
        sid = src["id"]
        txt_path = HOLDOUT_NON_CISA_DIR / f"{sid}.txt"
        if txt_path.exists() and not force and txt_path.stat().st_size >= 1500:
            print(f"[NON-CISA {sid}] Cached: {txt_path.name}")
            manifest.append({**src, "txt": txt_path.name, "role": "holdout_non_cisa"})
            continue
        try:
            html = fetch_url(src["url"], timeout=35).decode("utf-8", errors="replace")
            narrative = extract_narrative_text(html)
            if len(narrative) < 1500:
                print(f"[NON-CISA {sid}] Skip: narrative too short ({len(narrative)} chars)")
                continue
            txt_path.write_text(narrative, encoding="utf-8")
            print(f"[NON-CISA {sid}] Saved {txt_path.name} ({len(narrative):,} chars, agency={src['agency']})")
            manifest.append({**src, "txt": txt_path.name, "role": "holdout_non_cisa"})
        except Exception as exc:
            print(f"  [WARN] Non-CISA {sid} skipped ({exc})")

    (HOLDOUT_NON_CISA_DIR / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[HOLDOUT NON-CISA] Total cross-agency reports ready: {len(manifest)}")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch MITRE ATT&CK KB, LOLRMM catalog, dev CISA & unseen holdout advisories.")
    parser.add_argument("--force", action="store_true", help="Re-download files even if cached.")
    parser.add_argument("--skip-kb", action="store_true", help="Skip downloading enterprise-attack.json & LOLRMM.")
    parser.add_argument("--skip-advisories", action="store_true", help="Skip downloading dev CISA advisories.")
    parser.add_argument("--holdout", action="store_true", help="Fetch unseen CISA + non-CISA holdout sets.")
    parser.add_argument("--target-count", type=int, default=17, help="Target total paired dev CISA advisories.")
    parser.add_argument("--holdout-count", type=int, default=6, help="Target unseen CISA holdout advisories.")
    args = parser.parse_args()

    if not args.skip_kb:
        fetch_mitre_kb(force=args.force)
        fetch_lolrmm_catalog(force=args.force)
    if not args.skip_advisories:
        manifest = fetch_advisories(force=args.force, target_count=args.target_count)
        if not manifest:
            print("[WARN] No CISA advisories downloaded. Offline fixtures remain ready.")
            return 1
    if args.holdout:
        hc = fetch_holdout_advisories(force=args.force, target_count=args.holdout_count)
        hn = fetch_non_cisa_holdout(force=args.force, target_count=3)
        if len(hc) < 5 or len(hn) < 2:
            print(f"[WARN] Holdout incomplete: CISA={len(hc)}, non-CISA={len(hn)}")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
