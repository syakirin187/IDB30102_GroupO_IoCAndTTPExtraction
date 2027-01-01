"""Stage 1B: Benign-IoC Verification Filter (`pymispwarninglists` + LOLRMM recovery).

Reuses:
- CIRCL's `pymispwarninglists.WarningLists` for RFC1918/RFC5735 CIDRs, public DNS
  resolvers, empty/false-positive hashes, and popular benign domains (Tranco/CrUX/Alexa).
- `magicsword-io/LOLRMM` catalog (`kb/rmm_tools.json`, offline fallback
  `fixtures/lolrmm_fallback.json`) to recover legitimate dual-use RMM domains
  (e.g., `level.io`, `anydesk.com`, `screenconnect.com`) ONLY when their source
  sentence contains explicit adversarial/payload context cues — recovering recall
  without reintroducing benign vendor-blog or reference-portal noise.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import tldextract
from pymispwarninglists import WarningLists

from ioc_extractor import ExtractedIoC

_REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOLRMM_PATH = _REPO_ROOT / "05_Data_or_Sample_Input" / "kb" / "rmm_tools.json"
FALLBACK_LOLRMM_PATH = _REPO_ROOT / "05_Data_or_Sample_Input" / "fixtures" / "lolrmm_fallback.json"

_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

# Transparent advisory self-reference allowlist (never overridden by LOLRMM)
ADVISORY_REFERENCE_DOMAINS = {
    "cisa.gov",
    "stopransomware.gov",
    "mitre.org",
    "attack.mitre.org",
    "nvd.nist.gov",
    "nist.gov",
    "us-cert.gov",
    "us-cert.cisa.gov",
    "ic3.gov",
    "fbi.gov",
    "nsa.gov",
    "ncsc.gov.uk",
    "cyber.gov.au",
    "cert.org",
    "circl.lu",
    "misp-project.org",
    "oasis-open.org",
}

# Soft/contextual shared-infrastructure IP warninglists (retain + annotate by default)
_SOFT_SHARED_INFRA_KEYWORDS = (
    "vpn-ipv4",
    "vpn providers",
    "datacenter",
    "cloudflare ip",
    "github ip",
    "amazon",
    "aws",
    "azure",
    "google cloud",
    "fastly",
    "akamai",
    "ovh",
    "digitalocean",
    "linode",
    "hosting",
    "tor exit",
    "known cloud",
    "office 365",
    "zscaler",
    "microsoft",
    "stackpath",
)

# Popular Top-1M domain lists eligible for LOLRMM dual-use context recovery
_TOP1M_LIST_KEYWORDS = (
    "tranco",
    "crux",
    "alexa",
    "cisco umbrella",
    "majestic",
    "builtwith",
)

# Adversarial context cues required to recover a LOLRMM dual-use domain
_ADVERSARIAL_RMM_CUES = (
    "trojanized",
    "malicious",
    "payload",
    "ransomware",
    "exfiltration",
    "exfiltrat",
    "c2",
    "c&c",
    "command and control",
    "abused",
    "abuse",
    "compromised",
    "persistence",
    "backdoor",
    "dropper",
    "loader",
    "implant",
    "threat actor",
    "adversar",
    "exploit",
    "lateral movement",
    "unauthorized",
    "hijack",
)

# Never treat vendor/research blog URLs as LOLRMM payloads
_BLOG_PATH_CUES = ("/blog", "/blogs/", "/news/", "/advisories/", "/research/", "/articles/")


def _is_soft_shared_infra_list(list_name: str, ioc_type: str) -> bool:
    if ioc_type != "ipv4":
        return False
    low = list_name.lower()
    return any(kw in low for kw in _SOFT_SHARED_INFRA_KEYWORDS)


def _is_top1m_list(list_name: str) -> bool:
    low = list_name.lower()
    return any(kw in low for kw in _TOP1M_LIST_KEYWORDS)


def _has_adversarial_context(sentence: str) -> bool:
    low = sentence.lower()
    return any(cue in low for cue in _ADVERSARIAL_RMM_CUES)


def load_lolrmm_domains(lolrmm_path: Optional[str | Path] = None) -> Tuple[Dict[str, str], Path]:
    """Load `{normalized_domain: tool_name}` from LOLRMM JSON (with offline fallback)."""
    candidates: List[Path] = []
    if lolrmm_path is not None:
        candidates.append(Path(lolrmm_path))
    candidates.extend([DEFAULT_LOLRMM_PATH, FALLBACK_LOLRMM_PATH])

    chosen: Optional[Path] = next((p for p in candidates if p.exists()), None)
    if chosen is None:
        return {}, FALLBACK_LOLRMM_PATH

    try:
        entries = json.loads(chosen.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return {}, chosen

    domain_map: Dict[str, str] = {}
    for entry in entries if isinstance(entries, list) else []:
        tool_name = str(entry.get("Name", "")).strip()
        if not tool_name:
            continue
        raw_domains: List[str] = []
        website = str((entry.get("Details") or {}).get("Website", "") or "").strip()
        if website:
            parsed = urlparse(website if "://" in website else f"https://{website}")
            if parsed.hostname:
                raw_domains.append(parsed.hostname)
        for net_item in ((entry.get("Artifacts") or {}).get("Network") or []):
            for dom in (net_item.get("Domains") or []):
                if isinstance(dom, str) and dom.strip():
                    raw_domains.append(dom.strip().lstrip("*.").rstrip("/"))

        for d in raw_domains:
            d_low = d.lower().strip(".")
            if not d_low or "." not in d_low or " " in d_low:
                continue
            # Ignore generic infra/CDN hosts sometimes listed in RMM entries
            ext = _TLD_EXTRACT(d_low)
            top = (ext.top_domain_under_public_suffix or "").lower()
            if top in {"github.com", "microsoft.com", "google.com", "amazonaws.com", "cloudfront.net", "zoho.com"}:
                if d_low != "assist.zoho.com":
                    continue
            domain_map.setdefault(d_low, tool_name)
            if top and top != d_low and top not in {"zoho.com", "github.com", "microsoft.com", "google.com"}:
                domain_map.setdefault(top, tool_name)

    return domain_map, chosen


class BenignIoCFilter:
    """Filters extracted IoCs against CIRCL MISP Warninglists + LOLRMM recovery + advisory allowlist."""

    def __init__(self, lolrmm_path: Optional[str | Path] = None) -> None:
        self._fast = WarningLists(slow_search=False)
        self._slow = WarningLists(slow_search=True)
        self.lolrmm_domains, self.lolrmm_path = load_lolrmm_domains(lolrmm_path)

    def _lookup_all_warninglists(self, candidate: str) -> List[Tuple[str, str]]:
        if not candidate:
            return []
        val = candidate.strip().lower()
        hits = self._fast.search(val) or []
        if not hits:
            hits = self._slow.search(val) or []
        out: List[Tuple[str, str]] = []
        seen = set()
        for wl in hits:
            name = str(getattr(wl, "name", "CIRCL MISP Warninglist"))
            if name in seen:
                continue
            seen.add(name)
            desc = str(getattr(wl, "description", "Matched benign CIRCL MISP warninglist entry."))
            out.append((name, desc))
        return out

    @staticmethod
    def _is_advisory_reference(host: str) -> bool:
        h = host.strip().lower().rstrip(".")
        for ref in ADVISORY_REFERENCE_DOMAINS:
            if h == ref or h.endswith(f".{ref}"):
                return True
        return False

    def _match_lolrmm(self, candidates: List[str]) -> Optional[str]:
        for cand in candidates:
            low = cand.lower().strip(".")
            if low in self.lolrmm_domains:
                return self.lolrmm_domains[low]
        return None

    def _extract_host_candidates(self, ioc: ExtractedIoC) -> List[str]:
        candidates: List[str] = [ioc.value]
        if ioc.ioc_type == "url":
            parsed = urlparse(ioc.value)
            host = (parsed.hostname or "").lower()
            if host:
                candidates.insert(0, host)
                ext = _TLD_EXTRACT(host)
                if ext.top_domain_under_public_suffix:
                    candidates.append(ext.top_domain_under_public_suffix.lower())
        elif ioc.ioc_type == "domain":
            ext = _TLD_EXTRACT(ioc.value)
            top = ext.top_domain_under_public_suffix
            if top and top.lower() != ioc.value.lower():
                candidates.append(top.lower())
        return list(dict.fromkeys(candidates))

    def filter_iocs(
        self,
        iocs: List[ExtractedIoC],
        soft_flag_shared_infra: bool = True,
        enable_lolrmm_recovery: bool = True,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Split extracted IoCs into `(verified_iocs, excluded_iocs)` with audit reasons."""
        verified: List[Dict[str, Any]] = []
        excluded: List[Dict[str, Any]] = []

        for ioc in iocs:
            base = ioc.to_dict()

            if ioc.ioc_type in {"ipv4", "domain", "url"}:
                candidates = self._extract_host_candidates(ioc)

                # 1. Explicit transparent advisory self-reference filter
                ref_hit = next((c for c in candidates if self._is_advisory_reference(c)), None)
                if ref_hit is not None:
                    base.update(
                        {
                            "verdict": "excluded_benign",
                            "confidence": 1.0,
                            "warninglist_name": "advisory_reference_filter",
                            "reason": (
                                f"Official cybersecurity advisory/reference domain ({ref_hit}); "
                                "not an adversarial IoC."
                            ),
                        }
                    )
                    excluded.append(base)
                    continue

                # 2. CIRCL MISP Warninglists lookup
                all_hits: List[Tuple[str, str]] = []
                for cand in candidates:
                    hits = self._lookup_all_warninglists(cand)
                    if hits:
                        all_hits.extend(hits)
                        break

                if all_hits:
                    hard_hits = [h for h in all_hits if not _is_soft_shared_infra_list(h[0], ioc.ioc_type)]
                    if hard_hits or not soft_flag_shared_infra:
                        effective = hard_hits if hard_hits else all_hits
                        wl_name, wl_desc = effective[0]

                        # 2b. Dual-use LOLRMM recall recovery (Top-1M domains/non-blog URLs ONLY)
                        is_blog_url = ioc.ioc_type == "url" and any(bp in ioc.value.lower() for bp in _BLOG_PATH_CUES)
                        only_top1m = all(_is_top1m_list(h[0]) for h in effective)
                        if (
                            enable_lolrmm_recovery
                            and ioc.ioc_type in {"domain", "url"}
                            and not is_blog_url
                            and only_top1m
                        ):
                            rmm_tool = self._match_lolrmm(candidates)
                            if rmm_tool and _has_adversarial_context(ioc.source_sentence):
                                base.update(
                                    {
                                        "verdict": "retained_flagged_dual_use_rmm",
                                        "confidence": 0.80,
                                        "warninglist_name": f"LOLRMM_dual_use_recovery ({rmm_tool})",
                                        "reason": (
                                            f"Recovered from '{wl_name}': domain matches LOLRMM tool "
                                            f"'{rmm_tool}' with adversarial/payload context in source sentence."
                                        ),
                                    }
                                )
                                verified.append(base)
                                continue

                        base.update(
                            {
                                "verdict": "excluded_benign",
                                "confidence": 1.0,
                                "warninglist_name": wl_name,
                                "reason": wl_desc,
                            }
                        )
                        excluded.append(base)
                        continue

                    # Only soft shared-infrastructure IP lists matched: retain + annotate
                    wl_name, wl_desc = all_hits[0]
                    base.update(
                        {
                            "verdict": "retained_flagged_shared_infra",
                            "confidence": 0.85,
                            "warninglist_name": wl_name,
                            "reason": (
                                f"Retained (shared/VPN/cloud infrastructure context): {wl_desc}"
                            ),
                        }
                    )
                    verified.append(base)
                    continue

            # Optional hash/empty-file check via warninglists
            if ioc.ioc_type in {"md5", "sha1", "sha256"}:
                hits = self._lookup_all_warninglists(ioc.value)
                if hits:
                    wl_name, wl_desc = hits[0]
                    base.update(
                        {
                            "verdict": "excluded_benign",
                            "confidence": 1.0,
                            "warninglist_name": wl_name,
                            "reason": wl_desc,
                        }
                    )
                    excluded.append(base)
                    continue

            base.update(
                {
                    "verdict": "retained",
                    "confidence": 1.0,
                    "warninglist_name": None,
                    "reason": "No benign warninglist match",
                }
            )
            verified.append(base)

        return verified, excluded
