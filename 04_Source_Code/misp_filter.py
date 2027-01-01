"""Stage 1B: Benign-IoC Verification Filter (`pymispwarninglists`).

Reuses CIRCL's `pymispwarninglists.WarningLists` to flag RFC1918 private IPs,
public DNS resolvers, known false-positive hashes, and popular benign domains,
plus an explicit transparent allowlist for official advisory self-references
(`cisa.gov`, `stopransomware.gov`, `mitre.org`, `nvd.nist.gov`, etc.).

Crucial SOC nuance discovered on real CISA advisories (`AA26-293A`, `AA26-097A`):
threat actors routinely route C2 traffic through VPN/VPS/cloud/CDN providers.
Warninglists describing **shared hosting / VPN / cloud / CDN IP ranges** are
therefore treated as *soft contextual annotations* (`verdict="retained_flagged_shared_infra"`,
retained with lower confidence + audit rationale) rather than hard exclusions,
preventing silent recall collapse on real-world threat actor infrastructure.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import tldextract
from pymispwarninglists import WarningLists

from ioc_extractor import ExtractedIoC

_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

# Transparent advisory self-reference allowlist (explicitly tagged in audit logs)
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

# Soft/contextual shared-infrastructure IP warninglists (retain + annotate, do NOT drop)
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


def _is_soft_shared_infra_list(list_name: str, ioc_type: str) -> bool:
    """Return True if an IP warninglist denotes shared VPS/VPN/CDN/cloud space."""
    if ioc_type != "ipv4":
        return False
    low = list_name.lower()
    return any(kw in low for kw in _SOFT_SHARED_INFRA_KEYWORDS)


class BenignIoCFilter:
    """Filters extracted IoCs against CIRCL MISP Warninglists + advisory allowlist."""

    def __init__(self) -> None:
        # `slow_search=True` enables CIDR/subnet & regex/substring warninglist checks
        # (needed for RFC1918 10.0.0.0/8, 192.168.0.0/16, RFC5735, etc.).
        self._fast = WarningLists(slow_search=False)
        self._slow = WarningLists(slow_search=True)

    def _lookup_all_warninglists(self, candidate: str) -> List[Tuple[str, str]]:
        """Return list of `(list_name, description)` hits for `candidate`."""
        if not candidate:
            return []
        val = candidate.strip().lower()
        hits = self._fast.search(val) or []
        if not hits:
            hits = self._slow.search(val) or []
        else:
            # Also check CIDR lists via slow_search if candidate is IP-like
            pass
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
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Split extracted IoCs into `(verified_iocs, excluded_iocs)` with audit reasons.

        Args:
            iocs: Candidate IoCs extracted in Stage 1A.
            soft_flag_shared_infra: When True (default), shared VPN/cloud/CDN IP
                warninglists are retained with `verdict="retained_flagged_shared_infra"`
                (`confidence=0.85`). When False, they are hard-excluded.
        """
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

                # 2. CIRCL MISP Warninglists lookup (hard benign vs. soft shared-infra annotation)
                all_hits: List[Tuple[str, str]] = []
                for cand in candidates:
                    hits = self._lookup_all_warninglists(cand)
                    if hits:
                        all_hits.extend(hits)
                        break

                if all_hits:
                    hard_hits = [h for h in all_hits if not _is_soft_shared_infra_list(h[0], ioc.ioc_type)]
                    if hard_hits or not soft_flag_shared_infra:
                        wl_name, wl_desc = hard_hits[0] if hard_hits else all_hits[0]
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
                    # Only soft shared-infrastructure lists matched: retain + annotate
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
