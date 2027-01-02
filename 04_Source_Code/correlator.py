"""Cross-Advisory Campaign Correlator (`cti-verify correlate`).

Reads validated OASIS STIX 2.1 bundles from `06_Results_or_Expected_Output/stix_bundles/`,
identifies shared CVEs, overlapping MITRE ATT&CK techniques, shared infrastructure,
and pairwise advisory Jaccard TTP similarity, then exports:
- `correlation_summary.json`
- `campaign_correlation_graph.html` (offline `networkx` + `pyvis` graph)
- `campaign_heatmap_navigator.json` (ATT&CK Navigator v4.5 frequency heatmap)
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from itertools import combinations
from pathlib import Path
from typing import Any, Dict, List, Set

import networkx as nx

from exporters import export_pyvis_graph, graph_to_vis_json

_TID_RE = re.compile(r"\b(T1\d{3}(?:\.\d{3})?)\b", flags=re.IGNORECASE)
_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", flags=re.IGNORECASE)
_PAT_VAL_RE = re.compile(r"=\s*'([^']+)'")


def _heat_color(freq: int, max_freq: int) -> str:
    ratio = freq / max(1, max_freq)
    if ratio >= 0.75:
        return "#991b1b"  # dark red — ubiquitous across campaigns
    if ratio >= 0.50:
        return "#ea580c"  # orange
    if ratio >= 0.25:
        return "#f59e0b"  # amber
    return "#fde68a"      # light yellow


def correlate_bundles(
    stix_dir: str | Path,
    output_dir: str | Path,
    min_shared_ttp_freq: int = 2,
) -> Dict[str, Any]:
    """Correlate all validated STIX 2.1 bundles in `stix_dir`."""
    in_path = Path(stix_dir)
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    bundle_files = sorted(in_path.glob("*_stix21.json"))
    if not bundle_files:
        raise FileNotFoundError(f"No validated STIX 2.1 bundles (*_stix21.json) found in {in_path}")

    advisory_cves: Dict[str, Set[str]] = {}
    advisory_ttps: Dict[str, Set[str]] = {}
    advisory_iocs: Dict[str, Set[str]] = {}
    ttp_names: Dict[str, str] = {}

    cve_to_adv: Dict[str, Set[str]] = defaultdict(set)
    ttp_to_adv: Dict[str, Set[str]] = defaultdict(set)
    ioc_to_adv: Dict[str, Set[str]] = defaultdict(set)

    for bfile in bundle_files:
        doc_id = bfile.stem.replace("_stix21", "")
        data = json.loads(bfile.read_text(encoding="utf-8", errors="replace"))
        cves: Set[str] = set()
        ttps: Set[str] = set()
        iocs: Set[str] = set()

        for obj in data.get("objects", []):
            otype = obj.get("type")
            if otype == "vulnerability":
                name = str(obj.get("name", ""))
                m = _CVE_RE.search(name)
                if m:
                    cid = m.group(1).upper()
                    cves.add(cid)
                    cve_to_adv[cid].add(doc_id)
            elif otype == "attack-pattern":
                aid = None
                for ref in obj.get("external_references", []) or []:
                    if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                        aid = str(ref["external_id"]).upper()
                        break
                if not aid:
                    m = _TID_RE.search(str(obj.get("name", "")))
                    if m:
                        aid = m.group(1).upper()
                if aid:
                    ttps.add(aid)
                    ttp_to_adv[aid].add(doc_id)
                    raw_name = re.sub(r"\s*\[T\d{4}(?:\.\d{3})?\]\s*$", "", str(obj.get("name", aid))).strip()
                    ttp_names.setdefault(aid, raw_name)
            elif otype == "indicator":
                pat = str(obj.get("pattern", ""))
                for val in _PAT_VAL_RE.findall(pat):
                    norm = val.strip().lower()
                    iocs.add(norm)
                    ioc_to_adv[norm].add(doc_id)

        advisory_cves[doc_id] = cves
        advisory_ttps[doc_id] = ttps
        advisory_iocs[doc_id] = iocs

    shared_cves = [
        {"cve": cid, "count": len(advs), "advisories": sorted(advs)}
        for cid, advs in sorted(cve_to_adv.items(), key=lambda x: (-len(x[1]), x[0]))
        if len(advs) >= 2
    ]
    shared_iocs = [
        {"ioc": val, "count": len(advs), "advisories": sorted(advs)}
        for val, advs in sorted(ioc_to_adv.items(), key=lambda x: (-len(x[1]), x[0]))
        if len(advs) >= 2
    ]
    ttp_ranked = [
        {
            "attack_id": aid,
            "name": ttp_names.get(aid, aid),
            "count": len(advs),
            "coverage_pct": round((len(advs) / len(bundle_files)) * 100.0, 1),
            "advisories": sorted(advs),
        }
        for aid, advs in sorted(ttp_to_adv.items(), key=lambda x: (-len(x[1]), x[0]))
    ]
    shared_ttps = [t for t in ttp_ranked if t["count"] >= min_shared_ttp_freq]

    # Pairwise advisory similarity (Jaccard over ATT&CK TTPs + shared CVE bonus)
    pair_similarities: List[Dict[str, Any]] = []
    for a, b in combinations(sorted(advisory_ttps.keys()), 2):
        ta, tb = advisory_ttps[a], advisory_ttps[b]
        union = ta | tb
        jacc = (len(ta & tb) / len(union)) if union else 0.0
        common_cves = sorted(advisory_cves[a] & advisory_cves[b])
        pair_similarities.append(
            {
                "advisory_a": a,
                "advisory_b": b,
                "ttp_jaccard": round(jacc, 4),
                "shared_ttp_count": len(ta & tb),
                "shared_cves": common_cves,
            }
        )
    pair_similarities.sort(key=lambda x: (-x["ttp_jaccard"], -len(x["shared_cves"])))

    # Cross-Campaign NetworkX Graph (keep top 25 shared TTPs + all shared CVEs/IoCs)
    g = nx.DiGraph()
    for doc_id in sorted(advisory_ttps.keys()):
        g.add_node(
            f"adv::{doc_id}",
            label=doc_id,
            node_type="advisory",
            color="#14B8A6",
            size=28,
            shape="box",
            title=(
                f"Advisory: {doc_id}\n"
                f"TTPs: {len(advisory_ttps[doc_id])}\n"
                f"CVEs: {len(advisory_cves[doc_id])}\n"
                f"IoCs: {len(advisory_iocs[doc_id])}"
            ),
            meta={
                "title": doc_id,
                "entity_kind": "CISA Advisory",
                "ttps": len(advisory_ttps[doc_id]),
                "cves": len(advisory_cves[doc_id]),
                "iocs": len(advisory_iocs[doc_id]),
                "verdict": "verified_bundle",
                "rationale": "Validated OASIS STIX 2.1 bundle correlated across shared CVEs, IoCs, and ATT&CK techniques.",
            },
        )

    for entry in shared_cves:
        cid = entry["cve"]
        nid = f"cve::{cid}"
        g.add_node(
            nid,
            label=cid,
            node_type="shared_cve",
            color="#F43F5E",
            size=20,
            shape="triangle",
            title=f"Shared CVE: {cid}\nSeen in {entry['count']} advisories: {', '.join(entry['advisories'])}",
            meta={
                "title": cid,
                "entity_kind": "Shared CVE",
                "advisory_count": entry["count"],
                "advisories": entry["advisories"],
                "verdict": "shared_vulnerability",
                "rationale": f"Exploited or referenced across {entry['count']} correlated advisories.",
            },
        )
        for adv in entry["advisories"]:
            g.add_edge(f"adv::{adv}", nid, title="exploits", color="#F43F5E")

    for entry in shared_iocs[:30]:
        val = entry["ioc"]
        short_v = val if len(val) <= 22 else f"{val[:10]}...{val[-7:]}"
        nid = f"ioc::{val}"
        g.add_node(
            nid,
            label=short_v,
            node_type="shared_ioc",
            color="#38BDF8",
            size=16,
            shape="dot",
            title=f"Shared IoC: {val}\nSeen in {entry['count']} advisories: {', '.join(entry['advisories'])}",
            meta={
                "title": val,
                "entity_kind": "Shared Infrastructure / IoC",
                "advisory_count": entry["count"],
                "advisories": entry["advisories"],
                "verdict": "shared_ioc",
                "rationale": f"Identical verified indicator observed across {entry['count']} advisories.",
            },
        )
        for adv in entry["advisories"]:
            g.add_edge(f"adv::{adv}", nid, title="shares-infra", color="#38BDF8")

    for entry in shared_ttps[:25]:
        aid = entry["attack_id"]
        nid = f"ttp::{aid}"
        g.add_node(
            nid,
            label=f"{aid} ({entry['count']})",
            node_type="shared_ttp",
            color="#A78BFA",
            size=14 + min(18, entry["count"] * 2),
            shape="diamond",
            title=(
                f"{aid} — {entry['name']}\n"
                f"Frequency: {entry['count']}/{len(bundle_files)} ({entry['coverage_pct']}%)"
            ),
            meta={
                "title": f"{aid} — {entry['name']}",
                "entity_kind": "Shared ATT&CK Technique",
                "attack_id": aid,
                "frequency": f"{entry['count']}/{len(bundle_files)} ({entry['coverage_pct']}%)",
                "advisories": entry["advisories"],
                "verdict": "shared_ttp",
                "rationale": f"Recurring adversary behavior spanning {entry['coverage_pct']}% of correlated advisories.",
            },
        )
        for adv in entry["advisories"]:
            g.add_edge(f"adv::{adv}", nid, title="uses-ttp", color="#A78BFA")

    graph_path = out_path / "campaign_correlation_graph.html"
    export_pyvis_graph(
        g,
        output_path=graph_path,
        title="CTI-Verify Cross-Campaign Correlation Graph",
        subtitle=f"{len(bundle_files)} advisories · {len(shared_cves)} shared CVEs · {len(shared_ttps)} shared TTPs",
    )

    # Cross-Campaign ATT&CK Navigator v4.5 Frequency Heatmap
    max_freq = max((t["count"] for t in ttp_ranked), default=1)
    heatmap_layer: Dict[str, Any] = {
        "name": f"CTI-Verify Cross-Campaign Heatmap ({len(bundle_files)} Advisories)",
        "versions": {"attack": "16", "navigator": "4.5", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": (
            f"Aggregated MITRE ATT&CK Enterprise frequency heatmap across "
            f"{len(bundle_files)} validated CISA STIX 2.1 bundles."
        ),
        "sorting": 3,
        "layout": {"layout": "side", "aggregateFunction": "max", "showID": True, "showName": True},
        "techniques": [
            {
                "techniqueID": t["attack_id"],
                "score": int(round((t["count"] / max(1, max_freq)) * 100)),
                "color": _heat_color(t["count"], max_freq),
                "comment": (
                    f"Observed in {t['count']}/{len(bundle_files)} advisories "
                    f"({t['coverage_pct']}%): {', '.join(t['advisories'])}"
                ),
                "enabled": True,
                "showSubtechniques": "." in t["attack_id"],
            }
            for t in ttp_ranked
        ],
        "gradient": {"colors": ["#fde68a", "#f59e0b", "#ea580c", "#991b1b"], "minValue": 0, "maxValue": 100},
        "legendItems": [
            {"label": "Ubiquitous (>=75% of max)", "color": "#991b1b"},
            {"label": "Frequent (50–74%)", "color": "#ea580c"},
            {"label": "Recurring (25–49%)", "color": "#f59e0b"},
            {"label": "Uncommon (<25%)", "color": "#fde68a"},
        ],
    }
    heatmap_path = out_path / "campaign_heatmap_navigator.json"
    heatmap_path.write_text(json.dumps(heatmap_layer, indent=2), encoding="utf-8")

    summary: Dict[str, Any] = {
        "status": "preliminary_proof_of_concept",
        "advisory_count": len(bundle_files),
        "total_unique_ttps": len(ttp_ranked),
        "total_unique_cves": len(cve_to_adv),
        "total_unique_iocs": len(ioc_to_adv),
        "shared_cve_count": len(shared_cves),
        "shared_ioc_count": len(shared_iocs),
        "shared_ttp_count": len(shared_ttps),
        "shared_cves": shared_cves,
        "shared_iocs": shared_iocs[:30],
        "top_shared_ttps": shared_ttps[:30],
        "top_advisory_pairs": pair_similarities[:20],
        "graph_nodes": g.number_of_nodes(),
        "graph_edges": g.number_of_edges(),
        "graph_data": graph_to_vis_json(g),
        "outputs": {
            "summary_json": str(out_path / "correlation_summary.json"),
            "correlation_graph": str(graph_path),
            "heatmap_navigator": str(heatmap_path),
        },
    }
    summary_path = out_path / "correlation_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def correlate_live_workspace(
    stix_dir: str | Path,
    workspace_cases: List[Dict[str, Any]],
    min_shared_ttp_freq: int = 2,
) -> Dict[str, Any]:
    """Dynamically correlate saved Workspace cases with the 17 corpus STIX 2.1 bundles in memory."""
    in_path = Path(stix_dir)
    bundle_files = sorted(in_path.glob("*_stix21.json")) if in_path.exists() else []

    advisory_cves: Dict[str, Set[str]] = {}
    advisory_ttps: Dict[str, Set[str]] = {}
    advisory_iocs: Dict[str, Set[str]] = {}
    source_meta: Dict[str, Dict[str, Any]] = {}
    ttp_names: Dict[str, str] = {}

    cve_to_adv: Dict[str, Set[str]] = defaultdict(set)
    ttp_to_adv: Dict[str, Set[str]] = defaultdict(set)
    ioc_to_adv: Dict[str, Set[str]] = defaultdict(set)

    for bfile in bundle_files:
        doc_id = bfile.stem.replace("_stix21", "")
        data = json.loads(bfile.read_text(encoding="utf-8", errors="replace"))
        cves: Set[str] = set()
        ttps: Set[str] = set()
        iocs: Set[str] = set()
        for obj in data.get("objects", []):
            otype = obj.get("type")
            if otype == "vulnerability":
                m = _CVE_RE.search(str(obj.get("name", "")))
                if m:
                    cid = m.group(1).upper()
                    cves.add(cid)
                    cve_to_adv[cid].add(doc_id)
            elif otype == "attack-pattern":
                aid = None
                for ref in obj.get("external_references", []) or []:
                    if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                        aid = str(ref["external_id"]).upper()
                        break
                if not aid:
                    m = _TID_RE.search(str(obj.get("name", "")))
                    if m:
                        aid = m.group(1).upper()
                if aid:
                    ttps.add(aid)
                    ttp_to_adv[aid].add(doc_id)
                    raw_name = re.sub(r"\s*\[T\d{4}(?:\.\d{3})?\]\s*$", "", str(obj.get("name", aid))).strip()
                    ttp_names.setdefault(aid, raw_name)
            elif otype == "indicator":
                pat = str(obj.get("pattern", ""))
                for val in _PAT_VAL_RE.findall(pat):
                    norm = val.strip().lower()
                    iocs.add(norm)
                    ioc_to_adv[norm].add(doc_id)
        advisory_cves[doc_id] = cves
        advisory_ttps[doc_id] = ttps
        advisory_iocs[doc_id] = iocs
        source_meta[doc_id] = {"source_kind": "corpus", "case_id": None}

    workspace_ids: List[str] = []
    for case in workspace_cases or []:
        cid = str(case.get("case_id") or "")
        doc_id = str(case.get("doc_id") or cid or "workspace_case").strip()
        node_key = doc_id if doc_id not in source_meta else f"{doc_id}_{cid[-6:]}"
        res = case.get("result") or {}
        cves: Set[str] = set()
        ttps: Set[str] = set()
        iocs: Set[str] = set()

        for ioc in res.get("verified_iocs") or []:
            val = str(ioc.get("value") or "").strip()
            itype = str(ioc.get("ioc_type") or "").lower()
            if not val:
                continue
            if itype == "cve" or _CVE_RE.fullmatch(val):
                cu = val.upper()
                cves.add(cu)
                cve_to_adv[cu].add(node_key)
            else:
                norm = val.lower()
                iocs.add(norm)
                ioc_to_adv[norm].add(node_key)

        for ttp in res.get("verified_ttps") or []:
            aid = str(ttp.get("attack_id") or "").strip().upper()
            if aid:
                ttps.add(aid)
                ttp_to_adv[aid].add(node_key)
                if ttp.get("name"):
                    ttp_names.setdefault(aid, str(ttp["name"]))

        advisory_cves[node_key] = cves
        advisory_ttps[node_key] = ttps
        advisory_iocs[node_key] = iocs
        source_meta[node_key] = {
            "source_kind": "workspace_case",
            "case_id": cid,
            "tags": case.get("tags") or [],
            "title": case.get("title") or doc_id,
        }
        workspace_ids.append(node_key)

    total_docs = len(advisory_ttps)
    shared_cves = [
        {"cve": cid, "count": len(advs), "advisories": sorted(advs)}
        for cid, advs in sorted(cve_to_adv.items(), key=lambda x: (-len(x[1]), x[0]))
        if len(advs) >= 2
    ]
    shared_iocs = [
        {"ioc": val, "count": len(advs), "advisories": sorted(advs)}
        for val, advs in sorted(ioc_to_adv.items(), key=lambda x: (-len(x[1]), x[0]))
        if len(advs) >= 2
    ]
    ttp_ranked = [
        {
            "attack_id": aid,
            "name": ttp_names.get(aid, aid),
            "count": len(advs),
            "coverage_pct": round((len(advs) / max(1, total_docs)) * 100.0, 1),
            "advisories": sorted(advs),
        }
        for aid, advs in sorted(ttp_to_adv.items(), key=lambda x: (-len(x[1]), x[0]))
    ]
    shared_ttps = [t for t in ttp_ranked if t["count"] >= min_shared_ttp_freq]

    pair_similarities: List[Dict[str, Any]] = []
    for a, b in combinations(sorted(advisory_ttps.keys()), 2):
        ta, tb = advisory_ttps[a], advisory_ttps[b]
        union = ta | tb
        jacc = (len(ta & tb) / len(union)) if union else 0.0
        common_cves = sorted(advisory_cves[a] & advisory_cves[b])
        if jacc > 0 or common_cves:
            pair_similarities.append(
                {
                    "advisory_a": a,
                    "advisory_b": b,
                    "ttp_jaccard": round(jacc, 4),
                    "shared_ttp_count": len(ta & tb),
                    "shared_cves": common_cves,
                }
            )
    pair_similarities.sort(key=lambda x: (-x["ttp_jaccard"], -len(x["shared_cves"])))

    g = nx.DiGraph()
    for doc_id in sorted(advisory_ttps.keys()):
        sm = source_meta[doc_id]
        is_ws = sm["source_kind"] == "workspace_case"
        g.add_node(
            f"adv::{doc_id}",
            label=doc_id,
            node_type="advisory",
            color="#38BDF8" if is_ws else "#14B8A6",
            size=30 if is_ws else 28,
            shape="box",
            title=(
                f"{'Workspace Case' if is_ws else 'Advisory'}: {doc_id}\n"
                f"TTPs: {len(advisory_ttps[doc_id])}\n"
                f"CVEs: {len(advisory_cves[doc_id])}\n"
                f"IoCs: {len(advisory_iocs[doc_id])}"
            ),
            meta={
                "title": doc_id,
                "entity_kind": "Workspace Case" if is_ws else "CISA Advisory",
                "source_kind": sm["source_kind"],
                "case_id": sm.get("case_id") or "",
                "tags": sm.get("tags") or [],
                "ttps": len(advisory_ttps[doc_id]),
                "cves": len(advisory_cves[doc_id]),
                "iocs": len(advisory_iocs[doc_id]),
                "verdict": "workspace_case" if is_ws else "verified_bundle",
                "rationale": (
                    "Saved analyst workspace case dynamically correlated against the benchmark corpus."
                    if is_ws
                    else "Validated OASIS STIX 2.1 bundle correlated across shared CVEs, IoCs, and ATT&CK techniques."
                ),
            },
        )

    for entry in shared_cves:
        cid = entry["cve"]
        nid = f"cve::{cid}"
        g.add_node(
            nid,
            label=cid,
            node_type="shared_cve",
            color="#F43F5E",
            size=20,
            shape="triangle",
            title=f"Shared CVE: {cid}\nSeen in {entry['count']} reports: {', '.join(entry['advisories'])}",
            meta={
                "title": cid,
                "entity_kind": "Shared CVE",
                "advisory_count": entry["count"],
                "advisories": entry["advisories"],
                "verdict": "shared_vulnerability",
                "rationale": f"Exploited or referenced across {entry['count']} correlated reports.",
            },
        )
        for adv in entry["advisories"]:
            g.add_edge(f"adv::{adv}", nid, title="exploits", color="#F43F5E")

    for entry in shared_iocs[:30]:
        val = entry["ioc"]
        short_v = val if len(val) <= 22 else f"{val[:10]}...{val[-7:]}"
        nid = f"ioc::{val}"
        g.add_node(
            nid,
            label=short_v,
            node_type="shared_ioc",
            color="#38BDF8",
            size=16,
            shape="dot",
            title=f"Shared IoC: {val}\nSeen in {entry['count']} reports: {', '.join(entry['advisories'])}",
            meta={
                "title": val,
                "entity_kind": "Shared Infrastructure / IoC",
                "advisory_count": entry["count"],
                "advisories": entry["advisories"],
                "verdict": "shared_ioc",
                "rationale": f"Identical verified indicator observed across {entry['count']} reports.",
            },
        )
        for adv in entry["advisories"]:
            g.add_edge(f"adv::{adv}", nid, title="shares-infra", color="#38BDF8")

    for entry in shared_ttps[:25]:
        aid = entry["attack_id"]
        nid = f"ttp::{aid}"
        g.add_node(
            nid,
            label=f"{aid} ({entry['count']})",
            node_type="shared_ttp",
            color="#A78BFA",
            size=14 + min(18, entry["count"] * 2),
            shape="diamond",
            title=f"{aid} — {entry['name']}\nFrequency: {entry['count']}/{total_docs} ({entry['coverage_pct']}%)",
            meta={
                "title": f"{aid} — {entry['name']}",
                "entity_kind": "Shared ATT&CK Technique",
                "attack_id": aid,
                "frequency": f"{entry['count']}/{total_docs} ({entry['coverage_pct']}%)",
                "advisories": entry["advisories"],
                "verdict": "shared_ttp",
                "rationale": f"Recurring adversary behavior spanning {entry['coverage_pct']}% of correlated reports.",
            },
        )
        for adv in entry["advisories"]:
            g.add_edge(f"adv::{adv}", nid, title="uses-ttp", color="#A78BFA")

    return {
        "scope": "live",
        "advisory_count": total_docs,
        "corpus_count": len(bundle_files),
        "workspace_case_count": len(workspace_ids),
        "workspace_case_ids": workspace_ids,
        "total_unique_ttps": len(ttp_ranked),
        "total_unique_cves": len(cve_to_adv),
        "total_unique_iocs": len(ioc_to_adv),
        "shared_cve_count": len(shared_cves),
        "shared_ioc_count": len(shared_iocs),
        "shared_ttp_count": len(shared_ttps),
        "shared_cves": shared_cves,
        "shared_iocs": shared_iocs[:30],
        "top_shared_ttps": shared_ttps[:30],
        "top_advisory_pairs": pair_similarities[:20],
        "graph_nodes": g.number_of_nodes(),
        "graph_edges": g.number_of_edges(),
        "graph_data": graph_to_vis_json(g),
    }
