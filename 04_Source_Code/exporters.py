"""Exporters for ATT&CK Navigator v4.5, Sigma YAML, YARA, MISP Event JSON, Graphs & Charts.

Reuses:
- `networkx` + `pyvis` (offline `cdn_resources="in_line"`) for STIX 2.1 relationship graphs
- `PyYAML` (`yaml.safe_dump` + `yaml.safe_load` validation) for Sigma YAML detection rules
- `matplotlib` (`Agg` backend) for static benchmark & ablation/PR comparison figures
- Official MITRE ATT&CK Navigator v4.5 Layer JSON, YARA rule syntax, and MISP Event JSON schema
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import networkx as nx
import yaml
from pyvis.network import Network

_EXPORT_NS = uuid.UUID("a31f2e90-5c4d-4b28-8e62-7d9c0f3a1122")


def _det_uuid(seed: str) -> str:
    return str(uuid.uuid5(_EXPORT_NS, seed))


def _tactic_slug(tactic_name: str) -> str:
    return tactic_name.strip().lower().replace(" ", "-")


def _confidence_to_color(confidence: float, is_explicit: bool = False) -> str:
    if is_explicit or confidence >= 0.90:
        return "#0f766e"
    if confidence >= 0.65:
        return "#14b8a6"
    if confidence >= 0.45:
        return "#2dd4bf"
    return "#99f6e4"


def export_attack_navigator_layer(
    doc_id: str,
    verified_ttps: List[Any],
    flagged_ttps: Optional[List[Any]] = None,
    output_path: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Generate an official MITRE ATT&CK Navigator v4.5 Layer JSON dict."""
    techniques_entries: List[Dict[str, Any]] = []

    for raw_ttp in verified_ttps:
        t = raw_ttp.to_dict() if hasattr(raw_ttp, "to_dict") else dict(raw_ttp)
        conf = float(t.get("confidence", 0.0))
        score = int(round(conf * 100))
        is_explicit = t.get("match_method") == "explicit_id"
        tactics_raw = [x.strip() for x in str(t.get("tactic", "Enterprise")).split(",") if x.strip()]
        snippet = str(t.get("source_sentence", "")).strip()
        if len(snippet) > 220:
            snippet = snippet[:220] + "..."
        comment = (
            f"{t.get('justification', '')}\n"
            f"Evidence [{t.get('start_char')}:{t.get('end_char')}]: {snippet}"
        )

        if not tactics_raw or tactics_raw == ["Enterprise"]:
            techniques_entries.append(
                {
                    "techniqueID": str(t["attack_id"]),
                    "score": score,
                    "color": _confidence_to_color(conf, is_explicit),
                    "comment": comment,
                    "enabled": True,
                    "showSubtechniques": "." in str(t["attack_id"]),
                }
            )
        else:
            for tac in tactics_raw:
                techniques_entries.append(
                    {
                        "techniqueID": str(t["attack_id"]),
                        "tactic": _tactic_slug(tac),
                        "score": score,
                        "color": _confidence_to_color(conf, is_explicit),
                        "comment": comment,
                        "enabled": True,
                        "showSubtechniques": "." in str(t["attack_id"]),
                    }
                )

    layer: Dict[str, Any] = {
        "name": f"CTI-Verify — {doc_id}",
        "versions": {"attack": "16", "navigator": "4.5", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": (
            f"Verified MITRE ATT&CK Enterprise techniques extracted from {doc_id} "
            f"by CTI-Verify v3.0 (IDB30102 Group O, Mode C Offline CPU). "
            f"Verified={len(verified_ttps)}, Flagged for review={len(flagged_ttps or [])}."
        ),
        "filters": {"platforms": ["Windows", "Linux", "macOS", "Network", "Cloud"]},
        "sorting": 3,
        "layout": {
            "layout": "side",
            "aggregateFunction": "max",
            "showID": True,
            "showName": True,
            "showAggregateScores": True,
            "countUnscored": False,
        },
        "hideDisabled": False,
        "techniques": techniques_entries,
        "gradient": {"colors": ["#ccfbf1", "#14b8a6", "#0f766e"], "minValue": 0, "maxValue": 100},
        "legendItems": [
            {"label": "Explicit ATT&CK ID Anchor (98%)", "color": "#0f766e"},
            {"label": "High-Confidence Hybrid Match (65–89%)", "color": "#14b8a6"},
            {"label": "Verified Hybrid Match (35–64%)", "color": "#2dd4bf"},
        ],
        "metadata": [
            {"name": "source_doc", "value": doc_id},
            {"name": "status", "value": "preliminary_proof_of_concept"},
            {"name": "tool", "value": "CTI-Verify v3.0"},
        ],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#0f2942",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(layer, indent=2), encoding="utf-8")

    return layer


def export_sigma_rule(
    doc_id: str,
    verified_iocs: List[Dict[str, Any]],
    verified_ttps: List[Any],
    output_path: Optional[str | Path] = None,
) -> str:
    """Generate and validate (via `yaml.safe_load`) a Sigma YAML detection rule."""
    ips = sorted({i["value"] for i in verified_iocs if i["ioc_type"] == "ipv4"})
    domains = sorted({i["value"] for i in verified_iocs if i["ioc_type"] == "domain"})
    urls = sorted({i["value"] for i in verified_iocs if i["ioc_type"] == "url"})
    sha256s = sorted({i["value"] for i in verified_iocs if i["ioc_type"] == "sha256"})
    md5s = sorted({i["value"] for i in verified_iocs if i["ioc_type"] == "md5"})
    sha1s = sorted({i["value"] for i in verified_iocs if i["ioc_type"] == "sha1"})

    tags: List[str] = []
    seen_tags = set()
    for raw_ttp in verified_ttps:
        t = raw_ttp.to_dict() if hasattr(raw_ttp, "to_dict") else dict(raw_ttp)
        aid = str(t["attack_id"]).lower()
        tag = f"attack.{aid}"
        if tag not in seen_tags:
            seen_tags.add(tag)
            tags.append(tag)

    detection: Dict[str, Any] = {}
    cond_parts: List[str] = []
    if ips:
        detection["selection_dst_ip"] = {"DestinationIp": ips}
        cond_parts.append("selection_dst_ip")
    if domains:
        detection["selection_dns_query"] = {"QueryName|contains": domains}
        cond_parts.append("selection_dns_query")
    if urls:
        detection["selection_url"] = {"c-uri|contains": urls}
        cond_parts.append("selection_url")
    hash_list = [f"SHA256={h}" for h in sha256s] + [f"MD5={h}" for h in md5s] + [f"SHA1={h}" for h in sha1s]
    if hash_list:
        detection["selection_hashes"] = {"Hashes|contains": hash_list}
        cond_parts.append("selection_hashes")

    if not detection:
        detection["selection_placeholder"] = {"CommandLine|contains": [doc_id]}
        cond_parts.append("selection_placeholder")

    detection["condition"] = " or ".join(cond_parts)

    sigma_doc: Dict[str, Any] = {
        "title": f"CTI-Verify Verified Indicators — {doc_id}",
        "id": _det_uuid(f"sigma:{doc_id}"),
        "status": "experimental",
        "description": (
            f"Auto-generated Sigma rule from CTI-Verify v3.0 covering {len(verified_iocs)} "
            f"verified IoCs and {len(verified_ttps)} ATT&CK techniques from {doc_id}. "
            "Preliminary proof-of-concept rule — tune before production deployment."
        ),
        "author": "CTI-Verify v3.0 (IDB30102 Group O)",
        "date": datetime.now(timezone.utc).strftime("%Y/%m/%d"),
        "tags": tags[:40],
        "logsource": {
            "category": "network_connection",
            "product": "windows",
        },
        "detection": detection,
        "falsepositives": [
            "Shared VPN/cloud/CDN infrastructure annotated by CIRCL MISP Warninglists",
            "Dual-use RMM tools recovered via LOLRMM context check",
        ],
        "level": "high",
    }

    yaml_text = yaml.safe_dump(sigma_doc, sort_keys=False, allow_unicode=True)
    # Mandatory PyYAML round-trip validation
    validated = yaml.safe_load(yaml_text)
    if not isinstance(validated, dict) or "detection" not in validated or "condition" not in validated["detection"]:
        raise ValueError("Generated Sigma YAML failed structural validation.")

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(yaml_text, encoding="utf-8")

    return yaml_text


def export_yara_rule(
    doc_id: str,
    verified_iocs: List[Dict[str, Any]],
    verified_ttps: List[Any],
    output_path: Optional[str | Path] = None,
) -> str:
    """Generate a syntactically valid YARA indicator rule for verified IoCs."""
    safe_id = re.sub(r"[^A-Za-z0-9_]", "_", doc_id).strip("_") or "advisory"
    if safe_id[0].isdigit():
        safe_id = f"doc_{safe_id}"
    rule_name = f"CTI_Verify_{safe_id}"

    ttp_ids = sorted(
        {
            str((t.to_dict() if hasattr(t, "to_dict") else t)["attack_id"])
            for t in verified_ttps
        }
    )
    attack_meta = ", ".join(ttp_ids[:25])

    string_lines: List[str] = []
    idx = 1
    seen_vals = set()
    for ioc in verified_iocs:
        itype = str(ioc["ioc_type"])
        if itype not in {"ipv4", "domain", "url", "md5", "sha1", "sha256"}:
            continue
        val = str(ioc["value"])
        if val in seen_vals:
            continue
        seen_vals.add(val)
        esc = val.replace("\\", "\\\\").replace('"', '\\"')
        string_lines.append(f'        ${itype}_{idx} = "{esc}" ascii wide nocase')
        idx += 1

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    meta_block = [
        f'        description = "Verified indicators extracted from {doc_id} by CTI-Verify v3.0"',
        '        author = "CTI-Verify v3.0 (IDB30102 Group O)"',
        f'        date = "{today}"',
        f'        source_advisory = "{doc_id}"',
        f'        mitre_attack = "{attack_meta}"',
        '        status = "preliminary_proof_of_concept"',
    ]

    if string_lines:
        body = (
            f"rule {rule_name}\n"
            "{\n"
            "    meta:\n" + "\n".join(meta_block) + "\n"
            "    strings:\n" + "\n".join(string_lines) + "\n"
            "    condition:\n"
            "        any of them\n"
            "}\n"
        )
    else:
        body = (
            f"rule {rule_name}\n"
            "{\n"
            "    meta:\n" + "\n".join(meta_block) + "\n"
            "    condition:\n"
            "        false\n"
            "}\n"
        )

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(body, encoding="utf-8")

    return body


def _misp_attr_type(ioc_type: str) -> tuple[str, str, bool]:
    """Return `(misp_category, misp_type, to_ids)` for an IoC type."""
    mapping = {
        "ipv4": ("Network activity", "ip-dst", True),
        "domain": ("Network activity", "domain", True),
        "url": ("Network activity", "url", True),
        "md5": ("Payload delivery", "md5", True),
        "sha1": ("Payload delivery", "sha1", True),
        "sha256": ("Payload delivery", "sha256", True),
        "cve": ("External analysis", "vulnerability", False),
    }
    return mapping.get(ioc_type, ("Other", "text", False))


def export_misp_event(
    doc_id: str,
    verified_iocs: List[Dict[str, Any]],
    verified_ttps: List[Any],
    excluded_iocs: Optional[List[Dict[str, Any]]] = None,
    output_path: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Generate a standard MISP Event JSON dict with `to_ids`, ATT&CK tags & offset comments."""
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    attributes: List[Dict[str, Any]] = []

    for ioc in verified_iocs:
        cat, mtype, to_ids = _misp_attr_type(str(ioc["ioc_type"]))
        verdict = str(ioc.get("verdict", "retained"))
        # Soft-flagged shared infra or dual-use RMM keep contextual comments
        comment = (
            f"verdict={verdict}; conf={float(ioc.get('confidence', 1.0)):.2f}; "
            f"span=[{ioc.get('start_char')}:{ioc.get('end_char')}]"
        )
        if ioc.get("warninglist_name"):
            comment += f"; note={ioc['warninglist_name']}"
        attributes.append(
            {
                "uuid": _det_uuid(f"misp-attr:{doc_id}:{mtype}:{ioc['value']}"),
                "category": cat,
                "type": mtype,
                "value": str(ioc["value"]),
                "to_ids": bool(to_ids and verdict != "retained_flagged_shared_infra"),
                "comment": comment,
                "disable_correlation": False,
            }
        )

    tags: List[Dict[str, str]] = [
        {"name": "tlp:clear"},
        {"name": "source:cti-verify-v3"},
    ]
    seen_tags = {t["name"] for t in tags}
    for raw_ttp in verified_ttps:
        t = raw_ttp.to_dict() if hasattr(raw_ttp, "to_dict") else dict(raw_ttp)
        tname = f'misp-galaxy:mitre-attack-pattern="{t.get("name", t["attack_id"])} - {t["attack_id"]}"'
        if tname not in seen_tags:
            seen_tags.add(tname)
            tags.append({"name": tname})

    event_obj: Dict[str, Any] = {
        "Event": {
            "uuid": _det_uuid(f"misp-event:{doc_id}"),
            "info": f"CTI-Verify v3.0 — {doc_id} (Filtered {len(excluded_iocs or [])} benign IoCs)",
            "date": today,
            "threat_level_id": "2",
            "analysis": "2",
            "distribution": "0",
            "published": False,
            "Attribute": attributes,
            "Tag": tags,
        }
    }

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(event_obj, indent=2), encoding="utf-8")

    return event_obj


def build_stix_graph(
    doc_id: str,
    verified_iocs: List[Dict[str, Any]],
    verified_ttps: List[Any],
) -> nx.DiGraph:
    """Build a directed `networkx` graph linking Report <-> IoCs <-> Tactics <-> Techniques."""
    g = nx.DiGraph()

    report_node = f"report::{doc_id}"
    g.add_node(
        report_node,
        label=doc_id,
        node_type="report",
        color="#0f2942",
        size=32,
        shape="box",
        title=(
            f"Report: {doc_id}\n"
            f"Verified IoCs: {len(verified_iocs)}\n"
            f"Verified TTPs: {len(verified_ttps)}"
        ),
    )

    ioc_nodes: List[str] = []
    for ioc in verified_iocs:
        val = str(ioc["value"])
        itype = str(ioc["ioc_type"])
        verdict = str(ioc.get("verdict", "retained"))
        nid = f"ioc::{itype}::{val}"
        short_label = val if len(val) <= 24 else f"{val[:11]}...{val[-8:]}"
        if verdict == "retained_flagged_dual_use_rmm":
            color, ntype = "#d97706", "ioc_rmm"
        elif verdict == "retained_flagged_shared_infra":
            color, ntype = "#6366f1", "ioc_shared"
        else:
            color, ntype = "#2563eb", "ioc"
        wl_note = f"\nAnnotation: {ioc.get('warninglist_name')}" if ioc.get("warninglist_name") else ""
        g.add_node(
            nid,
            label=f"[{itype.upper()}] {short_label}",
            node_type=ntype,
            color=color,
            size=16,
            shape="dot",
            title=(
                f"{itype.upper()}: {val}\n"
                f"Verdict: {verdict}\n"
                f"Confidence: {float(ioc.get('confidence', 1.0)):.2f}\n"
                f"Span: [{ioc.get('start_char')}:{ioc.get('end_char')}]{wl_note}"
            ),
        )
        g.add_edge(report_node, nid, title="references", color="#94a3b8")
        ioc_nodes.append(nid)

    ttp_nodes: List[str] = []
    seen_tactics = set()
    for raw_ttp in verified_ttps:
        t = raw_ttp.to_dict() if hasattr(raw_ttp, "to_dict") else dict(raw_ttp)
        aid = str(t["attack_id"])
        name = str(t.get("name", aid))
        conf = float(t.get("confidence", 0.0))
        nid = f"ttp::{aid}"
        short_name = name if len(name) <= 26 else f"{name[:23]}..."
        g.add_node(
            nid,
            label=f"{aid}\n{short_name}",
            node_type="ttp",
            color="#0d9488",
            size=20,
            shape="diamond",
            title=(
                f"{aid} — {name}\n"
                f"Tactic(s): {t.get('tactic', 'Enterprise')}\n"
                f"Confidence: {conf:.2f} ({t.get('match_method', 'hybrid')})\n"
                f"Span: [{t.get('start_char')}:{t.get('end_char')}]\n"
                f"{t.get('justification', '')}"
            ),
        )
        g.add_edge(report_node, nid, title="evidences", color="#5eead4")
        ttp_nodes.append(nid)

        for tac in [x.strip() for x in str(t.get("tactic", "Enterprise")).split(",") if x.strip()]:
            tnid = f"tactic::{tac}"
            if tnid not in seen_tactics:
                seen_tactics.add(tnid)
                g.add_node(
                    tnid,
                    label=tac,
                    node_type="tactic",
                    color="#7c3aed",
                    size=24,
                    shape="hexagon",
                    title=f"ATT&CK Tactic: {tac}",
                )
            g.add_edge(nid, tnid, title="belongs-to", color="#c4b5fd")

    if ttp_nodes and ioc_nodes:
        primary_ttp = ttp_nodes[0]
        for nid in ioc_nodes[:40]:
            g.add_edge(nid, primary_ttp, title="indicates", color="#cbd5e1", dashes=True)

    return g


def export_pyvis_graph(
    graph: nx.DiGraph,
    output_path: Optional[str | Path] = None,
    height: str = "560px",
) -> str:
    """Render an offline self-contained interactive HTML network graph via `pyvis`."""
    net = Network(
        height=height,
        width="100%",
        bgcolor="#f8fafc",
        font_color="#0f172a",
        directed=True,
        cdn_resources="in_line",
    )
    net.from_nx(graph)
    net.set_options(
        """
        {
          "physics": {
            "enabled": true,
            "barnesHut": {
              "gravitationalConstant": -6500,
              "centralGravity": 0.25,
              "springLength": 140,
              "springConstant": 0.04,
              "damping": 0.12
            },
            "stabilization": {"iterations": 120}
          },
          "interaction": {
            "hover": true,
            "tooltipDelay": 100,
            "navigationButtons": true,
            "keyboard": true
          },
          "edges": {
            "arrows": {"to": {"enabled": true, "scaleFactor": 0.6}},
            "smooth": {"type": "dynamic"}
          }
        }
        """
    )
    html_str = net.generate_html()
    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(html_str, encoding="utf-8")
    return html_str


def export_benchmark_chart(
    eval_summary: Dict[str, Any],
    output_path: str | Path,
) -> Path:
    """Export a clean 2-panel B1 vs. Proposed Hybrid comparison PNG via `matplotlib`."""
    b1 = eval_summary["aggregate"]["B1_Regex_Only"]
    hyb = eval_summary["aggregate"]["Proposed_Hybrid"]
    cmp_m = eval_summary["aggregate"]["comparison"]

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5.2), dpi=160)
    fig.patch.set_facecolor("#ffffff")

    labels = ["IoC\nPrecision", "IoC\nRecall", "IoC\nF1", "TTP\nMacro-F1", "Evidence\nGrounding"]
    b1_vals = [
        b1["ioc_precision"] * 100,
        b1["ioc_recall"] * 100,
        b1["ioc_f1"] * 100,
        b1["ttp_macro_f1"] * 100,
        b1["avg_evidence_grounding_rate_pct"],
    ]
    hyb_vals = [
        hyb["ioc_precision"] * 100,
        hyb["ioc_recall"] * 100,
        hyb["ioc_f1"] * 100,
        hyb["ttp_macro_f1"] * 100,
        hyb["avg_evidence_grounding_rate_pct"],
    ]

    x = list(range(len(labels)))
    w = 0.36
    bars1 = ax1.bar([i - w / 2 for i in x], b1_vals, width=w, color="#94a3b8", label="B1: Regex-Only")
    bars2 = ax1.bar([i + w / 2 for i in x], hyb_vals, width=w, color="#0d9488", label="Proposed: CTI-Verify Hybrid")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=9.5)
    ax1.set_ylim(0, 114)
    ax1.set_ylabel("Score (%)", fontsize=10)
    ax1.set_title("Extraction, Mapping & Grounding Quality", fontsize=11.5, fontweight="bold", color="#0f2942")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.set_axisbelow(True)
    ax1.legend(frameon=False, fontsize=9, loc="upper left")
    for b in bars1:
        ax1.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.8, f"{b.get_height():.1f}%", ha="center", fontsize=7.5, color="#334155")
    for b in bars2:
        ax1.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.8, f"{b.get_height():.1f}%", ha="center", fontsize=7.5, fontweight="bold", color="#0f766e")

    err_labels = ["Unsupported-IoC\nFalse Positives", "STIX 2.1 Schema\nError Rate (%)"]
    b1_errs = [b1["ioc_fp"], b1["avg_schema_error_rate_pct"]]
    hyb_errs = [hyb["ioc_fp"], hyb["avg_schema_error_rate_pct"]]
    ex = [0, 1]
    eb1 = ax2.bar([i - w / 2 for i in ex], b1_errs, width=w, color="#f59e0b", label="B1: Regex-Only")
    eb2 = ax2.bar([i + w / 2 for i in ex], hyb_errs, width=w, color="#15803d", label="Proposed: CTI-Verify Hybrid")
    ax2.set_xticks(ex)
    ax2.set_xticklabels(err_labels, fontsize=9.5)
    ax2.set_ylim(0, max(max(b1_errs), 20) * 1.24)
    ax2.set_ylabel("Count / Error Rate (%)", fontsize=10)
    ax2.set_title("False Positives & Schema Errors (Lower = Better)", fontsize=11.5, fontweight="bold", color="#0f2942")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    ax2.set_axisbelow(True)
    ax2.legend(frameon=False, fontsize=9, loc="upper left")
    for b in eb1:
        ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 2.0, f"{b.get_height():.1f}", ha="center", fontsize=8, color="#92400e")
    for b in eb2:
        ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 2.0, f"{b.get_height():.1f}", ha="center", fontsize=8, fontweight="bold", color="#166534")

    advisory_n = eval_summary.get("advisory_count", 0)
    fig.suptitle(
        f"CTI-Verify RO3 Benchmark ({advisory_n} CISA Advisories)  |  "
        f"Precision Gain: {cmp_m['ioc_precision_gain_abs_pct']:+.2f} pp  |  "
        f"FP Reduction: {cmp_m['unsupported_ioc_fp_reduction_pct']:.1f}%",
        fontsize=12.5,
        fontweight="bold",
        color="#0f2942",
        y=0.99,
    )
    plt.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(out, dpi=160)
    plt.close(fig)
    return out


def export_ablation_and_pr_chart(
    eval_summary: Dict[str, Any],
    output_path: str | Path,
) -> Path:
    """Export 2-panel 3-way ablation + ATT&CK threshold-sweep Precision–Recall curve."""
    agg = eval_summary["aggregate"]
    b1 = agg["B1_Regex_Only"]
    tfidf = agg.get("Mode_C_Fast_TFIDF", agg["Proposed_Hybrid"])
    minilm = agg.get("Mode_C_Semantic_MiniLM")
    pr_curves = eval_summary.get("pr_curves", {})

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.5, 5.4), dpi=160)
    fig.patch.set_facecolor("#ffffff")

    # Panel A: 3-Way Ablation Bar Chart
    metrics = ["IoC\nPrecision", "IoC\nF1", "TTP\nPrecision", "TTP\nRecall", "TTP\nMacro-F1"]
    x = list(range(len(metrics)))
    series = [
        ("B1: Regex-Only", "#94a3b8", [b1["ioc_precision"] * 100, b1["ioc_f1"] * 100, b1["ttp_precision"] * 100, b1["ttp_recall"] * 100, b1["ttp_macro_f1"] * 100]),
        ("Mode C-Fast (TF-IDF)", "#0d9488", [tfidf["ioc_precision"] * 100, tfidf["ioc_f1"] * 100, tfidf["ttp_precision"] * 100, tfidf["ttp_recall"] * 100, tfidf["ttp_macro_f1"] * 100]),
    ]
    if minilm is not None:
        series.append(
            ("Mode C-Semantic (MiniLM)", "#4f46e5", [minilm["ioc_precision"] * 100, minilm["ioc_f1"] * 100, minilm["ttp_precision"] * 100, minilm["ttp_recall"] * 100, minilm["ttp_macro_f1"] * 100])
        )

    w = 0.78 / len(series)
    for si, (label, color, vals) in enumerate(series):
        offset = (si - (len(series) - 1) / 2) * w
        bars = ax1.bar([i + offset for i in x], vals, width=w, color=color, label=label)
        for b in bars:
            ax1.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.4, f"{b.get_height():.1f}", ha="center", fontsize=6.5, color="#1e293b")

    ax1.set_xticks(x)
    ax1.set_xticklabels(metrics, fontsize=9.5)
    ax1.set_ylim(0, 114)
    ax1.set_ylabel("Score (%)", fontsize=10)
    ax1.set_title("3-Way Ablation: B1 vs. TF-IDF vs. MiniLM", fontsize=11.5, fontweight="bold", color="#0f2942")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.set_axisbelow(True)
    ax1.legend(frameon=False, fontsize=8.5, loc="lower left")

    # Panel B: Threshold-Sweep Enterprise ATT&CK Precision–Recall Curve
    curve_styles = [
        ("tfidf", "Mode C-Fast (BM25 + TF-IDF)", "#0d9488", "o-"),
        ("minilm", "Mode C-Semantic (BM25 + MiniLM)", "#4f46e5", "s--"),
    ]
    plotted = False
    for key, label, color, style in curve_styles:
        pts = pr_curves.get(key) or []
        if not pts:
            continue
        plotted = True
        recalls = [p["recall"] * 100 for p in pts]
        precs = [p["precision"] * 100 for p in pts]
        ax2.plot(recalls, precs, style, color=color, linewidth=2.0, markersize=5, label=label)
        # Annotate start & end thresholds
        if len(pts) >= 2:
            ax2.annotate(f"t={pts[0]['threshold']:.2f}", (recalls[0], precs[0]), textcoords="offset points", xytext=(-14, -12), fontsize=7, color=color)
            ax2.annotate(f"t={pts[-1]['threshold']:.2f}", (recalls[-1], precs[-1]), textcoords="offset points", xytext=(4, 4), fontsize=7, color=color)

    if not plotted:
        ax2.text(0.5, 0.5, "Run `cti-verify eval --ablation` to populate PR curves", ha="center", va="center", transform=ax2.transAxes)
    ax2.set_xlabel("Enterprise ATT&CK Recall (%)", fontsize=10)
    ax2.set_ylabel("Enterprise ATT&CK Precision (%)", fontsize=10)
    ax2.set_xlim(0, 105)
    ax2.set_ylim(0, 105)
    ax2.set_title("Threshold-Sweep Precision–Recall Curve (TTPs)", fontsize=11.5, fontweight="bold", color="#0f2942")
    ax2.grid(True, linestyle="--", alpha=0.35)
    ax2.legend(frameon=False, fontsize=8.5, loc="lower left")

    n_adv = eval_summary.get("advisory_count", 0)
    fig.suptitle(
        f"CTI-Verify v3.0 Semantic Ablation & Statistical Operating Curve ({n_adv} Paired CISA Advisories)",
        fontsize=12.5,
        fontweight="bold",
        color="#0f2942",
        y=0.99,
    )
    plt.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(out, dpi=160)
    plt.close(fig)
    return out
