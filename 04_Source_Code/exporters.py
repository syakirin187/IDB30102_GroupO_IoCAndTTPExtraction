"""Exporters for ATT&CK Navigator v4.5, interactive STIX graphs & benchmark charts.

Reuses:
- `networkx` + `pyvis` (offline `cdn_resources="in_line"`) for STIX 2.1 relationship graphs
- `matplotlib` (`Agg` backend) for static `benchmark_comparison.png` publication figures
- Official MITRE ATT&CK Navigator v4.5 Layer JSON schema
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import networkx as nx
from pyvis.network import Network


def _tactic_slug(tactic_name: str) -> str:
    """Normalize tactic display names (e.g. 'Initial Access') to Navigator slugs."""
    return tactic_name.strip().lower().replace(" ", "-")


def _confidence_to_color(confidence: float, is_explicit: bool = False) -> str:
    if is_explicit or confidence >= 0.90:
        return "#0f766e"  # deep teal — high confidence / explicit anchor
    if confidence >= 0.65:
        return "#14b8a6"  # teal
    if confidence >= 0.45:
        return "#2dd4bf"  # light teal
    return "#99f6e4"      # soft teal


def export_attack_navigator_layer(
    doc_id: str,
    verified_ttps: List[Any],
    flagged_ttps: Optional[List[Any]] = None,
    output_path: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Generate an official MITRE ATT&CK Navigator v4.5 Layer JSON dict.

    Drag-and-drop directly into https://mitre-attack.github.io/attack-navigator/
    """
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

        # Emit one entry per tactic if multi-tactic technique (Navigator spec supports this cleanly)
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
        "versions": {
            "attack": "16",
            "navigator": "4.5",
            "layer": "4.5",
        },
        "domain": "enterprise-attack",
        "description": (
            f"Verified MITRE ATT&CK Enterprise techniques extracted from {doc_id} "
            f"by CTI-Verify (IDB30102 Group O, Mode C Offline CPU). "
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
        "gradient": {
            "colors": ["#ccfbf1", "#14b8a6", "#0f766e"],
            "minValue": 0,
            "maxValue": 100,
        },
        "legendItems": [
            {"label": "Explicit ATT&CK ID Anchor (98%)", "color": "#0f766e"},
            {"label": "High-Confidence Hybrid Match (65–89%)", "color": "#14b8a6"},
            {"label": "Verified Hybrid Match (35–64%)", "color": "#2dd4bf"},
        ],
        "metadata": [
            {"name": "source_doc", "value": doc_id},
            {"name": "status", "value": "preliminary_proof_of_concept"},
            {"name": "tool", "value": "CTI-Verify v2.0"},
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
        nid = f"ioc::{itype}::{val}"
        short_label = val if len(val) <= 24 else f"{val[:11]}...{val[-8:]}"
        is_shared = ioc.get("verdict") == "retained_flagged_shared_infra"
        color = "#6366f1" if is_shared else "#2563eb"
        wl_note = f"\nWarninglist: {ioc.get('warninglist_name')}" if ioc.get("warninglist_name") else ""
        g.add_node(
            nid,
            label=f"[{itype.upper()}] {short_label}",
            node_type="ioc_shared" if is_shared else "ioc",
            color=color,
            size=16,
            shape="dot",
            title=(
                f"{itype.upper()}: {val}\n"
                f"Verdict: {ioc.get('verdict', 'retained')}\n"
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

    # Connect top-level visual `indicates` edges from IoCs to primary technique to avoid hairballs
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

    # Panel 1: Quality Metrics (%)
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

    # Panel 2: Error & Noise Reduction (Lower is better)
    err_labels = ["Unsupported-IoC\nFalse Positives", "STIX 2.1 Schema\nError Rate (%)"]
    b1_errs = [b1["ioc_fp"], b1["avg_schema_error_rate_pct"]]
    hyb_errs = [hyb["ioc_fp"], hyb["avg_schema_error_rate_pct"]]
    ex = [0, 1]
    eb1 = ax2.bar([i - w / 2 for i in ex], b1_errs, width=w, color="#f59e0b", label="B1: Regex-Only")
    eb2 = ax2.bar([i + w / 2 for i in ex], hyb_errs, width=w, color="#15803d", label="Proposed: CTI-Verify Hybrid")
    ax2.set_xticks(ex)
    ax2.set_xticklabels(err_labels, fontsize=9.5)
    ax2.set_ylim(0, max(max(b1_errs), 20) * 1.22)
    ax2.set_ylabel("Count / Error Rate (%)", fontsize=10)
    ax2.set_title("False Positives & Schema Errors (Lower = Better)", fontsize=11.5, fontweight="bold", color="#0f2942")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    ax2.set_axisbelow(True)
    ax2.legend(frameon=False, fontsize=9, loc="upper left")
    for b in eb1:
        ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.5, f"{b.get_height():.1f}", ha="center", fontsize=8, color="#92400e")
    for b in eb2:
        ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.5, f"{b.get_height():.1f}", ha="center", fontsize=8, fontweight="bold", color="#166534")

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
